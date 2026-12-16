package dev.heals;

import com.google.protobuf.Struct;
import dev.heals.internal.Admission;
import dev.heals.internal.Fingerprint;
import dev.heals.internal.Link;
import dev.heals.internal.PinnedKeys;
import dev.heals.internal.Structs;
import dev.heals.internal.Text;
import dev.heals.internal.Tls;
import dev.heals.internal.v1.RemedyDescriptor;
import java.io.IOException;
import java.lang.System.Logger;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * One service's connection to heals: register the remedies the service
 * allows, report what goes wrong, and the healer can run those remedies,
 * signed and checked here first.
 *
 * <pre>{@code
 * Probe probe = Probe.create(Config.builder("checkout", "healer.internal:7443")
 *     .tls(ClientTls.load(cert, key, ca))
 *     .healerKeys(Path.of("/etc/heals/healer.pub.json"))
 *     .build());
 * probe.remedy(Remedy.builder("quarantine_message")...build());
 * probe.start();
 * probe.crash("worker", "orders", e);
 * }</pre>
 *
 * <p>The probe dials out to the healer (the service opens no port), streams
 * signals with delivery acknowledgements, and runs a treatment step only after
 * the admission checks every heals probe runs, in the same order: a valid
 * signature from a pinned healer key, this patient, not expired, not
 * replayed, a registered remedy, the kill switch off, within the rate limit,
 * and the remedy's own validation.
 */
public final class Probe implements AutoCloseable {
    /** Version of this SDK, sent in Hello. */
    public static final String VERSION = "0.1.0";
    /** How deeply signal data may nest: the data object is level 1. */
    public static final int MAX_DATA_DEPTH = 16;
    /** The identity the healer's certificate must carry, as a URI SAN, by default. */
    public static final String HEALER_ID = Tls.HEALER_ID;

    /** The first and last instants a protobuf Timestamp holds: 0001-01-01T00:00:00Z and 9999-12-31T23:59:59.999999999Z. */
    static final Instant MIN_TIME = Instant.ofEpochSecond(-62135596800L);
    static final Instant MAX_TIME = Instant.ofEpochSecond(253402300799L, 999_999_999);

    private final Config cfg;
    private final Map<String, Admission.Key> keys;
    private final Logger log;
    private final SecureRandom random = new SecureRandom();

    private final Map<String, Remedy> remedies = new TreeMap<>();
    private boolean started;
    private Link link;
    private Treatments treatments;
    private boolean killSwitch;

    private Probe(Config cfg, Map<String, Admission.Key> keys) {
        this.cfg = cfg;
        this.keys = keys;
        this.log = cfg.log != null ? cfg.log : System.getLogger("dev.heals");
        this.killSwitch = cfg.killSwitch;
    }

    /** Checks the config and reads the pinned healer keys. */
    public static Probe create(Config cfg) throws HealsException {
        if (cfg.patient == null || cfg.patient.isEmpty() || cfg.healer == null || cfg.healer.isEmpty()) {
            throw new HealsException("heals: the patient and the healer address are required");
        }
        if (!Text.valid(cfg.patient).equals(cfg.patient)) {
            throw new HealsException("heals: the patient must be valid text");
        }
        if (cfg.patient.indexOf('\u001f') >= 0) {
            throw new HealsException("heals: the patient may not contain U+001F");
        }
        try {
            Link.split(cfg.healer);
        } catch (IllegalArgumentException e) {
            throw new HealsException("heals: " + e.getMessage());
        }
        if (cfg.tls == null) {
            try {
                Link.plaintextTarget(cfg.healer, null);
            } catch (IOException e) {
                throw new HealsException("heals: " + e.getMessage());
            }
        }
        Map<String, Admission.Key> keys = new HashMap<>();
        if (!cfg.healerKeys.isEmpty()) {
            try {
                keys = PinnedKeys.read(cfg.healerKeys.toArray(java.nio.file.Path[]::new));
            } catch (IOException e) {
                throw new HealsException("heals: healer keys: " + e.getMessage(), e);
            }
        }
        return new Probe(cfg, keys);
    }

    /**
     * Registers a remedy the healer may ask for. Register them all before
     * {@link #start}: the list goes to the healer in Hello.
     */
    public synchronized void remedy(Remedy r) throws HealsException {
        if (started) {
            throw new HealsException("heals: register remedies before start");
        }
        if (!Text.valid(r.name).equals(r.name) || !Text.valid(r.description).equals(r.description)) {
            throw new HealsException("heals: a remedy's name and description must be valid text");
        }
        if (remedies.containsKey(r.name)) {
            throw new HealsException("heals: remedy \"" + r.name + "\" registered twice");
        }
        remedies.put(r.name, r);
    }

    /** Connects to the healer in the background and keeps reconnecting until {@link #close}. */
    public synchronized void start() {
        if (started) {
            return;
        }
        started = true;
        Map<String, Remedy> frozen = Map.copyOf(remedies);
        treatments = new Treatments(keys, frozen, cfg.maxTreatmentsPerMinute, cfg.remedyTimeout, killSwitch, log);
        List<RemedyDescriptor> descs = new ArrayList<>();
        for (Remedy r : remedies.values()) {
            descs.add(r.descriptor());
        }
        Link.Config lc = new Link.Config();
        lc.addr = cfg.healer;
        lc.patient = cfg.patient;
        lc.probeVersion = VERSION;
        lc.probeKind = "sdk-java";
        lc.log = log;
        lc.remedies = descs;
        lc.treat = treatments::handle;
        lc.undelivered = treatments::undelivered;
        lc.flushEvery = cfg.flushEvery;
        lc.maxBuffer = cfg.maxBuffer;
        lc.maxPending = cfg.maxPending;
        lc.minBackoff = cfg.minBackoff;
        lc.maxBackoff = cfg.maxBackoff;
        if (cfg.tls != null) {
            ClientTls t = cfg.tls;
            lc.tls = () -> Tls.client(t.material, t.healerId, t.crlFile);
        }
        link = new Link(lc);
        link.start();
    }

    /**
     * Turns the local kill switch on or off. With it on, no treatment from the
     * healer runs here, whatever its signature. It never waits for a running
     * step, and is read again right before a remedy runs.
     */
    public synchronized void setKillSwitch(boolean on) {
        killSwitch = on;
        if (treatments != null) {
            treatments.kill.set(on);
        }
    }

    /** Reports a signal. It is buffered and sent in the next batch; one over 64 KiB encoded is dropped and counted. */
    public void signal(Signal s) throws HealsException {
        Link l;
        synchronized (this) {
            l = link;
        }
        if (l == null) {
            throw new HealsException("heals: start the probe before reporting signals");
        }
        dev.heals.internal.v1.Signal w;
        try {
            w = wire(s);
        } catch (Structs.DataException e) {
            if (e.tooLarge()) {
                l.drop();
                return;
            }
            throw new HealsException("heals: " + e.getMessage());
        }
        l.enqueue(w);
    }

    /** Reports a crash of source (e.g. a worker) about subject, with the error's text (cut to 200 bytes) as the reason. */
    public void crash(String source, String subject, Throwable err) throws HealsException {
        String reason = err == null ? "" : Text.error(err);
        signal(Signal.builder("crash", source).subject(subject).severity(Severity.ERROR).data(Map.of("reason", reason)).build());
    }

    /** The link's state. */
    public Status status() {
        Link l;
        synchronized (this) {
            l = link;
        }
        if (l == null) {
            return new Status("disconnected", "", 0, 0, 0);
        }
        Link.Stats st = l.stats();
        return new Status(st.status(), st.session(), st.buffered(), st.pending(), st.unacked());
    }

    /** Stops the link. Signals still buffered are not sent. */
    @Override
    public void close() {
        Link l;
        synchronized (this) {
            l = link;
        }
        if (l != null) {
            l.close();
        }
    }

    dev.heals.internal.v1.Signal wire(Signal s) throws HealsException, Structs.DataException {
        if (s.kind == null || s.kind.isEmpty() || s.source == null || s.source.isEmpty()) {
            throw new HealsException("heals: a signal needs a kind and a source");
        }
        // The kind, source and subject are sent too: charged before anything
        // reads or copies them, so a huge one is dropped like huge data.
        Structs.Cleaner c = new Structs.Cleaner(Link.MAX_SIGNAL_BYTES, MAX_DATA_DEPTH);
        c.spend((long) s.kind.length() + s.source.length() + s.subject.length());
        // The fingerprint joins them with 0x1F: one inside would make two problems share it.
        if (s.kind.indexOf('\u001f') >= 0 || s.source.indexOf('\u001f') >= 0 || s.subject.indexOf('\u001f') >= 0) {
            throw new HealsException("heals: a signal's kind, source and subject may not contain U+001F");
        }
        String kind = Text.valid(s.kind);
        String source = Text.valid(s.source);
        String subject = Text.valid(s.subject);
        Struct data = c.struct(s.data, 1);
        Instant at = s.at;
        // A time a Timestamp can't hold (years 1 to 9999) goes as now.
        if (at == null || at.isBefore(MIN_TIME) || at.isAfter(MAX_TIME)) {
            at = Instant.now();
        }
        byte[] id = new byte[16];
        random.nextBytes(id);
        return dev.heals.internal.v1.Signal.newBuilder()
                .setId(HexFormat.of().formatHex(id))
                .setSource(source)
                .setType("heals.signal." + kind)
                .setSubject(subject)
                .setTime(com.google.protobuf.Timestamp.newBuilder().setSeconds(at.getEpochSecond()).setNanos(at.getNano()))
                .setData(data)
                .setPatient(cfg.patient)
                .setSeverityValue(s.severity.ordinal() + 1)
                .setFingerprint(Fingerprint.of(cfg.patient, kind, source, subject))
                .build();
    }

    /** For tests: the executor. */
    Treatments treatments() {
        return treatments;
    }
}
