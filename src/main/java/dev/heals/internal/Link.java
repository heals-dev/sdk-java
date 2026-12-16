package dev.heals.internal;

import com.google.protobuf.CodedOutputStream;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Timestamp;
import dev.heals.internal.v1.BatchAck;
import dev.heals.internal.v1.HealerMessage;
import dev.heals.internal.v1.Heartbeat;
import dev.heals.internal.v1.Hello;
import dev.heals.internal.v1.Outcome;
import dev.heals.internal.v1.ProbeLinkGrpc;
import dev.heals.internal.v1.ProbeMessage;
import dev.heals.internal.v1.RejectReason;
import dev.heals.internal.v1.RemedyDescriptor;
import dev.heals.internal.v1.ResultAck;
import dev.heals.internal.v1.Signal;
import dev.heals.internal.v1.SignalBatch;
import dev.heals.internal.v1.SignedEnvelope;
import dev.heals.internal.v1.TreatmentResult;
import dev.heals.internal.v1.Welcome;
import io.grpc.ManagedChannel;
import io.grpc.netty.shaded.io.grpc.netty.NegotiationType;
import io.grpc.netty.shaded.io.grpc.netty.NettyChannelBuilder;
import io.grpc.netty.shaded.io.netty.channel.ChannelOption;
import io.grpc.stub.ClientCallStreamObserver;
import io.grpc.stub.ClientResponseObserver;
import java.io.IOException;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * One patient's connection to the healer over the heals probe protocol
 * (docs/14-protocol.md): dial out, Hello, wait for Welcome, then batches,
 * heartbeats and treatment results.
 *
 * <p>Signals: a bounded buffer holds them while the healer is unreachable;
 * when it is full the oldest signal of the fingerprint with the most signals
 * buffered, within the kind and source with the most, is dropped and counted,
 * and the count goes out with the next batch.
 *
 * <p>Delivery (1.2): when the healer acknowledges batches (it announces a
 * version in Welcome) each batch carries a batch_id and stays pending until
 * its BatchAck. After a reconnect only the oldest pending batch goes at once;
 * those behind it follow once it is acknowledged. A retry ack sends the batch
 * again at the next heartbeat. A batch is sent at most {@link #MAX_BATCH_SENDS}
 * times, then given up and counted as dropped. While {@code maxPending} batches
 * wait, no new batch is sent.
 *
 * <p>Results (1.4): every result carries the session its step arrived on.
 * When the healer acknowledges results, each is kept from when it is made
 * until a ResultAck for its treatment and step, and after a reconnect the kept
 * results go out again, unchanged and oldest first, right after Welcome and
 * before any batch. At most {@link #MAX_UNACKED_RESULTS} are kept, none older
 * than {@link #MAX_UNACKED_RESULT_AGE}; past the count a refusal is given up
 * first. A result of a step that ran and was given up unsent, or (before 1.4)
 * one whose session ended before it went out, is handed to
 * {@code undelivered}, which rolls it back locally.
 */
public final class Link {
    /** The probe protocol version this link speaks. */
    public static final String PROTOCOL_VERSION = "1.4";

    public static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration WELCOME_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration SEND_TIMEOUT = Duration.ofSeconds(10);
    public static final int MAX_SIGNAL_BYTES = 64 << 10;
    public static final int MAX_BATCH_BYTES = 1 << 20;
    public static final int MAX_BATCH_SENDS = 5;
    public static final int MAX_RECV_BYTES = 64 << 10;
    public static final int MAX_HEADER_LIST_BYTES = 64 << 10;
    public static final int MAX_UNACKED_RESULTS = 16;
    public static final Duration MAX_UNACKED_RESULT_AGE = Duration.ofMinutes(10);
    public static final int IDLE_HEARTBEATS = 3;
    public static final Duration MAX_HEARTBEAT = Duration.ofSeconds(60);
    public static final int MAX_TREATMENTS = 4;
    public static final int MAX_REFUSALS_QUEUED = 8;
    public static final int MAX_HEALER_MESSAGES_PER_MINUTE = 1000;
    public static final Duration MAX_SESSION_AGE = Duration.ofHours(1);
    /** Room kept in a batch for its own fields and the ProbeMessage around it. */
    static final int BATCH_FRAMING = 32;

    /** Admits and runs one signed step; always returns a result. live says whether its session still lives. */
    public interface Treat {
        TreatmentResult handle(BooleanSupplier live, String patient, String session, SignedEnvelope env);
    }

    /** Resolves a plaintext healer's host name. */
    public interface Resolver {
        List<InetAddress> lookup(String host) throws IOException;
    }

    /** Settings; zero or null values take the defaults. */
    public static final class Config {
        public String addr;
        public String patient;
        public String probeVersion = "";
        public String probeKind = "sdk-java";
        /** Makes a TLS context for each connection; null means plaintext, loopback only. */
        public TlsContexts tls;
        public Logger log;
        public List<RemedyDescriptor> remedies = List.of();
        public Treat treat;
        public Consumer<List<TreatmentResult>> undelivered;
        public Resolver lookup;
        public int maxBuffer = 1000;
        public Duration flushEvery = Duration.ofMillis(500);
        public Duration minBackoff = Duration.ofMillis(500);
        public Duration maxBackoff = Duration.ofSeconds(30);
        public int maxPending = 64;
        public Duration sendTimeout = SEND_TIMEOUT;
        public Duration welcomeTimeout = WELCOME_TIMEOUT;
        public Duration maxSessionAge = MAX_SESSION_AGE;
    }

    /** A new client TLS context for each connection, so no session is resumed. */
    public interface TlsContexts {
        io.grpc.netty.shaded.io.netty.handler.ssl.SslContext newContext() throws Exception;
    }

    /** A snapshot of the link. */
    public record Stats(String status, String session, int buffered, long dropped, long sent, int pending, int unacked) {}

    private final Config cfg;
    private final Logger log;
    private final SecureRandom random = new SecureRandom();
    private final ExecutorService workers;
    private final AtomicInteger inFlight = new AtomicInteger();
    private final AtomicLong refused = new AtomicLong();
    private final AtomicLong refusedUnsent = new AtomicLong();
    private final ScheduledExecutorService timers;

    private final Object mu = new Object();
    // Guarded by mu.
    private final ArrayDeque<Buffered> buf = new ArrayDeque<>();
    private final Map<String, Integer> perPrint = new HashMap<>();
    private final Map<String, Integer> perSource = new HashMap<>();
    private long dropped;
    private long sent;
    private String status = "disconnected";
    private String sessionId = "";
    private boolean acks;
    private long nextBatch = 1;
    private final TreeMap<Long, Kept> pending = new TreeMap<>();
    private Set<Long> resend = new HashSet<>();
    private final Map<Long, Integer> sends = new HashMap<>();
    private List<Long> held = List.of();
    private long heldFor;
    private boolean released;
    private boolean keepResults;
    private final List<Unacked> unacked = new ArrayList<>();
    private long windowStart = System.nanoTime();
    private int windowCount;

    private volatile boolean closed;
    private volatile Session current;
    private Thread runner;
    Supplier<Instant> now = Instant::now;

    record Buffered(byte[] enc, String fp, String src) {}

    static final class Kept {
        final byte[] enc;
        final int signals;
        final long dropped;
        boolean asked;

        Kept(byte[] enc, int signals, long dropped) {
            this.enc = enc;
            this.signals = signals;
            this.dropped = dropped;
            this.asked = true;
        }
    }

    static final class Unacked {
        final TreatmentResult res;
        final Instant at;
        String sentOn = "";

        Unacked(TreatmentResult res, Instant at) {
            this.res = res;
            this.at = at;
        }
    }

    public Link(Config cfg) {
        this.cfg = cfg;
        this.log = cfg.log != null ? cfg.log : System.getLogger("dev.heals");
        if (cfg.maxBuffer <= 0) {
            cfg.maxBuffer = 1000;
        }
        if (cfg.maxPending <= 0) {
            cfg.maxPending = 64;
        }
        // Zero, negative or unset durations take the defaults.
        cfg.flushEvery = positive(cfg.flushEvery, Duration.ofMillis(500));
        cfg.minBackoff = positive(cfg.minBackoff, Duration.ofMillis(500));
        cfg.maxBackoff = positive(cfg.maxBackoff, Duration.ofSeconds(30));
        cfg.sendTimeout = positive(cfg.sendTimeout, SEND_TIMEOUT);
        cfg.welcomeTimeout = positive(cfg.welcomeTimeout, WELCOME_TIMEOUT);
        cfg.maxSessionAge = positive(cfg.maxSessionAge, MAX_SESSION_AGE);
        this.timers = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "heals-link-timer");
            t.setDaemon(true);
            return t;
        });
        this.workers = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "heals-treatment");
            t.setDaemon(true);
            return t;
        });
    }

    private static Duration positive(Duration d, Duration dflt) {
        return d == null || d.isZero() || d.isNegative() ? dflt : d;
    }

    // ---- Public surface ---------------------------------------------------

    /** Starts connecting in the background; reconnects until {@link #close}. */
    public synchronized void start() {
        if (runner != null) {
            return;
        }
        runner = new Thread(this::run, "heals-link");
        runner.setDaemon(true);
        runner.start();
    }

    /** Stops the link: the session ends and nothing reconnects. */
    public void close() {
        closed = true;
        Session s = current;
        if (s != null) {
            s.end(null);
        }
        Thread t;
        synchronized (this) {
            t = runner;
        }
        if (t != null) {
            t.interrupt();
            try {
                t.join(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        workers.shutdownNow();
        timers.shutdownNow();
    }

    /** Buffers a signal; one over {@link #MAX_SIGNAL_BYTES} encoded is dropped and counted. */
    public void enqueue(Signal s) {
        byte[] enc = s.toByteArray();
        synchronized (mu) {
            if (enc.length > MAX_SIGNAL_BYTES) {
                dropped++;
                return;
            }
            Buffered b = new Buffered(enc, s.getFingerprint(), s.getType() + "\u001f" + s.getSource());
            buf.addLast(b);
            count(b);
            trim();
        }
    }

    /** Counts a signal dropped before it was enqueued. */
    public void drop() {
        synchronized (mu) {
            dropped++;
        }
    }

    public Stats stats() {
        synchronized (mu) {
            return new Stats(status, sessionId, buf.size(), dropped, sent, pending.size(), unacked.size());
        }
    }

    // ---- Buffer -------------------------------------------------------------

    private void trim() {
        while (buf.size() > cfg.maxBuffer) {
            evict();
            dropped++;
        }
    }

    /**
     * Drops the oldest signal of the fingerprint with the most signals
     * buffered, within the kind and source with the most, so a flood of one
     * signal pushes out its own repeats, not the other incidents waiting.
     */
    private void evict() {
        int most = 0;
        for (int n : perSource.values()) {
            most = Math.max(most, n);
        }
        String src = null;
        int top = 0;
        for (Buffered b : buf) {
            if (perSource.getOrDefault(b.src(), 0) == most && (src == null || b.src().equals(src))) {
                src = b.src();
                top = Math.max(top, perPrint.getOrDefault(b.fp(), 0));
            }
        }
        for (Iterator<Buffered> it = buf.iterator(); it.hasNext(); ) {
            Buffered b = it.next();
            if (b.src().equals(src) && perPrint.getOrDefault(b.fp(), 0) == top) {
                forget(b);
                it.remove();
                return;
            }
        }
    }

    private void count(Buffered b) {
        perPrint.merge(b.fp(), 1, Integer::sum);
        perSource.merge(b.src(), 1, Integer::sum);
    }

    private void forget(Buffered b) {
        perPrint.computeIfPresent(b.fp(), (k, v) -> v <= 1 ? null : v - 1);
        perSource.computeIfPresent(b.src(), (k, v) -> v <= 1 ? null : v - 1);
    }

    /** The next batch from the buffer: at most n signals and MAX_BATCH_BYTES as sent. */
    private SignalBatch.Builder take(int n) {
        synchronized (mu) {
            SignalBatch.Builder b = SignalBatch.newBuilder();
            int size = BATCH_FRAMING;
            while (!buf.isEmpty() && b.getSignalsCount() < n) {
                Buffered head = buf.peekFirst();
                int sz = head.enc().length;
                sz += 1 + CodedOutputStream.computeUInt32SizeNoTag(sz);
                if (b.getSignalsCount() > 0 && size + sz > MAX_BATCH_BYTES) {
                    break;
                }
                buf.pollFirst();
                forget(head);
                try {
                    b.addSignals(Signal.parseFrom(head.enc()));
                    size += sz;
                } catch (InvalidProtocolBufferException e) {
                    dropped++; // encoded here, so it can't happen
                }
            }
            b.setDropped(dropped);
            dropped = 0;
            return b;
        }
    }

    private void putBack(SignalBatch b) {
        synchronized (mu) {
            List<Signal> signals = b.getSignalsList();
            for (int i = signals.size() - 1; i >= 0; i--) {
                Signal s = signals.get(i);
                Buffered back = new Buffered(s.toByteArray(), s.getFingerprint(), s.getType() + "\u001f" + s.getSource());
                buf.addFirst(back);
                count(back);
            }
            dropped += b.getDropped();
            trim();
        }
    }

    // ---- Pending batches (1.2) ---------------------------------------------

    /** Gives the batch an id and keeps it until acknowledged, when the healer acknowledges. */
    private boolean keep(SignalBatch.Builder b) {
        List<String> gone = new ArrayList<>();
        try {
            synchronized (mu) {
                // A batch that only reports dropped signals is sent once, without an id.
                if (!acks || b.getSignalsCount() == 0) {
                    return false;
                }
                long id = nextBatch++;
                b.setBatchId(id);
                pending.put(id, new Kept(b.build().toByteArray(), b.getSignalsCount(), b.getDropped()));
                sends.put(id, 1);
                if (pending.size() > cfg.maxPending) {
                    gone.add(giveUp(pending.firstKey()));
                }
                return true;
            }
        } finally {
            gone.forEach(g -> log.log(Level.WARNING, g));
        }
    }

    /** Drops a pending batch and counts its signals as dropped. Callers hold mu. */
    private String giveUp(long id) {
        Kept k = pending.remove(id);
        resend.remove(id);
        Integer n = sends.remove(id);
        dropped += k.signals + k.dropped;
        if (id == heldFor) {
            release();
        }
        return "heals: no ack for batch " + id + "; " + k.signals + " signals dropped after " + n + " sends";
    }

    /** Queues the batches held behind heldFor to be sent. Callers hold mu. */
    private void release() {
        for (long id : held) {
            if (pending.containsKey(id)) {
                resend.add(id);
            }
        }
        held = List.of();
        heldFor = 0;
        released = true;
        Session s = current;
        if (s != null) {
            s.wake();
        }
    }

    /** Counts one more send of a pending batch; false (and given up) past MAX_BATCH_SENDS. Callers hold mu. */
    private boolean again(long id, List<String> gone) {
        if (sends.getOrDefault(id, 0) >= MAX_BATCH_SENDS) {
            gone.add(giveUp(id));
            return false;
        }
        sends.merge(id, 1, Integer::sum);
        pending.get(id).asked = true;
        return true;
    }

    /** Takes a BatchAck; true when it answers a send of a pending batch (not counted as the healer's). */
    private boolean ack(BatchAck a) {
        synchronized (mu) {
            Kept k = pending.get(a.getBatchId());
            if (k == null) {
                return false;
            }
            boolean answered = k.asked;
            k.asked = false;
            if (a.getRetry()) {
                resend.add(a.getBatchId());
                return answered;
            }
            pending.remove(a.getBatchId());
            resend.remove(a.getBatchId());
            sends.remove(a.getBatchId());
            if (a.getBatchId() == heldFor) {
                release();
            }
            return answered;
        }
    }

    // ---- Kept results (1.4) -------------------------------------------------

    private static boolean ran(TreatmentResult r) {
        return r.getOutcome() != Outcome.OUTCOME_REJECTED;
    }

    /** Keeps a result until its ResultAck, when the last healer welcomed acknowledges results. */
    private boolean keepResult(TreatmentResult r) {
        List<Unacked> gone;
        synchronized (mu) {
            if (!keepResults) {
                return false;
            }
            Instant t = now.get();
            gone = expireResults(t);
            unacked.add(new Unacked(r, t));
            while (unacked.size() > MAX_UNACKED_RESULTS) {
                int i = 0;
                for (int j = 0; j < unacked.size(); j++) {
                    if (!ran(unacked.get(j).res)) {
                        i = j;
                        break;
                    }
                }
                gone.add(unacked.remove(i));
            }
        }
        givenUpResults(gone);
        Session s = current;
        if (s != null) {
            s.wake();
        }
        return true;
    }

    /** The kept results older than MAX_UNACKED_RESULT_AGE, removed. Callers hold mu. */
    private List<Unacked> expireResults(Instant t) {
        List<Unacked> gone = new ArrayList<>();
        while (!unacked.isEmpty() && Duration.between(unacked.get(0).at, t).compareTo(MAX_UNACKED_RESULT_AGE) > 0) {
            gone.add(unacked.remove(0));
        }
        return gone;
    }

    private void givenUpResults(List<Unacked> gone) {
        List<TreatmentResult> unsent = new ArrayList<>();
        for (Unacked k : gone) {
            if (!ran(k.res)) {
                continue;
            }
            if (k.sentOn.isEmpty()) {
                log.log(Level.WARNING, "heals: treatment result not delivered: given up before it could be sent " + attrs(k.res));
                unsent.add(k.res);
            } else {
                log.log(Level.WARNING, "heals: treatment result may not have reached the healer: given up without an ack " + attrs(k.res));
            }
        }
        handOn(unsent);
    }

    private void handOn(List<TreatmentResult> results) {
        if (!results.isEmpty() && cfg.undelivered != null) {
            Thread t = new Thread(() -> cfg.undelivered.accept(results), "heals-undelivered");
            t.setDaemon(true);
            t.start();
        }
    }

    private void resultAck(ResultAck a) {
        synchronized (mu) {
            for (int i = 0; i < unacked.size(); i++) {
                TreatmentResult r = unacked.get(i).res;
                if (r.getTreatmentId().equals(a.getTreatmentId()) && r.getStepIndex() == a.getStepIndex()) {
                    unacked.remove(i);
                    return;
                }
            }
        }
    }

    private String attrs(TreatmentResult r) {
        return "patient=" + Text.log(cfg.patient) + " treatment=" + Text.log(r.getTreatmentId()) + " step=" + r.getStepIndex()
                + " outcome=" + r.getOutcome() + " undo_ref=" + Text.log(r.getUndoRef());
    }

    // ---- Version checks -------------------------------------------------------

    /** A healer that announces a version of this major acknowledges batches (1.2+). */
    static boolean acknowledges(String version) {
        String major = PROTOCOL_VERSION.substring(0, PROTOCOL_VERSION.indexOf('.'));
        return !version.isEmpty() && version.startsWith(major + ".");
    }

    /** Whether version is major.minor or later, compared as numbers. */
    static boolean atLeast(String version, int major, int minor) {
        String[] parts = version.split("\\.", -1);
        if (parts.length < 2) {
            return false;
        }
        try {
            int ma = Integer.parseInt(parts[0]);
            int mi = Integer.parseInt(parts[1]);
            return ma > major || (ma == major && mi >= minor);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /** Whether a Welcome's session id belongs to the connection whose Hello carried nonce. */
    public static boolean ownSession(String session, byte[] nonce) {
        return nonce.length == 16 && session.startsWith(HexFormat.of().formatHex(nonce) + ".");
    }

    /** The heartbeat interval a Welcome asks for, within 1 s and MAX_HEARTBEAT. */
    static Duration heartbeat(Welcome w) {
        long s = Integer.toUnsignedLong(w.getHeartbeatSeconds());
        return Duration.ofSeconds(Math.max(1, Math.min(s, MAX_HEARTBEAT.toSeconds())));
    }

    // ---- Plaintext -------------------------------------------------------------

    /** Host and port of addr ("host:port", "[v6]:port"). */
    public static InetSocketAddress split(String addr) {
        int colon = addr.lastIndexOf(':');
        if (colon <= 0 || colon == addr.length() - 1) {
            throw new IllegalArgumentException("healer address \"" + addr + "\" is not host:port");
        }
        String host = addr.substring(0, colon);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        } else if (host.contains(":")) {
            throw new IllegalArgumentException("healer address \"" + addr + "\": put an IPv6 address in brackets");
        }
        int port;
        try {
            port = Integer.parseInt(addr.substring(colon + 1));
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("healer address \"" + addr + "\": bad port");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("healer address \"" + addr + "\": bad port");
        }
        return InetSocketAddress.createUnresolved(host, port);
    }

    private static boolean isLiteral(String host) {
        return host.matches("[0-9.]+") || host.contains(":");
    }

    /**
     * The address to dial for a plaintext healer: a loopback IP as given, or
     * the loopback address a name resolves to (every address must be
     * loopback). Anything else needs TLS.
     */
    public static InetSocketAddress plaintextTarget(String addr, Resolver lookup) throws IOException {
        InetSocketAddress hp = split(addr);
        String host = hp.getHostString();
        if (isLiteral(host)) {
            InetAddress ip;
            try {
                ip = InetAddress.getByName(host); // a literal: no lookup
            } catch (UnknownHostException e) {
                throw new IOException("plaintext healer \"" + addr + "\": bad address");
            }
            if (!ip.isLoopbackAddress()) {
                throw new IOException("plaintext is allowed only to a loopback healer, not \"" + addr + "\": use TLS");
            }
            return new InetSocketAddress(ip, hp.getPort());
        }
        List<InetAddress> ips;
        try {
            ips = lookup != null ? lookup.lookup(host) : List.of(InetAddress.getAllByName(host));
        } catch (IOException e) {
            throw new IOException("plaintext is allowed only to a loopback healer: \"" + host + "\" doesn't resolve: use TLS");
        }
        if (ips.isEmpty()) {
            throw new IOException("plaintext is allowed only to a loopback healer: \"" + host + "\" doesn't resolve: use TLS");
        }
        for (InetAddress ip : ips) {
            if (!ip.isLoopbackAddress()) {
                throw new IOException("plaintext is allowed only to a loopback healer: \"" + host + "\" resolves to "
                        + ip.getHostAddress() + ": use TLS");
            }
        }
        return new InetSocketAddress(ips.get(0), hp.getPort());
    }

    // ---- Run loop ----------------------------------------------------------------

    private static final class Refused extends IOException {
        private static final long serialVersionUID = 1L;

        Refused(String m) {
            super(m);
        }
    }

    private static final class Flooded extends IOException {
        private static final long serialVersionUID = 1L;

        Flooded() {
            super("the healer sent too many messages");
        }
    }

    private static final class Aged extends IOException {
        private static final long serialVersionUID = 1L;

        Aged() {
            super("the session reached its maximum age");
        }
    }

    private void run() {
        Duration backoff = cfg.minBackoff;
        while (!closed) {
            Session s = new Session();
            Exception err = null;
            try {
                s.run();
            } catch (Exception e) {
                err = e;
            } finally {
                s.close();
                setStatus("disconnected", "");
            }
            if (closed) {
                return;
            }
            if (err instanceof Aged || s.overdue || (s.welcomedAt != 0 && System.nanoTime() - s.welcomedAt >= cfg.maxBackoff.toNanos())) {
                backoff = cfg.minBackoff;
            }
            // A flood ends the session from the reader (end), so the error the
            // loop sees wraps it: the session's own reason is read too.
            boolean flooded = err instanceof Flooded || s.ended instanceof Flooded;
            Duration wait = (err instanceof Refused || flooded) ? cfg.maxBackoff : backoff;
            log.log(Level.DEBUG, "heals: healer link down; retry in " + wait.toMillis() + " ms: " + (err == null ? "" : Text.error(err)));
            try {
                long jitter = ThreadLocalRandom.current().nextLong(wait.toNanos() / 4 + 1);
                TimeUnit.NANOSECONDS.sleep(wait.toNanos() + jitter);
            } catch (InterruptedException e) {
                if (closed) {
                    return;
                }
            }
            backoff = backoff.multipliedBy(2);
            if (backoff.compareTo(cfg.maxBackoff) > 0) {
                backoff = cfg.maxBackoff;
            }
        }
    }

    private void setStatus(String st, String session) {
        synchronized (mu) {
            status = st;
            sessionId = session;
        }
    }

    /** Counts one message from the healer in the link's current minute: false once there are too many. */
    private boolean counted() {
        synchronized (mu) {
            long t = System.nanoTime();
            if (t - windowStart >= TimeUnit.MINUTES.toNanos(1)) {
                windowStart = t;
                windowCount = 0;
            }
            return ++windowCount <= MAX_HEALER_MESSAGES_PER_MINUTE;
        }
    }

    private static final Object WAKE = new Object();

    /** A treatment result waiting to be sent; done frees what it holds (its in-flight slot). */
    record Queued(TreatmentResult res, Runnable done) {}

    /**
     * One session's treatment results until its main loop sends them. Once
     * closed (the session ended) it takes nothing more to send: what is left,
     * and the results of the session's steps still running, are handed on
     * together by the last of those steps to finish (or by the session's end
     * when none runs), so they can be rolled back newest first.
     */
    static final class Outbox {
        private final List<Queued> items = new ArrayList<>();
        private boolean closed;
        private int refused; // busy refusals among items
        private int running; // steps dispatched on this session that have not finished

        synchronized void start() {
            running++;
        }

        /** Queues the result of a step begun with start; once closed, the last step to finish gets what is left. */
        synchronized List<Queued> finish(Queued it) {
            running--;
            items.add(it);
            return leftover();
        }

        /** Ends a step begun with start whose result went elsewhere (kept, or none); like finish otherwise. */
        synchronized List<Queued> end() {
            running--;
            return leftover();
        }

        private List<Queued> leftover() {
            if (!closed || running > 0) {
                return List.of();
            }
            return take();
        }

        /** No step of the session is running and no result waits to be sent. */
        synchronized boolean idle() {
            return running == 0 && items.isEmpty();
        }

        /** Queues a busy refusal unless MAX_REFUSALS_QUEUED already wait (or the session ended). */
        synchronized boolean refusal(TreatmentResult r) {
            if (closed || refused >= MAX_REFUSALS_QUEUED) {
                return false;
            }
            refused++;
            items.add(new Queued(r, () -> {}));
            return true;
        }

        synchronized List<Queued> take() {
            List<Queued> out = new ArrayList<>(items);
            items.clear();
            refused = 0;
            return out;
        }

        /** Returns items taken but not sent to the front, for close to hand on. */
        synchronized void putBack(List<Queued> back) {
            items.addAll(0, back);
        }

        synchronized List<Queued> close() {
            closed = true;
            return leftover();
        }
    }

    /** How many sent results a session keeps until they are confirmed; past it the oldest is forgotten. */
    static final int MAX_UNCONFIRMED = 64;

    /**
     * The results a session sent (before protocol 1.4, which acknowledges
     * them). A send returns once the message is queued, not received; but the
     * healer reads the stream in order and answers every heartbeat, so its
     * k-th answer means it has read the k-th heartbeat and every result sent
     * before it. Those not confirmed so when the session ends are logged as
     * possibly undelivered (not rolled back: the healer may have them).
     */
    static final class Unconfirmed {
        long beats; // heartbeats sent
        final AtomicLong heard = new AtomicLong(); // heartbeats answered
        private final ArrayDeque<Sent> results = new ArrayDeque<>();

        record Sent(TreatmentResult res, long beat) {}

        synchronized void sent(TreatmentResult r) {
            prune();
            if (results.size() >= MAX_UNCONFIRMED) {
                results.pollFirst();
            }
            results.addLast(new Sent(r, beats + 1));
        }

        synchronized boolean settled() {
            prune();
            return results.isEmpty();
        }

        synchronized List<TreatmentResult> left() {
            prune();
            return results.stream().map(Sent::res).toList();
        }

        private void prune() {
            long h = heard.get();
            while (!results.isEmpty() && results.peekFirst().beat() <= h) {
                results.pollFirst();
            }
        }
    }

    /**
     * Results that never went out: each logged when its step ran, then handed
     * to the undelivered callback together; their slots are freed after that.
     */
    private void undelivered(List<Queued> items) {
        try {
            List<TreatmentResult> gone = new ArrayList<>();
            for (Queued it : items) {
                if (ran(it.res())) {
                    log.log(Level.WARNING, "heals: treatment result not delivered: its session ended " + attrs(it.res()));
                    gone.add(it.res());
                }
            }
            if (!gone.isEmpty() && cfg.undelivered != null) {
                cfg.undelivered.accept(gone);
            }
        } finally {
            items.forEach(it -> it.done().run());
        }
    }

    /** A step refused because MAX_TREATMENTS are in flight: labelled from its payload, nothing else read. */
    static TreatmentResult busy(SignedEnvelope env, String session) {
        Label.Of l = Label.read(env.getPayload().toByteArray());
        return TreatmentResult.newBuilder()
                .setTreatmentId(l.treatmentId()).setStepIndex(l.stepIndex())
                .setOutcome(Outcome.OUTCOME_REJECTED).setRejectReason(RejectReason.REJECT_REASON_RATE_LIMITED)
                .setSessionId(session).build();
    }

    /** Treatment steps in flight: running, or holding their slot until their result is sent or handed on. */
    int inFlight() {
        return inFlight.get();
    }

    /** Busy refusals dropped because MAX_REFUSALS_QUEUED already waited (the healer times the step out). */
    long refusedUnsent() {
        return refusedUnsent.get();
    }

    /** One connection: its stream, its events, its results and its timers. */
    private final class Session implements ClientResponseObserver<ProbeMessage, HealerMessage> {
        final LinkedBlockingQueue<Object> events = new LinkedBlockingQueue<>();
        final Object ready = new Object();
        final Outbox outbox = new Outbox();
        final Unconfirmed conf = new Unconfirmed();
        volatile ClientCallStreamObserver<ProbeMessage> req;
        volatile boolean live = true;
        volatile Throwable ended;
        volatile long heard = System.nanoTime();
        /** Set when the session ran a tenth past its maximum age and was cut, whatever it was doing. */
        volatile boolean overdue;
        volatile ScheduledFuture<?> hard;
        long welcomedAt;
        String id = "";
        ManagedChannel channel;
        long hb;
        long nextBeat;

        void wake() {
            events.offer(WAKE);
        }

        void end(Throwable why) {
            if (ended == null) {
                ended = why != null ? why : new IOException("closed");
            }
            live = false;
            ClientCallStreamObserver<ProbeMessage> r = req;
            if (r != null) {
                try {
                    r.cancel("heals: session ended", null);
                } catch (RuntimeException e) {
                    // already done
                }
            }
            synchronized (ready) {
                ready.notifyAll();
            }
            events.offer(WAKE);
        }

        @Override
        public void beforeStart(ClientCallStreamObserver<ProbeMessage> r) {
            req = r;
            r.setOnReadyHandler(() -> {
                synchronized (ready) {
                    ready.notifyAll();
                }
            });
        }

        @Override
        public void onNext(HealerMessage m) {
            if (m.hasBatchAck() && ack(m.getBatchAck())) {
                // answers the probe's own send: not counted
            } else if (!counted()) {
                log.log(Level.WARNING, "heals: the healer sent too many messages; ending the session (max "
                        + MAX_HEALER_MESSAGES_PER_MINUTE + " a minute)");
                end(new Flooded());
                return;
            }
            heard = System.nanoTime();
            events.offer(m);
        }

        @Override
        public void onError(Throwable t) {
            end(t);
        }

        @Override
        public void onCompleted() {
            end(new IOException("the healer ended the stream"));
        }

        /** Sends m once the stream can take it, within the send timeout; a stalled send ends the session. */
        void send(ProbeMessage m, long timeoutNanos) throws IOException {
            long deadline = System.nanoTime() + timeoutNanos;
            synchronized (ready) {
                while (ended == null && !req.isReady()) {
                    long left = deadline - System.nanoTime();
                    if (left <= 0) {
                        end(new IOException("send to healer timed out"));
                        break;
                    }
                    try {
                        TimeUnit.NANOSECONDS.timedWait(ready, left);
                    } catch (InterruptedException e) {
                        end(new IOException("interrupted"));
                    }
                }
            }
            if (ended != null) {
                throw new IOException("session ended: " + Text.error(ended), ended);
            }
            req.onNext(m);
        }

        void send(ProbeMessage m) throws IOException {
            send(m, cfg.sendTimeout.toNanos());
        }

        /**
         * The session is over: it takes nothing more, steps still waiting
         * for the executor are refused (live is false), and what is left is
         * handed on in one call once none of its steps runs; results sent but
         * not confirmed are logged.
         */
        void close() {
            end(null);
            if (current == this) {
                current = null;
            }
            ScheduledFuture<?> h = hard;
            if (h != null) {
                h.cancel(false);
            }
            List<Queued> left = outbox.close();
            if (!left.isEmpty()) {
                // They may roll back: the link doesn't wait.
                Thread t = new Thread(() -> undelivered(left), "heals-undelivered");
                t.setDaemon(true);
                t.start();
            }
            for (TreatmentResult r : conf.left()) {
                log.log(Level.WARNING, "heals: treatment result may not have reached the healer: its session ended before "
                        + "the healer answered a later heartbeat " + attrs(r));
            }
            if (channel != null) {
                channel.shutdownNow();
            }
        }

        /**
         * Runs a treatment step when a slot is free, else answers it REJECTED
         * (rate_limited) at once. A step holds its slot until its result is
         * sent, kept (1.4) or handed on as undelivered, so results waiting to
         * go out are bounded by MAX_TREATMENTS.
         */
        void dispatch(SignedEnvelope env) {
            String session = id;
            if (inFlight.incrementAndGet() > MAX_TREATMENTS) {
                inFlight.decrementAndGet();
                // Refused inline: no thread per refusal, and never a wait.
                long n = refused.incrementAndGet();
                if (n == 1 || n % 100 == 0) {
                    log.log(Level.WARNING, "heals: treatment refused: too many in flight patient=" + Text.log(cfg.patient)
                            + " max=" + MAX_TREATMENTS + " refused=" + n);
                }
                TreatmentResult r = busy(env, session);
                if (keepResult(r)) {
                    return;
                }
                if (outbox.refusal(r)) {
                    wake();
                } else {
                    refusedUnsent.incrementAndGet();
                }
                return;
            }
            outbox.start();
            Runnable free = inFlight::decrementAndGet;
            try {
                workers.execute(() -> {
                    TreatmentResult res = null;
                    try {
                        res = cfg.treat != null
                                ? cfg.treat.handle(() -> live, cfg.patient, session, env)
                                : TreatmentResult.newBuilder().setOutcome(Outcome.OUTCOME_REJECTED)
                                        .setRejectReason(RejectReason.REJECT_REASON_UNKNOWN_REMEDY).build();
                    } catch (RuntimeException e) {
                        log.log(Level.WARNING, "heals: treatment step failed in the executor: " + Text.error(e));
                    }
                    List<Queued> left;
                    if (res == null) {
                        free.run();
                        left = outbox.end();
                    } else {
                        res = res.toBuilder().setSessionId(session).build();
                        if (keepResult(res)) {
                            free.run();
                            left = outbox.end();
                        } else {
                            left = outbox.finish(new Queued(res, free));
                            wake();
                        }
                    }
                    if (!left.isEmpty()) {
                        undelivered(left);
                    }
                });
            } catch (java.util.concurrent.RejectedExecutionException e) {
                free.run(); // the link is closing
                List<Queued> left = outbox.end();
                if (!left.isEmpty()) {
                    undelivered(left);
                }
            }
        }

        void run() throws Exception {
            setStatus("connecting", "");
            current = this;
            if (closed) {
                return;
            }
            NettyChannelBuilder b;
            if (cfg.tls == null) {
                b = NettyChannelBuilder.forAddress(plaintextTarget(cfg.addr, cfg.lookup)).usePlaintext();
            } else {
                InetSocketAddress hp = split(cfg.addr);
                b = NettyChannelBuilder.forAddress(hp.getHostString(), hp.getPort())
                        .sslContext(cfg.tls.newContext())
                        .negotiationType(NegotiationType.TLS);
            }
            channel = b.maxInboundMessageSize(MAX_RECV_BYTES)
                    .maxInboundMetadataSize(MAX_HEADER_LIST_BYTES)
                    .disableServiceConfigLookUp()
                    .disableRetry()
                    .withOption(ChannelOption.CONNECT_TIMEOUT_MILLIS, (int) CONNECT_TIMEOUT.toMillis())
                    .userAgent("heals-" + cfg.probeKind + "/" + cfg.probeVersion)
                    .build();
            ProbeLinkGrpc.newStub(channel).connect(this);

            long welcomeDeadline = System.nanoTime() + cfg.welcomeTimeout.toNanos();
            byte[] nonce = new byte[16];
            random.nextBytes(nonce);
            Hello hello = Hello.newBuilder()
                    .setPatient(cfg.patient).setProbeKind(cfg.probeKind).setProbeVersion(cfg.probeVersion)
                    .setProtocolVersion(PROTOCOL_VERSION).addAllRemedies(cfg.remedies)
                    .setProbeNonce(com.google.protobuf.ByteString.copyFrom(nonce)).build();
            send(ProbeMessage.newBuilder().setHello(hello).build(), Math.max(1, welcomeDeadline - System.nanoTime()));

            HealerMessage first = null;
            while (first == null) {
                long left = welcomeDeadline - System.nanoTime();
                if (left <= 0) {
                    throw new IOException("no Welcome within " + cfg.welcomeTimeout.toSeconds() + " s");
                }
                Object ev = events.poll(left, TimeUnit.NANOSECONDS);
                if (ended != null) {
                    throw new IOException(Text.error(ended), ended);
                }
                if (ev instanceof HealerMessage m) {
                    first = m;
                }
            }
            if (first.hasRefusal()) {
                log.log(Level.WARNING, "heals: healer refused this probe: patient=" + Text.log(cfg.patient) + " reason="
                        + Text.log(first.getRefusal().getReason()) + " detail=" + Text.log(first.getRefusal().getDetail()));
                throw new Refused(first.getRefusal().getReason());
            }
            if (!first.hasWelcome()) {
                throw new IOException("expected Welcome, got " + first.getBodyCase());
            }
            Welcome w = first.getWelcome();
            if (!ownSession(w.getSessionId(), nonce)) {
                throw new IOException("welcome session " + Text.log(w.getSessionId()) + " is not for this connection");
            }
            id = w.getSessionId();
            welcomedAt = System.nanoTime();
            heard = welcomedAt;
            setStatus("ready", id);
            // A tenth past its maximum age the session ends, in flight or not
            // and whatever it is doing: a send the peer drags out (a resend, a
            // long flush) ends too, not only the loop below between them.
            long maxAge = cfg.maxSessionAge.toNanos();
            hard = timers.schedule(() -> {
                overdue = true;
                end(new Aged());
            }, maxAge + maxAge / 10, TimeUnit.NANOSECONDS);
            List<Unacked> givenUp = new ArrayList<>();
            synchronized (mu) {
                acks = acknowledges(w.getProtocolVersion());
                keepResults = atLeast(w.getProtocolVersion(), 1, 4);
                if (!keepResults) {
                    givenUp.addAll(unacked);
                    unacked.clear();
                }
            }
            givenUpResults(givenUp);

            int maxBatch = w.getMaxBatchSize() > 0 ? Math.min(w.getMaxBatchSize(), 10_000) : 500;
            hb = heartbeat(w).toNanos();
            nextBeat = System.nanoTime() + hb;

            // Results kept from earlier sessions first, then the pending batches.
            sendUnacked();
            resendPending();

            long flushEvery = cfg.flushEvery.toNanos();
            long nextFlush = System.nanoTime() + flushEvery;
            long agedAt = welcomedAt + maxAge - ThreadLocalRandom.current().nextLong(maxAge / 10 + 1);
            boolean aged = false;

            while (true) {
                // Results first, whatever else is due.
                sendOutbox();
                sendUnacked();
                long t = System.nanoTime();
                aged = aged || t - agedAt >= 0;
                // Past its maximum age the session ends as soon as nothing of it
                // is in flight: no step running or result queued, none unconfirmed.
                if (aged && outbox.idle() && conf.settled()) {
                    req.onCompleted();
                    throw new Aged();
                }
                long until = Math.min(nextFlush, nextBeat);
                if (!aged) {
                    until = Math.min(until, agedAt);
                }
                Object ev = events.poll(Math.max(0, until - t), TimeUnit.NANOSECONDS);
                if (closed) {
                    req.onCompleted();
                    return;
                }
                if (ended != null) {
                    throw new IOException(Text.error(ended), ended);
                }
                handle(ev);
                drain();
                if (beatDue()) {
                    beat();
                    resendRetries();
                }
                boolean rel;
                synchronized (mu) {
                    rel = released;
                    released = false;
                }
                if (rel) {
                    resendRetries();
                }
                if (System.nanoTime() - nextFlush >= 0) {
                    nextFlush = System.nanoTime() + flushEvery;
                    flush(maxBatch);
                }
            }
        }

        boolean beatDue() {
            return System.nanoTime() - nextBeat >= 0;
        }

        /** A heartbeat, unless nothing came from the healer for IDLE_HEARTBEATS intervals: then the session ends. */
        void beat() throws IOException {
            long t = System.nanoTime();
            nextBeat = t + hb;
            if (t - heard > IDLE_HEARTBEATS * hb) {
                throw new IOException("nothing from the healer for " + TimeUnit.NANOSECONDS.toSeconds(t - heard) + " s");
            }
            send(ProbeMessage.newBuilder().setHeartbeat(Heartbeat.newBuilder().setAt(timestamp(now.get()))).build());
            conf.beats++;
        }

        /**
         * Between the batches of a flush or a resend: the healer's messages
         * that came meanwhile, the queued results, and a heartbeat when one is
         * due, so none of them waits for a long run of batches.
         */
        void between() throws IOException {
            drain();
            sendOutbox();
            sendUnacked();
            if (beatDue()) {
                beat();
            }
        }

        void drain() {
            for (Object ev; (ev = events.poll()) != null; ) {
                handle(ev);
            }
        }

        void handle(Object ev) {
            if (!(ev instanceof HealerMessage m)) {
                return;
            }
            switch (m.getBodyCase()) {
                case RESULT_ACK -> resultAck(m.getResultAck());
                case HEARTBEAT -> conf.heard.incrementAndGet();
                case TREATMENT -> dispatch(m.getTreatment().getEnvelope());
                default -> {} // acks (taken as they came), and what a newer healer adds
            }
        }

        /**
         * Sends every queued treatment result. One whose send fails may or
         * may not have reached the healer: it is logged, not handed on. The
         * ones taken with it go back to the outbox, ahead of any queued since,
         * for the session's end to hand on together.
         */
        void sendOutbox() throws IOException {
            List<Queued> items = outbox.take();
            for (int i = 0; i < items.size(); i++) {
                Queued it = items.get(i);
                IOException err = null;
                try {
                    send(ProbeMessage.newBuilder().setTreatmentResult(it.res()).build());
                } catch (IOException e) {
                    err = e;
                }
                it.done().run();
                if (err != null) {
                    if (ran(it.res())) {
                        log.log(Level.WARNING, "heals: treatment result may not have reached the healer " + attrs(it.res()));
                    }
                    outbox.putBack(items.subList(i + 1, items.size()));
                    throw err;
                }
                if (ran(it.res())) {
                    conf.sent(it.res());
                }
            }
        }

        /** Sends, oldest first, every kept result not yet sent on this session, unchanged. */
        void sendUnacked() throws IOException {
            List<Unacked> due = new ArrayList<>();
            List<Unacked> gone;
            synchronized (mu) {
                gone = expireResults(now.get());
                for (Unacked k : unacked) {
                    if (!k.sentOn.equals(id)) {
                        due.add(k);
                    }
                }
            }
            givenUpResults(gone);
            for (Unacked k : due) {
                send(ProbeMessage.newBuilder().setTreatmentResult(k.res).build());
                synchronized (mu) {
                    k.sentOn = id;
                }
            }
        }

        /**
         * After Welcome: a healer that no longer acknowledges gets every
         * pending batch once, without ids; one that does gets only the oldest
         * now, and those behind it once it is acknowledged.
         */
        void resendPending() throws IOException {
            List<byte[]> batches = new ArrayList<>();
            List<String> gone = new ArrayList<>();
            boolean noIds;
            synchronized (mu) {
                resend = new HashSet<>();
                held = List.of();
                heldFor = 0;
                noIds = !acks;
                List<Long> ids = new ArrayList<>(pending.keySet());
                if (noIds) {
                    for (long pid : ids) {
                        batches.add(pending.get(pid).enc);
                    }
                    pending.clear();
                    sends.clear();
                } else {
                    for (int i = 0; i < ids.size(); i++) {
                        if (again(ids.get(i), gone)) {
                            batches.add(pending.get(ids.get(i)).enc);
                            held = new ArrayList<>(ids.subList(i + 1, ids.size()));
                            heldFor = ids.get(i);
                            break;
                        }
                    }
                }
                released = false;
            }
            gone.forEach(g -> log.log(Level.WARNING, g));
            sendBatches(batches, noIds);
        }

        /** Sends the batches due again: a retry ack's, or those released behind the oldest. */
        void resendRetries() throws IOException {
            List<byte[]> batches = new ArrayList<>();
            List<String> gone = new ArrayList<>();
            synchronized (mu) {
                List<Long> due = new ArrayList<>();
                for (long pid : pending.keySet()) {
                    if (resend.contains(pid)) {
                        due.add(pid);
                    }
                }
                resend = new HashSet<>();
                for (long pid : due) {
                    if (again(pid, gone)) {
                        batches.add(pending.get(pid).enc);
                    }
                }
            }
            gone.forEach(g -> log.log(Level.WARNING, g));
            sendBatches(batches, false);
        }

        /** Sends pending batches, each decoded only as it goes out; between two, what between sends. */
        void sendBatches(List<byte[]> batches, boolean noIds) throws IOException {
            for (int i = 0; i < batches.size(); i++) {
                if (i > 0) {
                    between();
                }
                SignalBatch b = SignalBatch.parseFrom(batches.get(i));
                if (noIds) {
                    b = b.toBuilder().setBatchId(0).build();
                }
                send(ProbeMessage.newBuilder().setSignals(b).build());
            }
        }

        /**
         * Sends what is buffered, in batches: at most the signals buffered when
         * it started, and between batches what between sends. While maxPending
         * batches wait for an ack it sends none.
         */
        void flush(int maxBatch) throws IOException {
            int left;
            synchronized (mu) {
                left = buf.size();
            }
            while (true) {
                synchronized (mu) {
                    if (acks && pending.size() >= cfg.maxPending) {
                        return;
                    }
                }
                SignalBatch.Builder sb = take(Math.min(maxBatch, Math.max(left, 0)));
                if (sb.getSignalsCount() == 0 && sb.getDropped() == 0) {
                    return;
                }
                boolean kept = keep(sb);
                SignalBatch batch = sb.build();
                try {
                    send(ProbeMessage.newBuilder().setSignals(batch).build());
                } catch (IOException e) {
                    if (!kept) {
                        putBack(batch);
                    }
                    throw e;
                }
                synchronized (mu) {
                    sent += batch.getSignalsCount();
                }
                left -= batch.getSignalsCount();
                if (left <= 0) {
                    return;
                }
                between();
            }
        }
    }

    static Timestamp timestamp(Instant t) {
        return Timestamp.newBuilder().setSeconds(t.getEpochSecond()).setNanos(t.getNano()).build();
    }
}
