package dev.heals.internal;

import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Timestamp;
import dev.heals.internal.v1.RejectReason;
import dev.heals.internal.v1.SignedEnvelope;
import dev.heals.internal.v1.TreatmentStep;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.DSADigestSigner;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.signers.StandardDSAEncoding;

/**
 * The checks a probe runs on a signed treatment step before running anything,
 * in the order docs/14-protocol.md fixes. The first failure wins and nothing
 * runs. It mirrors HealProtocol.Admission in Elixir and the Go SDK's
 * internal/admission; all pass the shared vectors in protocol/conformance.
 *
 * <pre>
 * bad_signature → patient_mismatch → expired → replay → unknown_remedy →
 * kill_switch → rate_limited → invalid_params
 * </pre>
 */
public final class Admission {
    private Admission() {}

    /** Why a step was refused, in the order the reasons are checked. */
    public enum Reason {
        BAD_SIGNATURE("bad_signature", RejectReason.REJECT_REASON_BAD_SIGNATURE),
        PATIENT_MISMATCH("patient_mismatch", RejectReason.REJECT_REASON_PATIENT_MISMATCH),
        EXPIRED("expired", RejectReason.REJECT_REASON_EXPIRED),
        REPLAY("replay", RejectReason.REJECT_REASON_REPLAY),
        UNKNOWN_REMEDY("unknown_remedy", RejectReason.REJECT_REASON_UNKNOWN_REMEDY),
        KILL_SWITCH("kill_switch", RejectReason.REJECT_REASON_KILL_SWITCH),
        RATE_LIMITED("rate_limited", RejectReason.REJECT_REASON_RATE_LIMITED),
        INVALID_PARAMS("invalid_params", RejectReason.REJECT_REASON_INVALID_PARAMS);

        private final String wire;
        private final RejectReason proto;

        Reason(String wire, RejectReason proto) {
            this.wire = wire;
            this.proto = proto;
        }

        /** The name the conformance vectors use. */
        public String wireName() {
            return wire;
        }

        /** The protocol enum. */
        public RejectReason proto() {
            return proto;
        }

        /**
         * Whether a step refused for this reason uses up its nonce: every
         * refusal past the signature, patient, expiry and session checks. A
         * step refused for a passing reason (the kill switch, a rate limit, its
         * params) can't be sent again and run later in the session.
         */
        public boolean spendsNonce() {
            return switch (this) {
                case UNKNOWN_REMEDY, KILL_SWITCH, RATE_LIMITED, INVALID_PARAMS -> true;
                default -> false;
            };
        }
    }

    /** Algorithm names on the wire. */
    public static final String MLDSA87 = "ml-dsa-87";
    public static final String ECDSA_P384 = "ecdsa-p384-sha384";
    public static final String ED25519 = "ed25519";

    /** CNSA-approved only: Ed25519 must be allowed explicitly. */
    public static final List<String> DEFAULT_ALLOWED = List.of(MLDSA87, ECDSA_P384);

    /**
     * How far clocks may disagree: a step is still accepted this long after
     * expires_at, and may be issued this far in the future.
     */
    public static final Duration SKEW = Duration.ofSeconds(30);

    /**
     * The longest a step may be valid, from issued_at to expires_at. With
     * storeStartedAt it keeps every admissible step inside the life of the
     * probe's in-memory nonce store, so a restart can't readmit a step that
     * already ran.
     */
    public static final Duration MAX_LIFETIME = Duration.ofSeconds(300);

    /** A pinned healer key: its algorithm and raw public key. */
    public record Key(String algorithm, byte[] publicKey) {}

    /**
     * The probe's own state, passed in so the checks stay pure.
     *
     * @param allowedAlgorithms null means {@link #DEFAULT_ALLOWED}
     * @param storeStartedAt when the nonce store was created; a step issued
     *     before it is expired (no skew). Null sets no bound.
     * @param sessionId the probe's current session; a step for another, or
     *     for none, is a replay. Empty admits nothing.
     * @param forgottenUntil the latest expires_at of a step whose nonce was
     *     forgotten; a step expiring at or before it is a replay. Null sets
     *     no bound.
     */
    public record Context(
            Map<String, Key> keys,
            List<String> allowedAlgorithms,
            String patient,
            Instant now,
            Instant storeStartedAt,
            String sessionId,
            Instant forgottenUntil,
            Predicate<byte[]> seenNonce,
            Predicate<String> registered,
            boolean killSwitch,
            Predicate<TreatmentStep> withinLimits,
            Predicate<TreatmentStep> validParams) {}

    /** The outcome: the decoded step (null when the signature failed) and the reason (null when admitted). */
    public record Decision(TreatmentStep step, Reason reason) {
        public boolean admitted() {
            return reason == null;
        }

        /** Whether this decision uses up the step's nonce. */
        public boolean spendsNonce() {
            return step != null && (reason == null || reason.spendsNonce());
        }
    }

    /** Runs every check in order. */
    public static Decision admit(SignedEnvelope env, Context ctx) {
        TreatmentStep step = verify(env, ctx.keys(), ctx.allowedAlgorithms());
        if (step == null) {
            return new Decision(null, Reason.BAD_SIGNATURE);
        }
        if (!step.getPatient().equals(ctx.patient())) {
            return new Decision(step, Reason.PATIENT_MISMATCH);
        }
        if (!fresh(step, ctx.now(), ctx.storeStartedAt())) {
            return new Decision(step, Reason.EXPIRED);
        }
        if (ctx.sessionId() == null || ctx.sessionId().isEmpty() || !step.getSessionId().equals(ctx.sessionId())) {
            return new Decision(step, Reason.REPLAY);
        }
        if (ctx.seenNonce().test(step.getNonce().toByteArray())
                || (ctx.forgottenUntil() != null && !toInstant(step.getExpiresAt()).isAfter(ctx.forgottenUntil()))) {
            return new Decision(step, Reason.REPLAY);
        }
        if (!ctx.registered().test(step.getRemedy())) {
            return new Decision(step, Reason.UNKNOWN_REMEDY);
        }
        if (ctx.killSwitch()) {
            return new Decision(step, Reason.KILL_SWITCH);
        }
        if (!ctx.withinLimits().test(step)) {
            return new Decision(step, Reason.RATE_LIMITED);
        }
        if (!ctx.validParams().test(step)) {
            return new Decision(step, Reason.INVALID_PARAMS);
        }
        return new Decision(step, null);
    }

    /**
     * Checks the envelope against the pinned keys: the envelope must name the
     * same algorithm as the key it claims, that algorithm must be allowed, and
     * the signature must verify over the payload. Returns the decoded step, or
     * null.
     */
    public static TreatmentStep verify(SignedEnvelope env, Map<String, Key> keys, List<String> allowed) {
        if (allowed == null) {
            allowed = DEFAULT_ALLOWED;
        }
        Key key = keys.get(env.getKeyId());
        if (key == null || !env.getAlgorithm().equals(key.algorithm()) || !allowed.contains(key.algorithm())) {
            return null;
        }
        byte[] payload = env.getPayload().toByteArray();
        if (!signatureValid(key, payload, env.getSignature().toByteArray())) {
            return null;
        }
        try {
            return TreatmentStep.parseFrom(payload);
        } catch (InvalidProtocolBufferException e) {
            return null;
        }
    }

    /** Whether sig is a valid signature over payload by key, with the key's algorithm. */
    public static boolean signatureValid(Key key, byte[] payload, byte[] sig) {
        try {
            return switch (key.algorithm()) {
                case MLDSA87 -> {
                    if (key.publicKey().length != 2592) {
                        yield false;
                    }
                    MLDSASigner s = new MLDSASigner();
                    s.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_87, key.publicKey()));
                    s.update(payload, 0, payload.length);
                    yield s.verifySignature(sig);
                }
                case ECDSA_P384 -> {
                    // An uncompressed point only, as Go's ParseUncompressedPublicKey.
                    byte[] pub = key.publicKey();
                    if (pub.length != 97 || pub[0] != 0x04) {
                        yield false;
                    }
                    X9ECParameters p = ECNamedCurveTable.getByName("secp384r1");
                    ECDomainParameters dom = new ECDomainParameters(p.getCurve(), p.getG(), p.getN(), p.getH());
                    ECPublicKeyParameters pk = new ECPublicKeyParameters(p.getCurve().decodePoint(pub), dom);
                    // DER signatures only; StandardDSAEncoding refuses a non-canonical encoding.
                    DSADigestSigner s = new DSADigestSigner(new ECDSASigner(), new SHA384Digest(), StandardDSAEncoding.INSTANCE);
                    s.init(false, pk);
                    s.update(payload, 0, payload.length);
                    yield s.verifySignature(sig);
                }
                case ED25519 -> {
                    if (key.publicKey().length != Ed25519PublicKeyParameters.KEY_SIZE) {
                        yield false;
                    }
                    Ed25519Signer s = new Ed25519Signer();
                    s.init(false, new Ed25519PublicKeyParameters(key.publicKey(), 0));
                    s.update(payload, 0, payload.length);
                    yield s.verifySignature(sig);
                }
                default -> false;
            };
        } catch (RuntimeException e) {
            // A malformed key or signature (a point off the curve, say) is a bad signature.
            return false;
        }
    }

    static boolean fresh(TreatmentStep step, Instant now, Instant storeStarted) {
        if (!step.hasExpiresAt() || !step.hasIssuedAt()) {
            return false;
        }
        Instant issued = toInstant(step.getIssuedAt());
        Instant expires = toInstant(step.getExpiresAt());
        // The skew is taken off now, never added to expires_at: a signed step
        // expiring at the end of time can't overflow the check, only fail it.
        return !now.minus(SKEW).isAfter(expires)
                && !issued.isAfter(now.plus(SKEW))
                && Duration.between(issued, expires).compareTo(MAX_LIFETIME) <= 0
                && (storeStarted == null || !issued.isBefore(storeStarted));
    }

    /** A protobuf Timestamp as an Instant, clamped to what an Instant holds. */
    public static Instant toInstant(Timestamp t) {
        try {
            return Instant.ofEpochSecond(t.getSeconds(), t.getNanos());
        } catch (java.time.DateTimeException | ArithmeticException e) {
            return t.getSeconds() < 0 ? Instant.MIN : Instant.MAX;
        }
    }
}
