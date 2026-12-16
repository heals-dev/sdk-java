package dev.heals.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.heals.internal.v1.SignedEnvelope;
import dev.heals.internal.v1.TreatmentStep;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * The shared conformance vectors (protocol/conformance/vectors.json in
 * heals-dev/app): Java must compute the same fingerprints, accept exactly the
 * signatures the Elixir healer produced (ML-DSA-87, ECDSA P-384, Ed25519),
 * and reach the same admission decision, nonce spending included, as
 * HealProtocol.Admission and the Go SDK for every case.
 */
class ConformanceTest {
    @SuppressWarnings("unchecked")
    static Map<String, Object> vectors() throws IOException {
        try (InputStream in = ConformanceTest.class.getResourceAsStream("/vectors.json")) {
            assertNotNull(in, "vectors.json on the test classpath");
            return (Map<String, Object>) Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        }
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> list(Map<String, Object> v, String key) {
        return (List<Map<String, Object>>) v.get(key);
    }

    static Map<String, Admission.Key> keys(Map<String, Object> v) {
        Map<String, Admission.Key> keys = new HashMap<>();
        for (Map<String, Object> k : list(v, "keys")) {
            keys.put((String) k.get("key_id"), new Admission.Key((String) k.get("algorithm"),
                    HexFormat.of().parseHex((String) k.get("public_key_hex"))));
        }
        return keys;
    }

    static SignedEnvelope envelope(Map<String, Object> c) throws IOException {
        return SignedEnvelope.parseFrom(Base64.getDecoder().decode((String) c.get("envelope_b64")));
    }

    @TestFactory
    Stream<DynamicTest> fingerprints() throws IOException {
        return list(vectors(), "fingerprints").stream().map(f -> DynamicTest.dynamicTest(
                f.get("patient") + "/" + f.get("kind") + "/" + f.get("source"),
                () -> assertEquals(f.get("fingerprint"), Fingerprint.of((String) f.get("patient"), (String) f.get("kind"),
                        (String) f.get("source"), (String) f.get("subject")))));
    }

    @Test
    void admissionOrderMatchesTheVectors() throws IOException {
        List<String> order = new ArrayList<>();
        for (Admission.Reason r : Admission.Reason.values()) {
            order.add(r.wireName());
        }
        assertEquals(vectors().get("admission_order"), order);
    }

    /** Every signature verifies exactly as the vector says, and all three algorithms are covered. */
    @Test
    void signatures() throws IOException {
        Map<String, Object> v = vectors();
        Map<String, Admission.Key> keys = keys(v);
        Set<String> seen = new HashSet<>();
        for (Map<String, Object> c : list(v, "admission")) {
            SignedEnvelope env = envelope(c);
            Admission.Key k = keys.get(env.getKeyId());
            boolean valid = k != null && env.getAlgorithm().equals(k.algorithm())
                    && Admission.signatureValid(k, env.getPayload().toByteArray(), env.getSignature().toByteArray());
            if (valid) {
                TreatmentStep.parseFrom(env.getPayload());
                seen.add(env.getAlgorithm());
            }
            assertEquals(c.get("signature_valid"), valid, (String) c.get("name"));
        }
        assertEquals(Set.of(Admission.MLDSA87, Admission.ECDSA_P384, Admission.ED25519), seen);
    }

    @TestFactory
    Stream<DynamicTest> admission() throws IOException {
        Map<String, Object> v = vectors();
        Map<String, Admission.Key> keys = keys(v);
        return list(v, "admission").stream().map(c -> DynamicTest.dynamicTest((String) c.get("name"), () -> {
            @SuppressWarnings("unchecked")
            Map<String, Object> cx = (Map<String, Object>) c.get("context");
            @SuppressWarnings("unchecked")
            List<String> allowed = (List<String>) cx.get("allowed_algorithms");
            @SuppressWarnings("unchecked")
            List<String> seen = (List<String>) cx.get("seen_nonces_hex");
            @SuppressWarnings("unchecked")
            List<String> registered = (List<String>) cx.get("registered");
            Admission.Context ctx = new Admission.Context(
                    keys,
                    allowed,
                    (String) cx.get("patient"),
                    Instant.parse((String) cx.get("now")),
                    Instant.parse((String) cx.get("store_started_at")),
                    (String) cx.get("session_id"),
                    null,
                    n -> seen.contains(HexFormat.of().formatHex(n)),
                    registered::contains,
                    (Boolean) cx.get("kill_switch"),
                    s -> (Boolean) cx.get("within_limits"),
                    s -> (Boolean) cx.get("valid_params"));
            Admission.Decision d = Admission.admit(envelope(c), ctx);
            assertEquals(c.get("expect"), d.reason() == null ? "ok" : d.reason().wireName());
            assertEquals(c.get("spends_nonce"), d.spendsNonce());
        }));
    }

    @Test
    void everyReasonIsCovered() throws IOException {
        Set<String> expects = new HashSet<>();
        for (Map<String, Object> c : list(vectors(), "admission")) {
            expects.add((String) c.get("expect"));
        }
        for (Admission.Reason r : Admission.Reason.values()) {
            assertTrue(expects.contains(r.wireName()), r.wireName());
        }
        assertTrue(expects.contains("ok"));
    }

    /** A step expiring at the end of time (or past what an Instant holds) is refused as expired, not an error. */
    @Test
    void anExpiryAtTheEndOfTimeIsRefusedNotThrown() {
        java.time.Instant now = java.time.Instant.now();
        for (long secs : new long[] {253402300799L, Long.MAX_VALUE}) {
            dev.heals.internal.v1.TreatmentStep step = dev.heals.internal.v1.TreatmentStep.newBuilder()
                    .setIssuedAt(com.google.protobuf.Timestamp.newBuilder().setSeconds(now.getEpochSecond()))
                    .setExpiresAt(com.google.protobuf.Timestamp.newBuilder().setSeconds(secs))
                    .build();
            assertTrue(!Admission.fresh(step, now, null), "valid for far more than the maximum lifetime");
        }
        // Expiring right at the end of an Instant's range, issued a minute before: not past the skew, so only
        // the lifetime decides.
        java.time.Instant end = java.time.Instant.MAX;
        dev.heals.internal.v1.TreatmentStep last = dev.heals.internal.v1.TreatmentStep.newBuilder()
                .setIssuedAt(com.google.protobuf.Timestamp.newBuilder().setSeconds(end.getEpochSecond() - 60))
                .setExpiresAt(com.google.protobuf.Timestamp.newBuilder().setSeconds(end.getEpochSecond()))
                .build();
        assertTrue(Admission.fresh(last, end.minusSeconds(30), null));
    }
}
