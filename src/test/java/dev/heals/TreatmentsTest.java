package dev.heals;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.heals.internal.Admission;
import dev.heals.internal.FakeHealer;
import dev.heals.internal.v1.Outcome;
import dev.heals.internal.v1.RejectReason;
import dev.heals.internal.v1.SignedEnvelope;
import dev.heals.internal.v1.TreatmentResult;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The executor on its own, with a clock the test moves. */
class TreatmentsTest {
    @TempDir
    Path dir;

    FakeHealer healer;
    Treatments t;
    Map<String, Admission.Key> keys;
    final AtomicLong mono = new AtomicLong();
    final List<Object> rolledBack = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        healer = new FakeHealer();
        keys = dev.heals.internal.PinnedKeys.read(healer.writeKey(dir, "k"));
        Remedy r = Remedy.builder("restart").description("d").apply(p -> "u" + p.getOrDefault("n", ""))
                .rollback(rolledBack::add).build();
        t = new Treatments(keys, Map.of("restart", r), 1000, Duration.ofSeconds(2), false, System.getLogger("test"));
        // The probe started an hour ago, so steps issued now are after its start.
        mono.set(Duration.ofHours(1).toNanos());
        t.mono = mono::get;
    }

    @AfterEach
    void tearDown() {
        healer.close();
    }

    TreatmentResult handle(SignedEnvelope env, String session) {
        return t.handle(() -> true, "checkout", session, env);
    }

    @Test
    void aForgottenNonceStillRefusesItsStep() {
        // The healer's session id is "" until a probe connects; steps here name "s1".
        SignedEnvelope env = healer.sign(healer.step("checkout", "restart").setSessionId("s1").build(), "k");
        assertEquals(Outcome.OUTCOME_APPLIED, handle(env, "s1").getOutcome());
        // Long past the nonce's age the nonce is forgotten; its step expires at or
        // before the forgotten bound, so it is a replay whatever the wall clock says.
        mono.addAndGet(Treatments.MAX_NONCE_AGE.toNanos() + 1);
        t.now = () -> Instant.now(); // the wall clock unchanged: the step is still fresh by its times
        TreatmentResult again = handle(env, "s1");
        assertEquals(RejectReason.REJECT_REASON_REPLAY, again.getRejectReason());
    }

    @Test
    void afterTenBadSignaturesStepsAreRefusedUnchecked() throws Exception {
        try (FakeHealer impostor = new FakeHealer()) {
            for (int i = 0; i < Treatments.MAX_BAD_SIGNATURES; i++) {
                SignedEnvelope bad = impostor.sign(healer.step("checkout", "restart").setSessionId("s1").build(), "k");
                assertEquals(RejectReason.REJECT_REASON_BAD_SIGNATURE, handle(bad, "s1").getRejectReason());
            }
        }
        SignedEnvelope good = healer.sign(healer.step("checkout", "restart").setSessionId("s1").build(), "k");
        assertEquals(RejectReason.REJECT_REASON_RATE_LIMITED, handle(good, "s1").getRejectReason());
        mono.addAndGet(Duration.ofSeconds(61).toNanos());
        assertEquals(Outcome.OUTCOME_APPLIED, handle(good, "s1").getOutcome());
    }

    @Test
    void aStepWhoseSessionEndedIsRefusedWithoutRunning() {
        SignedEnvelope env = healer.sign(healer.step("checkout", "restart").setSessionId("s1").build(), "k");
        TreatmentResult r = t.handle(() -> false, "checkout", "s1", env);
        assertEquals(RejectReason.REJECT_REASON_REPLAY, r.getRejectReason());
        assertEquals(0, t.undoCount());
    }

    @Test
    void undeliveredStepsAreRolledBackNewestFirst() {
        TreatmentResult a = handle(healer.sign(healer.step("checkout", "restart").setSessionId("s1")
                .setParams(FakeHealer.params(Map.of("n", "1"))).build(), "k"), "s1");
        TreatmentResult b = handle(healer.sign(healer.step("checkout", "restart").setSessionId("s1")
                .setParams(FakeHealer.params(Map.of("n", "2"))).build(), "k"), "s1");
        assertEquals(Outcome.OUTCOME_APPLIED, a.getOutcome());
        t.undelivered(List.of(a, b));
        assertEquals(List.of("u2", "u1"), rolledBack);
        assertEquals(0, t.undoCount());
    }

    @Test
    void anUndeliveredStepWithALaterChangeIsNotRolledBack() {
        TreatmentResult a = handle(healer.sign(healer.step("checkout", "restart").setSessionId("s1").build(), "k"), "s1");
        TreatmentResult b = handle(healer.sign(healer.step("checkout", "restart").setSessionId("s2").build(), "k"), "s2");
        assertEquals(Outcome.OUTCOME_APPLIED, a.getOutcome());
        assertEquals(Outcome.OUTCOME_APPLIED, b.getOutcome());
        t.undelivered(List.of(a));
        assertTrue(rolledBack.isEmpty(), "its undo would revert the later step too");
    }

    @Test
    void undoValuesAreBounded() {
        t.maxUndo = 3;
        for (int i = 0; i < 5; i++) {
            handle(healer.sign(healer.step("checkout", "restart").setSessionId("s1").build(), "k"), "s1");
        }
        assertEquals(3, t.undoCount());
        mono.addAndGet(Treatments.UNDO_TTL.toNanos());
        handle(healer.sign(healer.step("checkout", "drop").setSessionId("s1").build(), "k"), "s1"); // prunes
        assertEquals(0, t.undoCount());
    }

    SignedEnvelope step(String remedy, String session) {
        return healer.sign(healer.step("checkout", remedy).setSessionId(session).build(), "k");
    }

    @Test
    void aRateLimitOfZeroRefusesEveryStep() {
        Remedy r = Remedy.builder("restart").description("d").apply(p -> "u").rollback(rolledBack::add).build();
        Treatments none = new Treatments(keys, Map.of("restart", r), 0, Duration.ofSeconds(2), false, System.getLogger("test"));
        none.mono = mono::get;
        TreatmentResult res = none.handle(() -> true, "checkout", "s1", step("restart", "s1"));
        assertEquals(RejectReason.REJECT_REASON_RATE_LIMITED, res.getRejectReason());
        assertEquals(0, none.undoCount());
    }

    @Test
    void anApplyStoppedByItsOwnDeadlineCountsAsAChange() {
        Remedy restart = Remedy.builder("restart").description("d").apply(p -> "u").rollback(rolledBack::add).build();
        Remedy timesOut = Remedy.builder("times_out").description("d").reversibility(Reversibility.FORWARD_ONLY)
                .apply(p -> {
                    throw new java.util.concurrent.ExecutionException(new java.util.concurrent.TimeoutException("its own deadline"));
                }).build();
        Treatments e = new Treatments(keys, Map.of("restart", restart, "times_out", timesOut), 1000, Duration.ofSeconds(2), false,
                System.getLogger("test"));
        e.mono = mono::get;
        TreatmentResult a = e.handle(() -> true, "checkout", "s1", step("restart", "s1"));
        assertEquals(Outcome.OUTCOME_APPLIED, a.getOutcome());
        TreatmentResult stopped = e.handle(() -> true, "checkout", "s2", step("times_out", "s2"));
        assertEquals(Outcome.OUTCOME_FAILED, stopped.getOutcome());
        // What the stopped apply did may stay: the older step is not undone under it.
        e.undelivered(List.of(a));
        assertTrue(rolledBack.isEmpty(), "rolled back under a stopped apply");
        assertTrue(Treatments.stopped(new RuntimeException(new java.io.InterruptedIOException())));
        assertTrue(!Treatments.stopped(new IllegalStateException("no luck")));
    }
}
