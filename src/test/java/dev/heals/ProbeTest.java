package dev.heals;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.protobuf.ByteString;
import dev.heals.internal.FakeHealer;
import dev.heals.internal.v1.Action;
import dev.heals.internal.v1.BatchAck;
import dev.heals.internal.v1.HealerMessage;
import dev.heals.internal.v1.Hello;
import dev.heals.internal.v1.Outcome;
import dev.heals.internal.v1.ProbeMessage;
import dev.heals.internal.v1.RejectReason;
import dev.heals.internal.v1.SignalBatch;
import dev.heals.internal.v1.SignedEnvelope;
import dev.heals.internal.v1.TreatmentResult;
import dev.heals.internal.v1.TreatmentStep;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The probe end to end against a fake healer on loopback: Hello and the
 * session check, batches and their acks, signed steps admitted and run,
 * refusals, and results kept until acknowledged and sent again after a
 * reconnect (protocol 1.4).
 */
class ProbeTest {
    static final Duration WAIT = Duration.ofSeconds(10);

    @TempDir
    Path dir;

    FakeHealer healer;
    Probe probe;
    final List<Object> applied = new CopyOnWriteArrayList<>();
    final List<Object> rolledBack = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws Exception {
        healer = new FakeHealer();
    }

    @AfterEach
    void tearDown() {
        if (probe != null) {
            probe.close();
        }
        healer.close();
    }

    Remedy recording(String name) {
        return Remedy.builder(name).level(1).description("records what it is asked")
                .validate(p -> {
                    if ("bad".equals(p.get("target"))) {
                        throw new IllegalArgumentException("bad target");
                    }
                })
                .apply(p -> {
                    applied.add(p);
                    return "undo-" + p.getOrDefault("target", "none");
                })
                .rollback(rolledBack::add)
                .build();
    }

    Probe start(Consumer<Config.Builder> tune, Remedy... remedies) throws Exception {
        Config.Builder b = Config.builder("checkout", healer.addr())
                .healerKeys(healer.writeKey(dir, "healer-1"))
                .flushEvery(Duration.ofMillis(50))
                .backoff(Duration.ofMillis(50), Duration.ofMillis(200))
                .maxTreatmentsPerMinute(100);
        tune.accept(b);
        probe = Probe.create(b.build());
        for (Remedy r : remedies) {
            probe.remedy(r);
        }
        probe.start();
        return probe;
    }

    static void await(BooleanSupplier cond, String what) throws InterruptedException {
        long deadline = System.nanoTime() + WAIT.toNanos();
        while (!cond.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for " + what);
            }
            Thread.sleep(10);
        }
    }

    void ready() throws InterruptedException {
        await(() -> probe.status().state().equals("ready"), "the probe to be ready");
    }

    /** Ready on a session other than old. */
    void readyAgain(String old) throws InterruptedException {
        await(() -> probe.status().state().equals("ready") && !probe.status().session().equals(old), "a new session");
    }

    TreatmentResult result() throws InterruptedException {
        ProbeMessage m = healer.next(ProbeMessage::hasTreatmentResult, WAIT);
        assertNotNull(m, "a treatment result");
        return m.getTreatmentResult();
    }

    SignalBatch batch() throws InterruptedException {
        ProbeMessage m = healer.next(x -> x.hasSignals() && x.getSignals().getSignalsCount() > 0, WAIT);
        assertNotNull(m, "a signal batch");
        return m.getSignals();
    }

    SignedEnvelope signed(TreatmentStep.Builder step) {
        return healer.sign(step.build(), "healer-1");
    }

    // ---- Session -------------------------------------------------------------

    @Test
    void helloCarriesTheProbeAndWelcomeBindsTheSession() throws Exception {
        start(b -> {}, recording("restart_worker"), Remedy.smokeNoop());
        Hello h = healer.hellos.poll(WAIT.toSeconds(), TimeUnit.SECONDS);
        assertNotNull(h);
        assertEquals("checkout", h.getPatient());
        assertEquals("sdk-java", h.getProbeKind());
        assertEquals(Probe.VERSION, h.getProbeVersion());
        assertEquals("1.4", h.getProtocolVersion());
        assertEquals(16, h.getProbeNonce().size());
        assertEquals(List.of("restart_worker", "smoke_noop"), h.getRemediesList().stream().map(r -> r.getName()).toList());
        var smoke = h.getRemedies(1);
        assertEquals(0, smoke.getLevel());
        assertEquals("DOMAIN_OPS", smoke.getDomain().name());
        assertEquals("REVERSIBILITY_REVERSIBLE", smoke.getReversibility().name());
        assertEquals("BLAST_RADIUS_PROCESS", smoke.getBlastRadius().name());
        ready();
        String session = probe.status().session();
        assertEquals(healer.session(), session);
        assertTrue(session.startsWith(HexFormat.of().formatHex(h.getProbeNonce().toByteArray()) + "."));
    }

    @Test
    void aWelcomeForAnotherConnectionIsDropped() throws Exception {
        healer.foreignSession = true;
        start(b -> {});
        assertNotNull(healer.hellos.poll(WAIT.toSeconds(), TimeUnit.SECONDS));
        // Each connection's Welcome is refused, so the probe reconnects, never ready.
        Hello second = healer.hellos.poll(WAIT.toSeconds(), TimeUnit.SECONDS);
        assertNotNull(second, "the probe reconnects");
        assertNotEquals("ready", probe.status().state());
    }

    @Test
    void eachConnectionHasAFreshNonce() throws Exception {
        start(b -> {});
        ready();
        String first = probe.status().session();
        healer.hangUp();
        readyAgain(first);
        Hello a = healer.hellos.poll();
        Hello b = healer.hellos.poll();
        assertNotNull(a);
        assertNotNull(b);
        assertNotEquals(a.getProbeNonce(), b.getProbeNonce());
    }

    // ---- Signals and batch acks --------------------------------------------------

    @Test
    void signalsGoInBatchesWithIdsAndAreAcknowledged() throws Exception {
        start(b -> {});
        ready();
        probe.crash("worker", "orders", new IllegalStateException("queue stuck"));
        probe.signal(Signal.builder("vital", "db_pool").subject("primary").severity(Severity.WARNING)
                .data(Map.of("in_use", 10, "nan", Double.NaN, "raw", new byte[] {1, 2, 3})).build());
        SignalBatch b = batch();
        assertTrue(b.getBatchId() > 0);
        List<dev.heals.internal.v1.Signal> all = new ArrayList<>(b.getSignalsList());
        if (all.size() < 2) {
            all.addAll(batch().getSignalsList());
        }
        assertEquals(2, all.size());
        var crash = all.get(0);
        assertEquals("heals.signal.crash", crash.getType());
        assertEquals("checkout", crash.getPatient());
        assertEquals("queue stuck", crash.getData().getFieldsOrThrow("reason").getStringValue());
        assertEquals(dev.heals.internal.Fingerprint.of("checkout", "crash", "worker", "orders"), crash.getFingerprint());
        var vital = all.get(1);
        assertEquals("a47d60687dec2dfe".length(), vital.getFingerprint().length());
        assertEquals("NaN", vital.getData().getFieldsOrThrow("nan").getStringValue());
        assertEquals(10.0, vital.getData().getFieldsOrThrow("in_use").getNumberValue());
        assertEquals("AQID", vital.getData().getFieldsOrThrow("raw").getStringValue());
        assertEquals("SEVERITY_WARNING", vital.getSeverity().name());
        await(() -> probe.status().pending() == 0, "the batches to be acknowledged");
    }

    @Test
    void anUnacknowledgedBatchIsSentAgainAfterAReconnect() throws Exception {
        healer.ackBatches = false;
        start(b -> {});
        ready();
        String first = probe.status().session();
        probe.signal(Signal.builder("vital", "worker").subject("queue").build());
        SignalBatch sent = batch();
        assertEquals(1, probe.status().pending());
        healer.ackBatches = true;
        healer.hangUp();
        readyAgain(first);
        SignalBatch again = batch();
        assertEquals(sent.getBatchId(), again.getBatchId(), "the same batch id");
        assertEquals(sent.getSignals(0).getId(), again.getSignals(0).getId(), "the same signals");
        await(() -> probe.status().pending() == 0, "the resent batch to be acknowledged");
    }

    @Test
    void aRetryAckSendsTheBatchAgainAtTheNextHeartbeat() throws Exception {
        healer.ackBatches = false;
        healer.heartbeatSeconds = 1;
        start(b -> {});
        ready();
        probe.signal(Signal.builder("vital", "worker").build());
        SignalBatch sent = batch();
        healer.send(HealerMessage.newBuilder().setBatchAck(BatchAck.newBuilder().setBatchId(sent.getBatchId()).setRetry(true)).build());
        SignalBatch again = batch();
        assertEquals(sent.getBatchId(), again.getBatchId());
        assertEquals(1, probe.status().pending(), "still pending after a retry");
        healer.send(HealerMessage.newBuilder().setBatchAck(BatchAck.newBuilder().setBatchId(sent.getBatchId())).build());
        await(() -> probe.status().pending() == 0, "the ack");
    }

    @Test
    void aHealerBefore12GetsNoBatchIds() throws Exception {
        healer.protocolVersion = "";
        start(b -> {});
        ready();
        probe.signal(Signal.builder("vital", "worker").build());
        assertEquals(0, batch().getBatchId());
        assertEquals(0, probe.status().pending());
    }

    @Test
    void signalDataIsCheckedAndOversizedSignalsAreCounted() throws Exception {
        start(b -> {});
        ready();
        Map<String, Object> deep = new java.util.HashMap<>();
        Map<String, Object> cur = deep;
        for (int i = 0; i < Probe.MAX_DATA_DEPTH; i++) {
            Map<String, Object> next = new java.util.HashMap<>();
            cur.put("k", next);
            cur = next;
        }
        assertThrows(HealsException.class, () -> probe.signal(Signal.builder("log", "w").data(deep).build()));
        assertThrows(HealsException.class, () -> probe.signal(Signal.builder("", "w").build()));
        assertThrows(HealsException.class, () -> probe.signal(Signal.builder("log", "a\u001fb").build()));
        assertThrows(HealsException.class, () -> probe.signal(Signal.builder("log", "w").data(Map.of("x", new Object())).build()));
        // Too large: dropped, and the count goes out with the next batch.
        probe.signal(Signal.builder("log", "w").data(Map.of("blob", "x".repeat(70 << 10))).build());
        // A kind, source or subject far too large is charged first: dropped and counted, never copied.
        probe.signal(Signal.builder("log", "w").subject("y".repeat(70 << 10) + "\u001f").build());
        probe.signal(Signal.builder("log", "w").subject("after").build());
        // A flush between the calls may report a drop in a batch of its own.
        long dropped = 0;
        SignalBatch b;
        do {
            ProbeMessage m = healer.next(ProbeMessage::hasSignals, WAIT);
            assertNotNull(m, "a signal batch");
            b = m.getSignals();
            dropped += b.getDropped();
        } while (b.getSignalsCount() == 0);
        assertEquals(2, dropped);
        assertEquals("after", b.getSignals(0).getSubject());
        // Unpaired surrogates and NUL go as U+FFFD.
        probe.signal(Signal.builder("log", "w").subject("a\uD800b\u0000").build());
        assertEquals("a�b�", batch().getSignals(0).getSubject());
    }

    // ---- Treatments ----------------------------------------------------------------

    @Test
    void aSignedStepIsAdmittedRunAndRolledBack() throws Exception {
        start(b -> {}, recording("restart_worker"));
        ready();
        String session = probe.status().session();
        healer.treat(signed(healer.step("checkout", "restart_worker").setParams(FakeHealer.params(Map.of("target", "w1")))));
        TreatmentResult r = result();
        assertEquals(Outcome.OUTCOME_APPLIED, r.getOutcome(), r.getDetail());
        assertEquals(session, r.getSessionId());
        assertFalse(r.getUndoRef().isEmpty());
        assertEquals(List.of(Map.of("target", "w1")), applied);
        await(() -> probe.status().unackedResults() == 0, "the ResultAck");

        // The healer's rollback: step 1000, the undo_ref from the apply.
        healer.treat(signed(healer.step("checkout", "restart_worker").setTreatmentId(r.getTreatmentId())
                .setStepIndex(1000).setAction(Action.ACTION_ROLLBACK).setUndoRef(r.getUndoRef())));
        TreatmentResult rb = result();
        assertEquals(Outcome.OUTCOME_ROLLED_BACK, rb.getOutcome(), rb.getDetail());
        assertEquals(List.of("undo-w1"), rolledBack);

        // The undo is used up: a second rollback of it is refused.
        healer.treat(signed(healer.step("checkout", "restart_worker").setStepIndex(1001)
                .setAction(Action.ACTION_ROLLBACK).setUndoRef(r.getUndoRef())));
        TreatmentResult again = result();
        assertEquals(Outcome.OUTCOME_REJECTED, again.getOutcome());
        assertEquals(RejectReason.REJECT_REASON_INVALID_PARAMS, again.getRejectReason());
        assertEquals(1, rolledBack.size());
    }

    void refusedWith(RejectReason want, SignedEnvelope env) throws Exception {
        healer.treat(env);
        TreatmentResult r = result();
        assertEquals(Outcome.OUTCOME_REJECTED, r.getOutcome());
        assertEquals(want, r.getRejectReason());
        assertFalse(r.getTreatmentId().isEmpty(), "a refusal names the step");
    }

    @Test
    void refusalsRunNothing() throws Exception {
        start(b -> {}, recording("restart_worker"));
        ready();
        // Signed by a key that isn't pinned.
        try (FakeHealer impostor = new FakeHealer()) {
            refusedWith(RejectReason.REJECT_REASON_BAD_SIGNATURE, impostor.sign(healer.step("checkout", "restart_worker").build(), "healer-1"));
        }
        // A payload changed after signing.
        SignedEnvelope good = signed(healer.step("checkout", "restart_worker"));
        byte[] p = good.getPayload().toByteArray();
        p[p.length - 1] ^= 1;
        refusedWith(RejectReason.REJECT_REASON_BAD_SIGNATURE, good.toBuilder().setPayload(ByteString.copyFrom(p)).build());
        refusedWith(RejectReason.REJECT_REASON_PATIENT_MISMATCH, signed(healer.step("payments", "restart_worker")));
        Instant old = Instant.now().minusSeconds(600);
        refusedWith(RejectReason.REJECT_REASON_EXPIRED, signed(healer.step("checkout", "restart_worker")
                .setIssuedAt(ts(old)).setExpiresAt(ts(old.plusSeconds(60)))));
        refusedWith(RejectReason.REJECT_REASON_REPLAY, signed(healer.step("checkout", "restart_worker").setSessionId("someone-else")));
        refusedWith(RejectReason.REJECT_REASON_UNKNOWN_REMEDY, signed(healer.step("checkout", "drop_tables")));
        refusedWith(RejectReason.REJECT_REASON_INVALID_PARAMS, signed(healer.step("checkout", "restart_worker")
                .setParams(FakeHealer.params(Map.of("target", "bad")))));
        probe.setKillSwitch(true);
        refusedWith(RejectReason.REJECT_REASON_KILL_SWITCH, signed(healer.step("checkout", "restart_worker")));
        probe.setKillSwitch(false);
        assertTrue(applied.isEmpty(), "nothing ran");

        // The same signed step twice: the second is a replay.
        SignedEnvelope once = signed(healer.step("checkout", "restart_worker"));
        healer.treat(once);
        assertEquals(Outcome.OUTCOME_APPLIED, result().getOutcome());
        refusedWith(RejectReason.REJECT_REASON_REPLAY, once);
        assertEquals(1, applied.size());
    }

    @Test
    void aStepForTheOldSessionIsRefusedAfterAReconnect() throws Exception {
        start(b -> {}, recording("restart_worker"));
        ready();
        String first = probe.status().session();
        SignedEnvelope captured = signed(healer.step("checkout", "restart_worker"));
        healer.hangUp();
        readyAgain(first);
        refusedWith(RejectReason.REJECT_REASON_REPLAY, captured);
        assertTrue(applied.isEmpty());
    }

    @Test
    void theLocalRateLimitHolds() throws Exception {
        start(b -> b.maxTreatmentsPerMinute(2), recording("restart_worker"));
        ready();
        for (int i = 0; i < 2; i++) {
            healer.treat(signed(healer.step("checkout", "restart_worker")));
            assertEquals(Outcome.OUTCOME_APPLIED, result().getOutcome());
        }
        refusedWith(RejectReason.REJECT_REASON_RATE_LIMITED, signed(healer.step("checkout", "restart_worker")));
    }

    @Test
    void stepsPastTheInFlightBoundAreRefusedAtOnce() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        Remedy slow = Remedy.builder("slow").description("waits").reversibility(Reversibility.FORWARD_ONLY)
                .apply(p -> {
                    release.await();
                    return null;
                }).build();
        start(b -> {}, slow);
        ready();
        for (int i = 0; i < 6; i++) {
            healer.treat(signed(healer.step("checkout", "slow")));
        }
        // 4 in flight (one running, three waiting): the 5th and 6th are refused unchecked.
        for (int i = 0; i < 2; i++) {
            TreatmentResult r = result();
            assertEquals(Outcome.OUTCOME_REJECTED, r.getOutcome());
            assertEquals(RejectReason.REJECT_REASON_RATE_LIMITED, r.getRejectReason());
        }
        release.countDown();
        for (int i = 0; i < 4; i++) {
            assertEquals(Outcome.OUTCOME_APPLIED, result().getOutcome());
        }
    }

    @Test
    void aRemedyThatOverrunsIsReportedFailedWithAnUndoRef() throws Exception {
        CountDownLatch never = new CountDownLatch(1);
        Remedy hang = Remedy.builder("hang").description("hangs").apply(p -> {
            never.await();
            return "u";
        }).rollback(rolledBack::add).build();
        Remedy boom = Remedy.builder("boom").description("throws").apply(p -> {
            throw new IllegalStateException("no luck");
        }).rollback(rolledBack::add).build();
        start(b -> b.remedyTimeout(Duration.ofMillis(300)), hang, boom);
        ready();
        healer.treat(signed(healer.step("checkout", "hang")));
        TreatmentResult r = result();
        assertEquals(Outcome.OUTCOME_FAILED, r.getOutcome());
        assertFalse(r.getUndoRef().isEmpty(), "an overrun carries the undo ref it would be kept under");
        assertTrue(r.getDetail().startsWith("overran deadline"), r.getDetail());
        healer.treat(signed(healer.step("checkout", "boom")));
        TreatmentResult b = result();
        assertEquals(Outcome.OUTCOME_FAILED, b.getOutcome());
        assertEquals("no luck", b.getDetail());
    }

    // ---- Results after a reconnect (1.4) ------------------------------------------

    @Test
    void aResultIsKeptUntilAckedAndSentAgainAfterAReconnect() throws Exception {
        healer.ackResults = false;
        start(b -> {}, recording("restart_worker"));
        ready();
        String first = probe.status().session();
        healer.treat(signed(healer.step("checkout", "restart_worker")));
        TreatmentResult r = result();
        assertEquals(Outcome.OUTCOME_APPLIED, r.getOutcome());
        assertEquals(first, r.getSessionId());
        assertEquals(1, probe.status().unackedResults());

        healer.ackResults = true;
        healer.received.clear();
        healer.hangUp();
        readyAgain(first);
        // Right after Welcome and before any batch: the kept result, unchanged.
        probe.signal(Signal.builder("vital", "worker").build());
        ProbeMessage m = healer.next(x -> !x.hasHello(), WAIT);
        assertNotNull(m);
        assertTrue(m.hasTreatmentResult(), "the result goes first, got " + m.getBodyCase());
        assertEquals(r, m.getTreatmentResult(), "sent again unchanged, naming the old session");
        await(() -> probe.status().unackedResults() == 0, "the ResultAck");

        // Acknowledged: not sent again after another reconnect.
        String second = probe.status().session();
        healer.received.clear();
        healer.hangUp();
        readyAgain(second);
        assertNull(healer.next(ProbeMessage::hasTreatmentResult, Duration.ofMillis(800)));
        assertEquals(1, applied.size(), "the step ran once");
    }

    @Test
    void aResultMadeWhileTheLinkIsDownIsSentAfterTheReconnect() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch running = new CountDownLatch(1);
        Remedy slow = Remedy.builder("slow").description("waits").apply(p -> {
            running.countDown();
            release.await();
            return "u";
        }).rollback(rolledBack::add).build();
        start(b -> {}, slow);
        ready();
        String first = probe.status().session();
        healer.treat(signed(healer.step("checkout", "slow")));
        assertTrue(running.await(WAIT.toSeconds(), TimeUnit.SECONDS));
        healer.hangUp();
        release.countDown();
        readyAgain(first);
        TreatmentResult r = result();
        assertEquals(Outcome.OUTCOME_APPLIED, r.getOutcome());
        assertEquals(first, r.getSessionId(), "it names the session the step arrived on");
        assertTrue(rolledBack.isEmpty(), "kept for the healer, not rolled back here");
        await(() -> probe.status().unackedResults() == 0, "the ResultAck");
    }

    @Test
    void beforeVersion14AnUndeliveredStepIsRolledBackLocally() throws Exception {
        healer.protocolVersion = "1.3";
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch running = new CountDownLatch(1);
        Remedy slow = Remedy.builder("slow").description("waits").apply(p -> {
            running.countDown();
            release.await();
            return "the-undo";
        }).rollback(rolledBack::add).build();
        start(b -> {}, slow);
        ready();
        healer.treat(signed(healer.step("checkout", "slow")));
        assertTrue(running.await(WAIT.toSeconds(), TimeUnit.SECONDS));
        healer.hangUp();
        await(() -> !probe.status().state().equals("ready") || healer.hellos.size() > 1, "the session to end");
        release.countDown();
        await(() -> rolledBack.contains("the-undo"), "the local rollback");
        assertEquals(0, probe.status().unackedResults());
    }

    // ---- Setup checks ----------------------------------------------------------------

    @Test
    void plaintextOnlyToLoopback() {
        assertThrows(HealsException.class, () -> Probe.create(Config.builder("checkout", "10.0.0.1:7443").build()));
        assertThrows(HealsException.class, () -> Probe.create(Config.builder("checkout", "example.com:7443").build()));
        assertThrows(HealsException.class, () -> Probe.create(Config.builder("checkout", "nonsense").build()));
        assertThrows(HealsException.class, () -> Probe.create(Config.builder("", "127.0.0.1:7443").build()));
    }

    @Test
    void remediesAreCheckedWhenRegistered() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> Remedy.builder("x").description("d").apply(p -> null).build(),
                "a reversible remedy needs a rollback");
        assertThrows(IllegalArgumentException.class, () -> Remedy.builder("x").level(5).description("d")
                .reversibility(Reversibility.FORWARD_ONLY).apply(p -> null).build());
        assertThrows(IllegalArgumentException.class, () -> Remedy.builder("x").apply(p -> null).rollback(u -> {}).build());
        start(b -> {}, recording("a"));
        assertThrows(HealsException.class, () -> probe.remedy(recording("b")), "after start");
        Probe other = Probe.create(Config.builder("checkout", healer.addr()).build());
        other.remedy(recording("a"));
        assertThrows(HealsException.class, () -> other.remedy(recording("a")), "twice");
    }

    @Test
    void withoutPinnedKeysNothingRuns() throws Exception {
        probe = Probe.create(Config.builder("checkout", healer.addr()).flushEvery(Duration.ofMillis(50)).build());
        probe.remedy(recording("restart_worker"));
        probe.start();
        ready();
        healer.treat(signed(healer.step("checkout", "restart_worker")));
        TreatmentResult r = result();
        assertEquals(RejectReason.REJECT_REASON_BAD_SIGNATURE, r.getRejectReason());
        assertTrue(applied.isEmpty());
    }

    static com.google.protobuf.Timestamp ts(Instant t) {
        return com.google.protobuf.Timestamp.newBuilder().setSeconds(t.getEpochSecond()).setNanos(t.getNano()).build();
    }

    @Test
    void aSignalTimeATimestampCantHoldGoesAsNow() throws Exception {
        start(b -> {});
        Instant before = Instant.now().minusSeconds(1);
        for (Instant at : new Instant[] {Instant.ofEpochSecond(253402300800L), Instant.ofEpochSecond(-62135596801L), Instant.MAX}) {
            probe.signal(Signal.builder("log", "w").at(at).build());
            com.google.protobuf.Timestamp ts = batch().getSignals(0).getTime();
            assertTrue(ts.getSeconds() >= before.getEpochSecond() && ts.getSeconds() <= Instant.now().getEpochSecond() + 1, at.toString());
        }
        Instant past = Instant.parse("2001-02-03T04:05:06Z");
        probe.signal(Signal.builder("log", "w").at(past).build());
        assertEquals(past.getEpochSecond(), batch().getSignals(0).getTime().getSeconds(), "a time it can hold goes as given");
    }

    @Test
    void smokeNoopTakesNoParamsAndChangesNothing() throws Exception {
        Remedy smoke = Remedy.smokeNoop();
        assertThrows(IllegalArgumentException.class, () -> smoke.validate.validate(Map.of("x", "y")));
        smoke.validate.validate(Map.of());
        Object undo = smoke.apply.apply(Map.of());
        smoke.rollback.rollback(undo);
        // End to end: the healer's smoke heal applies, with an undo ref, and rolls back.
        start(b -> {}, smoke);
        ready();
        healer.treat(signed(healer.step("checkout", "smoke_noop")));
        TreatmentResult r = result();
        assertEquals(Outcome.OUTCOME_APPLIED, r.getOutcome(), r.getDetail());
        healer.treat(signed(healer.step("checkout", "smoke_noop").setParams(FakeHealer.params(Map.of("x", "y")))));
        assertEquals(RejectReason.REJECT_REASON_INVALID_PARAMS, result().getRejectReason());
        healer.treat(signed(healer.step("checkout", "smoke_noop").setStepIndex(1000).setAction(Action.ACTION_ROLLBACK)
                .setUndoRef(r.getUndoRef())));
        assertEquals(Outcome.OUTCOME_ROLLED_BACK, result().getOutcome());
    }
}
