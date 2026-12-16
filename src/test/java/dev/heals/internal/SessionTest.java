package dev.heals.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.google.protobuf.ByteString;
import dev.heals.internal.v1.HealerMessage;
import dev.heals.internal.v1.Heartbeat;
import dev.heals.internal.v1.Outcome;
import dev.heals.internal.v1.ProbeMessage;
import dev.heals.internal.v1.Signal;
import dev.heals.internal.v1.SignedEnvelope;
import dev.heals.internal.v1.TreatmentResult;
import dev.heals.internal.v1.TreatmentStep;
import java.lang.System.Logger;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.ResourceBundle;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The link's sessions against a fake healer, with a stub executor: slots
 * held until a result is sent, a lost session's results handed on together,
 * results not confirmed by a heartbeat answer, the session's hard age, fair
 * flushes and the flood bound.
 */
class SessionTest {
    static final Duration WAIT = Duration.ofSeconds(10);

    FakeHealer healer;
    Link link;
    final Recording log = new Recording();

    @BeforeEach
    void setUp() throws Exception {
        healer = new FakeHealer();
    }

    @AfterEach
    void tearDown() {
        if (link != null) {
            link.close();
        }
        healer.close();
    }

    /** A System.Logger that keeps every message. */
    static final class Recording implements Logger {
        final List<String> lines = new CopyOnWriteArrayList<>();

        @Override
        public String getName() {
            return "test";
        }

        @Override
        public boolean isLoggable(Level level) {
            return true;
        }

        @Override
        public void log(Level level, ResourceBundle bundle, String msg, Throwable thrown) {
            lines.add(msg);
        }

        @Override
        public void log(Level level, ResourceBundle bundle, String format, Object... params) {
            lines.add(format);
        }

        boolean has(String part) {
            return lines.stream().anyMatch(l -> l.contains(part));
        }
    }

    Link.Config config() {
        Link.Config c = new Link.Config();
        c.addr = healer.addr();
        c.patient = "checkout";
        c.log = log;
        c.flushEvery = Duration.ofMillis(20);
        c.minBackoff = Duration.ofMillis(50);
        c.maxBackoff = Duration.ofMillis(200);
        return c;
    }

    Link start(Link.Config c) {
        link = new Link(c);
        link.start();
        return link;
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
        await(() -> link.stats().status().equals("ready"), "the link to be ready");
    }

    /** An unsigned step: the stub executor doesn't check it, and labels its result from the payload. */
    static SignedEnvelope env(String treatment) {
        return SignedEnvelope.newBuilder().setPayload(TreatmentStep.newBuilder().setTreatmentId(treatment).build().toByteString())
                .setKeyId("k").setAlgorithm(Admission.MLDSA87).setSignature(ByteString.copyFromUtf8("x")).build();
    }

    /** An executor that applies each step once its latch (by treatment id) is released. */
    static final class Stub implements Link.Treat {
        final Map<String, CountDownLatch> gates = new ConcurrentHashMap<>();
        final CountDownLatch running = new CountDownLatch(2);

        CountDownLatch gate(String id) {
            return gates.computeIfAbsent(id, k -> new CountDownLatch(1));
        }

        @Override
        public TreatmentResult handle(BooleanSupplier live, String patient, String session, SignedEnvelope env) {
            String id = Label.read(env.getPayload().toByteArray()).treatmentId();
            running.countDown();
            try {
                gate(id).await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return TreatmentResult.newBuilder().setTreatmentId(id).setOutcome(Outcome.OUTCOME_APPLIED).setUndoRef("u-" + id).build();
        }
    }

    // ---- The outbox -------------------------------------------------------------------

    @Test
    void theOutboxHandsOnWhatIsLeftOnceItsLastStepFinishes() {
        Link.Outbox o = new Link.Outbox();
        TreatmentResult a = TreatmentResult.newBuilder().setTreatmentId("a").setOutcome(Outcome.OUTCOME_APPLIED).build();
        TreatmentResult b = TreatmentResult.newBuilder().setTreatmentId("b").setOutcome(Outcome.OUTCOME_APPLIED).build();
        o.start();
        o.start();
        assertTrue(o.finish(new Link.Queued(a, () -> {})).isEmpty(), "the session lives: a waits to be sent");
        assertTrue(o.close().isEmpty(), "b still runs: it hands on what is left");
        List<Link.Queued> left = o.finish(new Link.Queued(b, () -> {}));
        assertEquals(List.of("a", "b"), left.stream().map(q -> q.res().getTreatmentId()).toList());
        assertTrue(o.idle());
    }

    @Test
    void busyRefusalsQueuedAreBounded() {
        Link.Outbox o = new Link.Outbox();
        TreatmentResult r = TreatmentResult.newBuilder().setOutcome(Outcome.OUTCOME_REJECTED).build();
        for (int i = 0; i < Link.MAX_REFUSALS_QUEUED; i++) {
            assertTrue(o.refusal(r));
        }
        assertFalse(o.refusal(r), "past the bound a refusal is dropped (and counted by the link)");
        assertEquals(Link.MAX_REFUSALS_QUEUED, o.take().size());
        assertTrue(o.refusal(r), "sent ones free their place");
        o.close();
        assertFalse(o.refusal(r), "none once the session ended");
    }

    // ---- Steps and their results (before 1.4) -------------------------------------------

    @Test
    void aLostSessionsResultsAreHandedOnTogetherHoldingTheirSlots() throws Exception {
        healer.protocolVersion = "1.3";
        Stub stub = new Stub();
        List<List<String>> calls = new CopyOnWriteArrayList<>();
        List<Integer> heldDuring = new CopyOnWriteArrayList<>();
        Link.Config c = config();
        c.treat = stub;
        c.undelivered = rs -> {
            heldDuring.add(link.inFlight());
            calls.add(rs.stream().map(TreatmentResult::getTreatmentId).toList());
        };
        start(c);
        ready();
        healer.treat(env("a"));
        healer.treat(env("b"));
        assertTrue(stub.running.await(WAIT.toSeconds(), TimeUnit.SECONDS));
        healer.hangUp();
        await(() -> healer.hellos.size() > 1, "a new session");
        stub.gate("a").countDown();
        Thread.sleep(200);
        assertTrue(calls.isEmpty(), "a waits for b, the session's other step");
        stub.gate("b").countDown();
        await(() -> !calls.isEmpty(), "the hand-on");
        Thread.sleep(100);
        assertEquals(List.of(List.of("a", "b")), calls, "one call, oldest first");
        assertEquals(List.of(2), heldDuring, "both slots are held until they are handed on");
        await(() -> link.inFlight() == 0, "the slots freed");
    }

    @Test
    void aResultTheHealerNeverConfirmedIsLoggedWhenTheSessionEnds() throws Exception {
        healer.protocolVersion = "1.3";
        healer.answerHeartbeats = false;
        healer.heartbeatSeconds = 1;
        Stub stub = new Stub();
        stub.gate("a").countDown();
        Link.Config c = config();
        c.treat = stub;
        start(c);
        ready();
        healer.treat(env("a"));
        assertNotNull(healer.next(ProbeMessage::hasTreatmentResult, WAIT));
        healer.hangUp();
        await(() -> log.has("may not have reached the healer: its session ended before the healer answered"), "the log line");
    }

    @Test
    void aResultConfirmedByAHeartbeatAnswerIsNotLogged() throws Exception {
        healer.protocolVersion = "1.3";
        healer.heartbeatSeconds = 1;
        Stub stub = new Stub();
        stub.gate("a").countDown();
        Link.Config c = config();
        c.treat = stub;
        start(c);
        ready();
        healer.treat(env("a"));
        assertNotNull(healer.next(ProbeMessage::hasTreatmentResult, WAIT));
        assertNotNull(healer.next(ProbeMessage::hasHeartbeat, WAIT), "a heartbeat after the result");
        Thread.sleep(300); // its answer
        healer.hangUp();
        await(() -> healer.hellos.size() > 1, "a new session");
        Thread.sleep(200);
        assertFalse(log.has("may not have reached"), String.join("\n", log.lines));
    }

    // ---- The session's bounds ------------------------------------------------------------

    @Test
    void aSessionEndsATenthPastItsAgeEvenInsideAStalledSend() throws Exception {
        healer.stopReading = true;
        Link.Config c = config();
        c.maxSessionAge = Duration.ofSeconds(1);
        c.sendTimeout = Duration.ofSeconds(60);
        c.maxBackoff = Duration.ofSeconds(30);
        Link l = new Link(c);
        link = l;
        String big = "x".repeat(50_000);
        for (int i = 0; i < 60; i++) {
            l.enqueue(LinkUnitTest.sig("worker", "q" + i).toBuilder().setId(big + i).build());
        }
        long t0 = System.nanoTime();
        l.start();
        await(() -> healer.hellos.size() >= 2, "a new session after the cut");
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        assertTrue(took < 5000, "the stalled send was cut at the hard age, and the link reconnected at once: " + took + " ms");
    }

    @Test
    void heartbeatsGoBetweenTheBatchesOfALongFlush() throws Exception {
        healer.heartbeatSeconds = 1;
        healer.maxBatchSize = 1;
        healer.readDelay = Duration.ofMillis(30);
        Link.Config c = config();
        c.maxPending = 1000;
        Link l = new Link(c);
        link = l;
        String big = "x".repeat(30_000);
        for (int i = 0; i < 150; i++) {
            l.enqueue(LinkUnitTest.sig("worker", "q" + i).toBuilder().setId(big + i).build());
        }
        l.start();
        List<ProbeMessage.BodyCase> order = new ArrayList<>();
        int signals = 0;
        while (signals < 150) {
            ProbeMessage m = healer.next(x -> x.hasSignals() || x.hasHeartbeat(), WAIT);
            assertNotNull(m, "the flush stalled after " + signals + " batches");
            order.add(m.getBodyCase());
            if (m.hasSignals()) {
                signals += m.getSignals().getSignalsCount();
            }
        }
        int first = order.indexOf(ProbeMessage.BodyCase.SIGNALS);
        int last = order.lastIndexOf(ProbeMessage.BodyCase.SIGNALS);
        assertTrue(order.subList(first, last).contains(ProbeMessage.BodyCase.HEARTBEAT), "no heartbeat during the flush: " + order);
    }

    @Test
    void aFloodedSessionWaitsTheMaximumBackoff() throws Exception {
        Link.Config c = config();
        c.maxBackoff = Duration.ofSeconds(2);
        start(c);
        ready();
        long t0 = System.nanoTime();
        for (int i = 0; i <= Link.MAX_HEALER_MESSAGES_PER_MINUTE; i++) {
            healer.send(HealerMessage.newBuilder().setHeartbeat(Heartbeat.getDefaultInstance()).build());
        }
        await(() -> log.has("too many messages"), "the flood bound");
        await(() -> healer.hellos.size() >= 2, "a reconnect");
        long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        assertTrue(took >= 2000, "reconnected after " + took + " ms, not the maximum backoff");
    }

    @Test
    void zeroDurationsTakeTheDefaults() {
        Link.Config c = new Link.Config();
        c.flushEvery = Duration.ZERO;
        c.minBackoff = Duration.ZERO;
        c.maxBackoff = Duration.ofSeconds(-1);
        c.sendTimeout = null;
        c.welcomeTimeout = Duration.ZERO;
        c.maxSessionAge = Duration.ZERO;
        new Link(c).close();
        assertEquals(Duration.ofMillis(500), c.flushEvery);
        assertEquals(Duration.ofMillis(500), c.minBackoff);
        assertEquals(Duration.ofSeconds(30), c.maxBackoff);
        assertEquals(Link.SEND_TIMEOUT, c.sendTimeout);
        assertEquals(Link.WELCOME_TIMEOUT, c.welcomeTimeout);
        assertEquals(Link.MAX_SESSION_AGE, c.maxSessionAge);
    }

    @Test
    void aBatchThatOnlyReportsDropsIsSentOnceWithoutAnId() throws Exception {
        healer.ackBatches = false;
        Link.Config c = config();
        Link l = new Link(c);
        link = l;
        l.drop();
        l.start();
        ProbeMessage m = healer.next(ProbeMessage::hasSignals, WAIT);
        assertNotNull(m);
        assertEquals(1, m.getSignals().getDropped());
        assertEquals(0, m.getSignals().getBatchId());
        assertEquals(0, l.stats().pending());
        assertEquals(null, healer.next(ProbeMessage::hasSignals, Duration.ofMillis(500)), "never sent again");
    }

    @Test
    void noNewBatchWhileMaxPendingWaitForAnAck() throws Exception {
        healer.ackBatches = false;
        Link.Config c = config();
        c.maxPending = 2;
        start(c);
        ready();
        for (int i = 0; i < 5; i++) {
            link.enqueue(LinkUnitTest.sig("worker", "q" + i));
            if (i < 2) {
                assertNotNull(healer.next(ProbeMessage::hasSignals, WAIT), "batch " + i);
            } else {
                Thread.sleep(100);
            }
        }
        assertEquals(null, healer.next(ProbeMessage::hasSignals, Duration.ofMillis(300)), "no third batch");
        assertEquals(2, link.stats().pending());
        assertEquals(3, link.stats().buffered(), "the rest wait in the buffer");
        assertEquals(0, link.stats().dropped(), "nothing pending was given up");
    }
}
