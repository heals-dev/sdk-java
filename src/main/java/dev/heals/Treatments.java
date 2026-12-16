package dev.heals;

import dev.heals.internal.Admission;
import dev.heals.internal.Admission.Reason;
import dev.heals.internal.Label;
import dev.heals.internal.Structs;
import dev.heals.internal.Text;
import dev.heals.internal.v1.Action;
import dev.heals.internal.v1.Outcome;
import dev.heals.internal.v1.SignedEnvelope;
import dev.heals.internal.v1.TreatmentResult;
import dev.heals.internal.v1.TreatmentStep;
import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Admits and runs treatment steps, one at a time. Every window (nonces, rate
 * limits, undo age) is kept on the monotonic clock, so a wall clock stepped
 * back or forward moves none of them; step times are compared with the wall
 * clock as it is.
 */
final class Treatments {
    /** At most this many undo values are kept, each for at most UNDO_TTL. */
    static final int MAX_UNDO = 1000;
    static final Duration UNDO_TTL = Duration.ofHours(24);
    /** Bad signatures (and expired, replayed or misdirected steps) verified in a minute. */
    static final int MAX_BAD_SIGNATURES = 10;
    /** How long a nonce is kept: past it, its step has surely expired. */
    static final Duration MAX_NONCE_AGE = Admission.MAX_LIFETIME.plus(Admission.SKEW.multipliedBy(2));

    private final Map<String, Admission.Key> keys;
    private final Map<String, Remedy> remedies;
    private final int perMin;
    private final long timeoutNanos;
    private final Logger log;
    final AtomicBoolean kill = new AtomicBoolean();
    Supplier<Instant> now = Instant::now;
    LongSupplier mono;
    int maxUndo = MAX_UNDO;

    private final ReentrantLock lock = new ReentrantLock();
    // Guarded by lock.
    private final Map<String, SeenNonce> nonces = new HashMap<>();
    private Instant forgottenUntil;
    private final ArrayDeque<Long> recent = new ArrayDeque<>();
    private final ArrayDeque<Long> badSigs = new ArrayDeque<>();
    private long refusals;
    private final Map<String, UndoEntry> undo = new HashMap<>();
    private final Map<String, LateApply> late = new HashMap<>();
    private long undoSeq;
    private final SecureRandom random = new SecureRandom();

    record SeenNonce(long at, Instant expires) {}

    record UndoEntry(String remedy, Object undo, long at, long seq) {}

    static final class LateApply {
        final long start;
        boolean undelivered;

        LateApply(long start) {
            this.start = start;
        }
    }

    Treatments(Map<String, Admission.Key> keys, Map<String, Remedy> remedies, int perMin, Duration timeout,
            boolean killSwitch, Logger log) {
        this.keys = keys;
        this.remedies = remedies;
        // 0 is honoured: every step is refused rate_limited.
        this.perMin = perMin >= 0 ? perMin : 6;
        this.timeoutNanos = (timeout != null && !timeout.isZero() && !timeout.isNegative() ? timeout : Duration.ofSeconds(10)).toNanos();
        this.log = log;
        this.kill.set(killSwitch);
        long start = System.nanoTime();
        this.mono = () -> System.nanoTime() - start;
    }

    /**
     * Admits and runs one step that arrived on session; always returns a
     * result. live says whether the session still lives: a step still queued
     * when it ends is refused as a replay, without running.
     */
    TreatmentResult handle(BooleanSupplier live, String patient, String session, SignedEnvelope env) {
        lock.lock();
        try {
            if (!live.getAsBoolean()) {
                return refuse(env, null, Reason.REPLAY, "its session ended");
            }
            Instant wall = now.get();
            long m = mono.getAsLong();
            prune(m);
            if (badSigs.size() >= MAX_BAD_SIGNATURES) {
                return refuse(env, null, Reason.RATE_LIMITED, "too many bad signatures; not verified");
            }
            List<Map<String, Object>> params = new ArrayList<>(List.of(Map.of()));
            Admission.Decision d = Admission.admit(env, new Admission.Context(
                    keys,
                    null,
                    patient,
                    wall,
                    // When the store started, on today's wall clock: it follows a corrected clock.
                    wall.minusNanos(m),
                    session,
                    forgottenUntil,
                    n -> nonces.containsKey(HexFormat.of().formatHex(n)),
                    remedies::containsKey,
                    kill.get(),
                    s -> recent.size() < perMin,
                    s -> {
                        params.set(0, Structs.toMap(s.getParams()));
                        return validate(s, params.get(0)) == null;
                    }));
            TreatmentStep step = d.step();
            Reason reason = d.reason();
            if (d.spendsNonce()) {
                nonces.put(HexFormat.of().formatHex(step.getNonce().toByteArray()),
                        new SeenNonce(m, Admission.toInstant(step.getExpiresAt())));
            }
            if (wasted(reason)) {
                badSigs.add(m);
            }
            // Validation ran: it counts towards the limit like a step that ran.
            if (reason == Reason.INVALID_PARAMS) {
                recent.add(m);
            }
            if (reason != null) {
                return refuse(env, step, reason, "");
            }
            recent.add(m);
            // Validation may have taken a while: the switch is read again.
            if (kill.get()) {
                return refuse(env, step, Reason.KILL_SWITCH, "");
            }
            if (!live.getAsBoolean()) {
                return refuse(env, step, Reason.REPLAY, "its session ended");
            }
            TreatmentResult res = run(step, params.get(0));
            log.log(Level.INFO, "heals: treatment step treatment=" + Text.log(step.getTreatmentId()) + " step="
                    + step.getStepIndex() + " action=" + step.getAction() + " remedy=" + Text.log(step.getRemedy())
                    + " outcome=" + res.getOutcome());
            return res;
        } finally {
            lock.unlock();
        }
    }

    /** A refusal a peer without the signing key can cause at will; each costs a signature check. */
    static boolean wasted(Reason r) {
        return r == Reason.BAD_SIGNATURE || r == Reason.EXPIRED || r == Reason.REPLAY || r == Reason.PATIENT_MISMATCH;
    }

    private TreatmentResult refuse(SignedEnvelope env, TreatmentStep step, Reason reason, String why) {
        refusals++;
        if (refusals == 1 || refusals % 100 == 0) {
            log.log(Level.WARNING, "heals: treatment refused reason=" + reason.wireName()
                    + (why.isEmpty() ? "" : " why=" + why) + " refused=" + refusals);
        }
        String id;
        int index;
        if (step == null) {
            // Not verified: only its label is read, never its params.
            Label.Of l = Label.read(env.getPayload().toByteArray());
            id = l.treatmentId();
            index = l.stepIndex();
        } else {
            id = step.getTreatmentId();
            index = step.getStepIndex();
        }
        return TreatmentResult.newBuilder().setTreatmentId(id).setStepIndex(index)
                .setOutcome(Outcome.OUTCOME_REJECTED).setRejectReason(reason.proto()).build();
    }

    private Throwable validate(TreatmentStep s, Map<String, Object> params) {
        Remedy r = remedies.get(s.getRemedy());
        switch (s.getAction()) {
            case ACTION_APPLY -> {
                if (r.validate == null) {
                    return null;
                }
                // Within the deadline, like the remedy: one that hangs or throws refuses the step.
                Call<Object> c = Call.start(() -> {
                    r.validate.validate(params);
                    return null;
                });
                return c.awaitOrStop(timeoutNanos) ? c.error : new IllegalStateException("validate overran its deadline");
            }
            case ACTION_ROLLBACK -> {
                UndoEntry u = undo.get(s.getUndoRef());
                return u != null && u.remedy().equals(s.getRemedy()) ? null : new IllegalArgumentException("unknown undo_ref");
            }
            default -> {
                return new IllegalArgumentException("unknown action");
            }
        }
    }

    private TreatmentResult run(TreatmentStep s, Map<String, Object> params) {
        Remedy r = remedies.get(s.getRemedy());
        long started = System.nanoTime();
        TreatmentResult.Builder res = TreatmentResult.newBuilder().setTreatmentId(s.getTreatmentId()).setStepIndex(s.getStepIndex());
        if (s.getAction() == Action.ACTION_ROLLBACK) {
            String ref = s.getUndoRef();
            res.setUndoRef(ref);
            Throwable err = new IllegalStateException("forward_only");
            if (r.rollback != null) {
                // The undo is used up when its rollback starts, whatever the outcome.
                UndoEntry entry = undo.remove(ref);
                undoSeq++;
                Call<Object> c = Call.start(() -> {
                    r.rollback.rollback(entry.undo());
                    return null;
                });
                err = c.awaitOrStop(timeoutNanos) ? c.error : new IllegalStateException("rollback overran its deadline");
            }
            if (err != null) {
                res.setOutcome(Outcome.OUTCOME_FAILED).setDetail(Text.error(err));
            } else {
                res.setOutcome(Outcome.OUTCOME_ROLLED_BACK);
            }
        } else {
            // The undo ref is chosen up front: a remedy that overruns is reported
            // FAILED with it, and if it still completes, its undo is kept under it.
            String ref = newRef();
            String remedy = s.getRemedy();
            Call<Object> c = Call.start(() -> r.apply.apply(params));
            c.onLate = (value, error) -> {
                if (error == null) {
                    keepLate(ref, remedy, value);
                } else {
                    lateFailed(ref);
                }
            };
            if (!c.await(timeoutNanos)) {
                undoSeq++;
                late.put(ref, new LateApply(undoSeq));
                if (!c.goLate()) {
                    // It completed just now: handled below as finished in time.
                    late.remove(ref);
                    undoSeq--;
                } else {
                    res.setOutcome(Outcome.OUTCOME_FAILED).setUndoRef(ref)
                            .setDetail("overran deadline; if it still completes, undo_ref " + ref + " rolls it back");
                    res.setDurationMs((int) Math.min(Integer.MAX_VALUE, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)));
                    return res.build();
                }
            }
            if (stopped(c.error)) {
                // Stopped at a deadline (its interrupt, or one of its own):
                // it didn't finish, and what it did before may stay, so it
                // counts as a change and no older step is rolled back over it.
                undoSeq++;
                res.setOutcome(Outcome.OUTCOME_FAILED).setDetail(Text.error(c.error));
            } else if (c.error != null) {
                res.setOutcome(Outcome.OUTCOME_FAILED).setDetail(Text.error(c.error));
            } else {
                keepUndo(ref, remedy, c.value);
                res.setOutcome(Outcome.OUTCOME_APPLIED).setUndoRef(ref);
            }
        }
        res.setDurationMs((int) Math.min(Integer.MAX_VALUE, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)));
        return res.build();
    }

    /**
     * Whether an apply's error says it was stopped short by a deadline or an
     * interrupt rather than failing outright: an InterruptedException,
     * InterruptedIOException, ClosedByInterruptException or TimeoutException,
     * or one of those as a cause.
     */
    static boolean stopped(Throwable err) {
        for (int depth = 0; err != null && depth < 16; err = err.getCause(), depth++) {
            if (err instanceof InterruptedException || err instanceof java.io.InterruptedIOException
                    || err instanceof java.nio.channels.ClosedByInterruptException
                    || err instanceof java.util.concurrent.TimeoutException) {
                return true;
            }
        }
        return false;
    }

    /**
     * Rolls back, locally, applied steps whose results never reached the
     * healer: it can't roll them back without the undo_ref. Newest apply
     * first, so each undo restores the state its apply found; one after which
     * another change was made (outside this batch), or one older than a step
     * that stays, is logged instead.
     */
    void undelivered(List<TreatmentResult> results) {
        lock.lock();
        try {
            List<String> refs = new ArrayList<>();
            for (TreatmentResult res : results) {
                Outcome o = res.getOutcome();
                if (o != Outcome.OUTCOME_APPLIED && o != Outcome.OUTCOME_FAILED) {
                    continue;
                }
                String ref = res.getUndoRef();
                LateApply l = late.get(ref);
                if (l != null) {
                    l.undelivered = true;
                    log.log(Level.WARNING, "heals: undelivered step overran; rolled back if it completes undo_ref=" + Text.log(ref));
                    continue;
                }
                if (!undo.containsKey(ref) && o == Outcome.OUTCOME_FAILED) {
                    continue; // failed outright: nothing to undo
                }
                refs.add(ref);
            }
            refs.sort(Comparator.comparingLong((String ref) -> undo.containsKey(ref) ? undo.get(ref).seq() : -1).reversed());
            boolean stays = false;
            for (int i = 0; i < refs.size(); i++) {
                String ref = refs.get(i);
                UndoEntry u = undo.get(ref);
                if (stays) {
                    log.log(Level.WARNING, "heals: undelivered step not rolled back: a newer one stays applied undo_ref=" + Text.log(ref));
                } else if (u != null && undoSeq - u.seq() > i) {
                    log.log(Level.WARNING, "heals: undelivered step not rolled back: a later step was applied or rolled back after it undo_ref=" + Text.log(ref));
                    stays = true;
                } else if (u != null && lateSince(u.seq())) {
                    log.log(Level.WARNING, "heals: undelivered step not rolled back: a later step that overran may still complete undo_ref=" + Text.log(ref));
                    stays = true;
                } else {
                    stays = !rollBackLocally(ref);
                }
            }
        } finally {
            lock.unlock();
        }
    }

    private boolean lateSince(long seq) {
        for (LateApply l : late.values()) {
            if (l.start >= seq) {
                return true;
            }
        }
        return false;
    }

    private boolean rollBackLocally(String ref) {
        UndoEntry u = undo.get(ref);
        Remedy r = u == null ? null : remedies.get(u.remedy());
        if (u == null || r.rollback == null) {
            log.log(Level.WARNING, "heals: undelivered step can't be rolled back here undo_ref=" + Text.log(ref));
            return false;
        }
        if (kill.get()) {
            log.log(Level.WARNING, "heals: undelivered step not rolled back: the kill switch is on undo_ref=" + Text.log(ref));
            return false;
        }
        undo.remove(ref);
        Call<Object> c = Call.start(() -> {
            r.rollback.rollback(u.undo());
            return null;
        });
        Throwable err = c.awaitOrStop(timeoutNanos) ? c.error : new IllegalStateException("rollback overran its deadline");
        if (err != null) {
            log.log(Level.WARNING, "heals: undelivered step: local rollback failed undo_ref=" + Text.log(ref)
                    + " remedy=" + Text.log(u.remedy()) + " err=" + Text.error(err));
            return false;
        }
        log.log(Level.WARNING, "heals: undelivered step rolled back locally undo_ref=" + Text.log(ref) + " remedy=" + Text.log(u.remedy()));
        return true;
    }

    /** The undo of a remedy that completed after its deadline (and was reported FAILED). */
    private void keepLate(String ref, String remedy, Object value) {
        lock.lock();
        try {
            LateApply l = late.remove(ref);
            if (l == null) {
                keepUndo(ref, remedy, value);
                return;
            }
            boolean later = undoSeq != l.start;
            keepUndoAs(ref, remedy, value, l.start);
            if (l.undelivered && later) {
                log.log(Level.WARNING, "heals: undelivered step not rolled back: a later step was applied or rolled back after it undo_ref=" + Text.log(ref));
            } else if (l.undelivered) {
                rollBackLocally(ref);
            } else {
                log.log(Level.WARNING, "heals: remedy completed after its deadline; its undo is kept remedy=" + Text.log(remedy) + " undo_ref=" + Text.log(ref));
            }
        } finally {
            lock.unlock();
        }
    }

    /** A remedy that overran and then failed: nothing to keep; its overrun already counted as a change. */
    private void lateFailed(String ref) {
        lock.lock();
        try {
            late.remove(ref);
        } finally {
            lock.unlock();
        }
    }

    private void keepUndo(String ref, String remedy, Object value) {
        undoSeq++;
        keepUndoAs(ref, remedy, value, undoSeq);
    }

    private void keepUndoAs(String ref, String remedy, Object value, long seq) {
        while (undo.size() >= maxUndo) {
            String oldest = null;
            long os = Long.MAX_VALUE;
            for (Map.Entry<String, UndoEntry> e : undo.entrySet()) {
                if (e.getValue().seq() < os) {
                    oldest = e.getKey();
                    os = e.getValue().seq();
                }
            }
            undo.remove(oldest);
        }
        undo.put(ref, new UndoEntry(remedy, value, mono.getAsLong(), seq));
    }

    private void prune(long m) {
        long maxNonce = MAX_NONCE_AGE.toNanos();
        nonces.entrySet().removeIf(e -> {
            if (m - e.getValue().at() > maxNonce) {
                Instant exp = e.getValue().expires();
                if (forgottenUntil == null || exp.isAfter(forgottenUntil)) {
                    forgottenUntil = exp;
                }
                return true;
            }
            return false;
        });
        long minute = TimeUnit.MINUTES.toNanos(1);
        while (!recent.isEmpty() && m - recent.peekFirst() >= minute) {
            recent.pollFirst();
        }
        while (!badSigs.isEmpty() && m - badSigs.peekFirst() >= minute) {
            badSigs.pollFirst();
        }
        long ttl = UNDO_TTL.toNanos();
        undo.values().removeIf(u -> m - u.at() >= ttl);
    }

    int undoCount() {
        lock.lock();
        try {
            return undo.size();
        } finally {
            lock.unlock();
        }
    }

    private String newRef() {
        byte[] b = new byte[16];
        random.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    /**
     * Remedy code on a thread of its own, with a deadline: an exception or an
     * overrun is an error, never a crash of the service. At the deadline the
     * thread is interrupted.
     */
    static final class Call<T> {
        interface Body<T> {
            T run() throws Exception;
        }

        interface Late<T> {
            void done(T value, Throwable error);
        }

        private final Object mu = new Object();
        private boolean finished;
        private boolean late;
        T value;
        Throwable error;
        Late<T> onLate;
        private Thread thread;

        static <T> Call<T> start(Body<T> body) {
            Call<T> c = new Call<>();
            c.thread = new Thread(() -> {
                T v = null;
                Throwable err = null;
                try {
                    v = body.run();
                } catch (Throwable t) {
                    err = t;
                }
                boolean wasLate;
                synchronized (c.mu) {
                    c.finished = true;
                    c.value = v;
                    c.error = err;
                    wasLate = c.late;
                    c.mu.notifyAll();
                }
                if (wasLate && c.onLate != null) {
                    c.onLate.done(v, err);
                }
            }, "heals-remedy");
            c.thread.setDaemon(true);
            c.thread.start();
            return c;
        }

        /**
         * Waits for the call; false when it overran. An overrun call is
         * interrupted (its deadline) by {@link #goLate} or, for a call whose
         * late outcome nobody wants, by {@link #stop}.
         */
        boolean await(long timeoutNanos) {
            long deadline = System.nanoTime() + timeoutNanos;
            synchronized (mu) {
                while (!finished) {
                    long left = deadline - System.nanoTime();
                    if (left <= 0) {
                        return false;
                    }
                    try {
                        TimeUnit.NANOSECONDS.timedWait(mu, left);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return false;
                    }
                }
                return true;
            }
        }

        /** Waits within the deadline; an overrun call is interrupted. */
        boolean awaitOrStop(long timeoutNanos) {
            if (await(timeoutNanos)) {
                return true;
            }
            stop();
            return false;
        }

        void stop() {
            thread.interrupt();
        }

        /**
         * Marks an overrun call late, so onLate gets its outcome, then
         * interrupts it; false if it finished meanwhile.
         */
        boolean goLate() {
            synchronized (mu) {
                if (finished) {
                    return false;
                }
                late = true;
            }
            thread.interrupt();
            return true;
        }
    }
}
