package dev.heals;

import java.lang.System.Logger;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

/**
 * A probe's settings.
 *
 * <pre>{@code
 * Config.builder("checkout", "healer.internal:7443")
 *     .tls(ClientTls.load(cert, key, ca))
 *     .healerKeys(Path.of("/etc/heals/healer.pub.json"))
 *     .build();
 * }</pre>
 */
public final class Config {
    final String patient;
    final String healer;
    final ClientTls tls;
    final List<Path> healerKeys;
    final boolean killSwitch;
    final int maxTreatmentsPerMinute;
    final Duration remedyTimeout;
    final Logger log;
    final Duration flushEvery;
    final int maxBuffer;
    final int maxPending;
    final Duration minBackoff;
    final Duration maxBackoff;

    private Config(Builder b) {
        this.patient = b.patient;
        this.healer = b.healer;
        this.tls = b.tls;
        this.healerKeys = List.copyOf(b.healerKeys);
        this.killSwitch = b.killSwitch;
        this.maxTreatmentsPerMinute = b.maxTreatmentsPerMinute;
        this.remedyTimeout = b.remedyTimeout;
        this.log = b.log;
        this.flushEvery = b.flushEvery;
        this.maxBuffer = b.maxBuffer;
        this.maxPending = b.maxPending;
        this.minBackoff = b.minBackoff;
        this.maxBackoff = b.maxBackoff;
    }

    /**
     * @param patient the service's patient name
     * @param healer host:port of the healer
     */
    public static Builder builder(String patient, String healer) {
        return new Builder(patient, healer);
    }

    public static final class Builder {
        private final String patient;
        private final String healer;
        private ClientTls tls;
        private List<Path> healerKeys = List.of();
        private boolean killSwitch;
        private int maxTreatmentsPerMinute = 6;
        private Duration remedyTimeout = Duration.ofSeconds(10);
        private Logger log;
        private Duration flushEvery = Duration.ofMillis(500);
        private int maxBuffer = 1000;
        private int maxPending = 64;
        private Duration minBackoff = Duration.ofMillis(500);
        private Duration maxBackoff = Duration.ofSeconds(30);

        private Builder(String patient, String healer) {
            this.patient = patient;
            this.healer = healer;
        }

        /** Mutual TLS; without it the probe connects only to a loopback healer, in plaintext. */
        public Builder tls(ClientTls t) {
            this.tls = t;
            return this;
        }

        /** Public key files of the healer to pin; without them no treatment runs. */
        public Builder healerKeys(Path... files) {
            this.healerKeys = List.of(files);
            return this;
        }

        /** Start with treatments refused. */
        public Builder killSwitch(boolean on) {
            this.killSwitch = on;
            return this;
        }

        /** Local rate limit (steps run or refused by validate); default 6. 0 refuses every step. */
        public Builder maxTreatmentsPerMinute(int n) {
            if (n < 0) {
                throw new IllegalArgumentException("heals: maxTreatmentsPerMinute can't be negative");
            }
            this.maxTreatmentsPerMinute = n;
            return this;
        }

        /** Deadline for one remedy (and its validate); default 10 s. */
        public Builder remedyTimeout(Duration d) {
            this.remedyTimeout = Objects.requireNonNull(d);
            return this;
        }

        /** Default: System.getLogger("dev.heals"). */
        public Builder logger(Logger l) {
            this.log = l;
            return this;
        }

        /** How often buffered signals are sent; default 500 ms. */
        public Builder flushEvery(Duration d) {
            this.flushEvery = Objects.requireNonNull(d);
            return this;
        }

        /** Signals buffered while the healer is unreachable; default 1000. */
        public Builder maxBuffer(int n) {
            this.maxBuffer = n;
            return this;
        }

        /** Batches kept until acknowledged; default 64. */
        public Builder maxPending(int n) {
            this.maxPending = n;
            return this;
        }

        /** Reconnect backoff: from min (default 0.5 s), doubling to max (default 30 s), with jitter. */
        public Builder backoff(Duration min, Duration max) {
            this.minBackoff = Objects.requireNonNull(min);
            this.maxBackoff = Objects.requireNonNull(max);
            return this;
        }

        public Config build() {
            return new Config(this);
        }
    }
}
