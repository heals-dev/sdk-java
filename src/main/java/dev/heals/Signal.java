package dev.heals;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/**
 * Something that went wrong, or a vital sign. The same kind, source and
 * subject make the same fingerprint, so repeats become one incident.
 *
 * <pre>{@code
 * Signal.builder("vital", "worker").subject("queue").severity(Severity.WARNING).build()
 * }</pre>
 */
public final class Signal {
    final String kind;
    final String source;
    final String subject;
    final Severity severity;
    final Map<String, ?> data;
    final Instant at;

    private Signal(Builder b) {
        this.kind = b.kind;
        this.source = b.source;
        this.subject = b.subject;
        this.severity = b.severity;
        this.data = b.data;
        this.at = b.at;
    }

    /**
     * @param kind crash, vital, telemetry, log, ...
     * @param source what reports it, e.g. "worker": a name from the code, not a client's input
     */
    public static Builder builder(String kind, String source) {
        return new Builder(kind, source);
    }

    /** Builds a {@link Signal}. Defaults: no subject, severity error, no data, now. */
    public static final class Builder {
        private final String kind;
        private final String source;
        private String subject = "";
        private Severity severity = Severity.ERROR;
        private Map<String, ?> data = Map.of();
        private Instant at;

        private Builder(String kind, String source) {
            this.kind = kind;
            this.source = source;
        }

        /** What it is about, e.g. "orders". */
        public Builder subject(String s) {
            this.subject = s == null ? "" : s;
            return this;
        }

        public Builder severity(Severity s) {
            this.severity = Objects.requireNonNull(s);
            return this;
        }

        /**
         * JSON-like data: String, Number, Boolean, null, byte[] (sent as
         * base64), List and Map with String keys, nested at most
         * {@link Probe#MAX_DATA_DEPTH} levels. NaN and ±Infinity go as strings.
         * Keep it small and free of secrets.
         */
        public Builder data(Map<String, ?> d) {
            this.data = d == null ? Map.of() : d;
            return this;
        }

        /** When it happened; default now. */
        public Builder at(Instant t) {
            this.at = t;
            return this;
        }

        public Signal build() {
            return new Signal(this);
        }
    }
}
