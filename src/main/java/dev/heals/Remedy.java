package dev.heals;

import dev.heals.internal.v1.RemedyDescriptor;
import java.util.Map;
import java.util.Objects;

/**
 * One typed, validated action the healer may ask this service to run. Params
 * arrive as JSON: string keys, strings, booleans, numbers as Double, null,
 * List and Map; the map is read only.
 *
 * <pre>{@code
 * Remedy.builder("quarantine_message")
 *     .level(2)
 *     .description("Move the head of the orders queue to the dead-letter list.")
 *     .apply(params -> orders.quarantineHead())
 *     .rollback(undo -> orders.restore((Order) undo))
 *     .build();
 * }</pre>
 *
 * <p>Apply and Rollback run on a thread of their own with a deadline (10 s by
 * default): at the deadline the thread is interrupted, and the step is
 * reported FAILED. Honour interruption.
 */
public final class Remedy {
    /** Checks params and changes nothing. Throw to refuse them. */
    @FunctionalInterface
    public interface Validator {
        void validate(Map<String, Object> params) throws Exception;
    }

    /** Acts, and returns what Rollback needs to undo it. */
    @FunctionalInterface
    public interface Applier {
        Object apply(Map<String, Object> params) throws Exception;
    }

    /** Undoes an Apply. */
    @FunctionalInterface
    public interface Rollback {
        void rollback(Object undo) throws Exception;
    }

    final String name;
    final int level;
    final Reversibility reversibility;
    final BlastRadius blastRadius;
    final Domain domain;
    final String description;
    final Validator validate;
    final Applier apply;
    final Rollback rollback;

    private Remedy(Builder b) {
        this.name = b.name;
        this.level = b.level;
        this.reversibility = b.reversibility;
        this.blastRadius = b.blastRadius;
        this.domain = b.domain;
        this.description = b.description;
        this.validate = b.validate;
        this.apply = b.apply;
        this.rollback = b.rollback;
    }

    public String name() {
        return name;
    }

    public static Builder builder(String name) {
        return new Builder(name);
    }

    /**
     * The remedy that does nothing, for {@code heals doctor --smoke}: a real
     * heal, end to end, that changes nothing in the service. Opt-in: register
     * it to offer it. It has the descriptor every heals probe gives it:
     * smoke_noop, level 0, reversible, domain Ops, blast radius Process. It
     * takes no params, and its undo does nothing either.
     */
    public static Remedy smokeNoop() {
        return builder("smoke_noop")
                .level(0)
                .reversibility(Reversibility.REVERSIBLE)
                .blastRadius(BlastRadius.PROCESS)
                .domain(Domain.OPS)
                .description("Do nothing: the heals doctor --smoke heal. Changes nothing.")
                .validate(params -> {
                    if (!params.isEmpty()) {
                        throw new IllegalArgumentException("smoke_noop takes no params");
                    }
                })
                .apply(params -> SMOKE_UNDO)
                .rollback(undo -> {})
                .build();
    }

    private static final Object SMOKE_UNDO = new Object();

    RemedyDescriptor descriptor() {
        return RemedyDescriptor.newBuilder()
                .setName(name)
                .setDomainValue(domain.ordinal() + 1)
                .setLevel(level)
                .setReversibilityValue(reversibility.ordinal() + 1)
                .setBlastRadiusValue(blastRadius.ordinal() + 1)
                .setDescription(description)
                .build();
    }

    /** Builds a {@link Remedy}. Defaults: reversible, blast radius Process, domain App. */
    public static final class Builder {
        private final String name;
        private int level;
        private Reversibility reversibility = Reversibility.REVERSIBLE;
        private BlastRadius blastRadius = BlastRadius.PROCESS;
        private Domain domain = Domain.APP;
        private String description = "";
        private Validator validate;
        private Applier apply;
        private Rollback rollback;

        private Builder(String name) {
            this.name = name;
        }

        /** 0 to 4; the policy gate uses it, with reversibility. */
        public Builder level(int level) {
            this.level = level;
            return this;
        }

        public Builder reversibility(Reversibility r) {
            this.reversibility = Objects.requireNonNull(r);
            return this;
        }

        public Builder blastRadius(BlastRadius b) {
            this.blastRadius = Objects.requireNonNull(b);
            return this;
        }

        public Builder domain(Domain d) {
            this.domain = Objects.requireNonNull(d);
            return this;
        }

        public Builder description(String d) {
            this.description = d;
            return this;
        }

        /** Optional. */
        public Builder validate(Validator v) {
            this.validate = v;
            return this;
        }

        public Builder apply(Applier a) {
            this.apply = a;
            return this;
        }

        /** Not needed for forward-only remedies. */
        public Builder rollback(Rollback r) {
            this.rollback = r;
            return this;
        }

        /** The remedy; IllegalArgumentException when it is incomplete. */
        public Remedy build() {
            if (name == null || name.isEmpty()) {
                throw new IllegalArgumentException("heals: a remedy needs a name");
            }
            if (level < 0 || level > 4) {
                throw new IllegalArgumentException("heals: remedy \"" + name + "\": level must be 0 to 4");
            }
            if (description == null || description.isEmpty()) {
                throw new IllegalArgumentException("heals: remedy \"" + name + "\" needs a description");
            }
            if (apply == null) {
                throw new IllegalArgumentException("heals: remedy \"" + name + "\" needs apply");
            }
            if (reversibility != Reversibility.FORWARD_ONLY && rollback == null) {
                throw new IllegalArgumentException("heals: remedy \"" + name + "\" can be undone, so it needs rollback");
            }
            return new Remedy(this);
        }
    }
}
