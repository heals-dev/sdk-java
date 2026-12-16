package dev.heals;

/** Whether a remedy can be undone. */
public enum Reversibility {
    /** Rollback restores the previous state. */
    REVERSIBLE,
    /** A different action restores the effect. */
    COMPENSATABLE,
    /** Can't be undone. */
    FORWARD_ONLY
}
