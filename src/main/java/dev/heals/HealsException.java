package dev.heals;

/** A probe that can't be set up, or a signal that can't be reported. */
public class HealsException extends Exception {
    private static final long serialVersionUID = 1L;

    public HealsException(String message) {
        super(message);
    }

    public HealsException(String message, Throwable cause) {
        super(message, cause);
    }
}
