package dev.heals.internal;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Signal fingerprints with the protocol's language-neutral rule
 * (docs/14-protocol.md): the first 16 hex characters of SHA-256 over patient,
 * kind, source and subject, joined by the unit separator 0x1F. An empty
 * subject is "".
 */
public final class Fingerprint {
    private Fingerprint() {}

    /** The fingerprint for one signal. */
    public static String of(String patient, String kind, String source, String subject) {
        String joined = String.join("\u001f", patient, kind, source, subject == null ? "" : subject);
        try {
            byte[] sum = MessageDigest.getInstance("SHA-256").digest(joined.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(sum).substring(0, 16);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is missing from this JVM", e);
        }
    }
}
