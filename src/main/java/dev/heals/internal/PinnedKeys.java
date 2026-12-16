package dev.heals.internal;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * Reads the healer's public key files: the format of HealProtocol.Keys,
 * {"key_id", "algorithm", "public"} with the key in base64.
 */
public final class PinnedKeys {
    private PinnedKeys() {}

    /** At most this many bytes are read from one key file (an ML-DSA-87 key is 2592 bytes). */
    static final int MAX_FILE_BYTES = 64 << 10;

    public static Map<String, Admission.Key> read(Path... paths) throws IOException {
        Map<String, Admission.Key> keys = new HashMap<>();
        for (Path path : paths) {
            if (Files.size(path) > MAX_FILE_BYTES) {
                throw new IOException(path + ": larger than " + MAX_FILE_BYTES + " bytes");
            }
            Object parsed;
            try {
                parsed = Json.parse(Files.readString(path));
            } catch (IllegalArgumentException e) {
                throw new IOException(path + ": " + e.getMessage(), e);
            }
            if (!(parsed instanceof Map<?, ?> m)) {
                throw new IOException(path + ": not a JSON object");
            }
            String keyId = m.get("key_id") instanceof String s ? s : "";
            String algorithm = m.get("algorithm") instanceof String s ? s : "";
            String pub = m.get("public") instanceof String s ? s : "";
            switch (algorithm) {
                case Admission.MLDSA87, Admission.ECDSA_P384, Admission.ED25519 -> {}
                default -> throw new IOException(path + ": unknown algorithm \"" + algorithm + "\"");
            }
            byte[] raw;
            try {
                raw = Base64.getDecoder().decode(pub);
            } catch (IllegalArgumentException e) {
                raw = new byte[0];
            }
            if (keyId.isEmpty() || raw.length == 0) {
                throw new IOException(path + ": missing key id or bad public key");
            }
            keys.put(keyId, new Admission.Key(algorithm, raw));
        }
        return keys;
    }
}
