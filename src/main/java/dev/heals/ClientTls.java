package dev.heals;

import dev.heals.internal.Tls;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

/**
 * Mutual TLS for the link, with the heals profile (TLS 1.3 only,
 * TLS_AES_256_GCM_SHA384 only, key exchange the P-384 + ML-KEM-1024 hybrid or
 * ML-KEM-1024, never a classical group; certificates ML-DSA-87 or ECDSA P-384).
 * It runs on BouncyCastle's JSSE provider, used as an instance: nothing is
 * registered with java.security.Security.
 *
 * <p>The healer's certificate must chain to the CA, match the host name, and
 * carry {@link Probe#HEALER_ID} as a URI SAN ({@link #healerId} names
 * another), and with {@link #crl} not be revoked. Every connection makes
 * a full handshake: no TLS session is resumed, so the certificate (and the
 * CRL) is checked again each time.
 */
public final class ClientTls {
    final Tls.Material material;
    final String healerId;
    final Path crlFile;

    private ClientTls(Tls.Material material, String healerId, Path crlFile) {
        this.material = material;
        this.healerId = healerId;
        this.crlFile = crlFile;
    }

    /**
     * Loads PEM files: the probe's certificate (with any intermediates after
     * it), its unencrypted private key (PKCS#8, or SEC1 for EC), and the CA
     * that pins the healer.
     */
    public static ClientTls load(Path certFile, Path keyFile, Path caFile) throws HealsException {
        try {
            return new ClientTls(Tls.load(certFile, keyFile, caFile), Tls.HEALER_ID, null);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw new HealsException("heals: TLS material: " + e.getMessage(), e);
        }
    }

    /** The same, requiring id instead of {@link Probe#HEALER_ID} in the healer's certificate. */
    public ClientTls healerId(String id) {
        if (id == null || id.isEmpty()) {
            throw new IllegalArgumentException("heals: a healer id is required");
        }
        return new ClientTls(material, id, crlFile);
    }

    /**
     * The same, also refusing a healer certificate the CA has revoked.
     * crlFile (PEM or DER, signed by the CA that issued the healer's
     * certificate) is read again on every connection, and one that can't be
     * read or trusted, or is past its next update, fails the connection. The
     * file may hold more CRLs (PEM blocks): an intermediate CA in the
     * healer's chain is refused when its issuer's CRL there lists it.
     */
    public ClientTls crl(Path crlFile) throws HealsException {
        try {
            Tls.checkCrlFile(crlFile);
        } catch (IOException | RuntimeException e) {
            throw new HealsException("heals: CRL: " + e.getMessage(), e);
        }
        return new ClientTls(material, healerId, crlFile);
    }
}
