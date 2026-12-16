package dev.heals.internal;

import io.grpc.netty.shaded.io.netty.handler.ssl.ApplicationProtocolConfig;
import io.grpc.netty.shaded.io.netty.handler.ssl.ApplicationProtocolNames;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.netty.shaded.io.netty.handler.ssl.DelegatingSslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.IdentityCipherSuiteFilter;
import io.grpc.netty.shaded.io.netty.handler.ssl.JdkSslContext;
import io.grpc.netty.shaded.io.netty.handler.ssl.SslContext;
import java.io.IOException;
import java.io.Reader;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.cert.CertException;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;

/**
 * The probe-link TLS profile (docs/15-cryptography.md) on BouncyCastle's
 * JSSE provider: JDK 21's own TLS has no ML-KEM group. TLS 1.3 only,
 * TLS_AES_256_GCM_SHA384 only, key exchange ML-KEM-1024 only (the P-384 +
 * ML-KEM-1024 hybrid first, then ML-KEM-1024 alone; never a classical
 * group), certificates ML-DSA-87 or ECDSA P-384.
 *
 * <p>The providers are used as instances: nothing is registered with
 * java.security.Security, so the application's own TLS and crypto are left as
 * they are.
 */
public final class Tls {
    private Tls() {}

    public static final String PROTOCOL = "TLSv1.3";
    public static final String CIPHER = "TLS_AES_256_GCM_SHA384";
    /** Key exchange: the P-384 + ML-KEM-1024 hybrid (RFC 10024), then ML-KEM-1024 alone. */
    public static final List<String> GROUPS = List.of("SecP384r1MLKEM1024", "MLKEM1024");
    /** Certificate signatures in the handshake: ML-DSA-87 or ECDSA P-384 with SHA-384. */
    public static final List<String> SIGNATURE_SCHEMES = List.of("mldsa87", "ecdsa_secp384r1_sha384");
    /** The identity a healer's certificate carries, as a URI SAN, by default. */
    public static final String HEALER_ID = "spiffe://heals.dev/healer";

    /** BouncyCastle's JCA provider, not registered globally. */
    public static final Provider BC = new BouncyCastleProvider();
    /** BouncyCastle's JSSE provider over {@link #BC}, not registered globally. */
    public static final Provider BCJSSE = new BouncyCastleJsseProvider(false, new JcaTlsCryptoProvider().setProvider(BC));

    /** A certificate chain, its private key, and the CA certificates that pin the peer. */
    public record Material(PrivateKey key, X509Certificate[] chain, X509Certificate[] roots) {}

    /** Reads PEM files: the certificate (and any intermediates), its private key, and the CA. */
    public static Material load(Path certFile, Path keyFile, Path caFile) throws IOException, GeneralSecurityException {
        X509Certificate[] chain = certs(certFile);
        if (chain.length == 0) {
            throw new IOException(certFile + ": no certificate found");
        }
        X509Certificate[] roots = certs(caFile);
        if (roots.length == 0) {
            throw new IOException(caFile + ": no CA certificate found");
        }
        return new Material(privateKey(keyFile), chain, roots);
    }

    static X509Certificate[] certs(Path file) throws IOException, GeneralSecurityException {
        List<X509Certificate> out = new ArrayList<>();
        JcaX509CertificateConverter conv = new JcaX509CertificateConverter().setProvider(BC);
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.US_ASCII); PEMParser p = new PEMParser(r)) {
            for (Object o; (o = p.readObject()) != null; ) {
                if (o instanceof X509CertificateHolder h) {
                    out.add(conv.getCertificate(h));
                }
            }
        }
        return out.toArray(X509Certificate[]::new);
    }

    static PrivateKey privateKey(Path file) throws IOException {
        JcaPEMKeyConverter conv = new JcaPEMKeyConverter().setProvider(BC);
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.US_ASCII); PEMParser p = new PEMParser(r)) {
            for (Object o; (o = p.readObject()) != null; ) {
                if (o instanceof PrivateKeyInfo info) {
                    return conv.getPrivateKey(info);
                }
                if (o instanceof PEMKeyPair pair) {
                    return conv.getKeyPair(pair).getPrivate();
                }
            }
        }
        throw new IOException(file + ": no unencrypted private key found");
    }

    static KeyManagerFactory keyManagers(Material m) throws GeneralSecurityException, IOException {
        char[] pw = new char[0];
        KeyStore ks = KeyStore.getInstance("PKCS12", BC);
        ks.load(null, null);
        ks.setKeyEntry("heals", m.key(), pw, m.chain());
        KeyManagerFactory kmf = KeyManagerFactory.getInstance("PKIX", BCJSSE);
        kmf.init(ks, pw);
        return kmf;
    }

    static X509ExtendedTrustManager trustManager(X509Certificate[] roots) throws GeneralSecurityException, IOException {
        KeyStore ts = KeyStore.getInstance("PKCS12", BC);
        ts.load(null, null);
        for (int i = 0; i < roots.length; i++) {
            ts.setCertificateEntry("ca" + i, roots[i]);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance("PKIX", BCJSSE);
        tmf.init(ts);
        for (TrustManager tm : tmf.getTrustManagers()) {
            if (tm instanceof X509ExtendedTrustManager x) {
                return x;
            }
        }
        throw new GeneralSecurityException("BCJSSE gave no X509ExtendedTrustManager");
    }

    /**
     * A new client context for one connection. A new SSLContext each time, so
     * no TLS session is ever resumed: every connection makes a full handshake
     * and checks the healer's certificate again. The healer's certificate must
     * chain to the CA, match the host name, and carry healerId as a URI SAN.
     */
    public static SslContext client(Material m, String healerId) throws GeneralSecurityException, IOException {
        return client(m, healerId, null);
    }

    /**
     * The same, and with crlFile (null for none) the healer's certificate must
     * not be revoked: see {@link #notRevoked}. The file is read on every
     * handshake, so a CRL replaced on disk applies from the next connection.
     */
    public static SslContext client(Material m, String healerId, Path crlFile) throws GeneralSecurityException, IOException {
        SSLContext ctx = SSLContext.getInstance(PROTOCOL, BCJSSE);
        ctx.init(keyManagers(m).getKeyManagers(),
                new TrustManager[] {new HealerTrust(trustManager(m.roots()), healerId, m.roots(), crlFile)}, new SecureRandom());
        return profile(ctx, true, ClientAuth.NONE, GROUPS);
    }

    /** How deep a chain from the healer's certificate to a pinned CA may be. */
    static final int MAX_CHAIN = 8;

    /**
     * Checks the healer's chain (as the peer sent it, already verified by
     * PKIX) against the CRLs in crlFile, as of now. Every chain from the
     * healer's certificate to a pinned CA is tried; one that passes is
     * enough, otherwise the first one's error is thrown. In a chain, the
     * healer's certificate needs a CRL from its issuer in the file, and each
     * intermediate CA below the pinned one is checked against its issuer's
     * CRL when the file holds one. A CRL must be signed by that issuer and
     * not be past its next update. A file that can't be read or parsed fails
     * the check: revocation is never skipped.
     */
    public static void notRevoked(Path crlFile, X509Certificate[] presented, X509Certificate[] roots, Instant now)
            throws CertificateException {
        if (presented == null || presented.length == 0) {
            throw new CertificateException("revocation: no server certificate");
        }
        List<X509CRLHolder> crls;
        try {
            crls = readCrls(crlFile);
        } catch (IOException | RuntimeException e) {
            throw new CertificateException("revocation: CRL: " + e.getMessage(), e);
        }
        List<List<X509Certificate>> chains = new ArrayList<>();
        List<X509Certificate> start = new ArrayList<>();
        start.add(presented[0]);
        chains(start, presented, roots, chains);
        if (chains.isEmpty()) {
            throw new CertificateException("revocation: no chain to the CA");
        }
        CertificateException first = null;
        for (List<X509Certificate> chain : chains) {
            try {
                chainNotRevoked(crls, chain, now);
                return;
            } catch (CertificateException e) {
                if (first == null) {
                    first = e;
                }
            }
        }
        throw first;
    }

    /** Every chain from path's last certificate up to a pinned CA, through the certificates the peer sent. */
    private static void chains(List<X509Certificate> path, X509Certificate[] presented, X509Certificate[] roots,
            List<List<X509Certificate>> out) {
        if (path.size() > MAX_CHAIN || out.size() >= MAX_CHAIN) {
            return;
        }
        X509Certificate cert = path.get(path.size() - 1);
        for (X509Certificate root : roots) {
            if (issued(root, cert)) {
                List<X509Certificate> done = new ArrayList<>(path);
                done.add(root);
                out.add(done);
            }
        }
        for (int i = 1; i < presented.length; i++) {
            X509Certificate ca = presented[i];
            if (!path.contains(ca) && issued(ca, cert)) {
                List<X509Certificate> next = new ArrayList<>(path);
                next.add(ca);
                chains(next, presented, roots, out);
            }
        }
    }

    /** Whether issuer's subject is cert's issuer and issuer's key verifies cert. */
    private static boolean issued(X509Certificate issuer, X509Certificate cert) {
        if (!issuer.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
            return false;
        }
        try {
            cert.verify(issuer.getPublicKey(), BC);
            return true;
        } catch (GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    /** Checks each certificate of chain but the last (the pinned CA) against the first CRL from its issuer. */
    private static void chainNotRevoked(List<X509CRLHolder> crls, List<X509Certificate> chain, Instant now)
            throws CertificateException {
        for (int i = 0; i < chain.size() - 1; i++) {
            X509Certificate cert = chain.get(i);
            X509Certificate issuer = chain.get(i + 1);
            String what = i == 0 ? "the healer certificate" : "the intermediate CA " + Text.log(cert.getSubjectX500Principal().getName());
            byte[] issuerName = issuer.getSubjectX500Principal().getEncoded();
            X509CRLHolder crl = null;
            for (X509CRLHolder c : crls) {
                try {
                    if (java.util.Arrays.equals(c.getIssuer().getEncoded(), issuerName)) {
                        crl = c;
                        break;
                    }
                } catch (IOException e) {
                    // an issuer name that can't be encoded matches nothing
                }
            }
            if (crl == null) {
                if (i == 0) {
                    throw new CertificateException("revocation: the CRL is not from the healer certificate's issuer");
                }
                continue;
            }
            try {
                if (!crl.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(BC).build(issuer.getPublicKey()))) {
                    throw new CertificateException("revocation: CRL signature: not valid");
                }
            } catch (OperatorCreationException | CertException | RuntimeException e) {
                throw new CertificateException("revocation: CRL signature: " + e.getMessage(), e);
            }
            if (crl.getNextUpdate() != null && now.isAfter(crl.getNextUpdate().toInstant())) {
                throw new CertificateException("revocation: the CRL expired at " + crl.getNextUpdate().toInstant());
            }
            if (crl.getRevokedCertificate(cert.getSerialNumber()) != null) {
                throw new CertificateException("revocation: " + what + " is revoked");
            }
        }
    }

    /** Reads crlFile as the link will: an error if it holds no CRL that can be parsed. */
    public static void checkCrlFile(Path crlFile) throws IOException {
        readCrls(crlFile);
    }

    /** The CRLs in path: PEM blocks, each an X509 CRL, or else one DER CRL. */
    static List<X509CRLHolder> readCrls(Path path) throws IOException {
        byte[] data = Files.readAllBytes(path);
        String head = new String(data, 0, Math.min(data.length, 64), StandardCharsets.US_ASCII).stripLeading();
        if (!head.startsWith("-----BEGIN")) {
            return List.of(new X509CRLHolder(data));
        }
        List<X509CRLHolder> out = new ArrayList<>();
        try (Reader r = new java.io.InputStreamReader(new java.io.ByteArrayInputStream(data), StandardCharsets.US_ASCII);
                PEMParser p = new PEMParser(r)) {
            for (Object o; (o = p.readObject()) != null; ) {
                if (!(o instanceof X509CRLHolder crl)) {
                    throw new IOException("a PEM " + o.getClass().getSimpleName() + " block, not an X509 CRL");
                }
                out.add(crl);
            }
        }
        if (out.isEmpty()) {
            throw new IOException("no CRL found");
        }
        return out;
    }

    /**
     * A netty context over ctx with the profile set on every engine: TLS 1.3,
     * the one cipher suite, the given groups, the signature schemes, host name
     * checks (client), and ALPN h2 for gRPC.
     */
    public static SslContext profile(SSLContext ctx, boolean client, ClientAuth auth, List<String> groups) {
        ApplicationProtocolConfig alpn = new ApplicationProtocolConfig(
                ApplicationProtocolConfig.Protocol.ALPN,
                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                ApplicationProtocolNames.HTTP_2);
        SslContext base = new JdkSslContext(ctx, client, List.of(CIPHER), IdentityCipherSuiteFilter.INSTANCE, alpn,
                auth, new String[] {PROTOCOL}, false);
        String[] g = groups.toArray(String[]::new);
        String[] schemes = SIGNATURE_SCHEMES.toArray(String[]::new);
        return new DelegatingSslContext(base) {
            @Override
            protected void initEngine(SSLEngine engine) {
                SSLParameters p = engine.getSSLParameters();
                p.setProtocols(new String[] {PROTOCOL});
                p.setCipherSuites(new String[] {CIPHER});
                p.setNamedGroups(g);
                p.setSignatureSchemes(schemes);
                if (client) {
                    p.setEndpointIdentificationAlgorithm("HTTPS");
                }
                engine.setSSLParameters(p);
            }
        };
    }

    /** Whether cert carries id as a URI SAN. */
    public static boolean names(X509Certificate cert, String id) {
        try {
            Collection<List<?>> sans = cert.getSubjectAlternativeNames();
            if (sans == null) {
                return false;
            }
            for (List<?> san : sans) {
                if (san.size() >= 2 && Integer.valueOf(6).equals(san.get(0)) && id.equals(san.get(1))) {
                    return true;
                }
            }
        } catch (CertificateException e) {
            return false;
        }
        return false;
    }

    /**
     * BCJSSE's PKIX trust manager (chain and host name), then the healer's
     * identity, and the negotiated protocol and cipher suite, so no other
     * certificate from the same CA can pose as the healer.
     */
    static final class HealerTrust extends X509ExtendedTrustManager {
        private final X509ExtendedTrustManager pkix;
        private final String healerId;
        private final X509Certificate[] roots;
        private final Path crlFile;

        HealerTrust(X509ExtendedTrustManager pkix, String healerId, X509Certificate[] roots, Path crlFile) {
            this.pkix = pkix;
            this.healerId = healerId;
            this.roots = roots;
            this.crlFile = crlFile;
        }

        private void identity(X509Certificate[] chain, SSLSession hs) throws CertificateException {
            if (chain == null || chain.length == 0) {
                throw new CertificateException("healer identity: no server certificate");
            }
            if (!names(chain[0], healerId)) {
                throw new CertificateException("healer identity: the server certificate does not name " + healerId);
            }
            if (hs != null && (!PROTOCOL.equals(hs.getProtocol()) || !CIPHER.equals(hs.getCipherSuite()))) {
                throw new CertificateException("heals TLS profile: negotiated " + hs.getProtocol() + " " + hs.getCipherSuite());
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            pkix.checkServerTrusted(chain, authType, engine);
            identity(chain, engine == null ? null : engine.getHandshakeSession());
            if (crlFile != null) {
                notRevoked(crlFile, chain, roots, Instant.now());
            }
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            throw new CertificateException("heals: sockets are not used");
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("heals: a server must be checked with its engine (host name)");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
            throw new CertificateException("heals: the probe is never a TLS server");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
            throw new CertificateException("heals: the probe is never a TLS server");
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            throw new CertificateException("heals: the probe is never a TLS server");
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return pkix.getAcceptedIssuers();
        }
    }
}
