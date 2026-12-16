package dev.heals.internal;

import java.io.IOException;
import java.io.Writer;
import java.math.BigInteger;
import java.net.InetAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/** A throwaway PKI for tests: a CA and leaf certificates, ML-DSA-87 or ECDSA P-384, written as PEM. */
public final class TestPki {
    public enum Alg {
        MLDSA87,
        P384
    }

    private final Alg alg;
    private final KeyPair caKeys;
    private final X509Certificate ca;
    private final Path dir;
    private long serial = 2;

    public TestPki(Alg alg, Path dir) throws Exception {
        this.alg = alg;
        this.dir = dir;
        this.caKeys = keys(alg);
        X500Name name = new X500Name("CN=heals test CA");
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date.from(now.minusSeconds(60)),
                Date.from(now.plus(Duration.ofDays(1))), name, caKeys.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        this.ca = sign(b);
        write(dir.resolve("ca.crt"), ca);
    }

    public Path caFile() {
        return dir.resolve("ca.crt");
    }

    static KeyPair keys(Alg alg) throws Exception {
        if (alg == Alg.MLDSA87) {
            return KeyPairGenerator.getInstance("ML-DSA-87", Tls.BC).generateKeyPair();
        }
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC", Tls.BC);
        g.initialize(new ECGenParameterSpec("secp384r1"), new SecureRandom());
        return g.generateKeyPair();
    }

    private X509Certificate sign(JcaX509v3CertificateBuilder b) throws Exception {
        String sigAlg = alg == Alg.MLDSA87 ? "ML-DSA-87" : "SHA384withECDSA";
        return new JcaX509CertificateConverter().setProvider(Tls.BC)
                .getCertificate(b.build(new JcaContentSignerBuilder(sigAlg).setProvider(Tls.BC).build(caKeys.getPrivate())));
    }

    /** A leaf for name (files name.crt and name.key), with the URI SANs given, and localhost and 127.0.0.1. */
    public Path[] leaf(String name, boolean server, String... uris) throws Exception {
        KeyPair kp = keys(alg);
        Instant now = Instant.now();
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(ca, BigInteger.valueOf(serial++),
                Date.from(now.minusSeconds(60)), Date.from(now.plus(Duration.ofDays(1))), new X500Name("CN=" + name), kp.getPublic());
        List<GeneralName> sans = new ArrayList<>();
        for (String u : uris) {
            sans.add(new GeneralName(GeneralName.uniformResourceIdentifier, u));
        }
        if (server) {
            sans.add(new GeneralName(GeneralName.dNSName, "localhost"));
            sans.add(new GeneralName(GeneralName.iPAddress, InetAddress.getLoopbackAddress().getHostAddress()));
        }
        if (!sans.isEmpty()) {
            b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(sans.toArray(GeneralName[]::new)));
        }
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
        b.addExtension(Extension.extendedKeyUsage, false,
                new ExtendedKeyUsage(new KeyPurposeId[] {KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth}));
        X509Certificate cert = sign(b);
        Path crt = dir.resolve(name + ".crt");
        Path key = dir.resolve(name + ".key");
        write(crt, cert);
        write(key, kp.getPrivate());
        return new Path[] {crt, key};
    }

    static void write(Path p, Object o) throws IOException {
        try (Writer w = Files.newBufferedWriter(p); JcaPEMWriter pw = new JcaPEMWriter(w)) {
            pw.writeObject(o);
        }
    }
}
