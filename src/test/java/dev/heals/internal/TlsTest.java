package dev.heals.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Real TLS handshakes over loopback, between the probe's link and a gRPC
 * server on BouncyCastle JSSE: the probe connects only with an ML-KEM-1024
 * group (the P-384 hybrid or ML-KEM-1024 alone), TLS 1.3 and
 * TLS_AES_256_GCM_SHA384, with ML-DSA-87 or P-384 certificates both ways;
 * a classical-only server, or a healer certificate that doesn't name the
 * healer or doesn't chain to the CA, is refused.
 */
class TlsTest {
    static final String PATIENT_ID = "spiffe://heals.dev/patient/checkout";

    @TempDir
    Path dir;

    record Setup(Tls.Material healer, Tls.Material probe) {}

    Setup pki(TestPki.Alg alg, String... healerUris) throws Exception {
        TestPki pki = new TestPki(alg, dir);
        Path[] h = pki.leaf("healer", true, healerUris);
        Path[] p = pki.leaf("probe", false, PATIENT_ID);
        return new Setup(Tls.load(h[0], h[1], pki.caFile()), Tls.load(p[0], p[1], pki.caFile()));
    }

    static Link link(String addr, Tls.Material probe) {
        return link(addr, probe, null);
    }

    static Link link(String addr, Tls.Material probe, Path crl) {
        Link.Config c = new Link.Config();
        c.addr = addr;
        c.patient = "checkout";
        c.tls = () -> Tls.client(probe, Tls.HEALER_ID, crl);
        c.minBackoff = Duration.ofMillis(100);
        c.maxBackoff = Duration.ofMillis(200);
        c.welcomeTimeout = Duration.ofSeconds(5);
        Link l = new Link(c);
        l.start();
        return l;
    }

    static boolean ready(Link l, Duration within) throws InterruptedException {
        long deadline = System.nanoTime() + within.toNanos();
        while (System.nanoTime() < deadline) {
            if (l.stats().status().equals("ready")) {
                return true;
            }
            Thread.sleep(25);
        }
        return false;
    }

    void connects(TestPki.Alg alg, List<String> serverGroups) throws Exception {
        Setup s = pki(alg, Tls.HEALER_ID);
        try (FakeHealer h = new FakeHealer(s.healer(), serverGroups)) {
            Link l = link("localhost:" + h.port(), s.probe());
            try {
                assertTrue(ready(l, Duration.ofSeconds(10)), "the link should be ready");
                assertNotNull(h.lastPeer);
                assertEquals("TLSv1.3", h.lastPeer.getProtocol());
                assertEquals("TLS_AES_256_GCM_SHA384", h.lastPeer.getCipherSuite());
                X509Certificate peer = (X509Certificate) h.lastPeer.getPeerCertificates()[0];
                assertTrue(Tls.names(peer, PATIENT_ID), "the healer sees the probe's patient identity");
            } finally {
                l.close();
            }
        }
    }

    void refused(Setup s, List<String> serverGroups) throws Exception {
        try (FakeHealer h = new FakeHealer(s.healer(), serverGroups)) {
            Link l = link("localhost:" + h.port(), s.probe());
            try {
                assertTrue(!ready(l, Duration.ofSeconds(3)), "the link must not come up");
                assertNull(h.hellos.poll(), "no Hello reaches the server");
            } finally {
                l.close();
            }
        }
    }

    @Test
    void hybridGroupWithP384Certificates() throws Exception {
        connects(TestPki.Alg.P384, List.of("SecP384r1MLKEM1024"));
    }

    @Test
    void hybridGroupWithMlDsa87Certificates() throws Exception {
        connects(TestPki.Alg.MLDSA87, List.of("SecP384r1MLKEM1024"));
    }

    @Test
    void mlKem1024AloneWithMlDsa87Certificates() throws Exception {
        connects(TestPki.Alg.MLDSA87, List.of("MLKEM1024"));
    }

    @Test
    void classicalP384ServerIsRefused() throws Exception {
        refused(pki(TestPki.Alg.P384, Tls.HEALER_ID), List.of("secp384r1"));
    }

    @Test
    void x25519AndWeakerPqServersAreRefused() throws Exception {
        refused(pki(TestPki.Alg.P384, Tls.HEALER_ID), List.of("x25519", "secp256r1", "X25519MLKEM768", "MLKEM768"));
    }

    @Test
    void healerCertificateWithoutTheHealerIdIsRefused() throws Exception {
        refused(pki(TestPki.Alg.P384, "spiffe://heals.dev/patient/other"), List.of("SecP384r1MLKEM1024"));
    }

    @Test
    void healerCertificateFromAnotherCaIsRefused() throws Exception {
        Setup ours = pki(TestPki.Alg.P384, Tls.HEALER_ID);
        Path other = dir.resolve("other");
        java.nio.file.Files.createDirectories(other);
        TestPki theirs = new TestPki(TestPki.Alg.P384, other);
        Path[] h = theirs.leaf("healer", true, Tls.HEALER_ID);
        Tls.Material healer = Tls.load(h[0], h[1], dir.resolve("ca.crt")); // trusts our probes
        refused(new Setup(healer, ours.probe()), List.of("SecP384r1MLKEM1024"));
    }

    @Test
    void healerNameMustMatchTheCertificate() throws Exception {
        Setup s = pki(TestPki.Alg.P384, Tls.HEALER_ID);
        try (FakeHealer h = new FakeHealer(s.healer(), List.of("SecP384r1MLKEM1024"))) {
            // 127.0.0.2 is loopback but not in the certificate.
            Link l = link("127.0.0.2:" + h.port(), s.probe());
            try {
                assertTrue(!ready(l, Duration.ofSeconds(3)));
            } finally {
                l.close();
            }
        }
    }

    // ---- Revocation (CRL) -------------------------------------------------------------

    /** Whether the link comes up against healer with crl. */
    boolean upWith(Setup s, Path crl) throws Exception {
        try (FakeHealer h = new FakeHealer(s.healer(), List.of("SecP384r1MLKEM1024"))) {
            Link l = link("localhost:" + h.port(), s.probe(), crl);
            try {
                return ready(l, Duration.ofSeconds(4));
            } finally {
                l.close();
            }
        }
    }

    @Test
    void aRevokedHealerCertificateIsRefusedAndTheCrlIsReadOnEveryConnection() throws Exception {
        TestPki pki = new TestPki(TestPki.Alg.MLDSA87, dir);
        Path[] h = pki.leaf("healer", true, Tls.HEALER_ID);
        Path[] p = pki.leaf("probe", false, PATIENT_ID);
        Setup s = new Setup(Tls.load(h[0], h[1], pki.caFile()), Tls.load(p[0], p[1], pki.caFile()));
        Path crl = dir.resolve("ca.crl");
        java.nio.file.Files.writeString(crl, pki.crl(java.time.Instant.now().plusSeconds(3600), java.math.BigInteger.valueOf(999)));
        try (FakeHealer healer = new FakeHealer(s.healer(), List.of("SecP384r1MLKEM1024"))) {
            Link l = link("localhost:" + healer.port(), s.probe(), crl);
            try {
                assertTrue(ready(l, Duration.ofSeconds(10)), "a CRL that doesn't list the healer lets it in");
                // Revoked meanwhile: the next connection reads the new CRL and is refused.
                java.nio.file.Files.writeString(crl, pki.crl(java.time.Instant.now().plusSeconds(3600), TestPki.serial(h[0])));
                int hellos = healer.hellos.size();
                healer.hangUp();
                Thread.sleep(2000);
                assertEquals(hellos, healer.hellos.size(), "no session with a revoked healer");
                assertTrue(!l.stats().status().equals("ready"));
            } finally {
                l.close();
            }
        }
    }

    @Test
    void aCrlThatCantBeTrustedFailsTheConnection() throws Exception {
        TestPki pki = new TestPki(TestPki.Alg.P384, dir);
        Path[] h = pki.leaf("healer", true, Tls.HEALER_ID);
        Path[] p = pki.leaf("probe", false, PATIENT_ID);
        Setup s = new Setup(Tls.load(h[0], h[1], pki.caFile()), Tls.load(p[0], p[1], pki.caFile()));
        java.time.Instant later = java.time.Instant.now().plusSeconds(3600);

        Path expired = dir.resolve("expired.crl");
        java.nio.file.Files.writeString(expired, pki.crl(java.time.Instant.now().minusSeconds(5)));
        assertTrue(!upWith(s, expired), "a CRL past its next update");

        Path other = dir.resolve("other");
        java.nio.file.Files.createDirectories(other);
        Path foreign = dir.resolve("foreign.crl");
        java.nio.file.Files.writeString(foreign, new TestPki(TestPki.Alg.P384, other).crl(later));
        assertTrue(!upWith(s, foreign), "a CRL from another CA");

        Path gone = dir.resolve("gone.crl");
        assertTrue(!upWith(s, gone), "a CRL that can't be read");
        java.nio.file.Files.writeString(gone, "not a CRL");
        assertTrue(!upWith(s, gone), "a CRL that can't be parsed");

        Path good = dir.resolve("good.crl");
        java.nio.file.Files.writeString(good, pki.crl(later));
        assertTrue(upWith(s, good), "the same setup with a good CRL connects");
        // DER works too.
        Path der = dir.resolve("good.der");
        java.nio.file.Files.write(der, Tls.readCrls(good).get(0).getEncoded());
        assertTrue(upWith(s, der), "a DER CRL");
    }

    @Test
    void anIntermediateCaItsIssuerRevokedIsRefused() throws Exception {
        TestPki root = new TestPki(TestPki.Alg.P384, dir);
        Path interDir = dir.resolve("inter");
        java.nio.file.Files.createDirectories(interDir);
        TestPki inter = new TestPki(TestPki.Alg.P384, interDir, root, "heals test intermediate");
        Path[] h = inter.leaf("healer", true, Tls.HEALER_ID);
        Path[] p = root.leaf("probe", false, PATIENT_ID);
        Setup s = new Setup(Tls.load(h[0], h[1], root.caFile()), Tls.load(p[0], p[1], root.caFile()));
        java.time.Instant later = java.time.Instant.now().plusSeconds(3600);

        Path crl = dir.resolve("chain.crl");
        java.nio.file.Files.writeString(crl, inter.crl(later) + root.crl(later));
        assertTrue(upWith(s, crl), "neither CRL lists anything in the chain");

        java.nio.file.Files.writeString(crl, inter.crl(later) + root.crl(later, inter.ca().getSerialNumber()));
        assertTrue(!upWith(s, crl), "the root's CRL lists the intermediate");

        java.nio.file.Files.writeString(crl, root.crl(later));
        assertTrue(!upWith(s, crl), "no CRL from the healer certificate's own issuer");
    }

    @Test
    void clientTlsChecksTheCrlFileWhenGiven() throws Exception {
        TestPki pki = new TestPki(TestPki.Alg.P384, dir);
        Path[] p = pki.leaf("probe", false, PATIENT_ID);
        dev.heals.ClientTls t = dev.heals.ClientTls.load(p[0], p[1], pki.caFile());
        org.junit.jupiter.api.Assertions.assertThrows(dev.heals.HealsException.class, () -> t.crl(dir.resolve("missing.crl")));
        Path crl = dir.resolve("ca.crl");
        java.nio.file.Files.writeString(crl, pki.crl(java.time.Instant.now().plusSeconds(60)));
        assertNotNull(t.crl(crl).healerId("spiffe://example.org/healer"));
    }
}
