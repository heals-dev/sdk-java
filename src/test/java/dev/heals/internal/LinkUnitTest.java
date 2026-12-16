package dev.heals.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.heals.internal.v1.ProbeMessage;
import dev.heals.internal.v1.Signal;
import dev.heals.internal.v1.SignalBatch;
import java.io.IOException;
import java.net.InetAddress;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

class LinkUnitTest {
    static Signal sig(String source, String subject) {
        return Signal.newBuilder().setId(source + "/" + subject).setType("heals.signal.vital").setSource(source)
                .setSubject(subject).setPatient("checkout").setFingerprint(Fingerprint.of("checkout", "vital", source, subject)).build();
    }

    @Test
    void aFullBufferDropsTheFloodsOwnRepeats() throws Exception {
        Link.Config c = new Link.Config();
        c.patient = "checkout";
        c.maxBuffer = 4;
        c.flushEvery = Duration.ofMillis(20);
        Link l = new Link(c);
        l.enqueue(sig("db", "primary"));
        l.enqueue(sig("worker", "q"));
        l.enqueue(sig("worker", "q"));
        l.enqueue(sig("worker", "q"));
        l.enqueue(sig("worker", "q")); // a fifth: one of the flood's goes
        assertEquals(4, l.stats().buffered());
        assertEquals(1, l.stats().dropped());
        try (FakeHealer h = new FakeHealer()) {
            c.addr = h.addr();
            l.start();
            ProbeMessage m = h.next(x -> x.hasSignals(), Duration.ofSeconds(10));
            assertNotNull(m);
            SignalBatch b = m.getSignals();
            assertEquals(1, b.getDropped());
            assertEquals(List.of("db", "worker", "worker", "worker"), b.getSignalsList().stream().map(Signal::getSource).toList());
        } finally {
            l.close();
        }
    }

    @Test
    void aFloodWithAVaryingSubjectPushesOutOnlyItsOwnKindAndSource() {
        Link.Config c = new Link.Config();
        c.maxBuffer = 3;
        Link l = new Link(c);
        l.enqueue(sig("db", "primary"));
        for (int i = 0; i < 10; i++) {
            l.enqueue(sig("api", "client-" + i));
        }
        assertEquals(3, l.stats().buffered());
        assertEquals(8, l.stats().dropped());
        l.close();
    }

    @Test
    void anOversizedSignalIsDroppedWhenEnqueued() {
        Link l = new Link(new Link.Config());
        l.enqueue(sig("db", "x".repeat(Link.MAX_SIGNAL_BYTES)));
        assertEquals(0, l.stats().buffered());
        assertEquals(1, l.stats().dropped());
        l.close();
    }

    @Test
    void plaintextIsOnlyForLoopback() throws IOException {
        assertEquals(InetAddress.getByName("127.0.0.1"), Link.plaintextTarget("127.0.0.1:7443", null).getAddress());
        assertEquals(InetAddress.getByName("::1"), Link.plaintextTarget("[::1]:7443", null).getAddress());
        assertThrows(IOException.class, () -> Link.plaintextTarget("10.1.2.3:7443", null));
        assertThrows(IOException.class, () -> Link.plaintextTarget("[2001:db8::1]:7443", null));
        Link.Resolver mixed = h -> List.of(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("192.0.2.1"));
        assertThrows(IOException.class, () -> Link.plaintextTarget("healer:7443", mixed));
        Link.Resolver local = h -> List.of(InetAddress.getByName("127.0.0.5"));
        assertEquals(InetAddress.getByName("127.0.0.5"), Link.plaintextTarget("healer:7443", local).getAddress());
        assertThrows(IllegalArgumentException.class, () -> Link.split("::1:7443"));
        assertThrows(IllegalArgumentException.class, () -> Link.split("host:0"));
    }

    @Test
    void versions() {
        assertTrue(Link.atLeast("1.4", 1, 4));
        assertTrue(Link.atLeast("1.10", 1, 4));
        assertTrue(Link.atLeast("2.0", 1, 4));
        assertFalse(Link.atLeast("1.3", 1, 4));
        assertFalse(Link.atLeast("", 1, 4));
        assertFalse(Link.atLeast("1", 1, 4));
        assertFalse(Link.atLeast("x.y", 1, 4));
        assertTrue(Link.acknowledges("1.2"));
        assertFalse(Link.acknowledges(""));
        assertFalse(Link.acknowledges("2.0"));
    }

    @Test
    void aSessionBelongsToTheNonceOfItsHello() {
        byte[] nonce = new byte[16];
        nonce[0] = 7;
        String hex = HexFormat.of().formatHex(nonce);
        assertTrue(Link.ownSession(hex + ".abc", nonce));
        assertFalse(Link.ownSession(hex + "abc", nonce));
        assertFalse(Link.ownSession("00" + hex.substring(2) + ".abc", nonce));
        assertFalse(Link.ownSession(hex + ".abc", new byte[8]));
    }

    @Test
    void heartbeatIsBounded() {
        assertEquals(Duration.ofSeconds(1), Link.heartbeat(dev.heals.internal.v1.Welcome.newBuilder().setHeartbeatSeconds(1).build()));
        assertEquals(Duration.ofSeconds(60), Link.heartbeat(dev.heals.internal.v1.Welcome.newBuilder().setHeartbeatSeconds(100000).build()));
        // 0 (unset) is taken as 1 s, as every heals SDK does; uint32's largest is capped, not read as negative.
        assertEquals(Duration.ofSeconds(1), Link.heartbeat(dev.heals.internal.v1.Welcome.getDefaultInstance()));
        assertEquals(Duration.ofSeconds(60), Link.heartbeat(dev.heals.internal.v1.Welcome.newBuilder().setHeartbeatSeconds(-1).build()));
    }
}
