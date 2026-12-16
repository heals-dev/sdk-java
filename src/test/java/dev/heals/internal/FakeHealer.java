package dev.heals.internal;

import com.google.protobuf.ByteString;
import com.google.protobuf.Struct;
import com.google.protobuf.Timestamp;
import com.google.protobuf.Value;
import dev.heals.internal.v1.Action;
import dev.heals.internal.v1.BatchAck;
import dev.heals.internal.v1.HealerMessage;
import dev.heals.internal.v1.Heartbeat;
import dev.heals.internal.v1.Hello;
import dev.heals.internal.v1.ProbeLinkGrpc;
import dev.heals.internal.v1.ProbeMessage;
import dev.heals.internal.v1.ResultAck;
import dev.heals.internal.v1.SignedEnvelope;
import dev.heals.internal.v1.TreatmentRequest;
import dev.heals.internal.v1.TreatmentStep;
import dev.heals.internal.v1.Welcome;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerInterceptors;
import io.grpc.Status;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.grpc.netty.shaded.io.netty.handler.ssl.ClientAuth;
import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * A healer for tests: serves ProbeLink on loopback (plaintext, or TLS with
 * the heals profile and the groups given), answers Hello with a Welcome for
 * that connection, acknowledges batches and results (switchable), answers
 * heartbeats, records what the probe sends, and signs treatment steps with
 * its own ML-DSA-87 key.
 */
public final class FakeHealer implements AutoCloseable {
    public final LinkedBlockingQueue<ProbeMessage> received = new LinkedBlockingQueue<>();
    public final LinkedBlockingQueue<Hello> hellos = new LinkedBlockingQueue<>();
    public volatile String protocolVersion = "1.4";
    public volatile boolean ackBatches = true;
    public volatile boolean ackResults = true;
    /** When set, Welcome names a session that is not this connection's. */
    public volatile boolean foreignSession;
    public volatile int heartbeatSeconds = 15;
    public volatile int maxBatchSize = 500;
    public volatile SSLSession lastPeer;
    /** When cleared, heartbeats are not answered. */
    public volatile boolean answerHeartbeats = true;
    /** When set, the healer reads nothing after a Hello (it withholds HTTP/2 window). */
    public volatile boolean stopReading;
    /** How long the healer takes over each signal batch it reads. */
    public volatile Duration readDelay = Duration.ZERO;

    private final Server server;
    private final AsymmetricCipherKeyPair signing;
    private final SecureRandom random = new SecureRandom();
    private final AtomicLong treatments = new AtomicLong();
    private volatile StreamObserver<HealerMessage> out;
    private volatile String session = "";

    /** Plaintext on 127.0.0.1. */
    public FakeHealer() throws Exception {
        this(null, null);
    }

    /** TLS with the heals profile, offering groups; material is the healer's certificate and the CA of probes. */
    public FakeHealer(Tls.Material material, List<String> groups) throws Exception {
        MLDSAKeyPairGenerator g = new MLDSAKeyPairGenerator();
        g.init(new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_87));
        signing = g.generateKeyPair();
        NettyServerBuilder b = NettyServerBuilder.forAddress(new InetSocketAddress("127.0.0.1", 0));
        if (material != null) {
            SSLContext ctx = SSLContext.getInstance(Tls.PROTOCOL, Tls.BCJSSE);
            ctx.init(Tls.keyManagers(material).getKeyManagers(), new TrustManager[] {Tls.trustManager(material.roots())},
                    new SecureRandom());
            b.sslContext(Tls.profile(ctx, false, ClientAuth.REQUIRE, groups));
        }
        ServerInterceptor peer = new ServerInterceptor() {
            @Override
            public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata h, ServerCallHandler<Q, R> next) {
                lastPeer = call.getAttributes().get(Grpc.TRANSPORT_ATTR_SSL_SESSION);
                return next.startCall(call, h);
            }
        };
        server = b.addService(ServerInterceptors.intercept(new Service(), peer)).build().start();
    }

    public String addr() {
        return "127.0.0.1:" + server.getPort();
    }

    public int port() {
        return server.getPort();
    }

    public String session() {
        return session;
    }

    /** Writes the public signing key in the healer's key file format; returns its path. */
    public Path writeKey(Path dir, String keyId) throws Exception {
        byte[] pub = ((MLDSAPublicKeyParameters) signing.getPublic()).getEncoded();
        Path p = dir.resolve(keyId + ".pub.json");
        Files.writeString(p, "{\"key_id\":\"" + keyId + "\",\"algorithm\":\"ml-dsa-87\",\"public\":\""
                + Base64.getEncoder().encodeToString(pub) + "\"}", StandardCharsets.UTF_8);
        return p;
    }

    /** A step for this healer's current session, valid for a minute. */
    public TreatmentStep.Builder step(String patient, String remedy) {
        Instant now = Instant.now();
        byte[] nonce = new byte[16];
        random.nextBytes(nonce);
        return TreatmentStep.newBuilder()
                .setTreatmentId("tr-" + treatments.incrementAndGet())
                .setStepIndex(0)
                .setPatient(patient)
                .setAction(Action.ACTION_APPLY)
                .setRemedy(remedy)
                .setParams(Struct.getDefaultInstance())
                .setIssuedAt(ts(now))
                .setExpiresAt(ts(now.plus(Duration.ofSeconds(60))))
                .setNonce(ByteString.copyFrom(nonce))
                .setSessionId(session);
    }

    public static Struct params(Map<String, String> m) {
        Struct.Builder b = Struct.newBuilder();
        m.forEach((k, v) -> b.putFields(k, Value.newBuilder().setStringValue(v).build()));
        return b.build();
    }

    public SignedEnvelope sign(TreatmentStep step, String keyId) {
        byte[] payload = step.toByteArray();
        MLDSASigner s = new MLDSASigner();
        s.init(true, signing.getPrivate());
        s.update(payload, 0, payload.length);
        try {
            return SignedEnvelope.newBuilder().setPayload(ByteString.copyFrom(payload)).setKeyId(keyId)
                    .setSignature(ByteString.copyFrom(s.generateSignature())).setAlgorithm(Admission.MLDSA87).build();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public void treat(SignedEnvelope env) {
        send(HealerMessage.newBuilder().setTreatment(TreatmentRequest.newBuilder().setEnvelope(env)).build());
    }

    public synchronized void send(HealerMessage m) {
        StreamObserver<HealerMessage> o = out;
        if (o != null) {
            o.onNext(m);
        }
    }

    /** Ends the current stream with an error, as a dropped connection would. */
    public synchronized void hangUp() {
        StreamObserver<HealerMessage> o = out;
        out = null;
        if (o != null) {
            o.onError(Status.UNAVAILABLE.withDescription("test hang-up").asRuntimeException());
        }
    }

    /** The next message the probe sent that matches, within the timeout; null if none. */
    public ProbeMessage next(Predicate<ProbeMessage> match, Duration timeout) throws InterruptedException {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            long left = deadline - System.nanoTime();
            if (left <= 0) {
                return null;
            }
            ProbeMessage m = received.poll(left, TimeUnit.NANOSECONDS);
            if (m != null && match.test(m)) {
                return m;
            }
        }
    }

    @Override
    public void close() {
        server.shutdownNow();
        try {
            server.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    static Timestamp ts(Instant t) {
        return Timestamp.newBuilder().setSeconds(t.getEpochSecond()).setNanos(t.getNano()).build();
    }

    private final class Service extends ProbeLinkGrpc.ProbeLinkImplBase {
        @Override
        public StreamObserver<ProbeMessage> connect(StreamObserver<HealerMessage> o) {
            ServerCallStreamObserver<HealerMessage> call = (ServerCallStreamObserver<HealerMessage>) o;
            call.disableAutoRequest();
            call.request(1);
            return new StreamObserver<ProbeMessage>() {
                @Override
                public void onNext(ProbeMessage m) {
                    received.add(m);
                    try {
                        handle(m);
                    } finally {
                        if (!stopReading) {
                            call.request(1);
                        }
                    }
                }

                private void handle(ProbeMessage m) {
                    if (m.hasSignals() && !readDelay.isZero()) {
                        try {
                            Thread.sleep(readDelay.toMillis());
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    synchronized (FakeHealer.this) {
                        switch (m.getBodyCase()) {
                            case HELLO -> {
                                Hello h = m.getHello();
                                hellos.add(h);
                                byte[] tail = new byte[16];
                                random.nextBytes(tail);
                                String prefix = foreignSession ? HexFormat.of().formatHex(tail) : HexFormat.of().formatHex(h.getProbeNonce().toByteArray());
                                session = prefix + "." + HexFormat.of().formatHex(tail);
                                out = o;
                                o.onNext(HealerMessage.newBuilder().setWelcome(Welcome.newBuilder()
                                        .setSessionId(session).setServerTime(ts(Instant.now()))
                                        .setMaxBatchSize(maxBatchSize).setHeartbeatSeconds(heartbeatSeconds)
                                        .setProtocolVersion(protocolVersion)).build());
                            }
                            case SIGNALS -> {
                                if (ackBatches && m.getSignals().getBatchId() > 0 && o == out) {
                                    o.onNext(HealerMessage.newBuilder().setBatchAck(BatchAck.newBuilder()
                                            .setBatchId(m.getSignals().getBatchId())
                                            .setAccepted(m.getSignals().getSignalsCount())).build());
                                }
                            }
                            case TREATMENT_RESULT -> {
                                if (ackResults && Link.atLeast(protocolVersion, 1, 4) && o == out) {
                                    o.onNext(HealerMessage.newBuilder().setResultAck(ResultAck.newBuilder()
                                            .setTreatmentId(m.getTreatmentResult().getTreatmentId())
                                            .setStepIndex(m.getTreatmentResult().getStepIndex())).build());
                                }
                            }
                            case HEARTBEAT -> {
                                if (o == out && answerHeartbeats) {
                                    o.onNext(HealerMessage.newBuilder().setHeartbeat(Heartbeat.newBuilder().setAt(ts(Instant.now()))).build());
                                }
                            }
                            default -> {}
                        }
                    }
                }

                @Override
                public void onError(Throwable t) {}

                @Override
                public void onCompleted() {
                    try {
                        o.onCompleted();
                    } catch (RuntimeException e) {
                        // already closed
                    }
                }
            };
        }
    }
}
