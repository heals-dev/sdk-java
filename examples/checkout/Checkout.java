// checkout is a tiny service for the heals polyglot playground, the same as
// sdk-go's examples/checkout. Its FAULT environment variable makes it
// misbehave, so heals has something to heal:
//
//   FAULT=crash    throw a few seconds after starting (a crash loop on Kubernetes)
//   FAULT=oom      allocate memory until the JVM runs out of heap
//   FAULT=gateway  the payment gateway fails; every order errors until the
//                  circuit is opened (healed through the Java SDK)
//   (unset)        serve /healthz and /checkout normally (on PORT, default 8080)
//
// With HEALS_HEALER set, checkout runs the heals Java SDK: it reports payment
// failures as signals and registers one remedy, open_circuit, which sends
// payments to the fallback queue. HEALS_HEALER_KEY pins the healer's public
// key; without it the probe reports but runs nothing.
//
// Run from the repository root (Java 21 runs the single source file):
//
//   ./mvnw -q -DskipTests package
//   ./mvnw -q dependency:build-classpath -Dmdep.includeScope=runtime -Dmdep.outputFile=target/classpath.txt
//   FAULT=gateway HEALS_HEALER=127.0.0.1:7443 \
//     HEALS_HEALER_KEY=../app/tools/dev/keys/healer.pub.json \
//     java -cp "target/classes:$(cat target/classpath.txt)" examples/checkout/Checkout.java

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.heals.Config;
import dev.heals.HealsException;
import dev.heals.Probe;
import dev.heals.Remedy;
import dev.heals.Reversibility;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

public final class Checkout {
    /** Open when payments go to the fallback queue instead of the gateway. */
    static final AtomicBoolean circuit = new AtomicBoolean();

    static final Exception GATEWAY = new IOException("payment gateway: connection refused (injected fault)");

    static void log(String msg) {
        System.out.println(Instant.now() + " " + msg);
    }

    /** Charges through the gateway, or queues the payment when the circuit is open. */
    static Exception pay(boolean gatewayDown) {
        if (circuit.get()) {
            return null; // queued for the fallback; settled later
        }
        return gatewayDown ? GATEWAY : null;
    }

    public static void main(String[] args) throws Exception {
        String fault = System.getenv().getOrDefault("FAULT", "");
        log("checkout starting, fault=\"" + fault + "\"");
        switch (fault) {
            case "crash" -> Thread.ofPlatform().start(() -> {
                sleep(3000);
                // Uncaught on a non-daemon thread would leave main running: exit as a crash.
                new IllegalStateException("checkout: cannot reach the order database (injected fault)").printStackTrace();
                Runtime.getRuntime().halt(2);
            });
            case "oom" -> Thread.ofPlatform().daemon().start(Checkout::leak);
            default -> {}
        }
        boolean gatewayDown = fault.equals("gateway");

        Probe probe = startProbe();

        // Background traffic: one order every 500 ms, failures reported.
        var orders = Executors.newSingleThreadScheduledExecutor();
        orders.scheduleAtFixedRate(() -> {
            Exception err = pay(gatewayDown);
            if (err != null && probe != null) {
                try {
                    probe.crash("payments-gateway", "checkout", err);
                } catch (HealsException ignored) {
                    // a signal that can't be sent; nothing to do here
                }
            }
        }, 500, 500, TimeUnit.MILLISECONDS);

        String port = System.getenv().getOrDefault("PORT", "8080");
        HttpServer server = HttpServer.create(new InetSocketAddress(Integer.parseInt(port)), 0);
        server.createContext("/healthz", ex -> reply(ex, 200, "ok\n"));
        server.createContext("/checkout", ex -> {
            Exception err = pay(gatewayDown);
            if (err != null) {
                reply(ex, 502, err.getMessage() + "\n");
            } else {
                reply(ex, 200, "{\"status\":\"paid\"}\n");
            }
        });
        server.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.stop(0);
            orders.shutdownNow();
            if (probe != null) {
                probe.close();
            }
        }));
    }

    static Probe startProbe() throws HealsException {
        String addr = System.getenv("HEALS_HEALER");
        if (addr == null || addr.isEmpty()) {
            return null;
        }
        Config.Builder cfg = Config.builder("checkout", addr);
        String key = System.getenv("HEALS_HEALER_KEY");
        if (key != null && !key.isEmpty()) {
            cfg.healerKeys(Path.of(key));
        }
        Probe probe = Probe.create(cfg.build());
        probe.remedy(Remedy.builder("open_circuit")
                .level(2)
                .reversibility(Reversibility.REVERSIBLE)
                .description("Send payments to the fallback queue instead of the gateway.")
                .apply(params -> {
                    boolean was = circuit.getAndSet(true);
                    log("heals: circuit opened (was open: " + was + ")");
                    return was;
                })
                .rollback(undo -> {
                    circuit.set((Boolean) undo);
                    log("heals: circuit restored to open=" + undo);
                })
                .build());
        probe.start();
        return probe;
    }

    static void reply(HttpExchange ex, int status, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, b.length);
        try (var out = ex.getResponseBody()) {
            out.write(b);
        }
    }

    /** Keeps memory reachable so the JVM runs out of heap. */
    static void leak() {
        List<byte[]> hoard = new ArrayList<>();
        while (true) {
            byte[] chunk = new byte[8 << 20];
            for (int i = 0; i < chunk.length; i++) {
                chunk[i] = (byte) i;
            }
            hoard.add(chunk);
            sleep(100);
        }
    }

    static void sleep(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
