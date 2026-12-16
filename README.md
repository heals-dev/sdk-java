# heals Java SDK

The heals probe for Java services. Register the remedies your service allows,
report what goes wrong, and the healer can run those remedies for you:
signed by the healer, checked here first.

```java
import dev.heals.*;

Probe probe = Probe.create(Config.builder("checkout", "healer.internal:7443")
        .tls(ClientTls.load(Path.of("probe.crt"), Path.of("probe.key"), Path.of("ca.crt")))
        .healerKeys(Path.of("/etc/heals/healer.pub.json"))
        .build());

probe.remedy(Remedy.builder("quarantine_message")
        .level(2)
        .reversibility(Reversibility.REVERSIBLE)
        .description("Move the order at the head of the queue to the dead-letter list.")
        .apply(params -> orders.quarantineHead())
        .rollback(undo -> orders.restore((Order) undo))
        .build());

probe.start();

// Report what goes wrong; repeats of the same kind, source and subject
// become one incident.
probe.crash("worker", "orders", e);
probe.signal(Signal.builder("vital", "worker").subject("queue").severity(Severity.WARNING).build());
```

Java 21 or later. Dependencies: grpc-java (netty-shaded), protobuf-java and
BouncyCastle (bcprov, bctls, bcpkix, bcutil), all pinned in `pom.xml`.

- **Dials out.** The service opens no port. Mutual TLS with the heals profile:
  TLS 1.3 only, TLS_AES_256_GCM_SHA384 only, key exchange the P-384 +
  ML-KEM-1024 hybrid (`SecP384r1MLKEM1024`) or ML-KEM-1024 alone (CNSA 2.0);
  the probe never offers a classical group, so a healer without ML-KEM-1024
  is refused. Certificates are ML-DSA-87 or ECDSA P-384, both ways (RSA is
  not offered). JDK 21's own TLS has no ML-KEM group, so the link runs on
  BouncyCastle's JSSE provider (bctls 1.87), used as an instance: nothing is
  registered with `java.security.Security`, and the application's own TLS is
  left as it is. The healer's certificate must chain to your CA, match the
  host name, and carry the URI SAN `spiffe://heals.dev/healer`
  (`ClientTls.healerId` names another), so no other certificate from the same
  CA can pose as the healer. With a CRL,
  `ClientTls.load(cert, key, ca).crl(Path.of("ca.crl"))`, a revoked healer
  certificate is refused too: the file (PEM or DER) is read again on every
  connection, must be signed by the CA that issued the healer's certificate
  and not be past its next update, and one that can't be read or trusted
  fails the connection; it may hold more CRLs (PEM blocks), and an
  intermediate CA in the healer's chain is refused when its issuer's CRL
  there lists it. Every connection makes a full handshake (no TLS session is
  resumed), and a session lasts at most an hour (less a random tenth): it
  ends once no step of it is in flight and every result it sent is
  confirmed, or six minutes later regardless, even inside a send, and the
  probe reconnects, checking the certificate (and the CRL) again. Without TLS the probe connects only
  to a healer on loopback: a 127.0.0.0/8 or ::1 address, or a name whose
  every address is loopback (the probe then dials that address);
  `Probe.create` refuses any other address. Connecting and the healer's
  Welcome have a 10 s deadline, as does each send to the healer (one that
  stalls ends the session); a session with nothing from the healer for three
  heartbeat intervals ends too (the healer sets the interval, taken within 1
  to 60 s). A message from the healer may be at most 64 KiB, and its headers
  at most 64 KiB. The link takes no service config from DNS. More than 1000
  messages from the healer in a minute (counted across sessions; an ack that
  answers the probe's own send isn't counted) end the session, and the probe
  waits the maximum backoff before it reconnects.
- **The session is this connection's.** Each Hello carries 16 fresh random
  bytes; the probe drops a Welcome whose session id doesn't start with their
  hex, so a step signed for one connection never runs on another.
- **Signals are delivered.** Batches carry ids and are kept until the healer
  acknowledges them, and sent again after a reconnect: only the oldest at
  once, the ones behind it once the healer has acknowledged it. A retry ack
  sends a batch again at the next heartbeat. A batch is sent at most 5 times,
  then given up and counted as dropped. A batch carries at most 1 MiB; a
  signal over 64 KiB encoded is dropped and counted. When the buffer is full
  (1000 signals by default) the oldest signal of the fingerprint with the
  most signals buffered, within the kind and source with the most, is
  dropped and counted, so a flood of one error pushes out its own repeats.
  Keep a client's input out of the kind and source. At most 64 batches
  (`maxPending`) wait for an ack; while that many do, signals wait in the
  buffer. The reconnect backoff (0.5 s doubling to 30 s, with up to a quarter
  of jitter) starts over only after a session stayed up the maximum backoff.
  A healer before protocol 1.2 gets batches without ids, and nothing is kept.
  A batch that only reports dropped signals is sent once, without an id.
  One flush sends at most the signals buffered when it began; between its
  batches (and those of a resend) queued results go out first, and a
  heartbeat when one is due.
- **Signal data** is JSON-like (String, Number, Boolean, null, `byte[]` as
  base64, List, Map with String keys) and nests at most 16 levels; deeper data,
  or another type, is a `HealsException` from `signal`. NaN and ±Infinity go
  as the strings `"NaN"`, `"Infinity"` and `"-Infinity"`. Unpaired
  surrogates and NUL become U+FFFD. The kind, source and subject may not
  contain U+001F (the fingerprint's separator). A signal's time
  (`Signal.Builder.at`) outside what a protobuf Timestamp holds (years 1 to
  9999) goes as the time of reporting.
- **Treatments are checked here first**, in the order every heals probe uses:
  a valid signature from a pinned healer key (ML-DSA-87 or ECDSA P-384;
  Ed25519 is refused), this patient, not expired (expired more than 30 s
  ago, issued more than 30 s in the future, valid for more than 300 s, or
  issued before this probe started), issued for this link's session and not
  replayed. Nonces, rate limits and undo values age on the monotonic clock,
  and a forgotten nonce refuses every step that expires by then, so a wall
  clock stepped back or forward neither readmits a step nor locks steps out.
  Then a registered remedy, the kill switch off (`probe.setKillSwitch`,
  which never waits for a running step; it is read again right before the
  remedy runs), within the rate limit (6 a minute by default, counting steps
  refused by `validate`; `maxTreatmentsPerMinute(0)` refuses every step),
  and the remedy's own
  `validate`, which runs within the same deadline as the remedy. A remedy
  runs on a thread of its own with a deadline (10 s): at the deadline it is
  interrupted and reported `FAILED` with an undo ref, and if it still
  completes its undo is kept under that ref, so the healer can roll it back.
  An exception is reported as a failure, never a crash of your service. Undo
  data stays here, and an undo is used up when its rollback starts, so it
  never runs twice. At most 1000 undo values are kept, each for at most 24
  hours; a rollback of a forgotten reference is refused (`invalid_params`).
  Steps run one at a time; at most 4 are in flight, and a step past that is
  refused (`rate_limited`) at once, without running. After 10 bad
  signatures in a minute (a signed step sent again, expired, replayed or for
  another patient counts too) a step is refused (`rate_limited`) without its
  signature being checked, until the minute has passed. A step refused
  before its signature is checked has only its treatment id and step index
  read from its payload, at most its first 32 fields, never its params. A
  step refused past the session check (unknown remedy, kill switch, rate
  limit, params) spends its nonce. Refusals are logged sampled (the first
  and every 100th). A step holds its in-flight slot until its result is
  sent, kept or handed on.
- **Results are kept until the healer acknowledges them** (protocol 1.4).
  Every result names the session its step arrived on. It is kept from when it
  is made, sent or not, until a `ResultAck`; after a reconnect, right after
  the Welcome and before any batch, the kept results go out again, oldest
  first and unchanged. At most 16 are kept, none older than 10 minutes; past
  the count a refusal is given up first. A result of a step that ran and is
  given up unsent is rolled back here, newest first, unless another change
  was made after it (its undo would revert that too); then it is only
  logged. With a healer before 1.4 a result whose session ended before it
  went out is handled the same way, together with those of the session's
  steps still running (newest first); one sent on a session that ended
  before the healer answered a later heartbeat is logged as possibly
  undelivered.
- **Params arrive as JSON:** a read-only `Map<String, Object>` of strings,
  booleans, numbers as `Double`, null, List and Map.

Without `healerKeys` the probe reports signals but runs nothing.

**`heals doctor --smoke`.** To let the healer's operator check the whole
path with a real heal that changes nothing, offer the no-op remedy:

```java
probe.remedy(Remedy.smokeNoop());
```

`smoke_noop` has the descriptor every heals probe gives it (level 0,
reversible, domain Ops, blast radius Process), takes no params, and does
nothing, nor does its undo.

Logging goes through `System.Logger` (`dev.heals`, or `Config.logger`).
Strings from the healer are logged quoted and cut to 200 bytes. BouncyCastle's
JSSE logs, through `java.util.logging`, a warning for each entry of the JDK's
`jdk.certpath.disabledAlgorithms` it doesn't understand; it is harmless.

Status: v0, protocol 1.4 (the healer serves 1.3 and later). Not released yet.
Compared with the Go SDK: certificates are ML-DSA-87 or ECDSA P-384 only (no
RSA), ML-KEM-1024 alone is offered after the P-384 hybrid, a signal's kind,
source and subject may not contain U+001F.

A full example is `examples/checkout`: it reports payment failures and
registers `open_circuit`; `tools/dev/sdk-demo-java.sh` in heals-dev/app runs
it against a dev healer, which fixes it end to end.

## In this repository

| Path | What |
|---|---|
| `src/main/java/dev/heals` | The public API: `Probe`, `Config`, `ClientTls`, `Remedy`, `Signal` |
| `src/main/java/dev/heals/internal` | The heals protocol for Java: the admission checks, the fingerprint, the TLS profile and the probe link |
| `src/main/java/dev/heals/internal/v1` | Generated protocol code (protobuf-java, grpc-java), committed |
| `proto/` | A copy of the protocol definition; `gen.sh` regenerates `internal/v1` with a pinned, checksummed protoc |
| `src/test/resources/vectors.json` | The shared conformance vectors every heals probe and SDK must pass |
| `examples/checkout` | A small service that heals a failing payment gateway (one source file: run it with `java`, see its top) |

The protocol is defined in heals-dev/app (`protocol/`); `tools/sync-sdks.sh`
there copies the definition and the vectors into each SDK repository (this
one isn't in its list yet). `./mvnw verify` builds and tests; `tools/ci.sh`
runs the same checks as CI (`.github/workflows/ci.yml`, on every push and
pull request and weekly; Dependabot proposes dependency and action updates):
generated code up to date, the build with strict
checksums and warnings as errors, the tests, the example compiled against the
build, and every resolved dependency
checked against the OSV vulnerability database. The Maven wrapper downloads
Maven 3.10.3 and checks its SHA-256 before use.
