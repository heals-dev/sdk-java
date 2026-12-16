#!/usr/bin/env bash
# Regenerates src/main/java/dev/heals/internal/v1 from proto/heals/v1/probe.proto.
# The proto is a copy of the heals protocol (heals-dev/app:
# protocol/heals/v1/probe.proto), kept in step by app's tools/sync-sdks.sh.
# Generated code is committed.
#
# protoc and protoc-gen-grpc-java come from Maven Central at pinned versions
# and are checked against their SHA-256 before they run. The Java package is
# set on a temporary copy of the proto (java_package, java_multiple_files);
# the wire package stays heals.v1.
set -euo pipefail
cd "$(dirname "$0")"
PROTOC_VERSION=4.37.0       # matches protobuf-java in pom.xml
GRPC_VERSION=1.86.0         # matches grpc-* in pom.xml
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)  plat=osx-aarch_64
    protoc_sha=35ab0a624e7168059c7e5793759b6ec3b72c87d76a0def27674c75e94df8ac40
    grpc_sha=ae63d686ca08012103cc4f6c553e04c7d63d62610442acf442ee32476fbb5b04 ;;
  Darwin-x86_64) plat=osx-x86_64
    protoc_sha=24190b7e9492827b331da0262c0d770d69b29bb6ce01b29c06cfb4c660469381
    grpc_sha=ae63d686ca08012103cc4f6c553e04c7d63d62610442acf442ee32476fbb5b04 ;;
  Linux-x86_64)  plat=linux-x86_64
    protoc_sha=c1a0b2f4ad929f6ab168eb7eb1af9b6be10c9ad634cc37f858ecc4ca3b9eb2f8
    grpc_sha=d3371fe26b3682a8c6b4d740e8db512e43cb5e80efdb7efe91b6b191bb1ce07e ;;
  Linux-aarch64) plat=linux-aarch_64
    protoc_sha=e159acc60ba684d665055e3f66040d48a5907ea8f9bf23fdecff744468f040e7
    grpc_sha=29f42e37d1929a646cc1ee8fba41ebb1d03c97e2fa6f322ff986caa7e0c7dd74 ;;
  *) echo "gen.sh: no pinned protoc for $(uname -s)-$(uname -m)"; exit 1 ;;
esac
central=https://repo1.maven.org/maven2
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fetch() { # url sha256 out
  # Retries: Maven Central sometimes refuses a CI runner for a moment.
  curl -sfL --retry 4 --retry-all-errors --retry-delay 5 -o "$3" "$1" || { echo "gen.sh: could not fetch $1"; exit 1; }
  echo "$2  $3" | shasum -a 256 -c - >/dev/null || { echo "gen.sh: checksum mismatch for $1"; exit 1; }
  chmod +x "$3"
}
fetch "$central/com/google/protobuf/protoc/$PROTOC_VERSION/protoc-$PROTOC_VERSION-$plat.exe" "$protoc_sha" "$tmp/protoc"
fetch "$central/io/grpc/protoc-gen-grpc-java/$GRPC_VERSION/protoc-gen-grpc-java-$GRPC_VERSION-$plat.exe" "$grpc_sha" "$tmp/protoc-gen-grpc-java"
# The well-known types (struct, timestamp) from the protobuf-java jar: the
# protoc binary on Maven Central carries no include files.
fetch "$central/com/google/protobuf/protobuf-java/$PROTOC_VERSION/protobuf-java-$PROTOC_VERSION.jar" \
  043e6078ef32c2d68f161e22740b6b5002800f4b850b6ed918381f241f49c781 "$tmp/protobuf-java.jar"
mkdir -p "$tmp/include"
unzip -q -o "$tmp/protobuf-java.jar" 'google/protobuf/struct.proto' 'google/protobuf/timestamp.proto' -d "$tmp/include"
mkdir -p "$tmp/proto/heals/v1"
sed 's|^package heals.v1;|package heals.v1;\n\noption java_package = "dev.heals.internal.v1";\noption java_multiple_files = true;\noption java_outer_classname = "ProbeProto";|' \
  proto/heals/v1/probe.proto > "$tmp/proto/heals/v1/probe.proto"
out=src/main/java
rm -rf "$out/dev/heals/internal/v1"
mkdir -p "$out"
"$tmp/protoc" -I "$tmp/proto" -I "$tmp/include" --java_out="$out" \
  --plugin=protoc-gen-grpc-java="$tmp/protoc-gen-grpc-java" --grpc-java_out="$out" \
  heals/v1/probe.proto
echo "generated $out/dev/heals/internal/v1"
