#!/usr/bin/env bash
# The checks CI runs: the generated protocol code is up to date, a build with
# every compiler warning an error and strict checksums on every download, the
# tests, the example compiled, and a known-vulnerability check of every resolved dependency
# (runtime and test) against the OSV database (osv.dev; Maven ecosystem).
#
# OWASP dependency-check is not used: it downloads the whole NVD first, which
# is slow and needs an API key to be practical. OSV covers the GitHub
# advisory database, which is where grpc-java, protobuf-java, BouncyCastle and
# netty publish their advisories.
set -euo pipefail
cd "$(dirname "$0")/.."

# Generated code matches proto/ (gen.sh pins and checksums protoc).
if git rev-parse --git-dir >/dev/null 2>&1; then
  ./gen.sh >/dev/null
  git diff --exit-code -- src/main/java/dev/heals/internal/v1 \
    || { echo "ci: generated code is out of date: run ./gen.sh and commit"; exit 1; }
  test -z "$(git ls-files --others --exclude-standard -- src/main/java/dev/heals/internal/v1)" \
    || { echo "ci: gen.sh made files that are not committed"; exit 1; }
fi

# -C: fail on any checksum mismatch from Maven Central.
./mvnw -B -C -Dmaven.compiler.failOnWarning=true clean verify

# The example compiles against the build, warnings as errors.
./mvnw -B -C -q dependency:build-classpath -Dmdep.includeScope=runtime -Dmdep.outputFile=target/classpath.txt >/dev/null
javac -Xlint:all -Werror -d target/examples -cp "target/classes:$(cat target/classpath.txt)" examples/checkout/Checkout.java

deps="$(mktemp)"
trap 'rm -f "$deps"' EXIT
./mvnw -B -C -q dependency:list -DoutputFile="$deps" -DappendOutput=false \
  -DexcludeTransitive=false -Dsort=true >/dev/null
# Lines look like "   group:artifact:jar:version:scope" (maybe with a module suffix).
query="$(grep -E '^\s+[^ :]+:[^ :]+:jar:' "$deps" | awk '{print $1}' | awk -F: '{print $1":"$2" "$4}' | sort -u \
  | jq -R -s -c 'split("\n") | map(select(length>0) | split(" ") | {package: {ecosystem: "Maven", name: .[0]}, version: .[1]}) | {queries: .}')"
count="$(jq '.queries | length' <<<"$query")"
[ "$count" -gt 0 ] || { echo "ci: no dependencies found to check"; exit 1; }
answer="$(curl -sf --max-time 60 --retry 4 --retry-all-errors --retry-delay 5 -H 'Content-Type: application/json' -d "$query" https://api.osv.dev/v1/querybatch)" \
  || { echo "ci: the OSV API could not be reached"; exit 1; }
found="$(jq -r --argjson q "$query" '[.results | to_entries[] | select(.value.vulns != null and (.value.vulns | length) > 0)
  | "\($q.queries[.key].package.name) \($q.queries[.key].version): \([.value.vulns[].id] | join(", "))"] | .[]' <<<"$answer")"
if [ -n "$found" ]; then
  echo "ci: known vulnerabilities in dependencies:"
  echo "$found"
  exit 1
fi
echo "ci: $count dependencies checked against OSV: no known vulnerabilities"
