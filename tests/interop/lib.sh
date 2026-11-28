#!/usr/bin/env bash
# Shared helpers for interoperability tests against the official AutoFirma jar.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AFIRMA_JAR="${AFIRMA_JAR:-/www/autofirma/reference-bin/deb/usr/lib/Autofirma/autofirma.jar}"
P12="${P12:-$ROOT/crates/afirma-signers/tests/data/user.p12}"
P12_PASS="${P12_PASS:-1234}"
P12_ALIAS="${P12_ALIAS:-testuser}"
RUST_CLI="$ROOT/target/debug/autofirma"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PASS=0
FAIL=0

if ! command -v java >/dev/null || [ ! -f "$AFIRMA_JAR" ]; then
  echo "SKIP: java or official jar not available ($AFIRMA_JAR)"
  exit 0
fi

java_af() {
  java -Djava.awt.headless=true -jar "$AFIRMA_JAR" "$@" 2>&1 \
    | grep -v -e 'INFORMACI' -e 'ProxyUtil' -e '^[a-z]\{3\} [0-9]\{1,2\}, 20' -e 'Fatal Error' || true
}

rust_af() {
  "$RUST_CLI" "$@"
}

store_args() {
  echo -store "pkcs12:$P12" -password "$P12_PASS" -alias "$P12_ALIAS"
}

check() {
  local name="$1"; shift
  if "$@"; then
    echo "ok   - $name"; PASS=$((PASS + 1))
  else
    echo "FAIL - $name"; FAIL=$((FAIL + 1))
  fi
}

java_valid() {
  java_af verify -i "$1" | grep -q '^Firma valida'
}

summary() {
  echo "passed: $PASS, failed: $FAIL"
  [ "$FAIL" -eq 0 ]
}
