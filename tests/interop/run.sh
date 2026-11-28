#!/usr/bin/env bash
# Runs every interoperability suite. Needs java and the official jar (AFIRMA_JAR).
set -euo pipefail
cd "$(dirname "$0")/../.."
cargo build -q -p afirma-cli
status=0
for suite in tests/interop/[a-z]*.sh; do
  case "$suite" in */lib.sh|*/run.sh) continue ;; esac
  echo "== $suite"
  bash "$suite" || status=1
done
exit $status
