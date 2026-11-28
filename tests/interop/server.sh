#!/usr/bin/env bash
# Official Java triphase/batch clients (autofirma.jar classes) against autofirma-server.
source "$(dirname "$0")/lib.sh"
cargo build -q -p afirma-server
CFG="$WORK/cfg"; mkdir -p "$CFG" "$WORK/in" "$WORK/out" "$WORK/res"
printf 'document.manager=es.gob.afirma.triphase.server.document.SelfishDocumentManager\n' > "$CFG/tps_config.properties"
PORT=$((40000 + RANDOM % 20000))
"$ROOT/target/debug/autofirma-server" --listen "127.0.0.2:$PORT" --config-dir "$CFG" 2>/dev/null &
SRV=$!
trap 'kill $SRV 2>/dev/null; rm -rf "$WORK"' EXIT
sleep 0.5
BASE="http://127.0.0.2:$PORT"
printf '<?xml version="1.0" encoding="UTF-8"?><doc Id="x"><a>t</a></doc>' > "$WORK/doc.xml"
REF=$(printf 'lote java' | base64 -w0)
OUT=$(java -cp "$AFIRMA_JAR" "$ROOT/tests/interop/java/JavaClients.java" "$BASE" "$P12" "$P12_PASS" "$WORK/res" \
  "$ROOT/crates/afirma-signers/tests/data/pdf/multipage.pdf" "$WORK/doc.xml" "$REF" 2>&1 | grep -v -e INFORMA -e 'P. M.' | tail -3)
check "java triphase/batch clients ran" grep -q OK <<<"$OUT"
for f in java-tri.csig java-tri-co.csig java-tri.pdf java-tri.xsig; do
  check "java client $f -> java verify" java_valid "$WORK/res/$f"
  check "java client $f -> rust verify" bash -c "'$RUST_CLI' verify -i '$WORK/res/$f' >/dev/null"
done
check "java batch client -> DONE_AND_SAVED" grep -q DONE_AND_SAVED "$WORK/res/java-batch.json"
summary
