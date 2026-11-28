#!/usr/bin/env bash
# FacturaE interoperability.
source "$(dirname "$0")/lib.sh"
S=$(store_args)
D="$ROOT/crates/afirma-signers/tests/data/facturae"
for f in factura_sinFirmar sample-facturae facturae_32v1; do
  rust_af sign -i "$D/$f.xml" -o "$WORK/$f.xsig" -format facturae $S >/dev/null
  check "rust facturae $f -> java verify" java_valid "$WORK/$f.xsig"
done
rust_af sign -i "$D/factura_sinFirmar.xml" -o "$WORK/auto.xsig" -format auto $S >/dev/null
check "auto format detects FacturaE (policy present)" grep -q 'politica_de_firma_formato_facturae_v3_1' "$WORK/auto.xsig"
check "signed invoice is refused" bash -c "! '$RUST_CLI' sign -i '$WORK/auto.xsig' -o '$WORK/x.xsig' -format facturae $S >/dev/null 2>&1"
summary
