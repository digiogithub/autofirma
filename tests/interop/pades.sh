#!/usr/bin/env bash
# PAdES interoperability: Rust <-> official Java AutoFirma, plus poppler pdfsig.
source "$(dirname "$0")/lib.sh"

PDFS="$ROOT/crates/afirma-signers/tests/data/pdf"
S=$(store_args)
NSS="$WORK/nssdb"; mkdir -p "$NSS"
command -v certutil >/dev/null && certutil -N -d "sql:$NSS" --empty-password >/dev/null 2>&1 || true

pdfsig_valid() {
  command -v pdfsig >/dev/null || return 0
  local out; out=$(pdfsig -nssdir "sql:$NSS" "$1" 2>&1)
  # Every signed field must validate; empty signature fields are reported as "not signed".
  local n_signed n_ok
  n_signed=$(grep -c 'Signature Validation:' <<<"$out")
  n_ok=$(grep -c 'Signature is Valid' <<<"$out")
  [ "$n_signed" -gt 0 ] && [ "$n_signed" -eq "$n_ok" ]
}

for f in pdf_without_signatures multipage PDF-A2B Formulario_prueba_PDF empty_signature_field; do
  rust_af sign -i "$PDFS/$f.pdf" -o "$WORK/$f.r.pdf" -format pades $S >/dev/null
  check "rust sign $f -> java verify" java_valid "$WORK/$f.r.pdf"
  check "rust sign $f -> pdfsig valid" pdfsig_valid "$WORK/$f.r.pdf"
done

rust_af sign -i "$PDFS/multipage.pdf" -o "$WORK/visible.pdf" -format pades $S -config \
  'signaturePage=2\nsignaturePositionOnPageLowerLeftX=50\nsignaturePositionOnPageLowerLeftY=50\nsignaturePositionOnPageUpperRightX=300\nsignaturePositionOnPageUpperRightY=120\nsignReason=Pruebas\nsignatureProductionCity=Madrid' >/dev/null
check "rust visible signature -> java verify" java_valid "$WORK/visible.pdf"
check "rust visible signature -> pdfsig valid" pdfsig_valid "$WORK/visible.pdf"

rust_af sign -i "$PDFS/multipage.pdf" -o "$WORK/adbe.pdf" -format pades $S -config 'signatureSubFilter=adbe.pkcs7.detached' >/dev/null
check "rust adbe.pkcs7.detached -> pdfsig valid" pdfsig_valid "$WORK/adbe.pdf"

rust_af sign -i "$PDFS/multipage.pdf" -o "$WORK/age.pdf" -format pades $S -config 'expPolicy=FirmaAGE' >/dev/null
check "rust PAdES AGE policy -> java verify" java_valid "$WORK/age.pdf"

# Multisignature both ways.
rust_af cosign -i "$WORK/multipage.r.pdf" -o "$WORK/rr.pdf" $S >/dev/null
check "rust sign -> rust cosign -> java verify" java_valid "$WORK/rr.pdf"
check "rust sign -> rust cosign -> pdfsig valid" pdfsig_valid "$WORK/rr.pdf"
java_af cosign -i "$WORK/multipage.r.pdf" -o "$WORK/rj.pdf" $S >/dev/null
check "rust sign -> java cosign -> java verify" java_valid "$WORK/rj.pdf"
check "rust sign -> java cosign -> pdfsig valid" pdfsig_valid "$WORK/rj.pdf"
java_af sign -i "$PDFS/multipage.pdf" -o "$WORK/j.pdf" -format pades $S >/dev/null
rust_af cosign -i "$WORK/j.pdf" -o "$WORK/jr.pdf" $S >/dev/null
check "java sign -> rust cosign -> java verify" java_valid "$WORK/jr.pdf"
check "java sign -> rust cosign -> pdfsig valid" pdfsig_valid "$WORK/jr.pdf"

# Certified PDFs are refused by default.
check "certified pdf refused" bash -c "! '$RUST_CLI' sign -i '$PDFS/PDF_certificado_tipo_1.pdf' -o '$WORK/c.pdf' -format pades $S >/dev/null 2>&1"

summary
