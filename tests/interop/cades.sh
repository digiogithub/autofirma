#!/usr/bin/env bash
# CAdES interoperability: Rust <-> official Java AutoFirma.
source "$(dirname "$0")/lib.sh"

printf 'hola mundo\n' > "$WORK/doc.txt"
S=$(store_args)

# Rust signs, Java verifies.
for mode in explicit implicit; do
  for alg in sha256 sha512; do
    rust_af sign -i "$WORK/doc.txt" -o "$WORK/r-$mode-$alg.csig" -format cades -algorithm $alg $S -config "mode=$mode" >/dev/null
    check "rust sign $mode $alg -> java verify" java_valid "$WORK/r-$mode-$alg.csig"
  done
done
rust_af sign -i "$WORK/doc.txt" -o "$WORK/r-policy.csig" -format cades $S \
  -config 'mode=implicit\npolicyIdentifier=urn:oid:2.16.724.1.3.1.1.2.1.9\npolicyIdentifierHash=G7roucf600+f03r/o0bAOQ6WAs0=\npolicyIdentifierHashAlgorithm=SHA1\npolicyQualifier=https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf' >/dev/null
check "rust sign with AGE policy -> java verify" java_valid "$WORK/r-policy.csig"

# Java signs, Rust cosigns and countersigns, Java verifies.
java_af sign -i "$WORK/doc.txt" -o "$WORK/j.csig" -format cades $S -config 'mode=implicit' >/dev/null
check "java sign -> java verify" java_valid "$WORK/j.csig"
rust_af cosign -i "$WORK/j.csig" -o "$WORK/j-rco.csig" $S >/dev/null
check "java sign -> rust cosign -> java verify" java_valid "$WORK/j-rco.csig"
rust_af countersign -i "$WORK/j-rco.csig" -o "$WORK/j-rco-rcs.csig" $S >/dev/null
check "rust countersign leafs -> java verify" java_valid "$WORK/j-rco-rcs.csig"
rust_af countersign -i "$WORK/j-rco-rcs.csig" -o "$WORK/tree.csig" $S -config 'target=tree' >/dev/null
check "rust countersign tree -> java verify" java_valid "$WORK/tree.csig"

# Rust signs, Java cosigns and countersigns.
java_af cosign -i "$WORK/r-implicit-sha256.csig" -o "$WORK/r-jco.csig" $S >/dev/null
check "rust sign -> java cosign -> java verify" java_valid "$WORK/r-jco.csig"
java_af countersign -i "$WORK/r-jco.csig" -o "$WORK/r-jco-jcs.csig" $S >/dev/null
check "rust sign -> java countersign -> java verify" java_valid "$WORK/r-jco-jcs.csig"
check "java countersign readable by rust" rust_af verify -i "$WORK/r-jco-jcs.csig" >/dev/null

# Structure: signed attribute types and order must match the Java signature.
attr_types() {
  openssl asn1parse -inform DER -in "$1" | awk '/d=6/ && /OBJECT/ {print $NF}' | tr '\n' ' '
}
java_af sign -i "$WORK/doc.txt" -o "$WORK/j-exp.csig" -format cades -algorithm sha256 $S >/dev/null
rust_af sign -i "$WORK/doc.txt" -o "$WORK/r-exp.csig" -format cades -algorithm sha256 $S >/dev/null
check "signed attribute layout equals java" test "$(attr_types "$WORK/j-exp.csig")" = "$(attr_types "$WORK/r-exp.csig")"

summary
