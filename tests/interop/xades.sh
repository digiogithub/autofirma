#!/usr/bin/env bash
# XAdES interoperability: Rust <-> official Java AutoFirma.
source "$(dirname "$0")/lib.sh"

S=$(store_args)
printf 'hola mundo\n' > "$WORK/doc.txt"
printf '<?xml version="1.0" encoding="UTF-8"?>\n<doc Id="root1" xmlns:p="urn:p"><a p:x="1">hola &amp; adi\xc3\xb3s</a><!-- c --><b/></doc>\n' > "$WORK/doc.xml"
printf '<?xml version="1.0" encoding="ISO-8859-1"?>\n<doc><a>ca\xf1a</a></doc>\n' > "$WORK/latin1.xml"
printf '<doc xmlns="urn:default"><a>sin id</a></doc>' > "$WORK/noid.xml"

for fmt in "XAdES Enveloping" "XAdES Detached"; do
  tag=$(echo "$fmt" | tr -d ' ')
  for input in doc.txt doc.xml; do
    rust_af sign -i "$WORK/$input" -o "$WORK/r-$tag-$input.xsig" -format xades $S -config "format=$fmt" >/dev/null
    check "rust $fmt $input -> java verify" java_valid "$WORK/r-$tag-$input.xsig"
  done
done
for input in doc.xml latin1.xml noid.xml; do
  rust_af sign -i "$WORK/$input" -o "$WORK/r-env-$input.xsig" -format xades $S -config 'format=XAdES Enveloped' >/dev/null
  check "rust XAdES Enveloped $input -> java verify" java_valid "$WORK/r-env-$input.xsig"
done
check "latin1 enveloped keeps encoding" grep -q 'encoding="ISO-8859-1"' "$WORK/r-env-latin1.xml.xsig"

rust_af sign -i "$WORK/doc.xml" -o "$WORK/r-policy.xsig" -format xades $S -config \
  'format=XAdES Detached\nexpPolicy=FirmaAGE\nsignatureProductionCity=Madrid\nsignatureProductionCountry=ES\nsignerClaimedRoles=Firmante' >/dev/null
check "rust XAdES AGE policy + place + role -> java verify" java_valid "$WORK/r-policy.xsig"
rust_af sign -i "$WORK/doc.txt" -o "$WORK/r-sha256.xsig" -format xades -algorithm sha256 $S -config 'referencesDigestMethod=http://www.w3.org/2001/04/xmlenc#sha256' >/dev/null
check "rust XAdES sha256 refs -> java verify" java_valid "$WORK/r-sha256.xsig"

# Multisignatures.
for base in "r-XAdESEnveloping-doc.txt" "r-XAdESDetached-doc.xml" "r-env-doc.xml"; do
  rust_af cosign -i "$WORK/$base.xsig" -o "$WORK/$base.rco.xsig" $S >/dev/null
  check "rust sign -> rust cosign ($base) -> java verify" java_valid "$WORK/$base.rco.xsig"
  java_af cosign -i "$WORK/$base.xsig" -o "$WORK/$base.jco.xsig" $S >/dev/null
  check "rust sign -> java cosign ($base) -> java verify" java_valid "$WORK/$base.jco.xsig"
  rust_af countersign -i "$WORK/$base.rco.xsig" -o "$WORK/$base.rcs.xsig" $S >/dev/null
  check "rust countersign leafs ($base) -> java verify" java_valid "$WORK/$base.rcs.xsig"
  rust_af countersign -i "$WORK/$base.rcs.xsig" -o "$WORK/$base.tree.xsig" $S -config 'target=tree' >/dev/null
  check "rust countersign tree ($base) -> java verify" java_valid "$WORK/$base.tree.xsig"
done
for f in doc.txt doc.xml; do
  java_af sign -i "$WORK/$f" -o "$WORK/j-$f.xsig" -format xades $S >/dev/null
  rust_af cosign -i "$WORK/j-$f.xsig" -o "$WORK/j-$f.rco.xsig" $S >/dev/null
  check "java sign $f -> rust cosign -> java verify" java_valid "$WORK/j-$f.rco.xsig"
  rust_af countersign -i "$WORK/j-$f.xsig" -o "$WORK/j-$f.rcs.xsig" $S >/dev/null
  check "java sign $f -> rust countersign -> java verify" java_valid "$WORK/j-$f.rcs.xsig"
  java_af countersign -i "$WORK/j-$f.rco.xsig" -o "$WORK/j-$f.jcs.xsig" $S >/dev/null
  check "rust cosign -> java countersign ($f) -> java verify" java_valid "$WORK/j-$f.jcs.xsig"
done

summary
