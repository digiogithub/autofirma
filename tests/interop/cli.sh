#!/usr/bin/env bash
# CLI parity: same commands with the original jar and with the Rust CLI; stdout and exit
# codes must match (signature bytes excluded).
source "$(dirname "$0")/lib.sh"
cd "$WORK"
cp "$P12" user.p12
printf 'hola\n' > doc.txt
S="-store pkcs12:user.p12 -password $P12_PASS"
normalize() { grep -v -e 'INFORMACI' -e 'ProxyUtil' -e '^[a-z]\{3\} [0-9]\{1,2\}, 20' -e 'Fatal Error' | sed 's/autofirma\.jar/autofirma/g; s/<sign>[^<]*<\/sign>/<sign\/>/'; }
same() {
  local name="$1"; shift
  local j r jc rc
  set +e
  java -Djava.awt.headless=true -jar "$AFIRMA_JAR" "$@" > j.out 2>/dev/null; jc=$?
  "$RUST_CLI" "$@" > r.out 2>/dev/null; rc=$?
  set -e
  j=$(normalize < j.out || true); r=$(normalize < r.out || true)
  if [ "$j" == "$r" ] && [ "$jc" == "$rc" ]; then
    echo "ok   - $name"; PASS=$((PASS + 1))
  else
    echo "FAIL - $name"; FAIL=$((FAIL + 1))
    diff <(echo "rc=$jc"; echo "$j") <(echo "rc=$rc"; echo "$r") | head -8
  fi
}
same "listaliases" listaliases $S
same "listaliases -xml" listaliases $S -xml
same "missing output" sign -i doc.txt $S -alias testuser
same "missing input file" sign -i nope.txt -o x $S -alias testuser
same "unknown alias" sign -i doc.txt -o x.csig $S -alias nope
same "bad password" sign -i doc.txt -o x.csig -store pkcs12:user.p12 -password bad -alias testuser
same "alias and filter" sign -i doc.txt -o x.csig $S -alias testuser -filter nonexpired:
same "filter sign" sign -i doc.txt -o f.csig $S -filter 'subject.contains:PRUEBA'
same "filter no match" sign -i doc.txt -o f.csig $S -filter 'subject.contains:NADIE'
same "xml output" sign -i doc.txt -xml $S -alias testuser -format cades
same "unknown command" foo
same "help sign" sign -help
same "help batchsign" batchsign -help
same "verify valid" verify -i f.csig
summary
