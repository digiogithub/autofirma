#!/usr/bin/env bash
# Builds both images and checks them: triphase signature through the server container and a
# PAdES signature with the CLI container.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
P12="$ROOT/crates/afirma-signers/tests/data/user.p12"
docker build -q -f docker/Dockerfile --target server -t autofirma-server:test . >/dev/null
docker build -q -f docker/Dockerfile --target cli -t autofirma-cli:test . >/dev/null
cargo build -q -p afirma-cli
PORT=$((20000 + RANDOM % 20000))
CID=$(docker run -d --rm -p "127.0.0.2:$PORT:8080" autofirma-server:test)
W=$(mktemp -d)
trap 'docker stop "$CID" >/dev/null 2>&1; rm -rf "$W"' EXIT
sleep 1
b64url() { base64 -w0 | tr '+/' '-_'; }
P=$(printf 'serverUrl=http://127.0.0.2:%s/SignatureService\nheadless=true' "$PORT" | b64url)
D=$(printf 'docker smoke' | b64url)
R=$(target/debug/autofirma protocol "afirma://sign?op=sign&format=CAdEStri&algorithm=SHA256withRSA&properties=$P&dat=$D" \
  -store "pkcs12:$P12" -password 1234)
echo "$R" | cut -d'|' -f2 | tr '_-' '/+' | base64 -d > "$W/s.csig"
printf 'docker smoke' > "$W/data"
target/debug/autofirma verify -i "$W/s.csig"
cp "$P12" crates/afirma-signers/tests/data/pdf/multipage.pdf "$W/"
chmod -R a+rwX "$W"
docker run --rm -v "$W:/work" autofirma-cli:test sign -i multipage.pdf -o out.pdf -format pades \
  -store pkcs12:user.p12 -password 1234 -alias testuser
docker run --rm -v "$W:/work" autofirma-cli:test verify -i out.pdf
echo "docker smoke: OK"
