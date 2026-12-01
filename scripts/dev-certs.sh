#!/usr/bin/env sh
# Makes a private CA and one server certificate covering every hostname Rustendo answers.
# Install ca.pem in the console or emulator trust store; point the services at server.pem/key.
# Usage: scripts/dev-certs.sh [out_dir]   (default: data/certs). Keep ca.key private.
set -eu
export MSYS_NO_PATHCONV=1 # Git Bash on Windows would rewrite "/CN=..." into a file path
out="${1:-data/certs}"
mkdir -p "$out"
cd "$out"

if [ ! -f ca.key ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -sha256 \
    -keyout ca.key -out ca.pem -subj "/CN=Rustendo Dev CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

cat > server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=@names
[names]
DNS.1=dauth-lp1.ndas.srv.nintendo.net
DNS.2=aauth-lp1.ndas.srv.nintendo.net
DNS.3=*.baas.nintendo.com
DNS.4=*.n.n.srv.nintendo.net
DNS.5=*.lp1.t.npln.srv.nintendo.net
DNS.6=localhost
DNS.7=gamesync.npln.nintendo.net
IP.1=127.0.0.1
EOF
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=Rustendo"
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 825 -sha256 \
  -extfile server.ext -out server.pem
rm -f server.csr server.ext
echo "CA: $out/ca.pem  cert: $out/server.pem  key: $out/server.key"
