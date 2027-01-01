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
DNS.3=aauth.hac.lp1.ndas.srv.nintendo.net
DNS.4=*.ndas.srv.nintendo.net
DNS.5=accounts.nintendo.com
DNS.6=api.accounts.nintendo.com
DNS.7=*.nintendo.com
DNS.8=*.nintendo.co.jp
DNS.9=*.baas.nintendo.com
DNS.10=*.s.n.srv.nintendo.net
DNS.11=*.n.n.srv.nintendo.net
DNS.12=api.hac.lp1.acbaa.srv.nintendo.net
DNS.13=web.sd.lp1.acbaa.srv.nintendo.net
DNS.14=*.hac.lp1.acbaa.srv.nintendo.net
DNS.15=*.sd.lp1.acbaa.srv.nintendo.net
DNS.16=api-lp1.znc.srv.nintendo.net
DNS.17=*.znc.srv.nintendo.net
DNS.18=*.lp1.t.npln.srv.nintendo.net
DNS.19=*.npln.srv.nintendo.net
DNS.20=gamesync.npln.nintendo.net
DNS.21=*.npln.nintendo.net
DNS.22=*.eshop.nintendo.net
DNS.23=*.lp1.eshop.nintendo.net
DNS.24=*.hac.lp1.eshop.nintendo.net
DNS.25=*.op2.nintendo.net
DNS.26=*.dragons.nintendo.net
DNS.27=*.five.nintendo.net
DNS.28=*.nso.nintendo.net
DNS.29=*.cdn.nintendo.net
DNS.30=bvc-hac-lp1.cdn.nintendo.net
DNS.31=conntest.nintendowifi.net
DNS.32=*.nintendowifi.net
DNS.33=localhost
DNS.34=api-lp1.frs.srv.nintendo.net
DNS.35=*.frs.srv.nintendo.net
DNS.36=*.penne.srv.nintendo.net
DNS.37=*.hac.penne.srv.nintendo.net
DNS.38=*.hac.lp1.penne.srv.nintendo.net
DNS.39=*.vermillion.srv.nintendo.net
DNS.40=*.lp1.vermillion.srv.nintendo.net
DNS.41=*.hac.lp1.vermillion.srv.nintendo.net
DNS.42=*.scsi.srv.nintendo.net
DNS.43=*.hac.lp1.scsi.srv.nintendo.net
DNS.44=*.vp.n.srv.nintendo.net
DNS.45=*.lp1.five.nintendo.net
DNS.46=*.lp1.op2.nintendo.net
DNS.47=*.hac.lp1.dragons.nintendo.net
DNS.48=api.hac.lp1.ctest.srv.nintendo.net
DNS.49=*.lp1.npln.srv.nintendo.net
DNS.50=*.lp1.penne.srv.nintendo.net
DNS.51=*.lp1.dragons.nintendo.net
DNS.52=*.hac.lp1.five.nintendo.net
DNS.53=*.hac.lp1.pegasus.srv.nintendo.net
IP.1=127.0.0.1
EOF
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=Rustendo"
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 825 -sha256 \
  -extfile server.ext -out server.pem
rm -f server.csr server.ext
echo "CA: $out/ca.pem  cert: $out/server.pem  key: $out/server.key"
