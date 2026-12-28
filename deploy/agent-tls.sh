#!/usr/bin/env bash
# Run on the TLS host. Only public/ is shared with Web and only live/ with nginx.
set -euo pipefail
umask 077
dir="${OCULA_TLS_DIR:-$(cd "$(dirname "$0")" && pwd)/agent-tls}"
mkdir -p "$dir"
cd "$dir"
mkdir .lock || { echo "Certificate job already running" >&2; exit 1; }
trap 'rmdir .lock' EXIT
mkdir -p public live issuers
chmod 755 public
fail() { echo "$*" >&2; exit 1; }
new_ca() {
  local id
  id=$(openssl rand -hex 12) || return 1
  mkdir "issuers/$id" || return 1
  openssl req -x509 -newkey rsa:3072 -nodes -sha256 -days 3650 \
    -subj "/CN=Ocula Agent CA $id" \
    -addext 'basicConstraints=critical,CA:true,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "issuers/$id/ca.key" -out "issuers/$id/ca.pem" || return 1
  echo "$id"
}
publish() {
  local id
  for id in "$@"; do cat "issuers/$id/ca.pem"; done > public/bundle.tmp
  chmod 644 public/bundle.tmp
  mv public/bundle.tmp public/bundle.pem
}
issue() {
  local ca="issuers/$1" san
  san=$(cat hostname)
  openssl x509 -in "$ca/ca.pem" -noout -checkend 34560000 || fail "Prepare CA rotation before issuing a leaf"
  printf '%s\n' 'basicConstraints=critical,CA:false' 'extendedKeyUsage=serverAuth' \
    'keyUsage=critical,digitalSignature,keyEncipherment' "subjectAltName=$san" > server.ext
  openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Ocula HTTPS' -keyout live/key.tmp -out server.csr
  openssl x509 -req -in server.csr -CA "$ca/ca.pem" -CAkey "$ca/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -extfile server.ext -sha256 -days 365 -out live/crt.tmp
  openssl verify -purpose sslserver -CAfile public/bundle.pem live/crt.tmp
  mv live/key.tmp live/server.key
  mv live/crt.tmp live/server.crt
  cp live/server.crt public/leaf.tmp
  chmod 644 public/leaf.tmp
  mv public/leaf.tmp public/server.crt
  echo "HTTPS certificate ready. Reload the reverse proxy."
}
case "${1:-}" in
  init)
    [[ ! -f active && ! -f live/server.key ]] || fail "Already initialized"
    host=${2:?Specify the DNS name or IP address without scheme or port}
    if [[ $host =~ ^[0-9.]+$ || $host =~ ^[0-9A-Fa-f:]+:[0-9A-Fa-f:]+$ ]]; then
      echo "IP:$host" > hostname
    elif [[ $host =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
      echo "DNS:$host" > hostname
    else fail "Invalid host"; fi
    id=$(new_ca)
    publish "$id"
    issue "$id"
    echo "$id" > active
    ;;
  renew)
    if ! openssl x509 -in live/server.crt -checkend 2592000 -noout; then issue "$(cat active)"; fi
    ;;
  prepare)
    [[ -f active && ! -f next && ! -f previous ]] || fail "Not initialized or rotation in progress"
    id=$(new_ca)
    publish "$(cat active)" "$id"
    echo "$id" > next
    ;;
  switch)
    [[ -f next && ! -f previous && ${2:-} == --confirmed ]] || fail "Confirm receipt of both roots before switch --confirmed"
    issue "$(cat next)"
    cp active previous
    mv next active
    ;;
  retire)
    [[ -f previous && ${2:-} == --confirmed ]] || fail "Confirm the new HTTPS chain before retire --confirmed"
    openssl verify -CAfile "issuers/$(cat active)/ca.pem" live/server.crt
    publish "$(cat active)"
    mv previous "issuers/$(cat previous)/retired"
    ;;
  *) fail "Usage: agent-tls.sh init HOST | renew | prepare | switch --confirmed | retire --confirmed" ;;
esac
