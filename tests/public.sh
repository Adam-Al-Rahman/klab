#!/usr/bin/env bash
# Put an application and Forgejo on the internet, with certificates from Pebble,
# the test server of Let's Encrypt.
set -Eeuo pipefail
KLAB=$(realpath "$1")
. "$(dirname "$0")/lib.sh"

address=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
arch=$(dpkg --print-architecture)
for tool in pebble pebble-challtestsrv; do
  curl -fsSL "https://github.com/letsencrypt/pebble/releases/download/v2.10.3/$tool-linux-$arch.tar.gz" | tar xz --strip-components=3
done
chmod +x pebble pebble-challtestsrv
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=test 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout pebble.key -out pebble.csr -subj /CN=pebble 2>/dev/null
openssl x509 -req -in pebble.csr -CA ca.crt -CAkey ca.key -days 2 -out pebble.crt -extfile <(echo "subjectAltName=IP:$address,IP:127.0.0.1") 2>/dev/null
cat > pebble.json <<'JSON'
{"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "127.0.0.1:15000", "certificate": "pebble.crt", "privateKey": "pebble.key", "httpPort": 80, "tlsPort": 443, "ocspResponderURL": "", "externalAccountBindingRequired": false}}
JSON
./pebble-challtestsrv -defaultIPv6 "" -defaultIPv4 "$address" -http01 "" -https01 "" -tlsalpn01 "" >/dev/null 2>&1 &
PEBBLE_VA_NOSLEEP=1 ./pebble -config pebble.json -dnsserver 127.0.0.1:8053 > pebble.log 2>&1 &
trap 'diagnose; tail -n 20 pebble.log; k -n gateway logs deploy/gateway --tail=40' ERR

"$KLAB" init lab
sed -i -E 's/(postgres|rustfs): on/\1: off/' klab.yaml
cat >> klab.yaml <<'YAML'
apps:
  shop: &app
    image: docker.io/library/python:3.14-alpine
    command: [python3, -uc, "import http.server, os\nclass H(http.server.BaseHTTPRequestHandler):\n  def do_GET(self):\n    self.send_response(200); self.end_headers(); self.wfile.write(('hello ' + str(self.headers.get('X-Forwarded-For'))).encode())\n  do_POST = do_GET\nhttp.server.ThreadingHTTPServer(('', int(os.environ['PORT'])), H).serve_forever()"]
    port: 8000
    user: 1000
YAML
closed() { refuse curl -s --connect-timeout 3 -o /dev/null "http://$address:80/"; refuse curl -sk --connect-timeout 3 -o /dev/null "https://$address:443/"; }

# Without a domain, nothing answers from outside.
"$KLAB" up --yes
refuse k get namespace gateway
closed

sed -i 's/forgejo: off.*/forgejo: {domain: git.example.com}/' klab.yaml
cat >> klab.yaml <<YAML
    domain: shop.example.com
    login: /login
certificates: {email: test@example.com, server: "https://$address:14000/dir", ca: ca.crt}
YAML
# The gateway may reach the internet, and here also Pebble on this machine.
k create namespace gateway >/dev/null
k apply -f - >/dev/null <<'YAML'
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: test-authority, namespace: gateway}
spec:
  endpointSelector: {}
  egress: [{toEntities: [host], toPorts: [{ports: [{port: "14000", protocol: TCP}]}]}]
YAML
timed "$KLAB" up --yes | tee up
grep -q "https://shop.example.com" up
grep -q "$address" up

curl -fsSk https://127.0.0.1:15000/roots/0 -o root.pem
visit() { curl -sS --cacert root.pem --resolve "shop.example.com:443:$address" --resolve "git.example.com:443:$address" "$@"; }
until_ok() { local _; for _ in $(seq 30); do "$@" && return; sleep 2; done; return 1; }
until_ok visit -f https://shop.example.com/
until_ok visit -f -o /dev/null https://git.example.com/api/healthz
# The limits count visitors by address, so it must be the real one.
visit https://shop.example.com/ > page; grep -qF "hello $address" page
[ "$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --resolve "shop.example.com:80:$address" http://shop.example.com/a)" = "301 https://shop.example.com/a" ]
refuse curl -sk --resolve "other.example.com:443:$address" https://other.example.com/

# Ten passwords a minute, while the rest keeps working.
for _ in $(seq 15); do visit -o /dev/null -w '%{http_code}\n' -X POST https://shop.example.com/login; done | sort | uniq -c | tee codes
grep -q ' 429$' codes
grep -q ' 200$' codes
visit -f -o /dev/null https://shop.example.com/

# The certificate survives a restart: authorities give only a few each week.
serial() { openssl s_client -connect "$address:443" -servername shop.example.com </dev/null 2>/dev/null | openssl x509 -noout -serial; }
before=$(serial)
k -n gateway rollout restart deploy/gateway
k -n gateway rollout status deploy/gateway --timeout=90s
until_ok visit -f -o /dev/null https://shop.example.com/
[ "$before" = "$(serial)" ]
"$KLAB" verify
"$KLAB" status
"$KLAB" plan | grep 'Nothing to change'

# Without domains, the door closes again.
sed -i '/domain: shop/d; /login: /d; s/forgejo: {.*/forgejo: on/' klab.yaml
"$KLAB" up --yes
for _ in $(seq 30); do k get namespace gateway >/dev/null 2>&1 || break; sleep 2; done
refuse k get namespace gateway
closed
echo "Passed: public access on $(uname -m)"
