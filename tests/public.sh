#!/usr/bin/env bash
# Put an application and Forgejo on the internet, with certificates from Pebble,
# the test server of Let's Encrypt.
set -Eeuo pipefail
KLAB=$(realpath "$1")
. "$(dirname "$0")/lib.sh"

start_authority
trap 'diagnose; tail -n 20 pebble.log; k -n gateway logs deploy/gateway --tail=40' ERR

"$KLAB" init lab
sed -i -E 's/(postgres|rustfs): on/\1: off/' klab.yaml
cat >> klab.yaml <<YAML
apps:
  shop:
    image: docker.io/library/python:3.14-alpine
    command: $HELLO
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
allow_authority
# The domains do not point here yet. klab says so, and asks again next time.
points_to() { curl -fsS -d "{\"ip\": \"$1\"}" http://127.0.0.1:8055/set-default-ipv4; }
points_to 192.0.2.1
"$KLAB" up --yes | tee up
grep -q 'No certificate yet.*git.example.com, shop.example.com' up
points_to "$address"
timed "$KLAB" up --yes | tee up
refuse grep 'No certificate' up
grep -q "https://shop.example.com" up
grep -q "$address" up

visit() { curl -sS --cacert root.pem --resolve "shop.example.com:443:$address" --resolve "git.example.com:443:$address" "$@"; }
until_ok() { local _; for _ in $(seq 30); do "$@" && return; sleep 2; done; return 1; }
until_ok visit -f https://shop.example.com/
until_ok visit -f -o /dev/null https://git.example.com/api/healthz
# The limits count visitors by address, so nobody may claim another one.
# tests/nodes.sh checks that it is the real one: this machine is no visitor.
visit -H 'X-Forwarded-For: 203.0.113.9' https://shop.example.com/ > page
grep -q '^hello [0-9]' page
refuse grep -q 203.0.113.9 page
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
