#!/usr/bin/env bash
# Run Forgejo, the monitoring and Infisical, and use each the way a person does.
set -Eeuo pipefail
KLAB=$(realpath "$1")
. "$(dirname "$0")/lib.sh"

"$KLAB" init lab
sed -i -E 's/(forgejo|monitoring|infisical): off/\1: on/; s/rustfs: on/rustfs: off/' klab.yaml
timed "$KLAB" up --yes
"$KLAB" verify
password() { sed -n "s/^$1-admin: //p" ~/.klab-secrets/lab/passwords.yaml; }
until_ok() { local _; for _ in $(seq 60); do "$@" && return; sleep 2; done; echo "never worked: ${*:1:2}" >&2; return 1; }

"$KLAB" login forgejo >/dev/null & forgejo=$!
"$KLAB" login monitoring >/dev/null & monitoring=$!
"$KLAB" login infisical >/dev/null & infisical=$!

# Forgejo: make a repository and push to it. Strangers see nothing.
until_ok curl -fsS -o /dev/null http://localhost:3000/api/healthz
git_password=$(password forgejo)
curl -fsS -u "platform-admin:$git_password" -H 'Content-Type: application/json' -d '{"name":"try","auto_init":true}' -o /dev/null http://localhost:3000/api/v1/user/repos
git clone -q "http://platform-admin:$git_password@localhost:3000/platform-admin/try.git"
git -C try -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m test
git -C try push -q
refuse curl -fsS -o /dev/null http://localhost:3000/api/v1/repos/platform-admin/try

# Infisical: it runs, with its database.
until_ok curl -fsS -o /dev/null http://localhost:8080/api/status
[ "$(echo '\dt' | k -n postgres exec -i postgres-1 -c postgres -- psql infisical | grep -c infisical)" -gt 10 ]

# Monitoring: every source of measurements answers, and the dashboard is there.
until_ok curl -fsS -o /dev/null http://localhost:3001/api/health
refuse curl -fsS -o /dev/null http://localhost:3001/api/dashboards/home
grafana() { curl -fsS -u "platform-admin:$(password monitoring)" --get "http://localhost:3001$1" "${@:2}"; }
measure() { grafana /api/datasources/proxy/uid/metrics/api/v1/query --data-urlencode "query=$1" | python3 -Ic 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(int(float(r[0]["value"][1])) if r else 0)'; }
all_measured() { [ "$(measure 'count(up)')" -ge 14 ] && [ "$(measure 'count(up == 0)')" = 0 ] && [ "$(measure 'cnpg_collector_up')" = 1 ]; }
until_ok all_measured || { grafana /api/datasources/proxy/uid/metrics/api/v1/query --data-urlencode 'query=up'; exit 1; }
grafana /api/search > dashboards; grep -q Platform dashboards
"$KLAB" status | tee status
grep -qE '^(No alerts\.|Alerts:)' status

kill "$forgejo" "$monitoring" "$infisical"
"$KLAB" plan | grep 'Nothing to change'

# klab's own choice of the helper that makes and deletes folders, and no statistics.
provisioner=$(k -n openebs get deploy -o yaml)
grep -q 'library/ubuntu:.*@sha256:' <<<"$provisioner"
[[ $(grep -A1 OPENEBS_IO_ENABLE_ANALYTICS <<<"$provisioner") == *'"false"'* ]]
measurements=$(k get pv -o json | jq -r '.items[] | select(.spec.claimRef.namespace == "monitoring") | .spec.local.path')
kept=$(k get pv -o json | jq -r '.items[] | select(.spec.claimRef.namespace == "forgejo") | .spec.local.path')
sudo test -d "$measurements"
sudo test -d "$kept"

# They go only when asked by name.
sed -i -E 's/(forgejo|monitoring|infisical): on/\1: off/' klab.yaml
refuse "$KLAB" up --yes
timed "$KLAB" up --yes --remove forgejo --remove monitoring --remove infisical
for name in forgejo monitoring infisical; do
  for _ in $(seq 60); do k get namespace "$name" >/dev/null 2>&1 || break; sleep 2; done
  refuse k get namespace "$name"
done
# The measurements are deleted from the disk; the repositories stay.
for _ in $(seq 60); do sudo test -e "$measurements" || break; sleep 2; done
refuse sudo test -e "$measurements"
sudo test -d "$kept"
"$KLAB" verify

# A platform may also be empty.
sed -i -E 's/postgres: on/postgres: off/' klab.yaml
timed "$KLAB" up --yes --remove postgres
for _ in $(seq 60); do k get namespace postgres >/dev/null 2>&1 || break; sleep 2; done
refuse k get namespace postgres
"$KLAB" verify
"$KLAB" plan | grep 'Nothing to change'
echo "Passed: services on $(uname -m)"
