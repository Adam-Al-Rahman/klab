#!/usr/bin/env bash
# Build a platform from klab.yaml on this machine, and use every command on it.
set -Eeuo pipefail
KLAB=$(realpath "$1")
. "$(dirname "$0")/lib.sh"

"$KLAB" init lab
refuse "$KLAB" init lab
refuse "$KLAB" status
"$KLAB" plan | tee plan
grep -q 'This is a new cluster' plan
"$KLAB" plan --full > full.yaml
"$KLAB" --config full.yaml cluster validate
[ ! -e .klab ] && [ ! -e ~/.klab-secrets ] # looking changes nothing

timed "$KLAB" up --yes
keys=~/.klab-secrets/lab
[ "$(stat -c %a ~/.klab-secrets "$keys" "$keys/encryption-config.yaml" .klab .klab/kubeconfig/lab.yaml | xargs)" = "700 700 600 700 600" ]
git init -q . && [ -z "$(git status --porcelain .klab)" ] # the login stays out of Git
"$KLAB" plan | grep 'Nothing to change'
"$KLAB" node list
timed "$KLAB" verify

# The services, used the way a person does.
[ "$(echo 'select 40 + 2' | "$KLAB" login postgres | grep -cw 42)" = 1 ]
"$KLAB" login rustfs > login & login=$!
for _ in $(seq 30); do curl -fs http://localhost:9000/health >/dev/null && break; sleep 1; done
curl -fs http://localhost:9000/health
grep -q "$(sed -n 's/^rustfs-admin: //p' "$keys/passwords.yaml")" login
kill "$login"
refuse "$KLAB" login nothing
refuse grep -rF "$(sed -n 's/^rustfs-admin: //p' "$keys/passwords.yaml")" .klab

# Again: nothing may restart, and a key is never replaced.
state() { systemctl show crio k0scontroller -p ActiveEnterTimestampMonotonic; sha256sum "$keys"/*; }
before=$(state)
timed "$KLAB" up --yes
[ "$before" = "$(state)" ]


trap - ERR; set +e
for round in 1 2 3 4 5 6 7; do
  echo "ROUND $round"
  "$KLAB" stop --yes || "$KLAB" stop
  sudo systemctl disable -q k0scontroller crio
  timeout 240 "$KLAB" up --yes | grep -E 'Waiting|ready|longer|  '|tail -n 12
  echo "RESULT $round ${PIPESTATUS[0]}"
  for _ in $(seq 20); do k -n kube-system get pods -l k8s-app=kube-dns --no-headers && break; sleep 2; done
  k -n kube-system get pods -l k8s-app=kube-dns -o json | jq -c '.items[].status.containerStatuses[] | {restartCount, state, lastState}'
  for f in $(sudo find /var/log/pods -path '*coredns*' -name '*.log*' -newermt '-6 minutes' | sort); do echo "FILE $f"; sudo tail -n 25 "$f" | cut -c1-330; done
  pod=$(k -n kube-system get pods -l k8s-app=kube-dns -o name | head -1)
  k -n kube-system get events --field-selector "involvedObject.name=${pod#pod/}" --sort-by=.lastTimestamp | tail -12 | cut -c1-330
done
echo ALL-DONE
