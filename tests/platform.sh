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

# Stop and start. Data stays, and nothing runs in between.
k create configmap kept --from-literal=a=b
timed "$KLAB" stop
[ -z "$(sudo /usr/local/bin/crun --root /run/crun list | awk '$3 == "running"')" ]
refuse "$KLAB" status
timed "$KLAB" start
[ "$(k get configmap kept -o 'jsonpath={.data.a}')" = b ]
"$KLAB" status | tee status
grep -q 'All applications are ready' status

# An automatic start that was turned off stays off, and `up` also starts a stopped platform.
"$KLAB" stop
sudo systemctl disable -q k0scontroller crio
"$KLAB" up --yes
[ "$(systemctl is-enabled k0scontroller || true)" = disabled ]
"$KLAB" verify

# A service is removed only when asked by name.
sed -i 's/rustfs: on.*/rustfs: off/' klab.yaml
refuse "$KLAB" up --yes
timed "$KLAB" up --yes --remove rustfs
for _ in $(seq 30); do k get namespace rustfs 2>/dev/null || break; sleep 2; done
refuse k get namespace rustfs
"$KLAB" verify

# Things klab must refuse.
cp klab.yaml good.yaml
refuse "$KLAB" node remove local --yes
refuse "$KLAB" node add local --role worker --yes
cmp klab.yaml good.yaml
sed -i 's/name: lab/name: other/' klab.yaml
refuse "$KLAB" up --yes
cp good.yaml klab.yaml
mv "$keys" "$keys.lost"
refuse "$KLAB" up --yes
[ ! -e "$keys" ]
mv "$keys.lost" "$keys"
"$KLAB" plan | grep 'Nothing to change'
echo "Passed: platform on $(uname -m)"
