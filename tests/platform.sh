#!/usr/bin/env bash
# Build a platform from klab.yaml on this machine, and use every command on it.
# This takes over the machine: only for CI or a disposable virtual machine.
set -Eeuo pipefail
[ "${CI:-}" = true ] || { echo "refusing to run outside CI; set CI=true on a disposable machine" >&2; exit 2; }
KLAB=$(realpath "$1")
cd "$(mktemp -d)"

# CI machines come with Docker, whose firewall klab does not manage here.
sudo systemctl disable --now docker.socket docker.service containerd.service 2>/dev/null || true
sudo nft flush ruleset
# klab.yaml says `host: local`, so no SSH server is needed.
sudo systemctl disable --now ssh.socket ssh.service 2>/dev/null || true

diagnose() {
  sudo journalctl -u k0scontroller -u crio --no-pager -n 80 || true
  sudo k0s kubectl get pods -A -o wide || true
}
trap diagnose ERR
refuse() { if "$@"; then echo "should have been refused: $*" >&2; exit 1; fi; }
timed() { local start=$SECONDS; "$@"; echo "== $((SECONDS - start)) s: ${*:2}"; }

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

# Again: nothing may restart, and a key is never replaced.
state() { systemctl show crio k0scontroller -p ActiveEnterTimestampMonotonic; sha256sum "$keys"/*; }
before=$(state)
timed "$KLAB" up --yes
[ "$before" = "$(state)" ]

# Stop and start. Data stays, and nothing runs in between.
k() { sudo k0s kubectl "$@"; }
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
