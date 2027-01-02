#!/usr/bin/env bash
# One controller and two workers, as virtual machines: grow, lose a machine, shrink.
set -Eeuo pipefail
KLAB=$(realpath "$1")
export NODES=3
. "$(dirname "$0")/lib.sh"

sudo apt-get update -q >/dev/null
sudo apt-get install -qy --no-install-recommends qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients virtinst cloud-image-utils dnsmasq-base >/dev/null
sudo chmod 666 /dev/kvm
images=https://cloud-images.ubuntu.com/releases/24.04/release
curl -fsSLO "$images/ubuntu-24.04-server-cloudimg-amd64.img"
curl -fsSL "$images/SHA256SUMS" | grep ' \*ubuntu-24.04-server-cloudimg-amd64.img$' | sha256sum -c -
ssh-keygen -q -t ed25519 -N '' -f key
sudo virsh net-start default 2>/dev/null || true
disks=/var/lib/libvirt/images
sudo mv ubuntu-24.04-server-cloudimg-amd64.img "$disks/base.img"
machine() { # NAME NUMBER MEMORY
  sudo virsh net-update default add ip-dhcp-host "<host mac='52:54:00:00:00:$2' name='$1' ip='192.168.122.$2'/>" --live >/dev/null
  printf '#cloud-config\nhostname: %s\nssh_authorized_keys: ["%s"]\n' "$1" "$(cat key.pub)" > "$1.yaml"
  cloud-localds "$1.iso" "$1.yaml"
  sudo mv "$1.iso" "$disks/"
  sudo qemu-img create -q -f qcow2 -b base.img -F qcow2 "$disks/$1.img" 40G
  sudo virt-install --name "$1" --memory "$3" --vcpus 2 --cpu host-passthrough --import --osinfo ubuntu24.04 \
    --disk "$disks/$1.img" --disk "$disks/$1.iso,device=cdrom" --network "network=default,mac=52:54:00:00:00:$2" \
    --graphics none --noautoconsole >/dev/null
}
on() { ssh -i key -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 "ubuntu@192.168.122.$1" "${@:2}"; }
machine controller 11 2560
machine worker-a 12 4608
machine worker-b 13 4608
for number in 11 12 13; do
  for _ in $(seq 60); do on "$number" true 2>/dev/null && break; sleep 3; done
  on "$number" cloud-init status --wait >/dev/null
done
echo "== $SECONDS s: three machines"

kubectl=
k() {
  [ -n "$kubectl" ] || kubectl=$(ls ~/.local/share/klab/tools/kubectl/*/kubectl)
  KUBECONFIG=.klab/kubeconfig/lab.yaml "$kubectl" "$@"
}
until_ok() { local _; for _ in $(seq 100); do "$@" >/dev/null 2>&1 && return; sleep 3; done; echo "never worked: $*" >&2; "$@"; }

cat > klab.yaml <<YAML
name: lab
nodes:
  - {host: 192.168.122.11, role: controller, user: ubuntu, key: $PWD/key}
  - {host: 192.168.122.12, role: worker, user: ubuntu, key: $PWD/key}
services:
  postgres: on
apps:
  shop:
    image: docker.io/library/python:3.14-alpine
    command: $HELLO
    port: 8000
    user: 1000
    health: /etc/hostname
    uses: [postgres]
    scale: {min: 2, max: 2}
YAML
"$KLAB" plan
timed "$KLAB" up --yes
"$KLAB" verify
sql() { k -n postgres exec -i "$(k -n postgres get clusters.postgresql.cnpg.io postgres -o 'jsonpath={.status.currentPrimary}')" -c postgres -- psql -v ON_ERROR_STOP=1 -At "$@"; }
sql -c 'create table kept as select 42 as a'
# The keys stay on the controller: a worker never gets them.
on 11 sudo test -f /etc/k0s/encryption-config.yaml
refuse on 12 sudo test -e /etc/k0s/encryption-config.yaml

# Another machine gets work, and a copy of the database.
timed "$KLAB" node add 192.168.122.13 --role worker --user ubuntu --key "$PWD/key" --yes
"$KLAB" node list
[ "$("$KLAB" node list | grep -c 192.168.122.)" = 3 ]
on_machines() { k get pods -A -l "$1" --field-selector=status.phase=Running -o 'jsonpath={range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | grep -c .; }
copied() { [ "$(sql -c "select count(*) from pg_stat_replication where state = 'streaming'")" = 1 ]; }
until_ok copied
[ "$(on_machines cnpg.io/cluster=postgres)" = 2 ]
k -n app-shop rollout restart deploy/app
k -n app-shop rollout status deploy/app --timeout=120s
[ "$(on_machines app.kubernetes.io/name=app)" = 2 ]
"$KLAB" verify

# What goes from one machine to the other is encrypted.
agent=$(k -n kube-system get pods -l k8s-app=cilium -o name | head -n 1)
k -n kube-system exec "$agent" -c cilium-agent -- cilium-dbg encrypt status | tee encryption
grep -q Wireguard encryption
grep -qE 'Number of peers: +1' encryption

# A machine fails. The applications and the database go on without it.
primary=$(k -n postgres get clusters.postgresql.cnpg.io postgres -o 'jsonpath={.status.currentPrimary}')
lost=$(k -n postgres get pod "$primary" -o 'jsonpath={.spec.nodeName}')
sudo virsh destroy "$lost"
start=$SECONDS
moved() { [ "$(k -n postgres get clusters.postgresql.cnpg.io postgres -o 'jsonpath={.status.currentPrimary}')" != "$primary" ] && [ "$(sql -c 'select a from kept')" = 42 ]; }
until_ok moved
echo "== $((SECONDS - start)) s: database on the other machine"
available() { [ "$(k -n app-shop get deploy app -o 'jsonpath={.status.availableReplicas}')" = 2 ]; }
until_ok available
echo "== $((SECONDS - start)) s: all copies on the other machine"
"$KLAB" status | tee status
grep -q "$lost" status

# It comes back, and catches up.
sudo virsh start "$lost"
until_ok copied
[ "$(sql -c 'select a from kept')" = 42 ]
timed "$KLAB" stop --yes
timed "$KLAB" start
until_ok copied

# Public access, seen from another computer: this one is none of the three.
start_authority 192.168.122.1
cp klab.yaml closed.yaml
python3 - <<'PY'
text = open("klab.yaml").read()
open("klab.yaml", "w").write(text.replace("    port: 8000\n", "    port: 8000\n    domain: shop.example.com\n    login: /login\n"))
PY
echo 'certificates: {email: test@example.com, server: "https://192.168.122.1:14000/dir", ca: ca.crt}' >> klab.yaml
allow_authority
timed "$KLAB" up --yes | tee up
entry=$(k -n gateway get service gateway -o 'jsonpath={.status.loadBalancer.ingress[*].ip}')
grep -q "$entry" up
curl -fsS -d "{\"ip\": \"$entry\"}" http://127.0.0.1:8055/set-default-ipv4
"$KLAB" up --yes # asks for the certificate again
visit() { curl -fsS --connect-timeout 5 --cacert root.pem --resolve "shop.example.com:443:$entry" https://shop.example.com/; }
until_ok visit
# The limits count visitors by address: it must be the real one.
visit > page; cat page; grep -q 'hello 192.168.122.1$' page
cp closed.yaml klab.yaml
"$KLAB" up --yes
for _ in $(seq 30); do visit >/dev/null 2>&1 || break; sleep 2; done
refuse visit

# --- record everything
records=$(mktemp -d)
( trap - ERR; set +e; while :; do
  { date +%T; k -n postgres get pods,pvc -o wide --no-headers; k -n postgres get clusters.postgresql.cnpg.io postgres -o json | jq -c '{spec: .spec.instances, s: (.status | {phase, phaseReason, instances, readyInstances, currentPrimary, targetPrimary, danglingPVC, initializingPVC, unusablePVC, healthyPVC, conditions: [.conditions[] | "\(.type)=\(.status) \(.message)"]})}'
    k -n flux-system get kustomizations.kustomize.toolkit.fluxcd.io -o json | jq -r '.items[] | select(.metadata.name | startswith("postgres")) | "\(.metadata.name) gen \(.metadata.generation)/\(.status.observedGeneration) \([.status.conditions[] | "\(.type)=\(.status): \(.message)"] | join(" | "))"' | cut -c1-400; echo; } >> "$records/state" 2>&1
  sleep 5; done ) & recorder=$!
tell() { kill "$recorder"; echo "RECORD-BEGIN"; cat "$records/state"; echo "EVENTS"; k -n postgres get events --sort-by=.lastTimestamp | tail -60; echo "OPERATOR"; k -n cnpg-system logs deploy/cloudnative-pg --tail=400 | jq -rc '"\(.ts) \(.level) \(.msg) \(.error // "")"' | uniq -c -f1 | tail -150 | cut -c1-300; echo "FLUX"; k -n flux-system logs deploy/kustomize-controller --tail=200 | grep postgres | tail -40 | cut -c1-400; echo "RECORD-END"; }
# One machine less. Its database copy is not the only one.
refuse "$KLAB" node remove 192.168.122.13 --yes
timed "$KLAB" node remove 192.168.122.13 --yes --abandon-volumes
refuse grep -q 192.168.122.13 klab.yaml
timeout 420 "$KLAB" up --yes || true
tell
exit 0
[ "$(sql -c 'select a from kept')" = 42 ]
"$KLAB" verify
"$KLAB" plan | grep 'Nothing to change'
echo "Passed: one controller and two workers"
