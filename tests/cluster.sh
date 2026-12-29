#!/usr/bin/env bash
# Create a real one-node cluster on this machine with klab and check it.
# This takes over the machine: only for CI or a disposable virtual machine.
set -Eeuo pipefail
[ "${CI:-}" = true ] || { echo "refusing to run outside CI; set CI=true on a disposable machine" >&2; exit 2; }
KLAB=$(realpath "$1")
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)

# CI machines come with Docker, whose firewall klab does not manage here.
sudo systemctl disable --now docker.socket docker.service containerd.service 2>/dev/null || true
sudo nft flush ruleset
sudo systemctl start ssh

ssh-keygen -q -t ed25519 -N '' -f "$WORK/key"
mkdir -p ~/.ssh
cat "$WORK/key.pub" >> ~/.ssh/authorized_keys
chmod 700 ~/.ssh
chmod 600 ~/.ssh/authorized_keys
chmod go-w ~
ssh-keyscan 127.0.0.1 >> ~/.ssh/known_hosts 2>/dev/null

ADDRESS=$(ip -o route get 1.1.1.1 | sed -n 's/.* src \([^ ]*\).*/\1/p')
sed -e "s/192\.0\.2\.10/$ADDRESS/" -e "s/user: klab/user: $USER/" -e "s|~/.ssh/id_ed25519|$WORK/key|" \
  examples/k0sctl.yaml > "$WORK/k0sctl.yaml"
cd "$WORK"

diagnose() {
  sudo journalctl -u k0scontroller -u crio --no-pager -n 80 || true
  sudo k0s kubectl get pods -A -o wide || true
  sudo k0s kubectl -n kube-system describe pods -l k8s-app=cilium | tail -n 30 || true
  sudo find /var/log/pods -path '*cilium-agent*' -name '*.log' -exec sh -c 'echo "== $1"; tail -n 120 "$1"' _ {} \; || true
}
trap diagnose ERR

"$KLAB" cluster validate
"$KLAB" cluster bootstrap --dry-run
"$KLAB" cluster bootstrap --yes
crio_started() { systemctl show crio -p ActiveEnterTimestampMonotonic; }
before=$(crio_started)
"$KLAB" cluster apply --yes
[ "$before" = "$(crio_started)" ]
"$KLAB" cluster status
"$KLAB" node list
"$KLAB" node inspect --ip 127.0.0.1 --identity "$WORK/key"

# Things klab must refuse.
if "$KLAB" node remove 127.0.0.1 --yes; then echo "removed the only controller" >&2; exit 1; fi
if "$KLAB" node add --role worker --key "$WORK/key" --dry-run; then echo "added the same machine twice" >&2; exit 1; fi

[ "$(stat -c %a .klab/kubeconfig/example-lab.yaml)" = 600 ]
if compgen -G '.k0sctl-klab-stage-*' >/dev/null; then echo "a temporary file was left behind" >&2; exit 1; fi
echo "Passed: cluster on $(uname -m)"
