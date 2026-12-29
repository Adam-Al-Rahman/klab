#!/usr/bin/env bash
# Prepare a node twice inside a systemd container of the given distribution.
# The container is privileged, and the machine's swap must be off: run this on
# a spare machine or in CI, never on a cluster node.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
IMAGE=$1
NAME=klab-distro-test
WORK=$(mktemp -d)
PODMAN=(sudo podman)
finish() { "${PODMAN[@]}" rm -f -v "$NAME" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap finish EXIT

case "$IMAGE" in
  *ubuntu*|*debian*) SETUP='apt-get update && apt-get install -y systemd systemd-sysv procps iproute2 hostname nftables' ;;
  *fedora*) SETUP='dnf -y install systemd procps-ng iproute hostname nftables' ;;
  *opensuse*) SETUP='zypper --non-interactive install systemd procps iproute2 hostname nftables' ;;
  *archlinux*) SETUP='pacman -Syu --noconfirm procps-ng iproute2 inetutils nftables' ;;
  *) echo "no setup known for $IMAGE" >&2; exit 2 ;;
esac
printf 'FROM %s\nRUN %s\n' "$IMAGE" "$SETUP" > "$WORK/Containerfile"
"${PODMAN[@]}" build -q -t "$NAME" "$WORK"

KLAB_SCRIPT_DIR="$WORK" cargo test --locked --lib generated_scripts_are_valid_bash
"${PODMAN[@]}" run -d --name "$NAME" --hostname "$NAME" --privileged --systemd=always \
  -v /var/lib/containers -v /lib/modules:/lib/modules:ro "$NAME" /usr/lib/systemd/systemd
run() { "${PODMAN[@]}" exec -i "$NAME" "$@"; }
for _ in $(seq 30); do
  case "$(run systemctl is-system-running 2>/dev/null || true)" in running|degraded) break ;; esac
  sleep 1
done

# A firewall that drops everything not allowed, as a careful administrator sets.
run bash -c 'cat > /etc/nftables.conf; mkdir -p /etc/sysconfig /etc/nftables/rules
  cp /etc/nftables.conf /etc/sysconfig/nftables.conf; cp /etc/nftables.conf /etc/nftables/rules/main.nft' <<'EOF'
flush ruleset
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
  }
  chain forward { type filter hook forward priority 0; policy drop; }
}
EOF
if run systemctl cat nftables.service >/dev/null 2>&1; then
  run systemctl enable --now nftables.service
  run nft list chain inet filter input >/dev/null
  FIREWALL=1
else
  FIREWALL=0
fi

run bash -s < "$WORK/discovery.sh" | tee "$WORK/facts"
grep -qx 'KLAB_FACT:init_system=systemd' "$WORK/facts"
grep -qx 'KLAB_FACT:can_sudo=true' "$WORK/facts"

prepare() {
  run bash -s < "$WORK/node-cpu.sh" > "$WORK/output" 2>&1 || { tail -n 60 "$WORK/output"; run journalctl -u crio --no-pager -n 40 || true; exit 1; }
  grep -x 'KLAB_RESULT:status=ready' "$WORK/output"
}
state() { run systemctl show crio -p ActiveEnterTimestampMonotonic; run nft list ruleset; }
prepare
grep '^KLAB_' "$WORK/output"
state > "$WORK/first"
prepare
state > "$WORK/second"
# Doing it again must not restart containers' runtime or repeat firewall rules.
diff "$WORK/first" "$WORK/second"
if [ "$FIREWALL" = 1 ]; then
  grep -q 'comment "klab-10_' "$WORK/second"
  run systemctl restart nftables.service
  run nft list ruleset | sed 's/packets.*bytes [0-9]*//' > "$WORK/restarted"
  grep -q 'comment "klab-10_' "$WORK/restarted"
fi
echo "Passed: $IMAGE"
