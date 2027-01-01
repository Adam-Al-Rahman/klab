# Shared by the tests that build a platform from klab.yaml on this machine.
# They take over the machine: only for CI or a disposable virtual machine.
# Needs KLAB, and leaves the shell in an empty folder.
[ "${CI:-}" = true ] || { echo "refusing to run outside CI; set CI=true on a disposable machine" >&2; exit 2; }
cd "$(mktemp -d)" || exit

# A test on virtual machines sets NODES, and leaves this machine alone.
if [ -z "${NODES:-}" ]; then
# CI machines come with Docker, whose firewall klab does not manage here.
sudo systemctl disable --now docker.socket docker.service containerd.service 2>/dev/null || true
sudo nft flush ruleset
# The services need room for their images.
sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc
# klab.yaml says `host: local`, so no SSH server is needed.
sudo systemctl disable --now ssh.socket ssh.service 2>/dev/null || true
fi

k() { sudo k0s kubectl "$@"; }
refuse() { if "$@"; then echo "should have been refused: $*" >&2; exit 1; fi; }
timed() { local start=$SECONDS; "$@"; echo "== $((SECONDS - start)) s: ${*:2}"; }
diagnose() {
  echo "== failed after $SECONDS s, in line ${BASH_LINENO[0]}"
  [ -n "${NODES:-}" ] || sudo journalctl -u k0scontroller -u crio --no-pager -n 60 || true
  k get pods -A -o wide || true
  k get resourcesets,gitrepositories,kustomizations,helmreleases,clusters,databases,databaseroles,jobs,hpa -A || true
  k get events -A --field-selector type=Warning --sort-by=.lastTimestamp | tail -n 30 || true
}
trap diagnose ERR
