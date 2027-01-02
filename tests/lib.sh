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
# Why containers stopped that were started again.
last_words() {
  k get pods -A -o json | jq -r '.items[] | .metadata as $pod | .status.containerStatuses[]? | select(.restartCount > 0)
    | "\($pod.namespace) \($pod.name) \(.name) \(.restartCount) \(.lastState.terminated | "\(.exitCode) \(.reason) \(.startedAt) \(.finishedAt)")"' |
    while read -r namespace pod container count end; do
      echo "-- $namespace/$pod $container: $count restarts, last end: $end"
      k -n "$namespace" logs "$pod" -c "$container" --previous --tail=12 </dev/null 2>&1 | cut -c1-400
    done
}
diagnose() {
  echo "== failed after $SECONDS s, in line ${BASH_LINENO[0]}"
  [ -n "${NODES:-}" ] || sudo journalctl -u k0scontroller -u crio --no-pager -n 60 || true
  k get pods -A -o wide || true
  last_words || true
  k get resourcesets,gitrepositories,kustomizations,helmreleases,clusters,databases,databaseroles,jobs,hpa -A || true
  for path in /openapi/v2 /openapi/v3 /apis/metrics.k8s.io/v1beta1; do echo "$path: $(k get --raw "$path" 2>&1 | head -c 200)"; done
  k get apiservices | grep -v ' True ' || true
  k get events -A --field-selector type=Warning --sort-by=.lastTimestamp | tail -n 30 || true
}
trap diagnose ERR

# A website that says which address its visitor has.
# shellcheck disable=SC2034
HELLO='[python3, -uc, "import http.server, os\nclass H(http.server.BaseHTTPRequestHandler):\n  def do_GET(self):\n    self.send_response(200); self.end_headers(); self.wfile.write(('\''hello '\'' + str(self.headers.get('\''X-Forwarded-For'\''))).encode())\n  do_POST = do_GET\nhttp.server.ThreadingHTTPServer(('\'''\'', int(os.environ['\''PORT'\''])), H).serve_forever()"]'

# Pebble, the test server of Let's Encrypt, at the address $1 of this machine.
# All names lead there too. ca.crt signs Pebble's own certificate, root.pem the others.
address=
start_authority() {
  local arch tool _
  address=${1:-$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')}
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
  for _ in $(seq 20); do curl -fsSk https://127.0.0.1:15000/roots/0 -o root.pem 2>/dev/null && return; sleep 1; done
  return 1
}

allow_authority() {
  # The gateway may reach the internet, and here also Pebble.
  k create namespace gateway >/dev/null
  k apply -f - >/dev/null <<'YAML'
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: test-authority, namespace: gateway}
spec:
  endpointSelector: {}
  egress: [{toEntities: [host, world], toPorts: [{ports: [{port: "14000", protocol: TCP}]}]}]
YAML
}

# Commands in the place of an application, with its connections and its network.
try() { # APP IMAGE SCRIPT
  local name="try-$RANDOM" phase
  k apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $name, namespace: app-$1}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: try
      image: $2
      command: [sh, -c, '$3']
      envFrom: [{secretRef: {name: connections}}]
      env: [{name: HOME, value: /tmp}]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
      volumeMounts: [{name: ca, mountPath: /etc/klab/postgres}]
  volumes: [{name: ca, secret: {secretName: postgres-ca}}]
YAML
  for _ in $(seq 90); do
    phase=$(k -n "app-$1" get pod "$name" -o 'jsonpath={.status.phase}')
    case "$phase" in Succeeded | Failed) break ;; esac
    sleep 1
  done
  k -n "app-$1" logs "$name" | tail -n 5
  [ "$phase" = Succeeded ]
}
# shellcheck disable=SC2034
PSQL=ghcr.io/cloudnative-pg/postgresql:18.7-standard-trixie
# shellcheck disable=SC2034
RC=docker.io/rustfs/rc:v0.1.40
# shellcheck disable=SC2034,SC2016
S3='export RC_HOST_s="http://$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY@${AWS_ENDPOINT_URL_S3#http://}"; echo hi > /tmp/f;'
