#!/usr/bin/env bash
# Run two applications from klab.yaml, and try to get from one into the other.
set -Eeuo pipefail
KLAB=$(realpath "$1")
. "$(dirname "$0")/lib.sh"

"$KLAB" init lab
cat >> klab.yaml <<'YAML'
apps:
  shop:
    image: docker.io/library/python:3.14-alpine
    command: [python3, -uc, &server "import http.server, os\nclass H(http.server.BaseHTTPRequestHandler):\n  def do_GET(self):\n    self.send_response(200); self.end_headers(); self.wfile.write(os.environ.get('GREETING', '').encode())\nprint('started'); http.server.ThreadingHTTPServer(('', int(os.environ['PORT'])), H).serve_forever()"]
    port: 8000
    user: 1000
    internet: true
    uses: [postgres, valkey, rustfs]
    scale: {min: 1, max: 3}
    env: {GREETING: hello}
  blog:
    image: docker.io/library/python:3.14-alpine
    command: [python3, -uc, *server]
    port: 8000
    user: 1000
    uses: [postgres, rustfs]
YAML
"$KLAB" plan
[ ! -e ~/.klab-secrets ]
timed "$KLAB" up --yes
"$KLAB" verify
"$KLAB" app list | tee apps
grep -qE '^shop +1/1 +postgres,valkey,rustfs' apps
"$KLAB" logs shop > logs; grep -q started logs
"$KLAB" login shop > /dev/null & login=$!
for _ in $(seq 20); do [ "$(curl -fs http://localhost:8000/)" = hello ] && break; sleep 1; done
[ "$(curl -fs http://localhost:8000/)" = hello ]
kill "$login"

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
PSQL=ghcr.io/cloudnative-pg/postgresql:18.7-standard-trixie
RC=docker.io/rustfs/rc:v0.1.40
S3='export RC_HOST_s="http://$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY@${AWS_ENDPOINT_URL_S3#http://}"; echo hi > /tmp/f;'

# Its own database, encrypted and with a checked certificate, and no other.
try shop $PSQL 'psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c "create table t (a int)" -c "select ssl from pg_stat_ssl where pid = pg_backend_pid() and ssl" | grep -w t'
try blog $PSQL 'psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c "create table t (a int)"'
try shop $PSQL 'psql "$(echo "$DATABASE_URL" | sed s,/shop?,/blog?,)" -c "select 1" 2>&1 | grep reject'
try shop $PSQL 'psql "$(echo "$DATABASE_URL" | sed s,verify-full,disable,)" -c "select 1" 2>&1 | grep reject'

# Its own bucket, and no other.
try shop $RC "$S3"' rc object copy /tmp/f s/shop/f && rc object show s/shop/f | grep hi'
refuse try shop $RC "$S3"' rc object copy /tmp/f s/blog/f'
refuse try shop $RC "$S3"' rc object list s/blog'

# Its own cache. Others cannot even connect.
ping='import os,socket,sys,urllib.parse as u
a=u.urlparse(sys.argv[1] or os.environ["VALKEY_URL"]); s=socket.create_connection((a.hostname,a.port),5)
s.sendall(f"AUTH {a.password}\r\nPING\r\n".encode()); d=b""
while b"PONG" not in d: d+=s.recv(99) or sys.exit("closed")'
k -n app-shop exec deploy/app -- python3 -c "$ping" ""
refuse k -n app-blog exec deploy/app -- python3 -c "$ping" redis://:x@valkey.app-shop.svc.cluster.local:6379

# The internet only where klab.yaml allows it, and never another application.
open='import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 5)'
k -n app-shop exec deploy/app -- python3 -c "$open" github.com 443
refuse k -n app-blog exec deploy/app -- python3 -c "$open" github.com 443
refuse k -n app-blog exec deploy/app -- python3 -c "$open" app.app-shop.svc.cluster.local 80

# A secret reaches the application, and nothing else shows it.
printf 'very-secret-%s' 1 | "$KLAB" secrets set shop STRIPE_KEY
"$KLAB" plan | tee plan
grep -q 'app-shop.*secrets' plan
timed "$KLAB" up --yes | tee up
# `up` ends when the new version runs, not when Kubernetes has been told about it.
k -n app-shop rollout status deploy/app --timeout=1s
newest=$(k -n app-shop get pods -l app.kubernetes.io/name=app --sort-by=.metadata.creationTimestamp -o name | tail -n 1)
[ "$(k -n app-shop exec "$newest" -- printenv STRIPE_KEY)" = very-secret-1 ]
refuse grep -rF very-secret plan up .klab klab.yaml
"$KLAB" plan | grep 'Nothing to change'

# Work makes more copies, up to the maximum.
k -n app-shop exec deploy/app -- timeout 200 python3 -c 'while True: pass' & work=$!
start=$SECONDS
for _ in $(seq 60); do
  copies=$(k -n app-shop get deploy app -o 'jsonpath={.status.readyReplicas}')
  [ "${copies:-0}" -ge 2 ] && break
  sleep 3
done
echo "== $((SECONDS - start)) s: from 1 to $copies copies"
[ "$copies" -ge 2 ]
kill "$work" 2>/dev/null || true

# When the machine is full, klab says so.
sed -i 's/scale: {min: 1, max: 3}/scale: {min: 2, max: 2}\n    memory: 30Gi/' klab.yaml
timeout 60 "$KLAB" up --yes || true
"$KLAB" status | tee status
grep -q 'no machine has room' status
# A correction does not wait until the mistake times out.
sed -i '/memory: 30Gi/d' klab.yaml
start=$SECONDS
"$KLAB" up --yes
[ $((SECONDS - start)) -lt 240 ]

# Removing an application keeps its database and its files.
sed -i '/^  blog:/,$d' klab.yaml
"$KLAB" up --yes
for _ in $(seq 30); do k get namespace app-blog 2>/dev/null || break; sleep 2; done
refuse k get namespace app-blog
[ "$(echo '\dt' | k -n postgres exec -i postgres-1 -c postgres -- psql blog | grep -cw t)" = 1 ]
"$KLAB" verify
echo "Passed: applications on $(uname -m)"
