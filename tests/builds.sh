#!/usr/bin/env bash
# Push code to Forgejo, let it build an image, and run that image.
set -Eeuo pipefail
KLAB=$(realpath "$1")
. "$(dirname "$0")/lib.sh"
start_authority
trap 'diagnose; k -n forgejo-runner get scaledjobs,jobs,pods || true; k -n forgejo-runner logs -l app.kubernetes.io/name=forgejo-runner --all-containers --tail=60 --prefix || true; k -n keda logs deploy/keda-operator --tail=30 || true' ERR

"$KLAB" init lab
sed -i -E 's/rustfs: on/rustfs: off/' klab.yaml
"$KLAB" up --yes
cat ca.crt root.pem > authorities.pem
sed -i 's/forgejo: off.*/forgejo: {domain: git.example.com, builds: on}/' klab.yaml
echo "certificates: {email: test@example.com, server: \"https://$address:14000/dir\", ca: authorities.pem}" >> klab.yaml
allow_authority
timed "$KLAB" up --yes
"$KLAB" verify
"$KLAB" plan | grep 'Nothing to change'
[ "$(grep -c 'git.example.com # klab$' /etc/hosts)" = 1 ]
# Nothing runs without a job.
[ -z "$(k -n forgejo-runner get pods -o name)" ]

password=$(sed -n 's/^forgejo-admin: //p' ~/.klab-secrets/lab/passwords.yaml)
api() {
  curl -fsS --cacert root.pem --resolve "git.example.com:443:$address" -u "platform-admin:$password" \
    -H 'Content-Type: application/json' "https://git.example.com/api/v1$1" "${@:2}"
}
for _ in $(seq 30); do api /version >/dev/null 2>&1 && break; sleep 2; done
api /user/repos -d '{"name": "site", "private": true}' -o /dev/null
token=$(api /users/platform-admin/tokens -d '{"name": "images", "scopes": ["write:package"]}' | jq -r .sha1)
jq -n --arg data "$token" '{$data}' | api /repos/platform-admin/site/actions/secrets/REGISTRY_TOKEN -X PUT -d @-
node=$(k get nodes -o 'jsonpath={.items[0].status.addresses[0].address}')
mkdir -p site/.forgejo/workflows
echo 'built here' > site/index.html
cat > site/Dockerfile <<'END'
FROM docker.io/library/python:3.14-alpine
RUN adduser -D -u 1000 web
COPY index.html /site/
USER 1000
CMD ["python3", "-m", "http.server", "8000", "--directory", "/site"]
END
cat > site/.forgejo/workflows/build.yaml <<END
on: [push]
jobs:
  build:
    runs-on: linux
    steps:
      - uses: actions/checkout@v4
      - run: build-image platform-admin/site:1
        env:
          REGISTRY_USER: platform-admin
          REGISTRY_TOKEN: \${{ secrets.REGISTRY_TOKEN }}
      # Everything here must be closed for a build.
      - shell: python3 {0}
        run: |
          import socket, sys
          for place in [("postgres-rw.postgres.svc.cluster.local", 5432), ("kubernetes.default.svc.cluster.local", 443), ("$node", 6443), ("$node", 10250)]:
              try: socket.create_connection(place, 3)
              except OSError: continue
              sys.exit(f"reached {place}")
END
git -C site init -q -b main
git -C site add -A
git -C site -c user.name=t -c user.email=t@example.com commit -qm test
GIT_SSL_CAINFO=$PWD/root.pem git -C site -c "http.curloptResolve=git.example.com:443:$address" push -q "https://platform-admin:$password@git.example.com/platform-admin/site.git" main

start=$SECONDS state=waiting
while [[ $state =~ ^(waiting|running)$ ]] && ((SECONDS - start < 420)); do
  sleep 3
  state=$(api /repos/platform-admin/site/actions/tasks | jq -r '.workflow_runs[0].status // "waiting"')
done
echo "== $((SECONDS - start)) s: build, $state"
[ "$state" = success ]

# Nobody gets the image without a login, and the application has one.
refuse curl -fsS -o /dev/null --cacert root.pem --resolve "git.example.com:443:$address" https://git.example.com/v2/platform-admin/site/manifests/1
cat >> klab.yaml <<'YAML'
apps:
  site: {image: "git.example.com/platform-admin/site:1", port: 8000}
YAML
timed "$KLAB" up --yes
k -n app-site exec deploy/app -- cat /site/index.html | grep 'built here'

# The logins stay the same while they work.
login() { k -n forgejo-runner get secret forgejo-access -o 'jsonpath={.data}' | sha256sum; }
before=$(login)
"$KLAB" up --yes
[ "$before" = "$(login)" ]

# For rebuild.sh, which has nothing but this backup.
if [ -n "${RUNNER_TEMP:-}" ]; then
  sudo install -d -o "$USER" /mnt/klab-backup
  echo 'backup: {to: /mnt/klab-backup/lab}' >> klab.yaml
  "$KLAB" backup
  sed -n 's/^backup: //p' ~/.klab-secrets/lab/passwords.yaml > /mnt/klab-backup/password
  tar -cf "$RUNNER_TEMP/backup.tar" -C /mnt/klab-backup lab password
fi

# Off again: nothing is left behind.
sed -i 's/, builds: on//' klab.yaml
"$KLAB" up --yes
for name in forgejo-runner keda; do
  for _ in $(seq 60); do k get namespace "$name" >/dev/null 2>&1 || break; sleep 2; done
  refuse k get namespace "$name"
done
"$KLAB" verify
echo "Passed: builds on $(uname -m)"
