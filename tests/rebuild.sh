#!/usr/bin/env bash
# The image of the application is only on Forgejo, and Forgejo is only in the
# backup of builds.sh. Build the platform again on an empty machine.
set -Eeuo pipefail
KLAB=$(realpath "$1")
BACKUP=$(realpath "$2")
. "$(dirname "$0")/lib.sh"
start_authority
cat ca.crt root.pem > authorities.pem

sudo install -d -o "$USER" /mnt/klab-backup
tar -xf "$BACKUP" -C /mnt/klab-backup
"$KLAB" restore --from /mnt/klab-backup/lab < /mnt/klab-backup/password | tee next
grep -q 'images of app-site' next
grep -q 'put back authorities.pem' next
sed -i -E "s,https://[0-9.]+:14000/dir,https://$address:14000/dir," klab.yaml

# The application cannot start, because its image is not there yet.
"$KLAB" up --yes > up 2>&1 & up=$!
allowed=
for _ in $(seq 600); do
  if [ -z "$allowed" ] && k get crd ciliumnetworkpolicies.cilium.io >/dev/null 2>&1; then
    (trap - ERR; allow_authority) >/dev/null 2>&1 || true
    k -n gateway get ciliumnetworkpolicies test-authority >/dev/null 2>&1 && allowed=yes
  fi
  grep -qx 'Waiting for: app-site' up && break
  kill -0 "$up" || break
  sleep 1
done
cat up
grep -qx 'Waiting for: app-site' up
kill "$up"; wait "$up" || true

timed "$KLAB" restore --yes
k -n app-site rollout status deploy/app --timeout=60s
k -n app-site exec deploy/app -- cat /site/index.html | grep 'built here'
timed "$KLAB" up --yes
"$KLAB" verify
"$KLAB" plan | grep 'Nothing to change'
echo "Passed: rebuild on $(uname -m)"
