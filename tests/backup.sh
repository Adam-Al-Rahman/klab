#!/usr/bin/env bash
# Back up a platform with data, change the data, and bring it back.
# Leaves the backup in RUNNER_TEMP for restore.sh, which uses it on another machine.
set -Eeuo pipefail
KLAB=$(realpath "$1")
TESTS=$(realpath "$(dirname "$0")")
. "$TESTS/lib.sh"
. "$TESTS/data.sh"

"$KLAB" init lab
sed -i 's/forgejo: off/forgejo: on/' klab.yaml
cat >> klab.yaml <<YAML
backup: {to: /mnt/klab-backup/lab}
apps:
  shop:
    image: docker.io/library/python:3.14-alpine
    command: $HELLO
    port: 8000
    user: 1000
    uses: [postgres, valkey, rustfs]
YAML
sudo install -d -o "$USER" /mnt/klab-backup
timed "$KLAB" up --yes
"$KLAB" status | grep 'Backups: none yet'
refuse "$KLAB" backup --list

write_word one
timed "$KLAB" backup | tee first
grep -q 'Write down the password' first
"$KLAB" status | grep 'less than an hour ago'
"$KLAB" backup --list | tee list
grep -qE 'databases/shop.*caches/app-shop.*files/forgejo.*files/rustfs' list
# Nobody can read it, and klab does not show the password.
refuse grep -rqE 'PostgreSQL|platform-admin' /mnt/klab-backup
refuse grep -qF "$(sed -n 's/^backup: //p' ~/.klab-secrets/lab/passwords.yaml)" first list

write_word two
echo 'set role shop; create table newer (a int);' | psql_shop
timed "$KLAB" restore --check
expect_word two
no_leftovers

timed "$KLAB" restore --yes | tee restored
expect_word one
[ "$(echo "select count(*) from pg_tables where tablename = 'newer'" | psql_shop)" = 0 ]
no_leftovers
"$KLAB" plan | grep 'Nothing to change'

# The way back, and klab dies in the middle of it.
undo=$(sed -n 's/^To undo this restore later: klab restore //p' restored)
"$KLAB" restore "$undo" --yes > killed 2>&1 & restore=$!
for _ in $(seq 300); do grep -q Replacing killed && break; sleep 1; done
sleep 8
kill -9 "$restore"; wait "$restore" || true
cat killed
k get deployments,statefulsets -A -o json | grep copies-before-restore >/dev/null
refuse "$KLAB" backup
timed "$KLAB" restore "$undo" --yes
expect_word two
no_leftovers

# Without the disk, no second backup on the disk of the computer.
mv /mnt/klab-backup/lab /mnt/klab-backup/away
refuse "$KLAB" backup
refuse "$KLAB" restore --yes
mv /mnt/klab-backup/away /mnt/klab-backup/lab

write_word three
"$KLAB" backup
"$KLAB" verify
"$KLAB" stop --yes
"$KLAB" start
expect_word three
if [ -n "${RUNNER_TEMP:-}" ]; then
  sed -n 's/^backup: //p' ~/.klab-secrets/lab/passwords.yaml > /mnt/klab-backup/password
  tar -cf "$RUNNER_TEMP/backup.tar" -C /mnt/klab-backup lab password
fi
echo "Passed: backup on $(uname -m)"
