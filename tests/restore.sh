#!/usr/bin/env bash
# Build a platform again on an empty machine, from nothing but a backup that
# backup.sh made on another one, and its password.
set -Eeuo pipefail
KLAB=$(realpath "$1")
BACKUP=$(realpath "$2")
TESTS=$(realpath "$(dirname "$0")")
. "$TESTS/lib.sh"
. "$TESTS/data.sh"

sudo install -d -o "$USER" /mnt/klab-backup
tar -xf "$BACKUP" -C /mnt/klab-backup
refuse "$KLAB" restore --from /mnt/klab-backup/lab <<< wrong
[ ! -e klab.yaml ]
"$KLAB" restore --from /mnt/klab-backup/lab < /mnt/klab-backup/password
[ "$(stat -c %a ~/.klab-secrets/lab)" = 700 ]
[ "$(stat -c %a ~/.klab-secrets/lab/passwords.yaml)" = 600 ]
timed "$KLAB" up --yes
timed "$KLAB" restore --yes
expect_word three
no_leftovers
"$KLAB" verify
"$KLAB" plan | grep 'Nothing to change'
# It goes on with the same backups.
"$KLAB" backup
"$KLAB" backup --list
echo "Passed: restore on $(uname -m)"
