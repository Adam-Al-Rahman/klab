# The same word in every place where a platform keeps data, for the tests of
# backups. Needs lib.sh, and the application shop.
opened() { # SERVICE COMMAND...; runs it while the service is open on this computer
  local login result=0 address=http://localhost:3000/api/healthz _
  [ "$1" != infisical ] || address=http://localhost:8080/api/status
  "$KLAB" login "$1" >/dev/null 2>&1 & login=$!
  for _ in $(seq 60); do curl -fsS -o /dev/null "$address" 2>/dev/null && break; sleep 1; done
  "${@:2}" || result=$?
  # With the kubectl below it, which keeps the port.
  pkill -P "$login"; wait "$login" 2>/dev/null || true
  for _ in $(seq 20); do curl -s -o /dev/null "$address" || break; sleep 0.5; done
  return "$result"
}
git_login() { echo "platform-admin:$(sed -n 's/^forgejo-admin: //p' ~/.klab-secrets/lab/passwords.yaml)"; }
psql_shop() { k -n postgres exec -i postgres-1 -c postgres -- psql -XqAt -v ON_ERROR_STOP=1 -d shop; }
cache_shop() { k -n app-shop exec valkey-0 -c valkey -- sh -c "REDISCLI_AUTH=\$VALKEY_PASSWORD valkey-cli $1"; }

push_word() {
  local folder; folder=$(mktemp -d)
  curl -fsS -u "$(git_login)" -H 'Content-Type: application/json' -d '{"name":"try","auto_init":true}' -o /dev/null http://localhost:3000/api/v1/user/repos 2>/dev/null || true
  git clone -q "http://$(git_login)@localhost:3000/platform-admin/try.git" "$folder"
  echo "$1" > "$folder/word"
  git -C "$folder" add word
  git -C "$folder" -c user.name=t -c user.email=t@example.com commit -qm "$1"
  git -C "$folder" push -q
}
# Infisical encrypts its secrets with a key that only klab has. Its login and the
# project are kept next to the backups, for the other machine.
INFISICAL=/mnt/klab-backup/infisical.json
infisical() { # METHOD PATH [BODY]; without a login as long as there is none
  local login=() token
  token=$(jq -r '.token // empty' "$INFISICAL" 2>/dev/null) || true
  [ -z "$token" ] || login=(-H "Authorization: Bearer $token")
  curl -sS --fail-with-body -X "$1" -H 'Content-Type: application/json' "${login[@]}" ${3:+-d "$3"} "http://localhost:8080/api$2"
}
save_secret() {
  local method=PATCH answer token project
  if [ ! -e "$INFISICAL" ]; then
    method=POST
    answer=$(infisical POST /v1/admin/bootstrap '{"email":"t@example.com","password":"only-for-this-test-1","organization":"try"}') || { echo "$answer" >&2; return 1; }
    token=$(jq -er .identity.credentials.token <<<"$answer") || return
    jq -n --arg token "$token" '{$token}' > "$INFISICAL"
    answer=$(infisical POST /v1/projects '{"projectName":"try"}') || { echo "$answer" >&2; return 1; }
    project=$(jq -er .project.id <<<"$answer") || return
    jq -n --arg token "$token" --arg project "$project" '{$token, $project}' > "$INFISICAL"
  fi
  answer=$(infisical "$method" /v4/secrets/WORD "$(jq -c --arg word "$1" '{projectId: .project, environment: "dev", secretPath: "/", secretValue: $word}' "$INFISICAL")") || { echo "$answer" >&2; return 1; }
}
read_secret() {
  infisical GET "/v4/secrets/WORD?projectId=$(jq -r .project "$INFISICAL")&environment=dev&secretPath=/" | jq -r .secret.secretValue
}

write_word() {
  echo "set client_min_messages = warning; set role shop; create table if not exists words (word text); delete from words; insert into words values ('$1');" | psql_shop
  cache_shop "set word $1" >/dev/null
  try shop "$RC" "$S3 echo $1 > /tmp/f; rc object copy /tmp/f s/shop/word" >/dev/null
  opened forgejo push_word "$1"
  opened infisical save_secret "$1"
}
expect_word() { # every place has this word
  [ "$(echo 'select word from words' | psql_shop)" = "$1" ]
  [ "$(cache_shop 'get word')" = "$1" ]
  try shop "$RC" "$S3 rc object show s/shop/word | grep -x $1" >/dev/null
  [ "$(opened forgejo curl -fsS -u "$(git_login)" http://localhost:3000/api/v1/repos/platform-admin/try/raw/word)" = "$1" ]
  [ "$(opened infisical read_secret)" = "$1" ]
  # The repository and the database of Forgejo agree.
  [ "$(opened forgejo curl -fsS -u "$(git_login)" 'http://localhost:3000/api/v1/repos/platform-admin/try/commits?limit=1' | jq -r '.[0].commit.message' | head -n 1)" = "$1" ]
  # The application uses its database with its own password.
  try shop "$PSQL" "psql \"\$DATABASE_URL\" -Atc \"select word from words\" | grep -x $1" >/dev/null
  echo "== all data says: $1"
}
no_leftovers() {
  [ -z "$(k -n postgres exec postgres-1 -c postgres -- psql -Atc "select datname from pg_database where datname like 'klab%'")" ]
  [ -z "$(sudo find /var/openebs/local -maxdepth 1 -name '*klab*')" ]
  [ "$(k get deployments,statefulsets -A -o json | jq '[.items[].metadata.annotations // {} | select(has("klab.io/copies-before-restore"))] | length')" = 0 ]
}
