#!/usr/bin/env bash
# Move a platform with data from older versions to the ones of this klab.
set -Eeuo pipefail
KLAB=$(realpath "$1")
. "$(dirname "$0")/lib.sh"

"$KLAB" init lab
sed -i 's/rustfs: on/rustfs: off/' klab.yaml
cat >> klab.yaml <<'YAML'
apps:
  shop:
    image: docker.io/library/python:3.14-alpine
    command: [python3, -m, http.server, "8000", --directory, /etc]
    port: 8000
    user: 1000
    health: /hostname
    uses: [postgres, valkey]
YAML
cp klab.yaml new.yaml
# The commit before the one in this klab, and an older Kubernetes. 1.36.7 refuses the services.
commit=$(sed -n 's/^const MODULES: &str = "\(.*\)";/\1/p' "$(dirname "$KLAB")/../../src/services.rs")
git clone -q --filter=blob:none --no-checkout https://github.com/Adam-Al-Rahman/kubernetes-orchestration.git modules
older=$(git -C modules rev-parse "$commit^")
cat >> klab.yaml <<YAML
overrides: {kubernetes: v1.36.6+k0s.0, modules: $older}
YAML
"$KLAB" up --yes
version() { k get nodes -o 'jsonpath={.items[0].status.nodeInfo.kubeletVersion}'; }
[ "$(version)" = v1.36.6+k0s ]
sql() { k -n postgres exec -i postgres-1 -c postgres -- psql -v ON_ERROR_STOP=1 -At "$@"; }
sql shop -c 'create table kept as select 42 as a'
k create configmap kept --from-literal=a=b

# `up` leaves versions alone, and an upgrade does not start on something broken.
cp new.yaml klab.yaml
refuse "$KLAB" up --yes
k -n app-shop scale deploy/app --replicas=0
k -n app-shop run broken --image=docker.io/library/python:0 --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"broken","image":"docker.io/library/python:0","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}'
refuse "$KLAB" upgrade --yes
[ "$(version)" = v1.36.6+k0s ]
[ ! -e .klab/before-upgrade ]
k -n app-shop delete pod broken
k -n app-shop scale deploy/app --replicas=1
k -n app-shop rollout status deploy/app --timeout=60s

timed "$KLAB" upgrade --yes
[ "$(version)" = v1.36.8+k0s ]
[ "$(k -n flux-system get gitrepository modules -o 'jsonpath={.spec.ref.commit}')" = "$commit" ]
[ "$(sql shop -c 'select a from kept')" = 42 ]
[ "$(k get configmap kept -o 'jsonpath={.data.a}')" = b ]
"$KLAB" upgrade --yes | grep 'has the versions of this klab'
"$KLAB" plan | grep 'Nothing to change'

# The copies from before are complete, and only for their owner.
[ "$(stat -c %a .klab/before-upgrade .klab/before-upgrade/*.sql.gz | xargs)" = "700 600" ]
zcat .klab/before-upgrade/*.sql.gz > dump
grep -q 'CREATE TABLE public.kept' dump
grep -q 'PostgreSQL database cluster dump complete' dump
sudo sh -c 'tar tzf /var/lib/klab/before-upgrade/*.tar.gz' | tee state >/dev/null
grep -q etcd state
[ "$(sudo stat -c %a /var/lib/klab/before-upgrade)" = 700 ]

# The way back is refused.
echo 'overrides: {kubernetes: v1.36.6+k0s.0}' >> klab.yaml
refuse "$KLAB" upgrade --yes
[ "$(version)" = v1.36.8+k0s ]
echo "Passed: upgrade on $(uname -m)"
