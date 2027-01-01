# Runs as root on each node. PHASE is kubernetes, apps or data, in this order.
set -euo pipefail
CRUN=(/usr/local/bin/crun --root /run/crun)
# These keep data: they stop last, and are never forced.
DATA='^(postgres|valkey|rustfs)$'
# Ignores the stop signal once Kubernetes is off. It stores nothing.
STUBBORN='^konnectivity-agent$'

running() { # ids of the running containers
  # Listing fails when a container disappears halfway. Try again: an incomplete
  # list would make a running container look stopped.
  local list
  for _ in $(seq 20); do
    if list="$("${CRUN[@]}" list 2>/dev/null)"; then
      awk '$3 == "running" { print $1 }' <<<"$list"
      return
    fi
    sleep 0.5
  done
  echo "cannot list the containers" >&2
  return 1
}

named() { # "id name" of every running container; one without a name is a pod's own helper
  local id ids name
  ids="$(running)"
  for id in $ids; do
    name="$("${CRUN[@]}" state "$id" 2>/dev/null |
      sed -n 's/^.*"io\.kubernetes\.container\.name" *: *"\([^"]*\)".*$/\1/p' | head -n 1 || true)"
    echo "$id ${name:-pod}"
  done
}

wait_gone() { # SECONDS ID...; prints the ids that are still running
  local end=$((SECONDS + $1)) left up; shift
  while :; do
    up="$(running)"
    left="$(grep -Fxf <(printf '%s\n' "$@") <<<"$up" || true)"
    [[ -z "$left" || $SECONDS -ge $end ]] && break
    sleep 1
  done
  printf '%s' "$left"
}

signal() { # SIGNAL ID...
  local sig="$1" id; shift
  for id in "$@"; do "${CRUN[@]}" kill "$id" "$sig" 2>/dev/null || true; done
}

if [[ "$PHASE" == kubernetes ]]; then
  # First, or it would start the containers again.
  for unit in k0scontroller.service k0sworker.service; do
    if systemctl cat "$unit" >/dev/null 2>&1; then systemctl stop "$unit"; fi
  done
  exit 0
fi
[[ -x "${CRUN[0]}" ]] || exit 0
list="$(named)"

if [[ "$PHASE" == apps ]]; then
  mapfile -t apps < <(awk -v d="$DATA" -v s="$STUBBORN" 'NF && $2 !~ d && $2 !~ s { print $1 }' <<<"$list")
  ((${#apps[@]})) || exit 0
  signal SIGTERM "${apps[@]}"
  left="$(wait_gone 45 "${apps[@]}")"
  if [[ -n "$left" ]]; then
    echo "Forced to stop: $(grep -F "$left" <<<"$list" | cut -d' ' -f2 | sort | xargs)"
    mapfile -t apps <<<"$left"
    signal SIGKILL "${apps[@]}"
  fi
  exit 0
fi

mapfile -t data < <(awk -v d="$DATA" 'NF && $2 ~ d { print $1 }' <<<"$list")
if ((${#data[@]})); then
  signal SIGTERM "${data[@]}"
  left="$(wait_gone 240 "${data[@]}")"
  if [[ -n "$left" ]]; then
    echo "still closing after 4 minutes, and not forced, to protect the data: $(grep -F "$left" <<<"$list" | cut -d' ' -f2 | xargs). Wait a little, then run: klab stop" >&2
    exit 1
  fi
fi
mapfile -t stubborn < <(awk -v s="$STUBBORN" 'NF && $2 ~ s { print $1 }' <<<"$list")
if ((${#stubborn[@]})); then signal SIGKILL "${stubborn[@]}"; fi
left="$(running)"
if [[ -n "$left" ]]; then mapfile -t all <<<"$left"; left="$(wait_gone 15 "${all[@]}")"; fi
if [[ -n "$left" ]]; then
  echo "still running: $(grep -F "$left" <<<"$list" | cut -d' ' -f2 | xargs). Run again: klab stop" >&2
  exit 1
fi
# CRI-O stays on, empty. Restarted without Cilium it would wait 30 seconds for
# each old pod. A restart of the machine is not affected.
