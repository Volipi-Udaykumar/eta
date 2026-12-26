#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
VM_IPS=("10.0.1.109" "10.0.1.18")
KEY="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
KNOWN="${ETA_DEMO_KNOWN_HOSTS:-$ROOT/deploy/docker-demo-known-hosts}"
JUMP="ubuntu@10.115.202.208"
DB="$ROOT/data/eta.sqlite3"
RED=$'\033[31m' GREEN=$'\033[32m' RESET=$'\033[0m'

fail() { printf '%s%s%s\n' "$RED" "$*" "$RESET" >&2; exit 1; }
[[ $# == 0 ]] || fail "Usage: bash $0"
[[ ${VM_IPS[0]} == 10.0.1.109 && ${VM_IPS[1]} == 10.0.1.18 && ${#VM_IPS[@]} == 2 ]] ||
    fail "Update the demo scope guards before changing the VM array."
[[ -r "$KEY" && -r "$KNOWN" ]] || fail "SSH key or pinned host keys are unavailable."
[[ -z "${ETA_DB_PATH:-}" || "$ETA_DB_PATH" == "data/eta.sqlite3" || "$ETA_DB_PATH" == "$DB" ]] ||
    fail "A custom ETA_DB_PATH is set; refusing to remove a different database."
command -v lsof >/dev/null || fail "lsof is required to check for open database files."
[[ -t 0 ]] || fail "Run interactively; cleanup requires confirmation."

printf '%sThis removes verified ETA demo containers on %s and %s and deletes %s (plus SQLite WAL/SHM).%s\n' \
    "$RED" "${VM_IPS[0]}" "${VM_IPS[1]}" "$DB" "$RESET"
printf 'Type RESET ETA LAB to continue: '
read -r answer
[[ "$answer" == "RESET ETA LAB" ]] || fail "Cancelled; no changes made."

bash "$ROOT/demo_ctl.sh" stop || fail "Stop failed; refusing cleanup."
echo "Waiting 50 seconds for cooperative traffic workers to exit."
sleep 50

printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$KEY" "$JUMP"
SSH=(-i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
     -o "UserKnownHostsFile=$KNOWN" -o ConnectTimeout=10 -o "ProxyCommand=$proxy")

for host in "${VM_IPS[@]}"; do
    if [[ "$host" == "${VM_IPS[0]}" ]]; then
        prefix=traffic_gen network=eta-traffic
    else
        prefix=victim_gen network=eta-victim-traffic
    fi
    ssh "${SSH[@]}" "ubuntu@$host" "sudo -A bash -s -- $prefix $network" <<'REMOTE'
set -euo pipefail
prefix="$1" network="$2"
source /home/ubuntu/eta-demo/docker_demo_common.sh
names="$(docker container ls -a --format '{{.Names}}')"
ids=()
for ((i=1; i<=100; i++)); do
    name="${prefix}_$i"
    if [[ $'\n'"$names"$'\n' == *$'\n'"$name"$'\n'* ]]; then
        id="$(demo_container_id "$name" "$network")"
        if [[ "$(docker inspect --format '{{.State.Running}}' "$id")" == true ]] &&
           docker exec "$id" test -d /tmp/eta-load-test.lock; then
            echo "$name still has a worker reservation; refusing deletion." >&2
            exit 1
        fi
        ids+=("$id")
    fi
done
for id in "${ids[@]+"${ids[@]}"}"; do
    docker rm -f "$id"
done
echo "Removed ${#ids[@]} verified $prefix containers."
REMOTE
done

for file in "$DB" "$DB-wal" "$DB-shm"; do
    [[ ! -L "$file" ]] || fail "Refusing to delete symlink: $file"
    [[ ! -e "$file" || -f "$file" ]] || fail "Not a regular file: $file"
    if [[ -e "$file" ]]; then
        rc=0
        lsof -t -- "$file" > /dev/null || rc=$?
        (( rc == 1 )) || fail "Database file is open or lsof failed: $file"
    fi
done
rm -f -- "$DB" "$DB-wal" "$DB-shm"
printf '%sLocal telemetry reset complete. The FAISS index is in memory; no vector directory was deleted.%s\n' "$GREEN" "$RESET"
echo "Capture storage and the remote AMX collector spool were retained; old active telemetry may be reingested."
