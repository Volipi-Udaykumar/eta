#!/usr/bin/env bash
set -euo pipefail

# Run on the workstation, not in a container.
root="$(cd "$(dirname "$0")" && pwd)"
key="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
known_hosts="${ETA_DEMO_KNOWN_HOSTS:-$root/../deploy/docker-demo-current-known-hosts}"
jump=ubuntu@10.115.202.208
docker_vm=10.0.1.87
victim_vm=10.0.1.254
mode="${1:-start}"
[[ $# -le 1 && ( "$mode" == start || "$mode" == --check || "$mode" == --stop ) ]] || {
    echo "Usage: bash $0 [start|--check|--stop]" >&2; exit 2;
}
[[ -r "$key" && -r "$known_hosts" ]] || {
    echo "Set ETA_DEMO_SSH_KEY and ETA_DEMO_KNOWN_HOSTS to existing verified files." >&2; exit 1;
}
options=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
         -o "UserKnownHostsFile=$known_hosts" -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10)
printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$key" "$jump"
options+=(-o "ProxyCommand=$proxy")
remote() { local vm="$1"; shift; ssh "${options[@]}" "ubuntu@$vm" "$@"; }

if [[ "$mode" == --stop ]]; then
    failed=0
    for pair in "$docker_vm $victim_vm" "$victim_vm $docker_vm"; do
        read -r vm peer <<<"$pair"
        remote "$vm" "sudo -A bash /home/ubuntu/eta-demo/traffic_personas.sh --target $peer --stop \
            --legacy --ids 1-30 --expected-count 30 --expected-hostname \$(hostname)" || failed=1
        remote "$vm" 'set -e
            if state="$(systemctl show eta-demo-https.service --property=LoadState --value)"; then
                :
            else
                rc=0
                systemctl status --no-pager eta-demo-https.service >/dev/null 2>&1 || rc=$?
                if [ "$rc" -eq 4 ]; then state=not-found; else exit 1; fi
            fi
            case "$state" in
                not-found) echo "Demo listener unit is already absent." ;;
                loaded) sudo -A systemctl stop eta-demo-https.service ;;
                *) echo "Unexpected demo listener unit state: $state" >&2; exit 1 ;;
            esac' || failed=1
    done
    [[ "$failed" == 0 ]] || { echo "Stop was incomplete." >&2; exit 1; }
    echo "Stop requested. Allow 45 seconds for worker cleanup; no containers or evidence deleted."
    exit
fi

listener_command="$(bash "$root/traffic_personas.sh" --listener-command --target "$victim_vm" --docker-host "$docker_vm")"
listener_port="$(printf '%s\n' "$listener_command" | awk '{for (i=1;i<NF;i++) if ($i=="--port") {print $(i+1); exit}}')"
[[ "$listener_port" =~ ^[1-9][0-9]{0,4}$ ]] && (( listener_port <= 65535 )) || {
    echo "Could not determine the configured demo listener port." >&2; exit 1;
}
count="${ETA_DEMO_CONTAINER_COUNT:-100}"
[[ "$count" =~ ^[1-9][0-9]{1,2}$ ]] && (( count >= 30 && count <= 100 )) || {
    echo "ETA_DEMO_CONTAINER_COUNT must be an integer from 30 to 100." >&2; exit 2;
}

for pair in "$docker_vm $victim_vm" "$victim_vm $docker_vm"; do
    read -r vm peer <<<"$pair"
    remote "$vm" "sudo -A bash -s -- $vm $count $listener_port" <<'REMOTE'
set -euo pipefail
for command in docker python3 openssl shuf systemd-run curl; do
    command -v "$command" >/dev/null
done
systemctl is-active --quiet uctv.service
port="$3"
if ss -H -lnt "sport = :$port" | grep -q .; then
    echo "Port $port is occupied; stop the old approved listener explicitly first." >&2
    exit 1
fi
vm="$1"
count="$2"
network=eta-traffic
prefix=traffic_gen
[[ "$vm" == 10.0.1.87 ]] || { network=eta-victim-traffic; prefix=victim_gen; }
source /home/ubuntu/eta-demo/docker_demo_common.sh
expected="$(demo_network_subnet "$network")"
[[ "$(docker network inspect "$network" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')" == "$expected" ]]
ip link show "$([[ "$prefix" == traffic_gen ]] && echo br-eta-traffic || echo br-eta-victim)" >/dev/null
for n in $(seq 1 "$count"); do
    id="$(demo_container_id "${prefix}_$n" "$network")"
    [[ "$(docker inspect --format '{{.State.Running}}' "$id")" == true ]]
    if docker exec "$id" test -d /tmp/eta-load-test.lock; then
        echo "${prefix}_$n still has a worker reservation; inspect it before relaunching." >&2
        exit 1
    fi
done
running="$(docker container ls --filter status=running --format '{{.Names}}')"
actual="$(printf '%s\n' "$running" | awk -v prefix="$prefix" '$0 ~ ("^" prefix "_[1-9][0-9]*$") {n++} END {print n+0}')"
[[ "$actual" == "$count" ]] || {
    echo "Expected exactly $count running ${prefix}_* containers; found $actual." >&2; exit 1;
}
echo "$vm: $count guarded running nodes; UCT-V active; port $port free."
REMOTE
done

python3 - <<'PY'
import json
import os
from urllib.request import Request, urlopen

token = os.environ.get("ETA_API_TOKEN")
if not token:
    raise SystemExit("Set ETA_API_TOKEN to the running backend's token; it is never printed.")
request = Request("http://127.0.0.1:8000/api/v2/status",
                  headers={"Authorization": "Bearer " + token})
with urlopen(request, timeout=15) as response:
    status = json.load(response)
if status.get("source") != "ingested_metadata_only":
    raise SystemExit("Unexpected backend status; verify the live metadata API.")
print("Authenticated backend ready. This does not verify FM, processor scope or clean baselines.")
PY
for vm in "$docker_vm" "$victim_vm"; do
    before="$(date +%s)"
    remote_now="$(remote "$vm" 'date +%s')" || {
        echo "Could not read the clock on $vm." >&2; exit 1;
    }
    after="$(date +%s)"
    [[ "$remote_now" =~ ^[0-9]{10}$ ]] &&
        (( remote_now >= before - 5 && remote_now <= after + 5 )) || {
        echo "$vm clock differs by more than five seconds, allowing for SSH delay; synchronize clocks before launch." >&2; exit 1;
    }
done
[[ "$mode" != --check ]] || exit 0
start_at="$(( $(date +%s) + 240 ))"
started=false
listeners=()
launch_pids=()
launched_pairs=()
cleanup() {
    if [[ "$started" != true ]]; then
        echo "Launch failed: requesting cleanup of this wrapper's listeners/workers." >&2
        for pid in "${launch_pids[@]+"${launch_pids[@]}"}"; do
            [[ -n "$pid" ]] || continue
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        done
        for pair in "${launched_pairs[@]+"${launched_pairs[@]}"}"; do
            read -r vm peer <<<"$pair"
            remote "$vm" "sudo -A bash /home/ubuntu/eta-demo/traffic_personas.sh --target $peer --stop \
                --legacy --ids 1-30 --expected-count 30 --expected-hostname \$(hostname)" ||
                echo "Cleanup failed on $vm; inspect explicitly." >&2
        done
        for vm in "${listeners[@]+"${listeners[@]}"}"; do
            remote "$vm" 'sudo -A systemctl stop eta-demo-https.service' ||
                echo "Listener cleanup failed on $vm; inspect explicitly." >&2
        done
    fi
}
trap cleanup EXIT

for pair in "$docker_vm $victim_vm" "$victim_vm $docker_vm"; do
    read -r vm peer <<<"$pair"
    scp "${options[@]}" "$root/traffic_personas.sh" "$root/docker_demo_victim.py" \
        "$root/docker_demo_common.sh" "ubuntu@$vm:/home/ubuntu/eta-demo/"
    remote "$vm" "sudo -A systemd-run --collect --unit=eta-demo-https \
        --property=RuntimeMaxSec=1500 --property=UMask=0077 \
        /usr/bin/python3 -u /home/ubuntu/eta-demo/docker_demo_victim.py \
        --port $listener_port --self-signed --minutes 25 --max-upload-mib 10 \
        --bind-ip $vm --allow-source $peer"
    listeners+=("$vm")
done

for pair in "$docker_vm $victim_vm" "$victim_vm $docker_vm"; do
    read -r vm peer <<<"$pair"
    remote "$vm" "bash -s -- $peer $listener_port" <<'REMOTE'
set -euo pipefail
peer="$1"
port="$2"
ready=false
for attempt in $(seq 1 15); do
    if headers=$(curl --insecure --noproxy '*' --proto '=https' -fsS --max-time 3 -D - -o /dev/null "https://$peer:$port/") &&
       printf '%s\n' "$headers" | tr -d '\r' | grep -iq '^X-ETA-Max-Upload-Bytes: 10485760$'; then
        ready=true
        break
    fi
    sleep 1
done
[[ "$ready" == true ]] || { echo "Opposite VM HTTPS listener not ready." >&2; exit 1; }
echo "Verified HTTPS connectivity to $peer:$port."
REMOTE
done

echo "Preparing both pools concurrently; shared start epoch: $start_at."
echo "Selecting explicit legacy hosts 1-30 with existing curl; no APK installs during this launch."
for pair in "$docker_vm $victim_vm" "$victim_vm $docker_vm"; do
    read -r vm peer <<<"$pair"
    launched_pairs+=("$pair")
    remote "$vm" "sudo -A bash /home/ubuntu/eta-demo/traffic_personas.sh --https --prepared-only --target $peer \
        --docker-host $docker_vm --start-at $start_at --legacy --ids 1-30 --expected-count 30 \
        --expected-hostname \$(hostname)" &
    launch_pids+=("$!")
done
failed=0
for i in "${!launch_pids[@]}"; do
    wait "${launch_pids[i]}" || failed=1
    launch_pids[i]=""
done
[[ "$failed" == 0 ]] || exit 1
started=true
echo "Both launchers accepted 30 workers. Workers self-bound to ten minutes; listeners to 25 minutes."
echo "Inspect worker logs and fresh collector records: accepted launches are not proof of detection."
echo "https callbacks need >=21 captured sessions (~100s) for measured cross-session timing."
echo "Exfiltration still requires measured tx/rx >100 and tx_rate >3x a real prior encrypted baseline."
echo "No score is forced or guaranteed. Dashboard: http://127.0.0.1:8000/"
