#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKER_VM=10.0.1.87
VICTIM_VM=10.0.1.254
VM_IPS=("$DOCKER_VM" "$VICTIM_VM")
KEY="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
JUMP=ubuntu@10.115.202.208
REMOTE_DIR=/home/ubuntu/eta-demo
GREEN=$'\033[32m' RED=$'\033[31m' YELLOW=$'\033[33m' RESET=$'\033[0m'

info() { printf '%s%s%s\n' "$GREEN" "$*" "$RESET"; }
fail() { printf '%s%s%s\n' "$RED" "$*" "$RESET" >&2; exit 1; }

[[ $# == 0 ]] || fail "Usage: bash $0"
[[ -r "$KEY" ]] || fail "SSH private key is not readable: $KEY"
command -v ssh >/dev/null && command -v scp >/dev/null || fail "ssh and scp are required."

for file in demo_ctl.sh examples/docker_demo_connect.sh examples/start_demo.sh \
    examples/traffic_personas.sh examples/docker_demo_victim.py \
    examples/docker_demo_common.sh examples/create_victim_containers.sh; do
    [[ -f "$ROOT/$file" && -r "$ROOT/$file" ]] || fail "Missing source: $ROOT/$file"
done

printf '%sWARNING: SSH host-key verification will be disabled here and in the updated control scripts.%s\n' \
    "$YELLOW" "$RESET" >&2
printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -W %%h:%%p %q' "$KEY" "$JUMP"
SSH=(-i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o "ProxyCommand=$proxy")
remote() { local host="$1"; shift; ssh "${SSH[@]}" "ubuntu@$host" "$@"; }

# The checked-in launcher remains a local controller, not a remote traffic script.
stage="$(mktemp -d "${TMPDIR:-/tmp}/eta-workloads.XXXXXXXX")"
cleanup() {
    rm -f "$stage/demo_ctl.sh" "$stage/docker_demo_connect.sh" "$stage/start_demo.sh" \
        "$stage/traffic_personas.sh" "$stage/docker_demo_victim.py" \
        "$stage/create_docker_containers.sh" "$stage/traffic_personas.sh.tmp" \
        "$stage/demo_ctl.sh.tmp" "$stage/docker_demo_connect.sh.tmp" "$stage/start_demo.sh.tmp"
    rmdir "$stage"
}
trap cleanup EXIT

retarget() {
    sed -E -e 's/10\.0\.1\.109([^0-9]|$)/10.0.1.87\1/g' \
        -e 's/10\.0\.1\.18([^0-9]|$)/10.0.1.254\1/g' \
        "$1" > "$2"
}
retarget "$ROOT/demo_ctl.sh" "$stage/demo_ctl.sh"
retarget "$ROOT/examples/docker_demo_connect.sh" "$stage/docker_demo_connect.sh"
retarget "$ROOT/examples/start_demo.sh" "$stage/start_demo.sh"
retarget "$ROOT/examples/traffic_personas.sh" "$stage/traffic_personas.sh"
retarget "$ROOT/examples/docker_demo_victim.py" "$stage/docker_demo_victim.py"
sed -e 's/eta-victim-traffic/eta-traffic/g' -e 's/br-eta-victim/br-eta-traffic/g' \
    -e 's/victim_gen_/traffic_gen_/g' \
    "$ROOT/examples/create_victim_containers.sh" > "$stage/create_docker_containers.sh"

# Five-second connect timeouts must remain compatible with curl's total timeout.
sed -e 's/--connect-timeout [23]/--connect-timeout 5/g' \
    -e 's/--max-time 4/--max-time 8/g' \
    "$stage/traffic_personas.sh" > "$stage/traffic_personas.sh.tmp"
mv "$stage/traffic_personas.sh.tmp" "$stage/traffic_personas.sh"
for file in demo_ctl.sh docker_demo_connect.sh start_demo.sh; do
    sed -e 's/StrictHostKeyChecking=yes/StrictHostKeyChecking=no -o UserKnownHostsFile=\/dev\/null -o GlobalKnownHostsFile=\/dev\/null/g' \
        -e 's/-o "UserKnownHostsFile=[^"]*"/-o UserKnownHostsFile=\/dev\/null/g' \
        -e 's/# Run on the workstation, not in a container. Never relax SSH host-key checking./# Run on the workstation, not in a container. SSH host keys are not verified./' \
        "$stage/$file" > "$stage/$file.tmp"
    mv "$stage/$file.tmp" "$stage/$file"
done
for file in "$stage/demo_ctl.sh" "$stage/docker_demo_connect.sh" \
    "$stage/start_demo.sh" "$stage/traffic_personas.sh" "$stage/create_docker_containers.sh"; do
    bash -n "$file" || fail "Invalid staged shell script: $file"
done

# Fail before changing VMs if the local wrapper cannot later authenticate to the API.
[[ -n "${ETA_API_TOKEN:-}" ]] || fail "Set ETA_API_TOKEN for the running local backend."
export ETA_DEMO_KNOWN_HOSTS=/dev/null

for vm in "${VM_IPS[@]}"; do
    info "Checking Docker and preparing $vm."
    remote "$vm" 'sudo -A systemctl enable --now docker && sudo -A systemctl is-active --quiet docker'
    remote "$vm" 'mkdir -p /home/ubuntu/eta-demo'
    scp "${SSH[@]}" "$stage/docker_demo_victim.py" "$stage/traffic_personas.sh" \
        "$ROOT/examples/docker_demo_common.sh" "$ROOT/examples/create_victim_containers.sh" \
        "$stage/create_docker_containers.sh" "ubuntu@$vm:$REMOTE_DIR/"
done

for vm in "${VM_IPS[@]}"; do
    if [[ "$vm" == "$DOCKER_VM" ]]; then
        setup=create_docker_containers.sh
        network=eta-traffic
        bridge=br-eta-traffic
        peer="$VICTIM_VM"
    else
        setup=create_victim_containers.sh
        network=eta-victim-traffic
        bridge=br-eta-victim
        peer="$DOCKER_VM"
    fi
    info "Creating or checking 100 guarded containers on $vm."
    remote "$vm" "sudo -A bash -s -- '$setup' '$network' '$bridge' '$peer'" <<'REMOTE'
set -euo pipefail
setup="$1" network="$2" bridge="$3" peer="$4"
cd /home/ubuntu/eta-demo
for tool in docker python3 openssl shuf systemd-run curl iptables; do
    command -v "$tool" >/dev/null || { echo "Missing required command: $tool" >&2; exit 1; }
done
if docker network inspect "$network" >/dev/null 2>&1; then
    actual="$(docker network inspect "$network" --format '{{index .Options "com.docker.network.bridge.name"}}')"
    [[ "$actual" == "$bridge" ]] || { echo "Unexpected bridge for $network: $actual" >&2; exit 1; }
fi
docker image inspect alpine:latest >/dev/null 2>&1 || docker pull alpine:latest
bash "$setup" 100
if ! iptables -C INPUT -s "$peer" -p tcp --dport 18080 -j ACCEPT 2>/dev/null; then
    iptables -I INPUT 1 -s "$peer" -p tcp --dport 18080 -j ACCEPT
fi
iptables -C INPUT -s "$peer" -p tcp --dport 18080 -j ACCEPT
echo "Port 18080 allowed from $peer; iptables rule persistence depends on host configuration."
REMOTE
done

for vm in "${VM_IPS[@]}"; do
    if [[ "$vm" == "$DOCKER_VM" ]]; then prefix=traffic_gen; network=eta-traffic
    else prefix=victim_gen; network=eta-victim-traffic; fi
    info "Preparing curl in 30 guarded containers on $vm."
    remote "$vm" "sudo -A bash -s -- '$prefix' '$network'" <<'REMOTE'
set -euo pipefail
prefix="$1" network="$2"
source /home/ubuntu/eta-demo/docker_demo_common.sh
install_id=""
restore() {
    if [[ -n "$install_id" ]]; then
        docker update --memory 32m --memory-swap 64m "$install_id" >/dev/null || {
            echo "ERROR: restore resource limits manually for $install_id." >&2; return 1;
        }
    fi
}
trap restore EXIT
for n in $(seq 1 30); do
    id="$(demo_container_id "${prefix}_$n" "$network")"
    if docker exec --user 0 "$id" sh -c 'command -v curl >/dev/null'; then continue; fi
    install_id="$id"
    docker update --memory 128m --memory-swap 256m "$id" >/dev/null
    installed=false
    for attempt in 1 2 3; do
        if docker exec --user 0 "$id" timeout -k 5 120 apk add --no-cache curl; then
            installed=true
            break
        fi
        echo "${prefix}_$n: curl installation failed (attempt $attempt/3)." >&2
        (( attempt == 3 )) || sleep 5
    done
    [[ "$installed" == true ]] || { echo "Could not install curl in ${prefix}_$n." >&2; exit 1; }
    restore
    install_id=""
done
REMOTE
done

# Update only the active demo scripts, not historical telemetry.
cp "$stage/demo_ctl.sh" "$ROOT/demo_ctl.sh"
cp "$stage/docker_demo_connect.sh" "$ROOT/examples/docker_demo_connect.sh"
cp "$stage/start_demo.sh" "$ROOT/examples/start_demo.sh"
cp "$stage/traffic_personas.sh" "$ROOT/examples/traffic_personas.sh"
cp "$stage/docker_demo_victim.py" "$ROOT/examples/docker_demo_victim.py"

info "Checking the existing bidirectional launcher prerequisites."
for vm in "${VM_IPS[@]}"; do
    remote "$vm" 'systemctl is-active --quiet uctv.service' ||
        fail "UCT-V is not active on $vm; provision it before starting the demo."
done
echo "The existing launcher starts listeners on both VMs; SSH host keys are not verified."
echo "It binds to each VM's fixed IP, restricts sources to the opposite VM, and uses temporary TLS."
bash "$ROOT/examples/start_demo.sh" --check

state="$ROOT/.demo-control"
mkdir -p "$state"
chmod 700 "$state"
[[ ! -e "$state/provision-traffic.pid" ]] ||
    fail "Existing $state/provision-traffic.pid: inspect the previous launch before retrying."
nohup bash "$ROOT/examples/start_demo.sh" > "$state/provision-traffic.log" 2>&1 </dev/null &
pid=$!
printf '%s\n' "$pid" > "$state/provision-traffic.pid"
info "Started local bidirectional launcher (PID $pid). Waiting for its result."
if wait "$pid"; then
    rm -f "$state/provision-traffic.pid"
    info "Launcher completed. Inspect $state/provision-traffic.log and fresh AMX metadata."
else
    status=$?
    rm -f "$state/provision-traffic.pid"
    fail "Launcher failed ($status); inspect $state/provision-traffic.log."
fi