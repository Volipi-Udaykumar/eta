#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
VM_IPS=("10.0.1.87" "10.0.1.254")
STATE="$ROOT/.demo-control"
KEY="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
KNOWN="${ETA_DEMO_KNOWN_HOSTS:-$ROOT/deploy/docker-demo-current-known-hosts}"
JUMP="ubuntu@10.115.202.208"
TOKEN_FILE="${ETA_API_TOKEN_FILE:-$HOME/.eta-hunter-token.RVuU4v}"
GREEN=$'\033[32m' RED=$'\033[31m' YELLOW=$'\033[33m' RESET=$'\033[0m'

info() { printf '%s%s%s\n' "$GREEN" "$*" "$RESET"; }
warn() { printf '%s%s%s\n' "$YELLOW" "$*" "$RESET" >&2; }
fail() { printf '%s%s%s\n' "$RED" "$*" "$RESET" >&2; exit 1; }

[[ $# == 1 && ( "$1" == start || "$1" == stop || "$1" == start-processor || "$1" == stop-processor ) ]] ||
    fail "Usage: bash $0 start|stop|start-processor|stop-processor"
if [[ "${ETA_REMOTE_SYNC_MODE:-0}" == 1 && ( "$1" == start || "$1" == start-processor ) ]]; then
    fail "Remote sync mode forbids starting a laptop processor or demo traffic."
fi
[[ ${VM_IPS[0]} == 10.0.1.87 && ${VM_IPS[1]} == 10.0.1.254 && ${#VM_IPS[@]} == 2 ]] ||
    fail "Update examples/start_demo.sh and its scope guards before changing the VM array."
if [[ "$1" == start || "$1" == stop ]]; then
    [[ -r "$KEY" && -r "$KNOWN" ]] || fail "SSH key or pinned host keys are unavailable."
fi
mkdir -p "$STATE"
chmod 700 "$STATE"
mkdir "$STATE/lock" 2>/dev/null || fail "Another control operation is running, or $STATE/lock is stale."
trap 'rmdir "$STATE/lock"' EXIT

printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$KEY" "$JUMP"
SSH=(-i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
     -o "UserKnownHostsFile=$KNOWN" -o GlobalKnownHostsFile=/dev/null
     -o ConnectTimeout=10 -o "ProxyCommand=$proxy")
remote() { local host="$1"; shift; ssh "${SSH[@]}" "ubuntu@$host" "$@"; }

expected_command() {
    case "$1" in
        api) printf '%s' "$ROOT/.venv/bin/python -u main.py" ;;
        processor) printf '%s' "$ROOT/.venv/bin/python -u amx_processor.py " ;;
        *) return 1 ;;
    esac
}

# Verify the recorded process start time and exact command prefix before signalling.
managed_pid() {
    local name="$1" file="$STATE/$1.pid" pid stamp saved actual expected
    [[ -f "$file" ]] || return 1
    IFS= read -r pid < "$file"
    [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]] || { warn "Invalid PID file: $file"; return 2; }
    stamp="$STATE/$name.start"
    [[ -r "$stamp" ]] || { warn "Missing process identity for $name; inspect $file."; return 2; }
    saved="$(< "$stamp")"
    if ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$file" "$stamp"
        return 1
    fi
    actual="$(ps -p "$pid" -o lstart=)"
    expected="$(expected_command "$name")"
    [[ "$actual" == "$saved" ]] || { warn "PID $pid was reused; refusing to signal it."; return 2; }
    actual="$(ps -p "$pid" -o command=)"
    [[ "$actual" == "$expected"* ]] || { warn "PID $pid is not the expected $name process."; return 2; }
    printf '%s\n' "$pid"
}

start_service() {
    local name="$1" pid expected status
    if managed_pid "$name" >/dev/null; then
        info "$name is already managed."
        return
    else
        status=$?
        (( status == 1 )) || fail "Cannot verify $name process ownership."
    fi
    expected="$(expected_command "$name")"
    if ps -axo command= | grep -F "$expected" | grep -v 'grep -F' >/dev/null; then
        fail "$name is already running outside this script. Stop it through its owner first."
    fi
    nohup bash "$ROOT/deploy/run_local_demo.sh" "$name" >>"$STATE/$name.log" 2>&1 </dev/null &
    pid=$!
    printf '%s\n' "$pid" > "$STATE/$name.pid"
    sleep 2
    if ! kill -0 "$pid" 2>/dev/null; then
        rm -f "$STATE/$name.pid"
        fail "$name exited; inspect $STATE/$name.log."
    fi
    ps -p "$pid" -o lstart= > "$STATE/$name.start"
    managed_pid "$name" >/dev/null || fail "$name failed to start."
    info "Started $name (PID $pid)."
}

stop_service() {
    local name="$1" pid i expected status
    if pid="$(managed_pid "$name")"; then
        :
    else
        status=$?
        (( status == 1 )) || return 1
        expected="$(expected_command "$name")"
        if ps -axo command= | grep -F "$expected" | grep -v 'grep -F' >/dev/null; then
            warn "$name is running outside this script; it was not stopped."
            return 1
        fi
        info "$name is already stopped."
        return 0
    fi
    kill -TERM "$pid"
    for i in {1..20}; do
        if ! kill -0 "$pid" 2>/dev/null; then
            rm -f "$STATE/$name.pid" "$STATE/$name.start"
            info "Stopped $name."
            return 0
        fi
        sleep 1
    done
    warn "$name did not stop gracefully; inspect PID $pid."
    return 1
}

traffic_state() {
    local host="$1" target="$2" command port
    command="$(bash "$ROOT/examples/traffic_personas.sh" --listener-command --target "$target")" || return 1
    port="$(printf '%s\n' "$command" | awk '{for (i=1;i<NF;i++) if ($i=="--port") {print $(i+1); exit}}')"
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 1
    remote "$host" "sudo -A systemctl is-active --quiet eta-demo-https.service && ss -H -lnt | awk -v address='$host:$port' -v any='0.0.0.0:$port' '\$4 == address || \$4 == any {found=1} END {exit !found}' && status=\$(sudo -A bash /home/ubuntu/eta-demo/traffic_personas.sh --target $target --status) && printf '%s\\n' \"\$status\" | grep -q 'Worker running\\.'"
}

stop_traffic() {
    local host target failed=0
    for host in "${VM_IPS[@]}"; do
        if [[ "$host" == "${VM_IPS[0]}" ]]; then target="${VM_IPS[1]}"; else target="${VM_IPS[0]}"; fi
        if ! remote "$host" "sudo -A bash /home/ubuntu/eta-demo/traffic_personas.sh --target $target --stop"; then
            warn "Could not request traffic stop on $host."
            failed=1
        fi
        if ! remote "$host" 'set -e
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
            esac'; then
            warn "Could not stop the demo listener on $host."
            failed=1
        fi
    done
    return "$failed"
}

if [[ "$1" == start-processor ]]; then
    start_service processor
    info "Processor process is running; collector connectivity is not yet verified."
elif [[ "$1" == stop-processor ]]; then
    stop_service processor || fail "Processor stop was incomplete."
elif [[ "$1" == start ]]; then
    [[ -r "$TOKEN_FILE" && -s "$TOKEN_FILE" ]] || fail "API token file is missing or empty."
    export ETA_API_TOKEN_FILE="$TOKEN_FILE"
    export ETA_API_TOKEN
    ETA_API_TOKEN="$(< "$TOKEN_FILE")"
    for host in "${VM_IPS[@]}"; do
        remote "$host" 'sudo -A systemctl start docker && sudo -A systemctl is-active --quiet docker' ||
            fail "Docker is unavailable on $host."
    done
    start_service api
    ready=false
    for attempt in {1..30}; do
        if curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8000/health >/dev/null 2>&1; then
            ready=true
            break
        fi
        managed_pid api >/dev/null || fail "API exited during startup; inspect $STATE/api.log."
        sleep 1
    done
    [[ "$ready" == true ]] || fail "API health check timed out; inspect $STATE/api.log."
    start_service processor
    info "Processor process is running; collector connectivity is not yet verified."
    if traffic_state "${VM_IPS[0]}" "${VM_IPS[1]}" && traffic_state "${VM_IPS[1]}" "${VM_IPS[0]}"; then
        info "Demo listeners and workers are already active."
    else
        warn "Starting bounded synthetic HTTPS traffic; indicators are not guaranteed."
        bash "$ROOT/examples/start_demo.sh" || fail "Traffic launch failed; inspect launcher output."
        info "Traffic launch accepted. Verify fresh AMX metadata and worker logs."
    fi
else
    status=0
    stop_traffic || status=1
    stop_service processor || status=1
    stop_service api || status=1
    (( status == 0 )) || fail "Stop was incomplete; inspect the errors above."
    info "Stop requested; allow 45 seconds for traffic workers to exit. Containers were retained."
fi
