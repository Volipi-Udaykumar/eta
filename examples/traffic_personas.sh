#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/docker_demo_common.sh"

mode=start
transport=https
target=10.0.1.254
target_set=false
docker_host=10.0.1.87
docker_host_set=false
start_at=0
prepared_only=false
dry_run=false
instance_alias=""
legacy=false
selection_ids=""
expected_count=""
expected_hostname=""
usage() {
    echo "Usage: $0 [--dry-run|--stop|--status] (--instance-alias a|b|--legacy) --ids IDS --expected-count N --expected-hostname HOST [--target IP] [--docker-host IP] [--start-at UNIX_SECONDS] [--prepared-only]" >&2
}
while (( $# )); do
    case "$1" in
        start) mode=start; shift ;;
        --http)
            echo "Plaintext HTTP mode is not supported; use HTTPS." >&2
            exit 2
            ;;
        --https) shift ;;
        --prepared-only) prepared_only=true; shift ;;
        --dry-run) dry_run=true; shift ;;
        --legacy) legacy=true; shift ;;
        --instance-alias)
            (( $# >= 2 )) && [[ -z "$instance_alias" && ( "$2" == a || "$2" == b ) ]] || { usage; exit 2; }
            instance_alias="$2"; shift 2 ;;
        --ids)
            (( $# >= 2 )) && [[ -z "$selection_ids" && -n "$2" ]] || { usage; exit 2; }
            selection_ids="$2"; shift 2 ;;
        --expected-count)
            (( $# >= 2 )) && [[ -z "$expected_count" && "$2" =~ ^[1-9][0-9]{0,2}$ ]] || { usage; exit 2; }
            expected_count="$2"; shift 2 ;;
        --expected-hostname)
            (( $# >= 2 )) && [[ -z "$expected_hostname" && -n "$2" ]] || { usage; exit 2; }
            expected_hostname="$2"; shift 2 ;;
        --listener-command|--stop|--status) mode="$1"; shift ;;
        --target)
            (( $# >= 2 )) || { usage; exit 2; }
            case "$2" in 10.0.1.254|10.0.1.142|10.0.1.87) target="$2" ;; *) usage; exit 2 ;; esac
            target_set=true
            shift 2
            ;;
        --docker-host)
            (( $# >= 2 )) || { usage; exit 2; }
            case "$2" in 10.0.1.142|10.0.1.87) docker_host="$2" ;; *) usage; exit 2 ;; esac
            docker_host_set=true
            target_set=true
            shift 2
            ;;
        --start-at)
            (( $# >= 2 )) && [[ "$2" =~ ^[1-9][0-9]{9}$ ]] || { usage; exit 2; }
            start_at="$2"
            shift 2
            ;;
        *) usage; exit 2 ;;
    esac
done
if [[ "$prepared_only" == true && ( "$transport" != https || "$mode" != start ) ]]; then
    echo "--prepared-only requires an HTTPS start." >&2; exit 2
fi
network=eta-traffic
prefix=traffic_gen
listener_port=18080
listener_command="python3 -u /home/ubuntu/eta-demo/docker_demo_victim.py --port $listener_port --minutes 40 --max-upload-mib 10"
if [[ "$target_set" == true ]]; then
    if [[ "$target" != 10.0.1.254 ]]; then
        if [[ "$docker_host_set" == true && "$target" != "$docker_host" ]]; then
            echo "--target and --docker-host disagree about the Docker VM." >&2; exit 2
        fi
        docker_host="$target"
    fi
    if [[ "$transport" == https ]]; then
        listener_command+=" --self-signed"
    fi
    peer="$docker_host"
    if [[ "$target" == "$docker_host" ]]; then
        peer=10.0.1.254
        network=eta-victim-traffic
        prefix=victim_gen
    fi
    listener_command+=" --bind-ip $target --allow-source $peer"
fi
if [[ "$mode" == --listener-command ]]; then
    [[ -z "$instance_alias$selection_ids$expected_count$expected_hostname" && "$legacy" == false && "$dry_run" == false ]] || {
        echo "Listener command cannot select containers." >&2; exit 2;
    }
    echo "$listener_command"
    exit
fi
if [[ ( "$legacy" == true && -n "$instance_alias" ) || ( "$legacy" == false && -z "$instance_alias" ) ||
      -z "$selection_ids" || -z "$expected_count" || -z "$expected_hostname" ||
      ( "$dry_run" == true && "$mode" != start ) ]]; then
    usage; exit 2
fi
[[ "$selection_ids" != ,* && "$selection_ids" != *, && "$selection_ids" != *,,* ]] || { usage; exit 2; }
IFS=',' read -r -a requested <<<"$selection_ids"
candidates=()
seen_numbers="|"
for item in "${requested[@]}"; do
    [[ "$item" =~ ^([0-9]{1,3})(-([0-9]{1,3}))?$ ]] || { usage; exit 2; }
    first=$((10#${BASH_REMATCH[1]}))
    last="$first"
    [[ -z "${BASH_REMATCH[3]:-}" ]] || last=$((10#${BASH_REMATCH[3]}))
    max=300
    [[ "$legacy" == true ]] || max=50
    (( first >= 1 && first <= last && last <= max )) || { usage; exit 2; }
    for ((number = first; number <= last; number++)); do
        [[ "$seen_numbers" != *"|$number|"* ]] || { echo "Duplicate container ID: $number" >&2; exit 2; }
        seen_numbers+="$number|"
        if [[ "$legacy" == true ]]; then name="${prefix}_$number"
        else name="$(demo_pilot_name "$instance_alias" "$number")"; fi
        candidates+=("$name")
    done
done
(( ${#candidates[@]} == expected_count )) || {
    echo "Selection count does not match --expected-count." >&2; exit 2;
}
if [[ "$mode" == start && "$dry_run" == false ]] && (( expected_count != 30 )); then
    echo "The existing execution gate requires exactly 30 selected containers." >&2; exit 2
fi
if (( start_at )); then
    now="$(date +%s)"
    [[ "$mode" == start ]] && (( start_at > now && start_at <= now + 3600 )) || {
        echo "--start-at must be in the next hour and used with a start command." >&2; exit 2;
    }
fi
red="" green="" yellow="" blue="" reset=""
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    red=$'\033[31m' green=$'\033[32m' yellow=$'\033[33m' blue=$'\033[36m' reset=$'\033[0m'
fi
demo_verify_local_docker "$expected_hostname"
docker() { command docker --host unix:///var/run/docker.sock "$@"; }
expected="$(demo_network_subnet "$network")"
subnet="$(docker network inspect "$network" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')"
[[ "$subnet" == "$expected" ]] || { echo "Unexpected demo subnet: $subnet" >&2; exit 1; }
ids=() names=() ips=()
seen_ids="|"
for name in "${candidates[@]}"; do
    id="$(demo_container_id "$name" "$network")"
    details="$(docker inspect --type container --format '{{.Name}}|{{.Config.Hostname}}|{{index .Config.Labels "eta.inventory"}}|{{.State.Running}}' "$id")"
    IFS='|' read -r observed_name hostname label running <<<"$details"
    [[ "$observed_name" == "/$name" && "$running" == true ]] || {
        echo "$name is missing, stopped, or does not match its exact name." >&2; exit 1;
    }
    if [[ "$legacy" == false && ( "$hostname" != "$name" || "$label" != true ) ]]; then
        echo "$name has an unexpected hostname or inventory label." >&2; exit 1
    fi
    [[ "$seen_ids" != *"|$id|"* ]] || { echo "Selection resolves to duplicate container IDs." >&2; exit 1; }
    seen_ids+="$id|"
    ip="$(docker inspect --format '{{with index .NetworkSettings.Networks "'"$network"'"}}{{.IPAddress}}{{end}}' "$id")"
    [[ -n "$ip" ]] || { echo "$name has no demo-network IP." >&2; exit 1; }
    ids+=("$id") names+=("$name") ips+=("$ip")
done
printf 'Verified %s containers on %s:\n' "${#names[@]}" "$expected_hostname"
printf '  %s\n' "${names[@]}"
if [[ "$dry_run" == true ]]; then
    echo "Dry run only; no traffic or container execution."
    exit 0
fi

if [[ "$mode" != start ]]; then
    for ((i = 0; i < ${#names[@]}; i++)); do
        name="${names[i]}" id="${ids[i]}"
        printf '%s: ' "$name"
        docker exec --user 0 "$id" sh -ec '
            if [ -f /tmp/eta-load-test.lock/persona ]; then
                if [ "$1" = --stop ]; then
                    touch /tmp/eta-load-test.lock/stop
                    echo "Stop requested; allow up to 45 seconds."
                elif [ -f /tmp/eta-load-test.lock/pid ]; then
                    pid=$(cat /tmp/eta-load-test.lock/pid)
                    case "$pid" in
                        *[!0-9]*|"") echo "Invalid worker PID."; exit 1 ;;
                    esac
                    if kill -0 "$pid" 2>/dev/null &&
                       tr "\000" " " < "/proc/$pid/cmdline" | grep -q "ETA_DEMO_PORT"; then
                        echo "Worker running."
                    else
                        echo "Worker exited unexpectedly; stale reservation." >&2
                        exit 1
                    fi
                else
                    echo "Worker reserved, not yet confirmed running."
                fi
            else
                echo "No active persona worker."
            fi
            if [ -f /tmp/eta-persona.log ]; then
                tail -n 3 /tmp/eta-persona.log
                if [ "$1" = --status ] && grep -Eq "^WORKER_EXIT=[1-9][0-9]*$" /tmp/eta-persona.log; then
                    echo "Latest worker reported failure." >&2
                    exit 1
                fi
            fi
        ' sh "$mode"
    done
    exit
fi
# Balanced, shuffled assignments ensure every demonstration includes all four HTTPS personas.
command -v shuf >/dev/null || { echo "GNU shuf is required." >&2; exit 1; }
assignments="$(printf '%s\n' A A A A A A A A B B B B B B B B C C C C C C C D D D D D D D | shuf)"
profiles=()
while IFS= read -r profile; do profiles+=("$profile"); done <<<"$assignments"

install_id=""
reserved=()
launched=0
complete=false
cleanup() {
    local status=$? i
    if [[ -n "$install_id" ]]; then
        if ! docker update --memory 32m --memory-swap 64m "$install_id" >/dev/null; then
            echo "ERROR: restore 32m/64m limits manually for $install_id." >&2
            status=1
        fi
    fi
    if [[ "$complete" != true ]]; then
        for ((i = 0; i < ${#reserved[@]}; i++)); do
            if (( i < launched )); then
                docker exec --user 0 "${reserved[i]}" sh -ec \
                    'touch /tmp/eta-load-test.lock/stop' ||
                    { echo "Could not request stop for ${reserved[i]}." >&2; status=1; }
            else
                docker exec --user 0 "${reserved[i]}" sh -ec \
                    'rm -f /tmp/eta-load-test.lock/persona; rmdir /tmp/eta-load-test.lock' ||
                    { echo "Could not release reservation for ${reserved[i]}." >&2; status=1; }
            fi
        done
    fi
    return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "Preparing exactly 30 guarded Alpine hosts: 8 HTTPS keepalive, 8 HTTPS callbacks, 7 uploads, 7 HTTPS bursts."
for ((i = 0; i < 30; i++)); do
    package=curl
    [[ "$(docker inspect --format '{{.HostConfig.MemorySwap}}' "${ids[i]}")" == 67108864 ]] || {
        echo "Unexpected swap limit for ${names[i]}." >&2; exit 1;
    }
    if [[ "$prepared_only" == true ]]; then
        tool="$package"
        docker exec --user 0 "${ids[i]}" sh -c 'command -v "$1" >/dev/null' sh "$tool" || {
            echo "$tool is no longer available in ${names[i]}." >&2; exit 1;
        }
        printf 'Prepared %s (%s): %s already available\n' "${names[i]}" "${ips[i]}" "$tool"
        continue
    fi
    install_id="${ids[i]}"
    printf 'Preparing %s (%s): %s\n' "${names[i]}" "${ips[i]}" "$package"
    docker update --memory 128m --memory-swap 256m "$install_id" >/dev/null
    for attempt in 1 2; do
        status=0
        docker exec --user 0 "$install_id" timeout -k 5 120 apk add --no-cache "$package" || status=$?
        if (( status == 0 )); then break; fi
        if (( attempt == 1 && (status == 124 || status == 143) )); then
            echo "${names[i]}: APK timeout ($status); retrying once." >&2
        else
            break
        fi
    done
    docker update --memory 32m --memory-swap 64m "$install_id" >/dev/null
    install_id=""
    (( status == 0 )) || { echo "Package install failed ($status); no workers launched." >&2; exit 1; }
done

for ((i = 0; i < 30; i++)); do
    current="$(demo_container_id "${names[i]}" "$network")"
    [[ "$current" == "${ids[i]}" ]] || { echo "${names[i]} was replaced before dispatch." >&2; exit 1; }
    details="$(docker inspect --type container --format '{{.Name}}|{{.Config.Hostname}}|{{index .Config.Labels "eta.inventory"}}|{{.State.Running}}' "$current")"
    IFS='|' read -r observed_name hostname label running <<<"$details"
    [[ "$observed_name" == "/${names[i]}" && "$running" == true ]] || {
        echo "${names[i]} changed before dispatch." >&2; exit 1;
    }
    if [[ "$legacy" == false && ( "$hostname" != "${names[i]}" || "$label" != true ) ]]; then
        echo "${names[i]} lost its inventory identity before dispatch." >&2; exit 1
    fi
    ip="$(docker inspect --format '{{with index .NetworkSettings.Networks "'"$network"'"}}{{.IPAddress}}{{end}}' "$current")"
    [[ "$ip" == "${ips[i]}" ]] || { echo "${names[i]} changed network address before dispatch." >&2; exit 1; }
done

# Reserve all hosts before launch, sharing the older load-test exclusion lock.
for ((i = 0; i < 30; i++)); do
    docker exec --user 0 "${ids[i]}" sh -ec '
        profile="$1"
        target="$2"
        test ! -e /tmp/eta-load-test.lock
        headers=$(curl --noproxy "*" --insecure --proto "=https" -fsS \
            --connect-timeout 5 --max-time 8 -D - -o /dev/null "https://$target:$3/")
        printf "%s\n" "$headers" | tr -d "\r" | grep -iq "^X-ETA-Max-Upload-Bytes: 10485760$" || {
            echo "HTTPS listener must advertise a 10-MiB upload cap." >&2; exit 1;
        }
        if [ "$profile" = C ]; then
            printf probe | curl --noproxy "*" --insecure --proto "=https" -fsS \
                --connect-timeout 5 --max-time 8 -H "Expect:" \
                --data-binary @- "https://$target:$3/upload" >/dev/null
        fi
        mkdir /tmp/eta-load-test.lock
        touch /tmp/eta-load-test.lock/persona
    ' sh "${profiles[i]}" "$target" "$listener_port"
    reserved+=("${ids[i]}")
done

worker='
    profile="$1"
    host="$2"
    burst_delay="$3"
    transport="${4:-https}"
    target="${ETA_DEMO_TARGET:-10.0.1.254}"
    port="${ETA_DEMO_PORT:?Missing configured listener port}"
    lock=/tmp/eta-load-test.lock
    payload=""
    cleanup() {
        [ -z "$payload" ] || rm -f "$payload"
        rm -f "$lock/persona" "$lock/stop" "$lock/pid"
        rmdir "$lock"
    }
    trap cleanup EXIT
    trap "exit 130" INT
    trap "exit 143" TERM
    started=$(date +%s)
    echo "$$" > "$lock/pid"
    deadline=$((started + 600))
    next="$started"
    count=0
    [ "$transport" = https ] || { echo "Only HTTPS workers are supported." >&2; exit 2; }
    if [ "$profile" = B ]; then
        next=$(cut -d " " -f1 /proc/uptime)
    fi
    echo "[$host] START persona=$profile target=$target; 600-second limit."
    if [ "$profile" = C ]; then
        payload="$lock/dummy.bin"
        dd if=/dev/urandom of="$payload" bs=65536 count=16 2>/dev/null
    fi
    while [ "$burst_delay" -gt 0 ] && [ ! -e "$lock/stop" ]; do
        sleep 1
        burst_delay=$((burst_delay - 1))
    done
    while [ ! -e "$lock/stop" ] && [ "$(date +%s)" -lt "$deadline" ]; do
        case "$profile" in
            A)
                curl --noproxy "*" --insecure --proto "=https" -fsS --connect-timeout 5 \
                    --max-time 8 "https://$target:$port/" >/dev/null
                [ ! -e "$lock/stop" ] || break
                jitter=$(od -An -N1 -tu1 /dev/urandom)
                pause=$((30 + jitter % 16))
                while [ "$pause" -gt 0 ] && [ ! -e "$lock/stop" ] && [ "$(date +%s)" -lt "$deadline" ]; do
                    sleep 1
                    pause=$((pause - 1))
                done
                ;;
            B)
                curl --noproxy "*" --insecure --proto "=https" --http1.1 -fsS \
                    --connect-timeout 5 --max-time 8 "https://$target:$port/" >/dev/null
                next=$(awk -v next_slot="$next" "BEGIN {printf \"%.2f\", next_slot + 5}")
                now=$(cut -d " " -f1 /proc/uptime)
                pause=$(awk -v next_slot="$next" -v now="$now" "BEGIN {printf \"%.2f\", next_slot - now}")
                awk -v pause="$pause" "BEGIN {exit !(pause > 0)}" || {
                    echo "[$host] ERROR: missed five-second HTTPS slot; refusing catch-up burst." >&2
                    exit 1
                }
                sleep "$pause"
                continue
                ;;
            C)
                curl --noproxy "*" --insecure --proto "=https" --http1.1 -fsS \
                    --connect-timeout 5 --max-time 20 --limit-rate 100k \
                    -H "Expect:" -H "Content-Type: application/octet-stream" \
                    --request POST --upload-file "$payload" "https://$target:$port/upload" >/dev/null
                count=$((count + 1))
                [ "$count" -lt 30 ] || break
                ;;
            D)
                query=1
                while [ "$query" -le 60 ] && [ ! -e "$lock/stop" ] &&
                      [ "$(date +%s)" -lt "$deadline" ]; do
                    curl --noproxy "*" --insecure --proto "=https" -fsS \
                        --connect-timeout 5 --max-time 8 "https://$target:$port/" >/dev/null
                    query=$((query + 1))
                    sleep 0.1
                done
                echo "[$host] HTTPS burst requests=$((query - 1))."
                break
                ;;
        esac
    done
    if [ -e "$lock/stop" ]; then
        echo "[$host] STOPPED persona=$profile by request."
    elif { [ "$profile" = C ] && [ "$count" -lt 30 ]; } ||
         { [ "$profile" = D ] && [ "$query" -le 60 ]; }; then
        echo "[$host] ERROR: persona=$profile reached its deadline before completing." >&2
        exit 1
    else
        echo "[$host] COMPLETE persona=$profile."
    fi
'

if (( start_at )); then
    now="$(date +%s)"
    (( now < start_at )) || { echo "Preparation missed the scheduled start; no workers launched." >&2; exit 1; }
    echo "Prepared all 30 hosts; waiting for shared epoch $start_at."
    while (( $(date +%s) < start_at )); do sleep 1; done
fi
burst_index=0
for ((i = 0; i < 30; i++)); do
    case "${profiles[i]}" in
        A) color="$green"; label="Benign HTTPS :18080 (30-45 second jitter)" ;;
        B) color="$yellow"; label="HTTPS callbacks :18080 (5-second start cadence)" ;;
        C) color="$red"; label="Synthetic HTTPS uploads :18080 (30 MiB maximum)" ;;
        D) color="$blue"; label="HTTPS burst :18080 (60 requests)" ;;
    esac
    delay=0
    if [[ "${profiles[i]}" == D ]]; then
        delay=$((burst_index * 12))
        burst_index=$((burst_index + 1))
    fi
    docker exec --env "ETA_DEMO_TARGET=$target" --env "ETA_DEMO_PORT=$listener_port" \
        --detach --user 0 "${ids[i]}" sh -c '
        exec > /tmp/eta-persona.log 2>&1
        status=0
        seconds=610
        timeout -k 5 "$seconds" sh -ec "$1" sh "$2" "$3" "$4" "$5" || status=$?
        echo "WORKER_EXIT=$status"
        exit "$status"
    ' sh "$worker" "${profiles[i]}" "${names[i]}" "$delay" "$transport"
    launched=$((launched + 1))
    printf '%s[%02d/30] %s %s (%s): Persona %s - %s -> %s%s\n' "$color" "$launched" \
        "${names[i]}" "${ids[i]}" "${ips[i]}" "${profiles[i]}" "$label" "$target" "$reset"
done
running=0
finished=0
for ((i = 0; i < 30; i++)); do
    state=""
    for attempt in {1..10}; do
        state="$(docker exec --user 0 "${ids[i]}" sh -ec '
            # ETA_WORKER_HEALTH
            lock=/tmp/eta-load-test.lock
            if [ -f "$lock/pid" ]; then
                pid=$(cat "$lock/pid")
                case "$pid" in *[!0-9]*|"") exit 1 ;; esac
                if kill -0 "$pid" 2>/dev/null &&
                   tr "\000" " " < "/proc/$pid/cmdline" | grep -q "ETA_DEMO_PORT"; then
                    echo running; exit 0
                fi
            fi
            if [ -f /tmp/eta-persona.log ] && grep -q "^WORKER_EXIT=0$" /tmp/eta-persona.log; then
                echo completed; exit 0
            fi
            if [ -f /tmp/eta-persona.log ] && grep -Eq "^WORKER_EXIT=[1-9][0-9]*$" /tmp/eta-persona.log; then
                echo failed; exit 1
            fi
            exit 2
        ')" && break
        [[ "$state" != failed ]] || break
        sleep 1
    done
    case "$state" in
        running) running=$((running + 1)) ;;
        completed) finished=$((finished + 1)) ;;
        *) echo "Worker health check failed for ${names[i]} (state: ${state:-unknown})." >&2; exit 1 ;;
    esac
done
complete=true
echo "Worker health: $running running; $finished completed successfully."
echo "Worker state is not proof of successful telemetry."
echo "HTTPS traffic alone does not verify AMX classification."
echo "Logs: docker exec CONTAINER tail -n 20 /tmp/eta-persona.log"
echo "Status: bash $0 --status"
echo "Stop: bash $0 --stop (cooperative; allow 45 seconds)."
