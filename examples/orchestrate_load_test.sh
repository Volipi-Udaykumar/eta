#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/docker_demo_common.sh"

keepalive_seconds=60
if [[ $# == 1 && "$1" == "--stage" ]]; then
    keepalive_seconds=2
elif (( $# )); then
    echo "Usage: $0 [--stage] (10 random hosts; 30 iterations; --stage uses 2-second keepalives)" >&2
    exit 2
fi
if ! command -v shuf >/dev/null; then
    echo "shuf is required; run this script on the Ubuntu Docker VM with GNU coreutils." >&2
    exit 1
fi
subnet="$(docker network inspect eta-traffic --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')"
if [[ "$subnet" != "172.20.0.0/22" ]]; then
    echo "Unexpected eta-traffic subnet: $subnet" >&2
    exit 1
fi

running="$(docker container ls --filter status=running --format '{{.Names}}')"
candidates=()
while IFS= read -r name; do
    if [[ "$name" =~ ^traffic_gen_([1-9][0-9]{0,2})$ ]] && (( BASH_REMATCH[1] <= 300 )); then
        candidates+=("$name")
    fi
done <<<"$running"
if (( ${#candidates[@]} < 10 )); then
    echo "Need at least 10 running traffic_gen_1 through traffic_gen_300 containers; found ${#candidates[@]}." >&2
    exit 1
fi
selected="$(printf '%s\n' "${candidates[@]}" | shuf -n 10)"
ids=()
names=()
ips=()
profiles=()
labels=()
echo "Eligible running hosts: ${#candidates[@]}. Selecting exactly 10 hosts for 3 HTTPS traffic profiles."
printf '%-20s %-16s %s\n' CONTAINER INTERNAL_IP PROFILE
while IFS= read -r name; do
    id="$(demo_container_id "$name")"
    if [[ "$(docker inspect --format '{{.State.Running}}' "$id")" != true ]]; then
        echo "$name stopped during selection; nothing started." >&2
        exit 1
    fi
    ip="$(docker inspect --format '{{with index .NetworkSettings.Networks "eta-traffic"}}{{.IPAddress}}{{end}}' "$id")"
    if [[ -z "$ip" ]]; then
        echo "$name has no address on eta-traffic; nothing started." >&2
        exit 1
    fi
    index="${#ids[@]}"
    if (( index < 3 )); then
        profile=A
        label="HTTPS keepalives / benign simulation (:18080)"
    elif (( index < 7 )); then
        profile=B
        label="HTTPS uploads / synthetic transfer simulation (:18080)"
    else
        profile=C
        label="HTTPS request bursts (:18080; not DNS)"
    fi
    ids+=("$id")
    names+=("$name")
    ips+=("$ip")
    profiles+=("$profile")
    labels+=("$label")
    printf '%-20s %-16s %s: %s\n' "$name" "$ip" "$profile" "$label"
done <<<"$selected"

echo "Selected: 10 hosts total = 3 HTTPS keepalive + 4 HTTPS upload + 3 HTTPS burst."
echo "Keepalive sleep: ${keepalive_seconds}s. Detection uses captured timestamps, not this intended interval."
echo "Victim: 10.0.1.18 only. No reverse shell, SSH authentication, or real-data transfer."
echo "'Infecting' below means assigning simulated traffic, not compromising a container."
echo "Installing packages in the selected containers; package changes will remain."
install_id=""
restore_install_limits() {
    if [[ -n "$install_id" ]]; then
        if ! docker update --memory 32m --memory-swap 64m "$install_id" >/dev/null; then
            echo "Could not restore 32-MiB/64-MiB memory/swap limits for $install_id; restore them before retrying." >&2
            return 1
        fi
        install_id=""
    fi
}
trap restore_install_limits EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for ((i = 0; i < 10; i++)); do
    case "${profiles[i]}" in
        A|B|C) package=curl ;;
    esac
    swap="$(docker inspect --format '{{.HostConfig.MemorySwap}}' "${ids[i]}")"
    if [[ "$swap" != 67108864 ]]; then
        echo "Unexpected memory/swap configuration for ${ids[i]}; refusing to change it." >&2
        exit 1
    fi
    install_id="${ids[i]}"
    echo "Preparing ${names[i]} (${ips[i]}): installing $package."
    docker update --memory 128m --memory-swap 256m "$install_id" >/dev/null
    for attempt in 1 2; do
        status=0
        docker exec --user 0 "$install_id" timeout -k 5 120 apk add --no-cache "$package" || status=$?
        if (( status == 0 )); then break; fi
        if (( attempt == 1 && (status == 124 || status == 143) )); then
            echo "${names[i]}: package install timed out (exit $status); retrying once." >&2
        else
            break
        fi
    done
    restore_install_limits
    if (( status )); then
        echo "Package installation failed (exit $status) for ${names[i]} (${ips[i]}); no load profiles started." >&2
        exit 1
    fi
done
trap - EXIT INT TERM

echo "Checking listeners before starting any load profiles."
for ((i = 0; i < 10; i++)); do
    if ! docker exec --user 0 "${ids[i]}" sh -ec '
        test ! -e "${TMPDIR:-/tmp}/eta-load-test.lock"
        headers=$(curl --noproxy "*" --insecure --proto "=https" --fail --silent --show-error \
            --connect-timeout 3 --max-time 5 -D - -o /dev/null https://10.0.1.18:18080/)
        printf "%s\n" "$headers" | tr -d "\r" | grep -iq "^X-ETA-Max-Upload-Bytes: 10485760$"
        case "$1" in
            B)
                curl --noproxy "*" --insecure --proto "=https" --fail --silent --show-error \
                    --connect-timeout 3 --max-time 5 https://10.0.1.18:18080/ >/dev/null
                printf probe | curl --noproxy "*" --insecure --proto "=https" \
                    --fail --silent --show-error --connect-timeout 3 --max-time 5 \
                    -H "Expect:" --data-binary @- https://10.0.1.18:18080/upload >/dev/null
                ;;
            A|C) ;;
        esac
    ' sh "${profiles[i]}"; then
        echo "Preflight failed for ${ids[i]} (${profiles[i]}): check listeners or an existing load-test lock." >&2
        echo "Packages may have been installed; no load profiles started." >&2
        exit 1
    fi
done

worker='
    profile="$1"
    host="$2"
    keepalive_seconds="${3:-60}"
    lock="${TMPDIR:-/tmp}/eta-load-test.lock"
    if ! mkdir "$lock"; then
        echo "[$host] Another test or stale lock exists: $lock" >&2
        exit 1
    fi
    payload=""
    cleanup() {
        if [ -n "$payload" ]; then rm -f "$payload"; fi
        rmdir "$lock"
    }
    trap cleanup EXIT
    trap "exit 130" INT
    trap "exit 143" TERM
    failures=0
    if [ "$profile" = B ]; then
        payload="$(mktemp "$lock/payload.XXXXXX")"
        dd if=/dev/urandom of="$payload" bs=65536 count=16 2>/dev/null
    fi
    iteration=1
    while [ "$iteration" -le 30 ]; do
        case "$profile" in
            A)
                if ! curl --noproxy "*" --insecure --proto "=https" \
                    --fail --silent --show-error --connect-timeout 3 --max-time 5 \
                    https://10.0.1.18:18080/ >/dev/null; then
                    failures=$((failures + 1))
                    echo "[$host] HTTPS keepalive failed: iteration $iteration" >&2
                fi
                ;;
            B)
                if ! curl --noproxy "*" --insecure --proto "=https" --http1.1 \
                    --fail --silent --show-error --connect-timeout 3 --max-time 20 \
                    --limit-rate 100k -H "Expect:" -H "Content-Type: application/octet-stream" \
                    --data-binary "@$payload" https://10.0.1.18:18080/upload >/dev/null; then
                    failures=$((failures + 1))
                    echo "[$host] HTTPS upload failed: iteration $iteration" >&2
                fi
                ;;
            C)
                request=1
                while [ "$request" -le 10 ]; do
                    if ! curl --noproxy "*" --insecure --proto "=https" \
                        --fail --silent --show-error --connect-timeout 3 --max-time 5 \
                        https://10.0.1.18:18080/ >/dev/null; then
                        failures=$((failures + 1))
                        echo "[$host] HTTPS burst request failed: iteration $iteration request $request" >&2
                    fi
                    sleep 0.1
                    request=$((request + 1))
                done
                ;;
        esac
        echo "[$host | Profile $profile] Iteration $iteration/30 complete; failures=$failures."
        if [ "$profile" = A ] && [ "$iteration" -lt 30 ]; then sleep "$keepalive_seconds"; fi
        iteration=$((iteration + 1))
    done
    if [ "$failures" -ne 0 ]; then
        echo "[$host] Profile $profile finished with $failures failed operations." >&2
        exit 1
    fi
    echo "[$host] COMPLETE: profile $profile, 30/30 iterations, no failed operations."
'

echo "Starting HTTPS profiles; 30 iterations each. Default run: about 31 minutes; --stage: about 6 minutes."
pids=()
for ((i = 0; i < 10; i++)); do
    printf '[SIMULATION %d/10] Infecting %s (%s) with %s -> 10.0.1.18\n' \
        "$((i + 1))" "${names[i]}" "${ips[i]}" "${labels[i]}"
    docker exec --user 0 "${ids[i]}" timeout -k 5 1900 sh -ec "$worker" sh \
        "${profiles[i]}" "${names[i]} (${ips[i]})" "$keepalive_seconds" &
    pids+=("$!")
done
failed=0
for ((i = 0; i < 10; i++)); do
    if ! wait "${pids[i]}"; then
        echo "${names[i]} (${ips[i]}): profile ${profiles[i]} failed or timed out." >&2
        failed=1
    fi
done
if (( failed )); then
    echo "Load test finished with errors; inspect output above." >&2
    exit 1
fi
echo "All 10 selected hosts completed 30 profile iterations."
echo "HTTPS completion confirms requests only; it does not verify AMX classification."
