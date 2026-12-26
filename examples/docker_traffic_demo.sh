#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/docker_demo_common.sh"

count="${1:-2}"
if [[ $# -gt 1 || ! "$count" =~ ^[0-9]{1,3}$ ]]; then
    echo "Usage: $0 [number of containers: 1-100]" >&2
    exit 2
fi
count=$((10#$count))
if (( count < 1 || count > 100 )); then
    echo "Container count must be between 1 and 100." >&2
    exit 2
fi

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

subnet="$(docker network inspect eta-traffic --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')"
if [[ "$subnet" != "172.20.0.0/22" ]]; then
    echo "Unexpected eta-traffic subnet: $subnet" >&2
    exit 1
fi

names="$(docker container ls -a --format '{{.Names}}')"
missing=()
for ((i = 1; i <= count; i++)); do
    name="traffic_gen_$i"
    if [[ $'\n'"$names"$'\n' == *$'\n'"$name"$'\n'* ]]; then
        demo_container_id "$name" >/dev/null
    else
        missing+=("$name")
    fi
done

if (( ${#missing[@]} )); then
    if ! docker image inspect alpine:latest >/dev/null; then
        echo "alpine:latest is not available locally; obtain the approved image before retrying." >&2
        exit 1
    fi
    echo "Creating ${#missing[@]} missing demo containers."
    created=0
    for name in "${missing[@]}"; do
        docker run -d --name "$name" --network eta-traffic --memory 32m --cpus .1 \
            --pids-limit 16 --restart unless-stopped alpine:latest \
            sh -c 'while :; do sleep 3600; done' >/dev/null
        ((created += 1))
        if (( created % 50 == 0 && created < ${#missing[@]} )); then
            sleep 2
        fi
    done
fi

for ((i = 1; i <= count; i++)); do
    name="traffic_gen_$i"
    id="$(demo_container_id "$name")"
    running="$(docker inspect --format '{{.State.Running}}' "$id")"
    if [[ "$running" != true ]]; then
        docker start "$id" >/dev/null
    fi
    ip="$(docker inspect --format '{{with index .NetworkSettings.Networks "eta-traffic"}}{{.IPAddress}}{{end}}' "$id")"
    if [[ -z "$ip" ]]; then
        echo "$name has no address on eta-traffic." >&2
        exit 1
    fi
    if [[ "$(docker inspect --format '{{.HostConfig.MemorySwap}}' "$id")" != 67108864 ]]; then
        echo "Unexpected memory/swap configuration for $name; refusing to change it." >&2
        exit 1
    fi
    if ! docker exec --user 0 "$id" sh -c 'command -v curl >/dev/null 2>&1'; then
        install_id="$id"
        docker update --memory 128m --memory-swap 256m "$install_id" >/dev/null
        for attempt in 1 2; do
            status=0
            docker exec --user 0 "$install_id" timeout -k 5 120 apk add --no-cache curl || status=$?
            if (( status == 0 )); then break; fi
            if (( attempt == 1 && (status == 124 || status == 143) )); then
                echo "$name: curl package install timed out (exit $status); retrying once." >&2
            else
                break
            fi
        done
        restore_install_limits
        if (( status )); then
            echo "curl package installation failed (exit $status) for $name ($ip)." >&2
            exit 1
        fi
    fi
    if ! docker exec "$id" curl --noproxy "*" --insecure --proto "=https" \
        --fail --silent --show-error --connect-timeout 3 --max-time 5 \
        https://10.0.1.18:18080/ >/dev/null; then
        echo "$name ($ip): request failed; check the victim endpoint. Stopping." >&2
        exit 1
    fi
    echo "$name ($ip) -> HTTPS 10.0.1.18:18080 OK"
done

trap - EXIT INT TERM
echo "Sent $count HTTPS requests. AMI/AMX export and dashboard refresh can take a few minutes."
echo "HTTPS transport success does not verify AMX classification."
