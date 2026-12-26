#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/docker_demo_common.sh"

count="${1:-100}"
if (( $# > 1 )) || [[ ! "$count" =~ ^[0-9]{1,3}$ ]]; then
    echo "Usage: $0 [container count: 1-100; default 100]" >&2
    exit 2
fi
count=$((10#$count))
(( count >= 1 && count <= 100 )) || { echo "Count must be 1-100." >&2; exit 2; }
network=eta-victim-traffic
alias_name="${ETA_CONTAINER_ALIAS:-}"
if [[ -n "$alias_name" ]]; then
    [[ "$alias_name" == a || "$alias_name" == b ]] && (( count == 50 )) || {
        echo "Pilot mode requires ETA_CONTAINER_ALIAS=a or b and exactly 50 containers." >&2; exit 2;
    }
    network="${ETA_PILOT_NETWORK:-eta-victim-traffic}"
fi
expected="$(demo_network_subnet "$network")"
bridge=br-eta-victim
[[ "$network" != eta-traffic ]] || bridge=br-eta-traffic
networks="$(docker network ls --format '{{.Name}}')"
network_exists=false
while IFS= read -r existing; do
    [[ "$existing" != "$network" ]] || network_exists=true
done <<<"$networks"
if [[ "$network_exists" == true ]]; then
    subnet="$(docker network inspect "$network" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')"
    [[ "$subnet" == "$expected" ]] || {
        echo "Existing $network has unexpected subnet $subnet; refusing to reuse it." >&2; exit 1;
    }
fi
names="$(docker container ls -a --format '{{.Names}}')"
if [[ -n "$alias_name" ]] && grep -Eq '^(traffic_gen|victim_gen)_[1-9][0-9]*$' <<<"$names"; then
    echo "Legacy demo containers exist; report their names and review them before creating pilot containers." >&2
    grep -E '^(traffic_gen|victim_gen)_[1-9][0-9]*$' <<<"$names" >&2
    exit 1
fi
missing=()
for ((i = 1; i <= count; i++)); do
    if [[ -n "$alias_name" ]]; then name="$(demo_pilot_name "$alias_name" "$i")"
    else name="victim_gen_$i"; fi
    if [[ $'\n'"$names"$'\n' == *$'\n'"$name"$'\n'* ]]; then
        demo_container_id "$name" "$network" >/dev/null
        if [[ -n "$alias_name" ]]; then
            actual="$(docker inspect --format '{{.Config.Hostname}}|{{index .Config.Labels "eta.inventory"}}' "$name")"
            [[ "$actual" == "$name|true" ]] || {
                echo "$name has a hostname or inventory label mismatch; no containers changed." >&2; exit 1;
            }
        fi
        [[ "$(docker inspect --format '{{.HostConfig.MemorySwap}}' "$name")" == 67108864 ]] || {
            echo "Unexpected swap limit for $name; no containers created or started." >&2; exit 1;
        }
    else
        missing+=("$name")
    fi
done
if (( ${#missing[@]} )); then
    docker image inspect alpine:latest >/dev/null || {
        echo "Obtain the approved alpine:latest image before retrying." >&2; exit 1;
    }
fi
if [[ "$network_exists" == false ]]; then
    # Docker rejects overlapping IPAM pools; do not silently pick a different subnet.
    docker network create --driver bridge --subnet "$expected" \
        --opt "com.docker.network.bridge.name=$bridge" "$network"
fi
if (( ${#missing[@]} )); then
    for name in "${missing[@]}"; do
        identity_options=()
        if [[ -n "$alias_name" ]]; then identity_options=(--hostname "$name" --label eta.inventory=true); fi
        docker run -d --name "$name" ${identity_options[@]+"${identity_options[@]}"} --network "$network" --memory 32m --memory-swap 64m \
            --cpus .1 --pids-limit 16 --restart unless-stopped alpine:latest \
            sh -c 'while :; do sleep 3600; done' >/dev/null
    done
fi
for ((i = 1; i <= count; i++)); do
    if [[ -n "$alias_name" ]]; then name="$(demo_pilot_name "$alias_name" "$i")"
    else name="victim_gen_$i"; fi
    id="$(demo_container_id "$name" "$network")"
    if [[ "$(docker inspect --format '{{.State.Running}}' "$id")" != true ]]; then
        docker start "$id" >/dev/null
    fi
    swap="$(docker inspect --format '{{.HostConfig.MemorySwap}}' "$id")"
    [[ "$swap" == 67108864 ]] || { echo "Unexpected swap limit for $name." >&2; exit 1; }
    ip="$(docker inspect --format '{{with index .NetworkSettings.Networks "'"$network"'"}}{{.IPAddress}}{{end}}' "$id")"
    [[ -n "$ip" ]] || { echo "$name has no victim-network IP." >&2; exit 1; }
    printf '%s (%s) ready on %s\n' "$name" "$ip" "$network"
done
echo "$count victim containers ready; no traffic started."
