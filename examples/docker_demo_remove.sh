#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/docker_demo_common.sh"

if (( $# != 0 )); then
    echo "Usage: $0" >&2
    exit 2
fi

names="$(docker container ls -a --format '{{.Names}}')"
ids=()
for ((i = 1; i <= 100; i++)); do
    name="traffic_gen_$i"
    if [[ $'\n'"$names"$'\n' == *$'\n'"$name"$'\n'* ]]; then
        id="$(demo_container_id "$name")"
        ids+=("$id")
        printf '%s %s\n' "$name" "$id"
    fi
done

if (( ${#ids[@]} == 0 )); then
    echo "No demo containers found."
    exit 0
fi

printf 'This stops and removes the %s containers listed above. Type DELETE to continue: ' "${#ids[@]}"
read -r confirmation
if [[ "$confirmation" != DELETE ]]; then
    echo "Cancelled; no containers removed."
    exit 1
fi

for id in "${ids[@]}"; do
    docker rm -f "$id"
done
echo "Demo containers removed. The Docker network, image and telemetry were not deleted."
