#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )) || [[ $# == 1 && "$1" != --yes ]]; then
    echo "Usage: $0 [--yes] (remove only unmounted Alpine victim-node-* containers)" >&2
    exit 2
fi
rows="$(docker container ls -a --format '{{.ID}}|{{.Names}}')"
ids=()
while IFS='|' read -r candidate name; do
    [[ "$name" == victim-node-* ]] || continue
    details="$(docker inspect --type container --format '{{.Id}}|{{.Name}}|{{.Config.Image}}|{{len .Mounts}}' "$candidate")"
    IFS='|' read -r id actual image mounts <<<"$details"
    if [[ "$actual" != "/$name" || -z "$id" ||
          ( "$image" != alpine && "$image" != alpine:latest ) || "$mounts" != 0 ]]; then
        echo "Refusing $name: identity, Alpine image or no-mount guard failed; nothing removed." >&2
        exit 1
    fi
    ids+=("$id")
    printf 'Will remove: %s (%s)\n' "$name" "$id"
done <<<"$rows"
if (( ${#ids[@]} == 0 )); then
    echo "No victim-node-* containers found."
    exit
fi
if [[ "${1:-}" != --yes ]]; then
    read -r -p "Type DELETE to stop and remove these ${#ids[@]} containers: " answer
    [[ "$answer" == DELETE ]] || { echo "Cancelled; nothing removed." >&2; exit 1; }
fi
# Never remove networks, volumes, other prefixes, or resolve names again during deletion.
for id in "${ids[@]}"; do docker container rm --force "$id"; done
