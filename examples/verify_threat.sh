#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || ! "$1" =~ ^172\.(20|21)\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    echo "Usage: $0 <IPv4 address in 172.20.0.0/22 or 172.21.0.0/22>" >&2
    exit 2
fi
ip="$1"
third="${BASH_REMATCH[2]}"
fourth="${BASH_REMATCH[3]}"
if (( 10#$third > 3 || 10#$fourth > 255 )) ||
   [[ ${#third} -gt 1 && "$third" == 0* ]] ||
   [[ ${#fourth} -gt 1 && "$fourth" == 0* ]]; then
    echo "Invalid or out-of-scope IP address: $ip" >&2
    exit 2
fi

command -v docker >/dev/null || { echo "Docker is not installed." >&2; exit 1; }
docker_cmd=(docker)
if ! running="$(docker ps -q)"; then
    if (( EUID == 0 )) || ! command -v sudo >/dev/null; then
        echo "Unable to list running Docker containers." >&2
        exit 1
    fi
    echo "Direct Docker access failed; retrying with sudo -A." >&2
    docker_cmd=(sudo -A docker)
    running="$("${docker_cmd[@]}" ps -q)" || {
        echo "Unable to list running Docker containers with sudo." >&2
        exit 1
    }
fi

ids=()
while IFS= read -r id; do
    [[ -z "$id" ]] || ids+=("$id")
done <<<"$running"
if (( ${#ids[@]} == 0 )); then
    echo "No running Docker containers; IP $ip was not found." >&2
    exit 1
fi

details="$("${docker_cmd[@]}" inspect --type container --format \
    '{{.Id}}|{{.Name}}|{{.State.Running}}|{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \
    "${ids[@]}")" || {
    echo "Failed to inspect running containers; retry if a container just stopped." >&2
    exit 1
}
matches=()
names=()
while IFS='|' read -r id name state addresses; do
    [[ "$state" == true ]] || continue
    read -r -a network_addresses <<<"$addresses"
    for address in "${network_addresses[@]}"; do
        if [[ "$address" == "$ip" ]]; then
            matches+=("$id")
            names+=("${name#/}")
            break
        fi
    done
done <<<"$details"

if (( ${#matches[@]} == 0 )); then
    echo "No running container on this Docker VM has IP $ip." >&2
    exit 1
fi
if (( ${#matches[@]} > 1 )); then
    echo "IP $ip matches multiple running containers; refusing to choose:" >&2
    printf '  %s\n' "${names[@]}" >&2
    exit 1
fi

green="" reset=""
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    green=$'\033[32m' reset=$'\033[0m'
fi
printf '%s[+] Threat IP %s matches Container: %s%s\n' "$green" "$ip" "${names[0]}" "$reset"
printf 'Container ID: %s\n' "${matches[0]}"
echo "Current process list (commands alone do not prove malicious activity):"
if ! processes="$("${docker_cmd[@]}" exec "${matches[0]}" ps aux)"; then
    echo "ps aux failed; trying the container's basic ps command." >&2
    processes="$("${docker_cmd[@]}" exec "${matches[0]}" ps)" || {
        echo "Unable to read processes; the container may have stopped or lack ps." >&2
        exit 1
    }
fi
if [[ -z "$processes" ]]; then
    echo "The process list was empty." >&2
    exit 1
fi
color=never
[[ -t 1 && -z "${NO_COLOR:-}" ]] && color=always
printf '%s\n' "$processes" |
    GREP_COLORS='ms=01;31:mc=01;31' grep --color="$color" -E \
        '(^|[^[:alnum:]_])(curl|nc|dd|nslookup|dig)([^[:alnum:]_]|$)|$'
echo "This is a current process snapshot, not proof of the earlier network event or AI verdict."
