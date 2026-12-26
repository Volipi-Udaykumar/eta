#!/usr/bin/env bash
# Explicitly copy scripts to already-running approved traffic_gen_N containers.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
source="$ROOT/scripts"
if [[ $# -lt 2 || "$1" != --approve-copy ]]; then
    echo "Usage: bash scripts/copy_live_tls_tools.sh --approve-copy [--ca-file PUBLIC_CA_CERT] traffic_gen_1 [traffic_gen_2 ...]" >&2
    exit 2
fi
shift
ca_file=""
if [[ "${1:-}" == --ca-file ]]; then
    [[ $# -ge 3 && -r "$2" ]] || { echo "--ca-file requires a readable public CA certificate." >&2; exit 2; }
    ca_file=$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")
    grep -q -- '-----BEGIN CERTIFICATE-----' "$ca_file" &&
        ! grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$ca_file" || {
        echo "--ca-file must contain a public PEM certificate, never a private key." >&2; exit 2;
    }
    command -v openssl >/dev/null && openssl x509 -in "$ca_file" -noout >/dev/null 2>&1 || {
        echo "--ca-file must be a valid PEM X.509 certificate (OpenSSL required)." >&2; exit 2;
    }
    shift 2
fi
[[ $# -ge 1 ]] || { echo "At least one explicit target container is required." >&2; exit 2; }
(( $# <= 50 )) || { echo "Refusing more than 50 explicitly named containers" >&2; exit 2; }
[[ "$(uname -s)" == Linux && -n "${ETA_DOCKER_HOSTNAME:-}" && "$(hostname)" == "$ETA_DOCKER_HOSTNAME" ]] || {
    echo "Run on the approved Linux Docker host; set ETA_DOCKER_HOSTNAME to its owner-approved hostname." >&2
    exit 1
}
[[ -z "${DOCKER_HOST:-}${DOCKER_CONTEXT:-}" ]] || { echo "Remote Docker contexts are not permitted" >&2; exit 1; }
[[ "$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')" == unix:///var/run/docker.sock ]] || {
    echo "Docker context must target the local socket" >&2; exit 1;
}
for name in "$@"; do
    [[ "$name" =~ ^(traffic_gen|victim_gen)_([1-9][0-9]*)$ ]] || {
        echo "Not an approved container name: $name" >&2; exit 2;
    }
    prefix=${BASH_REMATCH[1]}
    n=$((10#${BASH_REMATCH[2]})); (( n <= 50 )) || { echo "Container index exceeds 50" >&2; exit 2; }
    network=eta-traffic
    subnet_expected=172.20.0.0/22
    if [[ "$prefix" == victim_gen ]]; then
        network=eta-victim-traffic
        subnet_expected=172.21.0.0/22
    fi
    subnet=$(docker network inspect "$network" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')
    [[ "$subnet" == "$subnet_expected" ]] || { echo "Unexpected network for $name" >&2; exit 1; }
    actual=$(docker inspect --type container --format "{{.Name}}|{{.Config.Image}}|{{.State.Running}}|{{with index .NetworkSettings.Networks \"$network\"}}{{.IPAddress}}{{end}}|{{.Config.Cmd}}|{{len .Mounts}}" "$name")
    [[ "$actual" == "/$name|alpine:latest|true|"*'|[sh -c while :; do sleep 3600; done]|0' ]] || {
        echo "Refusing unexpected, stopped, or mounted container: $name" >&2; exit 1;
    }
done
for name in "$@"; do
    docker exec "$name" mkdir -p /tmp/eta-live-tools
    for tool in live_tls_probe_lib.sh live_tls_normal.sh live_tls_malicious.sh; do
        docker cp "$source/$tool" "$name:/tmp/eta-live-tools/$tool"
    done
    if [[ -n "$ca_file" ]]; then
        docker cp "$ca_file" "$name:/tmp/eta-live-tools/lab-ca.crt"
        docker exec "$name" chmod 0644 /tmp/eta-live-tools/lab-ca.crt
    fi
    echo "Copied tools to existing container $name (container not started and no traffic sent)."
done
