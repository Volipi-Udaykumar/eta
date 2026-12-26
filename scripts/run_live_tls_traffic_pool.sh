#!/usr/bin/env bash
# Explicitly approved verified-HTTPS profile for up to 50 existing traffic_gen_N containers.
set -euo pipefail
usage() {
    echo "Usage: ETA_DOCKER_HOSTNAME=HOST $0 --approve-traffic --profile normal|anomalous --clients N --parallel N --hostname DNS --server-ip IPv4 --port PORT --ca-file PUBLIC_CA_CERT" >&2
}
approved=false profile="" clients=0 parallel=5 hostname="" server="" port=0 ca_file=""
while (($#)); do
    case "$1" in
        --approve-traffic) approved=true; shift ;;
        --profile) (($# >= 2)) || { usage; exit 2; }; profile=$2; shift 2 ;;
        --clients) (($# >= 2)) || { usage; exit 2; }; clients=$2; shift 2 ;;
        --parallel) (($# >= 2)) || { usage; exit 2; }; parallel=$2; shift 2 ;;
        --hostname) (($# >= 2)) || { usage; exit 2; }; hostname=$2; shift 2 ;;
        --server-ip) (($# >= 2)) || { usage; exit 2; }; server=$2; shift 2 ;;
        --port) (($# >= 2)) || { usage; exit 2; }; port=$2; shift 2 ;;
        --ca-file) (($# >= 2)) || { usage; exit 2; }; ca_file=$2; shift 2 ;;
        *) usage; exit 2 ;;
    esac
done
[[ "$approved" == true && ( "$profile" == normal || "$profile" == anomalous ) ]] || { usage; exit 2; }
[[ "$clients" =~ ^[1-9][0-9]?$ ]] && (( clients <= 50 )) || { echo "--clients must be 1..50" >&2; exit 2; }
[[ "$parallel" =~ ^[1-9][0-9]?$ ]] && (( parallel <= 10 )) || { echo "--parallel must be 1..10" >&2; exit 2; }
[[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || { echo "--port must be 1..65535" >&2; exit 2; }
[[ "$hostname" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || { echo "Invalid --hostname" >&2; exit 2; }
[[ "$server" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo "--server-ip must be IPv4" >&2; exit 2; }
command -v python3 >/dev/null && python3 - "$server" <<'PY'
import ipaddress, sys
ipaddress.IPv4Address(sys.argv[1])
PY
[[ -r "$ca_file" ]] || { echo "--ca-file must be a readable public CA certificate" >&2; exit 2; }
grep -q -- '-----BEGIN CERTIFICATE-----' "$ca_file" &&
    ! grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$ca_file" || {
    echo "--ca-file must be a public PEM certificate, never a private key" >&2; exit 2;
}
command -v openssl >/dev/null && openssl x509 -in "$ca_file" -noout >/dev/null 2>&1 || {
    echo "OpenSSL must validate --ca-file as a PEM X.509 certificate" >&2; exit 2;
}
command -v sha256sum >/dev/null || { echo "sha256sum is required" >&2; exit 1; }
ca_digest=$(sha256sum "$ca_file" | awk '{print $1}')
[[ "$(uname -s)" == Linux && -n "${ETA_DOCKER_HOSTNAME:-}" && "$(hostname)" == "$ETA_DOCKER_HOSTNAME" ]] || {
    echo "Run on the owner-approved Linux Docker VM; set ETA_DOCKER_HOSTNAME" >&2; exit 1;
}
[[ -z "${DOCKER_HOST:-}${DOCKER_CONTEXT:-}" ]] || { echo "Remote Docker contexts are not allowed" >&2; exit 1; }
[[ "$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')" == unix:///var/run/docker.sock ]] || {
    echo "Docker context must target the local socket" >&2; exit 1;
}
[[ "$(docker network inspect eta-traffic --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')" == 172.20.0.0/22 ]] || {
    echo "Unexpected eta-traffic subnet" >&2; exit 1;
}
for ((n=1; n<=clients; n++)); do
    name="traffic_gen_$n"
    details=$(docker inspect --type container --format '{{.Name}}|{{.Config.Image}}|{{json .Config.Cmd}}|{{.State.Running}}|{{with index .NetworkSettings.Networks "eta-traffic"}}{{.IPAddress}}{{end}}|{{.HostConfig.Memory}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.PidsLimit}}|{{.HostConfig.RestartPolicy.Name}}|{{len .NetworkSettings.Networks}}|{{len .Mounts}}' "$name")
    [[ "$details" == "/$name|alpine:latest|[\"sh\",\"-c\",\"while :; do sleep 3600; done\"]|true|172.20."*"|33554432|100000000|16|unless-stopped|1|0" ]] || {
        echo "Refusing container not matching existing running Alpine pool: $name ($details)" >&2; exit 1;
    }
    docker exec "$name" sh -ec 'command -v curl >/dev/null; test -r /tmp/eta-live-tools/live_tls_probe_lib.sh; test -r /tmp/eta-live-tools/live_tls_normal.sh; test -r /tmp/eta-live-tools/live_tls_malicious.sh; test -r /tmp/eta-live-tools/lab-ca.crt' || {
        echo "$name is missing curl, copied client scripts, or the mounted CA path." >&2; exit 1;
    }
    container_digest=$(docker exec "$name" sha256sum /tmp/eta-live-tools/lab-ca.crt)
    [[ "${container_digest%% *}" == "$ca_digest" ]] || {
        echo "$name CA does not match the selected public certificate." >&2; exit 1;
    }
done

# Preflight one real request from every selected container before starting the profile.
# All certificate checks fail closed; the wrappers are not invoked on any client unless all pass.
for ((n=1; n<=clients; n++)); do
    name="traffic_gen_$n"
    response=$(docker exec "$name" curl -q --http1.1 --proto '=https' --noproxy '*' --max-redirs 0 \
        --cacert /tmp/eta-live-tools/lab-ca.crt --resolve "$hostname:$port:$server" \
        --connect-timeout 5 --max-time 12 --silent --show-error --output /dev/null \
        --write-out '%{http_code} %{ssl_verify_result}' "https://$hostname:$port/") || {
        echo "TLS preflight failed for $name; profile not launched." >&2; exit 1;
    }
    [[ "$response" == "204 0" ]] || { echo "Bad preflight response from $name: $response; no profile launched." >&2; exit 1; }
    printf 'TLS preflight passed: %s -> %s:%s (HTTP 204, verify=0)\n' "$name" "$server" "$port"
done

wrapper=live_tls_normal.sh
[[ "$profile" == normal ]] || wrapper=live_tls_malicious.sh
failed=0
for ((first=1; first<=clients; first+=parallel)); do
    last=$((first + parallel - 1)); (( last <= clients )) || last=$clients
    pids=() names=()
    for ((n=first; n<=last; n++)); do
        name="traffic_gen_$n"; names+=("$name")
        docker exec "$name" sh "/tmp/eta-live-tools/$wrapper" "$hostname" "$port" "$server" \
            /tmp/eta-live-tools/lab-ca.crt / &
        pids+=("$!")
    done
    for i in "${!pids[@]}"; do
        if wait "${pids[i]}"; then
            printf 'PROFILE_OK %s profile=%s\n' "${names[i]}" "$profile"
        else
            printf 'PROFILE_FAILED %s profile=%s\n' "${names[i]}" "$profile" >&2
            failed=1
        fi
    done
    (( failed == 0 )) || break
done
(( failed == 0 )) || exit 1
printf 'Completed profile=%s clients=%s concurrency<=%s\n' "$profile" "$clients" "$parallel"
