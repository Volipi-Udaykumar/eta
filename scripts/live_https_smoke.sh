#!/usr/bin/env bash
# Run only on the approved Docker host, with an owner-approved monitored path.
set -u
umask 077

if [[ $# != 7 && $# != 8 ]]; then
    echo "Usage: bash scripts/live_https_smoke.sh CLIENT HOSTNAME PORT SERVER_IPV4 CAPTURE_INTERFACE CAPTURE_CLIENT_IPV4 NEW_OUTPUT_DIR [EXISTING_CA_IN_CONTAINER]" >&2
    exit 2
fi
client=$1 hostname=$2 port=$3 server=$4 interface=$5 capture_client=$6 output=$7
ca=${8:-/etc/ssl/certs/ca-certificates.crt}
[[ "$client" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ && "$hostname" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ &&
   "$port" =~ ^[0-9]+$ && ${#port} -le 5 && 10#$port -ge 1 && 10#$port -le 65535 &&
   "$server" =~ ^[0-9.]+$ && "$capture_client" =~ ^[0-9.]+$ &&
   "$interface" =~ ^[a-zA-Z0-9_.:-]+$ ]] || { echo "Invalid argument" >&2; exit 2; }
port=$((10#$port))
mkdir -- "$output" || { echo "Output directory must not already exist" >&2; exit 1; }
pcap="$output/capture.pcap"
log="$output/attempts.log"
capture_log="$output/capture.log"
pid=''
cleanup() {
    if [[ -n "$pid" ]]; then
        sudo -n kill -INT "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM
sudo -n tcpdump -i "$interface" -nn -s 0 -U -w "$pcap" \
    "tcp and host $capture_client and host $server and port $port" 2>"$capture_log" &
pid=$!
# Do not send requests until tcpdump confirms its capture socket is open.
ready=0
for _ in 1 2 3 4 5; do
    if grep -q 'listening on ' "$capture_log"; then ready=1; break; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
done
if [[ $ready != 1 ]]; then echo "Capture failed to start; no requests sent" >&2; exit 1; fi

failed=0
for attempt in 1 2 3 4 5; do
    printf 'attempt=%s start_utc=%s\n' "$attempt" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" | tee -a "$log"
    # -q must be first: ignore curlrc; --resolve preserves hostname and SNI.
    if sudo -n docker exec "$client" curl -q --http1.1 --proto '=https' --noproxy '*' \
        --cacert "$ca" --resolve "$hostname:$port:$server" --connect-timeout 5 --max-time 20 \
        --silent --show-error --verbose --fail --output /dev/null \
        --write-out 'local=%{local_ip}:%{local_port} remote=%{remote_ip}:%{remote_port} http=%{http_code} ssl_verify_result=%{ssl_verify_result}\n' \
        "https://$hostname:$port/" >>"$log" 2>&1; then
        rc=0
    else
        rc=$?
        failed=1
    fi
    printf 'attempt=%s end_utc=%s exit=%s\n' "$attempt" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$rc" | tee -a "$log"
    if [[ $attempt -lt 5 ]]; then sleep 5; fi
done
echo "Capture and request logs: $output"
exit "$failed"