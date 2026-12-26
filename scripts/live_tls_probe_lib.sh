#!/bin/sh
set -eu
if [ "$#" -lt 6 ] || [ "$#" -gt 7 ]; then
    echo "Usage: $0 HOSTNAME PORT SERVER_IPV4 CA_FILE COUNT DELAY_SECONDS [PATH]" >&2
    exit 2
fi
host=$1 port=$2 server=$3 ca=$4 count=$5 delay=$6 path=${7:-/}
case "$host" in ''|*[!A-Za-z0-9.-]*) echo "Invalid HTTPS hostname" >&2; exit 2;; esac
case "$port" in ''|*[!0-9]*) echo "Invalid HTTPS port" >&2; exit 2;; esac
[ "$port" -ge 1 ] && [ "$port" -le 65535 ] || { echo "Port out of range" >&2; exit 2; }
case "$server" in ''|*[!0-9.]*) echo "SERVER_IPV4 must be an IPv4 literal" >&2; exit 2;; esac
case "$count" in ''|*[!0-9]*) echo "Invalid request count" >&2; exit 2;; esac
[ "$count" -ge 1 ] && [ "$count" -le 100 ] || { echo "Request count must be 1..100" >&2; exit 2; }
case "$delay" in ''|*[!0-9]*) echo "Invalid delay" >&2; exit 2;; esac
[ "$delay" -ge 1 ] && [ "$delay" -le 60 ] || { echo "Delay must be 1..60 seconds" >&2; exit 2; }
case "$path" in /*) ;; *) echo "Path must start with /" >&2; exit 2;; esac
[ -r "$ca" ] || { echo "Trusted CA file is not readable in this container" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "curl is required in this container" >&2; exit 1; }
case "${ETA_TLS_OUTPUT:-/tmp/eta-live-tls}" in /tmp/*) ;; *) echo "ETA_TLS_OUTPUT must be under /tmp" >&2; exit 2;; esac
mkdir -m 700 -p "${ETA_TLS_OUTPUT:-/tmp/eta-live-tls}"
log="${ETA_TLS_OUTPUT:-/tmp/eta-live-tls}/$(basename "$0").log"
failures=0
i=1
while [ "$i" -le "$count" ]; do
    printf 'attempt=%s start_utc=%s\n' "$i" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" | tee -a "$log"
    if response=$(curl -q --http1.1 --proto '=https' --noproxy '*' --max-redirs 0 \
        --cacert "$ca" --resolve "$host:$port:$server" --connect-timeout 5 --max-time 15 \
        --silent --show-error --verbose --fail --output /dev/null \
        --write-out '%{http_code} %{ssl_verify_result} local=%{local_ip}:%{local_port} remote=%{remote_ip}:%{remote_port}\n' \
        "https://$host:$port$path" 2>>"$log"); then
        printf '%s\n' "$response" >>"$log"
        case "$response" in
            '204 0 '*) rc=0 ;;
            *) rc=22; failures=$((failures+1)); printf 'unexpected HTTPS status or TLS verification result\n' >>"$log" ;;
        esac
    else
        rc=$?
        failures=$((failures+1))
    fi
    printf 'attempt=%s end_utc=%s exit=%s\n' "$i" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$rc" | tee -a "$log"
    if [ "$i" -lt "$count" ]; then sleep "$delay"; fi
    i=$((i+1))
done
printf 'Completed %s HTTPS GET attempts; failed=%s; log=%s\n' "$count" "$failures" "$log"
[ "$failures" -eq 0 ]
