#!/usr/bin/env bash
set -euo pipefail

cycles="${1:-30}"
if [[ $# -gt 1 || ! "$cycles" =~ ^[0-9]{1,2}$ ]]; then
    echo "Usage: $0 [cycles per host: 1-30; default 30]" >&2
    exit 2
fi
cycles=$((10#$cycles))
if (( cycles < 1 || cycles > 30 )); then
    echo "Cycles must be between 1 and 30." >&2
    exit 2
fi

image="eta-alert-demo:local"
subnet="$(docker network inspect eta-traffic --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')"
if [[ "$subnet" != "172.20.0.0/22" ]]; then
    echo "Unexpected eta-traffic subnet: $subnet" >&2
    exit 1
fi
docker image inspect "$image" >/dev/null
names="$(docker container ls -a --format '{{.Names}}')"
for ((i = 1; i <= 30; i++)); do
    if [[ $'\n'"$names"$'\n' == *$'\n'"alert_gen_$i"$'\n'* ]]; then
        echo "alert_gen_$i already exists; inspect it before removing or rerunning. No containers changed." >&2
        exit 1
    fi
done

echo "Checking victim HTTPS :443 callbacks and uploads before creating 30 hosts."
docker run --rm --pull=never --network eta-traffic --memory 32m --cpus .1 \
    --pids-limit 16 --cap-drop ALL --security-opt no-new-privileges \
    --read-only "$image" sh -ec '
        curl --noproxy "*" --insecure --proto "=https" --fail --silent --show-error \
            --connect-timeout 3 --max-time 5 https://10.0.1.18/ >/dev/null
        printf probe | curl --noproxy "*" --insecure --proto "=https" \
            --fail --silent --show-error --connect-timeout 3 --max-time 5 \
            -H "Expect:" --data-binary @- https://10.0.1.18/upload >/dev/null
    '

for ((i = 1; i <= 30; i++)); do
    docker run -d --pull=never --name "alert_gen_$i" --network eta-traffic \
        --memory 32m --cpus .1 --pids-limit 16 --restart no --cap-drop ALL \
        --security-opt no-new-privileges --read-only \
        --tmpfs /tmp:rw,noexec,nosuid,nodev,size=2m,mode=1777 \
        --label eta.demo=application-traffic "$image" sh -ec '
            cycles="$1"
            payload="$(mktemp)"
            worker=""
            cleanup() {
                if [ -n "$worker" ]; then kill "$worker" 2>/dev/null || true; fi
                rm -f "$payload"
            }
            trap cleanup EXIT
            dd if=/dev/urandom of="$payload" bs=65536 count=16 2>/dev/null
            transfer() {
                n=0
                while [ "$n" -lt "$cycles" ]; do
                    if ! curl --noproxy "*" --insecure --proto "=https" --http1.1 \
                        --fail --silent --show-error --connect-timeout 3 --max-time 20 \
                        --limit-rate 256k -H "Expect:" -H "Content-Type: application/octet-stream" \
                        --data-binary "@$payload" https://10.0.1.18/upload >/dev/null; then
                        echo "HTTPS upload failed: 10.0.1.18:443" >&2
                        return 1
                    fi
                    n=$((n + 1))
                    echo "HTTPS upload $n/$cycles: sent 1 MiB of generated test data."
                    if [ "$n" -lt "$cycles" ]; then sleep 60; fi
                done
            }
            transfer &
            worker=$!
            n=0
            while true; do
                curl --noproxy "*" --insecure --proto "=https" --http1.1 \
                    --fail --silent --show-error --connect-timeout 3 --max-time 5 \
                    -A "MaliciousUserAgent" https://10.0.1.18/ >/dev/null
                n=$((n + 1))
                echo "HTTPS callback $n/$cycles completed."
                if [ "$n" -ge "$cycles" ]; then break; fi
                sleep 60
            done
            status=0
            wait "$worker" || status=$?
            worker=""
            if [ "$status" -ne 0 ]; then exit "$status"; fi
            echo "Completed $cycles HTTPS callbacks and 1-MiB HTTPS uploads."
        ' sh "$cycles" >/dev/null
    echo "Started alert_gen_$i ($cycles cycles; victim 10.0.1.18 only)."
done
echo "30 hosts started. Inspect docker logs alert_gen_1 and docker ps -a for failures."
echo "Uploads contain generated test bytes only; TLS does not guarantee an anomaly or AMI application tag."
