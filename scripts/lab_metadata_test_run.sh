#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == --dry-run && $# -eq 1 ]]; then
    printf '%s\n' \
        'traffic_gen_1: 10 verified TLS 1.3 GET / requests, 10 seconds apart' \
        'traffic_gen_2: 10 verified TLS 1.2 GET / requests, 10 seconds apart' \
        'each container: 8 A queries for ok1..ok8.eta-sink.test and 2 random NXDOMAIN A queries' \
        'endpoint: eta-sink.test:18080 -> 10.0.1.254; DNS: 10.0.1.254:53' \
        'expected: HTTPS 204, TLS verify 0, DNS NOERROR/A/TTL 60 or NXDOMAIN' \
        'fail closed on the first unexpected result; DNS source ports 40001..40020' \
        'run with: bash lab_metadata_test_run.sh --run /tmp/UNIQUE-GROUND-TRUTH.jsonl'
    exit 0
fi
if [[ $# -ne 2 || "$1" != --run || "$2" != /tmp/* ]]; then
    echo 'Usage: lab_metadata_test_run.sh --dry-run | --run /tmp/UNIQUE-GROUND-TRUTH.jsonl' >&2
    exit 2
fi
output=$2
umask 077
set -C
: > "$output"
set +C
[[ "$(hostname)" == ubuntu-docker-uday-do-not-delete ]] || {
    echo 'Unexpected Docker host; no traffic sent.' >&2; exit 1;
}
command -v docker >/dev/null && command -v python3 >/dev/null || {
    echo 'Docker and Python 3 are required on the Docker VM.' >&2; exit 1;
}
for container in traffic_gen_1 traffic_gen_2; do
    [[ "$(docker inspect --format '{{.State.Running}}' "$container")" == true ]] || exit 1
    docker exec "$container" sh -c 'command -v curl >/dev/null && command -v nc >/dev/null && test -r /tmp/eta-live-tools/lab-ca.crt' || {
        echo "$container is missing curl, nc, or the approved CA." >&2; exit 1;
    }
done

record() {
    python3 -c 'import json,sys; keys=("start_utc","end_utc","container","src_ip","src_port","dst_ip","dst_port","type","name","expected","actual"); values=sys.argv[1:]; print(json.dumps(dict(zip(keys,values)),sort_keys=True))' "$@" >> "$output"
}

dns_query() {
    local container=$1 name=$2 port=$3 expected=$4 src=$5 start end actual code
    start=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    set +e
    actual=$(python3 -c 'import struct,sys; name=sys.argv[1]; question=b"".join(bytes([len(label)])+label.encode("ascii") for label in name.split("."))+b"\0"; sys.stdout.buffer.write(struct.pack("!6H",0x1234,0x0100,1,0,0,0)+question+struct.pack("!HH",1,1))' "$name" |
        docker exec -i "$container" nc -u -p "$port" -w 3 10.0.1.254 53 |
        python3 -c 'import socket,struct,sys
data=sys.stdin.buffer.read()
try:
    ident,flags,questions,answers,authority,additional=struct.unpack("!6H",data[:12])
    if ident!=0x1234 or not flags&0x8000 or questions!=1: raise ValueError("invalid header")
    offset=12
    while data[offset]:
        size=data[offset]
        if size>63: raise ValueError("invalid label")
        offset+=size+1
    offset+=5
    code=flags&15
    if code==3 and answers==0: result="NXDOMAIN"
    elif code==0 and answers==1:
        name,kind,klass,ttl,length,address=struct.unpack("!HHHIH4s",data[offset:offset+16])
        if (name,kind,klass,ttl,length,socket.inet_ntoa(address))!=(0xc00c,1,1,60,4,"10.0.1.254"): raise ValueError("invalid answer")
        result="NOERROR"
    else: raise ValueError("unexpected DNS response")
    print(result)
except (IndexError,ValueError,struct.error):
    print("INVALID_OR_TIMEOUT")
    sys.exit(1)')
    code=$?
    set -e
    end=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    record "$start" "$end" "$container" "$src" "$port" 10.0.1.254 53 DNS "$name" "$expected" "$actual"
    if [[ $code -ne 0 || "$actual" != "$expected" ]]; then
        echo "DNS failed for $container: $name ($actual); stopping." >&2
        exit 1
    fi
}

dns_index=0
for container in traffic_gen_1 traffic_gen_2; do
    src=$(docker inspect --format '{{with index .NetworkSettings.Networks "eta-traffic"}}{{.IPAddress}}{{end}}' "$container")
    [[ "$src" == 172.20.* ]] || { echo "Unexpected source IP for $container" >&2; exit 1; }
    tls_options=(--tlsv1.3)
    [[ "$container" != traffic_gen_2 ]] || tls_options=(--tlsv1.2 --tls-max 1.2)
    for ((attempt=1; attempt<=10; attempt++)); do
        start=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
        set +e
        response=$(docker exec "$container" curl -q --http1.1 --proto '=https' --noproxy '*' --max-redirs 0 \
            --cacert /tmp/eta-live-tools/lab-ca.crt --resolve eta-sink.test:18080:10.0.1.254 \
            "${tls_options[@]}" --connect-timeout 5 --max-time 15 --silent --show-error \
            --output /dev/null --write-out '%{http_code} %{ssl_verify_result} %{local_ip} %{local_port} %{remote_ip} %{remote_port}' \
            https://eta-sink.test:18080/)
        code=$?
        set -e
        end=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
        read -r http verified local_ip local_port remote_ip remote_port <<< "$response"
        record "$start" "$end" "$container" "${local_ip:-$src}" "${local_port:-}" \
            "${remote_ip:-10.0.1.254}" "${remote_port:-18080}" TLS eta-sink.test '204 verify=0' \
            "${http:-ERROR} verify=${verified:-unknown} exit=$code"
        if [[ $code -ne 0 || "${http:-}" != 204 || "${verified:-}" != 0 ]]; then
            echo "TLS failed for $container at attempt $attempt; stopping." >&2
            exit 1
        fi
        if (( attempt < 10 )); then sleep 10; fi
    done
    for ((attempt=1; attempt<=10; attempt++)); do
        dns_index=$((dns_index + 1))
        port=$((40000 + dns_index))
        if (( attempt <= 8 )); then
            name="ok${attempt}.eta-sink.test"
            expected=NOERROR
        else
            random=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
            name="missing-${random}.eta-sink.test"
            expected=NXDOMAIN
        fi
        dns_query "$container" "$name" "$port" "$expected" "$src"
    done
done
printf 'Completed 20 TLS and 20 DNS queries; ground truth: %s\n' "$output"