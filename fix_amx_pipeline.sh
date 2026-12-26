#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage:
  bash fix_amx_pipeline.sh inspect
      Run on a machine with an authenticated OpenStack CLI.
  bash fix_amx_pipeline.sh tls CA_CERT
      Run on the AMX host, with source address 192.168.89.199.
  bash fix_amx_pipeline.sh synthetic CA_CERT CURL_AUTH_CONFIG UNUSED_SOURCE_IP
      Run on the AMX host. This inserts synthetic data into the live pipeline.
  bash fix_amx_pipeline.sh verify RECORD_ID
      Run on the ETA-Hunter Mac after the processor polls the collector.

CURL_AUTH_CONFIG must be a protected curl config containing only the
X-ETA-Token header. Never put the token in a shell command or chat.
EOF
}

if [[ $# -lt 1 ]]; then usage >&2; exit 2; fi
mode="$1"
shift

case "$mode" in
    inspect)
        [[ $# == 0 ]] || { usage >&2; exit 2; }
        command -v openstack >/dev/null || { echo "ERROR: OpenStack CLI not installed." >&2; exit 1; }
        command -v python3 >/dev/null || { echo "ERROR: python3 not installed." >&2; exit 1; }
        ports="$(openstack port list --fixed-ip ip-address=192.168.89.148 -f value -c ID)"
        if [[ -z "$ports" || "$ports" == *$'\n'* ]]; then
            echo "ERROR: expected exactly one matching port; inspect the cloud manually." >&2
            exit 1
        fi
        details="$(openstack port show "$ports" -f json -c id -c device_id -c fixed_ips -c security_group_ids)"
        groups="$(printf '%s' "$details" | python3 -c '
import json, sys, uuid
p = json.load(sys.stdin)
if p.get("device_id") != "b5973299-a4f8-4696-85a6-61eb7a8a6e5e":
    sys.exit("ERROR: IP belongs to an unexpected device; stop and inspect.")
groups = p.get("security_group_ids")
if isinstance(groups, str):
    groups = [part.strip() for part in groups.split(",") if part.strip()]
if not isinstance(groups, list) or not groups:
    sys.exit("ERROR: could not determine attached security groups.")
for group in groups:
    print(uuid.UUID(group))
')"
        echo "Collector port: $ports"
        echo "Attached ingress rules:"
        while IFS= read -r group; do
            echo "Security group: $group"
            openstack security group rule list --ingress "$group"
        done <<< "$groups"
        echo "Review whether an existing rule already permits TCP 8443 from 192.168.89.199."
        echo "No security-group rules were changed."
        ;;
    tls)
        [[ $# == 1 && -r "$1" ]] || { usage >&2; exit 2; }
        code="$(curl --disable --noproxy '*' --interface 192.168.89.199 --cacert "$1" \
            --connect-timeout 5 --max-time 15 --silent --show-error \
            --output /dev/null --write-out '%{http_code}' \
            --request POST https://192.168.89.148:8443/amx)"
        echo "HTTPS response: $code"
        if [[ "$code" != 401 ]]; then
            echo "ERROR: expected 401 without a token; inspect the receiver and route." >&2
            exit 1
        fi
        echo "Verified TLS and receiver response; token authentication was not tested."
        ;;
    synthetic)
        [[ $# == 3 && -r "$1" && -r "$2" ]] || { usage >&2; exit 2; }
        ca="$1"
        auth="$2"
        source_ip="$3"
        command -v python3 >/dev/null || { echo "ERROR: python3 not installed." >&2; exit 1; }
        umask 077
        tmp="$(mktemp -d "${TMPDIR:-/tmp}/eta-synthetic.XXXXXXXX")"
        trap 'rm -f "$tmp/record.gz" "$tmp/record_id"; rmdir "$tmp"' EXIT
        python3 - "$source_ip" "$tmp" <<'PY'
import datetime
import gzip
import hashlib
import ipaddress
import json
import pathlib
import sys
import uuid

source = ipaddress.ip_address(sys.argv[1])
if source not in ipaddress.ip_network("172.20.0.0/22"):
    sys.exit("ERROR: synthetic source must be an unused IP in 172.20.0.0/22.")
now = datetime.datetime.now(datetime.timezone.utc)
start = now - datetime.timedelta(seconds=1)
stamp = "%Y:%m:%d %H:%M:%S.%f"
record = {
    "generator": "eta-hunter-synthetic-check",
    "id": "synthetic-" + uuid.uuid4().hex,
    "seq_num": "1",
    "src_ip": str(source), "dst_ip": "10.0.1.254",
    "src_port": "54321", "dst_port": "18080",
    "protocol": "6", "app_name": "Unknown tcp",
    "start_time": start.strftime(stamp), "end_time": now.strftime(stamp),
    "src_bytes": "100", "dst_bytes": "100",
}
body = json.dumps(record, separators=(",", ":"), ensure_ascii=False,
                  allow_nan=False).encode("utf-8")
directory = pathlib.Path(sys.argv[2])
(directory / "record.gz").write_bytes(gzip.compress(b"[" + body + b"]"))
(directory / "record_id").write_text(hashlib.sha256(body).hexdigest())
PY
        echo "WARNING: sending one synthetic record to the live collector."
        code="$(curl --disable --config "$auth" --noproxy '*' \
            --interface 192.168.89.199 --cacert "$ca" \
            --connect-timeout 5 --max-time 20 --silent --show-error \
            --output /dev/null --write-out '%{http_code}' \
            --header 'Content-Type: application/json' --header 'Content-Encoding: gzip' \
            --data-binary "@$tmp/record.gz" https://192.168.89.148:8443/amx)"
        echo "Receiver response: $code"
        [[ "$code" == 200 ]] || { echo "ERROR: synthetic POST was not accepted." >&2; exit 1; }
        printf 'Synthetic record ID: %s\n' "$(< "$tmp/record_id")"
        echo "HTTP 200 alone does not establish processing or real AMX export."
        ;;
    verify)
        [[ $# == 1 && "$1" =~ ^[0-9a-f]{64}$ ]] || { usage >&2; exit 2; }
        root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
        db="$root/data/eta.sqlite3"
        [[ -f "$db" ]] || { echo "ERROR: local database not found." >&2; exit 1; }
        count="$(sqlite3 -readonly "$db" \
            "SELECT count(*) FROM metadata WHERE source_kind='live' AND json_extract(record_json, '\$.record_id')='$1';")"
        echo "Matching synthetic records: $count"
        [[ "$count" == 1 ]] || { echo "ERROR: synthetic record not found exactly once." >&2; exit 1; }
        echo "Synthetic ingestion verified; this does not prove real AMX export."
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
