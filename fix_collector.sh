#!/usr/bin/env bash
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEY="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
KNOWN="$ROOT/deploy/collector-known-hosts"
COLLECTOR="ubuntu@192.168.89.148"
JUMP="ubuntu@10.115.202.208"
status=0

if [[ $# != 0 ]]; then
    echo "Usage: bash $0" >&2
    exit 2
fi

echo "Path: AMX (192.168.89.199) -> collector :8443 -> SSH-polled local processor."
echo "The collector does not forward to the local API; no firewall rules will be changed."
echo "WARNING: if strict collector SSH fails, diagnostic SSH disables host-key checking."

if [[ ! -r "$KEY" || ! -r "$KNOWN" ]]; then
    echo "ERROR: SSH key or collector known-hosts file is unavailable." >&2
    status=1
else
    printf -v proxy 'ssh -i %q -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$KEY" "$JUMP"
    common=(-i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10
            -o "ProxyCommand=$proxy")

    echo
    echo "Checking the configured collector's strict SSH host-key path..."
    if ssh "${common[@]}" -o StrictHostKeyChecking=yes \
        -o "UserKnownHostsFile=$KNOWN" "$COLLECTOR" true </dev/null; then
        strict_ok=1
        collector_options=(-o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$KNOWN")
        echo "Strict collector SSH connection succeeded."
    else
        strict_ok=0
        collector_options=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
        status=1
        echo "ERROR: configured SSH path failed; check connectivity and verified host keys." >&2
    fi

    echo
    echo "Inspecting the collector..."
    if ! ssh "${common[@]}" "${collector_options[@]}" \
        "$COLLECTOR" bash -s -- "$strict_ok" <<'REMOTE'
set -uo pipefail
status=0
service=eta-amx-receiver.service
strict_ok="$1"

if ! state="$(systemctl show "$service" --property=ActiveState --value)"; then
    echo "ERROR: cannot query $service."
    state=unknown
    status=1
fi
echo "Receiver service state: $state"

if [[ "$state" == failed ]]; then
    if ! command_line="$(systemctl show "$service" --property=ExecStart --value)" ||
       ! service_user="$(systemctl show "$service" --property=User --value)"; then
        echo "ERROR: cannot verify failed receiver service identity."
        status=1
    elif [[ "$strict_ok" != 1 ]]; then
        echo "ERROR: refusing restart until the processor's strict SSH path is verified."
        status=1
    elif [[ "$command_line" != *"/opt/eta-amx/amx_receiver.py"* || "$service_user" != eta-amx ]]; then
        echo "ERROR: service identity differs from the expected ETA receiver; not restarting."
        status=1
    elif sudo -A systemctl restart "$service" && systemctl is-active --quiet "$service"; then
        echo "Restarted the failed ETA receiver."
        state=active
    else
        echo "ERROR: receiver restart failed."
        status=1
    fi
elif [[ "$state" != active ]]; then
    echo "ERROR: receiver is not active; inactive services are not started automatically."
    status=1
fi

if [[ "$state" == active ]]; then
    echo
    echo "Checking receiver process configuration (credentials are not printed):"
    if ! pid="$(systemctl show "$service" --property=MainPID --value)" ||
       [[ ! "$pid" =~ ^[0-9]+$ || "$pid" == 0 ]] ||
       ! /usr/bin/python3 - "$pid" <<'PY'
import sys

with open("/proc/{}/cmdline".format(sys.argv[1]), "rb") as process:
    args = [part.decode("utf-8") for part in process.read().split(b"\0") if part]

def option(name):
    if args.count(name) != 1 or args.index(name) + 1 >= len(args):
        raise ValueError("missing or ambiguous option: " + name)
    return args[args.index(name) + 1]

if "/opt/eta-amx/amx_receiver.py" not in args:
    raise ValueError("unexpected receiver process")
host, port, peer = option("--host"), option("--port"), option("--peer")
print("Configured host: {}; port: {}; allowed peer: {}".format(host, port, peer))
if host not in ("0.0.0.0", "192.168.89.148") or port != "8443" or peer != "192.168.89.199":
    raise ValueError("receiver bind, port, or peer differs from the expected AMX path")
for name in ("--certificate", "--private-key", "--token-file", "--spool"):
    option(name)
PY
    then
        echo "ERROR: receiver process configuration could not be verified."
        status=1
    fi
fi

echo
echo "TCP :8443 listening addresses:"
if command -v ss >/dev/null 2>&1; then
    if ! ss -H -ltn | awk '$4 ~ /:8443$/ {print $4} $4 == "0.0.0.0:8443" || $4 == "192.168.89.148:8443" {found=1} END {exit !found}'; then
        echo "ERROR: no expected IPv4 TCP :8443 listener found; this does not establish a hung process."
        status=1
    fi
else
    echo "ERROR: ss is unavailable."
    status=1
fi

echo
echo "Route from collector toward AMX tool interface:"
if ! ip route get 192.168.89.199; then
    echo "ERROR: cannot determine the route to AMX."
    status=1
fi

echo
echo "Receiver spool summary (no record contents):"
if ! sudo -A -u eta-amx /usr/bin/python3 - <<'PY'
import datetime
import sqlite3
import sys
import time

path = "file:/var/lib/eta-amx/spool.sqlite?mode=ro"
with sqlite3.connect(path, uri=True, timeout=5) as db:
    count, latest = db.execute(
        "SELECT COUNT(*), MAX(seen) FROM flow_records WHERE seen >= ?",
        (time.time() - 300,),
    ).fetchone()
    print("Records seen in the last 5 minutes:", count)
    if latest is not None:
        print("Latest receipt UTC:", datetime.datetime.fromtimestamp(
            latest, datetime.timezone.utc).isoformat())
    if not count:
        sys.exit(1)
PY
then
    echo "ERROR: the spool summary is unavailable or has no recent records."
    status=1
fi

echo
echo "Firewall inspection only; rules and policies require manual interpretation."
if command -v ufw >/dev/null 2>&1; then
    if ! sudo -A ufw status verbose; then
        echo "ERROR: cannot inspect UFW."
        status=1
    fi
else
    echo "UFW is not installed."
fi
if command -v iptables >/dev/null 2>&1; then
    if ! sudo -A iptables -S INPUT; then
        echo "ERROR: cannot inspect the iptables INPUT chain."
        status=1
    fi
    if ! sudo -A iptables -S OUTPUT; then
        echo "ERROR: cannot inspect the iptables OUTPUT chain."
        status=1
    fi
else
    echo "iptables is not available; inspect the host's firewall separately."
fi
echo "These listings alone do not prove OpenStack security-group or end-to-end connectivity."
echo "From AMX, test TCP separately: nc -s 192.168.89.199 -vz -w 5 192.168.89.148 8443"
exit "$status"
REMOTE
    then
        echo "ERROR: collector SSH or one or more remote checks failed." >&2
        status=1
    fi
fi

echo
echo "Local managed processor:"
pid_file="$ROOT/.demo-control/processor.pid"
start_file="$ROOT/.demo-control/processor.start"
if [[ -r "$pid_file" && -r "$start_file" ]]; then
    IFS= read -r pid < "$pid_file"
    saved="$(< "$start_file")"
    if [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]] &&
       kill -0 "$pid" 2>/dev/null &&
       [[ "$(ps -p "$pid" -o lstart=)" == "$saved" ]] &&
       [[ "$(ps -p "$pid" -o command=)" == "$ROOT/.venv/bin/python -u amx_processor.py "* ]]; then
        command_line="$(ps -p "$pid" -o command=)"
        if [[ "$command_line" == *"--ssh-host $COLLECTOR "* ]]; then
            echo "Managed processor is running with the configured collector."
        else
            echo "ERROR: managed processor is running with a different collector; restart it through its owner." >&2
            status=1
        fi
    else
        echo "ERROR: managed processor identity could not be verified." >&2
        status=1
    fi
else
    echo "ERROR: managed processor PID or start-time file is missing." >&2
    status=1
fi

echo
echo "Local fresh live metadata (last 20 minutes):"
if [[ ! -f "$ROOT/data/eta.sqlite3" ]] || ! command -v sqlite3 >/dev/null 2>&1; then
    echo "ERROR: local database or sqlite3 is unavailable." >&2
    status=1
elif ! result="$(sqlite3 -readonly -separator '|' "$ROOT/data/eta.sqlite3" "
SELECT COUNT(*) AS fresh_records, MAX(received_at) AS latest_received_utc
FROM metadata
WHERE source_kind='live'
  AND received_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-20 minutes')
  AND ((src_ip GLOB '172.20.[0-3].*' AND json_extract(record_json, '\$.dst_ip')='10.0.1.254')
    OR (src_ip GLOB '172.21.[0-3].*' AND json_extract(record_json, '\$.dst_ip')='10.0.1.87'));
")"; then
    echo "ERROR: local database query failed." >&2
    status=1
else
    IFS='|' read -r count latest <<< "$result"
    if [[ ! "$count" =~ ^[0-9]+$ ]]; then
        echo "ERROR: local database returned an invalid count." >&2
        status=1
    else
        printf 'Fresh records: %s\nLatest receipt UTC: %s\n' "$count" "${latest:-(none)}"
        if [[ "$count" == 0 ]]; then
            echo "ERROR: no fresh matching records." >&2
            status=1
        fi
    fi
fi
echo "A zero count means fresh matching delivery has not been demonstrated."
exit "$status"
