#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
key="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
mode="${1:-}"
[[ $# -le 1 && ( -z "$mode" || "$mode" == --repair-bridge ) ]] || {
    echo "Usage: bash $0 [--repair-bridge]" >&2
    exit 2
}
[[ -r "$key" ]] || { echo "ERROR: SSH key unavailable: $key" >&2; exit 1; }

known_hosts="$(mktemp "${TMPDIR:-/tmp}/eta-victim-host.XXXXXXXX")"
trap 'rm -f -- "$known_hosts"' EXIT
# Verified against the replacement VM's OpenStack console log.
printf '%s\n' '10.0.1.254 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFqOEWN5BzMZCoDr9vdeQrUDkwFDv5YcGO7vqdTGhMHo' > "$known_hosts"
printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$key" 'ubuntu@10.115.202.208'
options=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10
         -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known_hosts"
         -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519
         -o "ProxyCommand=$proxy")
status=0

echo "Victim agent and certificate:"
if ! ssh "${options[@]}" ubuntu@10.0.1.254 sudo -A bash -s <<'REMOTE'
set -euo pipefail
systemctl show uctv.service -p ActiveState -p SubState -p Result
systemctl is-active --quiet uctv.service || {
    echo "ERROR: victim agent is not active." >&2; exit 1;
}
echo "Configured interfaces:"
awk 'NF && $1 !~ /^#/ {print}' /etc/uctv/uctv.conf
echo "Victim bridge filters:"
for direction in ingress egress; do
    filters="$(tc filter show dev br-eta-victim "$direction")"
    printf '%s: %s\n' "$direction" "$(grep -c '^filter' <<< "$filters" || true)"
done
echo "Agent certificate validity:"
openssl x509 -in /var/lib/uctv/uctv.crt -noout -dates -checkend 0
echo "ACM configuration paths under /etc, /var/lib/uctv, and /opt:"
find /etc /var/lib/uctv /opt -type f -name node-acm-ra.json -print
echo "Classified journal events in the last three hours:"
journalctl -u uctv.service --since '3 hours ago' -o cat --no-pager |
    /usr/bin/python3 -c '
import re, sys
patterns = {
    "SSL_read error": r"Client SSL_read failed",
    "RPC failure": r"RPC failure",
    "reload failure": r"UCT-V reload failure",
    "startup timeout": r"Failed with result .timeout.",
    "missing veth": r"Device .veth.* does not exist",
    "certificate expiry": r"certificate.*(expired|not yet valid)",
    "ACM/bootstrap error": r"(bootstrap|node-acm-ra|\bacm\b).*(fail|error)|(fail|error).*(bootstrap|node-acm-ra|\bacm\b)",
    "hybrid/key-exchange error": r"(hybrid|key.exchange|key share|handshake).*(fail|error|mismatch)|(fail|error).*(hybrid|key.exchange|key share)",
}
text = sys.stdin.read()
for name, pattern in patterns.items():
    print("{}: {}".format(name, len(re.findall(pattern, text, re.I | re.M))))
'
echo "These journal counts do not establish the underlying TLS cause."
REMOTE
then
    echo "ERROR: victim inspection failed." >&2
    status=1
fi

if [[ "$mode" == --repair-bridge ]]; then
    echo
    echo "Applying approved workload bridge configuration with rollback:"
    if ! bash "$root/fix_uctv_bridges.sh"; then
        echo "ERROR: bridge repair failed; inspect the reported rollback status." >&2
        status=1
    fi
fi

echo
echo "Collector OpenStack security-group inspection:"
if command -v openstack >/dev/null 2>&1; then
    if ! bash "$root/fix_amx_pipeline.sh" inspect; then
        echo "ERROR: security-group inspection failed." >&2
        status=1
    fi
else
    echo "ERROR: OpenStack CLI unavailable; inspect the collector port in OpenStack." >&2
    status=1
fi
echo "No security-group rules or TLS credentials were changed."

echo
echo "Fresh local live metadata in the last 20 minutes:"
if [[ ! -f "$root/data/eta.sqlite3" ]] || ! command -v sqlite3 >/dev/null; then
    echo "ERROR: database or sqlite3 unavailable." >&2
    status=1
elif ! sqlite3 -readonly "$root/data/eta.sqlite3" \
    "SELECT COUNT(*), COALESCE(MAX(received_at), 'none') FROM metadata WHERE source_kind='live' AND received_at >= strftime('%Y-%m-%dT%H:%M:%S','now','-20 minutes');"; then
    echo "ERROR: database query failed." >&2
    status=1
fi
echo "Service health and security-group rules alone do not prove end-to-end delivery."
exit "$status"
