#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
key="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
known="${ETA_DEMO_KNOWN_HOSTS:-$root/deploy/docker-demo-current-known-hosts}"
[[ $# == 1 && "$1" == --apply ]] || {
    echo "Usage: bash $0 --apply" >&2
    exit 2
}
[[ -r "$key" && -r "$known" ]] || {
    echo "ERROR: SSH key or verified workload host keys are unavailable." >&2
    exit 1
}

printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$key" 'ubuntu@10.115.202.208'
options=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10
         -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known"
         -o GlobalKnownHostsFile=/dev/null -o "ProxyCommand=$proxy")

run_on_vm() {
    local host="$1" mode="$2"
    ssh "${options[@]}" "ubuntu@$host" sudo -A bash -s -- "$mode" <<'REMOTE'
set -euo pipefail
set +x
mode="$1"
config=/etc/gigamon-cloud.conf
certdir=/etc/uctv/certs
cert=/var/lib/uctv/uctv.crt
[[ "$mode" == preflight || "$mode" == apply ]]
[[ "$(dpkg-query -W -f='${Version}' uctv)" == 6.15.00* ]] || {
    echo "ERROR: unexpected UCT-V package version." >&2; exit 1;
}
[[ -f "$config" && ! -L "$config" && -d "$certdir" && ! -L "$certdir" &&
   -f "$cert" && ! -L "$cert" && -x /usr/lib/uctv/uctv_getpki ]] || {
    echo "ERROR: expected configuration, certificate, or enrollment tool is missing." >&2
    exit 1
}
/usr/bin/python3 - "$config" <<'PY'
import re
import sys
from pathlib import Path

fields = {}
for line in Path(sys.argv[1]).read_text().splitlines():
    match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(.*?)\s*$", line)
    if match:
        name, value = match.groups()
        fields.setdefault(name, []).append(value)

def present(name):
    values = fields.get(name, [])
    if len(values) != 1:
        return False
    value = values[0].strip()
    if value.startswith("#"):
        return False
    value = value.strip("\"'").strip()
    return bool(value) and value.lower() not in ("null", "none", "~")

if not all(present(name) for name in ("token", "groupName", "subGroupName")):
    sys.exit("ERROR: enrollment token or required 3PO fields are missing or ambiguous.")
if not (present("remoteIP") or present("remoteAddress")):
    sys.exit("ERROR: enrollment remote address is missing or ambiguous.")
print("Enrollment configuration fields are present; token validity is not verified.")
PY
systemctl is-active --quiet uctv.service || {
    echo "ERROR: agent is not active; inspect it before re-enrollment." >&2; exit 1;
}
before="$(openssl x509 -in "$cert" -noout -fingerprint -sha256)"
[[ "$mode" == apply ]] || { echo "Preflight passed."; exit 0; }

backup="$(mktemp -d /etc/uctv-reenroll-backup.XXXXXXXX)"
chmod 700 "$backup"
echo "Protected backup: $backup"
mkdir "$backup/var-lib-uctv"
for path in /var/lib/uctv/uctv.crt /var/lib/uctv/uctv.key \
            /var/lib/uctv/uctv-enc.key /var/lib/uctv/client-ca-chain.crt; do
    if [[ -e "$path" ]]; then cp -a -- "$path" "$backup/var-lib-uctv/"; fi
done
started_reset=0
report_failure() {
    result=$?
    if (( result != 0 && started_reset == 1 )); then
        echo "ERROR: re-enrollment incomplete; preserve and inspect $backup." >&2
        echo "Agent or trust state may require manual recovery; no automatic rollback was claimed." >&2
    fi
}
trap report_failure EXIT

started_reset=1
systemctl stop uctv.service
mv -- "$certdir" "$backup/certs"
mkdir -- "$certdir"
chown --reference="$backup/certs" "$certdir"
chmod --reference="$backup/certs" "$certdir"
cursor="$(journalctl -u uctv.service -n 0 --show-cursor --no-pager -o cat |
    sed -n 's/^-- cursor: //p')"
[[ -n "$cursor" ]] || {
    echo "ERROR: could not establish a journal cursor before startup." >&2; exit 1;
}
systemctl start uctv.service
systemctl is-active --quiet uctv.service || {
    echo "ERROR: agent did not become active." >&2; exit 1;
}
if ! journal="$(journalctl -u uctv.service --after-cursor "$cursor" --no-pager -o cat)"; then
    echo "ERROR: cannot read the current startup journal." >&2; exit 1;
fi
if ! grep -Fq 'Info: UCTv agent get-pki succeeded' <<< "$journal"; then
    echo "ERROR: current startup did not report get-pki success." >&2
    exit 1
fi
openssl x509 -in "$cert" -noout -checkend 0 >/dev/null || {
    echo "ERROR: the resulting agent certificate could not be read or has expired." >&2; exit 1;
}
after="$(openssl x509 -in "$cert" -noout -fingerprint -sha256)"
if [[ "$before" == "$after" ]]; then
    echo "ERROR: get-pki succeeded but the agent certificate did not change." >&2
    exit 1
fi
echo "Agent active; get-pki succeeded and the certificate changed."
echo "FM deployment and end-to-end metadata delivery remain unverified."
started_reset=0
REMOTE
}

for host in 10.0.1.87 10.0.1.254; do
    echo "Preflight $host:"
    run_on_vm "$host" preflight
done
for host in 10.0.1.87 10.0.1.254; do
    echo "Re-enrolling $host:"
    run_on_vm "$host" apply || {
        echo "ERROR: stopped before proceeding to another VM." >&2
        exit 1
    }
done
echo "Both agents passed the local checks. Verify FM before redeploying the shared session."
