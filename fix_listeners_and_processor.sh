#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
key="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
known_hosts="${ETA_DEMO_KNOWN_HOSTS:-$root/deploy/docker-demo-current-known-hosts}"
[[ $# == 0 && -r "$key" && -r "$known_hosts" ]] || {
    echo "Usage: bash $0 (requires readable SSH key and verified host keys)" >&2
    exit 2
}

printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$key" 'ubuntu@10.115.202.208'
ssh_options=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10
             -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known_hosts"
             -o GlobalKnownHostsFile=/dev/null
             -o "ProxyCommand=$proxy")

echo "Stopping managed demo traffic, processor, and API."
bash "$root/demo_ctl.sh" stop
echo "Waiting 45 seconds for cooperative worker cleanup."
sleep 45

# The launcher creates the bounded listeners itself and requires a free port.
echo "Starting managed API, processor, listeners, and bounded HTTPS traffic."
bash "$root/demo_ctl.sh" start

for host in 10.0.1.87 10.0.1.254; do
    echo "Checking HTTPS listener on $host:18080..."
    ssh "${ssh_options[@]}" "ubuntu@$host" sudo -A bash -s -- "$host" <<'REMOTE'
set -euo pipefail
host="$1"
systemctl is-active --quiet eta-demo-https.service || {
    echo "ERROR: demo listener service is not active on $host." >&2; exit 1;
}
listeners="$(ss -H -ltnp 'sport = :18080')"
printf '%s\n' "$listeners"
awk -v expected="$host:18080" '$4 == expected {found=1} END {exit !found}' <<< "$listeners" || {
    echo "ERROR: no listener bound to $host:18080." >&2; exit 1;
}
REMOTE
done

echo "Listeners are bound and the launcher accepted the workers."
echo "Check fresh AMX and SQLite records separately; startup does not prove delivery."
