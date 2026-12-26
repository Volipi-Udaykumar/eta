#!/usr/bin/env bash
set -euo pipefail

key="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
jump="ubuntu@10.115.202.208"
[[ $# == 0 && -r "$key" ]] || {
    echo "Usage: bash $0 (requires readable SSH key: $key)" >&2
    exit 2
}

# These public host keys were verified against the replacement VMs' OpenStack
# console logs. Reverify them through OpenStack if either VM is replaced.
known_hosts="$(mktemp "${TMPDIR:-/tmp}/eta-workload-hosts.XXXXXXXX")"
trap 'rm -f -- "$known_hosts"' EXIT
cat > "$known_hosts" <<'KEYS'
10.0.1.87 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFFQVknU54PL/s7Joma9bF5PSocP1Qbwb82SMNs7O9hp
10.0.1.254 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFqOEWN5BzMZCoDr9vdeQrUDkwFDv5YcGO7vqdTGhMHo
KEYS
printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$key" "$jump"
options=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10
         -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known_hosts"
         -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519
         -o "ProxyCommand=$proxy")

run_on_vm() {
    local host="$1" bridge="$2" action="$3"
    ssh "${options[@]}" "ubuntu@$host" sudo -A bash -s -- "$bridge" "$action" <<'REMOTE'
set -euo pipefail
bridge="$1"
action="$2"
config=/etc/uctv/uctv.conf
old='ens3 mirror-src-ingress mirror-src-egress mirror-dst'
new="$(printf 'ens3 mirror-dst\n%s mirror-src-ingress mirror-src-egress' "$bridge")"
[[ "$bridge" == br-eta-traffic || "$bridge" == br-eta-victim ]] || {
    echo "ERROR: unexpected bridge name." >&2; exit 1;
}
[[ -f "$config" && ! -L "$config" && -d "/sys/class/net/$bridge/bridge" ]] || {
    echo "ERROR: configuration or bridge is missing or unexpected." >&2; exit 1;
}
ip -o link show "$bridge" | grep -q '<[^>]*UP[,>]' || {
    echo "ERROR: bridge $bridge is not up." >&2; exit 1;
}
systemctl is-active --quiet uctv.service || {
    echo "ERROR: uctv.service is not active; inspect its state before retrying." >&2
    exit 1
}
current="$(awk 'NF && $1 !~ /^#/ {print}' "$config")"
if [[ "$current" == "$new" ]]; then
    echo "$bridge: already configured; agent active."
    exit 0
fi
[[ "$current" == "$old" ]] || {
    echo "Unexpected agent configuration; refusing to overwrite it." >&2
    exit 1
}
[[ "$action" == apply ]] || { echo "$bridge: preflight passed."; exit 0; }

backup="$(mktemp "${config}.eta-backup.XXXXXXXX")"
cp -a -- "$config" "$backup"
temp="$(mktemp "${config}.eta-new.XXXXXXXX")"
changed=0
cleanup() {
    result=$?
    if (( result != 0 && changed == 1 )); then
        echo "Update failed; restoring backup $backup." >&2
        if ! cp -a -- "$backup" "$config" || ! systemctl restart uctv.service ||
           ! systemctl is-active --quiet uctv.service; then
            echo "ERROR: rollback or agent restart failed; inspect $backup." >&2
        fi
    fi
    rm -f -- "$temp"
}
trap cleanup EXIT
awk -v bridge="$bridge" '
    $0 == "ens3 mirror-src-ingress mirror-src-egress mirror-dst" {
        print "ens3 mirror-dst"
        print bridge " mirror-src-ingress mirror-src-egress"
        next
    }
    { print }
' "$config" > "$temp"
chown --reference="$config" "$temp"
chmod --reference="$config" "$temp"
mv -f -- "$temp" "$config"
changed=1
systemctl restart uctv.service
sleep 3
systemctl is-active --quiet uctv.service
[[ "$(awk 'NF && $1 !~ /^#/ {print}' "$config")" == "$new" ]]
echo "$bridge: agent restarted and active; backup: $backup"
changed=0
REMOTE
}

for pair in '10.0.1.87 br-eta-traffic' '10.0.1.254 br-eta-victim'; do
    read -r host bridge <<< "$pair"
    echo "Checking $host..."
    run_on_vm "$host" "$bridge" preflight
done
for pair in '10.0.1.87 br-eta-traffic' '10.0.1.254 br-eta-victim'; do
    read -r host bridge <<< "$pair"
    echo "Updating $host..."
    run_on_vm "$host" "$bridge" apply
done
echo "Both workload agents are active. Metadata delivery still requires verification."
