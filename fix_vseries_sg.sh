#!/usr/bin/env bash
set -euo pipefail

# Source your OpenStack RC file (or set OS_CLOUD) before running:
# bash fix_vseries_sg.sh --apply
# If the port has multiple groups, explicitly select an attached group:
# VSERIES_SECURITY_GROUP_ID=<uuid> bash fix_vseries_sg.sh --apply
# This adds rules only; it never restarts agents or changes interfaces.

fail() { echo "ERROR: $*" >&2; exit 1; }
[[ $# == 1 && "$1" == --apply ]] || {
    echo "Usage: bash $0 --apply" >&2
    exit 2
}
for tool in openstack jq ssh; do
    command -v "$tool" >/dev/null || fail "Required command not found: $tool"
done

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
key="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
known="${ETA_DEMO_KNOWN_HOSTS:-$root/deploy/docker-demo-current-known-hosts}"
[[ -r "$key" && -r "$known" ]] ||
    fail "SSH key or verified agent known-hosts file is unavailable."

target=10.0.3.154
port_number=11443
sources=(10.0.1.87/32 10.0.1.254/32)
probe_agent=10.0.1.87

ports="$(openstack port list --fixed-ip "ip-address=$target" -f json -c ID)"
[[ "$(jq -er 'length' <<<"$ports")" == 1 ]] ||
    fail "Expected exactly one visible OpenStack port for $target; no rules changed."
port_id="$(jq -er '.[0].ID' <<<"$ports")"
port="$(openstack port show "$port_id" -f json)"
jq -e --arg ip "$target" \
    'any(.fixed_ips[]; .ip_address == $ip)' <<<"$port" >/dev/null ||
    fail "Selected port does not contain $target."
[[ "$(jq -r '.port_security_enabled' <<<"$port")" == true ]] ||
    fail "Port security is disabled or unknown; SG rules cannot be assumed to fix this."
jq -e '.security_group_ids | type == "array" and length > 0' \
    <<<"$port" >/dev/null ||
    fail "No Security Group is attached to port $port_id."

sg="${VSERIES_SECURITY_GROUP_ID:-}"
if [[ -n "$sg" ]]; then
    jq -e --arg sg "$sg" '.security_group_ids | index($sg) != null' \
        <<<"$port" >/dev/null ||
        fail "Requested Security Group is not attached to port $port_id."
else
    [[ "$(jq -r '.security_group_ids | length' <<<"$port")" == 1 ]] ||
        fail "Multiple groups attached. Set VSERIES_SECURITY_GROUP_ID explicitly."
    sg="$(jq -er '.security_group_ids[0]' <<<"$port")"
fi
echo "VSeries port: $port_id; Security Group: $sg"
echo "WARNING: Rules also affect other ports sharing this Security Group."

printf -v proxy \
    'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' \
    "$key" 'ubuntu@10.115.202.208'
options=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes
    -o StrictHostKeyChecking=yes -o ConnectTimeout=10
    -o "UserKnownHostsFile=$known" -o GlobalKnownHostsFile=/dev/null
    -o "ProxyCommand=$proxy")

# Verify SSH access and the probe dependency before modifying the group.
ssh "${options[@]}" "ubuntu@$probe_agent" 'command -v nc >/dev/null' ||
    fail "Agent SSH preflight failed or nc is missing; no rules changed."

rules="$(openstack security group rule list "$sg" -f json -c ID)"
rule_ids="$(jq -er 'map(.ID) | join("\n")' <<<"$rules")"
existing=()
while IFS= read -r id; do
    [[ -n "$id" ]] || continue
    existing+=("$(openstack security group rule show "$id" -f json)")
done <<<"$rule_ids"

for source in "${sources[@]}"; do
    found=false
    for rule in "${existing[@]}"; do
        if jq -e --arg source "$source" --arg port "$port_number" '
            def ipv4_number:
                split(".") | reduce .[] as $octet
                    (0; . * 256 + ($octet | tonumber));
            def covers($ip):
                split("/") as $cidr |
                pow(2; 32 - ($cidr[1] | tonumber)) as $block |
                (($cidr[0] | ipv4_number) / $block | floor) ==
                (($ip | ipv4_number) / $block | floor);
            .direction == "ingress" and .ethertype == "IPv4" and
            (.protocol == null or (.protocol | tostring) == "tcp" or
             (.protocol | tostring) == "6") and
            (.port_range_min == null or
             (.port_range_min | tonumber) <= ($port | tonumber)) and
            (.port_range_max == null or
             (.port_range_max | tonumber) >= ($port | tonumber)) and
            (.remote_ip_prefix != null and
             (.remote_ip_prefix | covers($source | split("/")[0])))
        ' <<<"$rule" >/dev/null; then
            found=true
            break
        fi
    done
    if [[ "$found" == true ]]; then
        echo "Existing ingress rule already covers $source TCP/$port_number."
    else
        echo "Adding TCP/$port_number ingress from $source."
        created="$(openstack security group rule create \
            --ingress --ethertype IPv4 --protocol tcp \
            --dst-port "$port_number" --remote-ip "$source" \
            --description "ETA UCT-V secure tunnel to VSeries" \
            "$sg" -f json)" || {
            fail "Rule creation failed. Previously added rules are retained; inspect before retrying."
        }
        echo "Created rule: $(jq -er '.id' <<<"$created")"
    fi
done

echo "Testing $probe_agent -> $target:$port_number through the jump host."
if ssh "${options[@]}" "ubuntu@$probe_agent" \
    "nc -vz -w 3 $target $port_number"; then
    echo "PASS: TCP connection succeeded from $probe_agent."
    echo "Next verify UCT-V tunneled bytes and fresh collector receipts."
else
    fail "TCP is still unreachable. Rules are retained. Inspect routing/ARP, Neutron port/link state, other policies, and the VSeries TLS listener; an SG block is not proven."
fi
