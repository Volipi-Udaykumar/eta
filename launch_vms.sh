#!/usr/bin/env bash
set -euo pipefail

names=("ubuntu-docker-uday-do-not-delete" "ubuntu-victim-uday-do-not-delete")
ips=("10.0.1.87" "10.0.1.254")
ids=("" "")
key="${SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
jump="${SSH_JUMP:-}"

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
report_partial() {
    local rc=$? i
    if (( rc != 0 )); then
        for i in 0 1; do
            [[ -z "${ids[$i]}" ]] || printf 'Retained instance: %s %s\n' "${names[$i]}" "${ids[$i]}" >&2
        done
        echo "No instances were deleted. Check OpenStack before retrying, including for a create with an unknown outcome." >&2
    fi
}
trap report_partial EXIT

for cmd in openstack python3 ssh ping; do
    command -v "$cmd" >/dev/null || fail "Missing command: $cmd"
done
[[ -r "$key" ]] || fail "SSH private key not readable: $key (set SSH_KEY)"

subnets="$(openstack subnet list -f json)" || fail "Could not list subnets."
network_id="$(printf '%s' "$subnets" | python3 -c '
import ipaddress, json, sys
targets = [ipaddress.ip_address("10.0.1.87"), ipaddress.ip_address("10.0.1.254")]
matches = []
for subnet in json.load(sys.stdin):
    cidr = subnet.get("Subnet")
    network_id = subnet.get("Network")
    if not cidr or not network_id:
        raise SystemExit("Subnet listing lacks Subnet or Network fields")
    network = ipaddress.ip_network(cidr, strict=False)
    if network.version == 4 and all(address in network for address in targets):
        matches.append((str(network), network_id))
if len(matches) != 1:
    raise SystemExit("Expected one matching IPv4 subnet; found: " + repr(matches))
print(matches[0][1])
')" || fail "Cannot select a unique subnet containing both addresses."
[[ -n "$network_id" ]] || fail "Network ID is empty."
printf 'Selected network: %s\n' "$network_id"

servers="$(openstack server list -f json)" || fail "Could not list servers."
printf '%s' "$servers" | python3 -c '
import json, sys
names = {"ubuntu-docker-uday-do-not-delete", "ubuntu-victim-uday-do-not-delete"}
existing = [s.get("Name") for s in json.load(sys.stdin) if s.get("Name") in names]
if existing:
    raise SystemExit("Instances already exist with requested names: " + ", ".join(existing))
' || fail "Resolve the existing instances before retrying."

for ip in "${ips[@]}"; do
    ports="$(openstack port list --fixed-ip "ip-address=$ip" -f json)" ||
        fail "Could not check allocations for $ip."
    printf '%s' "$ports" | python3 -c '
import json, sys
if json.load(sys.stdin):
    raise SystemExit("Address already allocated to a visible port")
' || fail "$ip is already allocated."
done

image_id="$(openstack image show ngubuntu -f value -c id)" || fail "Image ngubuntu unavailable or ambiguous."
flavor_id="$(openstack flavor show m1.medium -f value -c id)" || fail "Flavor m1.medium unavailable or ambiguous."
openstack keypair show openstack-230 -f value -c name >/dev/null || fail "Key pair openstack-230 unavailable."
[[ -n "$image_id" && -n "$flavor_id" ]] || fail "Image or flavor ID is empty."

for i in 0 1; do
    echo "Creating ${names[$i]} with ${ips[$i]}..."
    ids[$i]="$(openstack server create --image "$image_id" --flavor "$flavor_id" \
        --key-name openstack-230 --nic "net-id=$network_id,v4-fixed-ip=${ips[$i]}" \
        -f value -c id "${names[$i]}")" || fail "Create failed for ${names[$i]}."
    [[ -n "${ids[$i]}" ]] || fail "Create returned no ID for ${names[$i]}."
    printf 'Created %s: %s\n' "${names[$i]}" "${ids[$i]}"
done

deadline=$((SECONDS + 600))
while :; do
    ready=0
    for i in 0 1; do
        status="$(openstack server show "${ids[$i]}" -f value -c status)" ||
            fail "Could not query ${names[$i]}."
        printf '%s: %s\n' "${names[$i]}" "$status"
        case "$status" in
            ACTIVE) ready=$((ready + 1)) ;;
            ERROR) fail "${names[$i]} entered ERROR; inspect it with openstack server show." ;;
        esac
    done
    (( ready == 2 )) && break
    (( SECONDS < deadline )) || fail "Timed out waiting for ACTIVE."
    sleep 5
done

for i in 0 1; do
    ports="$(openstack port list --server "${ids[$i]}" --fixed-ip "ip-address=${ips[$i]}" -f json)" ||
        fail "Could not verify the assigned address for ${names[$i]}."
    printf '%s' "$ports" | python3 -c '
import json, sys
if len(json.load(sys.stdin)) != 1:
    raise SystemExit("Expected exactly one port with the requested fixed IP")
' || fail "Fixed-IP verification failed for ${names[$i]}."
done

ssh_opts=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5
          -o StrictHostKeyChecking=no)
if [[ -n "$jump" ]]; then
    printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=5 -W %%h:%%p %q' "$key" "$jump"
    ssh_opts+=(-o "ProxyCommand=$proxy")
fi
echo "WARNING: SSH host-key checking is disabled for new VMs; their identities are not authenticated." >&2

failed=0
for i in 0 1; do
    ip="${ips[$i]}"
    ping_ok=false
    ssh_ok=false
    deadline=$((SECONDS + 120))
    while (( SECONDS < deadline )); do
        if [[ "$ping_ok" == false ]]; then
            if [[ -n "$jump" ]]; then
                ssh -i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
                    -o ConnectTimeout=5 "$jump" ping -c 1 "$ip" >/dev/null 2>&1 && ping_ok=true
            else
                ping -c 1 "$ip" >/dev/null 2>&1 && ping_ok=true
            fi
        fi
        if [[ "$ssh_ok" == false ]] &&
            ssh "${ssh_opts[@]}" "ubuntu@$ip" true </dev/null >/dev/null 2>&1; then
            ssh_ok=true
        fi
        [[ "$ping_ok" == true && "$ssh_ok" == true ]] && break
        sleep 5
    done
    printf '%s (%s): ping=%s SSH=%s\n' "${names[$i]}" "$ip" "$ping_ok" "$ssh_ok"
    [[ "$ping_ok" == true && "$ssh_ok" == true ]] || failed=1
done
(( failed == 0 )) || fail "Connectivity failed; inspect routing, security groups, ICMP and SSH access."
echo "Both instances are ACTIVE, have the requested fixed IPs, and passed connectivity checks."
