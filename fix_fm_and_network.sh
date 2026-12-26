#!/usr/bin/env bash
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
key="${ETA_DEMO_SSH_KEY:-$HOME/Documents/keys/openstack-230.pem}"
known="${ETA_DEMO_KNOWN_HOSTS:-$root/deploy/docker-demo-current-known-hosts}"
status=0

if [[ $# != 0 ]]; then
    echo "Usage: bash $0" >&2
    exit 2
fi

cat <<'INFO'
FM inspection (no changes are made):
  Open the GigaVUE-FM Third Party Orchestration monitoring sessions.
  In session ma > Sources, inspect 10.0.1.87 and 10.0.1.254.
  Compare the selected bridge IP/MAC addresses with the SSH output below.
  Hover over deployment failures for their errors; correct the underlying
  failure before using ma > Actions > Deploy. This is a shared session:
  preserve the 192.168.89.128 source and coordinate redeployment.
  In ma > Traffic Processing, verify mas -> eta-ami -> eta-cef-amx-data.
  In mas-amx, verify amx-cef-in -> eta-amx -> amx-json-out and statistics.
  The VM tunnel targets the AMI; AMI exports CEF to AMX UDP 514.
  For Precryption Secure Tunnel, inspect TCP 11443 on the VSeries DATA
  port for 10.0.3.8, not only management 10.0.1.211. Compare that port's
  MAC with guest/datapath interfaces and TEP44's ens4 binding.
  SYNs seen on ens3 do not prove ingress on ens4 or TLS initialization.
  A host ss listing may not expose an internal datapath TLS endpoint.
  See docs/UCTV_SECURE_TUNNEL.md for separate tunnel and Uprobe checks.
  Do not assume a selected source, local route, or UDP rule proves delivery.
INFO

if [[ ! -r "$key" || ! -r "$known" ]]; then
    echo "ERROR: SSH key or verified workload host-key file is unavailable." >&2
    status=1
else
    printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p %q' "$key" 'ubuntu@10.115.202.208'
    options=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10
             -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known"
             -o GlobalKnownHostsFile=/dev/null -o "ProxyCommand=$proxy")
    for pair in '10.0.1.87 br-eta-traffic' '10.0.1.254 br-eta-victim'; do
        read -r host bridge <<< "$pair"
        echo
        echo "Workload $host:"
        if ! ssh "${options[@]}" "ubuntu@$host" bash -s -- "$bridge" <<'REMOTE'
set -euo pipefail
bridge="$1"
[[ -d "/sys/class/net/$bridge/bridge" ]] || {
    echo "ERROR: expected Docker bridge is missing." >&2; exit 1;
}
printf 'UCT-V: '
systemctl show uctv.service -p ActiveState -p SubState -p Result -p MainPID \
    -p LimitNOFILE -p LimitNOFILESoft -p NRestarts
agent_status=0
if ! systemctl is-active --quiet uctv.service; then
    echo "ERROR: agent is not active; tunnel and resource failures need separate investigation." >&2
    agent_status=1
fi
printf 'Bridge: '
ip -br -4 addr show dev "$bridge"
printf 'Bridge MAC: '
cat "/sys/class/net/$bridge/address"
for destination in 10.0.3.8 10.0.3.179; do
    printf 'Route to %s: ' "$destination"
    ip -4 route get "$destination"
done
exit "$agent_status"
REMOTE
        then
            echo "ERROR: workload inspection failed on $host." >&2
            status=1
        fi
    done
fi

echo
echo "OpenStack port and security-group inspection:"
if ! command -v openstack >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: authenticated OpenStack CLI and python3 are required." >&2
    status=1
else
    for ip in 10.0.1.87 10.0.1.254 10.0.3.8 10.0.3.179; do
        echo
        echo "Port for $ip:"
        if ! port="$(openstack port list --fixed-ip "ip-address=$ip" -f value -c ID)"; then
            echo "ERROR: port lookup failed for $ip." >&2
            status=1
            continue
        fi
        if [[ ! "$port" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
            echo "ERROR: expected exactly one port for $ip; inspect manually." >&2
            status=1
            continue
        fi
        if ! details="$(openstack port show "$port" -f json -c id -c device_id \
            -c fixed_ips -c mac_address -c network_id -c port_security_enabled \
            -c security_group_ids)"; then
            echo "ERROR: cannot inspect port $port." >&2
            status=1
            continue
        fi
        printf '%s\n' "$details"
        if ! groups="$(printf '%s' "$details" | python3 -c '
import json, re, sys, uuid
p = json.load(sys.stdin)
groups = p.get("security_group_ids")
if isinstance(groups, str):
    groups = re.findall(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", groups)
if not isinstance(groups, list):
    sys.exit("ERROR: security group IDs are unavailable.")
for group in groups:
    print(uuid.UUID(str(group)))
')"; then
            echo "ERROR: cannot determine security groups for $port." >&2
            status=1
            continue
        fi
        if [[ -z "$groups" ]]; then
            echo "No security groups reported; inspect port security and policy." >&2
            status=1
            continue
        fi
        while IFS= read -r group; do
            echo "Security group $group, ingress and egress:"
            if ! openstack security group rule list --long "$group"; then
                echo "ERROR: cannot inspect security group $group." >&2
                status=1
            fi
        done <<< "$groups"
    done
    echo
    echo "Project routers (inspect interfaces and external routing as needed):"
    if ! openstack router list --long; then
        echo "ERROR: router listing failed." >&2
        status=1
    fi
fi

cat <<'INFO'

Review workload egress, UDP 514 egress on the actual AMI source port, and
ingress on the AMX destination port, plus the separate UCT-V tunnel path.
For Precryption, review IPv4 TCP 11443 ingress across ALL groups attached
to the 10.0.3.8 data port and agent egress toward 10.0.3.8/32. The source
must be an approved agent /32 or a verified authorized subnet, not an
assumed broad CIDR. If a group is shared with management or other nodes,
do not edit it blindly; use a dedicated data-port group after review.
Rule listings here are evidence for manual review, not a permission verdict.
TEP44 down and missing SYN-ACK require datapath/interface/return-path
checks as well as firewall inspection; do not change the destination IP
or delete certificates on this evidence alone.
If a rule is missing, verify the actual AMI source IP and group ownership.
Only after confirming a change is safe, example least-privilege commands are:
  openstack security group rule create --egress --ethertype IPv4 --protocol udp --dst-port 514 --remote-ip 10.0.3.179/32 AMI_GROUP_ID
  openstack security group rule create --ingress --ethertype IPv4 --protocol udp --dst-port 514 --remote-ip AMI_SOURCE_IP/32 AMX_GROUP_ID
Replace the placeholders; these examples are not executed or deduplicated.
No FM or OpenStack configuration was changed.
UDP route/rule listings do not verify packet delivery; check AMI exporter and
AMX ingestor counters, then collector spool and fresh SQLite records.
INFO
exit "$status"
