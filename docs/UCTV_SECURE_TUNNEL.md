# UCT-V Precryption Secure Tunnel: evidence and operator checks

## Ownership and initial read-only findings

This workspace owns the ETA-Hunter API and lab diagnostics, not the UCT-V
eBPF implementation, VSeries datapath, FM TEP provisioning, or OpenStack
network/security-group IaC. No Terraform or agent C/C++/Rust source is present.
`fm_precryption_service.py` sends an experimental, user-supplied API contract;
`deploy_ebpf_profile()` neither creates a verified `tlspcapng` TEP nor checks its
listener. `ui/main.py` correctly reports only request acceptance. Do not use
that adapter or its UDP/4789 capture heuristic to repair a TCP/11443 tunnel.

The recorded topology is UCT-V `10.0.1.254` -> AMI VSeries data `10.0.3.8`
(`ens4` historically), management `10.0.1.211`. After AMI processing, CEF goes
to AMX `10.0.3.179:514`, then authenticated HTTPS metadata goes to the collector.
Those downstream ports do not substitute for TCP/11443.

The recovery runbook describes an earlier `ma` session with secure tunnel
disabled. This is historical, not evidence of the current Precryption settings.
In FM, trace the actual source's Precryption enablement and Secure Tunnel
selection through deployment to the selected VSeries node and generated
TEP44: type `tlspcapng`, local `10.0.3.8`, remote `10.0.1.254`, TCP `11443`,
and the mapped data interface. Check deployment errors and node-side TEP
initialization logs, certificate/trust status, connection counters and drops.
Do not invent an FM REST endpoint or a vendor CLI command for this release.

Reported SYNs reach a VSeries capture on `ens3`, while TEP44 references `ens4`
and is down. This establishes a pre-TLS connection problem, not its exact
cause: ingress/interface mapping, firewall/datapath drops, return routing, and
an uninitialized TLS endpoint remain candidates. A security-group block is
not confirmed. Captures on a Linux, mirrored, or internal datapath interface
must be correlated by MAC and packet direction before interpreting them.
Do not substitute the management IP, wipe certificates, or infer a TLS/PQC
negotiation failure from SYN retransmissions alone.

Read-only SSH on 2026-12-19 found `.254` running UCT-V `6.15.00`, with
`ActiveState=failed`, `Result=signal`, `MainPID=0`, repeated `status=11/SEGV`
and start-rate limiting. Both configured `LimitNOFILE` values were `524288`.
Its route was `10.0.3.8 via 10.0.1.1 dev ens3 src 10.0.1.254`. This is the
agent's expected outbound interface; it does not explain the VSeries ingress.
No running process existed to verify its effective limits or FD count.
Available systemd journals did not contain the reported Uprobe/EMFILE messages.
Separate read-only inspection of `/var/log/uctv.log` found 171 Uprobe failure
lines, 84 `Too many open files` lines, 100 distinct overlay libssl path strings
and 28 mentions of `11443`. These are retained-log counts, not rates or proof
of leaked descriptors; timestamps were not parsed. The crash site and causal
relationship between EMFILE and SIGSEGV remain unverified. A filesystem scan was
incomplete because an overlay root was absent; it cannot establish scan behavior.
OpenStack CLI was unavailable locally and the browser session had expired.
Current data-port rules and VSeries runtime state were therefore not verified.

## Subsequent authorized investigation and recovery state

Later authenticated inspection verified the actual VSeries data port
`061699aa-4996-443a-a8a0-16ad0d574054`, MAC `fa:16:3e:db:83:5b`,
on instance `cff0782e-a946-4bcd-b018-2d6df77c6fdc`. Its attached `default`
security group already allows all IPv4 TCP ingress. Missing TCP/11443 ingress
was not the demonstrated blocker; no security-group changes were made.
This broad effective policy still does not meet the least-privilege gate below.
Its owner must review all attached groups before restricting a shared rule.

The appliance datapath correctly maps this MAC and `10.0.3.8` to `ens4`;
the data PCI device uses `vfio-pci`, not a Linux `ens4` device. Linux `ens3`
captures do not alone justify changing the TEP's address/interface.
Datapath `ens4` was link-up but administratively down. An approved, guarded
PATCH enabled it while preserving its IP, MAC, MTU and other checked settings.
That change alone did not bring the TEPs up.

Both agent RPC listeners negotiated TLS 1.3; agent certificates were valid
and matched their IPs. Unauthenticated probes required a client certificate.
This does not prove FM-to-agent mutual authentication, but it does not support
blind certificate deletion. The attacker had effective limits
`1024/524288`; the approved [NOFILE drop-in](../deploy/uctv-nofile.conf)
corrected them to `524288/524288`. Both agents later suffered automatic
SIGSEGV restarts despite those limits. Final inspection found both active,
with working local `uctvl mirror-list`, effective soft/hard limits `524288`,
30 descriptors each, and three automatic restarts each. A point-in-time FD
count does not establish stability under repeated overlay scans.

**Recovery warning:** one approved `vseries-node.service` restart reset the
node's deployed application/TEP state. The API returned, but the TEP list became
empty: TEP44 is now absent, not merely down. Startup also changed the data
interface's DHCP flag. A guarded PATCH restored `dhcpEnabled=false`, preserving
`10.0.3.8/24`, MAC, MTU, IPv6 settings and administrative-up state.
Do not repeat a shared restart without a configuration snapshot, explicit
approval and a tested FM restoration plan.

The approved unchanged `ma` session restoration was attempted once. Sources
`10.0.1.87`, `10.0.1.254` and `192.168.89.128` and saved map
`mas -> eta-ami -> eta-cef-amx-data` were preserved, but deployment failed with
`Unable to get the Available App Memory from V Series Node: 10.0.1.211`.
FM still reports `mas-amx` Success/Healthy; that does not prove `ma` recovery.

The node's local `GET /api/v2/nfv/inventory/chassis` succeeds but reports
`sysstat.hosts.avail-app-mem = 18446744073708664832`, which is
`2^64 - 886784`. Indexed [FM memory-assessment source](https://gitlab.com/gigamon1/scm/cms/-/blob/main/modules/libs/vfm-monitoring-session/src/main/java/com/gigamon/cloud/monitoringSession/service/MonitoringSessionAppScaleServiceImpl.java)
parses this field with `Integer.parseInt` and wraps any exception in the
observed message. This value exceeds even a signed 64-bit integer and cannot
be parsed that way; the exact installed FM exception stack remains to be checked.
Indexed [VSeries resource-manager source](https://gitlab.com/gigamon1/scm/nfv/-/blob/main/src/config_mgr/src/rm_mgr.cc)
subtracts appenv reservation from unsigned free-hugepage memory without a
less-than guard in initialization. It corroborates underflow, but indexed main
source is not proof of the exact installed build's implementation.

Read-only Linux inspection found 2,500 hugepages of 2,048 KiB, only 377 free.
`/dev/hugepages` contains 2,123 `rtemap_<number>` files allocating
4,452,253,696 bytes; sampled files predate the restart. No processes reported
hugepage mappings in `smaps_rollup`. This strongly indicates retained DPDK
hugepage files, rather than proving ordinary RAM exhaustion.
Before any cleanup, recheck every candidate's age, filesystem, identity,
open descriptors and mappings, and exclude active owners. Do not broadly
delete hugepage files or overwrite inventory memory values to bypass FM.
Cleanup and any additional node reinitialization need separate approval.

Before the additional recovery, TCP probes from both actual agents reached
`10.0.3.8:11443` but received
`Connection refused`. Connectivity has changed from timeout/no-route to an
explicit refusal, consistent with the now-missing listener/TEP deployment.
The tunnel and sustained Uprobe stability acceptance gates remain unmet.

### Approved hugepage recovery and latest verification

The operator subsequently authorized guarded cleanup and one additional
controlled node restart. Immediately before cleanup, all 2,123 candidates
were verified as regular `rtemap_<number>` files on the expected hugetlbfs,
with unchanged inode/size/age, predating the prior service start. No open
descriptor, inode owner, mapping or process hugepage allocation was found;
the TEP collection was still empty. Only those exact files were unlinked.
A protected network/candidate manifest remains on the appliance at
`/home/gigamon/eta-hugepage-recovery-yltaum12.json`.

All 2,500 hugepages then became free. After the one additional restart,
`avail-app-mem` became `3461120`, a valid FM integer. Saved data-interface
settings were restored and verified. The unchanged `ma` deployment succeeded:
FM reports all three sources deployed, VSeries Healthy/Success, and
`ma` Success/Unhealthy. The actual appenv process is now running, PID `2780831`,
and available app memory after application deployment is `2046880`.
This demonstrates recovery of the memory-accounting/deployment blocker,
not recovery of Precryption.

Post-deployment inspection found `ens4` administratively down again. A guarded
admin-up PATCH preserved its addresses, MAC, MTU, IPv6 and static settings.
FM's connection/interface configuration must preserve that state on future
deployments; the runtime PATCH alone does not establish a persistent FM policy.
Five restored UDP/VXLAN TEPs remain down; there is no `tlspcapng` TEP44 or
TCP/11443 secure-tunnel listener demonstrated. Latest TCP probes time out.
No firewall rules, certificates, source selections or traffic-map definitions
were changed.

Both agents crashed with `status=11/SEGV` at `19:10:31 UTC` during the restored
deployment and automatically restarted. The attacker/victim restart counters
are now 5/4; both local RPC clients work but report Precryption disabled.
Retained current vendor logs contain failed lookup of
`bpf_ssl_read_entry300300` (101/88 occurrences respectively); earlier inspected
installed BPF objects expose `bpf_ssl_read_entry300`, not the doubled suffix.
This is separate package-level evidence, not proof of the exact crash site.
No EMFILE/attach failure appeared in the last 600 log lines inspected after
these latest crashes. Existing Apport reports contain signal-11 cores from
16:31/16:32 UTC, not the latest crash, and no generated stacktrace.
No core contents or command arguments were printed or exported.

The remaining agent crash requires release-matched, symbolized vendor analysis
and a supported UCT-V fix. Do not bypass it by deleting certificates, modifying
installed binaries, disabling container-library coverage or fabricating TEPs.
No further node restarts or repeated deployments were attempted.

### Comparison against the working instance

Read-only comparison confirmed `agent-dont-delete` is the jump host:
floating IP `10.115.202.208`, fixed IP `192.168.89.128`. It was not changed.
All three instances use image
`d4c2f2c1-5721-46a3-ad71-48a9a099e979`, Ubuntu 22.04.4,
kernel `5.15.0-119-generic`, UCT-V `6.15.00` and OpenSSL `3.0.2`.
Their actual daemon/client binaries, four BPF objects, and loaded vendor
`libssl`, `libcrypto` and `libbpf` libraries have identical SHA256 hashes.
The daemon supplies the same vendor `LD_LIBRARY_PATH` on all three.
Bare `ldd` reports missing `libbpf.so.1` without that environment, but the
running processes correctly load it: do not "fix" this with global symlinks.

The primary guest NICs match their actual Neutron ports:

| Instance | Fixed IPv4 | Guest/Neutron MAC | Port ID |
| --- | --- | --- | --- |
| Working/jump | `192.168.89.128` | `fa:16:3e:7d:62:fd` | `fa1d5c35-bc0f-408a-b31d-ec9124b37ffd` |
| Victim | `10.0.1.254` | `fa:16:3e:c0:e1:20` | `65154a49-998f-409e-a7f9-0dd9755afe17` |
| Docker | `10.0.1.87` | `fa:16:3e:84:31:7c` | `69420ce9-5941-452e-bbef-53009d61e1b9` |

All three ports are Active/admin-UP with port security enabled; all three
guest `ens3` IPv4 addresses are DHCP-supplied. The named, pre-created ports on
the failing VMs do not imply static guest networking. No IP/MAC mismatch was
found. The working VM is on `mgmt`; the failing VMs are on `rreddy-mgmt`.
Their primary NIC MTUs are all 1450, with valid source-specific routes to
`10.0.3.8`. This does not establish the full datapath/return path.

All three advanced settings match: secure/Precryption ring buffers 64 MiB,
flush timeout 250 and Precryption path MTU 9000. The working mirror captures
`ens3`; the failing mirrors intentionally capture `br-eta-victim` and
`br-eta-traffic`, with `ens3` as the destination interface. Replacing those
bridges with `ens3` would remove intended container coverage, not demonstrate
a fix. Only the failing VMs have the observed Docker/containerd overlay
workload and associated doubled-name/EMFILE errors.

The working agent reports Precryption enabled and zero automatic restarts,
but all Precryption counters were zero and its TCP/11443 probe also timed out.
It is therefore a useful enablement baseline, not verified evidence of a
working secure tunnel or captured/decrypted traffic.

A fully specified local activation on the victim,
`uctvl precryption-enable mirror2 -i none -e none -a none`, returned RPC failure.
The daemon then exited with signal 11 at `19:33:14 UTC`. This reproduces the
failure through the local agent client, independently of FM's remote RPC path.
The preceding invocation without filter options was rejected as missing
arguments and did not activate Precryption.
After systemd recovery, both failing agents were active with working local
mirror RPC, effective limits `524288/524288`, six automatic restarts each,
and Precryption still disabled. No manual restart, network change,
certificate reset or capture-interface change was made in this comparison.

The installed `/usr/lib/uctv/bpf_find_ssl_libs.sh` recursively searches the
filesystem, including Docker overlays; the compared advanced configuration
does not expose a discovery exclusion setting. Indexed vendor attachment
code appends the version suffix to a mutable program-name buffer, and an
attach-error `continue` can bypass its reset. This explains the observed
doubled-name lookup mechanism, but does not identify the precise SIGSEGV site.
A release-matched vendor fix must address discovery cardinality, per-library
program-name construction, and attachment/link cleanup on every error path.
Changing fixed IP assignment or copying the working host's certificate/config
is not an evidence-backed remedy.

## OpenStack: read-only discovery, then conditional operator changes

Run from an authenticated OpenStack CLI. These checks do not deploy anything.
Use the actual fixed-IP port, not an instance's management security-group list.

```bash
set -euo pipefail
UCTV_IP=10.0.1.254
VSERIES_DATA_IP=10.0.3.8
VSERIES_MGMT_IP=10.0.1.211

one_port() {
    local result
    result="$(openstack port list --fixed-ip "ip-address=$1" -f value -c ID)"
    [[ "$result" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]] || {
        echo "ERROR: expected exactly one port for $1" >&2
        return 1
    }
    printf '%s\n' "$result"
}
DATA_PORT_ID="$(one_port "$VSERIES_DATA_IP")"
MGMT_PORT_ID="$(one_port "$VSERIES_MGMT_IP")"
AGENT_PORT_ID="$(one_port "$UCTV_IP")"
for port in "$DATA_PORT_ID" "$MGMT_PORT_ID" "$AGENT_PORT_ID"; do
    openstack port show "$port" -f yaml \
      -c id -c device_id -c fixed_ips -c mac_address -c network_id \
      -c port_security_enabled -c security_group_ids -c allowed_address_pairs
done
openstack subnet list --long
openstack router list --long
```

Confirm the data and management ports belong to the same expected VSeries
instance. Use the `fixed_ips[].subnet_id` values to run
`openstack subnet show SUBNET_ID`, and inspect router interfaces with
`openstack port list --device-id ROUTER_ID --long`. Confirm the configured
gateways and paths between the agent and data networks, including return paths.
Do not assume `rreddy-mgmt` (a network name) is an instance or data port.

For **every** security group on the data port and agent port:

```bash
openstack security group rule list --long GROUP_ID
openstack port list --security-group GROUP_ID --long
```

Look for IPv4 ingress protocol TCP (or protocol `6`/all protocols), port ranges
covering `11443`, and remote CIDR/group/address-group membership covering the
agent. For agent egress, check TCP/11443 to `10.0.3.8/32`. Security groups are
additive: a narrow new rule does not negate an existing broad allow. A group
shared with management must not be broadened or restricted without ownership
review. Port security disabled, appliance firewalls, or external policies need
separate inspection. Stateful rules normally allow replies; verify whether the
groups are stateful before relying on that.

**Only if ingress is missing and a change is approved**, the intended rule for
this single-agent investigation is IPv4 TCP/11443 from `10.0.1.254/32` on a
dedicated group attached only to the VSeries **data port**:

```bash
# Mutating commands: operator only; NOT executed by the diagnostic.
# First confirm no equivalent rule/dedicated group already exists.
AUTHORIZED_UCTV_CIDR="${UCTV_IP}/32"
TEP_SG_ID="$(openstack security group create eta-vseries-precryption \
    --description "Authorized UCT-V secure tunnel on VSeries data port" \
    -f value -c id)"
openstack security group rule create --ingress --ethertype IPv4 \
    --protocol tcp --dst-port 11443 --remote-ip "$AUTHORIZED_UCTV_CIDR" "$TEP_SG_ID"
openstack port set --security-group "$TEP_SG_ID" "$DATA_PORT_ID"
```

Preserve other required groups. Audit their union before claiming "only the
intended source"; any broader TCP/11443 allow must be constrained by its owner
without breaking other users. Do not remove shared rules automatically. If
multiple agents are authorized, use individually approved /32 rules or the
existing infrastructure's authorized UCT-V subnet variable after verifying
its scope and live subnet ID. This repository has no such IaC variable:
do not hard-code `10.0.1.0/24` or `0.0.0.0/0`.

If agent egress is missing, its owner must add:

```bash
openstack security group rule create --egress --ethertype IPv4 \
    --protocol tcp --dst-port 11443 --remote-ip "${VSERIES_DATA_IP}/32" AGENT_GROUP_ID
```

Check equivalent rules first. The inspection script never runs these changes.

## VSeries interface, return path, and TEP/server initialization

Use an authorized read-only appliance shell/console. Where supported:

```bash
ip -br link
ip -br -4 addr
ip -4 rule show
ip -4 route show table all
ip -4 route get 10.0.1.254 from 10.0.3.8
sysctl net.ipv4.conf.all.rp_filter \
       net.ipv4.conf.ens3.rp_filter net.ipv4.conf.ens4.rp_filter
sudo -A nft list ruleset
sudo -A iptables-save -c
sudo -A ss -ltnp
```

Unavailable tools or host-visible addresses are not evidence that an internal
datapath TEP does not exist. Use VSeries/FM's supported interface/profile and
TEP diagnostics to verify its real binding, TLS initialization, trusted peer,
return route and connection/drop counters.

Correlate the OpenStack data-port MAC with Linux **and appliance datapath**
port mappings. With two short, simultaneous captures on the VSeries:

```bash
sudo -A timeout 15 tcpdump -ni ens3 -e -c 100 \
    'host 10.0.1.254 and tcp port 11443'
sudo -A timeout 15 tcpdump -ni ens4 -e -c 100 \
    'host 10.0.1.254 and tcp port 11443'
```

Run each capture in a separate terminal; restrict capture to handshake traffic
where possible and do not share application payloads. From the agent:

```bash
ip -4 route get 10.0.3.8
nc -vz -w3 10.0.3.8 11443
```

A SYN reaching the real data vNIC makes an upstream ingress drop less likely
for that observed packet, but says nothing about a guest/datapath firewall.
If the verified data-port MAC is actually mapped to ens3, the operator must
correct the FM/VSeries data-interface profile and generated TEP to that
supported mapping (or repair the VM NIC mapping if ens4 is required).
If ens4 is correct, investigate why the packet is captured on ens3 before
changing the TEP. Check strict reverse-path filtering against source-policy
routing; do not globally disable it as a workaround.

No SYN-ACK/RST plus TEP down requires node-side initialization/drop evidence.
If the TLS server failed initialization, repair the reported vendor-supported
configuration/trust error; do not infer stale certificates or hybrid
key-exchange mismatch before a TCP/TLS handshake. Only after these issues are
resolved should the session owner coordinate a shared-session deployment in
FM and verify TEP44 becomes up.

## Separate Uprobe/resource investigation

The reported overlay libssl attachment failures with `Too many open files`
establish descriptor exhaustion at that time. They do not establish whether
the cause was redundant discovery, retained descriptors/links, or legitimate
attachment cardinality. Separate overlay files can have distinct inodes and
require separate hooks; deduplicating solely by library basename or content
would miss processes. Raising a service limit does not fix leaks or unsafe
error handling, and the later observed SIGSEGV remains unexplained.

On `.254`, collect read-only evidence while a process is running:

```bash
systemctl show uctv.service -p MainPID -p Result -p NRestarts \
    -p LimitNOFILE -p LimitNOFILESoft
pid="$(systemctl show uctv.service -p MainPID --value)"
if [[ "$pid" =~ ^[0-9]+$ && "$pid" -gt 1 ]]; then
    sudo -A cat "/proc/$pid/limits"
    sudo -A ls -1 "/proc/$pid/fd" | wc -l
fi
sudo -A bpftool link show
sudo -A bpftool prog show
sudo -A coredumpctl list uctv
```

Use existing vendor logs and restricted local crash analysis to correlate
overlay discovery with successful/failed attachments, open descriptors, BPF
links/programs and their growth across scans/container churn. Core dumps may
contain secrets; do not upload or print their raw contents. Absence from
systemd journals does not disprove errors in separate vendor logs.

Required vendor-code checks (not implemented in this repository):

- Deduplicate scan candidates by appropriate device/inode, mount namespace
  and probe offset identity; avoid reattaching already tracked hooks.
- Close opened files, ELF handles and transient BPF descriptors on every
  success/failure path. Destroy partial links on failed attach and release
  links when their owners exit, while preserving hooks for still-live owners.
- Bound attachment work and handle EMFILE without null dereference, abort or
  an unbounded retry loop. Capture a symbolized local crash stack to identify
  the actual SIGSEGV site.
- Test repeated scans and container churn across shared and distinct overlay
  libssl inodes, failed ELF/attach operations and injected EMFILE. Require
  bounded FD/link counts and no crash while retaining intended process coverage.

These acceptance tests belong to UCT-V's source/package owner. A Python-side
limit bump, certificate reset or traffic-generator workaround cannot satisfy
them. No vendor binary/source patch was made. The initial read-only phase made
no live changes; the separately approved changes and unresolved recovery state
are recorded above.

## Controlled Docker reproduction: 2026-12-20

The current session targets VSeries management `10.0.1.61`, data
`10.0.3.154`. This experiment used ordinary VXLAN Precryption on UDP/4789,
not the historical TLS TEP44; it does not validate the secure-tunnel gate.

With explicit approval, the 100 demo containers on each affected VM and
their Docker packages were removed, without purging images or stored data.
Precryption then enabled on both agents. Docker `29.10.2` and containerd
`2.4.3` were subsequently reinstalled at their original package versions
on both VMs for a bounded reproduction.

| Stage | Observed result |
| --- | --- |
| Docker installed, zero containers, both VMs | Precryption remained enabled; no restart during 60 seconds. |
| Native HTTPS, both VMs | Ten expected HTTP 204 responses per VM; positive Uprobe/tunnel counters; no restart during 60 seconds. |
| Docker VM: 1, 2, 5, 6, 10, 25, 50, 100 containers | Bounded HTTPS traffic passed with unchanged agent PID/restart count. |
| Five running containers: disable/re-enable Precryption | Successful activation and 60-second observation; overlay Uprobes attached. |
| 100 running containers: disable/re-enable Precryption | Disable succeeded; enable returned RPC failure and the agent crashed. |

The final 6-to-100-container ramp recorded 573 HTTP 204 responses, including
300 at the 100-container stage. An earlier package-download timeout while
preparing container six was not an agent failure. The remaining preparation
used a cache of the same signed Alpine packages to avoid repeated CDN access.

At `04:50:53 UTC`, the kernel recorded a protection fault inside `uctvd`.
The matching ELF mapping resolves offset `0x28dec7` to
`update_src_mac_gateway_info(...)`, vendor `s_uprobe_mgr.cpp:2481`.
The faulting instruction dereferences `src_mac_record_ptr` at offset `0x38`.
UCT-V exited with SIGSEGV at `04:50:59 UTC`.
The binary Build ID is `2a40ab6ceb99882da7ada2d7f7d124d10b28b9a4`.

This isolates an observed failure during **Precryption reactivation with
100 containers**, rather than Docker installation or the tested HTTPS load.
It does not establish the minimum failing container count, prove descriptor
exhaustion, or identify the underlying pointer-lifetime/race defect.
Those conclusions require release-matched source/core analysis.

The experiment stopped all 100 probe-owned containers and made no further
activation attempt. At `04:52:44 UTC`, the Docker agent had automatically
recovered, with `mirror7`, Precryption disabled, restart count 3 and 30 open
descriptors. The victim retained enabled Precryption, restart count 2 and
zero containers. Docker remained installed on both VMs; stopped probe
containers were preserved for inspection. Temporary native listeners and the
host APK cache were cleaned up. No manual UCT-V restart, certificate reset
or vendor-code change was made.

FM reported all three sources healthy before the reproduction. Its browser
session expired during the long test, so final FM health was not reverified.

The opt-in [FD-limit script](../fix_uctv_fd_limit.sh) can enforce and verify
`524288/524288` using `bash fix_uctv_fd_limit.sh --apply`. It preserves other
drop-in settings, backs up changed configuration and restarts both agents.
`LimitNOFILE=524288:524288` sets soft and hard limits; `LimitNOFILESoft` is a
reported systemd property, not a drop-in directive. These limits were already
configured during the reproduced crash, so this script does not certify a
Precryption fix. Restarting can interrupt mirroring; no live application of
this script was performed as part of its creation.

## Fifty-container end-to-end check: 2026-12-20

The FD-limit script was subsequently applied to both affected VMs. Actual
process soft/hard limits were verified as `524288/524288`. FM recreated
`smirror3` on each agent with Precryption enabled. This test did not restart
UCT-V or disable/re-enable Precryption.

Exactly `traffic_gen_1..50` were started on `10.0.1.87`; the existing
`traffic_gen_51..100` were retained stopped. Exactly `victim_gen_1..50` were
created on `10.0.1.254`, using the existing guarded network and resource
limits. Signed curl dependencies were copied from the prepared Docker pool
and installed offline on the victim; temporary installation limits were
restored.

The launcher now accepts `ETA_DEMO_CONTAINER_COUNT=50`, with a default of
100 and a validated range of 30-100. It checks the exact running pool size
without creating or deleting containers. Its existing workload selects
30 persona workers per VM; separate HTTPS probes exercised all 50 containers
in each pool.

| Check | Docker VM | Victim VM |
| --- | --- | --- |
| Running demo containers | 50 | 50 |
| Separate HTTPS probes returning HTTP 204 | 50/50 | 50/50 |
| Completed persona workers, `WORKER_EXIT=0` | 30/30 | 30/30 |
| UCT-V PID at 07:31 UTC | 264657 | 227051 |
| Restarts since the FD-script restart | 0 | 0 |
| Captured Precryption bytes | 220655406 | 220639506 |
| Tunneled Precryption bytes | 0 | 0 |

No matching UCT-V kernel faults were found in the test window. A sample
during traffic showed 119 descriptors per agent; this is not a peak
measurement or proof that the earlier 100-container activation defect is
fixed.

**The end-to-end test failed at the agent-to-VSeries transport.** Current
FM configuration is Precryption-only, with Secure Tunnel on Precryption
enabled and ordinary traffic mirroring disabled. Both agents use
`tlspcapng` to `10.0.3.154:11443`; TCP probes on both returned
`[Errno 113] No route to host`. FM confirmed VSeries management
`10.0.1.61`, data interface `ens4`, data IP `10.0.3.154` and MAC
`fa:16:3e:d1:d7:8b`. It still reported the sources and node Healthy/Success,
but the node's Traffic Health was Not Available. These checks do not
identify the underlying NIC, routing, firewall or TEP initialization defect.
No interface change, deployment, firewall edit or certificate reset was made.

The collector remained at 71697 stored records, with no fresh records in
the preceding 120 seconds and latest receipt `05:11:35 UTC`. Local SQLite's
latest live metadata ended at `05:10:59 UTC`; current processor polls
reported zero input records, not invalid or excluded workload records.
The authenticated live dashboard opened at `http://127.0.0.1:8000/` and
correctly showed zero hosts in its ten-minute window. A real
`POST /api/chat` investigation of `172.20.0.26` returned HTTP 404,
`No observations in this live window.` No fresh threat report or LLM
assessment was fabricated. Restore and verify transport and real encrypted
metadata delivery before demonstrating ETA/GISO detection.

At final cleanup, both short-lived HTTPS listener units had expired.
Task-owned APK caches were removed locally and on both VMs. The 50 running
containers per VM, existing API and processor were retained. A final check
at `07:42 UTC` still returned `No route to host` on the configured secure
tunnel, and the authenticated live inventory still contained zero hosts.

## Security Group check: 2026-12-20, 07:54-07:57 UTC

The authorized `bash fix_vseries_sg.sh --apply` invocation stopped before
any changes because the local OpenStack CLI was missing. No local
OpenStack environment variables or standard user cloud configuration files
were present. After the user renewed the Horizon login, read-only inspection
confirmed the following:

- Data IP `10.0.3.154` belongs to port
  `285e1358-9420-40c9-9e71-c6448e35bd3a`, attached to VSeries
  `fae611dc-94cf-4353-b85b-e09587bb787b`.
- Neutron reports the port Active, admin UP, port security enabled, MAC
  `fa:16:3e:d1:d7:8b`, with OVS binding on `ubu2004-202-30`.
- Its attached `default` Security Group is
  `ff3b3a31-644f-41a5-b5c7-d38d8ddcb847`. Horizon's rule table explicitly
  shows **Ingress / IPv4 / TCP / Any / 0.0.0.0/0**. TCP/11443 is therefore
  already permitted by the declared group rules; adding agent-specific
  rules would not change that permission.
- Both agents have a route to `10.0.3.154` via `10.0.1.1`, using their
  respective `10.0.1.*` source addresses. Fresh TCP/11443 probes timed out.
- From `10.0.1.87`, both `10.0.1.1` and `10.0.3.1` responded to ping.
  VSeries management `10.0.1.61:22` accepted TCP, while `10.0.3.154`
  did not respond to ping and its TCP/22 probe returned No route to host.
- FM continued to show node configuration/operational health Healthy,
  but Traffic Health Not Available.

No Security Group rules, interfaces, routes, certificates or deployments
were changed, and no services were restarted. Declared rules do not prove
that the effective OVS policy is programmed correctly. Neutron Active/UP
also does not prove the guest datapath link or TLS endpoint is initialized.
The next diagnostic needs supported access to the VSeries datapath or
OpenStack compute/network host to check data-port delivery, neighbor/ARP
resolution, effective filtering, guest link state, TEP44 and return routing.
The evidence does not support claiming a missing TCP/11443 ingress rule as
the cause.

## Verified FM 6.15 UI procedure for the current node

The following controls were inspected without saving or deploying. The
historical admin-down and absent-TEP findings above concern the older
`10.0.1.211` / `10.0.3.8` appliance. They must not be presented as fresh
runtime findings for `10.0.1.61` / `10.0.3.154`.

### Interface mapping versus administrative state

1. Open **Inventory > Virtual > Third Party Orchestration > Monitoring
   Domain**. Under `md > con`, click management IP `10.0.1.61`, then
   **Details**. Current interface inventory shows `ens4`, data IP
   `10.0.3.154`, subnet `10.0.3.0/24`, MAC `fa:16:3e:d1:d7:8b`.
2. Open monitoring session `ma > V Series Nodes > Interface Mapping`.
   This opens **Deploy Monitoring Session: ma**, not an IP-address editor.
3. Select only `10.0.1.61`. Its arrow opens interface details. Inspect
   `ens4` against the data-port IP/MAC above, then use **Back**.
4. Review the per-node interface selectors for raw endpoints `ma` and
   `eta-cef-amx-data`. Preserve the approved endpoint mappings and the
   disabled VXLAN branch; do not enable unrelated traffic paths to obtain
   an interface assignment.

These screens expose neither an administrative-UP switch nor a static-IP
editor. They cannot be cited as an exact procedure to persist admin-UP.
If the current datapath actually reports admin-down, obtain the installed
release's supported interface API/CLI and FM configuration owner before
changing it. A runtime-only PATCH may be overwritten by deployment. On the
historical appliance the data PCI device was bound to `vfio-pci`, so a
Linux `ip link set ens4 up` was not a valid datapath repair.

### Secure Tunnel SSL configuration

1. On **Inventory > Virtual > Third Party Orchestration > Monitoring
   Domain**, select the checkbox for `md`.
2. Choose **Actions > Edit SSL Configuration**.
3. The dialog contains **UCT-V Agent Tunnel CA** and **V Series Node SSL
   Key**. In this inspection both showed `Select`; available aliases were
   `ca` and `ssl-key`, respectively.
4. Validate that the CA trusts the intended agents' tunnel certificates
   and that the SSL key alias represents the appropriate matching server
   certificate/private key and chain. Check identity, validity and the
   release's supported TLS requirements. Alias names alone do not prove
   those properties. Key material must stay in the supported secure UI.
5. After validation and change coordination, select the approved aliases
   and **Save**. The dialog explicitly warns that editing SSL configuration
   requires redeployment of **all monitoring sessions belonging to this
   monitoring domain**.

The current node's **Certificates** tab separately reports an FM-issued
RSA-2048 certificate for party `10.0.1.61`, valid until
`2027-03-20 07:12` as displayed by FM. That management certificate does not
prove the domain's **V Series Node SSL Key** is assigned to the tunnel.
Do not use management **Manage Certificates > Re-Issue/Renew** as a
substitute or delete valid certificates speculatively.

### Redeployment and acceptance

1. In `ma > Traffic Acquisition > Precryption`, verify **Precryption:
   Enabled** and **Secure Tunnel: Enabled**; both were enabled during this
   inspection. Use **Edit Precryption** only if a coordinated change is
   needed.
2. Preserve all three existing sources and `mas -> eta-ami ->
   eta-cef-amx-data`. Use **ma > Actions > Deploy**, select the intended
   node, review interface assignments, and then **Deploy** in the wizard.
   Coordinate this shared-node change; do not undeploy or restart the node.
3. If domain SSL configuration changed, redeploy every affected session
   in `md`, not unrelated `eta-amx-md` sessions.
4. After deployment verify the current datapath data-interface admin/link
   state and TLS PCAP-NG endpoint bound to `10.0.3.154:11443`. Do not assume
   a generated endpoint will retain the historical label `TEP44`, or that
   Linux `ss` alone exposes the internal datapath endpoint.
5. Run `nc -vz -w 3 10.0.3.154 11443` from each agent. Verify ARP/neighbor
   resolution on the data subnet/router or compute host, then TLS tunnel
   transmission counters and fresh collector receipts. The agents are on
   a different subnet and ARP for their gateway, not directly for the data IP.

Certificate configuration does not itself repair ARP or a down link.
Deployment Success/Healthy is not acceptance: require reachable TCP,
working authenticated tunnel, increasing tunneled bytes and fresh metadata.
No modifications were applied while documenting this procedure.

## Gateway-generated unreachable: 2026-12-20, 08:12 UTC

A bounded ICMP-header capture on agent `10.0.1.87` ran concurrently with
`nc -vz -w 5 10.0.3.154 11443`. The agent route remained
`10.0.3.154 via 10.0.1.1 dev ens3 src 10.0.1.87`. The TCP probe returned
No route to host; the capture showed repeated:

```text
10.0.1.1 > 10.0.1.87: ICMP host 10.0.3.154 unreachable
```

This establishes that the gateway is generating a host-unreachable response,
not that a TLS handshake or server-certificate validation failed. It does
not distinguish failed neighbor resolution, data-port/guest link problems,
or effective router/filtering policy. Inspect the Neutron router's route
and neighbor state toward `10.0.3.154` and observe ARP on the data subnet,
then correlate with the compute-host port and VSeries datapath link state.
Do not change routes or certificates solely from this ICMP result.

The capture ended after its packet-count bound; no helper was left running
and no infrastructure configuration was changed.

## Router and VM-tap check: 2026-12-20, 08:18 UTC

Read-only access to OpenStack host `10.115.202.30` succeeded using the secure
SSH password prompt and existing verified host key. The local OpenStack CLI
remains unavailable; the host CLI is installed but has no auth-url in the
SSH session, so port status/binding were verified in authenticated Horizon.

The correct router is `router1`,
`2608e486-c75a-434d-bd65-f1787cb0800e`, not the first arbitrary namespace.
It has interfaces for both `10.0.1.1` and `10.0.3.1`. Namespace
`qrouter-2608e486-c75a-434d-bd65-f1787cb0800e` reports:

```text
10.0.3.0/24 dev qr-f709e9af-43 proto kernel scope link src 10.0.3.1
10.0.3.154 dev qr-f709e9af-43 FAILED
```

VSeries data port `285e1358-9420-40c9-9e71-c6448e35bd3a` is bound to
`tap285e1358-94`, OVS ofport 178, with the expected MAC and VM UUID.
OVS reports admin/link up and no interface error; libvirt also reports the
exact data vNIC up. Its port counters report zero drops/errors, which does
not exclude all effective filtering or guest/datapath failures.

A bounded ARP-only capture on that exact VM tap, concurrent with three
router-originated pings, recorded six requests:

```text
Request who-has 10.0.3.154 tell 10.0.3.1
```

No ARP replies were observed; the router neighbor remained FAILED and all
three pings failed. Requests therefore reach the VM's host-side data tap,
but no answering frame was demonstrated. This narrows the failure beyond
an absent router subnet route or host-side vNIC admin-down state. Inspect
guest receive/datapath ownership, actual ens4 admin/link/IP state, and ARP
handling next; tap visibility alone does not prove guest userspace received
the frames.

Direct appliance SSH was not performed: `10.0.1.61` has no trusted local
host-key entry and strict verification correctly refused it. Do not disable
verification to proceed. Obtain a console-verified key and supported
appliance login. No route, neighbor, allowed-address-pair, interface, FM
deployment or service configuration was changed. The capture exited at its
ten-second bound; no helper remains running.

## Current appliance datapath verification: 2026-12-20

The operator independently compared the scanned ED25519 fingerprint with
the trusted appliance console and authorized use of the matching key.
Strict SSH verification then succeeded as `gigamon` through the jump host.
The verified public host key is retained in
`deploy/vseries-current-known-hosts`; the private login key was not copied.

The appliance login is an `fbctl` command dispatcher, not an ordinary
Ubuntu shell. `bash` was rejected, and noninteractive `shell` did not enter
the privileged shell. Supported read-only commands discovered through
`help` and `nfv --help` successfully returned:

```text
nfv show ifaces
ens3  10.0.1.61   fa:16:3e:2f:8f:da  admin up    link up
ens4  10.0.3.154  fa:16:3e:d1:d7:8b  admin down  link up
```

This is fresh evidence for the current appliance, not an inference from
the older node. The admin-down datapath interface is a demonstrated blocker
despite the Neutron, OVS and libvirt port all reporting up.

`nfv show teps` reports three existing `tlspcapng` endpoints on `ens4`,
local IP `10.0.3.154`, gateway `10.0.3.1`, all down:

- `tep21`: remote `10.0.1.87`.
- `tep22`: remote `192.168.89.128`.
- `tep23`: remote `10.0.1.254`.

The current TLS endpoint collection is therefore **not missing**; historical
label TEP44 does not apply. This listing does not establish TCP/11443 listener
initialization or certificate acceptance. `nfv show arp` lists the expected
gateway MAC `fa:16:3e:eb:69:a4` and the AMX neighbor on `t_ens4`, but their
last-update timestamp is `07:45:43`; it does not demonstrate current
bidirectional reachability.

The required remediation is a supported change to the appliance datapath
admin state, with FM persistence verified after a coordinated redeployment,
followed by router ARP, TCP, TLS and collector checks. No interface setting,
certificate, session deployment or service state was changed in this
read-only investigation.

## Fresh verification and AMX-source probe: 2026-12-20

At `08:28:43 UTC`, fresh checks again found current VSeries `ens4` admin
down/link up, all three `tlspcapng` endpoints (`tep21`-`tep23`) down, and
the Docker agent's TCP/11443 probe timing out. The appliance ARP entries
still carried the older `07:45:43` update time. No admin-UP transition or
secure-tunnel recovery was demonstrated.

The SSH command uses the private login key with `-i` and the verified
public host-pin file with `-o UserKnownHostsFile=...`; the host-pin file is
not a login identity key. Jump-host and appliance verification remain strict.

After independent console-fingerprint confirmation by the operator, AMX
SSH succeeded as `gigamon` to `192.168.89.199`. Its `nfv show ifaces`
confirmed `ens9` owns `192.168.89.199` and is admin/link up, with management
`10.0.1.118` and data `10.0.3.179` on other interfaces. The public host pin
is retained in `deploy/amx-current-known-hosts`.

The documented diagnostic `shell` was accessible through a prompt-aware
interactive fabric-ctl session. The requested `nc` command could not run
because netcat is not installed; no package installation was performed.
The shell route check showed the collector destination uses `ens9` and
table `rt_if_ens9`. An equivalent Python socket probe, with timeout five
seconds and explicit bind to `192.168.89.199`, then succeeded:

```text
TCP_PASS source=('192.168.89.199', 36079)
         destination=('192.168.89.148', 8443)
PROBE_EXIT=0
```

This verifies TCP connectivity from the actual AMX source to the collector.
It does not establish TLS/authentication, metadata forwarding or fresh
collector ingestion. The agent-to-VSeries hop remains blocked. No interface,
Security Group, certificate or deployment settings were changed; all
diagnostic SSH sessions and temporary interactive helpers exited.

## Authorized FM remediation and admin-UP change: 2026-12-20

After the user renewed the shared FM login, the authorized domain SSL
configuration was applied through **md > Actions > Edit SSL Configuration**:
`ca` for **UCT-V Agent Tunnel CA**, `ssl-key` for **V Series Node SSL Key**.
Saving opened a confirmation listing only `ma`; **Redeploy All** was
confirmed. FM returned **Update Success**, and the actual node deployment
ran from `14:07:34` to `14:07:41` in FM's displayed time. Session `ma`
reported Success/Healthy. Sources, raw endpoint assignments and traffic
paths were not manually changed; no separate undeploy or service restart
was performed.

Persistent values were verified with read-only
`GET /api/v1.3/cloud/monitoringDomains/e30187ac-ec6c-4f71-8d28-bed952555b77`:
`monitoringDomain.agentCaCertAlias == "ca"` and
`monitoringDomain.vsnSslCert == "ssl-key"`. The reopened edit dialog still
displayed `Select` in both fields despite those saved API values. Do not
infer loss of configuration from those labels or repeatedly resave/redeploy.
The session API continued to report Precryption and Secure Tunnel on
Precryption enabled.

The completed FM deployment did **not** bring `ens4` admin up. Both agents'
TCP/11443 probes at `08:38:55 UTC` returned No route to host, and existing
`tlspcapng` endpoints `tep21`-`tep23` remained down.

The user then separately authorized one guarded direct appliance change,
preserving every other interface setting and without a service restart.
Supported `apiv` inspection confirmed `GET ifaces/ens4` returns the actual
interface object. Through the documented interactive diagnostic shell, a
proxy-free loopback GET of
`http://127.0.0.1:441/api/v2/nfv/ifaces/ens4` verified name, ifIndex, MAC,
MTU, static IPv4/netmask and IPv6 address/prefix. A mode-0600 prechange
snapshot was saved on the appliance at:

```text
/home/gigamon/eta-ens4-before-cll8nt6p.json
```

One PATCH with `{"adminStatus":"up"}` returned HTTP 200. A subsequent full
object comparison verified that **only adminStatus changed** and linkStatus
remained up. A later fresh `nfv show ifaces` independently confirmed:

```text
ens4  10.0.3.154  fa:16:3e:d1:d7:8b  admin up  link up
```

**Transport recovery remains incomplete despite admin-UP.** At
`08:43:08 UTC` Docker-agent TCP/11443 timed out and the victim-agent probe
returned No route to host. All three secure TEPs remained down. At
`08:45:34 UTC` the correct router still reported the data neighbor FAILED.
`nfv show pifaces` returned an empty collection; this alone does not prove
the cause. `nfv show stats ifaces ens4` returned a request timeout and
**Ifaces Stats Not Available**, not usable interface counters. A further
read-only process-monitor attempt failed during SSH banner exchange; no
process-health conclusion was drawn from that access failure.

Local SQLite still held 97652 live records, latest event
`2026-12-20T05:10:59.535000+00:00`, latest receipt
`2026-12-20T05:11:56.915218+00:00`, and zero receipts in the final two-minute
window. API health remained OK. The traffic generator was not restarted
because the required TCP gate failed; no fresh ingestion or threat report
is claimed.

The approved aliases and current admin-UP state were verified, but admin
state preservation across future FM deployments or reboots was not tested.
Do not repeat a shared deployment/restart solely to test persistence.
Further recovery requires supported investigation of datapath packet
processing, ARP handling and TLS endpoint initialization. Admin-down was a
real blocker, but the post-change evidence disproves treating it as the
only required remediation.

## Additional data NIC test and datapath initialization failure: 2026-12-20

The user authorized adding one NIC on `rreddy-mgmt-dualstack1`, configuring
its assigned addresses, remapping/redeploying `ma` if supported, and a
VSeries reboot if needed for recognition. No migration, resize, memory
tuning, original-NIC deletion or changes to other VMs were authorized.

Horizon **vseries > Attach Interface** allocated:

| Field | Verified value |
| --- | --- |
| Port | `20f42c10-6ab9-4405-a9fb-cab4e7ff4e12` |
| Network | `035d22e8-b9d3-4499-8b74-b20155e81de0` (`rreddy-mgmt-dualstack1`) |
| MAC | `fa:16:3e:62:f6:07` |
| IPv4 | `10.0.3.137` |
| IPv6 | `5001::f816:3eff:fe62:f607` |
| Appliance interface | `ens8` |

The port was Active/admin UP, OVS-bound to the correct VM and compute host,
and its existing `default` SG already permitted the test traffic.
The appliance recognized `ens8` hot-attached, UP/UP but without configured
addresses. A guarded PATCH of `ifaces/ens8` assigned only its verified IPv4
and netmask, IPv6-enabled flag, IPv6 address and prefix length. HTTP 200 and
subsequent full-object comparisons verified the intended five changed
fields; `ens3` and `ens4` were unchanged by that PATCH. The mode-0600
prechange snapshot remains on the appliance:

```text
/home/gigamon/eta-extra-nic-before-qohdmpvq.json
```

Before reboot, both agents returned No route to host for the new address.
A ten-second ARP-only capture at the exact new tap `tap20f42c10-6a` observed
gateway requests but no replies; the neighbor became FAILED. Capture exit
124 was the intentional `timeout` bound, not a successful reachability test.

Read-only guest checks showed the original data PCI device `00:04.0`
VFIO-bound, while new `00:08.0` remained `virtio-pci`-bound. The new API
address was not yet present in the kernel. At the same time, logs revealed
the datapath application failing during secure-tunnel initialization:

```text
09:08:20.434 gs_apps: EAL: PANIC in uhi_mmap_init()
09:08:20.435 gs_apps: uhi_mmap_init get uhi_page_start failed,
                      err=12 errstr=Cannot allocate memory.
09:08:20.629 processmgr: process gs_apps getting spawned after abnormal exit.
```

One authorized **Soft Reboot Instance** was performed on `vseries` only.
Strict SSH access recovered, and `ens8` retained both assigned addresses.
At `09:11:52 UTC`, Docker-agent ping to `10.0.3.137` passed 2/2, and both
agents returned **Connection refused** on TCP/11443. Router inspection at
`09:13:55 UTC` resolved the new IP to its exact expected MAC. This proves
improved reachability, not an accepting secure-tunnel listener.

After the user renewed FM login, the supported `ma > V Series Nodes >
Interface Mapping` wizard listed both data NICs. Both existing tunnel
selectors (`ma` and `eta-cef-amx-data`) were selected as
**DATA (ens8), IPv4: 10.0.3.137**, then **Deploy** was clicked for the existing
node. No traffic map, application, logical link or remote export address
was manually edited. FM reported Success/Healthy and its session API
reported `deploymentSuccess`.

However, the actual appliance TEP table after that deployment still listed
`tep19`-`tep23` on `ens4` / `10.0.3.154`, all down. At `09:15:45`-
`09:15:46 UTC`, both agents still received Connection refused on the new IP;
the old IP timed out or returned No route to host. **Effective TEP remapping
and secure-tunnel recovery are therefore not verified.** Do not equate
wizard selection or FM Success with an applied datapath mapping.

Post-reboot logs at `09:13:45` and `09:16:02 UTC` repeated the same
`uhi_mmap_init` ENOMEM panic and abnormal exits. The VM has approximately
8 GiB RAM, about 2 GiB MemAvailable, and 2500 reserved 2-MiB hugepages
(420 free at inspection); `/` had 36 GiB available. `vm.max_map_count`
was 65530 and overcommit mode was 0. These facts do not distinguish physical
memory pressure from virtual mapping or allocator constraints. Bounded
process-name sampling did not capture usable live map counts; no claim of
map-limit exhaustion is made. No sysctl, hugepage or RAM changes were made.

Final `nfv show ifaces` confirmed `ens3` UP/UP and `ens8` UP/UP with both new
addresses. It showed original `ens4` admin DOWN/link UP following the
reboot/deployment, demonstrating that the earlier direct admin-UP did not
survive this sequence. No interface was detached or deleted.

Local SQLite remained at 97652 live records, latest receipt
`2026-12-20T05:11:56.915218+00:00`, with no receipts in the final two-minute
window. Traffic generation remains gated. Further work must resolve the
observed datapath initialization failure and then verify effective TEP
mapping, TCP/11443 and authenticated delivery; another NIC alone is not a
verified fix.

## Native-agent versus Docker-agent comparison: 2026-12-20

Read-only probes at `09:21:35`-`09:21:37 UTC` compared the non-Docker agent
with both Docker agent VMs, without stopping containers or changing services:

| Source | Route to `10.0.3.137` | TCP/11443 |
| --- | --- | --- |
| Native `192.168.89.128` | via `192.168.89.1`, `ens3` | Connection refused |
| Docker `10.0.1.87` | via `10.0.1.1`, `ens3` | Connection refused |
| Victim `10.0.1.254` | via `10.0.1.1`, `ens3` | Connection refused |

All three reported `uctv.service` active/running and `NRestarts=0` at this
inspection. This is service-state evidence, not proof of enabled
Precryption, captured traffic, historical crash absence or delivered
secure-tunnel bytes. The native agent also returned No route to host for
the original data address `10.0.3.154`.

Fresh VSeries diagnostics still showed all secure TEPs on
`ens4` / `10.0.3.154`, down; none used the added NIC. The common refusal on
the new IP is therefore not a Docker-only reachability failure. Keep the
historical Docker-associated UCT-V activation/kernel failure separate from
the observed VSeries datapath initialization panic and missing accepting
listener. A second VSeries NIC does not change Docker/eBPF attachment
behavior inside an agent VM.

The new NIC can be considered a candidate only after supported datapath
configuration, an accepting TCP/11443 listener, correct effective TEP
mapping and authenticated delivery are verified. Resolve that common
transport gate before running a controlled native-versus-Docker
Precryption activation test with increasing owned-container counts.

## Post-manual-reboot ens5 remap attempt: 2026-12-20

The user reported manually rebooting the VSeries and requested discovery,
remapping to the new NIC, SSL verification and deployment. No further
reboot was performed by this investigation.

At `09:38:00 UTC`, guest uptime confirmed approximately eight minutes since
boot. Kernel `ip -br link`/`addr` now named the added NIC **ens5**, preserving
MAC `fa:16:3e:62:f6:07`, IPv4 **10.0.3.137** and its assigned IPv6 address.
No port with the example address `10.0.3.155` was created. The appliance
interface API retained both `ens8` and `ens5` entries with the same MAC,
address and ifIndex; they are not evidence of two additional physical NICs.

Actual FM **Inventory > Virtual > Third Party Orchestration > Monitoring
Domain > 10.0.1.61 > Details** already listed `ens5`, together with the
legacy `ens8` entry. No separate node-specific Rediscover control was found
in the inspected view; no Rediscover operation is claimed. Read-only domain
API verification confirmed `ca`, `ssl-key` and a nonempty stored server-key
configuration, without exposing its contents.

The reported `VM-41577`/`VM-41474` defect attribution and semaphore/memory
leak mechanism remain user-provided, not independently verified vendor
facts. Latest bounded logs contained a **post-boot** `uhi_mmap_init` ENOMEM
panic and abnormal `gs_apps` exit at `09:29:45 UTC`. At inspection, all
2500 reserved hugepages were free; that alone does not prove successful
datapath initialization or establish which allocator constraint failed.

FM's deployment mapping wizard revealed both saved tunnel selectors
(`ma`, `eta-cef-amx-data`) fixed to `ens8`. DOM inspection verified that the
actual selector inputs were disabled for the deployed session. The wizard
was canceled without submitting another deployment; disabled controls were
not bypassed.

The user then explicitly authorized undeploying **only ma** to unlock its
mapping, preserving its definition, all NICs, SSL aliases and `mas-amx`.
**Actions > Undeploy** initially reported that undeployment had started,
but subsequent API and UI checks showed:

```text
ma: deployed=true, deployStatus=undeploymentFailure
Failed to delete 'Link' due to Failure:
Appenv internal object/redis error.
```

The actual old `tep19`-`tep23` bindings remained on `ens4` / `10.0.3.154`,
all down. At `09:46:21 UTC`, both Docker agents still received Connection
refused on `10.0.3.137:11443`. `mas-amx` remained deployed with
`deploymentSuccess`, and `ma`'s map/application/tunnel/link IDs and session
definition remained intact.

**ens5 remapping/redeployment could not be completed through this workflow
because undeployment failed.** No session deletion, Redis flush, semaphore
removal, debug-only configuration clear, memory tuning or further reboot
was attempted. Recovery requires identifying and repairing the AppEnv
internal-object/Redis failure using a supported vendor procedure or
appropriate fixed build, then remapping and proving actual transport.
The manual reboot did not by itself satisfy the verification gate.

## Verified undeployment followed by FM redeployment failure

After the user reported successful undeployment, a fresh session API GET
confirmed `ma.deployed == false` and `deployStatus == "notDeployed"`.
The node table was empty. However, appliance `nfv show teps` still returned
the old `tep19`-`tep23` entries on `ens4` / `10.0.3.154`, all down.
Thus FM's cleared deployment did not prove removal of appliance-side state.

The user-side changes also left `mas-amx` displayed as Not Deployed. This
investigation did not undeploy or redeploy `mas-amx`.

Read-only verification reconfirmed saved `ca` and `ssl-key` aliases.
**ma > Actions > Deploy** did not open a mapping wizard: it immediately
started a deployment using FM's retained bindings. The operation was
allowed to finish before any further mutation. It ended in **Failure |
Unhealthy**. The node failure tooltip reported:

```text
Cannot invoke "jakarta.ws.rs.core.Response.readEntity(java.lang.Class)"
because "response" is null
```

The subsequent **Interface Mapping** wizard still retained `ens8` for both
existing tunnel selectors, with the selectors disabled even after the
failed deployment. It was canceled without another deployment or bypassing
disabled inputs. **No effective ens5 remap is claimed.**

At `09:50:48 UTC`, both Docker agents still received Connection refused
on `10.0.3.137:11443`. At `09:51:28 UTC`, read-only process inspection
found `processmgr` and `ifacemgr` but no matching `gs_apps`, `dpdk` or
`primary_proc` process. All 2500 reserved hugepages were free; the latest
panic in the bounded log sample remained `09:29:45 UTC`. This is not
evidence of current hugepage exhaustion or a new panic during this
deployment.

The next required recovery is the failed FM-to-node deployment response
and retained interface-binding/appliance state, using a supported
procedure. No further undeployment, forced configuration deletion, Redis
flush, memory tuning, reboot or changes to `mas-amx` were performed.

## Docker-agent RPC 257 recovery and dedicated NIC preparation

The user approved configuring `ens7` on both Docker agents and briefly
stopping only their existing 50 demo containers for an activation-before-start
test. Docker itself, images, bridges, and container identities were retained.

Both agents were running UCT-V `6.15.00` on kernel `5.15.0-119-generic`.
They had a matching userspace `uctvd` protection fault at `09:47:44 UTC`.
The observed instruction offset `0x285f17` resolves to
`uprobe_dpath_fn(void*)`, `s_uprobe_mgr.cpp:1440`; disassembly shows a
dereference of `pid_record_ptr` at offset `0x20`. This differs from the
earlier `update_src_mac_gateway_info` fault. It identifies the failing
vendor code path, not the underlying pointer-lifetime/synchronization defect.
Additional matching faults preceded the maintenance test at `10:05:48 UTC`
and `10:10:48 UTC` respectively.

The actual running-process limits were already `524288/524288`. Current
descriptor counts were 24 during inspection, not measured at the instant
of the fault. No new FD-limit override or unsupported binary patch was made.

### Persisted additional-interface configuration

| Agent management IP | Additional NIC | MAC | Verified DHCP IPv4 |
| --- | --- | --- | --- |
| `10.0.1.87` | `ens7` | `fa:16:3e:a1:f5:aa` | `192.168.89.210/24` |
| `10.0.1.254` | `ens7` | `fa:16:3e:49:1f:84` | `192.168.89.102/24` |

The addresses were matched to the exact Neutron ports and guest MACs.
Both NICs now have a root-owned, mode-0600 Netplan configuration at
`/etc/netplan/60-eta-uctv-ens7.yaml`. DHCP on `ens7` does not replace
management default routes or DNS. The redundant same-subnet `ens8` NICs
remain untouched and down.

Bringing up this separate connected subnet initially changed the return
route to the jump host, interrupting management SSH. Access was recovered
through the verified new NIC addresses with the existing agent host-key
aliases. Source-policy routing then restored the management path:

- Table 101 and priority 101: each agent's `10.0.1.x` source uses `ens3`
  and gateway `10.0.1.1`.
- Table 102 and priority 102: each agent's new `192.168.89.x` source uses
  `ens7` and gateway `192.168.89.1`.

Both policies are persisted in the Netplan file. Fresh SSH to the original
management IPs, source-specific route lookups, and exact configuration-file
comparisons passed. The main default route remained on `ens3`.

The original `/etc/uctv/uctv.conf` interface permissions were preserved and
`ens7 mirror-dst` was added. Supported `uctvl iface-reg ens7 1` registered it
with destination-only permissions. Before-change UCT-V and Netplan backups
were retained on each agent. This makes `ens7` available for future supported
FM tunnel selection; **it does not change the existing `smirror4` binding**.

### Verified activation-before-container-start workaround

Only `traffic_gen_1`-`traffic_gen_50` on `10.0.1.87` and
`victim_gen_1`-`victim_gen_50` on `10.0.1.254` were stopped. With zero
running containers, this existing-mirror command succeeded on both:

```bash
sudo -A uctvl precryption-enable smirror4 -i none -e none -a none
```

After a 30-second activation gate, each original pool was restored through
1, 5, 10, 25 and 50-container stages. Bounded certificate-validated HTTPS
requests passed from the containers. The test included a 60-second
observation at 50 containers and a further request from every container.
Before/after container IDs matched exactly.

The final read-only verification at `10:38:01 UTC` showed:

| Check | `10.0.1.87` | `10.0.1.254` |
| --- | --- | --- |
| Running demo containers | 50 | 50 |
| Precryption | enabled | enabled |
| MainPID, unchanged since activation test began | 308796 | 275400 |
| NRestarts, unchanged during the test | 2 | 2 |
| Uprobe captured packets | 883 | 864 |
| Uprobe captured bytes | 96243 | 96075 |
| Captured dropped/errored packets | 0 / 0 | 0 / 0 |
| Tunneled bytes | 0 | 0 |

No matching kernel fault was reported in the bounded post-`10:16 UTC`
journal query. This verifies the tested startup order, **not a permanent
fix or safe reactivation while 50 containers are already running**.
Before a Precryption disable/re-enable or redeployment, arrange a
maintenance window, stop only the approved demo pool, enable Precryption
first, verify it, and then restore the pool gradually. Do not remove Docker
or silently omit container-library capture. A vendor-supported fix is
still required for the faulting activation path.

The existing mirrors still use `ens3` and `10.0.3.154:11443`.
Source-bound probes from both new NICs to `10.0.3.137:11443` still returned
Connection refused at `10:36 UTC`. No FM mirror remap, VSeries redeployment,
traffic-controller restart or fresh downstream ingestion is claimed.
The VSeries listener and `mas-amx` readiness remain separate gates.

## VSeries failure investigation: VM-41577 is a hypothesis

The following internal issues describe potentially related failures; matching
symptoms or error codes do not establish that they caused this node's failure:

- **[VM-41577](https://gigamon.atlassian.net/browse/VM-41577)** (Jira,
  **In Progress**, fix **[MR !385](https://gitlab.com/gigamon1/scm/nfv/-/merge_requests/385)
  not yet merged**, still awaiting review as of 2026-12-20 05:00 UTC).
  Root cause per Gigamon engineering: the `gs_apps` `procTerm` handler
  (`appmgr.cpp:2509-2517`) unconditionally posts the flush-links semaphore
  and sets `flushlinks_err=VSERIES_APPENV_INTERNAL_ERROR` (`0x203`) after
  any abnormal `gs_apps` exit, even with no flush pending. The next link/appinst
  delete's `sem_wait` (`appmgr.cpp:1249`) can return immediately with that
  stale error and bail at `appmgr.cpp:1252`, skipping
  `rmgr_mem_free_app_delete`. The issue does not establish the cause of the
  original crash in this lab.
- **[VM-41474](https://gigamon.atlassian.net/browse/VM-41474)** (Closed,
  duplicate of VM-41480) — matching symptom: `gs_apps` segfaults in a DPDK
  worker and does not recover to a running state.
- **[VM-42140](https://gigamon.atlassian.net/browse/VM-42140)** /
  **[VM-42189](https://gigamon.atlassian.net/browse/VM-42189)** describe
  related null-response exceptions. The exception alone does not establish
  why a particular FM-to-node request failed.

### Live verification on `10.0.1.61` (read-only, before any further action)

Before the reboot in this session: `ps -ef` showed **zero** `gs_apps`/
`primary_proc`/`dpdk` processes, nothing listening on 8889/11443, and all
2500 hugepages free — `gs_apps` was simply not running.

With the user's explicit authorization, a **second Horizon soft reboot**
of the `vseries` instance (`fae611dc-94cf-4353-b85b-e09587bb787b`) was
performed to test whether a clean restart would let `gs_apps` respawn.

After reboot (~6 minutes uptime):
- `nfv show node` reported `state: Running` for `gs_apps`; a shell process
  check did not show a matching process. The apparent discrepancy requires
  further verification.
- `nfv show appenvs` showed `appEnvStartTime` and `appEnvStopTime` one
  second apart. This alone does not establish the state of a live process.
- `/var/log/messages` at `11:07:27.618`, seconds after this boot's `cfgmgr`
  came up, showed:
  ```text
  cfgmgr[3189]: [ConfigManager.ERR]: process_link_del(), connmgr.cc:7304: Error code 0x50020203 returned
  ```
  The code is consistent with the error discussed in VM-41577, but does not
  prove a stale semaphore, persisted corrupt state, or why startup failed.
- Both Docker agents still received **Connection refused** on `10.0.3.154:11443`
  and `10.0.3.137:11443` after the reboot.

The cause and whether this node is affected by VM-41577 remain unverified.
Escalate with the relevant logs and build provenance; no unsupported
Redis or semaphore edit was attempted. A fresh node is not a proven fix.

## Removal-then-revert experiment on `mas`/`eta-ami`: 2026-12-20

As a diagnostic experiment, `mas` (map) and `eta-ami` (Application Metadata
app) were removed from `ma` and redeployed, to test whether their specific
stale `appInst6`/`appInst7` records were the deploy blocker. The session
remained `Deploying | Unhealthy`; logs reported `EndPoint tep19 is not
created`, and `tep24`-`tep26` appeared down with `key=0`/`sport=0`.
These observations do not establish the cause or whether those objects
are malformed.

Both elements were then recreated and reconnected to match the original
topology (`mas → ma` tunnel, `mas → eta-ami → eta-cef-amx-data` tunnel):

- `mas`: 1 ruleset, Rule 1 action Pass. **Deviation from the original:**
  the FM map-rule editor requires a non-empty condition type on any rule
  that has had its condition row expanded; leaving it blank sends a literal
  `"empty"` type string that the backend rejects with `Could not resolve
  type id 'empty' as a subtype of VmmMapRuleElement`. Condition 1 was set
  to **IP Version v4** as the closest available broad match. If the
  original rule truly had no match condition, this recreation is narrower
  (IPv4 only) than the original.
- `eta-ami`: Application Metadata, 1 exporter `eta-cef-to-amx`, format CEF.
  Original detailed settings were not fully captured; equivalence is unknown.
- All three edges (`mas→ma`, `mas→eta-ami`, `eta-ami→eta-cef-amx-data`)
  recreated via canvas drag between exact DOM handle coordinates and
  confirmed by their accessible "Edge from X to Y" labels.

`ma` was redeployed after recreation and was last observed as
`Deploying | Unhealthy`. This was not an exact rollback: element IDs changed,
the original map rule and detailed application settings are unknown, and the
IPv4 condition can exclude traffic. Compare with a reliable backup or audit
record before treating the session as restored or redeploying.

## New 6.16 node registration: 2026-12-20

The new node reports management interface `ens3` at `192.168.89.136` and a
web certificate containing that address. Its registration request reaches
FM 6.16, but FM logs show no address in the payload and fall back to
`10.115.202.207` from the request. FM's callback to that address on ports
443 and 8889 is refused. FM can reach `192.168.89.136:443` directly.
The source-address translation or proxy responsible for the mismatch has
not been identified. No routing, network or registration changes were made.
This registration failure does not establish a cause for Docker agent crashes.

## Verification gate

`bash fix_fm_and_network.sh` collects read-only workload/port/rule evidence;
it does not certify firewall policy or tunnel success. Repository mocked tests
cover read-only command selection and explicit inspection failures only.
Acceptance remains pending until an operator verifies:

1. The actual VSeries data port's effective ingress allows TCP/11443 only from
   intended sources, with permitted agent egress and valid return routing.
2. The real TLS datapath endpoint initializes; authorized agent TCP succeeds
   and the vendor-reported TEP44 state transitions to up.
3. Under the observed overlay workload, UCT-V's FD/link counts remain bounded
   with no EMFILE or SIGSEGV, using effective process limits and vendor tests.
