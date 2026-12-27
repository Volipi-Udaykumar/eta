# Phase 3A — Docker-only ownership preflight: STOPPED

## Decision

- **MEASURED:** No configuration change, UCT-V restart, traffic generation or server/responder startup was performed. Only Docker VM `10.0.1.87` was inspected. The victim mirror, FM, AMX, collector and all limits remain untouched.
- **MEASURED:** Branch is `eta-hunt-fixes`. The VM reported `2026-12-26 18:32:12 UTC` during inspection; the conversation date is December 27. The host clock is reported as observed, not assumed correct.
- **ASSUMED:** Runtime mirror selection is controller-managed, potentially through the FM monitoring session. Exact FM ownership has **not** been proven by an authenticated deployed-session read-back. Under the user's ownership gate, stop rather than assume a file edit/restart will safely replace a controller-created mirror source.
- **MEASURED:** Steps 2–5 were not executed. Field coverage, per-record lateness, during-test drops and the TLS/DNS trace are **BLOCKED / NOT TESTED**, not zero or PASS. There is no applied change to keep or roll back.

## Step 1: file versus running mirror

### Active file and interface permissions

- **MEASURED:** Active config entries are `ens3 mirror-src-ingress mirror-src-egress mirror-dst` and `ens7 mirror-dst`. File metadata: root:root, mode 644, 296 bytes.
- **MEASURED:** `uctvl iface-show ens3` reports destination, ingress-source and egress-source permissions enabled, with mirror17 affiliations in both source directions and as destination. `ens7` has destination permission only and no mirror affiliation.
- **MEASURED:** [deploy/uctv-docker.conf](../deploy/uctv-docker.conf) instead contains `ens3 mirror-dst` and `br-eta-traffic mirror-src-ingress mirror-src-egress`. The files differ.

### Running mirror and controller

- **MEASURED:** Mirror list contains `mirror17`; its source is `ens3`, ingress and egress, with imap/emap `none`. Destination is `ens3`, VXLAN remote `10.0.1.79:4789`, ID 0, MTU 1400, interface `vt0-ens3`, IPSec disabled, sampling none.
- **MEASURED:** `uctvl uctv-ctrl-stats` reports agent `10.0.1.87`, controller `10.0.1.213`, timeInterval 300. This interval is reported by the controller-status command; it is not asserted to be a mirror-update interval.
- **MEASURED:** `tc` on ens3 has ingress/egress BPF program IDs 5116/5117. The bridge has no listed tc filters.
- **MEASURED:** Service is active/running, result success, MainPID 394896, NRestarts 25.

### What the vendor startup code actually does

- **MEASURED:** The installed vendor startup script's `register_ifaces_of_conf()` reads the config's interface and permission tokens, builds a permissions bitmask and calls `uctvl iface-reg <interface> <permissions>`. No `mirror-create` or `mirror-src-add` invocation appears in that startup script.
- **MEASURED:** Runtime source assignment is a separate supported operation: vendor help describes `mirror-src-add <mirror> <iface> <-i|-e map> [-e|-i map]`. **It was not executed.**
- **MEASURED:** Sanitized token-only inspection of vendor logs found `mirror-create`, `mirror-src-add`, `mirror17`, `ens3` and `10.0.1.213` markers. No full vendor-log lines, credentials or payloads were printed.
- **ASSUMED:** These facts establish that the file registers eligible interfaces and permissions, while source affiliation is separately configured. They do not establish the identity of the caller of each historical operation or prove that editing the file alone creates the required bridge affiliation.

## Saved state and backup

- **MEASURED:** An exact local config copy and runtime snapshot were saved outside the repository in the system temporary directory `eta-phase3a-preflight.hbWRqFFh`. The copy is named `uctv.conf.before`; the runtime snapshot is `docker-state.txt` and includes mirror list/attributes/counters, tc filters, interface affiliations, file metadata and service status.
- **MEASURED:** SHA-256 of the exact config copy: `e77694a2b879c905e0754d8d5d7bbaeaf6fc3713acce1f75f3f68a4a4792b3bc`.
- **MEASURED:** Snapshot mirror counters: packets 4,214,173; tunnelled packets 4,130,671; Tx errors 233; Rx errors 0; drops 83,269. Drop/packet ratio is approximately **1.976%**, cumulative over an unknown interval, not a during-test drop rate.
- **MEASURED:** No backup was written onto the remote VM because no change was attempted. Temporary local evidence must be retained before relying on it for a future rollback.

## Rollback commands and limits

- **MEASURED:** No rollback is needed now: nothing was applied.
- **ASSUMED / CONDITIONAL:** If a later separately validated local-file change is approved, the following restores the saved config bytes from this Mac over the same pinned SSH path and restarts UCT-V. These commands are documented only, **not executed**. They cannot restore controller/FM runtime state by themselves; a controller-owned change requires its own verified deployment rollback before proceeding.

```zsh
key="$HOME/Documents/keys/openstack-230.pem"
known="$PWD/deploy/docker-demo-current-known-hosts"
backup="/var/folders/0q/pcslhmqs69qdr3m8tbs9hh780000gn/T/eta-phase3a-preflight.hbWRqFFh/uctv.conf.before"
printf -v proxy 'ssh -i %q -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -W %%h:%%p ubuntu@10.115.202.208' "$key"
opts=(-i "$key" -o BatchMode=yes -o IdentitiesOnly=yes
      -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known"
      -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10
      -o "ProxyCommand=$proxy")
ssh "${opts[@]}" ubuntu@10.0.1.87 \
  'sudo -n tee /etc/uctv/uctv.conf >/dev/null && sudo -n chown root:root /etc/uctv/uctv.conf && sudo -n chmod 644 /etc/uctv/uctv.conf && sudo -n systemctl restart uctv.service && systemctl is-active --quiet uctv.service' < "$backup"
ssh "${opts[@]}" ubuntu@10.0.1.87 \
  'sudo -n uctvl mirror-list; sudo -n uctvl mirror-show mirror17; systemctl show uctv.service -p ActiveState -p SubState -p Result; sudo -n docker ps --format "{{.Names}} {{.State}}"'
```

- **ASSUMED:** Mirror names may change after restart. Inspect the resulting list before treating `mirror17` as still valid. Matching the saved file and service health is not enough; running source/destination affiliations must also match the saved snapshot. Do not run these conditional commands as an ownership workaround.

## FM screen and setting: exact current control is unverified

- **MEASURED:** The repository's historical inspection instructions identify **Third Party Orchestration → monitoring session `ma` → Sources**, and **`ma` → Traffic Processing** ([fix_fm_and_network.sh](../fix_fm_and_network.sh#L15-L32)). They do not document a verified current per-interface source-selection widget.
- **ASSUMED:** The setting that needs authoritative read-back is the deployed source-interface selection for Docker VM `10.0.1.87`: bridge `br-eta-traffic`, ingress + egress, with ens3 retained as tunnel destination only. No exact current FM screen/control can honestly be supplied without an authenticated UI/API view; do not substitute the historical Sources screen or a metadata template for verified interface controls.
- **MEASURED:** No FM access or deployment occurred. If an owner can provide a sanitized deployed session source/interface view or authenticated read-only access, ownership and the exact screen/setting can be verified. No token or password should be pasted into the report or chat.

## Test and acceptance status

| Requested check | Result |
|---|---|
| **MEASURED** compare disk config and runtime | Complete; permissions and actual source affiliation both currently allow/use ens3 |
| **MEASURED** establish file-only ownership | **BLOCKED**; separate source assignment and connected controller observed |
| **MEASURED** save before-state | Complete; exact local config plus runtime/service/tc snapshot |
| **MEASURED** bridge mirror source change and health checks | **NOT RUN** |
| **MEASURED** 20 TLS + 20 DNS, CA/tool/responder preflight | **NOT RUN**; stopped at ownership gate before starting the small test |
| **MEASURED** per-field PASS/FAIL and packet → spool → SQLite trace | **BLOCKED / NOT TESTED** for JA3, JA3S, SNI, TLS version, DNS query/reply/TTL and RTT |
| **MEASURED** during-test drops and malformed-record reasons | **NOT RUN** |
| **MEASURED** keep/rollback decision | **No change applied; retain original state** |

**MEASURED:** Stopped at Step 1. No additional operational action is authorized by this report.
