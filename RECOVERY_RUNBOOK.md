# ETA-Hunter lab recovery runbook

## Replacement-instance notice

The Docker and victim instances described below were deleted and recreated.
Current Docker IP: `10.0.1.87` (UUID `6e71f711-a9b9-4bda-9fb2-c12c23a21153`);
current victim IP: `10.0.1.254` (UUID `2164508e-41f4-41f9-9863-a8468c496b3b`).
The older addresses and inventory below are historical recovery evidence.
Use the updated guarded scripts and current migration section in `README.md`,
not the old address-specific commands. The jump host remains unchanged.

### 2026-12-23 persona demo

- Saved the allowlisted AMI/AMX inventory in
  [ETA_DEMO_CONFIG_REDACTED_20261223.json](ETA_DEMO_CONFIG_REDACTED_20261223.json).
  It omits credentials and is not a restorable backup; FM session configuration
  was not exported.
- With user approval, the existing persona demo started 30 workers per VM,
  bounded to ten minutes, with listeners bounded to 25 minutes. Its HTTPS
  scripts disable certificate verification and are for this isolated lab only.
- Both listeners logged successful requests and synthetic uploads. At the
  first post-launch check, 210 matching `10.0.1.87 -> 10.0.1.254:18080`
  records had reached SQLite; applications included `https` and
  `Classification-unknown`. The authenticated dashboard included the source,
  while deterministic chat abstained for insufficient data. Reverse-direction
  delivery to SQLite was not established.
- AMX uploads increased with zero authentication errors; two cumulative
  server-unreachable errors predated this launch. Both UCT-V agents remained
  active with unchanged restart counts.

### 2026-12-23 AMX and model retest

- FM showed `mas-amx` deployed and healthy. The current AMX instance,
  `appInst10`, reported 85 successful uploads and zero authentication errors.
  The FM header was reported as one non-mask value marked secure; this does not
  by itself establish the value or future synchronization behavior.
- Six source-restricted synthetic HTTPS GETs returned HTTP 204 with certificate
  verification enabled. Ten matching live records overlapping the test window
  reached SQLite, and authenticated inventory included `10.0.1.87`. Their
  application classification was `Classification-unknown`.
- Authenticated chat with the local Llama model returned an assessment and
  saved a report. Python's decision was `ABSTAIN_INSUFFICIENT_DATA` for all
  ten flows; the model did not establish a threat or confirm encryption.
  Both UCT-V agents remained active with unchanged restart counts. The
  temporary listener and certificate were removed.
- One earlier collector token was exposed in chat. The user reported it was
  rotated; rotation was not independently verified. Confirm rotation through
  the authorized secret-management process, and recheck authentication after
  any later FM synchronization or redeployment.

### 2026-12-22 AMX recovery and FM validation

- The running V Series exports UDP traffic from `10.0.1.79` to AMX at
  `10.0.3.179:514`; AMX ingestor counters show successful CEF decoding.
  The AMX collector endpoint is `https://192.168.89.148:8443/amx`.
- With user approval, the existing collector token was applied to the native
  AMX exporter without exposing it. Afterward, AMX reported 75 successful
  uploads and no upload errors; the collector reported HTTP 200 and local
  SQLite had fresh records. A subsequent `mas-amx` deployment replaced
  `appInst1` with `appInst2` and restored HTTP 401 failures: the new instance
  had zero successful uploads and 13 authentication errors. The native
  update is therefore not persistent across redeployment. With further user
  approval the temporary repair was reapplied to `appInst2`; it then reported
  14 successful uploads and zero errors. FM health recovery was not verified.
- Six source-restricted synthetic HTTPS GETs from the existing Docker
  containers returned HTTP 204 with certificate verification enabled. Ten
  matching `10.0.1.87 -> 10.0.1.254:443` live records reached SQLite, and
  authenticated inventory included `10.0.1.87`. The records were classified
  `Classification-unknown`; deterministic chat returned
  `ABSTAIN_INSUFFICIENT_DATA`. No LLM assessment was requested for that
  abstaining window. Both UCT-V agents remained active with unchanged restart
  counts; the temporary listener and its certificate were cleaned up.
- A later test, without changing FM or AMX configuration, sent six GETs and
  two small synthetic POSTs over verified TLS; all returned HTTP 204. Twelve
  matching live records reached SQLite, authenticated inventory included the
  source host, and deterministic chat again abstained on insufficient data.
  AMX reported 136 successful uploads and no errors. Both agents remained
  active with unchanged restart counts, and the temporary listener and
  certificate were removed.
- FM rejected a `PATCH` to `mas-amx` with the UCT-V connection-type error.
  The installed `MonitoringSessionValidator` rejects non-null UCT-V fields
  for non-agent connections, including `false`. The session GET response
  contains six non-null UCT-V-related fields, and the installed model's
  setters accept primitive booleans. Whether the PATCH contains those fields
  or FM adds them during processing remains unverified. Do not clear settings
  blindly or deploy a masked/empty collector header.
- V Series tunnel counters also reported cumulative receive drops. Their
  cause and effect on the current traffic have not been established.

### 2026-12-21 V Series replacement test

- The replacement V Series node is build 614932, management `10.0.3.77`,
  data `10.0.1.79`. Session `ma` was redeployed with the connected
  `eta-cef-to-amx-unified` exporter, preserving flow timestamps, application
  name, and SSL protocol-version/server-name selections. Both UCT-V services
  remained running with unchanged restart counts during the test.
- Fourteen bounded synthetic HTTPS requests succeeded. Docker NAT caused AMI to
  observe source `10.0.1.87`, not container IPs. Some records contained
  `https` and the synthetic TLS server name; many were classification-unknown.
  The processor source CIDR excluded the NAT host during that test, so those
  HTTPS records were not ingested into the live dashboard. The guarded local
  launcher now opts in to that exact host-to-victim route; test it again after
  fixing authentication. Other fresh DNS records
  did reach SQLite; that is not proof of end-to-end HTTPS analysis.
- AMX authentication remains unresolved: a native credential update temporarily
  enabled uploads, but the FM-managed configuration reverted to HTTP 401.
  A temporary redacted receiver diagnostic observed AMX sending the literal
  masked value `****`, including after a subsequent FM deployment. The receiver
  code was restored and its service verified active. It is not yet known
  whether FM stored the mask or substituted it during deployment/synchronization.
  Do not disable authentication or treat a masked header as its secret value.
  Resolve the stored FM header and verify it survives deployment before relying
  on the collector. No live HTTPS LLM assessment was verified.

Inventory captured on 2026-12-14. This is a reconstruction from the deployed
configuration, project files, and session notes, **not a verbatim transcript of
every historical prompt**. Settings marked unverified must be checked before
deployment. A prompt alone cannot recover deleted images, secrets, IP addresses,
licenses, databases, or configurations that were never backed up.

## Important safeguards

- Restore into an isolated environment first. Never run cloned VMs on the same
  networks with the same IPs, host keys, registrations, or appliance identities
  as the originals. Check Gigamon licensing and supported restore procedures.
- The private OpenStack snapshots can contain credentials, CA private keys,
  configuration, and network metadata. Restrict image access and retention.
  Running-VM snapshots are not guaranteed application-consistent. They are not a
  substitute for tested FM backups, SQLite online backups, external volumes,
  OpenStack networking, or an independent off-cloud backup.
- Do not delete spool sessions manually, alter firewall rules, disable OpenStack
  port security, or test against the shared SSH jump host. The authorized test
  destination is `10.0.1.254` only. Docker may manage its normal NAT rules.
- AMX byte counters are provisionally treated as interval deltas and offset-free
  timestamps as UTC. Both assumptions remain unverified. Missing durations and
  timing samples must not be invented. Model explanations can contradict facts;
  investigate independently. Never send raw payloads to the LLM.

## Pasteable recovery prompt

```text
Act as a senior Gigamon/OpenStack and Python engineer. Recover the ETA-Hunter lab
using RECOVERY_RUNBOOK.md and the private eta-recovery-20261214-* OpenStack
snapshots where available. First inspect the existing project, FM, images,
volumes, network ports, security groups, quotas, IP allocations, licenses,
credentials and backups. Report what is missing or uncertain; ask before any
disruptive action, quota increase, network change or data deletion. Do not copy
secrets into chat or public files. Do not deploy restored instances on the same
network with duplicate IPs or appliance identities.

Recover the path UCT-V on ubuntu-docker -> AMI V Series -> CEF/UDP -> separate
AMX V Series -> authenticated HTTPS collector -> SSH-polled Python processor ->
local SQLite, FastAPI dashboard and Ollama. Recreate or restore the `ma` and
`mas-amx` sessions according to the runbook. Preserve the existing shared source
and disabled VXLAN branch; deploy only after checking impact. Configure only
the Docker bridge as UCT-V mirror source; retain the physical interface as mirror
destination. Keep Docker NAT and OpenStack port security; do not manually edit
iptables. Do not use the SSH jump host as a test destination.

Verify FM deployment and interface mappings, TLS and authentication, the
collector spool, processor, API and dashboard. First use two bounded test
containers targeting only ubuntu-victim, then scale only with my approval.
Verify both raw spool and normalized database by exact container IP and
destination. Do not declare success solely from FM health. Preserve unavailable
math inputs as unavailable, never send raw payloads to the model, and verify
model claims against Python facts. Report limitations and test results.
```

## Inventory

| Role | OpenStack instance | IPs and notes | Flavor |
|---|---|---|---|
| FM | `fm-uday-do-not delete` | management `10.0.1.236`, public `10.115.202.209`, FM 6.15.00 | `FM-Flavor1` |
| UCT-V controller | `cntlr-uday-do-not delete` | `10.0.1.213`, public `10.115.202.205` | `m1.small` |
| AMI V Series | `vseries-uday-do-not delete` | management `10.0.1.211`; data `10.0.3.8` on `ens4` | `Vseries2-4x8-flavor` |
| AMX V Series | `vseries-amx-uday-do-not delete` | management `10.0.1.118`; public `10.115.202.210`; data `10.0.3.179` on `ens8`; tool `192.168.89.199` on `ens9` | `m1.xlarge` |
| HTTPS collector | `tool-collector-uday-do-not delete` | management `10.0.1.175`; tool `192.168.89.148` | `m1.small` |
| Docker/UCT-V | `ubuntu-docker-uday-do-not delete` | `10.0.1.87` | `m1.medium` |
| Test victim | `ubuntu-victim-uday-do-not delete` | `10.0.1.254` | `m1.medium` |
| SSH jump / shared monitored source | `agent-uday-do-not delete` | `10.0.1.186`, public `10.115.202.208`; **never target with load** | `m1.small` |
| Optional raw tool | `ubuntu-tool-uday-do-not delete` | `10.0.1.105`; VXLAN receiver not verified | `m1.medium` |

OpenStack dashboard: `http://10.115.202.30/dashboard/`, project `admin`,
project ID `b6200cd1c31846f2aaae4271fcacb1c5`; keypair name
`openstack-230`. Existing networks include `rreddy-mgmt` (`10.0.1.0/24`),
`rreddy-mgmt-dualstack1` (`10.0.3.0/24`), and `mgmt` (`192.168.89.0/24`).
Do not assume addresses or ports remain available after deletion.
The public allocation pool was previously exhausted; do not extend it without
an approved address range and network-owner approval.

On 2026-12-14, the project Volumes page did not show any of the nine instance
IDs in its visible attachments, but also reported errors retrieving attachment
information. Attachments are therefore **unverified**. Recheck Cinder volumes
and other storage; do not assume all application data is in the instance images.

Private snapshot images use names `eta-recovery-20261214-<role>`. Check their
actual **Active** status and image IDs in OpenStack Images before relying on
them; a success message merely confirms submission. Snapshot status at the end
of this operation must be maintained in the handoff and checked again at restore.
Snapshots were created while VMs were running and were not restore-tested.

### Snapshot manifest

Last checked 2026-12-14; all nine images below were Active, Private and QCOW2.
Private visibility is not the same as a tested restore or an independent backup.

| Snapshot name | Image ID | Size |
|---|---|---|
| `eta-recovery-20261214-fm` | `984145f0-b178-4d28-ae1f-ea50219277ae` | 12.53 GB |
| `eta-recovery-20261214-cntlr` | `a482a8cb-64e0-4bc1-8c55-e4a67440077d` | 6.23 GB |
| `eta-recovery-20261214-agent` | `a56f54a1-59ce-4cd9-a4e2-83f2f225014a` | 2.13 GB |
| `eta-recovery-20261214-vseries` | `9c006ccc-3b50-4383-b783-1b317b735b06` | 5.86 GB |
| `eta-recovery-20261214-vseries-amx` | `97633c8b-345d-4d3c-9e86-807dfbc21d44` | 5.90 GB |
| `eta-recovery-20261214-tool-collector` | `bcce629f-5125-46a9-97ba-8db3e118c38e` | 1.44 GB |
| `eta-recovery-20261214-ubuntu-docker` | `dd1c2f8f-8ca2-44db-b684-6de22b2ba902` | 2.60 GB |
| `eta-recovery-20261214-ubuntu-tool` | `e149add9-d3e2-4715-8292-d74acf51bc98` | 1.70 GB |
| `eta-recovery-20261214-ubuntu-victim` | `f36733da-da5b-46f6-bf1d-6ac251bac6bb` | 1.59 GB |

A copy of this runbook was placed at
`/home/ubuntu/eta-recovery/RECOVERY_RUNBOOK.md` on the victim before its
snapshot, with matching SHA-256 and restricted permissions. The snapshot copy
predates the victim snapshot and therefore has an incomplete manifest; its
presence in the image has not been verified by restoring it.

## FM configuration

The following describes the 6.15 lab configuration. Verify exact settings in a
native FM backup and the UI; a VM image alone does not establish a supported or
consistent FM restore.

On 2026-12-14, FM **Settings > System > Backup/Restore > GigaVUE-FM >
Backup** required an archive server and a restore password; the archive server
selector had no options. No native backup was created. Configure an approved
archive server and securely retain the restore password before relying on this
backup method; verify the resulting backup and test restoration.

### `ma`: source / AMI

- Monitoring domain `md`, connection `con`. `ma` was Success / Healthy with
  `10.0.1.87` and the shared `10.0.1.186` selected. The AMI V Series is
  `10.0.1.211`.
- Mirroring enabled, secure tunnel disabled. Four bidirectional **pass**
  prefilter rules, priority order:

  | Priority | Name | Match |
  |---|---|---|
  | 1 | `eta-subnet-source` | IPv4 source equals `172.20.0.0/22` |
  | 2 | `eta-subnet-dst` | IPv4 destination equals `172.20.0.0/22` |
  | 3 | `eta-victim-src` | IPv4 source equals `10.0.1.254/32` |
  | 4 | `eta-victim-dst` | IPv4 destination equals `10.0.1.254/32` |

  The rules express OR; unmatched mirrored traffic is implicitly dropped.
  This is a shared session and the policy affects **both** selected sources.
  Validate the impact and enforcement before redeployment.
- Traffic processing graph: map `mas` -> application `eta-ami` -> UDP tunnel
  `eta-cef-amx-data` -> AMX data `10.0.3.179:514`; tunnel MTU 1450. Map
  `mas` also connects to the existing VXLAN tunnel `ma`, which was saved
  disabled. Do not enable that branch unless its receiver is configured.
- `eta-ami`: bidirectional; Multi Collect disabled; 50K flows; idle timeout
  300 seconds. Exporter `eta-cef-to-amx`: CEF, Unified, active timeout
  10 seconds, inactive timeout 15 seconds, application name included.
  IPv4, IPv6, Transport, Counter, Timestamp and Flow metadata were selected,
  including 64-bit byte and packet counters. SSL attributes selected were
  `protocol-version` and parsed `server-name`; no HTTP headers or raw content.
- The prior unused `eta-ami-to-amx` tunnel pointed at the AMX management IP;
  do not substitute it for `eta-cef-amx-data`. Confirm all map match rules,
  tunnel source ports and interface bindings in FM before recreating them;
  they are not fully captured here.

### `mas-amx`: CEF to JSON

- Dedicated Customer Orchestrated domain `eta-amx-md`, connection
  `eta-amx-con`, session `mas-amx`; node `10.0.1.118`.
- Graph `amx-cef-in` -> `eta-amx` -> `amx-json-out`. AMI ingestor UDP 514;
  map ingress to data interface `ens8` and egress to tool interface `ens9`.
  This dedicated AMX session does not include packet maps or other applications.
- HTTPS exporter endpoint `https://192.168.89.148:8443/amx`; source
  `192.168.89.199`; `X-ETA-Token` header set from the protected collector
  token, 30-second interval, gzip enabled, maximum entries 5000. Configure
  TLS trust with the collector's public lab CA. Do not put the token in prompts.
- The AMX profiles `eta-amx-data` and `eta-amx-tool` use static addresses above
  with no default route. Appliance source-policy routing matters; test the
  actual exporter with its source IP rather than assuming the default route.

## Docker host

The single host UCT-V monitors the bridge. The 100 Alpine containers are traffic
sources, **not** 100 UCT-V agents. Current network `eta-traffic` uses
`172.20.0.0/22`, gateway `172.20.0.1`, bridge `br-eta-traffic`, with Docker
NAT retained. `/etc/uctv/uctv.conf` currently contains:

```text
ens3 mirror-dst
br-eta-traffic mirror-src-ingress mirror-src-egress
```

The original is `/etc/uctv/uctv.conf.eta-original`. Linux forwarding was enabled.
Check the bridge name, available subnet, FM policy and `tc` ingress/egress
filters before starting tests. The observed containers `traffic_gen_1` through
`traffic_gen_100` use `alpine:latest`, `--memory 32m`, `--cpus .1`,
`--pids-limit 16`, and restart policy `unless-stopped`. They run an idle sleep
loop; they do not continuously generate traffic. Their image tag is mutable,
so preserve the actual image or digest for reproducibility. A VM snapshot
does not guarantee container IPs or controller identity after a fresh restore.

## Collector and Mac application

- Collector runs Ubuntu 18.04 / Python 3.6. Systemd unit
  `/etc/systemd/system/eta-amx-receiver.service` runs the unprivileged receiver
  from `/opt/eta-amx/amx_receiver.py`. The local reference unit is
  `deploy/eta-amx-receiver.service`; spool CLI is `deploy/amx_spool_cli.py`.
- The collector's `/etc/netplan/60-eta-tool.yaml` matches its existing port MAC
  and assigns `192.168.89.148/24`; new ports may have different MACs. Validate
  and update the netplan match when restoring. The receiver listens on
  `192.168.89.148:8443`, accepts peer `192.168.89.199`, and uses protected files
  under `/etc/eta-hunter/tls/`. The public collector certificate expires
  **2027-03-13**. Rotate or reissue credentials and install trusted public CA
  material using an approved secret-management process.
- The spool is `/var/lib/eta-amx/spool.sqlite`: max 50,000 sessions or 128 MiB
  of serialized bodies, evicting oldest sessions even if unprocessed. Deletion
  is logical, not secure erasure. The 15-minute idle threshold removes sessions
  from the active set, not immediately from the spool. Monitor eviction counters.
- The project and live normalized database are on the Mac at
  `/Users/uvolipi/Documents/ETA` and `data/eta.sqlite3`; they are **not included**
  in OpenStack VM snapshots. Back up the code, configuration, pinned host keys,
  and a consistent SQLite online backup separately to restricted, independent
  storage. Do not use an ordinary live file copy as an assured SQLite backup.
  Back up necessary private credentials separately in an approved secrets vault,
  not in this runbook. OpenStack keypairs contain only public keys.
- Collector SSH uses `ubuntu`, a pinned host key and the user's private key via
  jump `ubuntu@10.115.202.208`. After recreation independently verify host keys;
  do not disable SSH verification. The local model is `llama3.1:latest`, served
  by Ollama on `127.0.0.1:11434`; model weights are not in VM snapshots.
- See `README.md` for dependency setup and the processor command. Start exactly
  one processor and the authenticated API with a newly generated private token.
  For this lab set `ETA_LIVE_SOURCE_CIDR=172.20.0.0/22` and
  `ETA_LIVE_DESTINATION_IP=10.0.1.254` in both processes. The scope filters
  analysis, not collector storage; the collector can still evict at capacity.
  The dashboard uses live source selection and a one-hour window.

## Recovery verification

1. Verify private image status, quotas, network/port and external-volume
   dependencies, and restore into isolation. Confirm backups and licenses.
2. Verify FM native restore and both monitoring sessions; inspect maps, source
   selections, four prefilters, bindings, TLS, and the disabled VXLAN branch.
3. Check source-bound connectivity: AMI to `10.0.3.179:514/UDP`; AMX tool source
   `192.168.89.199` to collector `192.168.89.148:8443` with trusted TLS and
   authentication. Check collector and processor health without exposing tokens.
4. With explicit authorization, use two resource-limited test containers and a
   temporary, access-restricted victim endpoint. Confirm endpoint success, exact
   pre-NAT IPs in the raw spool, then normalized records and dashboard inventory.
   The test endpoint used on 2026-12-14 was temporary and has been stopped.
5. Check numerical flags and unavailable inputs, and review LLM output against
   computed facts; a correct anomaly list does not guarantee truthful reasoning.
   The 2026-12-14 test showed all 100 container source IPs in normalized victim
   flows, but this is not a restore test or proof of a mature 30-day baseline.
6. Only after a successful isolated restore test, arrange controlled cutover,
   network identity/IP changes, key rotation, backups, and monitoring.

Source references: [AMI documentation](https://docs.gigamon.com/doclib614/Content/GV-Cloud-V-Series-Applications/App_Metadata_Intelligence.html),
[AMX configuration](https://docs.gigamon.com/doclib614/Content/GV-Cloud-V-Series-Applications/AMX_Configuration.html),
[Docker support for scale testing](https://gigamon.atlassian.net/wiki/spaces/~mhanif/pages/637830139),
and [Setup UCTV Scale Simulator](https://gigamon.atlassian.net/wiki/spaces/SE/pages/1309638805).
