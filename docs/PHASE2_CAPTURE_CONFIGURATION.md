# Phase 2 — Capture configuration and delivery checks

**Status:** Partial; the available host-side checks are complete. FM, OpenStack, AMI template attachment, and AMX exporter-side evidence remain unverified because the required authenticated interfaces/credentials were unavailable. Phase 3 has not started.

**Branch:** `eta-hunt-fixes`.

**Observed:** 2026-12-26 UTC. All live observations below were read-only.

**MEASURED:** A subsequent, more detailed read-only inspection is documented in [docs/PHASE2_READ_ONLY_PROOF.md](PHASE2_READ_ONLY_PROOF.md), including actual running mirror source/destination lists, idle container evidence, simultaneous captures, missing-field examples and measured counter increases. Its later observations supersede any unavailable host-counter statements below; FM/vendor access remains blocked.

## Safety and method

- **MEASURED:** Work remained on `eta-hunt-fixes`; no source files or infrastructure configuration were changed. No FM deploy/save, OpenStack write, VM/Docker/service change, capture, or traffic generation was performed.
- **MEASURED:** UCT-V host queries used SSH with strict host-key checking and the repository's pinned workload host keys. Collector queries used strict host-key checking and its pinned collector key. The collector database was opened with SQLite `mode=ro`; the AMX spool was not marked or modified.
- **MEASURED:** The existing `fix_fm_and_network.sh` diagnostic was reviewed and run. Its host checks are observational. It reported the OpenStack CLI unavailable and therefore could not retrieve port/security-group state; exit status was 1 for that missing prerequisite. The script's proposed OpenStack commands are examples only and were not run.
- **MEASURED:** Local FM credentials (`FM_URL`, `FM_USERNAME`, `FM_PASSWORD`, `FM_CA_FILE`) were not set. FM UI/API and vendor appliance consoles were not accessed.

## UCT-V and host capture state

### Docker/traffic host — 10.0.1.87

- **MEASURED:** `uctv.service` was active/running, result `success`, MainPID 394896, 25 restarts, and `LimitNOFILE` / `LimitNOFILESoft` both 524288.
- **MEASURED:** `/etc/uctv/uctv.conf` currently lists `ens3 mirror-src-ingress mirror-src-egress mirror-dst` and `ens7 mirror-dst`. IPv4 forwarding is enabled (`1`). `ens3` and `br-eta-traffic` were up; bridge address `172.20.0.1/22`, MAC `2a:b4:a6:2a:a7:dc`.
- **MEASURED:** Docker reports `eta-traffic` on `172.20.0.0/22`, gateway `172.20.0.1`, with 50 containers at observation time.
- **MEASURED:** `tc` reported ingress and egress BPF filters on `ens3` (program IDs 5116 and 5117). No `tc` filters were listed on `br-eta-traffic`. `bpftool` was unavailable. The UCT-V journal returned no entries for the preceding hour.
- **MEASURED:** The `ens3` root `fq_codel` qdisc showed 211 dropped packets in its cumulative qdisc counters. This is not a UCT-V mirror-drop count or a capture-loss measurement.
- **MEASURED:** Routes to `10.0.3.8` and `10.0.3.179` used gateway `10.0.1.1`, device `ens3`, source `10.0.1.87`.

### Victim host — 10.0.1.254

- **MEASURED:** `uctv.service` was active/running, result `success`, MainPID 313521, 21 restarts, and `LimitNOFILE` / `LimitNOFILESoft` both 524288.
- **MEASURED:** `/etc/uctv/uctv.conf` currently lists `ens3 mirror-src-ingress mirror-src-egress mirror-dst` and `ens7 mirror-dst`. IPv4 forwarding is enabled (`1`). `ens3` and `br-eta-victim` were up; bridge address `172.21.0.1/22`, MAC `66:09:d2:66:e8:ed`.
- **MEASURED:** `tc` reported BPF ingress/egress filters on `ens3` (program IDs 4752 and 4753) and on `br-eta-victim` (IDs 1660 and 1661). `bpftool` was unavailable. The UCT-V journal returned no entries for the preceding hour.
- **MEASURED:** The `ens3` root `fq_codel` qdisc showed 168 dropped packets in cumulative qdisc counters. This is not a UCT-V mirror-drop count or a capture-loss measurement.
- **MEASURED:** Routes to `10.0.3.8` and `10.0.3.179` used gateway `10.0.1.1`, device `ens3`, source `10.0.1.254`.

### Reconciliation with saved documentation

- **MEASURED:** The current `.87` interface config differs from the saved Docker-host description in [RECOVERY_RUNBOOK.md](../RECOVERY_RUNBOOK.md#L285-L303), which describes `ens3 mirror-dst` and the Docker bridge as the mirror source. Current `.87` reports `ens3` as both mirror source and destination, `ens7` as a destination, and no bridge-level `tc` filters.
- **ASSUMED / NOT ESTABLISHED:** The config text and BPF filter attachment establish configured interface roles and kernel attachments at query time, but they do not establish that expected packets reached UCT-V, were successfully mirrored to the data plane, or were exported onward. `tc`'s displayed filter output had no packet/drop counters; no UCT-V capture/drop metric was obtained.
- **MEASURED:** The 211 and 168 qdisc drops are device qdisc totals with no measured time interval or traffic attribution. They must not be reported as AMX, UCT-V, or mirror losses.

## Collector-side AMX delivery evidence

- **MEASURED:** At `2026-12-26T16:58:34Z`, `eta-amx-receiver.service` was active/running, result `success`, and had zero restarts.
- **MEASURED:** A read-only SQLite query at that time returned cumulative spool counters: `malformed_dropped=38,289`, `evicted_sessions=3,368,339`; current spool size was 50,000 sessions and 58,191 records. These counters are cumulative, not attributable to the last 24 hours or a particular traffic window.
- **MEASURED:** The receiver journal over the preceding 24 hours contained 20,898 HTTP 200 response entries and 20,898 “Handled” batch entries totaling 205,184 records. No rejected-batch or spool-write-failure log entries appeared in that query window.
- **MEASURED:** These are collector receiver-side observations, not AMX-side exporter counters and not proof that every expected flow was exported. The receiver log records status/batch counts but does not correlate those responses to the specific source flows or a controlled capture interval.
- **ASSUMED / NOT ESTABLISHED:** The cumulative malformed and eviction totals may represent loss or pressure at the collector, but the snapshot alone does not identify cause, timeframe, or impact on the analyzed flows.

## FM, AMI profile, network policy, AMX exporter — unavailable evidence

- **MEASURED:** No authenticated OpenStack CLI was installed in the local environment. Port MACs, attached security groups, and rules for the workload/AMI/AMX ports were therefore not checked. The host route outputs above are not OpenStack security-policy or packet-delivery proof.
- **MEASURED:** FM credentials were unavailable in the environment, and the redacted inventory explicitly says session configuration was not exported and FM was not authenticated ([redacted inventory](../ETA_DEMO_CONFIG_REDACTED_20261223.json#L1-L50)). Its AMI `appInst2` / `appProfile1` values and attribute settings are a dated inventory, not proof of current template content, profile assignment, attachment, or deployment state.
- **MEASURED:** No AMI template read-back, application-profile attachment, FM session filter, source selection, graph binding, or current FM deployment state was verified. The local [configure_fm_amx.py](../configure_fm_amx.py) dry-run workflow is not an attachment check; its `--apply` option was not used.
- **MEASURED:** No AMX appliance-side exporter/ingestor HTTP counters, queue/drop counters, or current graph statistics were obtained. Collector-side 200 responses and cumulative spool values cannot substitute for those counters.
- **ASSUMED / NOT ESTABLISHED:** The historical `ma` prefilters and AMI/AMX graph recorded in [RECOVERY_RUNBOOK.md](../RECOVERY_RUNBOOK.md#L237-L282) may not match current FM state. No changes are proposed or authorized by this report.

## Phase 2 conclusion and gate

- **MEASURED:** UCT-V is active on both workload hosts; both currently configure `ens3` as ingress/egress mirror source and destination plus `ens7` as destination. The victim bridge also has ingress/egress BPF attachments; the traffic bridge does not show `tc` filters. The `.87` state differs from the saved runbook description.
- **MEASURED:** Collector receiver accepted batches with HTTP 200 in its last-24-hour journal window; cumulative malformed and eviction counters were 38,289 and 3,368,339, respectively, with no interval attribution. No exporter-side or interface-drop counters were available to explain them.
- **NOT EVALUATED:** FM filter/source selection and AMI profile attachment; OpenStack security groups and port mapping; AMX exporter/ingestor current counters; end-to-end packet-to-record attribution. No capture configuration fix is recommended from this partial evidence.
- **GATE:** Phase 2 is incomplete until an authorized FM/OpenStack/AMX read-only inspection can confirm the missing evidence. No capture or configuration change should be made without a saved current configuration, exact proposed change/effect/rollback, and explicit approval. Phase 3 has not started.
