# Phase 2 — Read-only mirror, traffic and metadata proof

## Status and evidence boundaries

- **MEASURED:** Work is on `eta-hunt-fixes`. No FM/VM/Docker/service configuration, traffic generator, trust limit, severity rule, prediction guard, or live metadata was changed. Four passive captures were explicitly requested and ran for 60 seconds each; no packet file was retained. Only decoded header/handshake metadata was saved outside the repository.
- **MEASURED:** This report supplements [Phase 2's initial inspection](PHASE2_CAPTURE_CONFIGURATION.md). Current host observations began at 18:14 UTC on 2026-12-26. Raw collector samples use read-only SQLite transactions. Normalized-store analysis uses the existing Phase 1 SQLite backup, not a live database.
- **MEASURED:** FM credentials and OpenStack CLI were unavailable. Pinned-key SSH to AMX `192.168.89.199` returned `Permission denied (publickey)`; pinned-key SSH to the saved V Series target `10.0.1.61` timed out. No TLS verification or SSH host-key checking was disabled.
- **ASSUMED:** Vendor configuration and counter values not retrieved below remain unknown. Historical inventory/template descriptions are not evidence of a currently deployed session.

## 1. Active config versus actual running mirrors

**MEASURED:** Both VMs' active UCT-V configuration contains these two interface entries: `ens3 mirror-src-ingress mirror-src-egress mirror-dst`; `ens7 mirror-dst`.

| VM | Running mirror | Actual source | Actual destination | Tunnel | Registered interfaces |
|---|---|---|---|---|---|
| **MEASURED** 10.0.1.87 | mirror17 | ens3, ingress + egress, imap/emap none | ens3 | VXLAN, remote 10.0.1.79:4789, ID 0, MTU 1400, vt0-ens3, IPSec disabled | ens3, ens7 |
| **MEASURED** 10.0.1.254 | mirror14 | ens3, ingress + egress, imap/emap none | ens3 | VXLAN, remote 10.0.1.79:4789, ID 0, MTU 1400, vt0-ens3, IPSec disabled | ens3, ens7 |

- **MEASURED:** `uctvl mirror-list`, `mirror-show`, and `iface-list` provided runtime evidence, not merely file contents. `ens3` is both source and tunnel destination on both VMs. `ens7` is registered/configured as a destination but is not the running mirrors' selected destination.
- **MEASURED:** `tc` BPF ingress/egress attachments on `.87` `ens3` are IDs 5116/5117; its Docker bridge has neither directional filter. On `.254`, `ens3` IDs are 4752/4753 and `br-eta-victim` IDs are 1660/1661. Bridge attachments on `.254` alone do not prove the running mirror selects that bridge: `mirror-show` lists only `ens3`.
- **MEASURED:** [deploy/uctv-docker.conf](../deploy/uctv-docker.conf) requires `ens3 mirror-dst` and `br-eta-traffic mirror-src-ingress mirror-src-egress`; [deploy/uctv-victim.conf](../deploy/uctv-victim.conf) requires the analogous victim bridge. Both live configurations and mirror source lists differ from those saved files.
- **MEASURED:** Both hosts have Docker POSTROUTING MASQUERADE rules for their container subnet when leaving the corresponding bridge. This establishes source-NAT policy, not a packet-level measurement of a current container request.
- **ASSUMED:** An `ens3` observation of NATed container traffic would normally lose the pre-NAT container source IP. No active container traffic was available to prove that specific transformation this time.

## 2. Containers and current traffic

| VM | Existing containers | Running | Exited | Network / bridge | Running container IP mapping |
|---|---:|---:|---:|---|---|
| **MEASURED** 10.0.1.87 | 100 | 50 | 50 | eta-traffic / br-eta-traffic; 172.20.0.0/22 | traffic_gen_N = 172.20.0.(N+1), N=1..50; .2 through .51 |
| **MEASURED** 10.0.1.254 | 50 | 50 | 0 | eta-victim-traffic / br-eta-victim; 172.21.0.0/22 | victim_gen_N = 172.21.0.(N+1), N=1..50; .2 through .51 |

- **MEASURED:** All 50 running containers on each VM use `sh -c 'while :; do sleep 3600; done'`. `docker top` reported only shell/sleep processes. The host process-name check found no curl/wget/openssl/iperf/traffic generator. No traffic script was running in these observations.
- **ASSUMED:** Idle containers alone explain why no *new generated container traffic* appeared during this inspection. They do not explain every historical missing container address or field.

## 3. Simultaneous bounded passive captures

**MEASURED:** Captures began at 18:16:01 UTC on `.87` and 18:16:02 on `.254`, each for 60 seconds, on each bridge and `ens3` concurrently. Capture selected TCP SYN/FIN/RST headers, TLS handshake-record starts, and DNS on port 53; promiscuous mode was disabled. Packet bytes were streamed directly into a decoder and discarded; only selected metadata fields were retained.

| Interface | Selected packets | Container IPs visible | ClientHello occurrences | ServerHello occurrences | DNS queries | DNS replies | Repeated header signatures | Kernel capture drops |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **MEASURED** .87 br-eta-traffic | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **MEASURED** .87 ens3 | 181 | 0 | 10 | 22 | 0 | 0 | 56 | 0 |
| **MEASURED** .254 br-eta-victim | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **MEASURED** .254 ens3 | 179 | 0 | 10 | 22 | 0 | 0 | 55 | 0 |

- **MEASURED:** `ens3` endpoints included 10.0.1.213, 10.0.1.236, 10.0.1.87, 10.0.1.254, 10.0.3.77, 10.115.202.205, .207, .209 and 192.168.89.128. These overlap documented controller/FM/AMI/SSH management endpoints. The capture filter included our SSH control headers; it did not retain SSH payloads.
- **MEASURED:** Counts are decoded handshake occurrences, not unique sessions. “Repeated header signatures” means repeated address/port/IP-ID/TCP-sequence/length/handshake metadata within each capture, not byte-identical packet proof. Retransmissions, mirrored duplication and repeated handshakes are not fully separable from these fields.
- **ASSUMED:** The strict handshake-only BPF and 4096-byte snap length cannot certify full reassembly of a large/split ClientHello, IPv6-only traffic, or arbitrary non-handshake bridge traffic. Zero bridge counts mean zero selected packets in these windows, not proof of zero bytes of all kinds.
- **MEASURED — BLOCKED:** Container-path and container-handshake validation is blocked by absent current container traffic. None was generated.
- **MEASURED:** The narrower claim is proven: running mirrors select `ens3`, and these windows contain infrastructure TLS on `ens3`, not observed container handshakes on the bridges. The broader claim that a bridge change alone will fix metadata coverage is not proven.

## 4. Ten TLS and ten DNS raw-session examples

**MEASURED:** Samples were selected from the current collector spool in one read-only transaction at epoch 1798309081.309. Identity is collector session key + generation. All listed sessions have one raw record; directions below are the raw tuple and directional counters, not independently verified initiator roles. Times are raw exporter timestamps on 2026-12-26 and are not assumed synchronized with capture/collector clocks.

### TLS: JA3S present, JA3 absent

**MEASURED:** All ten have raw `protocol=6`, `app_id=68`, `src_bytes=0`, nonzero `dst_bytes`, `ssl_protocol_version=TLS_1_3`, and no `ssl_fingerprint_ja3`. The JA3S and cipher values are:

- **MEASURED:** A = `475c9302dc42b2751db9edcac3b74891`, cipher `TLS_CHACHA20_POLY1305_SHA256`.
- **MEASURED:** B = `15af977ce25de452b96affa2addb1036`, cipher `TLS_AES_256_GCM_SHA384`.

| # | Raw source → destination | Start | End | src/dst bytes | Records | tcp_flags | JA3S/cipher | Matching capture CH / SH occurrences, summed across both ens3 captures |
|---|---|---|---|---:|---:|---:|---|---|
| **MEASURED** 1 | 10.115.202.205:6923 → 10.0.1.236:443 | 18:17:10.223 | 18:17:10.255 | 0 / 31310 | 1 | 27 | A | outside capture: 0 / 0 |
| **MEASURED** 2 | 10.0.3.77:47064 → 10.0.1.236:443 | 18:16:59.727 | 18:16:59.727 | 0 / 31230 | 1 | 26 | A | 0 / 4 |
| **MEASURED** 3 | 10.115.202.205:31029 → 10.0.1.236:443 | 18:16:58.959 | 18:16:58.991 | 0 / 31200 | 1 | 26 | A | 0 / 4 |
| **MEASURED** 4 | 10.115.202.205:44860 → 10.0.1.236:443 | 18:16:52.303 | 18:16:52.335 | 0 / 31126 | 1 | 26 | A | 0 / 4 |
| **MEASURED** 5 | 10.115.202.207:52639 → 10.0.1.213:443 | 18:16:58.927 | 18:16:58.991 | 0 / 12264 | 1 | 27 | B | 0 / 2 |
| **MEASURED** 6 | 10.115.202.207:44811 → 10.0.1.213:443 | 18:16:52.271 | 18:16:52.335 | 0 / 12296 | 1 | 27 | B | 0 / 2 |
| **MEASURED** 7 | 10.115.202.205:6802 → 10.0.1.236:443 | 18:16:40.175 | 18:16:40.175 | 0 / 31128 | 1 | 26 | A | 0 / 4 |
| **MEASURED** 8 | 10.115.202.205:49321 → 10.0.1.236:443 | 18:16:28.559 | 18:16:28.591 | 0 / 31128 | 1 | 26 | A | 0 / 4 |
| **MEASURED** 9 | 10.115.202.205:21135 → 10.0.1.236:443 | 18:16:21.871 | 18:16:21.903 | 0 / 31200 | 1 | 26 | A | 0 / 4 |
| **MEASURED** 10 | 10.115.202.207:38297 → 10.0.1.213:443 | 18:16:28.527 | 18:16:28.591 | 0 / 12264 | 1 | 27 | B | 0 / 2 |

- **ASSUMED:** Missing client-direction observation is the best-supported explanation: all ten raw records contain only destination bytes and JA3S, and nine matching five-tuples have ServerHello but no decoded ClientHello in the selected capture window. A late join or segmented ClientHello remains possible; this does not locate the loss at UCT-V versus AMI.
- **ASSUMED:** A global “JA3 not exported” setting is not established; other Phase 1 raw/stored sessions contain JA3. Per-flow attribute export/parser settings could still contribute. Kernel capture drops were zero in these windows, but historical/mirror drops cannot be ruled out. No claim of a definitive large/split ClientHello diagnosis is made.

### DNS: query present, reply code absent

**MEASURED:** All ten have raw `protocol=17`, `app_id=32`, destination port 53, `dst_bytes=0`, `dns_query` as below, and no `dns_reply_code` or `dns_ttl`. Each has one raw record.

| # | Raw source → destination | Start | End | src/dst bytes | Raw dns_query |
|---|---|---|---|---:|---|
| **MEASURED** 1 | 10.0.1.175:38603 → 10.10.1.20:53 | 18:13:07.567 | 18:13:07.567 | 378 / 0 | tool-collector.openstacklocal |
| **MEASURED** 2 | 10.0.1.175:54635 → 10.10.1.20:53 | 18:13:07.567 | 18:13:07.567 | 378 / 0 | tool-collector.openstacklocal |
| **MEASURED** 3 | 10.0.1.175:36789 → 10.10.1.20:53 | 17:57:37.583 | 17:57:37.615 | 378 / 0 | tool-collector.openstacklocal |
| **MEASURED** 4 | 10.0.1.175:57623 → 10.10.1.20:53 | 17:57:37.583 | 17:57:37.615 | 378 / 0 | tool-collector.openstacklocal |
| **MEASURED** 5 | 10.0.1.175:37535 → 10.10.1.20:53 | 17:42:07.631 | 17:42:07.663 | 378 / 0 | tool-collector.openstacklocal |
| **MEASURED** 6 | 10.0.1.175:57000 → 10.10.1.20:53 | 17:42:07.631 | 17:42:07.663 | 378 / 0 | tool-collector.openstacklocal |
| **MEASURED** 7 | 10.0.1.175:39873 → 10.10.1.20:53 | 17:26:37.583 | 17:26:37.615 | 378 / 0 | tool-collector.openstacklocal |
| **MEASURED** 8 | 10.0.1.175:53790 → 10.10.1.20:53 | 17:26:37.583 | 17:26:37.615 | 378 / 0 | tool-collector.openstacklocal |
| **MEASURED** 9 | 10.0.1.213:46294 → 10.10.1.20:53 | 17:23:25.647 | 17:23:25.647 | 300 / 0 | mirror.ihost.md |
| **MEASURED** 10 | 10.0.1.213:53617 → 10.10.1.20:53 | 17:23:25.647 | 17:23:25.647 | 300 / 0 | mirror.ihost.md |

- **ASSUMED:** Query-direction-only observation is consistent with the zero destination counters. No simultaneous packet capture covers these older DNS samples, so missing reply traffic, unanswered requests, late joining, drops and absent selected reply attributes cannot be distinguished conclusively. Do not convert missing reply code into NXDOMAIN.
- **MEASURED:** Raw fields were allowlisted for inspection; payload, headers, credentials and unrelated arbitrary fields were not printed. Full allowlisted samples, raw session IDs/generations, sequence numbers and collector receipt epochs remain in the external evidence JSON, not a live-data modification.

## 5. Fingerprint-less TLS and ephemeral destinations

- **MEASURED:** Using TLS field/protocol/application classification including `app_name=https`, a separate current spool transaction at epoch 1798309230.996 found **12 TLS sessions with neither JA3 nor JA3S; 0 had destination port >32768**. The preliminary narrower classifier that omitted application labels is not used for this result.
- **MEASURED:** In the earlier Phase 1 normalized backup: **1 TLS session with neither fingerprint; 0 with destination port >32768**. Unknown numeric TCP is not silently reclassified as TLS.
- **ASSUMED:** These measurements do not support the proposed ephemeral-destination/reversed-client hypothesis in the classified TLS population. Port number alone would not prove initiator reversal even if present.

## 6. Deployed FM session — BLOCKED, not substituted by a template

| Requested deployed setting | Current evidence |
|---|---|
| **MEASURED** monitoring session deployment and selected sources | Not retrieved; no authenticated FM access |
| **MEASURED** 172.20.0.0/22 and 172.21.0.0/22 filters, both directions | Not retrieved |
| **MEASURED** Bidirectional / Multi Collect / Fast Mode | Not retrieved |
| **MEASURED** CEF Unified / DPI packet limit | Not retrieved |
| **MEASURED** active and inactive timeouts | Not retrieved |
| **MEASURED** selected SSL, DNS and TCP RTT attributes | Not retrieved |

- **ASSUMED:** The dated inventory and saved runbook may describe earlier configuration only. No template values are represented as deployed values. Exact FM menu/API schema and shared-session impact require owner-verified read-only access before a change can be specified for execution.

## 7–8. Drop counters and collector HTTP status

- **MEASURED:** Vendor `mirror-stats` exposes actual mirror packet/drop/Tx/Rx error counters. Secure-tunnel status returned “Command is only supported for secure tunnel”: both current mirrors are VXLAN with IPSec disabled, not secure tunnels. That error is not a zero-drop measurement.
- **MEASURED:** Initial mirror samples: `.87` at epoch 1798309021: packets 4,205,061; tunnelled 4,121,799; Tx errors 233; Rx errors 0; drops 83,029. `.254` at epoch 1798309025: packets 8,374,845; tunnelled 8,109,293; Tx errors 94,712; Rx errors 0; drops 170,840.
- **MEASURED:** Collector first sample at epoch 1798308972.794: malformed 38,759; evicted 3,371,254; sessions 50,000; serialized session bytes 38,289,502; all 50,000 sessions have `llm_processed=0`. Last-hour journal: **859 HTTP 200, 0 HTTP 401 logged**; **2,280 sessions logged as evicted before LLM processing**.
- **MEASURED:** Second collector sample at epoch 1798309380.835: malformed 38,792; evicted 3,371,401; 50,000 sessions; 38,345,095 serialized bytes; all 50,000 unmarked. Its rolling last-hour journal had **848 HTTP 200 and 0 HTTP 401 logged**, and 2,195 sessions logged as evicted before LLM processing. Rolling-window log counts are not cumulative-counter deltas.
- **MEASURED:** Both samples were separated by more than five minutes, **not exactly 300 seconds**: collector 408.041 seconds; each mirror 363 seconds. The actual intervals are disclosed rather than reporting them as exact five-minute deltas. No artificial waiting or traffic was introduced.

| Counter | First | Second | Increase | Actual sample interval |
|---|---:|---:|---:|---|
| **MEASURED** .87 mirror packets | 4,205,061 | 4,206,772 | 1,711 | 363 s |
| **MEASURED** .87 tunnelled packets | 4,121,799 | 4,123,430 | 1,631 | 363 s |
| **MEASURED** .87 mirror drop packets | 83,029 | 83,109 | **80** | 363 s |
| **MEASURED** .87 mirror Tx / Rx error packets | 233 / 0 | 233 / 0 | **0 / 0** | 363 s |
| **MEASURED** .254 mirror packets | 8,374,845 | 8,377,052 | 2,207 | 363 s |
| **MEASURED** .254 tunnelled packets | 8,109,293 | 8,111,406 | 2,113 | 363 s |
| **MEASURED** .254 mirror drop packets | 170,840 | 170,934 | **94** | 363 s |
| **MEASURED** .254 mirror Tx / Rx error packets | 94,712 / 0 | 94,712 / 0 | **0 / 0** | 363 s |
| **MEASURED** collector malformed_dropped | 38,759 | 38,792 | **33** | 408.041 s |
| **MEASURED** collector evicted_sessions | 3,371,254 | 3,371,401 | **147** | 408.041 s |
| **MEASURED** .87 ens3 root-qdisc drops | 211 | 211 | **0** | 400 s |
| **MEASURED** .254 ens3 root-qdisc drops | 168 | 168 | **0** | 401 s |
| **MEASURED** V Series tunnel / AMI / AMX counters | Unavailable | Unavailable | **BLOCKED** | No authenticated vendor counter access |

- **ASSUMED:** Mirror drops increased, but their reason and the affected flows are unknown. The zero root-qdisc delta does not negate the separate mirror-drop delta. No kernel capture drops were reported during the 60-second packet window; these are distinct counters and observation intervals.
- **ASSUMED:** `llm_processed=0` and “before LLM processing” do not mean “before processor reads”: the marker is an assessment-completion flag, not a poll-read acknowledgment. The logs prove eviction before marked LLM processing, not eviction before ingestion. Proving pre-poll loss requires matching evicted IDs/generations against poll snapshots/backup rows; these eviction logs do not provide those identities.
- **MEASURED:** [triage_host](../amx_processor.py#L214-L223) marks only after assessment and report saving; reading a poll does not itself set this marker. Therefore unmarked sessions are not sufficient evidence of missed processor reads.

## 9. Latency decomposition and interval proposal

**MEASURED:** For 91 identical original raw-body/session/generation matches in the Phase 1 backup:

| Segment | Median seconds | p99 seconds (nearest rank) | Maximum seconds |
|---|---:|---:|---:|
| **MEASURED** flow end → collector `seen` | 39.901 | 54.900 | 54.900 |
| **MEASURED** collector `seen` → normalized store `received_at` | 11.208 | 30.215 | 30.215 |
| **MEASURED** flow end → normalized store `received_at` | 51.426 | 76.535 | 76.535 |

- **MEASURED:** Backup processor health records a 30-second polling interval. Store receipt is not an exact poll-start timestamp, so the middle segment includes waiting for a poll, SSH transfer, normalization and storage.
- **MEASURED:** Exact flow end → AMX export and AMX export → collector receipt are unavailable. Raw `ts` is not a verified AMX send timestamp. New raw samples even have exporter end times later than collector `seen`; clock/semantic alignment must be verified before drawing precise pipeline timing conclusions.
- **ASSUMED:** No AMX interval can be certified to achieve p99 <50 seconds from this evidence alone. A **5-second AMX exporter interval** is a conditional candidate, not a guarantee: if current 30-second batching dominates and all other delay remains unchanged, removing up to 25 seconds of batching could reduce the observed 76.535-second p99 to roughly 51.535 seconds, still not below 50. Quantiles do not add, and no uniform 25-second benefit is established.
- **ASSUMED:** Under the stronger, unverified *uniform-shift* assumption, a **2-second interval** would give 76.535 − (30 − 2) = **48.535 seconds**. This is an illustrative mathematical candidate, **not** a measured p99 prediction, safe operating interval, or change authorization. Actual batching phase, exporter minimum supported interval, AMI timeouts, clock skew and load must be measured; no interval is proven to meet the target today.
- **ASSUMED:** After mirror correction and clock verification, test a 5-second AMX interval separately; if p99 remains above 50, consider a separately approved 10-second processor poll interval after load/health review. Keep the **60-second trust limit unchanged**, and retain `NOT_EVALUATED` for unverified live provenance.

## 10. Identity of 10.115.202.207

- **MEASURED:** Current TLS raw samples show `.207` as a source connecting to controller `10.0.1.213:443`.
- **MEASURED:** The [saved registration investigation](UCTV_SECURE_TUNNEL.md#L1286-L1296) records FM using `.207` as the apparent request address for a new 6.16 node whose management address was `192.168.89.136`. It explicitly says the responsible translation/proxy was not identified.
- **ASSUMED:** `.207` is associated with the apparent translated/proxied V Series registration source in that historical evidence; exact current VM ownership/floating-IP mapping is **unverified**. It must not be confidently labeled AMX, victim VM, or controller. OpenStack port/floating-IP inventory is required to identify it conclusively.

## Proposed settings: no execution authorized

| Setting | Current | Required / proposed | Evidence | Exact change (proposal only) | Rollback | Risk |
|---|---|---|---|---|---|---|
| **MEASURED current; ASSUMED proposal** mirror sources | ens3 ingress + egress on both mirrors | bridge ingress + egress; ens3 destination retained | live mirror-show, tc, saved deploy configs | On `.87`, replace ens3 source with br-eta-traffic; on `.254`, replace ens3 source with br-eta-victim; preserve tunnel target/ID/MTU/destination and ens7 registration. Apply one VM at a time only via verified supported controls | Restore saved active file AND runtime mirror source/attributes; exact supported restore procedure must be verified before approval | Shared managed config may overwrite local changes; interrupt mirroring; duplicate source hooks |
| **ASSUMED proposal** deployed FM prefilter | Unknown | explicit container allowlist, management deny | FM access blocked | Proposed policy below; no guessed vendor command or deployment | Restore native saved deployed-session configuration and verified secret references | Shared-session disruption; dropping container DNS or allowed endpoints |
| **ASSUMED proposal** bidirectional/DPI/attributes | Unknown | both directions; supported handshake/DNS/reassembly coverage; explicit field selection | raw direction deficits; no deployed read-back | Inspect deployed values first; change only one confirmed deficient supported setting at a time | Restore that exact saved setting | CPU/memory/export-volume growth; mistaken scope or unsupported setting |
| **ASSUMED proposal** AMX interval | Current deployed value unknown; historical 30 s | candidate 5 s after measurement | latency segments above, no AMX send clock | Change only AMX exporter interval, not auth/format/endpoint; measure matched p99 | Restore verified prior interval | More HTTP requests, exporter/collector load; cannot promise p99 |
| **MEASURED invariant** trust window | 60 s source rule | unchanged | processor source | **No change** | Not applicable | Raising it would weaken freshness guard |
| **ASSUMED proposal** collector pressure | measured at 50,000 sessions; evictions increasing | first reduce unwanted capture/export volume | counters and running sources | No cap/TTL increase proposed before mirror/filter evidence and matched-loss analysis | Not applicable until a specific approved change | Loss can persist; capacity increase conceals unwanted traffic |

## One-at-a-time recommendation order and approval gate

1. **ASSUMED proposal based on MEASURED source mismatch:** Obtain/save active FM session and host runtime mirror configurations with a verified rollback; then correct **only `.87` mirror source** to bridge ingress/egress. Keep destination and all tunnel attributes unchanged. Local file replacement alone is not a proven runtime fix.
2. **ASSUMED proposal:** Validate that single change with separately authorized bounded container traffic; until authorized, current idle workload leaves validation BLOCKED. Then, and only then, consider the analogous `.254` change.
3. **ASSUMED proposal:** After deployed FM read-back, apply one scoped prefilter change; then measure delivery/coverage before any DPI/attribute/timeout tuning.
4. **ASSUMED proposal:** Change one confirmed missing direction/attribute/reassembly setting at a time, with measured acceptance and rollback limits.
5. **ASSUMED proposal:** Only after the above, test AMX interval and then (if necessary) processor polling as separate changes; do not alter the trust limit.
6. **ASSUMED mandatory later validation:** After **every later FM deploy**, verify collector continues returning HTTP 200 for actual exporter batches and HTTP 401 does not increase. Preserve the secret from its protected source; **never save the masked `****` display value as the token**. Do not print the token. Roll back the deployment/auth reference if delivery breaks.

## FM filter proposal — conceptual until deployed syntax is verified

- **ASSUMED proposal:** Use the two Docker bridges as pre-NAT capture sources, both directions. Explicitly pass a packet when source **or** destination is in `172.20.0.0/22` **or** `172.21.0.0/22`; drop unmatched infrastructure-only traffic. This keeps external DNS replies destined to a container as well as outbound container DNS queries.
- **ASSUMED proposal:** Before the container pass rules, exclude traffic involving **verified dedicated management addresses/ports** of FM, UCT-V controller, V Series/AMI, AMX, collector and SSH jump. Known historical candidate management addresses include FM `10.0.1.236` / `10.115.202.209`, controller `10.0.1.213` / `10.115.202.205`, AMI `10.0.3.77`, collector `10.0.1.175` / `192.168.89.148`, and SSH jump `192.168.89.128`. Verify role/interface ownership and current addresses before encoding exclusions; `.207` ownership is unresolved.
- **ASSUMED proposal:** The dated AMX inventory also lists management `10.0.1.118` / `10.115.202.210`, tool `192.168.89.199` and data `10.0.3.179`; saved V Series SSH pins list `10.0.1.61`. These are candidates for role-specific management/control exclusions only after current ownership and mixed-use review, not a verified current all-port deny set.
- **ASSUMED proposal:** Do not deny an entire mixed-use victim VM, Docker host, subnet, or DNS resolver simply because it also carries management traffic. Exclude SSH management by verified endpoint/port scope, not all TLS or all destination port 443. Exclude tunnels/control streams from re-capture without dropping approved container-to-victim application flows.
- **ASSUMED proposal:** This policy requires FM support for ordered deny/allow semantics and a review of shared-session effects. If only pass prefilters with implicit unmatched drop are supported, use the container OR allowlist and a separately supported scoped exclusion stage; do not invent rule precedence or an unsupported combined expression.

**MEASURED:** No proposal above was applied. Phase 2 remains incomplete at the FM/vendor access and controlled-container validation gates. Stop here and wait for explicit **yes** to a fully specified, backed-up, one-at-a-time change; “next” is not approval to modify infrastructure.
