# Phase 1 — Live metadata coverage (read-only)

**Status:** Complete; no later phase started.  
**Branch:** `eta-hunt-fixes`.  
**Report date:** 2026-12-26 (UTC).  

## Evidence and safety

- **MEASURED:** Added [scripts/metadata_coverage.py](../scripts/metadata_coverage.py), which groups records by collector `session_key + generation`, reports field presence by source IP, destination port and one-/multi-record session, and compares raw snapshot records with live SQLite rows in a backup. It opens the specified SQLite file read-only. Syntax, editor diagnostics and `git diff --check` passed.
- **MEASURED:** The original backup passed `PRAGMA integrity_check` (`ok`). A second copy was made with SQLite `backup()` from a read-only source connection. The second copy also passed integrity check. Analysis/report files and the raw snapshots were kept outside the repository in the system temporary directory.
- **MEASURED:** The collector was queried for snapshots through a read-only SQLite transaction. No `mark_llm_processed` call, live database write, config change, service operation, traffic generation, commit, or push occurred in this phase.
- **MEASURED:** Work was on `eta-hunt-fixes`; existing uncommitted work was preserved. No work was performed on `min` during this phase.
- **MEASURED:** Sample times were: first raw snapshot `2026-12-26T15:04:28Z`; follow-up raw snapshot `2026-12-26T15:49:48Z`; follow-up SQLite backup's latest live `received_at` `2026-12-26T15:49:06Z`. Collector poll interval was 30 seconds, and the snapshots were 45m20s apart.

## Raw snapshot compared with SQLite

- **MEASURED:** The first snapshot contained 95 records; normalization rejected 0. Four were normalized but `storage_eligible` was false. In a later backup, 91 records matched by raw-body SHA-256 plus exact collector session key and generation; there were zero field mismatches. The other four were the storage-ineligible records. This later backup's latest receipt was after the snapshot time, so this is a valid follow-up comparison. It resolves the previous preliminary “70 not yet polled or committed” categorization: those 70 were pending at the time of the earlier backup, not lost in the later copy.
- **MEASURED:** In the follow-up snapshot of 105 records, normalization rejected 0, 5 were storage-ineligible, 63 matched the backup, and 42 did not. **Do not interpret those 42 as loss:** the backup's latest `received_at` was 42 seconds before this snapshot. The snapshot is later than the copied database's receipt coverage.
- **MEASURED:** Collector cumulative counters at the follow-up snapshot were 37,875 malformed-dropped records and 3,365,679 evicted sessions. These are lifetime/cumulative counters, not counts attributable to either sampled snapshot.

## Session coverage

A session field is counted present if any record associated with that collector session contains it. Zero-valued counters are present values, not missing. Classification into TLS/DNS/Other is metadata-based; TLS classification does not verify handshake completion. `N/A` means the snapshot contained no sessions of that category, not that the field was observed missing.

### All live sessions in the follow-up backup

| Category | Sessions | Field | Present | Coverage |
|---|---:|---|---:|---:|
| TLS | 9,161 | JA3 | 5,141 | 56.11% |
| TLS | 9,161 | JA3S | 6,010 | 65.60% |
| TLS | 9,161 | SNI | 137 | 1.50% |
| TLS | 9,161 | TLS version | 6,010 | 65.60% |
| TLS | 9,161 | Cipher | 6,010 | 65.60% |
| DNS | 131 | Query | 131 | 100.00% |
| DNS | 131 | Reply code | 10 | 7.63% |
| DNS | 131 | TTL | 10 | 7.63% |
| All | 12,436 | Application | 12,436 | 100.00% |
| All | 12,436 | Source port | 12,436 | 100.00% |
| All | 12,436 | Destination port | 12,436 | 100.00% |
| All | 12,436 | TX bytes | 12,436 | 100.00% |
| All | 12,436 | RX bytes | 12,436 | 100.00% |
| All | 12,436 | Duration available | 8,796 | 70.67% |
| All | 12,436 | TCP RTT | 0 | 0.00% |

**MEASURED:** The remaining 3,144 sessions were classified Other. 5,410 sessions had unknown, numeric-only, or missing application classification. Session cardinality was 11,868 one-record sessions and 568 multi-record sessions.

### First 95-record snapshot and its matched subset

| Population | Sessions | TLS sessions | JA3 | JA3S | SNI | TLS version / cipher | DNS sessions | Application / ports / bytes | Duration | RTT |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| All snapshot records, grouped | 84 | 53 | 54.72% | 77.36% | 0% | 77.36% each | 0 | 100% | 73.81% | 0% |
| Raw records that matched SQLite | 81 | 53 | 54.72% | 77.36% | 0% | 77.36% each | 0 | 100% | 72.84% | 0% |
| Normalized SQLite rows for those same matches | 81 | 53 | 54.72% | 77.36% | 0% | 77.36% each | 0 | 100% | 72.84% | 0% |

**MEASURED:** Raw-versus-normalized coverage was equal on the same matched rows for all measured fields. The 1-percentage-point duration change between the full snapshot and matched population is a population difference: record-level duration presence matched for all matched pairs. The raw snapshot had 73 one-record and 11 multi-record sessions; the matched subset had 71 one-record and 10 multi-record sessions.

**MEASURED:** The reporter emits per-source-IP, destination-port and session-size breakdowns in its JSON output. Those details and the full report are kept outside the repository because they include per-host operational data. Reproduce on a backup with `scripts/metadata_coverage.py --snapshot <saved-snapshot.json> --sqlite-backup <sqlite-backup.sqlite3>`.

## Five previously analyzed host windows

`Expected / max` is the present hunt budget formula compared with `max_findings=256`. `Records before` counts current records whose `started_at` precedes the analysis window. Receipt latency is `received_at - ended_at`, in seconds. “Trusted/untrusted” below uses the stored `trusted_amx_records` flag; this flag is a freshness/provenance bookkeeping field, **not** proof of authenticated, replay-resistant provenance.

| Host | Combined facts (all `NOT_EVALUATED`) | Hunt expected / max | Records starting before window | Trusted rows: n; median / p95 / max (s) | Untrusted rows: n; median / p95 / max (s) |
|---|---|---:|---:|---|---|
| 10.0.1.213 | 106 `current_flow_provenance_unverified`; 731 `insufficient_scoped_amx_history` | 1,826 / 256 | 0 | 731; 46.205 / 58.145 / 60.354 | 106; 63.289 / 69.160 / 73.270 |
| 10.0.1.87 | 43 `current_flow_provenance_unverified`; 132 `insufficient_scoped_amx_history` | 402 / 256 | 0 | 151; 49.174 / 58.672 / 60.355 | 24; 63.803 / 74.177 / 76.738 |
| 10.115.202.205 | 145 `current_flow_provenance_unverified`; 212 `insufficient_scoped_amx_history` | 726 / 256 | 0 | 212; 48.780 / 59.149 / 60.354 | 145; 69.164 / 75.844 / 79.897 |
| 10.115.202.207 | 66 `current_flow_provenance_unverified`; 172 `insufficient_scoped_amx_history` | 484 / 256 | 0 | 172; 50.771 / 59.280 / 60.354 | 66; 63.518 / 68.476 / 69.933 |
| 10.0.1.254 | 48 `current_flow_provenance_unverified`; 174 `insufficient_scoped_amx_history` | 488 / 256 | 0 | 189; 50.775 / 59.280 / 60.214 | 33; 64.949 / 77.878 / 81.093 |

**MEASURED:** All ten detector families for each host reported `finding_budget_exceeded`. Expected findings exceeded the cap for all five. The five windows contained 1,829 total combined facts: 408 with `current_flow_provenance_unverified`, and 1,421 with `insufficient_scoped_amx_history`.

### Trusted history by source + protocol + destination port

History counts are trusted, encrypted raw rows selected in the 30-day lookback; session counts and spans are after session aggregation. Every scope is below 10,000 rows, but none spans the required 24 hours. Maximum measured history is 640 rows and 3.622 hours.

- **10.0.1.213 (35 scopes):** TLS 1.3 :9902 = 143 rows / 143 sessions / 3.500h. The other 34 scopes are protocol 6 on ports 1046, 12028, 15590, 1584, 17183, 23651, 24166, 25978, 26257, 27884, 28712, 30173, 32144, 35451, 36672, 40258, 4199, 43500, 43730, 443, 47502, 47621, 48619, 51037, 55107, 55126, 55391, 57197, 59066, 59518, 6926, 7572, 9418, and 9902; each has 0 rows / 0 sessions / 0h.
- **10.0.1.87 (11 scopes):** TLS 1.3 :443 = 419 / 419 / 3.616h. The protocol 6 scopes on ports 443, 44994, 45008, 47944, 47960, 47976, 49326, 49336, 49358, and 49374 each have 0 / 0 / 0h.
- **10.115.202.205 (2 scopes):** TLS 1.3 :443 = 640 / 640 / 3.622h; HTTPS :443 = 0 / 0 / 0h.
- **10.115.202.207 (1 scope):** TLS 1.3 :443 = 601 / 601 / 3.615h.
- **10.0.1.254 (9 scopes):** TLS 1.3 :443 = 576 / 576 / 3.620h. The protocol 6 scopes on ports 41384, 42956, 42972, 443, 51834, 51846, 51864 and 51952 each have 0 / 0 / 0h.

## Source inventory and interpretation

**MEASURED:** The follow-up backup contained 15 distinct `src_ip` values and 15,868 live rows:

| Source IP | Rows |
|---|---:|
| 10.0.1.105 | 17 |
| 10.0.1.118 | 46 |
| 10.0.1.175 | 76 |
| 10.0.1.213 | 4,595 |
| 10.0.1.236 | 4,406 |
| 10.0.1.254 | 1,196 |
| 10.0.1.87 | 1,168 |
| 10.0.3.77 | 640 |
| 10.115.202.205 | 1,928 |
| 10.115.202.207 | 1,282 |
| 10.115.202.209 | 372 |
| 172.21.0.1 | 95 |
| 185.125.190.105 | 2 |
| 185.125.190.109 | 1 |
| 192.168.89.128 | 44 |

**MEASURED:** The saved inventory documents `10.0.1.213` / `10.115.202.205` as UCT-V controller, `10.0.1.236` / `10.115.202.209` as FM, `10.0.1.87` as Docker, `10.0.1.254` as victim VM, and `192.168.89.128` as SSH jump host ([RECOVERY_RUNBOOK.md](../RECOVERY_RUNBOOK.md#L170-L180)). The redacted inventory maps `10.0.3.77` and `10.0.1.79` to AMI management/data interfaces ([ETA_DEMO_CONFIG_REDACTED_20261223.json](../ETA_DEMO_CONFIG_REDACTED_20261223.json#L1-L18)); `10.0.1.79` did not appear as a live source in this backup. `172.21.0.1` is documented as the bridge address ([PURE_LIVE_DOCKER_TRAFFIC.md](PURE_LIVE_DOCKER_TRAFFIC.md#L114-L151)). No source in this inventory is within `172.20.0.0/22` or `172.21.0.0/22` except that bridge address.

**ASSUMED:** The 15 count is distinct metadata source addresses, not container count or all observed endpoints. There were 32 distinct destination addresses and 38 unique addresses across source and destination roles. NAT/source translation, routing, mirrored-interface selection or filters could explain why container source addresses are absent; Phase 1 does not establish which cause applies.

## Conclusions and limits

- **MEASURED:** Stored TLS coverage is incomplete: JA3 56.11%, JA3S 65.60%, and SNI 1.50%. DNS query is present on the 131 classified DNS sessions, but reply code and TTL are each present on only 7.63%. RTT is absent in this stored population.
- **MEASURED:** The five tested host windows exceeded the current findings budget; their sampled 30-day scoped history covered at most 3.622 hours, not 24 hours.
- **MEASURED:** All five hosts remained `NOT_EVALUATED`. No verdict, severity, trust rule or prediction guard was modified.
- **ASSUMED / NOT ESTABLISHED:** This phase does not prove why container IPs are not visible, whether capture filters/interfaces are correct, why optional fields are missing, or whether packet capture dropped records. Phase 2's partial read-only findings and outstanding evidence are documented in [docs/PHASE2_CAPTURE_CONFIGURATION.md](PHASE2_CAPTURE_CONFIGURATION.md).

