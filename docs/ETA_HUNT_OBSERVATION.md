# Metadata-only hunt observations

## Execution and storage

`amx_receiver.py` accepts AMX JSON/NDJSON, validates session identity and stores
serialized records in the collector SQLite spool (`flow_records.body` and
`flow_sessions`). The deployed service specifies `/var/lib/eta-amx/spool.sqlite`.
`amx_processor.py` reads bounded snapshots, calls `normalize_record`, retains
session key/generation, and ingests metadata before calling `eta_engine.analyze`.
The main SQLite store defaults to `data/eta.sqlite3` (`ETA_DB_PATH` overrides it).
`metadata.record_json` contains normalized metadata; `metadata_sessions` maps
evidence to sessions; `trusted_amx_records` currently records freshness-derived
trust, not replay-resistant authentication. No schema changes are made here.

`ETA_HUNT_OBSERVATION=1` enables `Analysis.hunt_observations`; it defaults off.
The independent `eta_hunt.py` module reuses `Store.flows` and `_session_flows`.
Observations are returned from scoring and the read endpoint below but are not added to signals, severity,
combined facts, production dashboards, processor triage or AI prompts. The
existing `eta_service` context calls the same scoring path. No new persistence
or deployment is performed. `eta_prediction` remains explanation-only with
its existing allowlist, 6,000-byte context budget, 12-observation budget and
`--no-triage` behavior. Existing protected window indicators are untouched.

### Reading findings

`GET /api/v2/hunt-observations?ip_address=<source IP>` returns findings through
the bearer-token API and works in read-only mode. Optional parameters are
`source_kind` (default `live`), `window_minutes` (1-1440, default 60) and a
timezone-aware `as_of`. It saves no report and calls no model. With the flag off
it returns `"enabled": false` without running an analysis. Set
`ETA_HUNT_OBSERVATION=1` in the API process, not only in the processor.

Each detector entry has status and reason counts, `measured`,
`threshold_exceeded`, `unmeasured_reason_counts`, and full findings under
`matches`, with at most 50 current and 50 historical evidence IDs each.

`threshold_exceeded` on a finding is arithmetic, not a verdict:

* `true`/`false`: the inputs were usable and did/did not meet the thresholds.
* `null`: not measurable; `measurement_reason` says why (missing features or
  history, conflicting duplicates, overlapping sessions, window-crossing
  records, unverified encryption).

Live findings keep `status: NOT_EVALUATED` whichever value it has.

The live dashboard does not show findings: it deliberately withholds host
analysis while collector provenance is unverified.

## Detectors and configuration

Every `HuntConfig` field is configurable using `ETA_HUNT_<FIELD_NAME_UPPERCASE>`.
Configuration errors produce unavailable hunt observations without changing the
existing Python result. Limits cannot raise the raw-record hard cap of 10,000.
Defaults: 168-hour lookback (maximum 720), 20 historical sessions, 256 findings
(maximum 512). Reads use the existing five-second SQLite deadline. An output
budget overflow rejects the whole hunt; it does not truncate a scored history.

| Detector | Deterministic observation and default threshold |
|---|---|
| C2 beaconing | Distinct session starts, positive gaps, population standard deviation / mean; at least 20 gaps, current and historical CV <= 0.05, mean-gap relative change <= 0.2 |
| Data exfiltration | Directional TX >= 1 MB, outbound share >= 0.95, TX rate >= 10 KB/s, median/MAD robust TX Z >= 3.5 |
| Low/slow exfiltration | Trailing 5-minute and 60-minute TX totals, each robust Z >= 3.5 against at least 5 occupied prior aligned buckets |
| Multi-stage | Periodic callbacks preceding an abnormal transfer to the same IP, port, protocol and application within 600 seconds |
| DNS tunneling | Shannon entropy >= 3.5 bits, first-label length >= 30, at least 20 distinct first labels; also reports unique labels/minute |
| DGA | First-label entropy >= 3.5, at least 20 distinct registrable domains, NXDOMAIN share >= 0.5; missing reply codes abstain |
| TLS fingerprint | Independently comparable JA3/JA3S novelty, pair novelty, or issuer change within the same destination service |
| Network discovery | At least 20 distinct destination IPs or 10 ports; historical distinct counts reported separately |
| Encrypted tunnel | Duration >= 1,800 seconds and larger directional share >= 0.95; missing duration or zero total bytes is explicit |
| Unusual application/port | New application, destination-port and protocol combination compared with the source's prior encrypted services |

Zero MAD yields `NOT_EVALUATED`, not an invented Z-score. Counters are never
prorated across windows. Empty SQL buckets are not fabricated as zero-volume
windows. Baseline sessions overlapping/current/future windows, current evidence
IDs, current exporters, and current session key/generation are excluded.
Duplicates are deduplicated before session handling; conflicting evidence,
overlapping session intervals and missing generation are unavailable. IPv4 and
IPv6 are normalized by the existing models and canonical service keys.

## Findings and safeguards

Each finding includes detector, scope, status/reason, observed calculations,
historical interval/count and applicable comparisons, thresholds/version,
evidence coverage counts and limitations, current/historical evidence IDs,
benign explanations and investigation steps. Coverage is not a probability.
Flags mean only `SUSPICIOUS_INDICATOR`; they are not confirmed attacks.
Backups, health checks, VPNs and software updates are investigation alternatives,
not reasons to silently suppress independent mathematical observations.

DNS is a separate context lane, not encrypted traffic. A DNS-only analysis with
no evaluated encrypted host verdict remains gated in integrated scoring. A
direct synthetic evaluator can exercise DNS logic without manufacturing an
encrypted verdict. Familiar TLS fingerprints never override transfer/cadence
observations. No payload decryption or network request is used.

## Public Suffix List

`eta_public_suffix.py` reads the bundled `public_suffix_list.dat`, an unmodified
copy (MPL 2.0) from https://github.com/publicsuffix/list at commit
`fb7b2f6c14cfb03225337305b59adbc9a0fadc1e` (2026-12-23). It covers registry and
private hosting suffixes and internationalized names. Nothing is downloaded at
run time. To update, replace the file or point `ETA_HUNT_PSL_PATH` at a local
copy; changes are picked up without a restart. DNS findings record the list's
hash in `threshold.public_suffix_list`. A missing or malformed list makes only
the DNS detectors abstain. Unlisted suffixes (such as internal zones) abstain.

## Remaining production limitations

* All live hunt results remain `NOT_EVALUATED`: `trusted_amx` is not authenticated
  replay-resistant provenance. Observation math may be displayed in a returned
  result but is not verified live detector evidence.
* Existing `NOT_EVALUATED`, insufficient-data and no-data results remain gated.
  The protected `volume_spike`, `rare_behavior`, `new_internal_peers` results
  retain their original stricter provenance/completeness behavior.
* Complete-window evidence, stable workload identity, counter semantics, event
  clocks and late delivery are not independently certified by this repository.
* Low/slow comparisons use occupied, contained intervals; they do not establish
  uninterrupted five-minute/hour capture. `occupied_windows` and
  `possible_windows` report how sparse the history was; an empty window may be
  idle or uncaptured, so it is never scored as zero. Missing/incomplete intervals may bias
  a baseline. Cross-boundary counters are excluded, never estimated.
* The bundled suffix list ages; refresh it periodically. DGA entropy is measured on
  the first label of the query, not on the registrable label.
* DNS fingerprints/entropy are heuristics; DNS may be missing when encrypted
  resolution is used. NXDOMAIN requires observed exporter response codes.
* The existing AMX normalization requires directional byte counters; unobserved
  counters cannot yet be represented as SQL NULL. Records without them are
  rejected by the processor (raw records stay in the spool), never stored as zero.
* Legacy records without AMX session identity can only support synthetic tests;
  no live readiness assertion is derived from them.
* No accuracy percentage, calibrated confidence, deployment or live traffic
  validation is claimed. See WINDOW_INDICATOR_SMOKE.md for the blocked future
  smoke-check plan; it was not executed.

Offline regression fixtures use temporary SQLite databases only and must never
be imported into live stores, dashboards or historical baselines.
