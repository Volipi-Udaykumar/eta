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
Observations are returned from scoring but are not added to signals, severity,
combined facts, production dashboards, processor triage or AI prompts. The
existing `eta_service` context calls the same scoring path. No new persistence
or deployment is performed. `eta_prediction` remains explanation-only with
its existing allowlist, 6,000-byte context budget, 12-observation budget and
`--no-triage` behavior. Existing protected window indicators are untouched.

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
  uninterrupted five-minute/hour capture. Missing/incomplete intervals may bias
  a baseline. Cross-boundary counters are excluded, never estimated.
* Domain registration uses an explicit conservative offline suffix subset, not
  a full PSL: com/net/org/io/edu/gov/uk/de/test and co.uk/org.uk/com.au/co.jp.
  Unsupported suffixes abstain. Private suffixes and delegated variants require
  a maintained offline PSL adapter before production DGA conclusions.
* DNS fingerprints/entropy are heuristics; DNS may be missing when encrypted
  resolution is used. NXDOMAIN requires observed exporter response codes.
* The existing AMX normalization requires directional byte counters; unobserved
  counters cannot yet be represented as SQL NULL. No schema migration is made.
* Legacy records without AMX session identity can only support synthetic tests;
  no live readiness assertion is derived from them.
* No accuracy percentage, calibrated confidence, deployment or live traffic
  validation is claimed. See WINDOW_INDICATOR_SMOKE.md for the blocked future
  smoke-check plan; it was not executed.

Offline regression fixtures use temporary SQLite databases only and must never
be imported into live stores, dashboards or historical baselines.