# AI metadata: offline audit and owner-run pilot

## What was and was not verified

This is a code audit, not a current FM or delivery check. No FM connection,
configuration change, deployment, restart, or service signal was made. The
owner-supplied redacted inventory `ETA_DEMO_CONFIG_REDACTED_20261223.json`
records AMI instance `appInst2`, profile alias `appProfile1`, application ID,
flow start/end, and SSL `protocol-version` and `server-name`; it explicitly says
session configuration was not exported. It also names sessions `ma` and
`mas-amx` and an AMX ingestor and JSON exporter. It is an inventory, **not a
restorable backup or proof of current configuration**. Historical notes identify
`ma`, AMI `eta-ami`, and CEF exporter `eta-cef-to-amx-unified`; the relationship
between these names and the inventory, current FM/V Series builds, actual
Monitoring Session/profile assignment, and profile sharing require operator
confirmation. Historical FM display was 6.16.00, not a current build check.

The code path is AMI CEF -> AMX JSON -> authenticated receiver ->
`flow_records` spool -> `amx_processor.normalize_record` -> SQLite
`metadata.record_json` -> `/api/local/hosts/{ip}` -> Host Telemetry. The spool
uses the original export body; session keys use exporter/generator, flow ID and
tuple. The processor assigns a content-derived record ID and stores the
normalized record separately. Metadata reads can optionally issue existing
FM GETs if configured; those reads are not AMX configuration.
[Gigamon AMI documentation](https://docs.gigamon.com/doclib613/Content/GV-Cloud-V-Series-Applications/App_Metadata_Intelligence.html)
describes AMI CEF and AMX CEF-to-JSON generally, not this installation.

No owner-supplied matched sanitized raw-export/store pairs were available for
this audit. Therefore applicable-row coverage is **unknown for every row below**,
and no current exporter gap or current ETA parser loss is asserted. Historical
notes reported cipher ID in 33 and cipher list in 13 of 118 total normalized
records; these were not applicability denominators and are not current coverage.
The previously deployed four TLS and nine additional TLS/DNS fields remain
unverified now. A parser accepting a key proves only code support, not emission.

| Requested evidence | FM/AMI attribute | Expected raw AMX key(s) in code | ETA key / units | Current status |
|---|---|---|---|---|
| Application ID | `application_id` enabled in redacted inventory; precise attribute name unconfirmed | `app_id` | `application_id`, numeric text | Unknown emission; parser supports numeric ID |
| Application name | Unknown | `application`, `app_name`, `l7_proto`; numeric `app_id` fallback | `application`, text | Unknown emission; parser supports keys |
| Category / AI Traffic Intelligence label | Unknown | Unknown | None | Unknown; no verified mapping or parser |
| TLS SNI | `server-name` in redacted inventory | `ssl_server_name` | `tls_server_name`, hostname text | Unknown emission; parser supports key |
| DNS query | Unknown | `dns_query` | `dns_query_name`, hostname text | Unknown emission; parser supports key |
| DNS response code / TTL | Unknown | `dns_reply_code`, `dns_ttl` | `dns_reply_code`, text; `dns_ttl`, exported text, unit unverified | Unknown emission; parser supports keys |
| DNS answer and client/flow link | Unknown | Unknown | None | Unknown; not used for attribution |
| Exported flow ID / exporter identity | Unknown | `id`, `generator` (receiver session key) | `metadata_sessions.session_key`; normalized `record_id` is a body hash and exporter ID is derived; not original display fields | Unknown emission; not surfaced as original IDs |
| Start/end | `flowStartMsec`, `flowEndMsec` in inventory | `start_time`, `end_time` | `started_at`, `ended_at`, timestamps treated as UTC | Unknown emission; parser supports keys; source timezone unverified |
| Source/destination IP | Unknown | `src_ip`/`src_ipv6`, `dst_ip`/`dest_ip`/`dst_ipv6`/`dest_ipv6` | `src_ip`, `dst_ip`, address | Unknown emission; parser supports keys |
| Source/destination port | Unknown | `src_port`, `dst_port`/`dest_port` | `src_port`, `dst_port`, port number | Unknown emission; parser supports keys |
| Transport / protocol | Unknown | `protocol`; TLS version can override | `protocol`, text | Unknown emission; normalized value is not always transport alone |
| Directional bytes | Unknown | `src_bytes`, `dst_bytes` | `tx_bytes`, `rx_bytes`, bytes | Unknown emission; direction and delta semantics require controlled verification |
| Directional packets | Unknown | Unknown | None | Unknown; no verified parser mapping |
| TLS version | `protocol-version` in inventory | `ssl_protocol_version` | `tls_version`, text | Unknown emission; parser supports key |
| JA3 / JA3S | Historically selected `fingerprint-ja3`, `fingerprint-ja3s`; current state unknown | `ssl_fingerprint_ja3`, `ssl_fingerprint_ja3s` | `ja3_hash`, `ja3s_hash`, fingerprint text | Unknown emission; parser supports keys |
| JA4 | Unknown | Unknown | `ja4_hash` exists in schema, no AMX mapping | Unknown; parser support not established |
| Cipher ID / list | Unknown | `ssl_cipher_suite_id`, `ssl_cipher_suite_list` | `cipher_suite`, `cipher_suite_list`, exported text | Unknown emission; parser supports keys |
| Certificate subject / issuer | Unknown | `ssl_certificate_dn_subject`, `ssl_certificate_dn_issuer` | `tls_certificate_subject`, `tls_certificate_issuer`, text | Unknown emission; parser supports keys |
| Certificate validity | Unknown | `ssl_validity_not_before`, `ssl_validity_not_after` | `tls_validity_not_before`, `tls_validity_not_after`, exported text, format unverified | Unknown emission; parser supports keys |
| Duration, volume ratio, fan-out, cadence | Derived locally when supported | See timestamp, byte and tuple rows | Derived fields with formula and coverage; cadence needs measured intervals | Not an exporter attribute; insufficient inputs remain unknown |

For a future audit, match sanitized export and stored records by approved
non-sensitive evidence identifiers and exact time/tuple. For each field report
the number populated among applicable rows, the applicability definition, and
the matched sample size. A key present in export and absent after normalization
may establish a parser gap only after validation and aggregation behavior are
checked. A key absent from matched exports does not alone establish that FM
cannot emit it.

## Privacy blocker

The existing receiver spools arbitrary accepted raw JSON records, and the
processor currently accepts `http_uri`, `http_user_agent`, and `http_host`;
SQLite can retain the original URI. Existing model paths may receive sanitized
URI paths and other plaintext context. Consequently a pipeline-wide guarantee
that payloads, prompts, model output, URLs, credentials, cookies, or tokens are
never collected, stored, logged or sent to a model **cannot be made**.
The new attribution and baseline code only reads its allowlisted metadata
fields; it does not send anything to a model. Its synthetic privacy test is not
a proof about the existing ingest or other model paths. Do not approve rollout
on the basis of that test. Owner review and an explicitly authorized,
end-to-end privacy remediation and validation are needed first; do not silently
delete or rewrite existing raw records.

## Owner-run FM pilot (no write script)

1. Gather installed FM and V Series exact builds, matching release docs, a
   sanitized session/profile/export configuration and matched export/store
   samples. Confirm the session, AMI instance, attribute profile, AMX output,
   session-to-profile links and whether any profile is shared. Confirm the
   vendor-documented menu path for these exact builds; it is **not verified
   here**, so do not substitute a guessed sequence of UI clicks.
2. Resolve the privacy blocker above. Restore-test an actual FM configuration
   backup outside production. Snapshot the current session and profile, record
   the exact tested restore/rollback procedure, define numerical acceptance and
   rollback limits, and obtain owner approval. Do not use the redacted inventory
   as a backup.
3. On one isolated lab or explicitly approved pilot session only, use a separate
   profile if the installed release supports it. After checking current emissions,
   propose only missing supported fields in priority order: verified application
   ID/name/category or separately approved AI Traffic Intelligence labels; SNI;
   DNS query and answer plus correlation evidence; flow/exporter/session ID;
   timestamps, five-tuple, transport, directional byte and packet counts.
   Record the exact vendor attributes and raw keys only after verification.
   Optional TLS version, cipher, fingerprints or minimal certificate fields need
   an existing deployment or an approved hunting requirement. Do not enable
   decryption or change global TLS settings, destination, format, authentication,
   or forwarding.
4. With approved controlled traffic, compare equivalent UTC windows before and
   after: record and byte counts, applicable-row non-null coverage, parser
   rejects, delivery and freshness, and preservation of existing fields. Check
   clock/timezone, initiator direction, duplicate/session behavior and byte delta
   semantics. Define and use numerical limits agreed before the pilot.
5. Roll back using the tested procedure on any owner-defined limit breach,
   delivery regression or unexpected data. Production requires separate
   approval. FM API reads are a different workstream and do not enable AMX
   attributes.

## Owner-approved local inputs

Both examples below are **synthetic test-only**, with reserved domains and fake
IDs. They do not authorize any actual service, source, threshold or deployment.
Files should be protected from unauthorized modification. The file's approval
flag is an owner attestation, not a cryptographic signature.

`owner_mapping.txt` is empty in this workspace. With owner approval, populate it
with UTF-8 JSON, or set `ETA_OWNER_MAPPING_FILE` to an approved local file:

```json
{
  "version": "test-v1",
  "owner_approved": true,
  "valid_from": "2025-01-01T00:00:00Z",
  "valid_until": "2030-01-01T00:00:00Z",
  "services": [
    {"domain": "approved.example.test", "service": "Test AI", "approval": "approved"},
    {"domain": "unapproved.example.test", "service": "Other AI", "approval": "unapproved"}
  ]
}
```

The current implementation uses **only exact outgoing stored SNI** with a
time-valid mapping. It rejects duplicate domains and conflicting observed
names. DNS alone, IP, fingerprints, generic application text and app IDs do
not identify an AI service. SNI is client-supplied and is an indication, not
proof that the destination is authentic. The selected flow evidence ID, field
source, flow observation window and mapping version accompany the indication.
Mapping expiry applies to both the observation and current time. Sample mode
does not classify. Unapproved does not mean malicious.

Optional upload-rate comparison is opt-in via `ETA_AI_BASELINES_FILE`, a local
UTF-8 JSON metadata export approved by the owner from a SIEM, NDR, endpoint or
AI gateway. No external service is queried. This narrow schema carries one
exact ETA flow evidence ID, a verified source instance ID, an SNI domain, exact
flow observation interval, an earlier baseline interval and its source evidence
IDs, sample readiness, an owner-approved threshold, and an attestation that
directional bytes are verified deltas. It uses selected-flow upload
**bytes/second**, not window-wide volume. For example:

```json
{
  "version": "test-baseline-v1",
  "owner_approved": true,
  "entries": [{
    "source": "siem",
    "source_export_id": "test-export",
    "flow_evidence_id": "synthetic-flow-id",
    "host_id": "synthetic-instance-id",
    "domain": "approved.example.test",
    "observation_start": "2027-01-01T01:00:00Z",
    "observation_end": "2027-01-01T01:01:00Z",
    "baseline_start": "2027-01-01T00:00:00Z",
    "baseline_end": "2027-01-01T00:30:00Z",
    "valid_until": "2027-01-02T00:00:00Z",
    "baseline_evidence_ids": ["synthetic-baseline-1", "synthetic-baseline-2"],
    "sample_count": 2,
    "minimum_samples": 2,
    "mean_tx_bytes_per_second": 10.0,
    "threshold_multiple": 3.0,
    "ready": true,
    "delta_counter_semantics_verified": true
  }]
}
```

The baseline source attests its own statistics and historical evidence; ETA
does not fetch or independently validate those external evidence IDs. The
operator must validate their host, service, units, completeness, time coverage,
freshness, deduplication and counter semantics before approval. ETA requires an
exact current flow ID, resolved instance ID, domain and observation times,
an earlier baseline ending before the selected dashboard window, a current
validity deadline, and a flow fully within that window. Duplicate matches,
missing or stale inputs, invalid configuration and unverified identity abstain.
An above-threshold result is **needs investigation**, not malicious. Below
threshold is not safe. No management-endpoint co-occurrence or
analyst-confirmed-malicious workflow is implemented; both remain unavailable.
Prompt injection, harmful prompt content and endpoint changes cannot be
established from encrypted flow metadata.

## Separate owner-run rollout and smoke test

After privacy remediation, review and explicit rollout approval, follow the
existing deployment process under the owner's change control; this task did not
deploy. Keep read-only and existing Precryption gates unchanged. Use a reserved
test mapping and an approved synthetic baseline in isolation, then verify the
bounded local Host Telemetry API and dashboard show mapping version, flow
evidence ID, observation window and source; separately test approved/unapproved
services, missing/conflicting names, expired mappings, mismatched host/window and
above/below-threshold results. Confirm no confirmed-malicious verdict is
fabricated, no existing records change, no unauthorized FM reads occur, and
privacy controls and delivery meet the owner-defined limits. Revert the
application and pilot configuration using the independently tested rollback if
checks fail. Live collection, FM settings and the running API have not been
verified by this offline change.
