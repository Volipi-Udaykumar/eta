# Window indicator smoke check: prepared, not executed

**Status: BLOCKED / NOT EVALUATED.** This is a plan for a future, explicitly
owner-authorized lab check, not an instruction to run it now. No traffic,
capture, readiness check, deployment, service change or detector validation was
performed for this document.

Collector freshness and the `trusted_amx` marker do **not** establish verified,
replay-resistant AMX provenance. There is also no authenticated proof of
complete windows or of scoped workload identity. A fresh collector, matching
records, a `live` label, or a session ID does not close these gaps. Do not
execute this smoke check or claim detector validation until engineering has
independently resolved and evidenced all of them, and the lab owner has given
new, explicit authorization for the exact plan. An unknown or failed gate is
a stop, not a pass. The existing [readiness tool](../scripts/live_readiness.py)
cannot certify READY: its upstream and service observations are caller
attestations, and it reports NOT EVALUATED even when they match.

## Current implementation boundary

The scoring engine exposes separate per-protocol/application window results,
but all three live results currently abstain: there is no verified live input
adapter. The processor does not persist or publish these new results. The
detector calculations can currently be exercised only with explicitly synthetic
in-memory fixtures, which must not be used as live evidence. The existing
collector requires byte counters when normalizing a record; it cannot represent
an unobserved counter as SQL NULL. Preserving unknown live counter values needs
a separate schema and ingestion change before byte-based live scoring.

For offline fixtures, `WindowConfig` controls baseline minimum/maximum windows
(defaults 20/720), raw record cap (default and hard maximum 10,000), volume
robust-Z threshold (3.5), forest score threshold (-0.6), seed (42), tree count
(100; maximum 500), minimum novel peers (1), and explicit internal CIDRs
(none by default). These are not live operator settings. The volume score uses
flow counts, median and MAD; zero MAD means NOT EVALUATED, with no division or
invented score. The seeded Isolation Forest fits only prior windows and uses
flow count, observed bytes and distinct peers; its score is not a probability.
The peer comparison covers the specified prior windows, not all past time.
Missing CIDRs or feature values cause dependent checks to abstain. A complete
empty fixture window can have zero counts only because the fixture explicitly
marks it complete; no SQL absence is interpreted as live coverage.

## Before any future authorization

1. Engineering must document the verified replay-resistant provenance chain,
   authenticated window boundaries and completeness, and authenticated
   workload identity and scope, with independent evidence references and an
   owner-approved method for checking each. Re-review this plan and current
   implementation after those changes; this document does not assert that the
   proposed indicators, fields, thresholds, or UI are currently implemented.
2. Record the written approval, operator, change window, expiry and stop contact;
   permitted client/workload and internal destinations; hostname, port, server
   IP, monitored interfaces, capture points, and any NAT mappings; limits on
   request count, rate, concurrency and duration; and privacy, retention and
   cleanup requirements. Validate access and certificate/trust configuration
   without bypassing certificate or hostname verification. Do not change
   services or configurations unless separately authorized.
3. Agree in advance on the indicator implementation and version, window size
   and boundaries, baseline requirements, measured feature definitions,
   thresholds, expected outcomes and evidence for each scenario. Confirm that
   the intended session scope and UI actually expose the relevant data. The
   current session is best-effort, bounded and explicitly unverified; its scope
   is fixed in the current implementation and its record limits can omit data.
   If the approved path is outside that scope, do not silently substitute one.
4. Arrange secure read-only access to the relevant raw receiver spool,
   normalized store, session API and UI, and to independent AMI/AMX and
   collector observations. Use an owner-authorized consistent SQLite snapshot,
   including WAL state where required; do not copy a live database as if it
   were a consistent snapshot. Never insert fixtures, synthetic history or
   manufactured evidence into live stores.

## Proposed execution, only after all gates are independently closed

* A readiness **request** to review the plan or read local status is not the
  smoke workload. The offline readiness tool reads supplied snapshots and
  attestations; it does not send workload traffic and cannot grant readiness.
  Conversely, even a single HTTPS preflight to the destination is real network
  traffic: authorize, timestamp, capture and account for it separately from
  the measured workload. Do not call it a traffic-free readiness check.
* For approved HTTPS, use the authorized hostname and an existing trusted CA,
  with certificate chain **and hostname** verification, SNI and the intended
  destination IP. Never use `curl -k` or disable verification; a TLS, hostname
  or HTTP failure is a failed attempt, not a successful sample. No proxy or
  redirects unless explicitly included in a revised approved plan.
* The existing [HTTPS smoke script](../scripts/live_https_smoke.sh), described
  in [live readiness](LIVE_READINESS.md), starts capture before making five
  separate certificate-verifying HTTP/1.1 GETs, at least five seconds apart;
  it needs an existing container-side CA and a new private output directory.
  It logs client tuples, UTC start/end, HTTP and verification results and writes
  a capture. It sends traffic and invokes capture; merely reviewing it does
  neither. Five spaced requests are not necessarily a burst and are not
  enough to demonstrate all indicators. Do not change its cadence or launch
  additional workload without a separately reviewed and approved bounded plan.
* If a future plan needs a different volume or multiple destinations, specify
  and approve that workload separately, including safe limits and rollback/stop
  conditions. Abort on failed certificate verification, unexpected destination,
  capture failure, lost provenance/completeness evidence, or scope mismatch.
  Preserve failures and partial results; do not retry outside the approved limit.
* Keep the authorized session active while collecting its read-only API and UI
  observations; the current live session page is unavailable after stopping.
  Account for pagination and truncation rather than assuming one page is all
  records. A session start/stop changes session state and requires explicit
  authorization; API visibility itself is not proof of provenance.

## Correlation and evidence ledger

Record UTC with timezone, clock sources and measured clock uncertainty at each
observation point. For **every** preflight and workload request, record an
attempt ID, client start/end, TLS verification and HTTP/exit results, and the
directional TCP five-tuple (source IP/port, destination IP/port, transport).
Capture independently at the approved interface and reference packet/frame
numbers and UTC intervals. Record the tuple and interface separately at the
client, each pre/post-NAT observation point, and the collector. Associate NAT
translations only with independently observed mapping evidence and time
intervals; otherwise mark the association unknown. Do not assume container,
host, capture and AMX tuples are identical.

For each attempt build the following ledger; use immutable, access-controlled
evidence references (snapshot identifier and record/row ID, API response and
page, screenshot/time, or capture and frame numbers), not inferred values.
Record delivery/observation times as well as flow times, mapping rules, and any
clock uncertainty. One raw AMX record may represent a flow update rather than
one request; report ambiguous or multiple matches rather than forcing a match.

| Attempt and observed tuple/time | Capture ref | Raw AMX ref and exporter/session/record identity | Normalized store ref and `record_id` / `evidence_id` | Session API ref and `live_session_id` / `flow_id` | UI ref | Match / discrepancy / unknown |
|---|---|---|---|---|---|---|
| _per attempt, including preflight_ | _frames_ | _snapshot + raw record_ | _snapshot + row_ | _response + page_ | _view + time_ | _independent reason and NAT evidence_ |

Compare tuples, intervals, IDs and the fields actually observed at each stage;
record raw-to-normalized mapping and units. Do not fill missing AMX fields from
capture or UI. Explicitly report unmatched, missing, ambiguous, duplicated,
late and truncated items **at each stage**, including records with no matching
request; distinguish absence proven by evidence from unknown. Report counts
and denominators for attempts, captured attempts, raw matches, normalized
matches, session API matches and UI matches, plus the outstanding IDs and
evidence references. In the current implementation the live endpoint is
`/api/local/flows` with an active `live_session_id`; it returns unverified
session observations, and `analysis_status` is `not_evaluated`. Record the
actual response and UI state rather than treating the endpoint as validation.

## Indicator-specific expectations

These are hypotheses to pre-register against the implemented detector, not
promises that a particular request pattern triggers a result.

| Indicator | Necessary evidence and interpretation |
|---|---|
| Volume | Only a suitably approved, measured burst is intended to exercise volume. Record window-aligned counts/bytes, baseline, threshold and complete-window evidence. The five spaced smoke requests alone do not establish a burst. |
| Peer novelty | Establish known and new **internal** destinations for the same authenticated workload and relevant scope using complete, prior evidence; record both destination sets, timing and mapping. A burst to one endpoint does not test novelty, and missing history is not proof a peer is new. |
| Rare behavior | Establish sufficient complete prior windows for the same authenticated scope, no current-window leakage, the model/version and feature inputs, training provenance, scoring output and threshold. Insufficient history, missing model evidence or incomplete windows means not evaluated, not a rare-behavior pass. |

For every scenario include baseline and current window boundaries, input and
output evidence references, actual indicator value, threshold, evaluation or
abstention reason and discrepancies from the pre-registered expectation.
An indicator is at most **suspicious**, not a determination of maliciousness
or compromise. An absent indicator is not proof of benign activity.

## Final report template

* Authorization, dates, responsible operator, approved scope/limits and
  independent engineering gate evidence: _references or unresolved_;
  implementation/model versions: _references_.
* Readiness and workload separately: _checks, preflight and request IDs,
  UTC times, verification results and counts_; any aborts and cleanup evidence.
* Observation points, clock uncertainty, NAT evidence and per-attempt ledger:
  _references_; stage counts, unmatched/ambiguous IDs, truncation and gaps.
* Each indicator: _expected vs observed, window and baseline evidence,
  model/threshold where applicable, evaluation or abstention, limitations_.
* Conclusion: _NOT EVALUATED while any gate remains unresolved; otherwise
  report only the narrowly supported smoke observations, with unresolved gaps_.
  Never replace unknown provenance, completeness or identity with a passing
  label, and never describe a suspicious indicator as malicious.