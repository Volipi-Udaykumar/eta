# Live readiness: manual workflow

Do not use the demo traffic launchers, replay, generated telemetry or `curl -k`.
No live operation has been run as part of this change. Obtain the lab owner's
approved hostname, port, destination IPv4, client, monitored capture interface,
capture-visible client IPv4 and trust anchor first. A certificate must match the
hostname and its CA must already be readable in the client container. The IPv4
addresses must correspond to the same observation point; NAT can change them.

## Component-only starts

After the owner checks current service state and the logs, the existing documented
component wrappers can be run **on the ETA host** in separate terminals, from the
repository root. These commands start no traffic generators:

```sh
bash deploy/run_local_demo.sh api
bash deploy/run_local_demo.sh processor
```

The API wrapper loads the existing token file and starts `main.py` on loopback
port 8000, including the UI router. The processor wrapper uses its existing
collector SSH configuration and writes live data to the configured store. Check
that no other instance or lock owner is active before starting either component.
Neither command was executed by this change. Avoid `demo_ctl.sh start` and
`scripts/eta-demo.sh start`, which manage additional components or traffic.

## Capture and requests

On the approved Docker host, use the reviewed smoke script (it must be available
on that host). The output directory must not already exist. The optional final
argument is an **existing container-side** CA file; otherwise the existing
system CA bundle is used. It captures both directions before the first request,
uses SNI/hostname verification with the supplied destination IP, and makes five
separate HTTP/1.1 GETs, at least five seconds apart. Each attempt logs UTC start,
end, status and the client-side tuple. A TLS or HTTP failure remains a failure;
successful requests do not prove AMI visibility. There are no redirects or proxy.

```sh
bash scripts/live_https_smoke.sh traffic_gen_1 '<approved-hostname>' '<port>' \
  '<server-ipv4>' '<approved-interface>' '<client-ipv4-as-seen-by-capture>' \
  '<new-private-output-directory>' '<existing-ca-path-in-container>'
```

Use the retained capture and curl output to independently establish the five
tuples and UTC intervals. Do not equate container and capture tuples across
NAT without evidence. If handshakes are visible but exporter fingerprints are
missing, investigate AMI extraction and AMX export rather than inventing fields.

## Offline audit

Use a consistent, owner-authorized read-only receiver spool snapshot, including
any required SQLite WAL files; do not copy a live SQLite database without a
consistent snapshot procedure. Run the existing tool with the relevant real
ETA scope and baseline environment, a window covering capture **and delivery**,
and the observed source host:

```sh
.venv/bin/python scripts/live_readiness.py --db data/eta.sqlite3 \
  --host '<observed-source-ip>' --start '<UTC-start>' --end '<UTC-end>' \
  --spool-snapshot '<consistent-local-spool-snapshot>' \
  --evidence-snapshot '<owner-service-observations.json>' \
  --manifest '<observed-attempts.json>'
```

The manifest may be omitted for a pre-test report, but missing attempts cannot
pass. The script's help describes its manifest and service observations. A
service entry contains `status` (`healthy` or `unhealthy`), `observed_at` and
`evidence_ref`. For each attempt, `ami_extraction`, `amx_export` and
`collector_mapping` use the same tuple and UTC interval as capture and contain
an independently observed `fields` object. Mapping fields identify `raw_field`,
`stored_field`, `raw_value` and `stored_value`. Use `{"absent": true}` only when
the referenced evidence explicitly establishes absence; lack of evidence is
unknown, not absence. Record capture and UI values independently as shown in
the script help. No caller assertion or `live` label proves provenance.

The tool reads SQLite in `mode=ro`, bounds materialized rows and deadlines, and
matches spool bytes and session identity to stored record IDs. A match does not
prove causality or a complete spool. Fleet recent counts are live-labelled,
whereas field coverage is scoped to the requested hosts. RTT units in AMX are
assumed seconds and capture RTT is a different measurement. Five requests alone
cannot supply 20 inter-burst intervals. A baseline above 10,000 raw records is
not scored; narrower valid history or an independently validated bounded design
is needed, not truncation.

**Current limitation:** service and upstream extraction/export observations are
caller attestations, not independently authenticated by this offline tool.
Consequently it reports **NOT EVALUATED** even when assertions match; it cannot
currently certify READY. The operator must independently verify these stages.

## Focused tests (manual only)

These use temporary synthetic fixtures for software testing, never for live
analysis. They may create temporary SQLite databases when the owner runs them.

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q tests/test_live_readiness.py tests/test_coverage_detector.py
```