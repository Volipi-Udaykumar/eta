# Isolated encrypted Docker traffic and pure-live projection

This is an **operator-run** lab workflow. It does not create containers, install
packages, copy scripts, start services, or generate traffic automatically. Do
not run the test wrappers against a real service. The server must be owner
approved, reachable from the selected client over an AMI-monitored path, and use
a certificate validated by an explicitly supplied CA. No client script disables
verification. The separate PKI utility creates an isolated lab CA only when an
operator explicitly runs it.

The `malicious` wrapper is intentionally limited to a harmless anomalous-cadence
pattern: repeated HTTP GETs to the approved sink. It sends no exploit, payload,
command, upload, C2 protocol, malware, or exfiltration. These are real observed
network sessions with a test-generated pattern, not synthetic AMX metadata.

## 1. Decide and verify the approved endpoints

The prepared workaround is an owner-authorized, short-lived private lab CA with
an IP-SAN server certificate. It preserves normal certificate-chain and
hostname/IP validation: the client is explicitly given only the CA certificate
using `curl --cacert`; no `--insecure`, `-k`, or OS-wide trust-store changes are
used. The CA is private to this lab and should not be used for other services.

The selected path is `traffic_gen_1` on the Docker VM to the TLS sink on the
existing victim VM host at `10.0.1.254`, port `18080`. This encrypts the
container-to-host-service session over the existing VM-to-VM path; it is not
direct container-to-container routing between the separate `172.20.0.0/22` and
`172.21.0.0/22` bridges. The server only accepts the client source IP it
actually observes; confirm that source and the capture interface from host logs
before running the client. If the requirement is specifically container-to-
container termination, network routing/bridge authorization is still needed;
do not bridge the Docker networks or disable TLS verification as a workaround.

Generate PKI material on a trusted operator machine. The output directory must
not already exist. The script creates a 30-day CA and server identity, verifies
the chain plus DNS/IP SANs, and sets private-key permissions. Keep `lab-ca.key`
offline/private; transfer only `lab-ca.crt` to the Docker host and only
`server.crt`/`server.key` to the victim VM using the existing pinned-host-key
SSH/SCP process. Do not copy a private key into a client container or the repo.

```sh
.venv/bin/python scripts/create_live_tls_pki.py \
  --server-ip 10.0.1.254 --hostname eta-sink.test \
  --output /tmp/eta-live-tls-pki
```

The sink script requires Python 3 on the approved **server** host and the
matching certificate/key files there. It only returns 204 for `GET /`, restricts
connections to the configured client IP, supports TLS 1.2+ and stops after its
request cap. It rejects POST.

After securely transferring the public `lab-ca.crt` to the correct Linux Docker
host, the owner may manually copy the client scripts and CA to the approved
already-running container. The helper does not copy private keys, start the
sink, or send requests:

```sh
ETA_DOCKER_HOSTNAME='<approved-hostname>' \
  bash scripts/copy_live_tls_tools.sh --approve-copy \
    --ca-file /path/on/docker-host/lab-ca.crt traffic_gen_1
```

The helper refuses remote Docker contexts, unexpected container images,
commands, mounts, stopped containers, wrong bridge subnets and other names. A
copy is still an owner-approved container modification; it has **not** been run.

## 2. Start the TLS sink on the victim VM host

After transferring the sink script and leaf certificate/key to the victim VM
using its pinned SSH host key, start it there. Use the source IP the server
actually sees for `traffic_gen_1` (historical lab observations show
`10.0.1.87`; confirm before running):

```sh
python3 /home/ubuntu/eta-demo/live_tls_server.py \
  --bind 10.0.1.254 --port 18080 \
  --client '<client-ip-as-seen-by-server>' \
  --cert /home/ubuntu/eta-demo/server.crt \
  --key /home/ubuntu/eta-demo/server.key \
  --max-requests 100
```

## 3. Run one traffic profile from the selected client

Run one script at a time inside the existing client container. `curl -q` ignores
curl configuration; the scripts enforce HTTP/1.1, no proxy, no redirects,
certificate verification, a bounded timeout, fixed request limits, and per-request
UTC timestamps. The approved DNS hostname is preserved for SNI and certificate
hostname verification while `--resolve` pins its actual server IPv4 address.

```sh
sh /tmp/eta-live-tools/live_tls_normal.sh \
  eta-sink.test 18080 10.0.1.254 /tmp/eta-live-tools/lab-ca.crt /

sh /tmp/eta-live-tools/live_tls_malicious.sh \
  eta-sink.test 18080 10.0.1.254 /tmp/eta-live-tools/lab-ca.crt /
```

Normal profile: five distinct verified GET connections, 30 seconds apart.
Anomalous profile: 21 distinct verified GET connections, three seconds apart
(20 real inter-request gaps). Do not use the anomalous cadence unless explicitly
approved. A request failure is recorded as failure, not silently retried. The
server certificate chain/hostname verification, HTTP response, source/destination
ports and timestamps must be checked in the logs and monitored capture. Do not
infer AMI/AMX fields from curl output.

## Container sink and 50-client test (26 December 2026)

The operator approved a temporary port on `10.0.1.254:18080` forwarding to
`victim_gen_1` at `172.21.0.2:18080`. A source-filtered user-space TCP
forwarder accepted only `10.0.1.87` and forwarded encrypted bytes unchanged;
TLS terminated inside `victim_gen_1`. No bridge, route, or firewall changes were
made. The VM saw source `10.0.1.87`; the container sink saw the forwarding
host's bridge address `172.21.0.1`. These are separate TCP legs; do not infer
the original container IP or original five-tuple from the sink-side socket.

The normal pilot from `traffic_gen_1` succeeded five times. A later test
preflighted all 50 clients, then ran five verified GETs per client in batches
of at most ten clients; all profiles reported success. The anomalous profile
was not run. The two bounded capture sessions used a 100-packet cap and may
not cover every request. UCT-V was active and configured to mirror `ens3`,
but forwarding/mirroring configuration is not proof of AMI/AMX delivery.
The main ETA database had no fresh live-labelled rows since this test began,
and the local processor was not running when checked. No pure-live database
was created; observed network success is not a detection/readiness result.

The temporary forwarding process, capture, and in-container sink were stopped
after testing, and the victim container's 32 MiB/64 MiB limits were restored.
The Python package and copied client scripts, public CA, server certificate and
private server key remain in their respective containers. Review their retention
and protect the server key. The 50-client runner requires explicit approval,
a matching public CA in every client, and a fresh verified preflight. It has not
been validated for 50 simultaneous clients: its maximum parallelism is ten.
The fast-cadence profile consumes 22 sink requests per client including
preflight; 50 clients therefore require at least 1,100 sink requests, plus any
earlier checks, and enough runtime. Never start the older demo launchers for
this workflow: they use unverified TLS and include upload personas.

## Normal AMX-to-dashboard pilot (26 December 2026)

With the same approved container sink and source-filtered forwarder, one
verified preflight and five normal verified GETs completed between 06:54:22 and
06:56:26 UTC. All six returned HTTP 204; the sink logged TLS 1.3. A bounded
capture on the victim VM's `ens3` recorded the six original-leg source ports
40284, 40296, 37840, 33886, 37824 and 45802. The capture showed duplicate
packets, so packet counts must not be interpreted as unique requests.

The collector exported matching AMX records for `10.0.1.87` to
`10.0.1.254:18080`. All six source ports appeared in the pure-live projection
and its loopback API by 06:57:26 UTC. They are the NAT/forwarder-facing leg,
not the separate `172.21.0.1` sink-side sockets. Projected timing statistics
were NULL; no timing was inferred from the request schedule. Baseline status
`READY` means sufficient prior projected rows, not benign classification or
a detection verdict. Other traffic is present in the projection because the
existing scope permits some classified records to bypass route restrictions.
The processor warned that several main-store host analyses, including
`10.0.1.87`, were NOT EVALUATED because historical baselines exceeded the
10,000-record limit. Main-dashboard bounded-window requests also exceeded
their analysis limit; no complete main-store verdict was established.

The pilot used `--no-triage`, then stopped its processor, forwarder, sink and
capture. The dashboard can continue reading the retained projection, whose last
update time does not establish that collection remains active. Processor byte
counters retain their documented unverified delta assumption; neither this
test nor the capture establishes complete ongoing collection.

## 4. Separate pure-live SQLite database

The processor accepts `--pure-live-db PATH` or `ETA_PURE_LIVE_DB=PATH`. This is
an optional **second** database. Only normalized, actual AMX spool records that
ETA classifies as encrypted/verified, pass the configured live scope, and have
valid session identity are sent to it. The implementation refuses the ETA
source database path and refuses existing databases with unrelated tables. It
stores an allowlist of traffic counters, observed TLS version, optional measured
timing, computed duration/rate/peer count, an eligibility bit, and prior-only
destination/protocol/rate baselines. RTT and JA3/JA3S fingerprints are not
stored in either table. It contains no geo, ASN, instance, or other enrichment
columns. Missing observations remain SQL NULL. No values are backfilled from
curl, packet capture, intended cadence, or certificate files.

To enable it on a later **owner-approved processor start**, set a new path in the
processor's environment; do not use the old ETA database path:

```sh
export ETA_PURE_LIVE_DB='<new-database-path-outside-the-source-DB>'
bash deploy/run_local_demo.sh processor
```

That command is shown for manual use only. The processor will initialize the
new file when it starts; this document has not created the file. Historical rows
already in ETA storage are not backfilled by default, preserving provenance.
Check the existing source database first so the second path is definitely
separate. Baselines are computed only from prior verified live rows, capped at
10,000 rows and the byte budget. Incomplete/over-limit baselines retain NULL
summaries and a `NOT_EVALUATED` reason.

The component launcher and dashboard controller default both the dashboard API
and processor to `data/pure-live.sqlite3`. Set `ETA_PURE_LIVE_DB` to the same
different path for both to use a specific existing projection, or explicitly set
it to an empty value to disable the projection. Restart both components after
changing the setting. The dashboard's separate pure-live panel reads an
unfiltered latest-row sample from that database in read-only mode. The
main dashboard below it still reads the original database. The sample and the
projection-health counters do not prove complete collection. A field with no
exported source remains NULL; in particular the present AMX normalizer does not
produce timing statistics, and a request pattern does not fabricate them.

For a pilot that must avoid model calls and collector spool marking, invoke the
processor with `--no-triage`. It still ingests records into the main database,
updates the projection, and performs deterministic analysis; it does not save
triage reports. The usual behavior remains the default without this option.

## Focused tests

```sh
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider -q \
  tests/test_eta_live_store.py tests/test_amx_processor.py
```

These tests use isolated temporary fixtures, including temporary certificates;
they do not send traffic or access the production database. The current focused
test run passed. No containers were modified and no live traffic was generated.
