# Phase 3C Part A: Finished test analysis

**MEASURED:** This analysis uses the preserved Phase 3B bridge capture, ground truth and SQLite `backup()` copy in `/tmp/eta-phase3b-evidence.S9uNr5WH`; it does not query or change the live database. The test ran from `2026-12-27T01:33:14Z` through `01:39:00Z`. The earlier raw spool snapshot is unavailable.

## Missing durations

**MEASURED:** DNS times below are the first captured query to the first captured response for the matching tuple; TLS is the observed SYN to the last captured FIN or RST. These are capture intervals, not a reconstruction of AMX timestamps. No DNS interval is below 1 ms.

| Container | Source port | Protocol | Captured interval (ms) |
|---|---:|---|---:|
| traffic_gen_1 | 40001 | DNS | 1.542 |
| traffic_gen_1 | 40002 | DNS | 2.751 |
| traffic_gen_1 | 40003 | DNS | 1.858 |
| traffic_gen_1 | 40004 | DNS | 2.248 |
| traffic_gen_1 | 40005 | DNS | 1.647 |
| traffic_gen_1 | 40006 | DNS | 1.469 |
| traffic_gen_1 | 40007 | DNS | 1.673 |
| traffic_gen_1 | 40008 | DNS | 1.371 |
| traffic_gen_1 | 40009 | DNS | 1.469 |
| traffic_gen_1 | 40010 | DNS | 1.430 |
| traffic_gen_2 | 50608 | TLS 2.3 | 10.209 |
| traffic_gen_2 | 40011 | DNS | 1.905 |
| traffic_gen_2 | 40012 | DNS | 1.511 |
| traffic_gen_2 | 40013 | DNS | 1.457 |
| traffic_gen_2 | 40014 | DNS | 1.320 |
| traffic_gen_2 | 40015 | DNS | 1.561 |
| traffic_gen_2 | 40016 | DNS | 2.072 |
| traffic_gen_2 | 40017 | DNS | 1.676 |
| traffic_gen_2 | 40018 | DNS | 1.499 |
| traffic_gen_2 | 40019 | DNS | 1.548 |
| traffic_gen_2 | 40020 | DNS | 3.446 |

**MEASURED:** TLS 2.3 (`172.20.0.3:50608`) has a 10.209 ms capture interval but its normalized record has identical start and end timestamps (`01:36:31.919Z`) and `duration_unavailable=true`. The raw source record is not available, so whether the equality arose at AMI/AMX export or normalization cannot be established.

**ASSUMED:** A captured DNS query/response interval is not necessarily identical to the exporter flow-duration definition. No cause for the equal normalized start/end timestamps is established.

## Two-record TLS tuples

**MEASURED:** Nine TLS tuples have two normalized records. All nine pairs have different aggregation identities; seven include a reversed-direction record and two have two forward-direction records. Two same-direction records have an equal end time, with one zero-duration record; they are not established as distinct, non-overlapping counter intervals. Record IDs are unique, which does not establish that the counters are disjoint.

**MEASURED:** The table compares capture IP-layer bytes after removing repeated same-timestamp/header signatures with the normalized TX/RX counters for each record. `F` means the record source is the container and `R` means it is the victim host. The units are not assumed equivalent: exporter byte-counter semantics and capture overhead are unverified.

| Container | Source port | Capture IP bytes outbound/inbound | Normalized records: direction TX/RX |
|---|---:|---:|---|
| traffic_gen_1 | 51768 | 2277 / 2682 | F 66/54; F 2431/2820 |
| traffic_gen_1 | 37554 | 2173 / 2566 | F 2365/2676; R 54/0 |
| traffic_gen_1 | 33402 | 2185 / 3034 | F 2377/3158; R 54/0 |
| traffic_gen_1 | 37584 | 2277 / 2682 | F 2497/2820; R 54/0 |
| traffic_gen_1 | 47600 | 2173 / 2566 | F 2365/2676; R 54/0 |
| traffic_gen_1 | 57434 | 2185 / 3034 | F 2377/3158; R 54/0 |
| traffic_gen_2 | 37910 | 936 / 2037 | F 996/2161; F 66/54 |
| traffic_gen_2 | 53392 | 948 / 2089 | F 1074/2227; R 54/0 |
| traffic_gen_2 | 32834 | 936 / 2037 | F 1062/2161; R 54/0 |

**MEASURED:** [eta_engine.py](../eta_engine.py#L1671) groups by source IP plus collector key/generation and sums non-overlapping records within each group. These nine pairs do not share that aggregation identity; different keys are not merged or deduplicated merely because they share a network tuple. [amx_processor.py](../amx_processor.py#L338) also skips overlaps within its session group.

**NOT EVALUATED:** Whether byte counters are double-counted across these separate identities. The capture IP-byte totals do not establish the exporter's byte-counting layer or whether small same-direction records overlap a larger record. Raw records and verified exporter counter semantics are required; do not label them definitively duplicate or disjoint.

## JA3 stability

| Container | Test TLS version | JA3 | Captured sessions with this JA3 |
|---|---|---|---:|
| traffic_gen_1 | TLS 1.3 | `b4033f0c770ac0da408e68af99006735` | 10/10 |
| traffic_gen_2 | TLS 1.2 | `add13fde14303c88fb75c76e506f1e2d` | 10/10 |

**MEASURED:** Each container's JA3 was constant across its ten test connections, and the two values differ. These observations identify the captured client profiles only; they are not a security verdict.

## Reproduction

**MEASURED:** The local analysis command was:

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python /tmp/eta-phase3b-evidence.S9uNr5WH/phase3c_part_a.py
```

**NOT EVALUATED:** Part A's no-double-counting confirmation remains open until the raw records and counter semantics are verified.