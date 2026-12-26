"""Send explicitly DEMO-labeled fixtures through the real HTTP receiver."""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

def synthetic_amx_details(host, scenario, anomalous):
    """Build deterministic AMX-shaped values for demo records only."""
    label = f"eta-hackathon-demo:{host}:{scenario}:{'anomaly' if anomalous else 'baseline'}"
    digest = hashlib.sha256(label.encode()).hexdigest()
    return {
        "ja3_hash": digest[:32],
        "ja3s_hash": hashlib.sha256((label + ":server").encode()).hexdigest()[:32],
        "tls_version": "TLS 1.3",
        "cipher_suite": "TLS_AES_128_GCM_SHA256",
        "cipher_suite_list": "1301",
        "tls_certificate_subject": "CN=simulated.eta-demo.invalid",
        "tls_certificate_issuer": "CN=simulated-eta-demo.invalid",
        "tls_server_name": "simulated.eta-demo.invalid",
        "tcp_flags": "24",
        "tcp_rtt": "0.012",
        "tcp_rtt_ms": 12.0,
    }


def original_records(now):
    records = []
    for host in ("10.0.5.50", "10.0.3.30"):
        for i in range(6):
            end = now - (timedelta(days=i) if i else timedelta(seconds=10))
            anomalous = host == "10.0.5.50" and i == 0
            destination = "198.51.100.40" if anomalous else "192.0.2.10"
            baseline_offset = i - 3
            records.append({
                "record_id": f"{host}-{end.isoformat()}",
                "src_ip": host,
                "dst_ip": destination,
                "dst_port": 443, "protocol": "TLS 1.3" if host == "10.0.5.50" else "HTTPS",
                "application": "Telemetry agent" if host == "10.0.5.50" else "Web portal",
                "started_at": (end - timedelta(minutes=30)).isoformat(),
                "ended_at": end.isoformat(),
                "tx_bytes": 500000 if anomalous else 600 + baseline_offset * 60,
                "rx_bytes": 1200 + baseline_offset * 120,
                "interval_mean": 60, "interval_samples": 30,
                "timing_std_dev": 0.02 if anomalous else 6.0 * (1 + baseline_offset * 0.05),
                **synthetic_amx_details(host, "primary" if host == "10.0.5.50" else "secondary", anomalous),
                "simulated_enrichment": {"provenance": "synthetic_hackathon_fixture"},
            })
    return records


def expanded_records(now, copies):
    """One host per case and copy; no packets are generated."""
    for group in range(copies):
        for case, name in enumerate(("Routine HTTPS", "Regular callbacks", "Known-peer upload",
                                     "Peer expansion", "New destination", "Combined indicators",
                                     "Exact thresholds", "Missing history"), start=1):
            host = f"10.240.{group}.{case}"
            for i in range(-5 if case != 8 else 0, 10):
                current = i >= 0
                end = now + (timedelta(days=i) if not current else -timedelta(seconds=30+i))
                dst = "192.0.2.10"
                if current and case in (4, 6):
                    dst = f"192.0.2.{10+i%5}"
                elif current and case == 5:
                    dst = "198.51.100.40"
                record = {
                    "record_id": f"{host}-{end.isoformat()}", "src_ip": host, "dst_ip": dst,
                    "dst_port": 443, "protocol": "HTTPS" if case == 1 else "TLS 1.3",
                    "application": name, "started_at": (end-timedelta(minutes=30)).isoformat(),
                    "ended_at": end.isoformat(), "rx_bytes": 100,
                    "tx_bytes": 50000 if current and case in (3, 6) else
                                10000 if current and case == 7 else 600,
                    "interval_mean": 60, "interval_samples": 10 if case == 8 else 30,
                    "timing_std_dev": 0.02 if current and case in (2, 6) else
                                      3 if current and case == 7 else 6,
                }
                anomaly = current and case in (2, 3, 4, 5, 6)
                record.update(synthetic_amx_details(host, f"case-{case}", anomaly))
                record["simulated_enrichment"] = {"provenance": "synthetic_hackathon_fixture"}
                yield record


def send(records, token, port=8000):
    payload = {
        "exporter_id": "synthetic-hackathon-demo", "source_kind": "demo",
        "counter_mode": "delta", "records": records,
    }
    request = Request(
        f"http://127.0.0.1:{port}/api/v2/metadata",
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urlopen(request, timeout=30) as response:
        print(response.read().decode())


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-groups", type=int, metavar="1..32",
                        help="Send eight scenario hosts per group instead of the original demo.")
    parser.add_argument("--port", type=int, default=8000, help="Local receiver port (default: 8000).")
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if args.case_groups is not None and not 1 <= args.case_groups <= 32:
        parser.error("--case-groups must be between 1 and 32")
    token = os.environ.get("ETA_API_TOKEN")
    if not token:
        raise SystemExit("Set ETA_API_TOKEN to the same value as the receiver.")
    now = datetime.now(timezone.utc)
    if not args.case_groups:
        send(original_records(now), token, args.port)
        print('Investigate with {"ip_address":"10.0.5.50","source_kind":"demo","use_llm":true}')
        return
    records = list(expanded_records(now, args.case_groups))
    for offset in range(0, len(records), 1000):
        send(records[offset:offset+1000], token, args.port)
    print(f"Sent {len(records)} synthetic observations for {8*args.case_groups} hosts. Reload inventory.")


if __name__ == "__main__":
    main()
