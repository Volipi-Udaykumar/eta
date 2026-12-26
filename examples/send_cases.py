"""Replay the benchmark and complementary GISO cases through demo ingestion."""

import os

from eta_engine import utc_now
from examples.benchmark_model import SCENARIOS, make_batch
from examples.send_demo import send


def case_records(now):
    cases = [(s.name, s) for s in SCENARIOS]
    routine = next(s for s in SCENARIOS if s.name == "routine_tls")
    cases.extend((name, routine) for name in (
        "cold_start_tunnel", "known_peer_fanout", "new_ldap", "new_kerberos", "routine_ldap",
    ))
    for number, (name, scenario) in enumerate(cases, 1):
        ip = f"10.241.0.{number}"
        rows = [r.model_dump(mode="json") for r in make_batch(scenario, now).records]
        current = rows[-1]
        if name == "cold_start_tunnel":
            rows = [current]
            current.update(tx_bytes=500000, rx_bytes=0)
        elif name == "known_peer_fanout":
            # History sees one peer per hour, but has seen both addresses before.
            rows[0]["dst_ip"] = "192.0.2.11"
            rows.append({**current, "dst_ip": "192.0.2.11", "record_id": "second-current"})
        elif name in {"new_ldap", "new_kerberos", "routine_ldap"}:
            for row in rows if name == "routine_ldap" else [current]:
                row.update(protocol="KERBEROS" if name == "new_kerberos" else "LDAP",
                           dst_port=88 if name == "new_kerberos" else 389)
        elif name == "established_health_check":
            # Periodic but below the dashboard's minimum of 20 measured intervals.
            current["interval_samples"] = 19
        for row in rows:
            row.update(src_ip=ip, application=name, record_id=f"{ip}-{now.isoformat()}-{row['record_id']}")
        yield ip, name, rows


def main():
    token = os.environ.get("ETA_API_TOKEN")
    if not token:
        raise SystemExit("Set ETA_API_TOKEN to the same value as the receiver.")
    cases = list(case_records(utc_now()))
    send([row for _, _, rows in cases for row in rows], token)
    for ip, name, _ in cases:
        print(f"{ip:15} {name}")


if __name__ == "__main__":
    main()
