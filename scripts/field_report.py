#!/usr/bin/env python3
"""Which AMX fields do we really receive, and in what format? Reads the Mac database only; changes nothing."""
import argparse, json, sqlite3, sys
from collections import Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from eta_engine import MetadataRecord
from eta_rules import moment, version, weak_cipher

FIELDS = ("application", "tls_version", "cipher_suite", "cipher_suite_list", "ja3_hash", "ja3s_hash", "ja4_hash", "tls_server_name",
          "tls_certificate_subject", "tls_certificate_issuer", "tls_validity_not_before", "tls_validity_not_after",
          "dns_query_name", "dns_reply_code", "dns_ttl", "tcp_flags", "tcp_rtt", "http_host", "http_user_agent", "http_uri")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(ROOT / "data/live/eta.sqlite3"))
    args = parser.parse_args()
    db = sqlite3.connect(Path(args.db).resolve().as_uri() + "?mode=ro", uri=True)
    groups, have, samples = Counter(), Counter(), {}
    for (text,) in db.execute("SELECT record_json FROM metadata WHERE source_kind='live' ORDER BY rowid DESC LIMIT 60000"):
        r = MetadataRecord.model_validate_json(text)
        group = "DNS" if r.is_dns else "TLS" if r.encrypted else "Other"
        groups[group] += 1
        for f in FIELDS:
            v = getattr(r, f)
            if v is not None:
                have[group, f] += 1
                samples.setdefault(f, Counter())[str(v)[:60]] += 1
    print("Newest records checked:", ", ".join(f"{g} {n:,}" for g, n in groups.items()))
    print(f"\n{'field':<26}{'TLS':>8}{'DNS':>8}{'Other':>8}   most common values")
    for f in FIELDS:
        cells = "".join(f"{have[g, f] / groups[g]:>8.0%}" if groups[g] else f"{'-':>8}" for g in ("TLS", "DNS", "Other"))
        print(f"{f:<26}{cells}   {'; '.join(v for v, _ in samples.get(f, Counter()).most_common(3)) or 'never received'}")
    print("\nCan the new checks read these formats?")
    for name, field, read in (("TLS version", "tls_version", version), ("Cipher", "cipher_suite", weak_cipher), ("Certificate end date", "tls_validity_not_after", moment)):
        values = samples.get(field, Counter())
        bad = [v for v in values if read(v) is None]
        print(f"  {name:<22}" + ("never received" if not values else "yes" if not bad else "NOT ALL, for example: " + "; ".join(bad[:4])))


if __name__ == "__main__":
    main()
