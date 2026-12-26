#!/usr/bin/env python3
import ipaddress
import json
import re
import sqlite3
import sys

SPOOL = "/var/lib/eta-amx/spool.sqlite"

MAC = re.compile(
    r"(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{12}"
)
NUMBER = re.compile(r"-?\d+(?:\.\d+)?")
TIMESTAMP = re.compile(
    r"\d{4}[-:]\d{2}[-:]\d{2}[ T]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
SAFE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
SAFE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")

addresses = {}


def alias(kind, value):
    key = (kind, value)
    if key not in addresses:
        count = sum(existing[0] == kind for existing in addresses) + 1
        addresses[key] = f"<{kind}_{count}>"
    return addresses[key]


def address(value):
    try:
        return alias("IP", str(ipaddress.ip_address(value)))
    except ValueError:
        pass
    if MAC.fullmatch(value):
        return alias("MAC", value.lower().replace("-", ":"))
    return None


def clean(value, field="", session=False):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if not isinstance(key, str) or not SAFE_NAME.fullmatch(key):
                raise ValueError("Unsupported field name; refusing to print.")
            result[key] = clean(item, key, session)
        return result

    if isinstance(value, list):
        return [clean(item, field, session) for item in value]

    if value is None or isinstance(value, bool):
        return value

    address_field = bool(
        re.search(r"(^|_)(ip|ipv4|ipv6|mac)($|_)", field.lower())
    )

    if isinstance(value, (int, float)):
        return type(value)(0) if address_field else value

    if not isinstance(value, str):
        raise ValueError("Unsupported value type; refusing to print.")

    masked = address(value)
    if masked is not None:
        return masked
    if address_field:
        return "<redacted>"
    if TIMESTAMP.fullmatch(value) or NUMBER.fullmatch(value):
        return value
    if session and SAFE_ID.fullmatch(value):
        return value

    known_labels = {
        "https", "http", "dns", "ssh", "tcp", "udp",
        "classification-unknown", "unknown tcp", "unknown ssl",
        "tls", "tls 1.0", "tls 1.1", "tls 1.2", "tls 1.3",
    }
    if value.strip().lower() in known_labels:
        return value

    return "<redacted>"


def main():
    db = sqlite3.connect(f"file:{SPOOL}?mode=ro", uri=True)
    try:
        db.execute("BEGIN")
        candidates = db.execute(
            """
            SELECT r.session_key, s.generation
            FROM flow_records AS r
            JOIN flow_sessions AS s ON s.session_key = r.session_key
            GROUP BY r.session_key, s.generation
            HAVING COUNT(*) >= 2
            ORDER BY MAX(r.seen) DESC
            """
        )

        for key, generation in candidates:
            identity = json.loads(key)

            # The receiver uses a record hash when the exporter provides no ID.
            if (
                not isinstance(identity, list)
                or len(identity) != 7
                or not isinstance(identity[1], list)
                or len(identity[1]) != 2
                or identity[1][0] != "id"
            ):
                continue

            if not isinstance(generation, str) or not re.fullmatch(
                r"[0-9a-fA-F]{32}", generation
            ):
                raise ValueError("Unexpected generation format.")

            rows = db.execute(
                """
                SELECT id, seen, body
                FROM flow_records
                WHERE session_key = ?
                ORDER BY seen DESC, id DESC
                LIMIT 2
                """,
                (key,),
            ).fetchall()

            rows.reverse()
            records = []
            for row_id, seen, body in rows:
                record = json.loads(body)
                if not isinstance(record, dict):
                    raise ValueError("Spool record is not a JSON object.")
                records.append({
                    "spool_record_id": row_id,
                    "seen": seen,
                    "record": clean(record),
                })

            output = {
                "session_key": json.dumps(
                    clean(identity, session=True), separators=(",", ":")
                ),
                "generation": generation,
                "records": records,
            }
            print(json.dumps(output, indent=2, allow_nan=False))
            return

        raise ValueError("No matching session with two records was found.")
    finally:
        db.close()


if __name__ == "__main__":
    try:
        main()
    except (sqlite3.Error, ValueError, TypeError, UnicodeDecodeError):
        print(
            "Unable to safely extract two records. Check spool access, "
            "schema, and whether a matching session exists.",
            file=sys.stderr,
        )
        sys.exit(1)
