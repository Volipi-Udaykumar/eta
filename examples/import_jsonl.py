"""Import a completed JSON-lines file using an explicitly supplied field mapping."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from pydantic import ValidationError

from eta_engine import MetadataBatch, MetadataRecord

REQUIRED_FIELDS = {
    name for name, field in MetadataRecord.model_fields.items() if field.is_required()
}
MAX_LINE_BYTES = 1024 * 1024
BATCH_SIZE = 100


class ImportErrorDetail(ValueError):
    pass


def load_mapping(path: Path) -> dict[str, str]:
    mapping = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(mapping, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and v for k, v in mapping.items()
    ):
        raise ImportErrorDetail("Mapping must be a JSON object of target fields to source field names.")
    missing = REQUIRED_FIELDS - mapping.keys()
    unknown = mapping.keys() - MetadataRecord.model_fields.keys()
    if missing or unknown:
        raise ImportErrorDetail(f"Invalid mapping: missing={sorted(missing)}, unknown={sorted(unknown)}")
    if len(set(mapping.values())) != len(mapping):
        raise ImportErrorDetail("Each target field must map to a distinct source field.")
    return mapping


def import_file(
    path: Path,
    mapping: dict[str, str],
    exporter_id: str,
    source_kind: str,
    send: Callable[[MetadataBatch], dict[str, int]],
) -> dict[str, int]:
    totals = {"accepted": 0, "duplicates": 0, "dropped_unencrypted": 0}
    records: list[MetadataRecord] = []

    def flush() -> None:
        if not records:
            return
        batch = MetadataBatch.model_validate({
            "exporter_id": exporter_id, "source_kind": source_kind,
            "counter_mode": "delta", "records": records,
        })
        result = send(batch)
        if (
            set(result) != {"accepted", "duplicates", "dropped_unencrypted"}
            or any(type(value) is not int or value < 0 for value in result.values())
            or sum(result.values()) != len(records)
        ):
            raise ImportErrorDetail("Receiver returned invalid ingestion counts; replay the same file.")
        for key in totals:
            totals[key] += result[key]
        records.clear()

    with path.open("rb") as source:
        line_number = 0
        while True:
            line = source.readline(MAX_LINE_BYTES + 1)
            if not line:
                break
            line_number += 1
            if len(line) > MAX_LINE_BYTES:
                raise ImportErrorDetail(f"Line {line_number} exceeds the 1 MiB limit.")
            if not line.endswith(b"\n"):
                raise ImportErrorDetail(f"Line {line_number} is incomplete: a newline is required.")
            try:
                raw = json.loads(line)
                if not isinstance(raw, dict):
                    raise ImportErrorDetail("Expected a JSON object.")
                missing = [field for field in mapping.values() if field not in raw]
                if missing:
                    raise ImportErrorDetail(f"Missing mapped source fields: {', '.join(missing)}")
                if any(not isinstance(raw[mapping[field]], str) for field in ("started_at", "ended_at")):
                    raise ImportErrorDetail("Timestamps must be ISO 8601 strings with an explicit timezone.")
                record = MetadataRecord.model_validate({
                    target: raw[field] for target, field in mapping.items()
                })
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, ImportErrorDetail) as exc:
                raise ImportErrorDetail(f"Invalid record on line {line_number}: {exc}") from exc
            records.append(record)
            if len(records) == BATCH_SIZE:
                flush()
        if line_number == 0:
            raise ImportErrorDetail("The input file is empty.")
    flush()
    return totals


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_sender(url: str, token: str) -> Callable[[MetadataBatch], dict[str, int]]:
    parsed = urlsplit(url)
    if (
        parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment
        or not parsed.hostname
        or not (parsed.scheme == "https" or (
            parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        ))
    ):
        raise ImportErrorDetail("Receiver URL must use HTTPS or HTTP on localhost, without credentials or query.")
    opener = build_opener(NoRedirect())

    def send(batch: MetadataBatch) -> dict[str, int]:
        request = Request(
            url, data=batch.model_dump_json().encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with opener.open(request, timeout=30) as response:
                if response.status != 201:
                    raise ImportErrorDetail(f"Receiver returned HTTP {response.status}.")
                result = json.load(response)
        except HTTPError as exc:
            raise ImportErrorDetail(f"Receiver returned HTTP {exc.code}; no checkpoint was written.") from exc
        except URLError as exc:
            raise ImportErrorDetail(f"Receiver request failed: {exc.reason}") from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ImportErrorDetail("Receiver returned invalid JSON; replay the same file.") from exc
        if not isinstance(result, dict):
            raise ImportErrorDetail("Receiver returned an invalid response; replay the same file.")
        return result

    return send


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="Completed, immutable UTF-8 JSON-lines file")
    parser.add_argument("--mapping", type=Path, required=True, help="JSON object mapping target to source fields")
    parser.add_argument("--exporter-id", required=True, help="Stable receiver namespace for this exporter")
    parser.add_argument("--source-kind", choices=("demo", "live"), required=True)
    parser.add_argument("--counter-mode", choices=("delta",), required=True)
    parser.add_argument("--url", default="http://127.0.0.1:8000/api/v2/metadata")
    args = parser.parse_args()
    token = os.environ.get("ETA_API_TOKEN")
    if not token:
        parser.error("Set ETA_API_TOKEN to the receiver's bearer token.")
    try:
        mapping = load_mapping(args.mapping)
        result = import_file(args.file, mapping, args.exporter_id, args.source_kind, make_sender(args.url, token))
    except (OSError, ValueError, ValidationError) as exc:
        print(f"Import failed: {exc}. Earlier batches may have been accepted; replay the unchanged file.", file=sys.stderr)
        raise SystemExit(1) from exc
    print(json.dumps(result))


if __name__ == "__main__":
    main()
