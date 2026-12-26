"""Read-time metadata evidence, never an alternative threat verdict."""

import json
import math
import os
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from typing import Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from eta_engine import MetadataRecord
from eta_identity import transport_protocol

MATCH_TOLERANCE_SECONDS = 2
FM_CACHE_SECONDS = 300
FIELDS = {
    "src_ip": "src_ip", "src_port": "src_port", "dst_ip": "dst_ip", "dst_port": "dst_port",
    "protocol": "protocol", "application": "application", "application_id": "application_id",
    "session_start": "started_at", "session_end": "ended_at",
    "tx_bytes": "tx_bytes", "rx_bytes": "rx_bytes",
    "dns_name": "dns_query_name", "dns_reply_code": "dns_reply_code", "dns_ttl": "dns_ttl",
    "http_response_code": "http_response_code",
    "src_ip_scope": "src_ip_scope", "src_ip_asn": "src_ip_asn", "src_ip_country": "src_ip_country",
    "dst_ip_scope": "dst_ip_scope", "dst_ip_asn": "dst_ip_asn", "dst_ip_country": "dst_ip_country",
    "dst_asn_name": "dst_asn_name",
    "tls_version": "tls_version", "cipher": "cipher_suite", "cipher_suite_list": "cipher_suite_list",
    "tls_certificate_subject": "tls_certificate_subject", "tls_certificate_issuer": "tls_certificate_issuer",
    "tls_validity_not_before": "tls_validity_not_before", "tls_validity_not_after": "tls_validity_not_after",
    "flags": "tcp_flags", "ja3": "ja3_hash", "ja3s": "ja3s_hash", "ja4": "ja4_hash",
    "tcp_rtt_ms": "tcp_rtt_ms", "tls_server_name": "tls_server_name",
}
TLS_FIELDS = {"ja3", "ja3s", "ja4", "cipher", "cipher_suite_list", "tls_version", "tls_server_name",
              "tls_certificate_subject", "tls_certificate_issuer", "tls_validity_not_before",
              "tls_validity_not_after"}
NON_TCP_FIELDS = {"ja3", "ja3s", "tcp_rtt_ms"}
KNOWN_NON_TCP_PROTOCOLS = {
    "UDP", "QUIC", "ICMP", "ICMPV6", "SCTP", "IGMP", "GRE", "ESP", "AH",
    "17", "1", "58", "132", "2", "47", "50", "51",
}
GEO_FIELDS = {
    "src_ip_asn": ("src_ip_asn_status", "src_ip_geoip_source"),
    "src_ip_country": ("src_ip_country_status", "src_ip_geoip_source"),
    "dst_ip_asn": ("dst_ip_asn_status", "dst_ip_geoip_source"),
    "dst_ip_country": ("dst_ip_country_status", "dst_ip_geoip_source"),
    "dst_asn_name": ("dst_ip_asn_status", "dst_geoip_source"),
}
FM_FIELDS = {"ja3_hash", "ja3s_hash", "tcp_rtt_ms", "dns_query_name", "tls_version", "cipher_suite",
             "tcp_flags", "application", "tls_server_name"}


class FMObservation(BaseModel):
    model_config = ConfigDict(extra="ignore")
    src_ip: str
    src_port: int = Field(strict=True, ge=0, le=65535)
    dst_ip: str
    dst_port: int = Field(strict=True, ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=64)
    started_at: datetime
    source_kind: Literal["live", "demo", "test"] | None = Field(
        default=None, validation_alias=AliasChoices("source_kind", "data_source"),
    )
    simulation: bool | None = Field(
        default=None, strict=True, validation_alias=AliasChoices("simulation", "is_simulated"),
    )
    ja3_hash: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{32}$")
    ja3s_hash: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{32}$")
    tcp_rtt_ms: float | None = Field(default=None, strict=True, ge=0, allow_inf_nan=False)
    dns_query_name: str | None = Field(default=None, min_length=1, max_length=253)
    tls_version: str | None = Field(default=None, min_length=1, max_length=64)
    cipher_suite: str | None = Field(default=None, min_length=1, max_length=1024)
    tcp_flags: str | None = Field(default=None, min_length=1, max_length=64)
    application: str | None = Field(default=None, min_length=1, max_length=80)
    tls_server_name: str | None = Field(default=None, min_length=1, max_length=253)

    @model_validator(mode="before")
    @classmethod
    def consistent_source(cls, value):
        if isinstance(value, dict):
            for first, second in (("source_kind", "data_source"), ("simulation", "is_simulated")):
                if value.get(first) is not None and value.get(second) is not None and value[first] != value[second]:
                    raise ValueError("Conflicting metadata source markers.")
        return value

    @field_validator("started_at")
    @classmethod
    def aware_time(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ValueError("FM flow time needs a timezone.")
        return value.astimezone(timezone.utc)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def canonical_ip(cls, value: str) -> str:
        from ipaddress import ip_address
        return str(ip_address(value))

    @field_validator("dns_query_name", "tls_version", "cipher_suite", "tcp_flags", "application", "tls_server_name")
    @classmethod
    def metadata_text(cls, value: str | None) -> str | None:
        if value is not None and any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Invalid metadata text.")
        return value


def flow_tuple(record: MetadataRecord | FMObservation) -> tuple:
    return record.src_ip, record.src_port, record.dst_ip, record.dst_port, record.protocol.upper()


def match_observation(record: MetadataRecord, rows: list[dict]) -> tuple[FMObservation | None, str | None]:
    matches = []
    for row in rows:
        try:
            candidate = FMObservation.model_validate(row)
        except ValidationError:
            return None, "invalid_metadata"
        if candidate.source_kind in {"demo", "test"} or candidate.simulation is True:
            continue
        if (flow_tuple(candidate) == flow_tuple(record)
                and abs((candidate.started_at - record.started_at).total_seconds()) <= MATCH_TOLERANCE_SECONDS):
            matches.append(candidate)
    if len(matches) != 1:
        return None, "ambiguous_match" if matches else "no_exact_match"
    return matches[0], None


class EnrichmentStore:
    """A separate cache; raw metadata and capture stores are never updated."""

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(descriptor)
        path.chmod(0o600)
        with sqlite3.connect(path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS enrichment (
                flow_id TEXT NOT NULL, source_kind TEXT NOT NULL,
                observation TEXT NOT NULL, provenance TEXT NOT NULL,
                PRIMARY KEY(flow_id, source_kind))""")

    def save(self, flow_id: str, source_kind: str, observation: FMObservation, provenance: dict) -> None:
        if source_kind not in {"live", "demo", "test"}:
            raise ValueError("Unknown enrichment source.")
        if source_kind == "live" and (observation.source_kind in {"demo", "test"} or observation.simulation is True):
            raise ValueError("Simulated/test observations cannot be stored as live enrichment.")
        with sqlite3.connect(self.path) as db:
            db.execute("INSERT OR REPLACE INTO enrichment VALUES (?, ?, ?, ?)", (
                flow_id, source_kind, observation.model_dump_json(), json.dumps(provenance),
            ))

    @staticmethod
    def _checked_row(row, record: MetadataRecord, now: datetime) -> tuple[dict | None, str | None]:
        if row is None:
            return None, None
        observation, reason = match_observation(record, [json.loads(row[0])])
        if observation is None:
            return None, reason
        provenance = json.loads(row[1])
        age = (now - datetime.fromisoformat(provenance["fetched_at"])).total_seconds()
        if age < 0 or age > FM_CACHE_SECONDS:
            return {"observation": observation.model_dump(), "provenance": provenance, "stale": True}, "stale"
        return {"observation": observation.model_dump(), "provenance": provenance}, None

    def read(self, flow_id: str, record: MetadataRecord, source_kind: str, now: datetime) -> tuple[dict | None, str | None]:
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT observation, provenance FROM enrichment WHERE flow_id=? AND source_kind=?",
                             (flow_id, source_kind)).fetchone()
        return self._checked_row(row, record, now)

    @classmethod
    def read_existing_many(cls, path: Path, records: dict[str, MetadataRecord],
                           source_kind: str, now: datetime) -> dict[str, dict]:
        if not records:
            return {}
        try:
            path.stat()
        except FileNotFoundError:
            return {}
        found = {}
        ids = list(records)
        with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
            for start in range(0, len(ids), 400):
                batch = ids[start:start + 400]
                placeholders = ",".join("?" for _ in batch)
                rows = db.execute(
                    f"SELECT flow_id, observation, provenance FROM enrichment "
                    f"WHERE source_kind=? AND flow_id IN ({placeholders})",
                    (source_kind, *batch),
                )
                for flow_id, observation, provenance in rows:
                    value, _ = cls._checked_row((observation, provenance), records[flow_id], now)
                    if value is not None:
                        found[flow_id] = value
        return found


def field_evidence(record: MetadataRecord | None, flow_id: str | None, *,
                   enrichment: dict | None = None, target_ip: str | None = None) -> dict:
    fields = {}
    if enrichment and (enrichment["observation"].get("source_kind") in {"demo", "test"}
                       or enrichment["observation"].get("simulation") is True):
        enrichment = None
    non_tcp = record is not None and record.protocol.upper() in KNOWN_NON_TCP_PROTOCOLS
    for name, attribute in FIELDS.items():
        value = getattr(record, attribute) if record is not None else None
        stored_value = value
        provenance = {"source": "stored_metadata", "flow_id": flow_id} if value is not None else None
        stale_field = False
        if enrichment is not None and attribute in FM_FIELDS:
            fm_value = enrichment["observation"].get(attribute)
            stale_field = bool(enrichment.get("stale") and fm_value is not None)
            if not stale_field and fm_value is not None and (value is None or name in NON_TCP_FIELDS):
                value, provenance = fm_value, enrichment["provenance"]
        reason = None if value is not None else (
            "stale" if stale_field
            else "not_in_source" if record is not None and name in {"ja3", "ja3s"}
            else "not_evaluated" if name in TLS_FIELDS or name == "tcp_rtt_ms" else "not_in_source"
        )
        if record is not None and name in GEO_FIELDS:
            status_attr, source_attr = GEO_FIELDS[name]
            if value is None:
                status = getattr(record, status_attr)
                if status and status != "available":
                    reason = status
            elif getattr(record, source_attr):
                provenance["enrichment_source"] = getattr(record, source_attr)
        if name == "http_response_code" and value is not None and not (
            len(value) == 3 and value.isascii() and value.isdigit() and "100" <= value <= "599"
        ):
            value, provenance, reason = None, None, "invalid_source"
        if record is not None and target_ip == record.dst_ip and target_ip != record.src_ip and name in {"tx_bytes", "rx_bytes"}:
            value = record.rx_bytes if name == "tx_bytes" else record.tx_bytes
            provenance = {"source": "stored_metadata", "flow_id": flow_id,
                          "formula": "target tx = flow rx" if name == "tx_bytes" else "target rx = flow tx"}
        if non_tcp and name in NON_TCP_FIELDS and value is None:
            value, provenance, reason = None, None, "not_applicable"
        fields[name] = {"value": value, "reason_code": reason, "provenance": provenance}
        if (enrichment is not None and provenance == enrichment["provenance"]
                and stored_value is not None and stored_value != value):
            fields[name]["stored_value"] = stored_value
            fields[name]["stored_provenance"] = {"source": "stored_metadata", "flow_id": flow_id}
        if name == "tcp_rtt_ms":
            fields[name]["unit"] = "ms"
    return fields


def derived_fields(records: list[MetadataRecord], ip: str, window: dict, *, complete: bool) -> dict:
    records = [record for record in records if ip in (record.src_ip, record.dst_ip)]
    count = len(records)

    def derived(value, formula, inputs, reason=None):
        invalid_result = isinstance(value, float) and not math.isfinite(value)
        reason_code = "not_evaluated" if not complete else (
            "not_computed" if not inputs or invalid_result else reason
        )
        return {"value": value if complete and inputs and not invalid_result else None, "formula": formula,
                "input_count": inputs, "window": window,
                "reason_code": reason_code,
                "provenance": {"source": "python_stored_metadata"}}

    durations = [record.duration for record in records if record.duration is not None]
    hashes = [record.ja3_hash for record in records if record.ja3_hash is not None]
    peers = {record.dst_ip if record.src_ip == ip else record.src_ip for record in records}
    dns_names = [record.dns_query_name for record in records if record.dns_query_name is not None]
    tx_total = sum(record.tx_bytes if record.src_ip == ip else record.rx_bytes for record in records)
    rx_total = sum(record.rx_bytes if record.src_ip == ip else record.tx_bytes for record in records)
    latest = max(records, key=lambda record: record.ended_at) if records else None
    cv = None
    timing_inputs = 0
    if (latest is not None and latest.timing_std_dev is not None and latest.interval_mean is not None
            and latest.interval_samples is not None):
        cv = latest.timing_std_dev / latest.interval_mean
        timing_inputs = latest.interval_samples
    return {
        "stored_flow_count": derived(count, "COUNT(stored records involving target)", count),
        "tx_byte_total": derived(tx_total,
                                 "SUM(tx_bytes if src_ip == target else rx_bytes; stored delta)", count),
        "rx_byte_total": derived(rx_total,
                                 "SUM(rx_bytes if src_ip == target else tx_bytes; stored delta)", count),
        "tx_rx_ratio": derived(tx_total / rx_total if rx_total else None,
                               "target-oriented SUM(tx_bytes) / SUM(rx_bytes)", count,
                               "zero_denominator" if count and not rx_total else None),
        "unique_peers": derived(len(peers), "COUNT(DISTINCT opposite endpoint IP)", count),
        "unique_dns_names": derived(len(set(dns_names)) if dns_names else None,
                                    "COUNT(DISTINCT stored dns_query_name)", len(dns_names)),
        "mean_record_duration_seconds": derived(mean(durations) if durations else None,
                                              "MEAN(ended_at - started_at; duration available)", len(durations)),
        "ja3_frequency": derived(dict(sorted(Counter(hashes).items())) if hashes else None,
                                 "COUNT BY stored ja3_hash WHERE ja3_hash IS NOT NULL", len(hashes)),
        "latest_timing_cv": derived(
            cv,
            "latest stored timing_std_dev / interval_mean",
            timing_inputs,
        ),
    }


def hunt_fields(records: list[MetadataRecord], ip: str, selected: MetadataRecord | None,
                window: dict, *, complete: bool) -> dict:
    """Descriptive counts of stored records, not session or threat verdicts."""
    outgoing = [record for record in records if record.src_ip == ip]
    pair = ([record for record in outgoing if record.dst_ip == selected.dst_ip]
            if selected is not None and selected.src_ip == ip else [])

    def metric(value, formula, available, total, reasons, *, missing="not_computed"):
        return {
            "value": value if complete and available else None,
            "formula": formula,
            "window": window,
            "input_count": available if complete else 0,
            "coverage": {
                "available_records": available if complete else None,
                "total_records": total if complete else None,
                "reason_counts": dict(reasons) if complete else {},
            },
            "reason_code": "not_evaluated" if not complete else None if available else missing,
            "provenance": {"source": "python_stored_metadata"},
        }

    pair_missing = "not_applicable" if selected is not None and selected.src_ip != ip else "not_computed"
    tcp_records = []
    transport_reasons = Counter()
    for record in pair:
        transport = transport_protocol(record.protocol)
        if transport == "tcp":
            tcp_records.append(record)
        else:
            transport_reasons["not_applicable" if transport == "udp" else "transport_unknown"] += 1

    def fingerprint_coverage(attribute):
        observed = []
        reasons = Counter()
        for record in pair:
            if record.protocol.upper() in KNOWN_NON_TCP_PROTOCOLS:
                reasons["not_applicable"] += 1
            elif getattr(record, attribute) is None:
                reasons["not_in_source"] += 1
            else:
                observed.append(getattr(record, attribute))
        return observed, reasons

    ja3_values, ja3_reasons = fingerprint_coverage("ja3_hash")
    ja3s_values, ja3s_reasons = fingerprint_coverage("ja3s_hash")
    return {
        "fanout_unique_dst": metric(
            len({record.dst_ip for record in outgoing}),
            "COUNT(DISTINCT dst_ip) for target-source records ending in window",
            len(outgoing), len(outgoing), {}),
        "fanout_unique_dst_ports": metric(
            len({record.dst_port for record in outgoing}),
            "COUNT(DISTINCT dst_port) for target-source records ending in window",
            len(outgoing), len(outgoing), {}),
        "zero_response_flows": metric(
            sum(record.rx_bytes == 0 for record in tcp_records),
            "COUNT(explicitly TCP-labeled target-source records ending in window "
            "to selected destination with rx_bytes = 0)",
            len(tcp_records), len(pair), transport_reasons, missing=pair_missing),
        "pair_distinct_ja3": metric(
            len(set(ja3_values)),
            "COUNT(DISTINCT observed JA3) for target-source records ending in window to selected destination",
            len(ja3_values), len(pair), ja3_reasons,
            missing=pair_missing),
        "pair_distinct_ja3s": metric(
            len(set(ja3s_values)),
            "COUNT(DISTINCT observed JA3S) for target-source records ending in window to selected destination",
            len(ja3s_values), len(pair), ja3s_reasons,
            missing=pair_missing),
    }
