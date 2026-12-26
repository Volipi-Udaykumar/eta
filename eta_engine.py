"""Metadata-only behavioral analysis. No payload inspection or network actions."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import sqlite3
import statistics
from contextlib import contextmanager
from collections import Counter, defaultdict, deque
from collections.abc import Generator, Iterable
from datetime import datetime, timedelta, timezone
from decimal import Decimal, DecimalException, InvalidOperation
from pathlib import Path
from time import monotonic as baseline_clock
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer, model_validator

from eta_processor_runtime import ProcessorLock
from eta_window_indicators import unavailable_results

SourceKind = Literal["live", "demo"]
NonnegativeInt = Annotated[int, Field(strict=True, ge=0, le=18446744073709551615)]
MIN_BASELINE_RECORDS = 5
MIN_TIMING_SAMPLES = 20
MAX_WINDOW_RECORDS = 10000
MAX_BASELINE_SCAN_RECORDS = 200000
MAX_BASELINE_SCAN_BYTES = 256 * 1024 * 1024
MAX_BASELINE_SUMMARY_BYTES = 16 * 1024 * 1024
BASELINE_QUERY_SECONDS = 5.0
FINGERPRINT_PATTERN = r"^[a-fA-F0-9]{32}$"
log = logging.getLogger("eta-hunter")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def valid_ip(value: str) -> str:
    return str(ipaddress.ip_address(value))


LiveScope = tuple[dict[ipaddress.IPv4Network | ipaddress.IPv6Network,
                       ipaddress.IPv4Address | ipaddress.IPv6Address],
                  frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address],
                  frozenset[ipaddress.IPv4Network | ipaddress.IPv6Network]]
DEMO_DNS_RESOLVERS = ("8.8.8.8", "1.1.1.1", "9.9.9.9")


def live_scope() -> LiveScope | None:
    network = os.environ.get("ETA_LIVE_SOURCE_CIDR")
    destination = os.environ.get("ETA_LIVE_DESTINATION_IP")
    resolvers = os.environ.get("ETA_LIVE_DEMO_RESOLVERS", "0")
    bidirectional = os.environ.get("ETA_LIVE_BIDIRECTIONAL", "0")
    nat_host = os.environ.get("ETA_LIVE_NAT_HOST_FLOW", "0")
    docker_host = os.environ.get("ETA_LIVE_DOCKER_HOST_IP", "10.0.1.87")
    if resolvers not in {"0", "1"}:
        raise ValueError("ETA_LIVE_DEMO_RESOLVERS must be 0 or 1.")
    if bidirectional not in {"0", "1"}:
        raise ValueError("ETA_LIVE_BIDIRECTIONAL must be 0 or 1.")
    if nat_host not in {"0", "1"}:
        raise ValueError("ETA_LIVE_NAT_HOST_FLOW must be 0 or 1.")
    if docker_host != "10.0.1.87":
        raise ValueError("ETA_LIVE_DOCKER_HOST_IP must be 10.0.1.87.")
    if network is None and destination is None:
        if resolvers == "1" or bidirectional == "1" or nat_host == "1":
            raise ValueError("Demo options require the Docker source and victim scope.")
        return None
    if not network or not destination:
        raise ValueError("Set both ETA_LIVE_SOURCE_CIDR and ETA_LIVE_DESTINATION_IP.")
    source = ipaddress.ip_network(network, strict=True)
    target = ipaddress.ip_address(destination)
    routes = {source: target}
    if resolvers == "1" or bidirectional == "1" or nat_host == "1":
        if str(source) != "172.20.0.0/22" or str(target) != "10.0.1.254":
            raise ValueError("Demo options require 172.20.0.0/22 to 10.0.1.254.")
    if bidirectional == "1":
        routes[ipaddress.ip_network("172.21.0.0/22")] = ipaddress.ip_address(docker_host)
    resolver_routes = frozenset(routes)
    if nat_host == "1":
        routes[ipaddress.ip_network(f"{docker_host}/32")] = target
    destinations = frozenset(ipaddress.ip_address(ip) for ip in DEMO_DNS_RESOLVERS) if resolvers == "1" else frozenset()
    return routes, destinations, resolver_routes


def in_live_scope(record: MetadataRecord, scope: LiveScope | None) -> bool:
    if scope is None or record.ja3_hash is not None or record.ja3s_hash is not None or record.is_dns:
        return True
    source = ipaddress.ip_address(record.src_ip)
    destination = ipaddress.ip_address(record.dst_ip)
    return any(source in network and (
        destination == target or (network in scope[2] and destination in scope[1] and record.dst_port == 53)
    ) for network, target in scope[0].items())


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class SimulatedEnrichment(StrictModel):
    provenance: str = Field(min_length=1, max_length=80)
    mock_flow_id: str | None = Field(default=None, min_length=1, max_length=120)
    data_source: Literal["mock"] = "mock"
    is_simulated: Literal[True] = True
    src_instance_id: str | None = Field(default=None, pattern=r"^SIM-[A-Za-z0-9-]+$")
    src_instance_name: str | None = Field(default=None, min_length=1, max_length=160)
    dst_instance_id: str | None = Field(default=None, pattern=r"^SIM-[A-Za-z0-9-]+$")
    dst_instance_name: str | None = Field(default=None, min_length=1, max_length=160)

    @model_validator(mode="before")
    @classmethod
    def discard_legacy_simulated_network_fields(cls, value):
        if isinstance(value, dict):
            obsolete = {"dst_geo_country", "dst_asn_name", "is_bogon_or_private", "ja3_fingerprint",
                        "tcp_state", "duration_ms", "duration_source"}
            return {key: item for key, item in value.items() if key not in obsolete}
        return value


def rtt_milliseconds(value: str) -> float:
    try:
        seconds = Decimal(value)
    except InvalidOperation as exc:
        raise ValueError("TCP RTT must be a nonnegative finite number of seconds") from exc
    if not seconds.is_finite() or seconds < 0:
        raise ValueError("TCP RTT must be a nonnegative finite number of seconds")
    try:
        milliseconds = float(seconds * 1000)
    except (DecimalException, OverflowError) as exc:
        raise ValueError("TCP RTT is outside the supported numeric range") from exc
    if not math.isfinite(milliseconds) or (seconds != 0 and milliseconds == 0):
        raise ValueError("TCP RTT is outside the supported numeric range")
    return milliseconds


# STEP 1 - INGEST: This is a receiver contract, not an invented AMI wire format.
# An exporter/collector adapter must map its actual fields to this schema.
class MetadataRecord(StrictModel):
    record_id: str = Field(min_length=1, max_length=160)
    src_ip: str
    dst_ip: str
    src_port: int | None = Field(default=None, strict=True, ge=0, le=65535)
    dst_port: int = Field(strict=True, ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=64)
    application: str | None = Field(default=None, min_length=1, max_length=80)
    application_id: str | None = Field(default=None, min_length=1, max_length=80)
    tls_server_name: str | None = Field(default=None, min_length=1, max_length=253)
    started_at: datetime
    ended_at: datetime
    tx_bytes: NonnegativeInt
    rx_bytes: NonnegativeInt
    timing_std_dev: float | None = Field(default=None, ge=0)
    interval_mean: float | None = Field(default=None, gt=0)
    interval_samples: int | None = Field(default=None, strict=True, ge=2)
    ja3_hash: str | None = Field(default=None, pattern=FINGERPRINT_PATTERN)
    ja3s_hash: str | None = Field(default=None, pattern=FINGERPRINT_PATTERN)
    ja4_hash: str | None = Field(default=None, min_length=1, max_length=128)
    cipher_suite: str | None = Field(default=None, min_length=1, max_length=1024)
    cipher_suite_list: str | None = Field(default=None, min_length=1, max_length=4096)
    tls_version: str | None = Field(default=None, min_length=1, max_length=64)
    tls_certificate_subject: str | None = Field(default=None, min_length=1, max_length=2048)
    tls_certificate_issuer: str | None = Field(default=None, min_length=1, max_length=2048)
    tls_validity_not_before: str | None = Field(default=None, min_length=1, max_length=128)
    tls_validity_not_after: str | None = Field(default=None, min_length=1, max_length=128)
    dns_query_name: str | None = Field(default=None, min_length=1, max_length=253)
    dns_reply_code: str | None = Field(default=None, min_length=1, max_length=64)
    dns_ttl: str | None = Field(default=None, min_length=1, max_length=64)
    tcp_flags: str | None = Field(default=None, min_length=1, max_length=64)
    tcp_rtt: str | None = Field(default=None, min_length=1, max_length=64)
    tcp_rtt_ms: float | None = Field(default=None, ge=0, allow_inf_nan=False)
    http_uri: str | None = Field(default=None, min_length=1, max_length=4096)
    http_user_agent: str | None = Field(default=None, min_length=1, max_length=1024)
    http_response_code: str | None = Field(default=None, min_length=1, max_length=64)
    http_host: str | None = Field(default=None, min_length=1, max_length=253)
    dst_asn: int | None = Field(default=None, strict=True, ge=0, le=4294967295)
    dst_country: str | None = Field(default=None, max_length=160)
    dst_asn_name: str | None = Field(default=None, max_length=160)
    dst_geoip_source: Literal["DB-IP Lite (offline)"] | None = None
    src_ip_country: str | None = Field(default=None, max_length=160)
    src_ip_asn: int | None = Field(default=None, strict=True, ge=0, le=4294967295)
    dst_ip_country: str | None = Field(default=None, max_length=160)
    dst_ip_asn: int | None = Field(default=None, strict=True, ge=0, le=4294967295)
    src_ip_scope: Literal["private", "public", "non_public", "invalid", "missing"] | None = None
    dst_ip_scope: Literal["private", "public", "non_public", "invalid", "missing"] | None = None
    src_ip_geoip_source: Literal["DB-IP Lite (offline)"] | None = None
    dst_ip_geoip_source: Literal["DB-IP Lite (offline)"] | None = None
    src_ip_country_status: Literal[
        "available", "not_found", "database_unavailable", "private", "non_public", "invalid", "missing"
    ] | None = None
    src_ip_asn_status: Literal[
        "available", "not_found", "database_unavailable", "private", "non_public", "invalid", "missing"
    ] | None = None
    dst_ip_country_status: Literal[
        "available", "not_found", "database_unavailable", "private", "non_public", "invalid", "missing"
    ] | None = None
    dst_ip_asn_status: Literal[
        "available", "not_found", "database_unavailable", "private", "non_public", "invalid", "missing"
    ] | None = None
    src_ip_geoip_country_db_build_date: datetime | None = None
    src_ip_geoip_asn_db_build_date: datetime | None = None
    dst_ip_geoip_country_db_build_date: datetime | None = None
    dst_ip_geoip_asn_db_build_date: datetime | None = None
    src_ip_geoip_country_db_freshness: Literal["fresh", "stale", "unavailable"] = "unavailable"
    src_ip_geoip_asn_db_freshness: Literal["fresh", "stale", "unavailable"] = "unavailable"
    dst_ip_geoip_country_db_freshness: Literal["fresh", "stale", "unavailable"] = "unavailable"
    dst_ip_geoip_asn_db_freshness: Literal["fresh", "stale", "unavailable"] = "unavailable"
    src_ip_geoip_lookup_at: datetime | None = None
    dst_ip_geoip_lookup_at: datetime | None = None
    duration_unavailable: bool = Field(default=False, strict=True)
    src_instance_id: str | None = Field(default=None, min_length=1, max_length=160)
    src_instance_name: str | None = Field(default=None, min_length=1, max_length=160)
    src_instance_status: Literal[
        "resolved", "unresolved", "ambiguous", "mapping_unavailable"
    ] = "unresolved"
    src_instance_source: Literal["configured_mapping", "docker-inspect"] | None = None
    src_instance_mapping_id: str | None = Field(default=None, min_length=1, max_length=100)
    src_instance_observed_at: datetime | None = None
    src_instance_observed_at_precision: Literal["date", "timestamp"] | None = None
    src_instance_valid_from: datetime | None = None
    src_instance_valid_to: datetime | None = None
    src_instance_validity_precision: Literal["date", "timestamp"] | None = None
    dst_instance_id: str | None = Field(default=None, min_length=1, max_length=160)
    dst_instance_name: str | None = Field(default=None, min_length=1, max_length=160)
    dst_instance_status: Literal[
        "resolved", "unresolved", "ambiguous", "mapping_unavailable"
    ] = "unresolved"
    dst_instance_source: Literal["configured_mapping", "docker-inspect"] | None = None
    dst_instance_mapping_id: str | None = Field(default=None, min_length=1, max_length=100)
    dst_instance_observed_at: datetime | None = None
    dst_instance_observed_at_precision: Literal["date", "timestamp"] | None = None
    dst_instance_valid_from: datetime | None = None
    dst_instance_valid_to: datetime | None = None
    dst_instance_validity_precision: Literal["date", "timestamp"] | None = None
    simulated_enrichment: SimulatedEnrichment | None = None

    @model_serializer(mode="wrap")
    def omit_retired_enrichment(self, handler):
        """Keep legacy input readable without exposing removed enrichment on output."""
        return {key: value for key, value in handler(self).items() if key not in RETIRED_METADATA_FIELDS}

    _ips = field_validator("src_ip", "dst_ip")(valid_ip)

    @field_validator("tls_server_name", "cipher_suite", "cipher_suite_list", "tls_version",
                     "tls_certificate_subject", "tls_certificate_issuer", "tls_validity_not_before",
                     "tls_validity_not_after", "dns_query_name", "dns_reply_code", "dns_ttl",
                     "tcp_flags", "tcp_rtt", "http_uri", "http_user_agent", "http_response_code", "http_host")
    @classmethod
    def valid_tls_server_name(cls, value: str | None) -> str | None:
        if value is not None and (not value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value)):
            raise ValueError("Invalid metadata text")
        return value

    @field_validator("started_at", "ended_at")
    @classmethod
    def aware_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamps must include a timezone.")
        return value.astimezone(timezone.utc)

    @field_validator(
        "src_ip_geoip_country_db_build_date", "src_ip_geoip_asn_db_build_date",
        "dst_ip_geoip_country_db_build_date", "dst_ip_geoip_asn_db_build_date",
        "src_ip_geoip_lookup_at", "dst_ip_geoip_lookup_at",
    )
    @classmethod
    def aware_geoip_time(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("GeoIP timestamps must include a timezone.")
        return value.astimezone(timezone.utc) if value is not None else None

    @field_validator(
        "src_instance_observed_at", "src_instance_valid_from", "src_instance_valid_to",
        "dst_instance_observed_at", "dst_instance_valid_from", "dst_instance_valid_to",
    )
    @classmethod
    def aware_instance_time(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("Instance identity timestamps must include a timezone.")
        return value.astimezone(timezone.utc) if value is not None else None

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, value: str) -> str:
        value = value.strip().upper()
        if not value:
            raise ValueError("protocol cannot be blank")
        aliases = {f"TLS_1_{minor}": f"TLS 1.{minor}" for minor in range(4)}
        value = aliases.get(value, value)
        return value

    @model_validator(mode="after")
    def check_window(self) -> MetadataRecord:
        if self.tcp_rtt is not None:
            milliseconds = rtt_milliseconds(self.tcp_rtt)
            if self.tcp_rtt_ms is not None and self.tcp_rtt_ms != milliseconds:
                raise ValueError("tcp_rtt_ms disagrees with tcp_rtt seconds")
            self.tcp_rtt_ms = milliseconds
        application = (self.application or "").strip().casefold()
        if self.protocol in {"6", "TCP"}:
            self.protocol = {"https": "HTTPS", "ssh": "SSH", "tls": "TLS",
                             "ssl": "TLS", "ssl/tls": "TLS"}.get(application, self.protocol)
        elif self.protocol in {"17", "UDP"} and application == "quic":
            self.protocol = "QUIC"
        if self.ended_at < self.started_at or (
            self.ended_at == self.started_at and not self.duration_unavailable
        ):
            raise ValueError("ended_at must be later than started_at unless duration is unavailable")
        if self.ended_at > utc_now() + timedelta(minutes=5):
            raise ValueError("ended_at cannot be more than five minutes in the future")
        timing = (self.timing_std_dev, self.interval_mean, self.interval_samples)
        if any(v is not None for v in timing) and any(v is None for v in timing):
            raise ValueError("Provide timing_std_dev, interval_mean and interval_samples together")
        if self.interval_mean is not None and self.interval_samples is not None:
            if self.duration is None:
                raise ValueError("Measured intervals require an available duration")
            if self.interval_mean * self.interval_samples > self.duration + 0.000001:
                raise ValueError("Measured intervals cannot span longer than the record window")
        for prefix in ("src_instance", "dst_instance"):
            status = getattr(self, f"{prefix}_status")
            identity_values = (
                getattr(self, f"{prefix}_id"),
                getattr(self, f"{prefix}_name"),
                getattr(self, f"{prefix}_source"),
                getattr(self, f"{prefix}_mapping_id"),
                getattr(self, f"{prefix}_observed_at"),
                getattr(self, f"{prefix}_observed_at_precision"),
                getattr(self, f"{prefix}_valid_from"),
                getattr(self, f"{prefix}_valid_to"),
                getattr(self, f"{prefix}_validity_precision"),
            )
            required_identity = (*identity_values[:7], identity_values[8])
            if status == "resolved" and any(value is None for value in required_identity):
                raise ValueError("Resolved instance identity requires an ID, name, source and validity start.")
            if status != "resolved" and any(value is not None for value in identity_values):
                raise ValueError("Unresolved instance identity cannot contain identity values.")
        return self

    @property
    def duration(self) -> float | None:
        if self.duration_unavailable:
            return None
        return (self.ended_at - self.started_at).total_seconds()

    @property
    def tx_rate(self) -> float | None:
        duration = self.duration
        return self.tx_bytes / duration if duration is not None else None

    @property
    def ratio(self) -> float | None:
        return self.tx_bytes / self.rx_bytes if self.rx_bytes else None

    @property
    def encrypted(self) -> bool:
        return self.encryption_status == "verified"

    @property
    def encryption_status(self) -> Literal["verified", "unverified", "unencrypted"]:
        if self.is_dns or (self.application or "").strip().casefold() == "http":
            return "unencrypted"
        version = (self.tls_version or "").strip().upper()
        if (version.startswith(("TLS", "SSL")) or self.ja3s_hash or self.cipher_suite
                or self.tls_certificate_subject or self.tls_certificate_issuer):
            return "verified"
        if self.protocol in {"TLS", "SSL", "SSL/TLS", "HTTPS", "SSH", "SSH-2.0", "QUIC"} or (
            self.protocol.startswith(("TLS ", "TLSV", "SSL ", "SSLV"))
        ):
            return "unverified"
        if self.protocol in {"6", "TCP"} and (self.application or "").strip().casefold() in {
            "classification-unknown", "unknown tcp",
        }:
            return "unverified"
        return "unencrypted"

    @property
    def eta_eligible(self) -> bool:
        return self.encryption_status != "unencrypted"

    @property
    def is_dns(self) -> bool:
        return (self.application or "").strip().casefold() == "dns" or self.application_id == "32"

    @property
    def context_eligible(self) -> bool:
        return (self.is_dns or (self.application or "").strip().casefold() == "http"
                or self.dns_query_name is not None or self.http_uri is not None
                or self.http_user_agent is not None or self.http_host is not None)

    @property
    def storage_eligible(self) -> bool:
        return (self.eta_eligible or self.context_eligible or self.ja3_hash is not None
            or self.ja3s_hash is not None)


def fingerprint_record(record: MetadataRecord | dict) -> MetadataRecord | None:
    """Return a normalized, in-memory copy eligible for fingerprint analysis."""
    data = record.model_dump() if isinstance(record, MetadataRecord) else dict(record)
    has_fingerprint = False
    for field in ("ja3_hash", "ja3s_hash"):
        value = data.get(field)
        if isinstance(value, str):
            value = value.strip().lower()
            if re.fullmatch(FINGERPRINT_PATTERN, value) and value != "0" * 32:
                data[field] = value
                has_fingerprint = True
                continue
        data[field] = None
    if not has_fingerprint:
        return None
    protocol = data.get("protocol")
    normalized_protocol = (
        MetadataRecord.normalize_protocol(protocol)
        if isinstance(protocol, str) and protocol.strip() else "UNKNOWN"
    )
    if normalized_protocol in {"CLASSIFICATION-UNKNOWN", "UNKNOWN TCP", "N/A", "NONE",
                               "NULL", "NOT AVAILABLE", "NOT EVALUATED", "-", "--"}:
        normalized_protocol = "UNKNOWN"
    data["protocol"] = normalized_protocol
    return MetadataRecord.model_validate(data)


def fingerprint_flows(flows: list[StoredFlow]) -> list[StoredFlow]:
    result = []
    for flow in flows:
        record = fingerprint_record(flow.record)
        if record is not None:
            result.append(flow.model_copy(update={"record": record}))
    return result


def enrich_destination(record: MetadataRecord, *, preserve_existing: bool = False) -> MetadataRecord:
    """Compatibility entry point: discard retired enrichment without lookups."""
    return record.model_copy(update={
        field: MetadataRecord.model_fields[field].get_default()
        for field in RETIRED_METADATA_FIELDS
    })


class MetadataBatch(StrictModel):
    exporter_id: str = Field(min_length=1, max_length=160)
    source_kind: SourceKind
    legacy_exporter_id: str | None = Field(default=None, min_length=1, max_length=160)
    amx_session_key: str | None = Field(default=None, min_length=1)
    amx_generation: str | None = Field(default=None, min_length=1)
    # Cumulative counters must be converted to deltas by the upstream adapter.
    counter_mode: Literal["delta"]
    records: list[MetadataRecord] = Field(min_length=1, max_length=1000)

    @model_validator(mode="after")
    def reject_simulated_live_metadata(self) -> MetadataBatch:
        if self.source_kind == "live" and any(record.simulated_enrichment for record in self.records):
            raise ValueError("Simulated enrichment cannot be ingested as live metadata")
        self.records = [enrich_destination(record) for record in self.records]
        if (self.amx_session_key is None) != (self.amx_generation is None):
            raise ValueError("AMX session key and generation must be supplied together")
        if (self.amx_session_key is not None or self.legacy_exporter_id is not None) and (
            self.source_kind != "live" or self.amx_session_key is None
        ):
            raise ValueError("AMX session provenance requires live metadata and a session key")
        return self


class StoredFlow(StrictModel):
    evidence_id: str
    exporter_id: str
    source_kind: SourceKind
    record: MetadataRecord
    serialized_bytes: int
    amx_session_key: str | None = None
    amx_generation: str | None = None
    trusted_amx: bool = False
    session_error: Literal["overlapping_session_intervals", "missing_session_generation"] | None = None


class Signal(StrictModel):
    kind: Literal["C2 Beaconing", "Data Exfiltration", "One-way Regular Tunnel", "Behavioral Deviation"]
    evidence_id: str
    math: str
    playbook_id: str


class Baseline(StrictModel):
    observed_protocols: list[str] = Field(default_factory=list)
    observed_destinations: list[str] = Field(default_factory=list)
    observed_peer_peak: int | None = None
    status: Literal["ready", "insufficient_history", "not_evaluated"]
    reason_code: str | None = None
    lookback_seconds: int = 0
    window_start: datetime
    window_end: datetime
    record_count: int
    unverified_record_count: int = 0
    tx_rate_mean: float | None
    tx_rate_std_dev: float | None
    destinations: list[str]
    asns: list[int]
    peak_hourly_peers: int | None = None
    # Fingerprints are context, never proof that a named malware family is present.
    ja3_hashes: list[str]
    ja4_hashes: list[str]


class Analysis(StrictModel):
    ip_address: str
    source_kind: SourceKind
    window_start: datetime
    window_end: datetime
    status: Literal["no_data", "insufficient_context", "no_anomaly", "suspicious",
                    "ABSTAIN_INSUFFICIENT_DATA", "NOT_EVALUATED"]
    severity: Literal["NONE", "MEDIUM", "HIGH"] = "NONE"
    total_records: int
    encrypted_records: int
    eligible_records: int = 0
    baseline: Baseline
    signals: list[Signal]
    evidence: list[StoredFlow]
    limitations: list[str]
    combined_facts: list[dict] = Field(default_factory=list)
    protocol_window_indicators: list[dict] = Field(default_factory=list)
    hunt_observations: list[dict] = Field(default_factory=list)


class Playbook(StrictModel):
    id: str
    title: str
    terms: list[str]
    criteria: str
    mitigation: str
    false_positive_checks: list[str] = Field(default_factory=list)
    diagnostic_commands: list[str] = Field(default_factory=list)


# STEP 4 - RETRIEVAL: Local, deterministic behavioral RAG. These are project
# heuristics, not vendor signatures or a claim of MITRE-certified detection.
PLAYBOOKS = [Playbook.model_validate(p) for p in [
    {
        "id": "PB-JA3", "title": "JA3 Anomaly Handling",
        "terms": ["ja3", "ja3s", "fingerprint", "cryptographic", "tls"],
        "criteria": "A novel fingerprint needs corroborated behavioral deviation and sufficient coverage.",
        "mitigation": "Compare endpoint software changes and TLS libraries before containment.",
        "false_positive_checks": ["Software upgrades and shared TLS libraries can change or reuse fingerprints."],
        "diagnostic_commands": ["ss -tpn", "ps -eo pid,ppid,user,comm"],
    },
    {
        "id": "PB-SHELL", "title": "Suspected Reverse Shell and Command Execution Response",
        "terms": ["reverse shell", "command", "whoami", "process", "python", "exec", "payload"],
        "criteria": "Command-like strings alone do not prove execution or a reverse shell.",
        "mitigation": "Preserve evidence, inspect process ancestry and sockets on the attributed endpoint. "
                      "Obtain authorization before any containment or termination.",
        "false_positive_checks": ["Administrative tooling and simulations may contain commands without malicious execution."],
        "diagnostic_commands": ["ps -eo pid,ppid,user,comm", "ss -tpn"],
    },
    {
        "id": "PB-CONTEXT",
        "title": "Investigate a corroborated behavioral deviation",
        "terms": ["behavioral", "deviation", "asn", "fingerprint", "timing"],
        "criteria": "Compare observed behavioral deviation and independent context with the selected baseline.",
        "mitigation": "Review endpoint processes, destination ownership and change records before containment.",
        "false_positive_checks": [
            "A short peer baseline and novel fingerprints or ASNs do not establish compromise.",
        ],
    },
    {
        "id": "PB-C2",
        "title": "Investigate regular encrypted callbacks",
        "terms": ["c2", "beaconing", "timing", "regular", "callback"],
        "criteria": "At least 20 intervals; std_dev / mean <= 0.05; destination new to a ready baseline.",
        "mitigation": "Review the process and destination reputation; corroborate with endpoint logs before containment.",
        "false_positive_checks": [
            "Scheduled health checks and automation can be periodic; compare with this host's history.",
            "A new destination or fingerprint alone is not proof of C2; asset role and approval are unknown.",
        ],
    },
    {
        "id": "PB-EXFIL",
        "title": "Investigate abnormal outbound transfer",
        "terms": ["exfiltration", "outbound", "ratio", "transfer", "baseline"],
        "criteria": "tx/rx > 100 (or tx > 0 and rx = 0), new destination, rate > 3x baseline mean and > mean + 3 std_dev.",
        "mitigation": "Validate the upload with the asset owner and inspect endpoint/file-access audit logs; preserve metadata.",
        "false_positive_checks": [
            "Backups and replication can be asymmetric; compare destination and rate with historical observations.",
            "Do not invent a backup-server role or claim that a destination is approved without evidence.",
        ],
    },
    {
        "id": "PB-TUNNEL",
        "title": "Triage a one-way regular tunnel",
        "terms": ["tunnel", "one-way", "regular", "timing", "ratio"],
        "criteria": "Outbound asymmetry plus measured regularity; insufficient history cannot establish destination novelty.",
        "mitigation": "Collect a clean historical baseline and review the process; do not treat a hash or cadence alone as malicious.",
        "false_positive_checks": [
            "A cold-start host may simply have incomplete collector coverage; state the uncertainty.",
        ],
    },
]]


def retrieve_playbooks(query: str, limit: int = 3) -> list[Playbook]:
    words = set(query.lower().replace("-", " ").split())
    scored = [
        (len(words.intersection(p.terms)), p)
        for p in PLAYBOOKS
    ]
    return [p for score, p in sorted(scored, key=lambda pair: pair[0], reverse=True) if score][:limit]


class IngestConflict(ValueError):
    pass


class AnalysisLimitError(ValueError):
    pass


class BaselineRawLimitError(AnalysisLimitError):
    pass


AMX_DETAIL_FIELDS = (
    "ja3_hash", "ja3s_hash", "cipher_suite", "cipher_suite_list", "tls_version",
    "tls_certificate_subject", "tls_certificate_issuer", "tls_validity_not_before",
    "tls_validity_not_after", "dns_query_name", "dns_reply_code", "dns_ttl",
    "tcp_flags", "tcp_rtt", "tcp_rtt_ms", "http_uri", "http_user_agent", "http_response_code", "http_host",
)

IP_ENRICHMENT_FIELDS = (
    "src_ip_country", "src_ip_asn", "dst_ip_country", "dst_ip_asn",
    "src_ip_scope", "dst_ip_scope", "src_ip_geoip_source", "dst_ip_geoip_source",
    "src_ip_country_status", "src_ip_asn_status", "dst_ip_country_status", "dst_ip_asn_status",
    "src_ip_geoip_country_db_build_date", "src_ip_geoip_asn_db_build_date",
    "dst_ip_geoip_country_db_build_date", "dst_ip_geoip_asn_db_build_date",
    "src_ip_geoip_country_db_freshness", "src_ip_geoip_asn_db_freshness",
    "dst_ip_geoip_country_db_freshness", "dst_ip_geoip_asn_db_freshness",
    "src_ip_geoip_lookup_at", "dst_ip_geoip_lookup_at",
)

INSTANCE_IDENTITY_FIELDS = tuple(
    f"{prefix}_{field}"
    for prefix in ("src_instance", "dst_instance")
    for field in (
        "id", "name", "status", "source", "mapping_id", "observed_at",
        "observed_at_precision", "valid_from", "valid_to", "validity_precision",
    )
)

RETIRED_METADATA_FIELDS = frozenset((
    *IP_ENRICHMENT_FIELDS, *INSTANCE_IDENTITY_FIELDS,
    "dst_asn", "dst_country", "dst_asn_name", "dst_geoip_source", "simulated_enrichment",
))


def model_metadata(record: MetadataRecord) -> dict:
    result = {
        "src_ip": record.src_ip,
        "src_port": record.src_port,
        "dst_ip": record.dst_ip,
        "dst_port": record.dst_port,
        "protocol": canonical_protocol(record.protocol),
    }
    truncated = []
    if record.application_id is not None:
        result["application_id"] = record.application_id
    result["tls_server_name_exported"] = record.tls_server_name is not None
    for field in AMX_DETAIL_FIELDS:
        value = getattr(record, field)
        if value is None:
            continue
        if field == "http_uri" and isinstance(value, str):
            value = value.split("?", 1)[0].split("#", 1)[0]
            scheme, separator, remainder = value.partition("://")
            if separator:
                authority, slash, path = remainder.partition("/")
                value = scheme + separator + authority.rsplit("@", 1)[-1] + slash + path
        if isinstance(value, str) and len(value) > 256:
            value = value[:256]
            truncated.append(field)
        result[field] = value
    if truncated:
        result["truncated_fields"] = truncated
    return result


def canonical_protocol(value: str) -> str:
    """Return one stable protocol label for model-facing metadata."""
    normalized = str(value).strip().upper().replace("_", " ")
    aliases = {
        "1": "ICMP",
        "6": "TCP",
        "17": "UDP",
        "58": "ICMPV6",
        "TLS 1 X": "TLS",
        "TLS 1 2": "TLS 1.2",
        "TLS 1 3": "TLS 1.3",
        "TLSV1.2": "TLS 1.2",
        "TLSV1.3": "TLS 1.3",
        "HTTPS": "HTTPS",
    }
    return aliases.get(normalized, normalized or "UNKNOWN")


def _context_field(value, source: str | None, status: str) -> dict:
    return {"value": value, "source": source, "status": status}


def identity_context(flow: StoredFlow) -> dict:
    record = enrich_destination(flow.record)

    def endpoint(prefix: str, address: str, port: int | None) -> dict:
        identity_status = getattr(record, f"{prefix}_status")
        identity_source = getattr(record, f"{prefix}_source")
        geo_prefix = "src_ip" if prefix == "src_instance" else "dst_ip"
        return {
            "ip": _context_field(address, "normalized_exporter_payload", "observed"),
            "port": _context_field(
                port, "normalized_exporter_payload", "observed" if port is not None else "not_exported",
            ),
            "instance_id": _context_field(
                getattr(record, f"{prefix}_id"), identity_source,
                identity_status if identity_status != "resolved" else "configured",
            ),
            "instance_name": _context_field(
                getattr(record, f"{prefix}_name"), identity_source,
                identity_status if identity_status != "resolved" else "configured",
            ),
            "identity_mapping": {
                "mapping_id": getattr(record, f"{prefix}_mapping_id"),
                "observed_at": (
                    getattr(record, f"{prefix}_observed_at").isoformat()
                    if getattr(record, f"{prefix}_observed_at") else None
                ),
                "observed_at_precision": getattr(record, f"{prefix}_observed_at_precision"),
                "valid_from": (
                    getattr(record, f"{prefix}_valid_from").isoformat()
                    if getattr(record, f"{prefix}_valid_from") else None
                ),
                "valid_to": (
                    getattr(record, f"{prefix}_valid_to").isoformat()
                    if getattr(record, f"{prefix}_valid_to") else None
                ),
                "validity_precision": getattr(record, f"{prefix}_validity_precision"),
            },
            "geoip": {
                "country": _context_field(
                    getattr(record, f"{geo_prefix}_country"),
                    getattr(record, f"{geo_prefix}_geoip_source"),
                    getattr(record, f"{geo_prefix}_country_status") or "unavailable",
                ),
                "asn": _context_field(
                    getattr(record, f"{geo_prefix}_asn"),
                    getattr(record, f"{geo_prefix}_geoip_source"),
                    getattr(record, f"{geo_prefix}_asn_status") or "unavailable",
                ),
            },
        }

    simulated = record.simulated_enrichment if flow.source_kind == "demo" else None
    simulated_context = None
    if simulated is not None:
        simulated_context = {
            "mock_flow_id": simulated.mock_flow_id,
            "data_source": simulated.data_source,
            "is_simulated": simulated.is_simulated,
            "src_instance_id": _context_field(simulated.src_instance_id, "mock", "simulated"),
            "src_instance_name": _context_field(simulated.src_instance_name, "mock", "simulated"),
            "dst_instance_id": _context_field(simulated.dst_instance_id, "mock", "simulated"),
            "dst_instance_name": _context_field(simulated.dst_instance_name, "mock", "simulated"),
        }
    return {
        "flow_id": flow.evidence_id,
        "record_source": {
            "source_kind": flow.source_kind,
            "data_source": "mock" if flow.source_kind == "demo" else "live",
            "record_status": "simulated" if flow.source_kind == "demo" else "live",
            "exporter_id": flow.exporter_id,
            "amx_session_key": flow.amx_session_key,
            "amx_generation": flow.amx_generation,
        },
        "event_time": {
            "started_at": record.started_at.isoformat(),
            "ended_at": record.ended_at.isoformat(),
        },
        "flow_tuple": {
            "src_ip": record.src_ip,
            "src_port": record.src_port,
            "dst_ip": record.dst_ip,
            "dst_port": record.dst_port,
            "protocol": record.protocol,
        },
        "source": endpoint("src_instance", record.src_ip, record.src_port),
        "destination": endpoint("dst_instance", record.dst_ip, record.dst_port),
        "simulated_identity_context": simulated_context,
        "exported_metadata_provenance": {
            name: {"source": "normalized_exporter_payload", "status": "observed"}
            for name in model_metadata(record)
        },
    }


class Store:
    """Short-lived SQLite transactions; no in-memory-only evidence or history."""

    def __init__(self, path: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS metadata (
                    evidence_id TEXT PRIMARY KEY,
                    exporter_id TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    ended_at TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    serialized_bytes INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS metadata_host_time
                    ON metadata(source_kind, src_ip, ended_at);
                CREATE INDEX IF NOT EXISTS metadata_source_time
                    ON metadata(source_kind, ended_at);
                CREATE TABLE IF NOT EXISTS metadata_sessions (
                    evidence_id TEXT PRIMARY KEY REFERENCES metadata(evidence_id) ON DELETE CASCADE,
                    session_key TEXT NOT NULL,
                    generation TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS trusted_amx_records (
                    evidence_id TEXT PRIMARY KEY REFERENCES metadata(evidence_id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS investigations (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    report_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS hunt_processed (
                    evidence_id TEXT PRIMARY KEY REFERENCES metadata(evidence_id)
                );
                CREATE TABLE IF NOT EXISTS processor_health (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    checked_at TEXT NOT NULL,
                    last_success_at TEXT,
                    successful INTEGER NOT NULL,
                    interval_seconds REAL NOT NULL,
                    source TEXT NOT NULL
                );
            """)

    @contextmanager
    def connect(self) -> Generator[sqlite3.Connection, None, None]:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def ingest(self, batch: MetadataBatch) -> dict[str, int]:
        return self.ingest_many([batch])

    def record_processor_health(self, successful: bool, interval: float, source: str, *,
                                owner: ProcessorLock | None = None,
                                failure_code: str | None = None) -> None:
        if owner is None:
            with ProcessorLock(self.path) as acquired:
                self.record_processor_health(successful, interval, source, owner=acquired,
                                             failure_code=failure_code)
            return
        owner.verify(self.path)
        if failure_code not in (None, "CONNECTIVITY_FAILED", "SSH_FAILED", "POLL_FAILED"):
            raise ValueError("Invalid processor failure code.")
        checked = utc_now().isoformat()
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS processor_owner_health (
                id INTEGER PRIMARY KEY CHECK(id=1),
                instance_id TEXT NOT NULL, pid INTEGER NOT NULL,
                checked_at TEXT NOT NULL, failure_code TEXT
            )""")
            db.execute(
                """INSERT INTO processor_health VALUES (1, ?, ?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET checked_at=excluded.checked_at,
                   last_success_at=COALESCE(excluded.last_success_at, processor_health.last_success_at),
                   successful=excluded.successful, interval_seconds=excluded.interval_seconds,
                   source=excluded.source""",
                (checked, checked if successful else None, int(successful), interval, source),
            )
            db.execute(
                """INSERT INTO processor_owner_health VALUES (1, ?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET instance_id=excluded.instance_id,
                   pid=excluded.pid, checked_at=excluded.checked_at,
                   failure_code=excluded.failure_code""",
                (owner.instance_id, owner.pid, checked, None if successful else failure_code or "POLL_FAILED"),
            )

    def ingest_many(self, batches: Iterable[MetadataBatch], *, trusted_amx: bool = False) -> dict[str, int]:
        batches = list(batches)
        if trusted_amx and any(
            batch.source_kind != "live" or batch.amx_session_key is None
            or batch.amx_generation is None or not batch.exporter_id.startswith("amx-assumed:")
            for batch in batches
        ):
            raise ValueError("Trusted AMX ingestion requires live AMX session provenance.")
        inserted = total = dropped = 0
        with self.connect() as db:
            for batch in batches:
                total += len(batch.records)
                for record in batch.records:
                    record = enrich_destination(record)
                    if not record.storage_eligible:
                        dropped += 1
                        continue
                    key = hashlib.sha256(
                        json.dumps([batch.source_kind, batch.exporter_id, record.record_id]).encode()
                    ).hexdigest()
                    if batch.legacy_exporter_id:
                        legacy_key = hashlib.sha256(json.dumps([
                            batch.source_kind, batch.legacy_exporter_id, record.record_id
                        ]).encode()).hexdigest()
                        if db.execute("SELECT 1 FROM metadata WHERE evidence_id = ?", (legacy_key,)).fetchone():
                            if trusted_amx:
                                db.execute("INSERT OR IGNORE INTO trusted_amx_records VALUES (?)", (legacy_key,))
                                db.execute("INSERT OR REPLACE INTO metadata_sessions VALUES (?, ?, ?)",
                                           (legacy_key, batch.amx_session_key, batch.amx_generation))
                            continue
                    exclude = set()
                    if record.application is None:
                        exclude.add("application")
                    if record.application_id is None:
                        exclude.add("application_id")
                    if record.tls_server_name is None:
                        exclude.add("tls_server_name")
                    if not record.duration_unavailable:
                        exclude.add("duration_unavailable")
                    exclude.update(field for field in AMX_DETAIL_FIELDS
                                   if field != "ja3_hash" and getattr(record, field) is None)
                    exclude.update(RETIRED_METADATA_FIELDS)
                    previous = db.execute(
                        "SELECT record_json FROM metadata WHERE evidence_id = ?", (key,)
                    ).fetchone()
                    payload = record.model_dump_json(exclude=exclude)
                    if previous:
                        if previous["record_json"] != payload:
                            old = json.loads(previous["record_json"])
                            new = json.loads(payload)
                            for field in RETIRED_METADATA_FIELDS:
                                old.pop(field, None)
                                new.pop(field, None)
                            if old == new:
                                db.execute(
                                    "UPDATE metadata SET record_json=?, serialized_bytes=? WHERE evidence_id=?",
                                    (payload, len(payload.encode("utf-8")), key),
                                )
                                if trusted_amx:
                                    db.execute("INSERT OR IGNORE INTO trusted_amx_records VALUES (?)", (key,))
                                    if batch.amx_session_key is not None:
                                        db.execute("INSERT OR REPLACE INTO metadata_sessions VALUES (?, ?, ?)",
                                                   (key, batch.amx_session_key, batch.amx_generation))
                                continue
                            old_id = old.pop("application_id", None)
                            new.pop("application_id", None)
                            old_sni = old.pop("tls_server_name", None)
                            new.pop("tls_server_name", None)
                            old_details = {field: old.pop(field, None) for field in AMX_DETAIL_FIELDS}
                            for field in AMX_DETAIL_FIELDS:
                                new.pop(field, None)
                            # Older AMX adapters discarded application attributes for the same raw record ID.
                            new.pop("application", None)
                            if (batch.source_kind == "live" and batch.exporter_id.startswith("amx-assumed:")
                                    and old.get("application") in (None, record.application)
                                    and old_id in (None, record.application_id)
                                    and old_sni in (None, record.tls_server_name)
                                    and all(value in (None, getattr(record, field))
                                            for field, value in old_details.items())):
                                old.pop("application", None)
                                old["protocol"] = MetadataRecord.model_validate(
                                    {**old, "application": record.application}
                                ).protocol
                                if old == new:
                                    db.execute(
                                        "UPDATE metadata SET record_json=?, serialized_bytes=? WHERE evidence_id=?",
                                        (payload, len(payload.encode("utf-8")), key),
                                    )
                                    if trusted_amx:
                                        db.execute("INSERT OR IGNORE INTO trusted_amx_records VALUES (?)", (key,))
                                        if batch.amx_session_key is not None:
                                            db.execute("INSERT OR REPLACE INTO metadata_sessions VALUES (?, ?, ?)",
                                                       (key, batch.amx_session_key, batch.amx_generation))
                                    db.execute("DELETE FROM hunt_processed WHERE evidence_id=?", (key,))
                                    continue
                            raise IngestConflict(f"record_id {record.record_id!r} was reused with different data")
                        if trusted_amx:
                            db.execute("INSERT OR IGNORE INTO trusted_amx_records VALUES (?)", (key,))
                            if batch.amx_session_key is not None:
                                db.execute("INSERT OR REPLACE INTO metadata_sessions VALUES (?, ?, ?)",
                                           (key, batch.amx_session_key, batch.amx_generation))
                        continue
                    db.execute(
                        "INSERT INTO metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (key, batch.exporter_id, batch.source_kind, record.src_ip,
                         record.ended_at.isoformat(), utc_now().isoformat(),
                         payload, len(payload.encode("utf-8"))),
                    )
                    if trusted_amx:
                        db.execute("INSERT OR IGNORE INTO trusted_amx_records VALUES (?)", (key,))
                    if batch.amx_session_key is not None:
                        db.execute("INSERT INTO metadata_sessions VALUES (?, ?, ?)",
                                   (key, batch.amx_session_key, batch.amx_generation))
                    inserted += 1
        if dropped:
            log.info("Ignored: Unencrypted (%d records)", dropped)
        return {"accepted": inserted, "duplicates": total - inserted - dropped, "dropped_unencrypted": dropped}

    def flows(
        self, ip: str, kind: SourceKind, start: datetime, end: datetime, *, include_context: bool = False,
        baseline_deadline: float | None = None, protocol: str | None = None,
        dst_port: int | None = None, trusted_only: bool = False,
        exclude_evidence_ids: set[str] | None = None, exclude_exporters: set[str] | None = None,
        raw_count_out: dict[str, int] | None = None, encrypted_only: bool = False,
    ) -> list[StoredFlow]:
        # Half-open windows: baseline ends exactly where the investigation begins.
        try:
            with self.connect() as db:
                filters = ["m.src_ip = ?", "m.source_kind = ?", "m.ended_at >= ?", "m.ended_at < ?"]
                params: list = [ip, kind, start.isoformat(), end.isoformat()]
                if protocol is not None:
                    filters.append("json_extract(m.record_json, '$.protocol') = ?")
                    params.append(protocol)
                if dst_port is not None:
                    filters.append("json_extract(m.record_json, '$.dst_port') = ?")
                    params.append(dst_port)
                if encrypted_only:
                    filters.append("lower(trim(coalesce(json_extract(m.record_json, '$.application'),''))) "
                                   "NOT IN ('http', 'dns')")
                    filters.append("coalesce(json_extract(m.record_json, '$.application_id'),'') != '32'")
                    filters.append("(upper(coalesce(json_extract(m.record_json, '$.tls_version'),'')) LIKE 'TLS%' "
                                   "OR upper(coalesce(json_extract(m.record_json, '$.tls_version'),'')) LIKE 'SSL%' "
                                   "OR json_extract(m.record_json, '$.ja3s_hash') IS NOT NULL "
                                   "OR json_extract(m.record_json, '$.cipher_suite') IS NOT NULL "
                                   "OR json_extract(m.record_json, '$.tls_certificate_subject') IS NOT NULL "
                                   "OR json_extract(m.record_json, '$.tls_certificate_issuer') IS NOT NULL)")
                if trusted_only:
                    filters.append("EXISTS (SELECT 1 FROM trusted_amx_records t WHERE t.evidence_id=m.evidence_id)")
                excluded_exporters = sorted(exclude_exporters or ())
                if excluded_exporters:
                    filters.append(f"m.exporter_id NOT IN ({','.join('?' for _ in excluded_exporters)})")
                    params.extend(excluded_exporters)
                excluded_ids = sorted(exclude_evidence_ids or ())
                if excluded_ids:
                    filters.append(f"m.evidence_id NOT IN ({','.join('?' for _ in excluded_ids)})")
                    params.extend(excluded_ids)
                where = " AND ".join(filters)
                if baseline_deadline is not None:
                    db.execute("PRAGMA busy_timeout=0")
                    db.set_progress_handler(lambda: int(baseline_clock() >= baseline_deadline), 1000)
                    db.execute("BEGIN")
                    raw_count = db.execute(
                        f"SELECT count(*) FROM metadata m WHERE {where}", params,
                    ).fetchone()[0]
                    if raw_count_out is not None:
                        raw_count_out["count"] = raw_count
                    if baseline_clock() >= baseline_deadline:
                        raise AnalysisLimitError("Historical baseline read timed out; host NOT EVALUATED.")
                    if raw_count > MAX_WINDOW_RECORDS:
                        raise BaselineRawLimitError("Historical baseline exceeds the raw record budget.")
                rows = db.execute(
                    """SELECT m.*, s.session_key AS amx_session_key, s.generation AS amx_generation,
                              EXISTS (SELECT 1 FROM trusted_amx_records t WHERE t.evidence_id=m.evidence_id)
                                  AS trusted_amx
                       FROM metadata m LEFT JOIN metadata_sessions s ON s.evidence_id = m.evidence_id
                              WHERE """ + where + " ORDER BY m.ended_at, m.evidence_id",
                          params,
                )
                flows = []
                for index, row in enumerate(rows):
                    if baseline_deadline is not None:
                        if baseline_clock() >= baseline_deadline:
                            raise AnalysisLimitError("Historical baseline read timed out; host NOT EVALUATED.")
                        if index >= MAX_WINDOW_RECORDS:
                            raise BaselineRawLimitError("Historical baseline exceeds the raw record budget.")
                    record = MetadataRecord.model_validate_json(row["record_json"])
                    if kind == "live" and record.simulated_enrichment is not None:
                        record = record.model_copy(update={"simulated_enrichment": None})
                    if not record.eta_eligible and not (include_context and record.context_eligible):
                        continue
                    flows.append(StoredFlow(
                        evidence_id=row["evidence_id"], exporter_id=row["exporter_id"],
                        source_kind=row["source_kind"], record=record,
                        serialized_bytes=row["serialized_bytes"],
                        amx_session_key=row["amx_session_key"], amx_generation=row["amx_generation"],
                        trusted_amx=bool(row["trusted_amx"]),
                    ))
                    if len(flows) > MAX_WINDOW_RECORDS:
                        raise AnalysisLimitError(
                            f"More than {MAX_WINDOW_RECORDS} records in a host window; "
                            "aggregate upstream or narrow the analysis window. No partial verdict produced."
                        )
                if baseline_deadline is not None and baseline_clock() >= baseline_deadline:
                    raise AnalysisLimitError("Historical baseline read timed out; host NOT EVALUATED.")
                return flows
        except sqlite3.OperationalError as exc:
            if baseline_deadline is not None and baseline_clock() >= baseline_deadline:
                raise AnalysisLimitError("Historical baseline read timed out; host NOT EVALUATED.") from exc
            if baseline_deadline is not None and ((getattr(exc, "sqlite_errorcode", 0) or 0) & 0xff) in {
                sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
            }:
                raise AnalysisLimitError("Historical baseline database is busy; host NOT EVALUATED.") from exc
            raise

    def peer_flows(self, ip: str, kind: SourceKind, start: datetime, end: datetime, *,
                   baseline_deadline: float | None = None) -> list[StoredFlow]:
        address = ipaddress.ip_address(ip)
        if not isinstance(address, ipaddress.IPv4Address):
            return []
        network = ipaddress.ip_network(f"{address}/24", strict=False)
        prefix = ".".join(str(network.network_address).split(".")[:3]) + ".%"
        flows = []
        try:
            with self.connect() as db:
                params = (kind, start.isoformat(), end.isoformat(), prefix, ip)
                if baseline_deadline is not None:
                    db.execute("PRAGMA busy_timeout=0")
                    db.set_progress_handler(lambda: int(baseline_clock() >= baseline_deadline), 1000)
                    db.execute("BEGIN")
                    exceeds = db.execute(
                        "SELECT 1 FROM metadata WHERE source_kind=? AND ended_at>=? AND ended_at<? "
                        "AND src_ip LIKE ? AND src_ip!=? LIMIT 1 OFFSET ?",
                        (*params, MAX_WINDOW_RECORDS),
                    ).fetchone()
                    if baseline_clock() >= baseline_deadline:
                        raise AnalysisLimitError("Historical peer baseline read timed out; host NOT EVALUATED.")
                    if exceeds:
                        raise BaselineRawLimitError("Historical peer baseline exceeds the raw record budget.")
                rows = db.execute(
                    """SELECT m.*, s.session_key AS amx_session_key, s.generation AS amx_generation
                       FROM metadata m LEFT JOIN metadata_sessions s ON s.evidence_id = m.evidence_id
                       WHERE m.source_kind = ? AND m.ended_at >= ? AND m.ended_at < ?
                       AND m.src_ip LIKE ? AND m.src_ip != ? ORDER BY m.ended_at, m.evidence_id""",
                    params,
                )
                for row in rows:
                    if baseline_deadline is not None and baseline_clock() >= baseline_deadline:
                        raise AnalysisLimitError("Historical peer baseline read timed out; host NOT EVALUATED.")
                    record = MetadataRecord.model_validate_json(row["record_json"])
                    if kind == "live" and record.simulated_enrichment is not None:
                        record = record.model_copy(update={"simulated_enrichment": None})
                    if not record.eta_eligible or ipaddress.ip_address(record.src_ip) not in network:
                        continue
                    flows.append(StoredFlow(
                        evidence_id=row["evidence_id"], exporter_id=row["exporter_id"],
                        source_kind=row["source_kind"], record=record, serialized_bytes=row["serialized_bytes"],
                        amx_session_key=row["amx_session_key"], amx_generation=row["amx_generation"],
                    ))
                    if len(flows) > MAX_WINDOW_RECORDS:
                        raise AnalysisLimitError("Peer history exceeds the analysis limit; narrow the window.")
                if baseline_deadline is not None and baseline_clock() >= baseline_deadline:
                    raise AnalysisLimitError("Historical peer baseline read timed out; host NOT EVALUATED.")
        except sqlite3.OperationalError as exc:
            if baseline_deadline is not None and baseline_clock() >= baseline_deadline:
                raise AnalysisLimitError("Historical peer baseline read timed out; host NOT EVALUATED.") from exc
            if baseline_deadline is not None and ((getattr(exc, "sqlite_errorcode", 0) or 0) & 0xff) in {
                sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
            }:
                raise AnalysisLimitError("Historical peer baseline database is busy; host NOT EVALUATED.") from exc
            raise
        return flows

    def pending(self, start: datetime, end: datetime) -> list[sqlite3.Row]:
        with self.connect() as db:
            rows = db.execute(
                """SELECT evidence_id, src_ip, source_kind, record_json FROM metadata
                   WHERE ended_at >= ? AND ended_at < ?
                   AND NOT EXISTS (SELECT 1 FROM hunt_processed p
                                   WHERE p.evidence_id = metadata.evidence_id)
                   ORDER BY ended_at""",
                (start.isoformat(), end.isoformat()),
            ).fetchall()
        eligible = [row for row in rows
                    if MetadataRecord.model_validate_json(row["record_json"]).eta_eligible]
        if len(eligible) != len(rows):
            log.info("Ignored: Unencrypted (%d historical pending records)", len(rows) - len(eligible))
        return eligible

    def save(self, report: dict, processed: list[str] | None = None) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO investigations VALUES (?, ?, ?, ?, ?)",
                (report["id"], report["created_at"], report["ip_address"],
                 report["source_kind"], json.dumps(report, allow_nan=False)),
            )
            db.executemany(
                "INSERT OR IGNORE INTO hunt_processed VALUES (?)",
                [(key,) for key in processed or []],
            )

    def history(
        self, limit: int = 20, report_type: str = "investigation", source_kind: SourceKind | None = None,
        window_start: datetime | None = None, window_end: datetime | None = None,
    ) -> list[dict]:
        with self.connect() as db:
            query = (
                "SELECT report_json FROM investigations "
                "WHERE COALESCE(json_extract(report_json, '$.report_type'), 'investigation') = ? "
                "AND (? IS NULL OR source_kind = ?) ORDER BY created_at DESC"
            )
            parameters = (report_type, source_kind, source_kind)
            reports = []
            for row in db.execute(query, parameters):
                report = json.loads(row["report_json"])
                if report.get("eligibility_policy") != "coverage-aware-v2":
                    continue
                if window_start is not None or window_end is not None:
                    if "window_start" not in report or "window_end" not in report:
                        continue
                    start = datetime.fromisoformat(report["window_start"])
                    end = datetime.fromisoformat(report["window_end"])
                    if start.utcoffset() is None or end.utcoffset() is None:
                        raise ValueError("Saved assessment window requires timezone-aware timestamps.")
                    if (window_start is not None and start < window_start) or (
                        window_end is not None and end > window_end
                    ):
                        continue
                reports.append(report)
                if len(reports) >= limit:
                    break
            return reports

    def report(self, report_id: str, report_type: str = "investigation") -> dict | None:
        with self.connect() as db:
            row = db.execute(
                "SELECT report_json FROM investigations WHERE id = ? "
                "AND COALESCE(json_extract(report_json, '$.report_type'), 'investigation') = ?",
                (report_id, report_type),
            ).fetchone()
        report = json.loads(row["report_json"]) if row else None
        return report if report and report.get("eligibility_policy") == "coverage-aware-v2" else None


# STEPS 2 & 3 - FILTER / MATH: Only prior encrypted observations contribute to a
# baseline. Current-window anomalies must never train their own comparison.
def fetch_host_baseline(
    store: Store, ip: str, kind: SourceKind, before: datetime, *,
    fingerprint_only: bool = False, bounded: bool = False,
) -> Baseline:
    start = before - timedelta(minutes=15)
    flows = (store.flows(ip, kind, start, before, baseline_deadline=baseline_clock() + BASELINE_QUERY_SECONDS)
             if bounded else store.flows(ip, kind, start, before))
    if fingerprint_only:
        flows = fingerprint_flows(flows)
    observed = [f.record for f in flows]
    records = [r for r in observed if r.eta_eligible]
    rates = [rate for r in records if (rate := r.tx_rate) is not None]
    buckets: dict[int, set[str]] = {}
    all_buckets: dict[int, set[str]] = {}
    for r in observed:
        hour = (before - r.ended_at - timedelta(microseconds=1)) // timedelta(hours=1)
        all_buckets.setdefault(hour, set()).add(r.dst_ip)
        if r.eta_eligible:
            buckets.setdefault(hour, set()).add(r.dst_ip)
    return Baseline(
        observed_protocols=sorted({r.protocol for r in observed}),
        observed_destinations=sorted({r.dst_ip for r in observed}),
        observed_peer_peak=max(map(len, all_buckets.values()), default=None),
        status="ready" if len(records) >= MIN_BASELINE_RECORDS else "insufficient_history",
        window_start=start, window_end=before, record_count=len(records),
        unverified_record_count=sum(r.encryption_status == "unverified" for r in records),
        tx_rate_mean=statistics.mean(rates) if len(rates) >= MIN_BASELINE_RECORDS else None,
        tx_rate_std_dev=statistics.pstdev(rates) if len(rates) >= MIN_BASELINE_RECORDS else None,
        destinations=sorted({r.dst_ip for r in records}),
        asns=[],  # Retained for schema compatibility; ASN is no longer collected.
        peak_hourly_peers=max(map(len, buckets.values()), default=None),
        ja3_hashes=sorted({r.ja3_hash for r in records if r.ja3_hash}),
        ja4_hashes=sorted({r.ja4_hash for r in records if r.ja4_hash}),
    )


def historical_peer_peak(store: Store, ip: str, kind: SourceKind, before: datetime, span: timedelta) -> int | None:
    history = store.flows(ip, kind, before - timedelta(days=30), before)
    if not history:
        return None
    active: deque[MetadataRecord] = deque()
    peers: Counter[str] = Counter()
    peak = 0
    for flow in history:
        record = flow.record
        while active and active[0].ended_at <= record.ended_at - span:
            expired = active.popleft()
            peers[expired.dst_ip] -= 1
            if peers[expired.dst_ip] == 0:
                del peers[expired.dst_ip]
        active.append(record)
        peers[record.dst_ip] += 1
        peak = max(peak, len(peers))
    return peak


FLAG_NAMES = {"Beaconing": "beaconing_flagged", "Exfiltration": "exfiltration_flagged",
              "Regular tunnel": "tunnel_flagged", "Suspicious auth": "suspicious_auth_flagged",
              "Fan-out": "fan_out_flagged", "Unexpected destination": "unexpected_destination_flagged",
              "Periodic connections": "periodic_connections_flagged",
              "Repeated encrypted uploads": "repeated_upload_flagged",
              "DNS burst": "dns_burst_flagged"}
WINDOW_PATTERNS = ("Periodic connections", "Repeated encrypted uploads", "DNS burst")


def protocol_window_facts(flows: list[StoredFlow]) -> dict[str, dict]:
    """Measure distinct sessions, not AMX interval exports or intended script cadence."""
    sessions: dict[tuple, list[StoredFlow]] = defaultdict(list)
    for flow in flows:
        if not flow.record.eta_eligible:
            continue
        identity = ((flow.exporter_id,) if flow.exporter_id.startswith("amx-assumed:")
                    else (flow.exporter_id, flow.record.record_id))
        sessions[identity].append(flow)
    endpoints: dict[tuple, list[dict]] = defaultdict(list)
    for intervals in sessions.values():
        intervals.sort(key=lambda f: (f.record.started_at, f.record.ended_at, f.evidence_id))
        latest = intervals[-1]
        r = latest.record
        dns = (r.application or "").casefold() == "dns" or r.protocol == "DNS"
        tcp = r.protocol in {"6", "TCP", "HTTPS", "SSH", "SSH-2.0", "TLS"} or r.protocol.startswith(("TLS ", "TLSV"))
        if not dns and not tcp:
            continue
        overlap = any(b.record.started_at < a.record.ended_at for a, b in zip(intervals, intervals[1:]))
        status = "unverified" if any(f.record.encryption_status == "unverified" for f in intervals) else "verified"
        endpoints[(r.dst_ip, r.dst_port, "DNS" if dns else "TCP", status)].append({
            "anchor": latest.evidence_id, "start": intervals[0].record.started_at,
            "end": max(f.record.ended_at for f in intervals),
            "tx": sum(f.record.tx_bytes for f in intervals),
            "rx": sum(f.record.rx_bytes for f in intervals), "overlap": overlap,
            "application": r.application, "protocol": r.protocol,
        })
    result = {}
    for (destination_ip, port, transport, encryption_status), observations in endpoints.items():
        observations.sort(key=lambda item: (item["start"], item["anchor"]))
        starts = [item["start"] for item in observations]
        timing_starts = sorted(set(starts))
        burst_starts = timing_starts[:1] + [
            b for a, b in zip(timing_starts, timing_starts[1:])
            if b - a >= timedelta(milliseconds=100)
        ]
        gaps = [(b - a).total_seconds() for a, b in zip(burst_starts, burst_starts[1:])]
        recent_gaps = gaps[-MIN_TIMING_SAMPLES:]
        mean = statistics.mean(recent_gaps) if recent_gaps else 0
        cv = statistics.pstdev(recent_gaps) / mean if mean > 0 else None
        tx, rx = sum(item["tx"] for item in observations), sum(item["rx"] for item in observations)
        overlap = any(item["overlap"] for item in observations)
        active: deque[datetime] = deque()
        peak = 0
        for timestamp in starts:
            while active and active[0] <= timestamp - timedelta(seconds=10):
                active.popleft()
            active.append(timestamp)
            peak = max(peak, len(active))
        patterns = {
            "Periodic connections": bool(transport == "TCP" and not overlap
                                         and len(gaps) >= MIN_TIMING_SAMPLES
                                         and cv is not None and cv <= 0.05),
            "Repeated encrypted uploads": bool(not overlap
                                              and sum(item["tx"] >= 256 * 1024 for item in observations) >= 3
                                              and tx >= 3 * 1024 * 1024 and tx > 100 * rx),
            "DNS burst": bool(transport == "DNS" and len(observations) >= 50 and peak >= 30),
        }
        anchor = max(observations, key=lambda item: (item["end"], item["anchor"]))["anchor"]
        result[anchor] = {
            "patterns": patterns, "transport": transport, "destination_ip": destination_ip,
            "destination_port": port,
            "encrypted": encryption_status == "verified", "encryption_status": encryption_status,
            "distinct_sessions": len(observations),
            "distinct_start_events": len(timing_starts),
            "coincident_session_starts": len(starts) - len(timing_starts),
            "connection_bursts": len(burst_starts), "burst_idle_seconds": 0.1,
            "interval_samples": len(recent_gaps), "total_intervals": len(gaps),
            "interval_mean_seconds": mean or None,
            "timing_cv": cv, "tx_bytes": tx, "rx_bytes": rx,
            "peak_sessions_per_10_seconds": peak if transport == "DNS" else None,
            "observation_span_seconds": (starts[-1] - starts[0]).total_seconds(),
            "overlapping_amx_intervals": overlap,
            "application": observations[-1]["application"], "protocol": observations[-1]["protocol"],
            "interpretation": "Behavioral observation, not proof of compromise, a process name, or DNS payload tunneling.",
        }
    return result


def evaluate_flow(current_flow: dict, historical_baseline: dict) -> dict:
    """Return strict Boolean decisions, with unavailable window checks recorded separately."""
    return _flow_facts(current_flow, historical_baseline)["flags"]


def _flow_facts(current_flow: dict, historical_baseline: dict) -> dict:
    """Evaluate normalized counters and record unavailable comparisons separately."""
    f, b = current_flow, historical_baseline
    std, interval = f.get("timing_std_dev"), f.get("interval_mean")
    cv = std / interval if std is not None and interval is not None and interval > 0 else f.get("timing_cv")
    tx, rx = f["tx_bytes"], f["rx_bytes"]
    ratio = tx / rx if rx else None
    rate, mean = f["tx_rate"], b.get("baseline_tx_rate")
    peers, peak = f["current_peer_count"], b.get("historical_max_peer_count")
    destinations = b.get("destinations")
    new = f["destination_ip"] not in destinations if destinations is not None else None
    protocol = f.get("protocol", "").upper()
    protocols = b.get("protocols")
    new_protocol = protocol not in {p.upper() for p in protocols} if protocol and protocols is not None else None
    samples = f.get("interval_samples")
    eta = f.get("encrypted", True)
    available = {
        "Beaconing": eta and cv is not None and samples is not None and samples >= MIN_TIMING_SAMPLES,
        "Exfiltration": eta and mean is not None and rate is not None,
        "Regular tunnel": eta,
        "Suspicious auth": protocol not in {"LDAP", "LDAPS", "KERBEROS"} or new_protocol is not None,
        "Fan-out": peak is not None,
        "Unexpected destination": new is True or new_protocol is True or (
            new is not None and new_protocol is not None
        ),
        **{name: False for name in WINDOW_PATTERNS},
    }
    patterns = {
        "Beaconing": bool(eta and cv is not None and cv <= 0.05 and available["Beaconing"]),
        "Exfiltration": bool(eta and mean is not None and rate is not None and tx > 100 * rx and rate > 3 * mean),
        "Regular tunnel": bool(eta and mean is None and tx > 100 * rx),
        "Suspicious auth": protocol in {"LDAP", "LDAPS", "KERBEROS"} and new_protocol is True,
        "Fan-out": peak is not None and peers > peak,
        "Unexpected destination": new is True or new_protocol is True,
        **{name: False for name in WINDOW_PATTERNS},
    }
    return {
        "timing_cv": cv, "tx_rx_ratio": ratio, "zero_rx": rx == 0,
        "tx_rate": rate, "baseline_tx_rate": mean,
        "peer_count": peers, "baseline_peak_hourly_peers": peak, "new_destination": new,
        "patterns": patterns,
        "flags": {key: patterns[name] for name, key in FLAG_NAMES.items()},
        "unavailable_checks": [key for name, key in FLAG_NAMES.items() if not available[name]],
        "scenario_context": {"zero_reply": rx == 0, "high_outbound_asymmetry": tx > 100 * rx,
                             "periodic": cv is not None and cv <= 0.05,
                             "near_threshold_jitter": cv is not None and 0.05 < cv <= 0.06,
                             "ssh": protocol.startswith("SSH"), "tls": protocol.startswith("TLS") or protocol == "HTTPS",
                             "quic_download": protocol == "QUIC" and rx > tx},
        "limitations": {"duration_unavailable": rate is None,
                        "interval_samples_missing": samples is None,
                        "interval_samples_too_low": samples is not None and samples < MIN_TIMING_SAMPLES,
                        "baseline_history_missing_or_insufficient": mean is None},
    }


def protocol_behavior_fact(measured: dict) -> dict:
    facts = _flow_facts(
        {"tx_bytes": measured["tx_bytes"], "rx_bytes": measured["rx_bytes"], "tx_rate": None,
         "current_peer_count": 0, "destination_ip": "", "protocol": measured["protocol"], "encrypted": False},
        {},
    )
    status = measured.get("encryption_status", "verified" if measured.get("encrypted") else "unencrypted")
    facts.update(application=measured["application"], protocol=measured["protocol"], encryption_status=status,
                 protocol_behavior=measured, unavailable_checks=list(FLAG_NAMES.values()))
    if status == "unverified":
        facts["limitations"]["encryption_assumed_unverified"] = True
    for name in WINDOW_PATTERNS:
        facts["patterns"][name] = measured["patterns"][name]
        facts["flags"][FLAG_NAMES[name]] = measured["patterns"][name]
        facts["unavailable_checks"].remove(FLAG_NAMES[name])
    if status in {"verified", "unverified"} and measured["patterns"]["Periodic connections"]:
        # This is measured cross-session timing, never an invented within-flow interval.
        facts["patterns"]["Beaconing"] = True
        facts["flags"]["beaconing_flagged"] = True
        facts["unavailable_checks"].remove("beaconing_flagged")
        facts["timing_cv"] = measured["timing_cv"]
        facts["limitations"]["cross_session_timing"] = True
    facts["threat_intel_category"] = (
        "Suspicious_Activity"
        if facts["flags"]["periodic_connections_flagged"] or facts["flags"]["repeated_upload_flagged"]
        else "None"
    )
    facts["threat_intel_source"] = "derived_window_indicator_not_external_intelligence"
    return facts


def _legacy_analyze(
    store: Store, ip: str, kind: SourceKind, start: datetime, end: datetime,
    current_flows: list[StoredFlow] | None = None,
    baseline_before: datetime | None = None,
    protocol_context: list[StoredFlow] | None = None,
) -> Analysis:
    if baseline_before is not None and (current_flows is None or baseline_before > start):
        raise ValueError("An alternate baseline must precede the window and use explicit current flows")
    scope = live_scope() if kind == "live" else None
    flows = store.flows(ip, kind, start, end) if current_flows is None else current_flows
    flows = [flow.model_copy(update={"record": enrich_destination(flow.record)}) for flow in flows]
    flows = [flow for flow in flows if flow.record.eta_eligible]
    if scope is not None:
        flows = [flow for flow in flows if in_live_scope(flow.record, scope)]
    encrypted = [f for f in flows if f.record.encrypted]
    before = start if baseline_before is None else baseline_before
    baseline = fetch_host_baseline(store, ip, kind, before)
    signals: list[Signal] = []
    limitations = [
        "Behavioral indicators are not proof of compromise; corroborate before containment.",
        "JA3/JA4 values are context only, not verified malware signatures.",
        "Baselines depend on collector coverage and can be poisoned by already-compromised history.",
    ]
    if any(f.record.encryption_status == "unverified" for f in flows) or baseline.unverified_record_count:
        limitations.append("Encryption is assumed, not observed, for unverified classifications; associated flags are conditional.")
    if any(f.exporter_id.startswith("amx-assumed:") for f in flows):
        limitations.append(
            "AMX counters are assumed to be interval deltas and offset-free timestamps UTC; "
            "these assumptions are not yet verified."
        )
    if any(f.record.duration_unavailable for f in flows):
        limitations.append("Some records have no measurable duration; their transfer rates cannot be calculated.")
    if baseline.status != "ready":
        limitations.append(f"Need at least {MIN_BASELINE_RECORDS} prior encrypted records; baseline is not ready.")
    if any(f.record.interval_samples is None or f.record.interval_samples < MIN_TIMING_SAMPLES for f in flows):
        limitations.append("Some records lack at least 20 measured intervals; beaconing cannot be scored for them.")
    combined = []
    context = flows if protocol_context is None else [
        flow.model_copy(update={"record": enrich_destination(flow.record)}) for flow in protocol_context
    ]
    window_facts = protocol_window_facts(
        [flow for flow in context if in_live_scope(flow.record, scope)]
    )
    peers = len({f.record.dst_ip for f in flows})
    peer_peak = (baseline.observed_peer_peak if end - start == timedelta(hours=1) else
                 historical_peer_peak(store, ip, kind, before, end - start))
    for flow in flows:
        r = flow.record
        new_destination = r.dst_ip not in baseline.destinations
        ready = baseline.status == "ready"
        asymmetric = r.tx_bytes > 0 and (r.rx_bytes == 0 or r.tx_bytes > 100 * r.rx_bytes)
        ratio_text = f"{r.ratio:.2f}" if r.ratio is not None else "undefined (rx=0)"
        flow_input = {"timing_std_dev": r.timing_std_dev, "interval_mean": r.interval_mean,
             "tx_bytes": r.tx_bytes, "rx_bytes": r.rx_bytes, "tx_rate": r.tx_rate,
             "current_peer_count": peers, "destination_ip": r.dst_ip, "interval_samples": r.interval_samples,
             "protocol": r.protocol, "encrypted": r.eta_eligible}
        baseline_input = {"baseline_tx_rate": baseline.tx_rate_mean if ready else None,
             "historical_max_peer_count": peer_peak,
             "destinations": baseline.observed_destinations or None, "protocols": baseline.observed_protocols or None}
        facts = _flow_facts(flow_input, baseline_input)
        cv = facts["timing_cv"]
        facts["application"] = r.application
        facts["application_id"] = r.application_id
        facts["tls_server_name_exported"] = r.tls_server_name is not None
        facts["protocol"] = r.protocol
        facts["destination_ip"] = r.dst_ip
        facts["dst_country"] = r.dst_country
        facts["dst_asn_name"] = r.dst_asn_name
        facts["dst_geoip_source"] = r.dst_geoip_source
        facts["destination_port"] = r.dst_port
        facts["encrypted"] = r.encrypted
        facts["encryption_status"] = r.encryption_status
        facts["duration_ms"] = r.duration * 1000 if r.duration is not None else None
        facts["ja3_observed"] = r.ja3_hash is not None
        facts["amx_metadata"] = model_metadata(r)
        facts["ja3_previously_observed"] = (
            r.ja3_hash in baseline.ja3_hashes if r.ja3_hash and baseline.ja3_hashes else None
        )
        facts["simulated_enrichment"] = None
        facts["threat_intel_category"] = "None"
        facts["threat_intel_source"] = "derived_window_indicator_not_external_intelligence"
        if r.encryption_status == "unverified":
            facts["limitations"]["encryption_assumed_unverified"] = True
        if baseline.unverified_record_count:
            facts["limitations"]["baseline_includes_unverified_encryption"] = True
        regular = cv is not None and cv <= 0.05 and (
            r.interval_samples is not None and r.interval_samples >= MIN_TIMING_SAMPLES
        )
        facts["new_asn"] = None
        if end - start != timedelta(hours=1):
            facts["baseline_peak_hourly_peers"] = None
            facts["baseline_peak_window_peers"] = peer_peak
            facts["baseline_peer_window_seconds"] = (end - start).total_seconds()
        if flow.exporter_id.startswith("amx-assumed:"):
            facts["limitations"]["unverified_amx_counter_and_timezone_assumptions"] = True
        combined.append(facts)
        qualifier = (
            " [Encryption assumed, not observed, in current or baseline data.]"
            if r.encryption_status == "unverified" or baseline.unverified_record_count else ""
        )
        if regular and cv is not None and new_destination and ready:
            signals.append(Signal(
                kind="C2 Beaconing", evidence_id=flow.evidence_id, playbook_id="PB-C2",
                math=f"timing CV={cv:.4f} <= 0.05; n={r.interval_samples} >= 20; "
                     f"destination {r.dst_ip} absent from {baseline.record_count} baseline records.{qualifier}",
            ))
        mean = baseline.tx_rate_mean
        std = baseline.tx_rate_std_dev
        rate = r.tx_rate
        if ready and new_destination and asymmetric and mean is not None and std is not None and rate is not None:
            if rate > 3 * mean and rate > mean + 3 * std:
                signals.append(Signal(
                    kind="Data Exfiltration", evidence_id=flow.evidence_id, playbook_id="PB-EXFIL",
                    math=f"tx/rx={r.tx_bytes}/{r.rx_bytes}={ratio_text}; "
                         f"tx rate={rate:.2f} B/s > 3*mean={3 * mean:.2f} "
                         f"and mean+3*std={mean + 3 * std:.2f} B/s; new destination {r.dst_ip}.{qualifier}",
                ))
        if asymmetric and regular and cv is not None and not ready:
            signals.append(Signal(
                kind="One-way Regular Tunnel", evidence_id=flow.evidence_id, playbook_id="PB-TUNNEL",
                math=f"tx/rx={ratio_text}; timing CV={cv:.4f} <= 0.05; "
                     f"n={r.interval_samples}; historical context insufficient.{qualifier}",
            ))
    status: Literal["no_data", "insufficient_context", "no_anomaly", "suspicious"]
    context_records = {flow.evidence_id: flow.record for flow in context}
    measured_anomalies = []
    for anchor, measured in window_facts.items():
        if any(measured["patterns"].values()):
            window_fact = protocol_behavior_fact(measured)
            if anchor in context_records:
                representative = context_records[anchor]
                window_fact["dst_country"] = representative.dst_country
                window_fact["dst_asn_name"] = representative.dst_asn_name
                window_fact["dst_geoip_source"] = representative.dst_geoip_source
                window_fact["simulated_enrichment"] = None
                window_fact["application_id"] = representative.application_id
                window_fact["tls_server_name_exported"] = representative.tls_server_name is not None
                window_fact["duration_ms"] = (
                    representative.duration * 1000 if representative.duration is not None else None
                )
                window_fact["ja3_observed"] = representative.ja3_hash is not None
                window_fact["ja3_previously_observed"] = (
                    representative.ja3_hash in baseline.ja3_hashes
                    if representative.ja3_hash and baseline.ja3_hashes else None
                )
            measured_anomalies.append(window_fact)
    combined.extend(measured_anomalies)
    if combined:
        related = [
            {"ended_at": flow.record.ended_at.isoformat(),
             "application": flow.record.application, "protocol": flow.record.protocol,
             "metadata": model_metadata(flow.record)}
            for flow in store.flows(ip, kind, start, end, include_context=True)
            if not flow.record.eta_eligible and in_live_scope(flow.record, scope)
        ]
        combined[0]["same_host_plaintext_context"] = related[:12]
        combined[0]["same_host_plaintext_context_count"] = len(related)
    if measured_anomalies:
        status = "suspicious"
    elif not flows:
        status = "no_data"
        limitations.append("No eligible encrypted metadata in the requested window; this is not a clean bill of health.")
    elif signals:
        status = "suspicious"
    elif baseline.status != "ready" or any(
        f.record.interval_samples is None or f.record.interval_samples < MIN_TIMING_SAMPLES for f in flows
    ):
        status = "insufficient_context"
    else:
        status = "no_anomaly"
    return Analysis(
        ip_address=ip, source_kind=kind, window_start=start, window_end=end,
        status=status, total_records=len(flows), encrypted_records=len(encrypted), eligible_records=len(flows),
        baseline=baseline, signals=signals, evidence=flows, limitations=limitations, combined_facts=combined,
    )


LAB_BASELINE_SECONDS = 300
LAB_LOOKBACK = timedelta(minutes=15)
HOST_BASELINE_SECONDS = 86400
HOST_LOOKBACK = timedelta(days=30)
COVERAGE_INDICATORS = (
    "extreme_behavioral_deviation", "new_destination_asn", "timing_irregularity", "ja3_anomaly",
)


def _session_flows(flows: list[StoredFlow], *, preserve_invalid: bool = False) -> list[StoredFlow]:
    grouped: dict[tuple[str, ...], list[StoredFlow]] = defaultdict(list)
    for flow in flows:
        identity = ((flow.record.src_ip, flow.amx_session_key, flow.amx_generation)
                    if flow.amx_session_key is not None and flow.amx_generation is not None else
                    (flow.record.src_ip, flow.exporter_id) if flow.exporter_id.startswith("amx-assumed:")
                    else (flow.record.src_ip, flow.exporter_id, flow.evidence_id))
        grouped[identity].append(flow)
    sessions = []
    for intervals in grouped.values():
        intervals.sort(key=lambda flow: (flow.record.started_at, flow.record.ended_at, flow.evidence_id))
        if intervals[0].exporter_id.startswith("amx-assumed:") and intervals[0].amx_generation is None:
            if preserve_invalid:
                sessions.append(intervals[-1].model_copy(update={"session_error": "missing_session_generation"}))
            continue
        if any(b.record.started_at < a.record.ended_at for a, b in zip(intervals, intervals[1:])):
            log.warning("Skipped overlapping session intervals in behavioral profiling")
            if preserve_invalid:
                sessions.append(intervals[-1].model_copy(update={"session_error": "overlapping_session_intervals"}))
            continue
        preferred = intervals[-1]
        updates: dict = {}
        for field in AMX_DETAIL_FIELDS:
            values = {getattr(flow.record, field) for flow in intervals if getattr(flow.record, field) is not None}
            updates[field] = next(iter(values)) if len(values) == 1 else None
        record = MetadataRecord.model_validate({
            **preferred.record.model_dump(), **updates,
            "started_at": min(flow.record.started_at for flow in intervals),
            "ended_at": max(flow.record.ended_at for flow in intervals),
            "tx_bytes": sum(flow.record.tx_bytes for flow in intervals),
            "rx_bytes": sum(flow.record.rx_bytes for flow in intervals),
            "duration_unavailable": any(flow.record.duration_unavailable for flow in intervals),
        })
        sessions.append(preferred.model_copy(update={
            "record": record, "serialized_bytes": sum(flow.serialized_bytes for flow in intervals),
        }))
    return sorted(sessions, key=lambda flow: (flow.record.started_at, flow.evidence_id))


def aggregate_host_history(
    store: Store, ip: str, kind: SourceKind, start: datetime, end: datetime,
    excluded_exporters: set[str], *, protocol: str | None = None, dst_port: int | None = None,
    excluded_evidence_ids: set[str] | None = None, trusted_only: bool = False,
) -> list[StoredFlow]:
    """Collapse complete sessions only when their validated intervals can be represented exactly."""
    deadline = baseline_clock() + BASELINE_QUERY_SECONDS
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)

    def micros(value: str) -> int:
        parsed = datetime.fromisoformat(value)
        if parsed.utcoffset() is None:
            raise ValueError("Naive baseline timestamp")
        delta = parsed.astimezone(timezone.utc) - epoch
        return (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds

    def check_deadline() -> None:
        if baseline_clock() >= deadline:
            raise AnalysisLimitError("Historical baseline aggregation timed out; host NOT EVALUATED.")

    def validated_details(payload: str, host: str, indexed_end: str) -> str | None:
        # SQLite's JSON functions do not enforce the MetadataRecord contract, and
        # their handling of duplicate keys can differ from the model parser.
        def unique_keys(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate JSON key")
                result[key] = value
            return result

        try:
            raw = json.loads(payload, object_pairs_hook=unique_keys)
            record = MetadataRecord.model_validate_json(payload)
            if (record.src_ip != host or record.ended_at.isoformat() != indexed_end
                    or micros(raw["started_at"]) != micros(record.started_at.isoformat())
                    or micros(raw["ended_at"]) != micros(record.ended_at.isoformat())):
                return None
            # Historical filtering and fingerprint normalization precede grouping.
            # Require both to be invariant for sessions with differing details.
            fingerprints = (record.ja3_hash, record.ja3s_hash)
            safe = (record.encrypted and record.ja3_hash is not None
                    and all(value is None or (value == value.lower() and value != "0" * 32)
                            for value in fingerprints))
            return json.dumps({"safe": safe, **{field: getattr(record, field) for field in AMX_DETAIL_FIELDS}},
                              allow_nan=False)
        except (ValueError, TypeError, KeyError, OverflowError):
            return None

    detail_paths = ", ".join(f"'$.{field}'" for field in AMX_DETAIL_FIELDS)
    detail_columns = ",\n".join(
        f"min(json_extract(details, '$.{field}')) AS {field}_min, "
        f"max(json_extract(details, '$.{field}')) AS {field}_max"
        for field in AMX_DETAIL_FIELDS
    )
    detail_variation = " OR ".join(
        f"count(DISTINCT json_extract(details, '$.{field}')) > 1 OR "
        f"(count(json_extract(details, '$.{field}')) > 0 AND "
        f"count(json_extract(details, '$.{field}')) < count(*))"
        for field in AMX_DETAIL_FIELDS
    )
    filters = ["m.source_kind=?", "m.src_ip=?", "m.ended_at>=?", "m.ended_at<?"]
    scope_params: list = [kind, ip, start.isoformat(), end.isoformat()]
    if trusted_only:
        filters.append("EXISTS (SELECT 1 FROM trusted_amx_records t WHERE t.evidence_id=m.evidence_id)")
    if protocol is not None:
        filters.append("json_extract(m.record_json,'$.protocol')=?")
        scope_params.append(protocol)
    if dst_port is not None:
        filters.append("json_extract(m.record_json,'$.dst_port')=?")
        scope_params.append(dst_port)
    if excluded_exporters:
        filters.append(f"m.exporter_id NOT IN ({','.join('?' for _ in excluded_exporters)})")
        scope_params.extend(sorted(excluded_exporters))
    excluded_ids = sorted(excluded_evidence_ids or ())
    if excluded_ids:
        filters.append(f"m.evidence_id NOT IN ({','.join('?' for _ in excluded_ids)})")
        scope_params.extend(excluded_ids)
    scoped_where = " AND ".join(filters)
    query = f"""
        WITH inputs AS MATERIALIZED (
                 SELECT m.evidence_id, m.exporter_id, m.serialized_bytes, m.record_json,
                     EXISTS (SELECT 1 FROM trusted_amx_records t WHERE t.evidence_id=m.evidence_id) AS trusted_amx,
                   s.session_key, s.generation,
                   CASE WHEN s.session_key IS NOT NULL AND s.generation IS NOT NULL
                        THEN json_array(m.src_ip, s.session_key, s.generation)
                        WHEN substr(m.exporter_id,1,12)='amx-assumed:'
                        THEN json_array(m.src_ip, m.exporter_id)
                        ELSE json_array(m.src_ip, m.exporter_id, m.evidence_id) END AS session_id,
                   baseline_micros(json_extract(m.record_json,'$.started_at')) AS started,
                   baseline_micros(json_extract(m.record_json,'$.ended_at')) AS ended,
                   json_remove(m.record_json, '$.record_id', '$.started_at', '$.ended_at',
                               '$.tx_bytes', '$.rx_bytes', '$.duration_unavailable', {detail_paths}) AS common,
                   baseline_validated_details(m.record_json, m.src_ip, m.ended_at) AS details,
                   json_extract(m.record_json,'$.tx_bytes') AS tx,
                   json_extract(m.record_json,'$.rx_bytes') AS rx,
                   coalesce(json_extract(m.record_json,'$.duration_unavailable'),0) AS no_duration,
                   CASE WHEN json_type(m.record_json,'$.record_id') IS NOT 'text'
                              OR length(json_extract(m.record_json,'$.record_id')) NOT BETWEEN 1 AND 160
                              OR m.serialized_bytes != length(CAST(m.record_json AS BLOB))
                              OR json_type(m.record_json,'$.tx_bytes') IS NOT 'integer'
                              OR typeof(json_extract(m.record_json,'$.tx_bytes')) IS NOT 'integer'
                              OR json_extract(m.record_json,'$.tx_bytes') < 0
                              OR json_type(m.record_json,'$.rx_bytes') IS NOT 'integer'
                              OR typeof(json_extract(m.record_json,'$.rx_bytes')) IS NOT 'integer'
                              OR json_extract(m.record_json,'$.rx_bytes') < 0
                              OR coalesce(json_type(m.record_json,'$.duration_unavailable'),'false')
                                  NOT IN ('true','false')
                              OR typeof(m.exporter_id) IS NOT 'text'
                              OR length(m.exporter_id) NOT BETWEEN 1 AND 160
                              OR (s.session_key IS NULL) != (s.generation IS NULL)
                              OR (s.session_key IS NOT NULL AND
                                  (m.source_kind != 'live' OR typeof(s.session_key) IS NOT 'text'
                                   OR typeof(s.generation) IS NOT 'text'
                                   OR length(s.session_key) = 0 OR length(s.generation) = 0))
                        THEN 1 ELSE 0 END AS invalid
            FROM metadata m LEFT JOIN metadata_sessions s ON s.evidence_id=m.evidence_id
                        WHERE {scoped_where}
              AND NOT baseline_excluded(m.exporter_id)
        ), ordered AS (
            SELECT *,
                   row_number() OVER (PARTITION BY session_id ORDER BY started DESC, ended DESC, evidence_id DESC) AS last_row,
                   lag(ended) OVER (PARTITION BY session_id ORDER BY started, ended, evidence_id) AS previous_end
            FROM inputs
        )
        SELECT min(started) AS first_start, max(ended) AS last_end,
               sum(tx) AS tx_total, sum(rx) AS rx_total, sum(serialized_bytes) AS bytes_total,
               max(no_duration) AS any_no_duration,
               max(invalid OR ended < started OR (ended = started AND NOT no_duration)
                   OR started < ? OR ended > ?
                   OR (json_extract(record_json,'$.interval_mean') IS NOT NULL AND
                       (no_duration OR json_extract(record_json,'$.interval_mean')
                         * json_extract(record_json,'$.interval_samples') > (ended-started)/1000000.0 + 0.000001))
               ) AS invalid_interval,
               max(previous_end IS NOT NULL AND started < previous_end) AS overlaps,
               min(common) IS NOT max(common) AS heterogeneous,
               min(details IS NOT NULL) AS validated,
               min(json_extract(details, '$.safe')) AS details_safe,
               ({detail_variation}) AS details_vary,
               {detail_columns},
               max(CASE WHEN last_row=1 THEN record_json END) AS representative,
               max(CASE WHEN last_row=1 THEN evidence_id END) AS evidence_id,
               max(CASE WHEN last_row=1 THEN exporter_id END) AS exporter_id,
               max(CASE WHEN last_row=1 THEN session_key END) AS session_key,
               max(CASE WHEN last_row=1 THEN generation END) AS generation,
               max(CASE WHEN last_row=1 THEN trusted_amx END) AS trusted_amx
        FROM ordered GROUP BY session_id LIMIT ?
    """
    try:
        with store.connect() as db:
            db.execute("PRAGMA busy_timeout=0")
            check_deadline()
            db.execute("BEGIN")
            db.set_progress_handler(lambda: int(baseline_clock() >= deadline), 1000)
            db.create_function("baseline_micros", 1, micros, deterministic=True)
            db.create_function("baseline_validated_details", 3, validated_details, deterministic=True)
            db.create_function("baseline_excluded", 1, lambda value: value in excluded_exporters, deterministic=True)
            count, size, minimum_size = db.execute(
                "SELECT count(*), coalesce(sum(m.serialized_bytes),0), coalesce(min(m.serialized_bytes),0) "
                f"FROM metadata m WHERE {scoped_where}", scope_params,
            ).fetchone()
            check_deadline()
            if count > MAX_WINDOW_RECORDS:
                raise AnalysisLimitError(
                    f"Historical baseline exceeds {MAX_WINDOW_RECORDS} raw records; "
                    "no truncated history scored; host NOT EVALUATED."
                )
            if count > MAX_BASELINE_SCAN_RECORDS or size > MAX_BASELINE_SCAN_BYTES or minimum_size < 0:
                raise AnalysisLimitError("Historical baseline exceeds aggregation input budget; host NOT EVALUATED.")
            actual_size = db.execute(
                "SELECT coalesce(sum(length(CAST(m.record_json AS BLOB))),0) FROM metadata m "
                f"WHERE {scoped_where}", scope_params,
            ).fetchone()[0]
            check_deadline()
            if actual_size != size or actual_size > MAX_BASELINE_SCAN_BYTES:
                raise AnalysisLimitError("Historical baseline exceeds or violates its input budget; host NOT EVALUATED.")
            results: list[StoredFlow] = []
            total_bytes = 0
            parameters = (*scope_params, micros(start.isoformat()),
                          micros((utc_now() + timedelta(minutes=5)).isoformat()), MAX_WINDOW_RECORDS + 1)
            for index, row in enumerate(db.execute(query, parameters)):
                check_deadline()
                if index >= MAX_WINDOW_RECORDS:
                    raise AnalysisLimitError("Historical baseline exceeds session summary budget; host NOT EVALUATED.")
                if row["invalid_interval"] or not row["validated"]:
                    raise AnalysisLimitError(
                        "Historical baseline contains invalid or out-of-window intervals that cannot be aggregated exactly; "
                        "host NOT EVALUATED."
                    )
                if row["heterogeneous"]:
                    raise AnalysisLimitError(
                        "Historical baseline has differing non-detail fields that cannot be aggregated exactly; "
                        "host NOT EVALUATED."
                    )
                if row["details_vary"] and not row["details_safe"]:
                    raise AnalysisLimitError(
                        "Historical baseline has differing detail fields without equivalent validated filtering and "
                        "fingerprints; host NOT EVALUATED."
                    )
                if row["overlaps"]:
                    raise AnalysisLimitError("Historical baseline has overlapping intervals; host NOT EVALUATED.")
                if row["exporter_id"].startswith("amx-assumed:") and row["generation"] is None:
                    raise AnalysisLimitError("Historical baseline lacks session generation; host NOT EVALUATED.")
                total_bytes += len(row["representative"].encode("utf-8"))
                if total_bytes > MAX_BASELINE_SUMMARY_BYTES:
                    raise AnalysisLimitError("Historical baseline exceeds summary size budget; host NOT EVALUATED.")
                record = MetadataRecord.model_validate_json(row["representative"])
                details = {
                    field: row[f"{field}_min"] if row[f"{field}_min"] == row[f"{field}_max"] else None
                    for field in AMX_DETAIL_FIELDS
                }
                record = MetadataRecord.model_validate({
                    **record.model_dump(), **details,
                    "started_at": epoch + timedelta(microseconds=row["first_start"]),
                    "ended_at": epoch + timedelta(microseconds=row["last_end"]),
                    "tx_bytes": row["tx_total"], "rx_bytes": row["rx_total"],
                    "duration_unavailable": bool(row["any_no_duration"]),
                })
                if row["details_vary"] and (not record.encrypted or not (record.ja3_hash or record.ja3s_hash)):
                    raise AnalysisLimitError(
                        "Historical baseline detail conflicts change post-aggregation filtering; host NOT EVALUATED."
                    )
                results.append(StoredFlow(
                    evidence_id=row["evidence_id"], exporter_id=row["exporter_id"], source_kind=kind,
                    record=record, serialized_bytes=row["bytes_total"],
                    amx_session_key=row["session_key"], amx_generation=row["generation"],
                    trusted_amx=bool(row["trusted_amx"]),
                ))
            check_deadline()
            return results
    except sqlite3.OperationalError as exc:
        if baseline_clock() >= deadline:
            raise AnalysisLimitError("Historical baseline aggregation timed out; host NOT EVALUATED.") from exc
        raise AnalysisLimitError(f"Historical baseline cannot be aggregated safely: {exc}; host NOT EVALUATED.") from exc
    except sqlite3.DatabaseError as exc:
        raise AnalysisLimitError(f"Historical baseline cannot be aggregated safely: {exc}; host NOT EVALUATED.") from exc
    except AnalysisLimitError:
        raise
    except (ValueError, TypeError, OverflowError) as exc:
        raise AnalysisLimitError("Historical baseline contains invalid data; host NOT EVALUATED.") from exc


def _profile_span(flows: list[StoredFlow]) -> float:
    if len(flows) < 2:
        return 0.0
    starts = [flow.record.started_at for flow in flows]
    return (max(starts) - min(starts)).total_seconds()


def _coverage_confidence(
    record: MetadataRecord, history: list[StoredFlow], span_seconds: float,
    maturity_seconds: int = LAB_BASELINE_SECONDS,
) -> tuple[float, list[str]]:
    reasons = []
    count = len(history)
    score = 0.9 * min(span_seconds / maturity_seconds, 1.0) + 0.1 * min(count / 5, 1.0)
    if count < 2:
        reasons.append("Fewer than two historical sessions")
    if span_seconds < maturity_seconds:
        reasons.append(f"Historical session starts span less than {maturity_seconds} seconds")
    for label, field in (("JA3", "ja3_hash"), ("JA3S", "ja3s_hash")):
        fraction = sum(getattr(flow.record, field) is not None for flow in history) / count if count else 0.0
        if getattr(record, field) is None or fraction == 0:
            score *= 0.85
            reasons.append(f"{label} unavailable")
        elif fraction < 1:
            score *= 0.7 + 0.3 * fraction
            reasons.append(f"{label} missing from some historical sessions")
    if count < 2 or span_seconds < maturity_seconds:
        score = min(score, 0.39)
    if not record.encrypted:
        score = min(score, 0.39)
        reasons.append("Encryption is assumed, not observed")
    if (record.application or "").strip().casefold() in {"classification-unknown", "unknown tcp"}:
        score = min(score, 0.39)
        reasons.append("Application classification is unknown")
    return round(score, 6), reasons


def corroborated_severity(confidence: float, indicators: dict[str, bool | None]) -> Literal["NONE", "MEDIUM", "HIGH"]:
    behavior = indicators["extreme_behavioral_deviation"] is True or indicators["timing_irregularity"] is True
    context = indicators["ja3_anomaly"] is True
    if confidence <= 0.8 or not behavior or not context:
        return "NONE"
    count = sum(indicators.get(key) is True for key in (
        "extreme_behavioral_deviation", "timing_irregularity", "ja3_anomaly",
    ))
    return "HIGH" if count >= 3 else "MEDIUM"


def _standardized(value: float, history: list[float]) -> dict:
    if len(history) < 2:
        return {"value": value, "mean": None, "std_dev": None, "z_score": None,
                "status": "insufficient_samples"}
    mean = statistics.mean(history)
    std = statistics.pstdev(history)
    if std == 0:
        return {"value": value, "mean": mean, "std_dev": std, "z_score": None, "status": "zero_variance"}
    return {"value": value, "mean": mean, "std_dev": std,
            "z_score": (value - mean) / std, "status": "available"}


def analyze(
    store: Store, ip: str, kind: SourceKind, start: datetime, end: datetime,
    current_flows: list[StoredFlow] | None = None,
    baseline_before: datetime | None = None,
    *, fingerprint_only: bool = False,
) -> Analysis:
    if baseline_before is not None and (current_flows is None or baseline_before > start):
        raise ValueError("An alternate baseline must precede the window and use explicit current flows")
    if current_flows is not None and any(
        flow.source_kind != kind or flow.record.src_ip != ip for flow in current_flows
    ):
        raise ValueError("Current flow source kind and host must match the analysis")
    scope = live_scope() if kind == "live" else None
    raw_flows = store.flows(ip, kind, start, end) if current_flows is None else current_flows
    raw_flows = [flow.model_copy(update={"record": enrich_destination(flow.record)}) for flow in raw_flows]
    hunt_enabled = os.environ.get("ETA_HUNT_OBSERVATION", "0") == "1" and not fingerprint_only
    hunt_current = raw_flows if hunt_enabled else []
    if fingerprint_only:
        raw_flows = fingerprint_flows(raw_flows)
    raw_flows = [flow for flow in raw_flows if flow.record.eta_eligible and in_live_scope(flow.record, scope)]
    flows = _session_flows(raw_flows, preserve_invalid=True)
    if fingerprint_only:
        flows = fingerprint_flows(flows)
    before = start if baseline_before is None else baseline_before
    baseline_mode = os.environ.get("ETA_BASELINE_MODE", "hybrid")
    if baseline_mode not in {"hybrid", "lab"}:
        raise ValueError("ETA_BASELINE_MODE must be hybrid or lab.")
    def short_baseline() -> Baseline:
        try:
            return fetch_host_baseline(store, ip, kind, before, fingerprint_only=fingerprint_only, bounded=True)
        except AnalysisLimitError as exc:
            raise AnalysisLimitError(f"Historical 15-minute baseline unavailable: {exc} Host NOT EVALUATED.") from exc

    if kind == "live":
        baseline = Baseline(
            status="not_evaluated", reason_code="per_flow_protocol_port_scope",
            lookback_seconds=int(HOST_LOOKBACK.total_seconds()),
            window_start=before - HOST_LOOKBACK, window_end=before, record_count=0,
            tx_rate_mean=None, tx_rate_std_dev=None, destinations=[], asns=[],
            ja3_hashes=[], ja4_hashes=[],
        )
    else:
        baseline = short_baseline()
    active_sessions = {flow.exporter_id for flow in flows if flow.exporter_id.startswith("amx-assumed:")}

    def historical(candidates: list[StoredFlow], lookback: timedelta) -> list[StoredFlow]:
        if fingerprint_only:
            candidates = fingerprint_flows(candidates)
        sessions = _session_flows([
            flow for flow in candidates
            if (flow.exporter_id not in active_sessions and flow.record.encrypted
                and flow.record.started_at >= before - lookback
                and in_live_scope(flow.record, scope))
        ])
        return fingerprint_flows(sessions) if fingerprint_only else sessions

    lookback = HOST_LOOKBACK if baseline_mode == "hybrid" else LAB_LOOKBACK
    strict_live_history: dict[tuple[str, int], tuple[list[StoredFlow], str, int, str, str | None, int | None]] = {}
    if kind == "live":
        # Live behavior is deliberately stricter than demo analysis: only trusted
        # AMX spool records in the same source host/protocol/destination-port scope
        # can train the 30-day baseline. Legacy and peer data are never substituted.
        lookback = HOST_LOOKBACK
        for current in flows:
            scope_key = (current.record.protocol, current.record.dst_port)
            if scope_key in strict_live_history:
                continue
            if not current.trusted_amx:
                strict_live_history[scope_key] = (
                    [], "unavailable", HOST_BASELINE_SECONDS, "not_evaluated",
                    "current_flow_provenance_unverified", 0,
                )
                continue
            history_start = before - lookback
            excluded_ids = {flow.evidence_id for flow in flows}
            count_result: dict[str, int] = {}
            try:
                rows = store.flows(
                    ip, "live", history_start, before,
                    baseline_deadline=baseline_clock() + BASELINE_QUERY_SECONDS,
                    protocol=scope_key[0], dst_port=scope_key[1], trusted_only=True,
                    exclude_evidence_ids=excluded_ids, exclude_exporters=active_sessions,
                    raw_count_out=count_result, encrypted_only=True,
                )
                candidates = [flow for flow in rows if flow.record.encrypted]
                eligible = _session_flows(candidates)
                source = "amx_host_protocol_port"
                span = _profile_span(eligible)
                reason = None
                state = "ready" if len(eligible) >= 2 and span >= HOST_BASELINE_SECONDS else "insufficient_history"
                if state != "ready":
                    reason = "insufficient_scoped_amx_history"
                strict_live_history[scope_key] = (
                    eligible, source, HOST_BASELINE_SECONDS, state, reason, count_result.get("count", 0),
                )
            except AnalysisLimitError:
                strict_live_history[scope_key] = (
                    [], "unavailable", HOST_BASELINE_SECONDS, "not_evaluated",
                    "scoped_history_limit_exceeded", count_result.get("count"),
                )
        scope_results = list(strict_live_history.values())
        states = [item[3] for item in scope_results]
        baseline.status = ("not_evaluated" if not states or "not_evaluated" in states else
                           "insufficient_history" if "insufficient_history" in states else "ready")
        baseline.reason_code = next((item[4] for item in scope_results if item[4]),
                                    "no_current_flow_scope" if not states else None)
        baseline.record_count = sum(item[5] or 0 for item in scope_results)
        baseline.observed_protocols = sorted({key[0] for key in strict_live_history})
        baseline.observed_destinations = sorted({
            flow.record.dst_ip for item in scope_results for flow in item[0]
        })
        baseline.destinations = baseline.observed_destinations
        baseline.ja3_hashes = sorted({
            flow.record.ja3_hash for item in scope_results for flow in item[0] if flow.record.ja3_hash
        })
    else:
        try:
            history = store.flows(ip, kind, before - lookback, before,
                                  baseline_deadline=baseline_clock() + BASELINE_QUERY_SECONDS)
            host = historical(history, lookback)
        except BaselineRawLimitError:
            with store.connect() as observer:
                version = observer.execute("PRAGMA data_version").fetchone()[0]
                baseline = short_baseline()
                history = aggregate_host_history(store, ip, kind, before - lookback, before, active_sessions)
                host = historical(history, lookback)
                if observer.execute("PRAGMA data_version").fetchone()[0] != version:
                    raise AnalysisLimitError("Historical baseline changed during aggregation; host NOT EVALUATED.")
            if len(host) < 2 or _profile_span(host) < HOST_BASELINE_SECONDS:
                raise AnalysisLimitError("Aggregated host baseline lacks complete mature history; host NOT EVALUATED.")
        selected, source, maturity = host, "host", HOST_BASELINE_SECONDS
        if baseline_mode == "lab" or len(host) < 2 or _profile_span(host) < HOST_BASELINE_SECONDS:
            lookback, maturity = LAB_LOOKBACK, LAB_BASELINE_SECONDS
            host = [flow for flow in host if flow.record.started_at >= before - LAB_LOOKBACK]
            try:
                peers = historical(store.peer_flows(
                    ip, kind, before - LAB_LOOKBACK, before, baseline_deadline=baseline_clock() + BASELINE_QUERY_SECONDS
                ), LAB_LOOKBACK)
            except AnalysisLimitError as exc:
                raise AnalysisLimitError(f"Historical peer baseline unavailable: {exc} Host NOT EVALUATED.") from exc
            selected = host
            if peers and (_profile_span(peers) >= LAB_BASELINE_SECONDS > _profile_span(host)
                          or not host or _profile_span(peers) > _profile_span(host)):
                selected, source = peers, "peer_ipv4_24"
    if kind != "live":
        if not selected:
            source = "unavailable"
        span = _profile_span(selected)
    facts = []
    signals = []
    for flow in flows:
        r = flow.record
        if kind == "live":
            selected, source, maturity, baseline_state, baseline_reason, raw_baseline_count = strict_live_history[
                (r.protocol, r.dst_port)
            ]
            if not flow.trusted_amx:
                selected, source = [], "unavailable"
                baseline_state, baseline_reason = "not_evaluated", "current_flow_provenance_unverified"
            span = _profile_span(selected)
            lookback = HOST_LOOKBACK
        else:
            baseline_state, baseline_reason = "ready", None
            raw_baseline_count = len(selected)
        sizes = [float(item.record.tx_bytes + item.record.rx_bytes) for item in selected]
        ja3s = {item.record.ja3_hash for item in selected if item.record.ja3_hash}
        ja3ss = {item.record.ja3s_hash for item in selected if item.record.ja3s_hash}
        hours = Counter(item.record.started_at.hour for item in selected)
        historical_minutes: Counter[tuple[str, datetime]] = Counter(
            (item.record.src_ip, item.record.started_at.replace(second=0, microsecond=0))
            for item in selected
        )
        scoped_current = [item for item in flows if (
            item.record.protocol == r.protocol and item.record.dst_port == r.dst_port
        )]
        current_minutes: Counter[tuple[str, datetime]] = Counter(
            (item.record.src_ip, item.record.started_at.replace(second=0, microsecond=0))
            for item in scoped_current
        )
        confidence, reasons = _coverage_confidence(r, selected, span, maturity)
        if flow.session_error:
            confidence = min(confidence, 0.39)
            reasons.append(
                "Overlapping session intervals cannot be safely combined"
                if flow.session_error == "overlapping_session_intervals" else
                "AMX session generation was not retained"
            )
        reason_codes = []
        if baseline_state == "not_evaluated":
            reason_codes.append(baseline_reason or "baseline_not_evaluated")
            reasons.append("Historical baseline was not evaluated because its provenance or complete scope could not be established")
        elif len(selected) < 2:
            reason_codes.append("insufficient_historical_sessions")
        if span < maturity:
            reason_codes.append("insufficient_historical_span")
        if not r.encrypted:
            reason_codes.append("unobserved_encryption")
        if (r.application or "").strip().casefold() in {"classification-unknown", "unknown tcp"}:
            reason_codes.append("classification_unknown")
        if flow.session_error:
            reason_codes.append(flow.session_error)
        if confidence < 0.4 and not reason_codes:
            reason_codes.append("insufficient_feature_coverage")
        indicators: dict[str, bool | None] = {key: None for key in COVERAGE_INDICATORS}
        severity = "NONE"
        metrics = {
            "baseline_source": source, "baseline_session_count": len(selected),
            "baseline_status": baseline_state.upper(), "baseline_reason_code": baseline_reason,
            "baseline_lookback_seconds": int(lookback.total_seconds()),
            "baseline_raw_record_count": raw_baseline_count,
            "baseline_protocol": r.protocol, "baseline_destination_port": r.dst_port,
            "baseline_span_seconds": span, "baseline_window_start": (before - lookback).isoformat(),
            "baseline_maturity_seconds": maturity,
            "baseline_mode": "rolling_host" if maturity == HOST_BASELINE_SECONDS else "lab_fallback",
            "baseline_window_end": before.isoformat(), "time_of_day_utc": r.started_at.hour,
            "historical_utc_hour_counts": dict(sorted(hours.items())),
            "session_bytes": None, "active_minute_frequency": None,
        }
        status = ("NOT_EVALUATED" if baseline_state == "not_evaluated" else
              "ABSTAIN_INSUFFICIENT_DATA" if confidence < 0.4 else "EVALUATED")
        if status == "EVALUATED":
            size_metric = _standardized(float(r.tx_bytes + r.rx_bytes), sizes)
            minute = r.started_at.replace(second=0, microsecond=0)
            timing_history = [float(count) for (_, at), count in historical_minutes.items() if at.hour == minute.hour]
            timing_metric = _standardized(float(current_minutes[(r.src_ip, minute)]), timing_history)
            metrics["session_bytes"] = size_metric
            metrics["active_minute_frequency"] = timing_metric
            indicators["extreme_behavioral_deviation"] = (
                abs(size_metric["z_score"]) >= 3 if size_metric["z_score"] is not None else None
            )
            indicators["timing_irregularity"] = (
                abs(timing_metric["z_score"]) >= 3 if timing_metric["z_score"] is not None else None
            )
            fingerprint_comparisons = [
                value not in known for value, known in ((r.ja3_hash, ja3s), (r.ja3s_hash, ja3ss))
                if value is not None and known
            ]
            indicators["ja3_anomaly"] = any(fingerprint_comparisons) if fingerprint_comparisons else None
            if not fingerprint_comparisons:
                reasons.append("No comparable historical fingerprint")
                reason_codes.append("fingerprint_comparison_unavailable")
            if all(indicators[key] is None for key in ("extreme_behavioral_deviation", "timing_irregularity")):
                reasons.append("No behavioral deviation comparison available")
                reason_codes.append("behavioral_comparison_unavailable")
            if reason_codes:
                status = "ABSTAIN_INSUFFICIENT_DATA"
                confidence = min(confidence, 0.39)
                indicators = {key: None for key in COVERAGE_INDICATORS}
            else:
                severity = corroborated_severity(confidence, indicators)
            if severity != "NONE":
                signals.append(Signal(
                    kind="Behavioral Deviation", evidence_id=flow.evidence_id, playbook_id="PB-CONTEXT",
                    math=f"Coverage heuristic confidence={confidence}; severity={severity}; "
                         f"corroborating indicators={', '.join(k for k, v in indicators.items() if v is True)}.",
                ))
        facts.append({
            "evidence_id": flow.evidence_id, "source_kind": flow.source_kind,
            "application": r.application, "application_id": r.application_id,
            "protocol": r.protocol, "encryption_status": r.encryption_status, "encrypted": r.encrypted,
            "tls_server_name_exported": r.tls_server_name is not None,
            "duration_seconds": r.duration, "tx_rate": r.tx_rate, "tx_rx_ratio": r.ratio,
            "ja3_observed": r.ja3_hash is not None, "ja3s_observed": r.ja3s_hash is not None,
            "timing_cv": (
                r.timing_std_dev / r.interval_mean
                if r.timing_std_dev is not None and r.interval_mean is not None and r.interval_mean > 0
                else None
            ),
            "destination_ip": r.dst_ip, "destination_port": r.dst_port,
            "amx_metadata": model_metadata(r),
            "evidence_confidence_score": confidence, "behavioral_deviation_metrics": metrics,
            "detection_status": status, "severity": severity, "abstention_reasons": reasons,
            "abstention_reason_codes": reason_codes if status in {
                "ABSTAIN_INSUFFICIENT_DATA", "NOT_EVALUATED",
            } else [],
            "flags": indicators, "patterns": indicators.copy(),
            "unavailable_checks": [key for key, value in indicators.items() if value is None],
            "limitations": {"encryption_assumed_unverified": r.encryption_status == "unverified"},
        })
    if kind == "live" and any(fact["detection_status"] == "NOT_EVALUATED" for fact in facts):
        # A host-level result is complete or not evaluated; never retain a partial
        # alert from one protocol/port scope when another scope exceeded its budget.
        signals.clear()
        for fact in facts:
            fact["detection_status"] = "NOT_EVALUATED"
            fact["severity"] = "NONE"
            fact["flags"] = {key: None for key in COVERAGE_INDICATORS}
            fact["patterns"] = fact["flags"].copy()
            fact["unavailable_checks"] = list(COVERAGE_INDICATORS)
            fact["abstention_reason_codes"] = list(dict.fromkeys([
                *fact["abstention_reason_codes"], "analysis_scope_not_complete",
            ]))
            fact["abstention_reasons"].append(
                "At least one host protocol/port baseline scope was not evaluated; no partial verdict is returned"
            )
            fact["behavioral_deviation_metrics"]["baseline_status"] = "NOT_EVALUATED"
            fact["behavioral_deviation_metrics"]["baseline_reason_code"] = (
                fact["behavioral_deviation_metrics"].get("baseline_reason_code")
                or "analysis_scope_not_complete"
            )
    if facts and not fingerprint_only:
        related = [
            {"ended_at": flow.record.ended_at.isoformat(), "application": flow.record.application,
             "protocol": flow.record.protocol, "metadata": model_metadata(flow.record)}
            for flow in store.flows(ip, kind, start, end, include_context=True)
            if not flow.record.eta_eligible and in_live_scope(flow.record, scope)
        ]
        facts[0]["same_host_plaintext_context"] = related[:12]
        facts[0]["same_host_plaintext_context_count"] = len(related)
    severity = "HIGH" if any(f["severity"] == "HIGH" for f in facts) else (
        "MEDIUM" if any(f["severity"] == "MEDIUM" for f in facts) else "NONE"
    )
    status = ("no_data" if not facts else "NOT_EVALUATED" if any(
                  f["detection_status"] == "NOT_EVALUATED" for f in facts
              ) else "suspicious" if severity != "NONE" else
              "ABSTAIN_INSUFFICIENT_DATA" if any(f["detection_status"] == "ABSTAIN_INSUFFICIENT_DATA"
                                                 for f in facts) else "no_anomaly")
    limitations = [
        "Live baselines use only trusted AMX history from the same source host, protocol, and destination port; "
        "the lookback is 30 days with 24-hour maturity and no peer/lab fallback. Legacy records without trusted "
        "AMX provenance are excluded. Demo analysis retains its configured host/peer behavior.",
        "Coverage is a heuristic, not a calibrated probability or proof of compromise.",
        "Behavioral and contextual indicator families are corroboration, not proof of statistical independence.",
        "Observed activity span does not prove continuous telemetry coverage.",
        "AMX counters are assumed to be interval deltas and timestamps UTC; these assumptions are unverified.",
        "Zero-variance and missing-feature comparisons are unavailable, not negative.",
        "GeoIP and ASN are not used; NONE does not establish that activity is normal.",
    ]
    if any(flow.record.encryption_status == "unverified" for flow in flows):
        limitations.append("Some TCP classifications have assumed, not observed, encryption; results are conditional.")
    # trusted_amx currently means collector-window freshness, not authenticated,
    # replay-resistant provenance. Neither it nor a row's existence proves a
    # complete observation window. Never send these records to the fixture core.
    window_scopes: dict[tuple, list[StoredFlow]] = defaultdict(list)
    for flow in flows:
        record = flow.record
        identity = record.src_instance_id if record.src_instance_status == "resolved" else None
        window_scopes[(record.protocol, record.application, identity, record.src_instance_mapping_id)].append(flow)
    protocol_window_indicators = []
    for (protocol, application, identity, mapping_id), scoped_flows in sorted(
        window_scopes.items(), key=lambda item: tuple(value or "" for value in item[0])
    ):
        reason = ("collector_missing_replay_resistant_provenance" if kind == "live"
                  else "synthetic_data_not_live_evidence")
        indicators = unavailable_results(reason, count=None)
        for result in indicators.values():
            result["supporting_records"]["current"] = sorted(f.evidence_id for f in scoped_flows)
        protocol_window_indicators.append({
            "source_ip": ip, "workload_id": identity, "workload_mapping_id": mapping_id,
            "protocol": protocol, "application": application,
            "window_start": start, "window_end": end, "indicators": indicators,
        })
    if protocol_window_indicators:
        limitations.append("Window indicators require independently verified replay-resistant AMX provenance, "
                           "scoped workload identity, and complete current and prior windows; the current "
                           "collector cannot establish these requirements.")
    hunt_observations = []
    if hunt_enabled:
        from eta_hunt import observe
        try:
            context_rows = store.flows(
                ip, kind, start, end, include_context=True,
                baseline_deadline=baseline_clock() + BASELINE_QUERY_SECONDS,
            )
            # Explicit processor flows are authoritative for encrypted sessions;
            # DNS is a separate context lane and never affects encrypted severity.
            hunt_current = [*hunt_current, *[f for f in context_rows if f.record.is_dns]]
            hunt_observations = observe(store, ip, kind, start, end, hunt_current, status)
        except AnalysisLimitError:
            from eta_hunt import DETECTORS, result
            hunt_observations = [result(n, {"source_ip": ip}, [], [], start, end, {},
                                        reason="current_context_limit_or_deadline_exceeded") for n in DETECTORS]
        except ValueError:
            from eta_hunt import DETECTORS, result
            hunt_observations = [result(n, {"source_ip": ip}, [], [], start, end, {},
                                        reason="invalid_hunt_configuration_or_metadata") for n in DETECTORS]
    return Analysis(
        ip_address=ip, source_kind=kind, window_start=start, window_end=end, status=status,
        severity=severity, total_records=len(flows), encrypted_records=sum(f.record.encrypted for f in flows),
        eligible_records=len(flows), baseline=baseline, signals=signals, evidence=flows,
        limitations=limitations, combined_facts=facts, protocol_window_indicators=protocol_window_indicators,
        hunt_observations=hunt_observations,
    )
