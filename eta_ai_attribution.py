"""Read-time AI service indications from an owner-approved exact SNI mapping."""

import json
import math
import os
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from eta_engine import MetadataRecord


def hostname(value: str) -> str:
    value = value.lower().removesuffix(".")
    if len(value) > 253 or not value.isascii() or "." not in value:
        raise ValueError("Invalid domain")
    try:
        ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not domains")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
           for part in value.split(".")):
        raise ValueError("Invalid domain")
    return value


class ServiceMapping(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    domain: str
    service: str = Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]*$")
    approval: Literal["approved", "unapproved", "unknown"]

    _domain = field_validator("domain")(hostname)


class OwnerMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str = Field(strict=True, min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    owner_approved: bool = Field(strict=True)
    valid_from: datetime
    valid_until: datetime
    services: list[ServiceMapping] = Field(min_length=1, max_length=1000)

    @field_validator("valid_from", "valid_until", mode="before")
    @classmethod
    def timestamp_text(cls, value):
        if not isinstance(value, str):
            raise ValueError("Mapping timestamps must be ISO strings")
        return value

    @model_validator(mode="after")
    def validate_mapping(self):
        if (not self.owner_approved or self.valid_from.utcoffset() is None or self.valid_until.utcoffset() is None
                or self.valid_from >= self.valid_until):
            raise ValueError("Mapping requires a valid timezone-aware interval")
        domains = [item.domain for item in self.services]
        if len(set(domains)) != len(domains):
            raise ValueError("Duplicate domain")
        return self


class UploadBaseline(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal["siem", "ndr", "endpoint", "ai_gateway"]
    source_export_id: str = Field(strict=True, min_length=1, max_length=100,
                                  pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    flow_evidence_id: str = Field(strict=True, min_length=1, max_length=160,
                                  pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    host_id: str = Field(strict=True, min_length=1, max_length=160,
                         pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    domain: str
    observation_start: datetime
    observation_end: datetime
    baseline_start: datetime
    baseline_end: datetime
    valid_until: datetime
    baseline_evidence_ids: list[str] = Field(min_length=1, max_length=1000)
    sample_count: int = Field(strict=True, ge=1)
    minimum_samples: int = Field(strict=True, ge=1)
    mean_tx_bytes_per_second: float = Field(strict=True, gt=0, allow_inf_nan=False)
    threshold_multiple: float = Field(strict=True, gt=1, allow_inf_nan=False)
    ready: bool = Field(strict=True)
    delta_counter_semantics_verified: bool = Field(strict=True)

    _domain = field_validator("domain")(hostname)

    @field_validator("observation_start", "observation_end", "baseline_start", "baseline_end", "valid_until",
                     mode="before")
    @classmethod
    def timestamp_text(cls, value):
        if not isinstance(value, str):
            raise ValueError("Timestamps must be ISO strings")
        return value

    @model_validator(mode="after")
    def valid_evidence(self):
        timestamps = (self.observation_start, self.observation_end, self.baseline_start, self.baseline_end,
                      self.valid_until)
        if (any(value.utcoffset() is None for value in timestamps)
                or not self.baseline_start < self.baseline_end <= self.observation_start < self.observation_end
                or self.valid_until <= self.observation_end
                or self.sample_count < self.minimum_samples
                or len(self.baseline_evidence_ids) != self.sample_count
                or len(set(self.baseline_evidence_ids)) != self.sample_count
                or self.flow_evidence_id in self.baseline_evidence_ids
                or any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,159}", item)
                       for item in self.baseline_evidence_ids)):
            raise ValueError("Invalid baseline evidence")
        return self


class ApprovedBaselines(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: str = Field(strict=True, min_length=1, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
    owner_approved: bool = Field(strict=True)
    entries: list[UploadBaseline] = Field(min_length=1, max_length=1000)

    @model_validator(mode="after")
    def approved(self):
        if not self.owner_approved:
            raise ValueError("Owner approval required")
        return self


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate mapping key")
        result[key] = value
    return result


def read_local_json(path: Path):
    try:
        with path.open("rb") as file:
            data = file.read(65537)
    except FileNotFoundError:
        return None, "mapping_unavailable"
    except OSError:
        return None, "mapping_unreadable"
    if not data.strip():
        return None, "mapping_unavailable"
    if len(data) > 65536:
        return None, "invalid"
    try:
        return json.loads(data, object_pairs_hook=unique_object), None
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None, "invalid"


def load_owner_mapping() -> tuple[OwnerMapping | None, str | None]:
    path = Path(os.environ.get("ETA_OWNER_MAPPING_FILE", Path(__file__).with_name("owner_mapping.txt")))
    data, reason = read_local_json(path)
    if reason:
        return None, "invalid_mapping" if reason == "invalid" else reason
    try:
        return OwnerMapping.model_validate(data), None
    except ValidationError:
        return None, "invalid_mapping"


def upload_investigation(record: MetadataRecord, flow_id: str, domain: str, identity: dict,
                         window: dict, now: datetime) -> dict:
    result = {"value": None, "reason_code": "approved_baseline_unavailable"}
    filename = os.environ.get("ETA_AI_BASELINES_FILE")
    if not filename:
        return result
    data, reason = read_local_json(Path(filename))
    if reason:
        result["reason_code"] = {
            "invalid": "invalid_baseline",
            "mapping_unreadable": "baseline_unreadable",
            "mapping_unavailable": "approved_baseline_unavailable",
        }[reason]
        return result
    try:
        baselines = ApprovedBaselines.model_validate(data)
    except ValidationError:
        result["reason_code"] = "invalid_baseline"
        return result
    if identity.get("status") != "resolved" or not identity.get("id"):
        result["reason_code"] = "host_identity_unverified"
        return result
    matches = [item for item in baselines.entries if item.flow_evidence_id == flow_id
               and item.host_id == identity["id"] and item.domain == domain
               and item.observation_start == record.started_at and item.observation_end == record.ended_at]
    if len(matches) != 1:
        result["reason_code"] = "ambiguous_baseline" if matches else "no_matching_baseline"
        return result
    baseline = matches[0]
    start = datetime.fromisoformat(window["start"])
    duration = (record.ended_at - record.started_at).total_seconds()
    if now >= baseline.valid_until:
        result["reason_code"] = "baseline_stale"
        return result
    if (not baseline.ready or not baseline.delta_counter_semantics_verified
            or baseline.baseline_end > start or record.started_at < start
            or duration <= 0 or record.duration_unavailable):
        result["reason_code"] = "baseline_not_ready"
        return result
    try:
        rate = record.tx_bytes / duration
    except OverflowError:
        result["reason_code"] = "invalid_measurement"
        return result
    limit = baseline.mean_tx_bytes_per_second * baseline.threshold_multiple
    if not math.isfinite(rate) or not math.isfinite(limit):
        result["reason_code"] = "invalid_baseline"
        return result
    result.update({
        "reason_code": "no_supported_anomaly",
        "measurement": {
            "tx_bytes": record.tx_bytes, "duration_seconds": duration, "tx_bytes_per_second": rate,
            "baseline_mean_bytes_per_second": baseline.mean_tx_bytes_per_second,
            "threshold_multiple": baseline.threshold_multiple,
            "baseline_window": {"start": baseline.baseline_start.isoformat(),
                                "end": baseline.baseline_end.isoformat()},
            "baseline_evidence_ids": baseline.baseline_evidence_ids,
            "baseline_source": baseline.source,
            "baseline_export_id": baseline.source_export_id,
            "baseline_version": baselines.version,
            "flow_evidence_id": flow_id,
        },
    })
    if rate > limit:
        result.update(value="needs_investigation", reason_code=None)
    return result


def ai_assessment(record: MetadataRecord | None, flow_id: str | None, target_ip: str,
                  window: dict, *, complete: bool, enrichment: dict | None = None,
                  identity: dict | None = None, now: datetime | None = None) -> dict:
    mapping, reason = load_owner_mapping()
    value = approval = None
    provenance = None
    if mapping is not None:
        now = now or datetime.now(timezone.utc)
        if not complete:
            reason = "window_incomplete"
        elif record is None or not flow_id:
            reason = "not_in_source"
        elif record.src_ip != target_ip or record.src_ip == record.dst_ip:
            reason = "not_outgoing"
        elif not (mapping.valid_from <= record.started_at <= record.ended_at < mapping.valid_until
                  and mapping.valid_from <= now < mapping.valid_until):
            reason = "mapping_stale"
        elif not record.tls_server_name:
            reason = "not_in_source"
        else:
            try:
                sni = hostname(record.tls_server_name)
                dns = hostname(record.dns_query_name) if record.dns_query_name else None
                other = (enrichment["observation"].get("tls_server_name")
                         if enrichment and not enrichment.get("stale") else None)
                other = hostname(other) if other else None
            except ValueError:
                reason = "invalid_source"
            else:
                if (dns is not None and dns != sni) or (other is not None and other != sni):
                    reason = "conflicting_names"
                else:
                    match = next((entry for entry in mapping.services if entry.domain == sni), None)
                    if match is None:
                        reason = "no_exact_mapping"
                    else:
                        value, approval, reason = match.service, match.approval, None
                        provenance = {
                            "source": "stored_metadata.tls_server_name",
                            "evidence_ids": [flow_id],
                            "observation_window": {
                                "start": record.started_at.isoformat(),
                                "end": record.ended_at.isoformat(),
                            },
                            "mapping_version": mapping.version,
                        }
    investigation = {"value": None, "reason_code": "not_evaluated"}
    if value is not None and record is not None and flow_id is not None:
        investigation = upload_investigation(record, flow_id, sni, identity or {}, window, now)
    return {
        "ai_service": {"value": value, "reason_code": reason, "provenance": provenance},
        "service_approval": {"value": approval, "reason_code": reason, "provenance": provenance},
        "investigation": investigation,
        "malicious_ai_traffic": {"value": None, "reason_code": "not_evaluated"},
        "confirmed_malicious": {"value": None, "reason_code": "approved_workflow_unavailable"},
        "window": window,
        "limitations": (
            "Exact client-observed SNI is an indication, not authenticated service identity. "
            "Approval is not a threat verdict. Upload triage requires an owner-approved local baseline "
            "and threshold; its historical evidence is source-attested, not independently verified here. "
            "Encrypted metadata cannot establish prompt content or system changes."
        ),
    }
