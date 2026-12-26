"""Resolve endpoint identity from the local, explicitly configured inventory."""

from __future__ import annotations

import ipaddress
import logging
import os
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

log = logging.getLogger(__name__)

DEFAULT_METADATA_PATH = Path(__file__).parent / "data" / "instance_metadata.json"


class ConfiguredMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mapping_id: str = Field(min_length=1, max_length=100)
    address: str
    instance_id: UUID
    instance_name: str = Field(min_length=1, max_length=160)
    observed_at: datetime
    observed_at_precision: Literal["date", "timestamp"] = "timestamp"
    valid_from: datetime
    valid_to: datetime | None = None
    validity_precision: Literal["date", "timestamp"] = "timestamp"
    source: Literal["configured_mapping", "docker-inspect"] = "configured_mapping"
    generated_at: datetime | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    transport: Literal["tcp", "udp"] | None = None
    container_id: str | None = Field(default=None, min_length=1, max_length=128)
    container_started_at: datetime | None = None

    @field_validator("address")
    @classmethod
    def canonical_address(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @field_validator("observed_at", "valid_from", "valid_to", "generated_at", "container_started_at")
    @classmethod
    def timezone_aware(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Identity mapping times must include a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def valid_interval(self) -> ConfiguredMapping:
        if self.valid_to is not None and self.valid_to <= self.valid_from:
            raise ValueError("valid_to must be later than valid_from")
        return self


class DockerBinding(BaseModel):
    address: str
    port: int = Field(ge=1, le=65535)
    transport: str
    container_port: int | None = Field(default=None, ge=1, le=65535)


class DockerNetwork(BaseModel):
    name: str
    network_id: str
    endpoint_id: str
    addresses: list[str]


class DockerObservation(BaseModel):
    container_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=160)
    instance_alias: Literal["a", "b"] | None = None
    host_hostname: str | None = None
    hostname: str | None = None
    state: str
    started_at: datetime | None
    finished_at: datetime | None
    observed_from: datetime
    observed_to: datetime
    addresses: list[str]
    published: list[DockerBinding]
    networks: list[DockerNetwork] = Field(default_factory=list)


class DockerFlowEvidence(BaseModel):
    flow_id: str = Field(min_length=1, max_length=300)
    endpoint: Literal["source", "destination"]
    address: str
    port: int | None
    transport: Literal["tcp", "udp"] | None
    container_id: str
    mapping_id: str
    observed_from: datetime
    observed_to: datetime


class MockIdentityFixture(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mock_flow_id: str = Field(min_length=1, max_length=120)
    src_ip: str
    dst_ip: str
    src_instance_id: str = Field(pattern=r"^SIM-[A-Za-z0-9-]+$")
    src_instance_name: str = Field(min_length=1, max_length=160)
    dst_instance_id: str = Field(pattern=r"^SIM-[A-Za-z0-9-]+$")
    dst_instance_name: str = Field(min_length=1, max_length=160)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def canonical_address(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))


class InstanceMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    configured_mappings: list[ConfiguredMapping] = Field(default_factory=list)
    mock_fixtures: list[MockIdentityFixture] = Field(default_factory=list)
    docker_observations: list[DockerObservation] = Field(default_factory=list)
    docker_flow_evidence: list[DockerFlowEvidence] = Field(default_factory=list)

    @model_validator(mode="after")
    def unique_keys(self) -> InstanceMetadata:
        mapping_ids = [item.mapping_id for item in self.configured_mappings]
        mock_flow_ids = [item.mock_flow_id for item in self.mock_fixtures]
        if len(mapping_ids) != len(set(mapping_ids)):
            raise ValueError("Configured mapping IDs must be unique")
        if len(mock_flow_ids) != len(set(mock_flow_ids)):
            raise ValueError("Mock flow fixture IDs must be unique")
        return self


@lru_cache(maxsize=8)
def _read_metadata(path: str, modified_ns: int, size: int) -> InstanceMetadata | None:
    del modified_ns, size
    try:
        return InstanceMetadata.model_validate_json(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValidationError) as exc:
        log.error("Cannot load endpoint identity metadata from %s: %s", path, exc)
        return None


def _metadata_path() -> Path:
    configured = os.environ.get("ETA_INSTANCE_METADATA_FILE")
    return Path(configured).expanduser() if configured else DEFAULT_METADATA_PATH


def load_instance_metadata() -> InstanceMetadata | None:
    path = _metadata_path()
    try:
        stat = path.stat()
    except OSError:
        return _read_metadata(str(path), -1, -1)
    return _read_metadata(str(path.resolve()), stat.st_mtime_ns, stat.st_size)


def _unresolved(status: str = "unresolved") -> dict:
    return {
        "instance_id": None,
        "instance_name": None,
        "instance_status": status,
        "instance_source": None,
        "instance_mapping_id": None,
        "instance_observed_at": None,
        "instance_observed_at_precision": None,
        "instance_valid_from": None,
        "instance_valid_to": None,
        "instance_validity_precision": None,
        "container_id": None,
    }


def transport_protocol(protocol: str) -> str | None:
    return {"TCP": "tcp", "6": "tcp", "UDP": "udp", "17": "udp"}.get(protocol.upper())


def resolve_endpoint(
    address: str, started_at: datetime, ended_at: datetime, metadata: InstanceMetadata | None,
    *, port: int | None = None, transport: str | None = None,
) -> dict:
    if metadata is None:
        return _unresolved("mapping_unavailable")
    matching = [
        item for item in metadata.configured_mappings
        if item.address == address
        # AMI records currently have no verified Docker host/network scope.
        and item.source != "docker-inspect"
        and (item.port is None or item.port == port)
        and (item.transport is None or item.transport == transport)
        and started_at >= item.valid_from
        and (item.valid_to is None or ended_at < item.valid_to)
    ]
    if len(matching) > 1:
        return _unresolved("ambiguous")
    if not matching:
        return _unresolved()
    item = matching[0]
    return {
        "instance_id": str(item.instance_id),
        "instance_name": item.instance_name,
        "instance_status": "resolved",
        "instance_source": item.source,
        "instance_mapping_id": item.mapping_id,
        "instance_observed_at": item.observed_at,
        "instance_observed_at_precision": item.observed_at_precision,
        "instance_valid_from": item.valid_from,
        "instance_valid_to": item.valid_to,
        "instance_validity_precision": item.validity_precision,
        "container_id": item.container_id,
    }


def resolve_flow_identities(
    src_ip: str,
    dst_ip: str,
    started_at: datetime,
    ended_at: datetime,
    source_kind: str,
    src_port: int | None = None,
    dst_port: int | None = None,
    transport: str | None = None,
) -> dict:
    if source_kind != "live":
        return {
            **{f"src_{key}": value for key, value in _unresolved().items() if key != "container_id"},
            **{f"dst_{key}": value for key, value in _unresolved().items() if key != "container_id"},
        }
    metadata = load_instance_metadata()
    return {
        **{f"src_{key}": value for key, value in
           resolve_endpoint(src_ip, started_at, ended_at, metadata, port=src_port, transport=transport).items()
           if key != "container_id"},
        **{f"dst_{key}": value for key, value in
           resolve_endpoint(dst_ip, started_at, ended_at, metadata, port=dst_port, transport=transport).items()
           if key != "container_id"},
    }


def load_mock_identity_fixture(mock_flow_id: str, src_ip: str, dst_ip: str) -> dict | None:
    metadata = load_instance_metadata()
    if metadata is None:
        return None
    fixture = next((item for item in metadata.mock_fixtures
                    if item.mock_flow_id == mock_flow_id
                    and item.src_ip == src_ip and item.dst_ip == dst_ip), None)
    if fixture is None:
        return None
    return {
        **fixture.model_dump(exclude={"src_ip", "dst_ip"}),
        "provenance": "mock_fixture",
        "data_source": "mock",
        "is_simulated": True,
    }
