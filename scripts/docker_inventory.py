"""Collect a bounded Docker inventory without changing containers."""

import argparse
import ipaddress
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from eta_identity import (
    ConfiguredMapping, DockerBinding, DockerFlowEvidence, DockerNetwork, DockerObservation, InstanceMetadata,
    resolve_endpoint, transport_protocol,
)


class EvidenceFlow(BaseModel):
    flow_id: str = Field(min_length=1, max_length=300)
    source_kind: Literal["live"]
    is_simulated: Literal[False]
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    started_at: datetime
    ended_at: datetime

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def canonical_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value))

    @model_validator(mode="after")
    def valid_window(self):
        if (self.started_at.utcoffset() is None or self.ended_at.utcoffset() is None
                or self.ended_at < self.started_at):
            raise ValueError("Flow times must be ordered and include a timezone.")
        return self


def match_flows(metadata: InstanceMetadata, payload: dict) -> list[DockerFlowEvidence]:
    records = payload["flow_records"]
    if not isinstance(records, list) or len(records) > 10000:
        raise ValueError("Expected at most 10000 flow records.")
    evidence = []
    seen = set()
    for raw in records:
        flow = EvidenceFlow.model_validate(raw)
        if flow.flow_id in seen:
            raise ValueError("Flow IDs must be unique.")
        seen.add(flow.flow_id)
        transport = transport_protocol(flow.protocol)
        for endpoint, address, port in (
            ("source", flow.src_ip, flow.src_port), ("destination", flow.dst_ip, flow.dst_port),
        ):
            result = resolve_endpoint(address, flow.started_at, flow.ended_at, metadata,
                                      port=port, transport=transport)
            if result["instance_source"] == "docker-inspect":
                evidence.append(DockerFlowEvidence(
                    flow_id=flow.flow_id, endpoint=endpoint, address=address, port=port,
                    transport=transport, container_id=result["container_id"],
                    mapping_id=result["instance_mapping_id"], observed_from=result["instance_valid_from"],
                    observed_to=result["instance_valid_to"],
                ))
    return evidence


def docker_time(value: str) -> datetime | None:
    if not value or value.startswith("0001-01-01T00:00:00"):
        return None
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() is None:
        raise ValueError("Docker timestamps must include a timezone.")
    return result.astimezone(timezone.utc)


def docker_observations(containers: list[dict], started: datetime, finished: datetime,
                        instance_alias: str | None = None, host_hostname: str | None = None) -> list[DockerObservation]:
    if started.utcoffset() is None or finished.utcoffset() is None or finished <= started:
        raise ValueError("Docker inspection requires a positive timezone-aware observation interval.")
    observations = []
    for container in containers:
        state = container["State"]
        network = container["NetworkSettings"]
        addresses = set()
        published = set()
        networks = []
        for network_name, item in (network.get("Networks") or {}).items():
            network_addresses = set()
            for field in ("IPAddress", "GlobalIPv6Address"):
                if item.get(field):
                    network_addresses.add(str(ipaddress.ip_address(item[field])))
            addresses.update(network_addresses)
            networks.append(DockerNetwork(name=network_name, network_id=item.get("NetworkID", ""),
                                          endpoint_id=item.get("EndpointID", ""),
                                          addresses=sorted(network_addresses)))
        for internal, bindings in (network.get("Ports") or {}).items():
            container_port, transport = internal.rsplit("/", 1)
            for binding in bindings or []:
                address = str(ipaddress.ip_address(binding["HostIp"]))
                published.add((address, int(binding["HostPort"]), transport.lower(), int(container_port)))
        observations.append(DockerObservation(
            container_id=container["Id"], name=container["Name"].lstrip("/"),
            instance_alias=instance_alias, host_hostname=host_hostname, hostname=container.get("Hostname"),
            state=state["Status"], started_at=docker_time(state["StartedAt"]),
            finished_at=docker_time(state.get("FinishedAt", "")),
            observed_from=started, observed_to=finished, addresses=sorted(addresses),
            published=[DockerBinding(address=ip, port=port, transport=transport, container_port=internal)
                       for ip, port, transport, internal in sorted(published)],
            networks=sorted(networks, key=lambda item: item.name),
        ))
    return observations


def docker_mappings(containers: list[dict], started: datetime, finished: datetime) -> list[ConfiguredMapping]:
    """Validate observations without promoting an unscoped snapshot to identity."""
    docker_observations(containers, started, finished)
    return []


def local_socket_available() -> bool:
    return stat.S_ISSOCK(os.stat("/var/run/docker.sock").st_mode)


def verify_local_docker(expected_hostname: str) -> list[str]:
    if os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_CONTEXT"):
        raise ValueError("Unset DOCKER_HOST and DOCKER_CONTEXT; remote Docker is not permitted.")
    if not expected_hostname or expected_hostname != socket.gethostname():
        raise ValueError("Expected hostname does not match this Linux host.")
    if not sys.platform.startswith("linux") or not local_socket_available():
        raise ValueError("A local Linux Docker socket is required.")
    context = subprocess.check_output(["docker", "context", "show"], text=True).strip()
    endpoint = subprocess.check_output(
        ["docker", "context", "inspect", context, "--format", "{{json .Endpoints.docker.Host}}"], text=True,
    )
    if json.loads(endpoint) != "unix:///var/run/docker.sock":
        raise ValueError("Docker context is not the expected local socket.")
    docker = ["docker", "--host", "unix:///var/run/docker.sock"]
    daemon_name = subprocess.check_output([*docker, "info", "--format", "{{.Name}}"], text=True).strip()
    if daemon_name != expected_hostname:
        raise ValueError("Docker daemon name does not match the expected local host.")
    return docker


def write_new_file(output: Path, metadata: InstanceMetadata) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".eta-inventory-", dir=output.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(metadata.model_dump_json(indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, output)
    finally:
        os.unlink(temporary)


def merge_inventories(paths: list[Path]) -> InstanceMetadata:
    entries = [InstanceMetadata.model_validate_json(path.read_text(encoding="utf-8")) for path in paths]
    if any(entry.docker_flow_evidence for entry in entries):
        raise ValueError("Prior Docker flow evidence is unscoped; regenerate without it before merging.")
    aliases = {}
    hosts = {}
    for entry in entries:
        for item in entry.docker_observations:
            if item.instance_alias and item.host_hostname:
                if (item.instance_alias in aliases and aliases[item.instance_alias] != item.host_hostname
                        or item.host_hostname in hosts and hosts[item.host_hostname] != item.instance_alias):
                    raise ValueError("Docker host aliases conflict; no inventory written.")
                aliases[item.instance_alias] = item.host_hostname
                hosts[item.host_hostname] = item.instance_alias
    return InstanceMetadata(
        version=1,
        configured_mappings=[item for entry in entries for item in entry.configured_mappings],
        mock_fixtures=[item for entry in entries for item in entry.mock_fixtures],
        docker_observations=[item for entry in entries for item in entry.docker_observations],
        docker_flow_evidence=[item for entry in entries for item in entry.docker_flow_evidence],
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New inventory file; never overwritten.")
    parser.add_argument("--inventory-input", type=Path, action="append",
                        help="Existing identity inventory; repeat to merge without Docker calls.")
    parser.add_argument("--flows", type=Path, help="Dashboard JSON with live flow_records to match.")
    parser.add_argument("--instance-alias", choices=("a", "b"), help="Unique pilot host alias.")
    parser.add_argument("--expected-hostname", help="Independently verified Linux host name.")
    args = parser.parse_args()
    if args.output.exists():
        raise FileExistsError("Output inventory already exists.")
    if args.inventory_input:
        if args.instance_alias or args.expected_hostname:
            parser.error("--inventory-input cannot be combined with Docker host options")
        metadata = merge_inventories(args.inventory_input)
        if args.flows:
            metadata.docker_flow_evidence = match_flows(
                metadata, json.loads(args.flows.read_text(encoding="utf-8")),
            )
        write_new_file(args.output, metadata)
        print(f"Wrote {len(metadata.docker_flow_evidence)} exact flow endpoint evidence entries.")
        print("Docker identity matching unavailable: AMI host/network scope is not verified.")
        return
    if not args.instance_alias or not args.expected_hostname:
        parser.error("Docker collection requires --instance-alias and --expected-hostname")
    docker = verify_local_docker(args.expected_hostname)
    list_command = [*docker, "ps", "-a", "--no-trunc", "--filter",
                    "label=eta.inventory=true", "--format", "{{.ID}}"]
    listing = subprocess.check_output(list_command, text=True)
    identifiers = [line.strip() for line in listing.splitlines() if line.strip()]
    if len(identifiers) != 50 or len(set(identifiers)) != 50 or any(
        not re.fullmatch(r"[a-f0-9]{64}", item) for item in identifiers
    ):
        raise ValueError(f"Expected 50 unique full IDs for labeled containers; found {len(identifiers)}; "
                         "no inventory written.")
    started = datetime.now(timezone.utc)
    template = ('{{.Id}}\t{{json .Name}}\t{{json .Config.Hostname}}\t'
                '{{json (index .Config.Labels "eta.inventory")}}\t{{json .State.Status}}\t'
                '{{json .State.StartedAt}}\t{{json .NetworkSettings.Networks}}\t{{json .NetworkSettings.Ports}}')
    output = subprocess.check_output([*docker, "inspect", "-f", template, *identifiers], text=True)
    containers = []
    for line in output.splitlines():
        identifier, name, hostname, label, status, start, networks, ports = line.split("\t", 7)
        if json.loads(label) != "true":
            raise ValueError("A container lost its inventory label during inspection.")
        containers.append({
            "Id": identifier, "Name": json.loads(name), "Hostname": json.loads(hostname),
            "State": {"Status": json.loads(status), "StartedAt": json.loads(start)},
            "NetworkSettings": {"Networks": json.loads(networks), "Ports": json.loads(ports)},
        })
    if (len(containers) != 50 or {item["Id"] for item in containers} != set(identifiers)
            or len({item["Id"] for item in containers}) != 50):
        raise ValueError("Docker inspect did not return every listed container.")
    after = subprocess.check_output(list_command, text=True).splitlines()
    if len(after) != 50 or set(after) != set(identifiers):
        raise ValueError("Labeled containers changed during inspection; no inventory written.")
    finished = datetime.now(timezone.utc)
    expected_names = {f"eta-{args.instance_alias}-{number:02d}" for number in range(1, 51)}
    for container in containers:
        name = container["Name"].lstrip("/")
        if name != container["Hostname"] or container["State"]["Status"] != "running":
            raise ValueError(f"Container {name} has a hostname or running-state mismatch; no inventory written.")
    observed_names = {container["Name"].lstrip("/") for container in containers}
    if observed_names != expected_names:
        missing = ", ".join(sorted(expected_names - observed_names)) or "none"
        unexpected = ", ".join(sorted(observed_names - expected_names)) or "none"
        raise ValueError(f"Container name mismatch; missing: {missing}; unexpected: {unexpected}; "
                         "no inventory written.")
    observations = docker_observations(containers, started, finished, args.instance_alias, args.expected_hostname)
    if any(item.started_at is None or item.started_at > started or not item.networks or not item.addresses
           or any(not network.network_id or not network.endpoint_id for network in item.networks)
           for item in observations):
        raise ValueError("A container lacks a valid start time or network identity; no inventory written.")
    metadata = InstanceMetadata(
        version=1, docker_observations=observations,
    )
    if args.flows:
        metadata.docker_flow_evidence = match_flows(
            metadata, json.loads(args.flows.read_text(encoding="utf-8")),
        )
    write_new_file(args.output, metadata)
    print(f"Wrote {len(metadata.docker_observations)} container observations and "
          f"{len(metadata.configured_mappings)} exact endpoint mappings.")
    print("Docker identity matching unavailable: AMI host/network scope is not verified.")


if __name__ == "__main__":
    main()
