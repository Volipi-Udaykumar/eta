"""Direct demo-agent client; deliberately independent of FM."""

import os
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import quote, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator


class DemoFlow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flow_id: str = Field(min_length=1, max_length=160)
    src_ip: str
    dst_ip: str
    src_port: int | None = Field(default=None, strict=True, ge=1, le=65535)
    dst_port: int = Field(strict=True, ge=1, le=65535)
    protocol: str = "TCP"

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def address(cls, value: str) -> str:
        return str(ip_address(value))

    @field_validator("protocol")
    @classmethod
    def tcp_only(cls, value: str) -> str:
        if value.upper() != "TCP":
            raise ValueError("The plaintext demo collector supports TCP only.")
        return "TCP"


def env_bool(name: str, default: str) -> bool:
    value = os.environ.get(name, default).lower()
    if value not in {"true", "false", "1", "0"}:
        raise ValueError(f"{name} must be true or false.")
    return value in {"true", "1"}


@dataclass(frozen=True)
class DemoConfig:
    mode: str
    base: str
    verify_tls: bool
    collector_ip: str
    interface: str
    wait_seconds: int
    controller_proxy: bool
    agent_ip: str

    @classmethod
    def from_env(cls) -> "DemoConfig":
        mode = os.environ.get("DEMO_MODE", "mock")
        if mode not in {"live", "mock"}:
            raise ValueError("DEMO_MODE must be live or mock.")
        wait = int(os.environ.get("DECRYPT_WAIT_SECONDS", "30"))
        if not 1 <= wait <= 300:
            raise ValueError("DECRYPT_WAIT_SECONDS must be between 1 and 300.")
        base = os.environ.get("AGENT_DEMO_BASE", "").rstrip("/")
        collector = os.environ.get("COLLECTOR_IP", "")
        interface = os.environ.get("COLLECTOR_IFACE", "")
        proxy = env_bool("CONTROLLER_PROXY", "false")
        agent = os.environ.get("AGENT_DEMO_AGENT_IP", "")
        if mode == "live":
            url = urlsplit(base)
            if url.scheme not in {"http", "https"} or not url.hostname or url.username or url.password or url.query or url.fragment:
                raise ValueError("AGENT_DEMO_BASE must be an HTTP(S) URL without credentials or query.")
            collector = str(ip_address(collector))
            if not interface:
                raise ValueError("COLLECTOR_IFACE is required in live mode.")
            if proxy:
                agent = str(ip_address(agent))
        return cls(mode, base, env_bool("AGENT_DEMO_VERIFY_TLS", "true"),
                   collector, interface, wait, proxy, agent)


class UctvDemoClient:
    def __init__(self, config: DemoConfig) -> None:
        self.config = config
        self.http = httpx.Client(verify=config.verify_tls, timeout=10, trust_env=False)
        self.path = (f"/demo/agents/{quote(config.agent_ip, safe='')}/precryption/flow"
                     if config.controller_proxy else "/uctv/v1.0/demo/precryption/flow")

    def enable_flow(self, flow: DemoFlow) -> None:
        if self.config.mode == "mock":
            return
        if flow.src_port is None:
            raise ValueError("The legacy demo-agent API requires a source port.")
        body = {
            "flowId": flow.flow_id, "srcIp": flow.src_ip, "dstIp": flow.dst_ip,
            "srcPort": flow.src_port, "dstPort": flow.dst_port,
            "protocol": flow.protocol, "collectorIp": self.config.collector_ip,
        }
        self.http.post(self.config.base + self.path, json=body).raise_for_status()

    def disable_flow(self, flow_id: str) -> None:
        if self.config.mode == "mock":
            return
        self.http.delete(self.config.base + self.path, params={"flowId": flow_id}).raise_for_status()

    def list_flows(self):
        if self.config.mode == "mock":
            return []
        response = self.http.get(self.config.base + self.path)
        response.raise_for_status()
        return response.json()

    def close(self) -> None:
        self.http.close()
