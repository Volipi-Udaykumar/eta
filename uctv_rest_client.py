"""Scoped controller REST client for synthetic lab traffic; no FM dependency."""

import hashlib
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests

from uctv_demo_client import DemoFlow, env_bool

log = logging.getLogger("eta-hunter")
STATS_KEYS = ("rxBytes", "rxPackets", "rxDropped", "rxErrors",
              "txBytes", "txPackets", "txDropped", "txErrors")
MAX_FLOWS = 5


class UctvRestError(RuntimeError):
    """Unexpected controller status or invalid controller response."""


class CleanupError(UctvRestError):
    """Cleanup attempted every resource but one or more deletes failed."""


@dataclass(frozen=True)
class UctvConfig:
    mode: str = "mock"
    controller: str = "https://controller.invalid:9900"
    agent_host: str = "mock-agent"
    agent_iface: str = "mock"
    collector_ip: str = "127.0.0.1"
    mtu: int = 1450
    vni: int = 100
    verify: bool | str = True
    ttl_seconds: int = 300
    interface: str = "mock"
    wait_seconds: int = 30

    @classmethod
    def from_env(cls) -> "UctvConfig":
        mode = os.environ.get("DEMO_MODE", "mock")
        if mode not in {"mock", "live"}:
            raise ValueError("DEMO_MODE must be live or mock.")
        controller = os.environ.get("UCTV_CONTROLLER", "controller.invalid:9900")
        if "://" not in controller:
            controller = "https://" + controller
        parsed = urlsplit(controller)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in {"", "/"}):
            raise ValueError("UCTV_CONTROLLER must be host:9900 or an HTTP(S) origin.")
        # Accessing port also rejects malformed ports before any request.
        if parsed.port is None:
            raise ValueError("UCTV_CONTROLLER must include the controller port.")
        agent = os.environ.get("AGENT_HOST", "mock-agent" if mode == "mock" else "")
        if not agent or not re.fullmatch(r"[a-zA-Z0-9_.:-]+", agent):
            raise ValueError("AGENT_HOST must be an IP address or hostname.")
        agent_iface = os.environ.get("AGENT_IFACE", "mock" if mode == "mock" else "")
        if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,255}", agent_iface):
            raise ValueError("AGENT_IFACE is required and must be a valid interface name.")
        collector = str(ip_address(os.environ.get(
            "LAB_COLLECTOR_IP", "127.0.0.1" if mode == "mock" else "",
        )))
        mtu = int(os.environ.get("TUNNEL_MTU", "1450"))
        vni = int(os.environ.get("VXLAN_VNI", "100"))
        ttl = int(os.environ.get("UCTV_FLOW_TTL_SECONDS", "300"))
        wait = int(os.environ.get("DECRYPT_WAIT_SECONDS", "30"))
        if not 576 <= mtu <= 65535 or not 1 <= vni <= 16777215:
            raise ValueError("Invalid TUNNEL_MTU or VXLAN_VNI.")
        if ttl < 1 or not 1 <= wait <= 300:
            raise ValueError("TTL must be positive; DECRYPT_WAIT_SECONDS must be 1–300.")
        ca = os.environ.get("UCTV_CA_FILE", "")
        if mode == "live" and ca and not Path(ca).is_file():
            raise ValueError("UCTV_CA_FILE does not exist.")
        verify = ca or env_bool("UCTV_VERIFY_TLS", "true")
        interface = os.environ.get("COLLECTOR_IFACE", "mock" if mode == "mock" else "")
        if mode == "live" and not interface:
            raise ValueError("COLLECTOR_IFACE is required in live mode.")
        if mode == "live" and "UCTV_CONTROLLER" not in os.environ:
            raise ValueError("UCTV_CONTROLLER is required in live mode.")
        return cls(mode, controller.rstrip("/"), agent, agent_iface, collector,
                   mtu, vni, verify, ttl, interface, wait)


def flow_names(flow_id: str) -> dict[str, str]:
    if not isinstance(flow_id, str) or not flow_id.strip() or len(flow_id) > 160:
        raise ValueError("flow_id must contain 1–160 characters.")
    base = re.sub(r"[^a-z0-9]+", "-", flow_id.lower()).strip("-") or "flow"
    if base != flow_id or len(base) > 51:
        digest = hashlib.sha256(flow_id.encode()).hexdigest()[:16]
        base = base[:34].rstrip("-") + "-" + digest
    return {kind: f"eta-{base}-{kind}" for kind in ("egress", "ingress", "app", "mirror")}


def build_rules(flow: DemoFlow) -> tuple[str, str]:
    if IPv4Address(flow.src_ip).is_unspecified or IPv4Address(flow.dst_ip).is_unspecified:
        raise ValueError("Source and destination must be specific IPv4 addresses.")

    def rule(src, dst, sport, dport):
        fields = ["prio==0", "dl_type==0x0800", f"nw_src=={src}", f"nw_dst=={dst}", "nw_proto==6"]
        if sport is not None:
            fields.append(f"tp_src=={sport}")
        if dport is not None:
            fields.append(f"tp_dst=={dport}")
        return ", ".join([*fields, "action==pass"])

    return (rule(flow.src_ip, flow.dst_ip, flow.src_port, flow.dst_port),
            rule(flow.dst_ip, flow.src_ip, flow.dst_port, flow.src_port))


def validate_rule(rule: str) -> None:
    entries = [part.strip().split("==") for part in rule.split(",")]
    if any(len(part) != 2 for part in entries):
        raise ValueError("Invalid scoped TCP map rule.")
    fields = dict(entries)
    if len(fields) != len(entries) or not fields.keys() <= {
        "prio", "dl_type", "nw_src", "nw_dst", "nw_proto", "tp_src", "tp_dst", "action",
    }:
        raise ValueError("Duplicate or unsupported rule fields.")
    if any(fields.get(key) != value for key, value in
           {"prio": "0", "dl_type": "0x0800", "nw_proto": "6", "action": "pass"}.items()):
        raise ValueError("Only scoped IPv4 TCP pass rules are supported.")
    if (IPv4Address(fields.get("nw_src", "")).is_unspecified
            or IPv4Address(fields.get("nw_dst", "")).is_unspecified):
        raise ValueError("Rules must specify concrete source and destination addresses.")
    if not {"tp_src", "tp_dst"} & fields.keys():
        raise ValueError("A scoped rule must include the known server port.")
    for key in ("tp_src", "tp_dst"):
        if key in fields and (not fields[key].isascii() or not fields[key].isdecimal()
                              or not 1 <= int(fields[key]) <= 65535):
            raise ValueError("Invalid TCP rule port.")


@dataclass
class FlowLease:
    names: dict[str, str]
    deadline: float
    timer: threading.Timer | None = None


class UctvRestClient:
    def __init__(self, config: UctvConfig | None = None) -> None:
        self.config = config or UctvConfig.from_env()
        self.session = requests.Session()
        self.session.trust_env = False
        self._lock = threading.RLock()
        self.flows: dict[str, FlowLease] = {}

    def _request(self, method: str, path: str, expected: int, body: dict | None = None,
                 missing_codes: set[int] | None = None) -> dict:
        log.info("UCTV %s %s host=%s", method, path, self.config.agent_host)
        if self.config.mode == "mock":
            log.info("UCTV %s %s status=%d mode=mock", method, path, expected)
            return {"status": expected, "simulation": True}
        with self._lock:
            kwargs = {"params": {"host": self.config.agent_host},
                      "timeout": (3.05, 10), "verify": self.config.verify,
                      "allow_redirects": False}
            if body is not None:
                kwargs["json"] = body
            try:
                response = self.session.request(method, self.config.controller + path, **kwargs)
            except requests.RequestException:
                log.error("UCTV %s %s transport failure", method, path)
                raise
        log.info("UCTV %s %s status=%d", method, path, response.status_code)
        if method == "DELETE" and missing_codes is not None:
            if response.status_code == 404:
                return {"status": 404, "not_found": True}
            if response.status_code == 500:
                try:
                    errors = response.json().get("errors", [])
                except (ValueError, AttributeError):
                    errors = []
                if (isinstance(errors, list) and errors and all(
                    isinstance(error, dict) and type(error.get("code")) is int
                    and error["code"] in missing_codes for error in errors
                )):
                    return {"status": 500, "not_found": True}
        if response.status_code != expected:
            raise UctvRestError(f"UCTV {method} {path}: expected {expected}, received {response.status_code}.")
        return response.json() if method == "GET" else {"status": expected}

    @staticmethod
    def _name(name: str) -> str:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name):
            raise ValueError("Object names must use lowercase letters, digits and hyphens, at most 63 characters.")
        return quote(name, safe="")

    def create_map(self, name: str, rule: str) -> dict:
        self._name(name)
        validate_rule(rule)
        return self._request("POST", "/uctv/v1.0/maps", 201, {"name": name, "rules": [rule]})

    def create_app_map(self, name: str, app_name: str) -> dict:
        self._name(name)
        if not isinstance(app_name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", app_name):
            raise ValueError("app_name must be a nonempty application name without rule delimiters.")
        return self._request("POST", "/uctv/v1.0/appMaps", 201, {
            "name": name, "rules": [f"appName=={app_name},action==passAll"],
        })

    def create_mirror(self, name: str) -> dict:
        self._name(name)
        return self._request("POST", "/uctv/v1.0/mirrors", 201, {
            "name": name, "dstIface": self.config.agent_iface, "tunAttr": {
                "type": "vxlan", "id": self.config.vni, "remoteIP": self.config.collector_ip,
                "mtu": self.config.mtu, "dstPort": 4789, "ipsec": False,
            },
        })

    def enable(self, mirror: str, ingress_map: str, egress_map: str, app_map: str) -> dict:
        for name in (ingress_map, egress_map, app_map):
            self._name(name)
        return self._request("POST", f"/uctv/v1.0/mirrors/{self._name(mirror)}/precryption", 201,
                             {"ingressMap": ingress_map, "egressMap": egress_map, "appMap": app_map})

    def stats(self, mirror: str) -> dict[str, int]:
        result = self._request("GET", f"/uctv/v1.0/precryption_stats/mirrors/{self._name(mirror)}", 200)
        if self.config.mode == "mock":
            return {key: 0 for key in STATS_KEYS}
        if not isinstance(result, dict) or any(
            type(result.get(key)) is not int or result[key] < 0 for key in STATS_KEYS
        ):
            raise UctvRestError("Invalid precryption counter response.")
        return {key: result[key] for key in STATS_KEYS}

    def disable(self, mirror: str) -> dict:
        return self._request("DELETE", f"/uctv/v1.0/mirrors/{self._name(mirror)}/precryption",
                             204, missing_codes={0x900})

    def delete_map(self, name: str) -> dict:
        return self._request("DELETE", f"/uctv/v1.0/maps/{self._name(name)}", 204, missing_codes={0x600})

    def delete_app_map(self, name: str) -> dict:
        return self._request("DELETE", f"/uctv/v1.0/appMaps/{self._name(name)}", 204, missing_codes={0x600})

    def delete_mirror(self, name: str) -> dict:
        return self._request("DELETE", f"/uctv/v1.0/mirrors/{self._name(name)}", 204, missing_codes={0x900})

    def enable_flow(self, flow: DemoFlow | dict, app_name: str) -> dict[str, str]:
        flow = DemoFlow.model_validate(flow) if isinstance(flow, dict) else flow
        egress, ingress = build_rules(flow)
        if not isinstance(app_name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}", app_name):
            raise ValueError("A scoped application name is required.")
        names = flow_names(flow.flow_id)
        with self._lock:
            if flow.flow_id in self.flows:
                raise UctvRestError("Flow already enabled or awaiting cleanup.")
            if len(self.flows) >= MAX_FLOWS:
                raise UctvRestError("At most five concurrent lab flows are allowed.")
            lease = FlowLease(names, time.monotonic() + self.config.ttl_seconds)
            self.flows[flow.flow_id] = lease
            lease.timer = threading.Timer(self.config.ttl_seconds, self._expire, args=(flow.flow_id,))
            lease.timer.daemon = True
            lease.timer.start()
            try:
                for create, args in [
                    (self.create_map, (names["egress"], egress)),
                    (self.create_map, (names["ingress"], ingress)),
                    (self.create_app_map, (names["app"], app_name)),
                    (self.create_mirror, (names["mirror"],)),
                    (self.enable, (names["mirror"], names["ingress"], names["egress"], names["app"])),
                ]:
                    if time.monotonic() >= lease.deadline:
                        raise UctvRestError("Flow TTL expired during setup.")
                    create(*args)
                if time.monotonic() >= lease.deadline:
                    raise UctvRestError("Flow TTL expired during setup.")
            except (requests.RequestException, UctvRestError, ValueError):
                log.exception("UCTV setup failed; attempting reverse cleanup")
                self.disable_flow(flow.flow_id)
                raise
            return dict(names)

    def disable_flow(self, flow_id: str) -> None:
        with self._lock:
            lease = self.flows.get(flow_id)
            if lease is None:
                return
            if lease.timer:
                lease.timer.cancel()
            names = lease.names
            failures = []
            for delete, name in [
                (self.disable, names["mirror"]), (self.delete_mirror, names["mirror"]),
                (self.delete_app_map, names["app"]), (self.delete_map, names["ingress"]),
                (self.delete_map, names["egress"]),
            ]:
                try:
                    delete(name)
                except (requests.RequestException, UctvRestError, ValueError) as exc:
                    log.error("UCTV cleanup failed: %s %s (%s)", delete.__name__, name, type(exc).__name__)
                    failures.append(f"{delete.__name__} {name}")
            if failures:
                raise CleanupError("Incomplete UCTV cleanup: " + ", ".join(failures))
            del self.flows[flow_id]

    def _expire(self, flow_id: str) -> None:
        log.warning("UCTV flow TTL expired: %s", flow_id)
        try:
            self.disable_flow(flow_id)
        except CleanupError:
            log.exception("UCTV TTL cleanup incomplete; flow slot retained for explicit retry")

    def close(self) -> None:
        failures = []
        try:
            for flow_id in list(self.flows):
                try:
                    self.disable_flow(flow_id)
                except CleanupError as exc:
                    failures.append(str(exc))
        finally:
            self.session.close()
        if failures:
            raise CleanupError("; ".join(failures))


@lru_cache(maxsize=1)
def get_uctv_client() -> UctvRestClient:
    return UctvRestClient()
