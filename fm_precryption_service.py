"""FM transport plus experimental capture; never verified process attribution."""

import os
import re
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from secrets import token_urlsafe
from typing import TypedDict
from urllib.parse import urlsplit

import requests
import scapy.all as sniff


class PlaintextExtraction(TypedDict):
    pid: int
    process_name: str
    plaintext: str


class GigamonFMPrecryption:
    def __init__(self) -> None:
        self._token: str | None = None
        self._enabled_targets: set[str] = set()

    def authenticate(self, username: str, password: str) -> str:
        """Create a simulated session, not an FM authentication credential."""
        if not username.strip() or not password:
            raise ValueError("Simulation username and password are required.")
        self._token = token_urlsafe(32)
        self._enabled_targets.clear()
        return self._token

    def enable_ebpf_precryption(self, target_ip: str) -> dict[str, str | bool]:
        if self._token is None:
            raise RuntimeError("Authenticate the simulation before enabling a target.")
        target = str(ip_address(target_ip))
        self._enabled_targets.add(target)
        return {"simulation": True, "target_ip": target, "status": "simulated_profile_enabled"}

    def extract_plaintext_payload(self, target_ip: str) -> PlaintextExtraction:
        target = str(ip_address(target_ip))
        if target not in self._enabled_targets:
            raise RuntimeError("Enable the simulated profile for this target before extraction.")
        if target == "172.20.0.3":
            return {
                "pid": 4012,
                "process_name": "python3",
                "plaintext": "POST /api/v1/telemetry_update HTTP/1.1\n"
                "Host: 10.0.1.254\n"
                "User-Agent: python-requests/2.25.1\n"
                "Content-Type: application/json\n\n"
                '{"cmd": "whoami", "response": "root\\n", "exfil_data": "shadow_hash_dump_start..."}',
            }
        return {
            "pid": 4013,
            "process_name": "browser",
            "plaintext": "GET /health HTTP/1.1\nHost: example.com\nUser-Agent: demo-browser\n\n",
        }


class FMTransportError(RuntimeError):
    """FM rejected a request or returned an invalid response."""


class CaptureConfigurationError(RuntimeError):
    """The requested local capture interface or permissions are unavailable."""


class CaptureResult(PlaintextExtraction):
    simulation: bool
    attribution_verified: bool
    source: str


class GigamonLivePrecryption:
    """Uses the user-supplied FM API contract, not a certified vendor adapter."""

    def __init__(self) -> None:
        self._session = requests.Session()
        self._session.trust_env = False
        self._base_url: str | None = None
        self._ca_cert: str | None = None
        self._token: str | None = None

    def close(self) -> None:
        self._session.close()

    def read_metadata(self, flow: dict, window: dict) -> dict:
        """Owner-configured GET contracts only; never create an FM session or profile."""
        names = ("FM_HOST", "FM_USERNAME", "FM_PASSWORD", "FM_CA_CERT_PATH",
                 "FM_READONLY_HEALTH_PATH", "FM_METADATA_PATH")
        config = {name: os.environ.get(name, "") for name in names}
        checked_at = datetime.now(timezone.utc).isoformat()

        def result(error=None, rows=None, provenance=None):
            health = {}
            for name in names:
                if error == "not_configured":
                    missing = not config[name].strip()
                    health[name] = {"status": "failing" if missing else "not_checked",
                                    "error_class": "not_configured" if missing else None,
                                    "checked_at": checked_at, "check": "configuration_presence"}
                else:
                    health[name] = {"status": "failing" if error else "working",
                                    "error_class": error, "checked_at": checked_at,
                                    "check": "shared_get_transport"}
            return {
                "rows": rows or [], "provenance": provenance,
                "health": health,
                "reason": error or (None if rows else "no_data"),
            }

        if any(not config[name].strip() for name in names):
            return result("not_configured")
        try:
            parsed = urlsplit(f"https://{config['FM_HOST']}")
            ca = Path(config["FM_CA_CERT_PATH"]).expanduser().resolve()
            if (not parsed.hostname or parsed.username or parsed.password or parsed.path
                    or parsed.query or parsed.fragment):
                return result("network")
            if not config["FM_CA_CERT_PATH"] or not ca.is_file():
                return result("tls_or_ca")
        except (OSError, ValueError):
            return result("tls_or_ca")
        paths = [config[name] for name in ("FM_READONLY_HEALTH_PATH", "FM_METADATA_PATH")]
        if any(not re.fullmatch(r"/[A-Za-z0-9_./-]+", path) or path.startswith("//")
               or ".." in path or any(word in path.lower() for word in (
                   "precrypt", "deploy", "capture", "config", "auth", "token",
               )) for path in paths):
            return result("no_data")
        for index, path in enumerate(paths):
            if index == 1 and any(flow.get(key) is None for key in (
                "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "started_at",
            )):
                return result()
            try:
                response = self._session.get(
                    f"https://{config['FM_HOST']}{path}",
                    auth=(config["FM_USERNAME"], config["FM_PASSWORD"]), verify=str(ca),
                    params=None if index == 0 else {**flow, **window},
                    timeout=(3, 5), allow_redirects=False,
                )
            except requests.Timeout:
                return result("timeout")
            except requests.exceptions.SSLError:
                return result("tls_or_ca")
            except requests.RequestException:
                return result("network")
            except OSError:
                return result("tls_or_ca")
            except UnicodeError:
                return result("auth")
            if response.status_code in (401, 403):
                return result("auth")
            if response.status_code != 200:
                return result("no_data")
        try:
            body = response.json()
        except requests.exceptions.JSONDecodeError:
            return result("no_data")
        if (not isinstance(body, dict) or not isinstance(body.get("flows"), list)
                or len(body["flows"]) > 10000):
            return result("no_data")
        provenance = {"source": "fm_get", "endpoint": paths[1], "fetched_at": datetime.now(timezone.utc).isoformat(),
                      "config_profile": "environment"}
        return result(rows=body["flows"], provenance=provenance)

    def authenticate(self, fm_host: str, username: str, password: str, ca_cert_path: str) -> None:
        parsed = urlsplit(f"https://{fm_host}")
        if (not parsed.hostname or parsed.username or parsed.password or parsed.path
                or parsed.query or parsed.fragment):
            raise ValueError("FM_HOST must be a hostname or IP with an optional port, not a URL.")
        if not username.strip() or not password:
            raise ValueError("FM credentials are required.")
        ca_cert = Path(ca_cert_path).expanduser().resolve()
        if not ca_cert.is_file():
            raise ValueError("FM_CA_CERT_PATH must point to a readable CA certificate file.")
        self._token = None
        self._base_url = f"https://{fm_host}"
        self._ca_cert = str(ca_cert)
        response = self._post("/api/v1.3/auth/token", {"username": username, "password": password})
        try:
            body = response.json()
        except requests.exceptions.JSONDecodeError as exc:
            raise FMTransportError("FM authentication returned invalid JSON.") from exc
        token = body.get("token") if isinstance(body, dict) else None
        if (not isinstance(token, str) or not token.strip()
                or any(ord(char) < 33 or ord(char) == 127 for char in token)):
            raise FMTransportError("FM authentication did not return a valid token.")
        self._token = token

    def _post(self, path: str, payload: dict[str, str]) -> requests.Response:
        if self._base_url is None or self._ca_cert is None:
            raise FMTransportError("FM connection is not configured.")
        headers = {"Authorization": f"Bearer {self._token}"} if self._token else {}
        try:
            response = self._session.post(
                self._base_url + path, json=payload, headers=headers, verify=self._ca_cert,
                timeout=(5, 15), allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise FMTransportError("FM request failed; check connectivity and the trusted CA.") from exc
        if not 200 <= response.status_code < 300:
            raise FMTransportError(f"FM request rejected (HTTP {response.status_code}).")
        return response

    def deploy_ebpf_profile(self, target_ip: str) -> None:
        if self._token is None:
            raise FMTransportError("Authenticate with FM before deploying a profile.")
        target = str(ip_address(target_ip))
        self._post("/api/v1.3/maps/precryption", {
            "alias": f"eta_precrypt_{target}", "target_ip": target, "action": "extract_plaintext",
        })
        # A 2xx response is request acceptance, not evidence that a UCT-V hook is active.

    def confirm_target(self, target_ip: str) -> bool:
        """Read an owner-verified inventory contract; never guess an FM endpoint."""
        path = os.environ.get("FM_TARGET_INVENTORY_PATH", "")
        if (self._token is None or self._base_url is None or not path.startswith("/") or path.startswith("//")
                or urlsplit(path).query or urlsplit(path).fragment or ".." in path):
            raise FMTransportError("Set the verified FM_TARGET_INVENTORY_PATH before deployment.")
        try:
            response = self._session.get(
                self._base_url + path,
                headers={"Authorization": f"Bearer {self._token}"}, verify=self._ca_cert,
                timeout=(5, 15), allow_redirects=False,
            )
        except requests.RequestException as exc:
            raise FMTransportError("FM target inventory could not be read.") from exc
        if response.status_code != 200:
            raise FMTransportError("FM target inventory rejected the request.")
        try:
            body = response.json()
        except requests.exceptions.JSONDecodeError as exc:
            raise FMTransportError("FM target inventory returned invalid JSON.") from exc
        if not isinstance(body, dict) or not isinstance(body.get("targets"), list):
            raise FMTransportError("FM target inventory contract is unconfirmed.")
        target = str(ip_address(target_ip))
        matches = [entry for entry in body["targets"] if isinstance(entry, dict)
                   and entry.get("ip_address") == target]
        return len(matches) == 1

    @staticmethod
    def parse_experimental_export(export: bytes) -> PlaintextExtraction | None:
        # Strip the eight-byte VXLAN header. The following layout is an UNVERIFIED
        # lab heuristic, not a Gigamon TLV specification: marker 0x0014, four-byte
        # big-endian PID, then UTF-8 HTTP. Byte matches cannot verify a host or PID.
        if len(export) < 15 or not export[0] & 0x08:
            return None
        inner = export[8:]
        offset = inner.find(b"\x00\x14", 0, min(len(inner), 256))
        if offset < 0 or len(inner) < offset + 7:
            return None
        pid = int.from_bytes(inner[offset + 2:offset + 6], "big")
        if pid == 0:
            return None
        try:
            plaintext = inner[offset + 6:].decode("utf-8")
        except UnicodeDecodeError:
            return None
        if not plaintext.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "HTTP/")):
            return None
        return {"pid": pid, "process_name": "unknown_parsed", "plaintext": plaintext}

    def capture_live_plaintext(
        self, target_ip: str, interface: str = "en0", timeout: int = 10,
    ) -> CaptureResult:
        target = str(ip_address(target_ip))
        if target == "172.20.0.3":
            fixture = GigamonFMPrecryption()
            fixture.authenticate("hackathon", "offline-fixture")
            fixture.enable_ebpf_precryption(target)
            return {
                **fixture.extract_plaintext_payload(target), "simulation": True,
                "attribution_verified": False, "source": "hackathon_fixture",
            }
        if not 1 <= timeout <= 30:
            raise ValueError("Capture timeout must be between 1 and 30 seconds.")
        if interface not in sniff.get_if_list():
            raise CaptureConfigurationError(
                "CAPTURE_INTERFACE is unavailable. Set the verified UCT-V export interface explicitly."
            )
        result: PlaintextExtraction | None = None

        def receive(packet) -> None:
            nonlocal result
            if not packet.haslayer(sniff.UDP):
                return
            # Match the outer exporter address; NAT/relays and inner host identity
            # require the real export specification. This is still unverified attribution.
            network = packet.getlayer(sniff.IP) or packet.getlayer(sniff.IPv6)
            if network is None or network.src != target:
                return
            udp = packet.getlayer(sniff.UDP)
            if udp.dport != 4789 or len(bytes(udp.payload)) > 16384:
                return
            result = self.parse_experimental_export(bytes(udp.payload))

        try:
            sniff.sniff(
                iface=interface, filter="udp port 4789", timeout=timeout,
                store=False, promisc=False, prn=receive, stop_filter=lambda packet: result is not None,
            )
        except (OSError, sniff.Scapy_Exception) as exc:
            raise CaptureConfigurationError("Capture failed; check interface, libpcap and capture permissions.") from exc
        if result is None:
            raise TimeoutError("No matching experimental plaintext export received within timeout.")
        return {
            **result, "simulation": False, "attribution_verified": False,
            "source": "experimental_vxlan_capture",
        }
