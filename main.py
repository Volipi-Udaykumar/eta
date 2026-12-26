"""ETA-Hunter API: metadata-only deterministic detection and LLM explanation."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
from contextlib import asynccontextmanager
from collections.abc import AsyncGenerator
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, field_validator

from eta_api import make_router, read_only_guard
from eta_engine import evaluate_flow as evaluate_flow
from eta_engine import live_scope
from eta_service import HuntScheduler, get_service, scheduled_llm_enabled
from eta_behavior import MODEL, inference_timeout

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("eta-hunter")

# Detection thresholds (Step 3)
TX_RX_RATIO_THRESHOLD = 100.0
TIMING_STD_DEV_THRESHOLD = 0.05
ENCRYPTED_PROTOCOL_PREFIXES = ("TLS", "SSH")

# =============================================================================
# Pydantic data models
# =============================================================================
class NetworkFlow(BaseModel):
    """Illustrative flow for the legacy mock endpoints, not a live AMI record."""

    flow_id: str
    src_ip: str
    dst_ip: str
    dst_port: int
    protocol: str
    tx_bytes: int = Field(ge=0, description="Bytes sent by src_ip")
    rx_bytes: int = Field(ge=0, description="Bytes received by src_ip")
    timing_std_dev: float = Field(ge=0, description="Std-dev (s) of inter-packet/session timing")
    ja3_hash: str | None = None


class InvestigateRequest(BaseModel):
    ip_address: str

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        # Reject anything that isn't a real IP before it reaches the LLM prompt
        # (prevents prompt-injection via the request body).
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: {v!r}") from exc


class ThreatReport(BaseModel):
    """The strict output contract returned by POST /investigate."""

    is_threat: bool
    threat_type: str
    evidence_math: str
    remediation: str


# =============================================================================
# STEP 1 - INGEST: Mock Gigamon AMI flow database (keyed by source IP)
# =============================================================================
GIGAMON_AMI_FLOWS: dict[str, list[dict[str, Any]]] = {
    # --- Safe: normal HTTPS browsing (download-heavy, jittery human timing) ---
    "10.0.1.10": [
        {
            "flow_id": "ami-0001",
            "src_ip": "10.0.1.10",
            "dst_ip": "142.250.72.14",
            "dst_port": 443,
            "protocol": "TLS 1.3",
            "tx_bytes": 18_400,
            "rx_bytes": 2_350_000,
            "timing_std_dev": 1.87,
            "ja3_hash": None,
        },
        {
            "flow_id": "ami-0002",
            "src_ip": "10.0.1.10",
            "dst_ip": "10.0.0.53",
            "dst_port": 53,
            "protocol": "DNS",  # Not encrypted -> filtered out in Step 2
            "tx_bytes": 620,
            "rx_bytes": 1_480,
            "timing_std_dev": 3.10,
            "ja3_hash": None,
        },
    ],
    # --- Safe: admin SSH session (interactive, irregular timing) ---
    "10.0.2.20": [
        {
            "flow_id": "ami-0003",
            "src_ip": "10.0.2.20",
            "dst_ip": "10.0.9.5",
            "dst_port": 22,
            "protocol": "SSH-2.0",
            "tx_bytes": 45_000,
            "rx_bytes": 210_000,
            "timing_std_dev": 0.94,
            "ja3_hash": None,
        },
    ],
    # --- Safe: large cloud backup upload (high ratio, but irregular timing) ---
    "10.0.3.30": [
        {
            "flow_id": "ami-0004",
            "src_ip": "10.0.3.30",
            "dst_ip": "52.216.8.11",
            "dst_port": 443,
            "protocol": "TLS 1.2",
            "tx_bytes": 9_800_000,
            "rx_bytes": 40_000,
            "timing_std_dev": 0.71,
            "ja3_hash": None,
        },
    ],
    # --- ANOMALOUS: one-way, metronome-regular TLS 1.3 tunnel ---
    "10.0.5.50": [
        {
            "flow_id": "ami-0666",
            "src_ip": "10.0.5.50",
            "dst_ip": "185.220.101.42",
            "dst_port": 443,
            "protocol": "TLS 1.3",
            "tx_bytes": 500_000,
            "rx_bytes": 1_200,
            "timing_std_dev": 0.02,
            "ja3_hash": None,
        },
    ],
}


def ingest_flows(ip_address: str) -> list[NetworkFlow]:
    """STEP 1 - Fetch and schema-validate all AMI flows for a source IP."""
    return [NetworkFlow(**raw) for raw in GIGAMON_AMI_FLOWS.get(ip_address, [])]


# =============================================================================
# STEP 2 - FILTER: Keep only encrypted tunnels (TLS / SSH)
# =============================================================================
def filter_encrypted(flows: list[NetworkFlow]) -> list[NetworkFlow]:
    """STEP 2 - Drop cleartext protocols; ETA only cares about encrypted tunnels."""
    return [f for f in flows if f.protocol.upper().startswith(ENCRYPTED_PROTOCOL_PREFIXES)]


# =============================================================================
# STEP 3 - MATH: Statistical anomaly rules
# =============================================================================
def score_flow(flow: NetworkFlow) -> dict[str, Any]:
    """STEP 3 - Apply the ratio + timing-regularity rules to a single flow."""
    # Guard against divide-by-zero: a flow with 0 rx bytes is treated as infinitely one-way.
    ratio = flow.tx_bytes / flow.rx_bytes if flow.rx_bytes > 0 else float("inf")
    ratio_hit = ratio > TX_RX_RATIO_THRESHOLD
    timing_hit = flow.timing_std_dev < TIMING_STD_DEV_THRESHOLD
    anomalous = ratio_hit and timing_hit

    return {
        "flow_id": flow.flow_id,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "protocol": flow.protocol,
        "ja3_hash": flow.ja3_hash,
        "tx_bytes": flow.tx_bytes,
        "rx_bytes": flow.rx_bytes,
        "tx_rx_ratio": round(ratio, 2) if ratio != float("inf") else "inf",
        "timing_std_dev": flow.timing_std_dev,
        "rule_ratio_gt_100": ratio_hit,
        "rule_timing_std_dev_lt_0_05": timing_hit,
        "is_anomalous": anomalous,
        "math": (
            f"tx/rx = {flow.tx_bytes}/{flow.rx_bytes} = "
            f"{ratio:.2f} ({'>' if ratio_hit else '<='} {TX_RX_RATIO_THRESHOLD:g}); "
            f"timing_std_dev = {flow.timing_std_dev} "
            f"({'<' if timing_hit else '>='} {TIMING_STD_DEV_THRESHOLD})"
        ),
    }


def detect_anomalies(ip_address: str) -> dict[str, Any]:
    """
    Steps 1-3 combined. This is the function exposed to the LLM as a tool.

    Returns a JSON-serialisable verdict so the LLM reasons over facts,
    not guesses.
    """
    flows = ingest_flows(ip_address)                    # STEP 1
    encrypted = filter_encrypted(flows)                 # STEP 2
    scored = [score_flow(f) for f in encrypted]         # STEP 3
    anomalies = [s for s in scored if s["is_anomalous"]]

    return {
        "ip_address": ip_address,
        "known_host": bool(flows),
        "total_flows": len(flows),
        "encrypted_flows_analyzed": len(encrypted),
        "anomaly_detected": bool(anomalies),
        "anomalous_flows": anomalies,
        "benign_encrypted_flows": [s for s in scored if not s["is_anomalous"]],
        "rules": {
            "tx_rx_ratio_threshold": TX_RX_RATIO_THRESHOLD,
            "timing_std_dev_threshold": TIMING_STD_DEV_THRESHOLD,
            "logic": "anomalous IF tx/rx > 100 AND timing_std_dev < 0.05",
        },
    }


# =============================================================================
# STEP 4 - LLM / MCP: Tool definition, agent loop, strict JSON output
# =============================================================================

# Tool definition in OpenAI function-calling JSON schema format.
TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "detect_anomalies",
            "description": (
                "Run Encrypted Traffic Analytics on all Gigamon AMI flows for a source IP. "
                "Filters to TLS/SSH tunnels and flags flows where tx/rx byte ratio > 100 "
                "AND timing_std_dev < 0.05. Returns the math for every flow."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_address": {
                        "type": "string",
                        "description": "The source IPv4/IPv6 address to investigate, e.g. 10.0.5.50",
                    }
                },
                "required": ["ip_address"],
            },
        },
    }
]

# Registry mapping tool names to Python callables (the "MCP server" side).
TOOL_REGISTRY = {"detect_anomalies": detect_anomalies}

SYSTEM_PROMPT = (
    "You are the ETA-Hunter AI. You perform Encrypted Traffic Analytics without "
    "decrypting payloads. Call the detect_anomalies tool for the requested IP. "
    "If an anomaly is found, classify the threat (e.g., C2 Beaconing, Exfiltration) "
    "based on the math."
)

FINAL_FORMAT_PROMPT = (
    "Now produce your final verdict as a single JSON object with EXACTLY these keys:\n"
    '  "is_threat" (boolean),\n'
    '  "threat_type" (string; e.g. "C2 Beaconing", "Data Exfiltration", or "None"),\n'
    '  "evidence_math" (string; cite the exact tx/rx ratio and timing_std_dev numbers '
    "and thresholds from the tool output),\n"
    '  "remediation" (string; concrete SOC actions, or "No action required").\n'
    "Base is_threat strictly on the tool's anomaly_detected field. Output JSON only."
)

# JSON Schema derived from the Pydantic model -> passed to Ollama as a grammar
# constraint so the model physically cannot emit anything else.
THREAT_REPORT_SCHEMA = {
    "type": "json_schema",
    "json_schema": {
        "name": "ThreatReport",
        "strict": True,
        "schema": {**ThreatReport.model_json_schema(), "additionalProperties": False},
    },
}


def _execute_tool_call(tool_call: Any, requested_ip: str) -> dict[str, Any]:
    """Safely dispatch a tool call requested by the LLM."""
    name = tool_call.function.name
    func = TOOL_REGISTRY.get(name)
    if func is None:
        return {"error": f"Unknown tool: {name}"}

    try:
        args = json.loads(tool_call.function.arguments or "{}")
    except json.JSONDecodeError:
        args = {}

    # Security: pin the tool to the IP the *user* asked about. The LLM cannot
    # be coerced into querying other hosts.
    if args.get("ip_address") != requested_ip:
        log.warning("LLM requested IP %r; pinning to %r", args.get("ip_address"), requested_ip)
    return func(ip_address=requested_ip)


def _assistant_msg_to_dict(msg: Any) -> dict[str, Any]:
    """Convert an SDK assistant message into a plain dict for the next request."""
    out: dict[str, Any] = {"role": "assistant", "content": msg.content or ""}
    if msg.tool_calls:
        out["tool_calls"] = [
            {
                "id": tc.id,
                "type": "function",
                "function": {"name": tc.function.name, "arguments": tc.function.arguments},
            }
            for tc in msg.tool_calls
        ]
    return out


# =============================================================================
# FastAPI application
# =============================================================================
@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    interval = int(os.environ.get("ETA_HUNT_INTERVAL_SECONDS", "0"))
    if not 0 <= interval <= 3600:
        raise ValueError("ETA_HUNT_INTERVAL_SECONDS must be 0 (off) or 1..3600")
    scheduled_llm_enabled()
    inference_timeout()
    scope = live_scope()
    if scope:
        log.info("Live analysis routes: %s; DNS resolvers: %s",
                 ", ".join(f"{network}->{target}" for network, target in scope[0].items()),
                 ", ".join(sorted(str(ip) for ip in scope[1])))
        log.info("Valid JA3 and DNS classifications bypass live route restrictions")
    scheduler = HuntScheduler(get_service(), interval) if interval else None
    if scheduler:
        scheduler.start()
    try:
        yield
    finally:
        if scheduler:
            scheduler.stop()


app = FastAPI(
    title="ETA-Hunter",
    description="Encrypted Traffic Analytics Hunter - detect threats in TLS/SSH without decryption.",
    version="2.0.0",
    lifespan=lifespan,
)
app.include_router(make_router())
from ui.main import router as insights_router, audit_precrypt, safe_precrypt_validation
from fastapi.exceptions import RequestValidationError
app.include_router(insights_router)
app.middleware("http")(read_only_guard)
app.middleware("http")(audit_precrypt)
app.add_exception_handler(RequestValidationError, safe_precrypt_validation)


@app.post("/investigate", response_model=ThreatReport)
def investigate(req: InvestigateRequest) -> ThreatReport:
    raise HTTPException(status_code=410, detail="Legacy mock detector retired; use /api/v2/investigate.")


@app.get("/flows/{ip_address}")
def raw_math(ip_address: str) -> dict[str, Any]:
    raise HTTPException(status_code=410, detail="Legacy mock detector retired; use /api/v2/analysis.")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "model": MODEL}


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=False)
