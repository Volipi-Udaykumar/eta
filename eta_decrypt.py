"""Agent-only capture orchestration and coverage-gated Stage 2."""

import json
from collections.abc import Callable
from pathlib import Path

from eta_engine import utc_now
from eta_prediction import explain_capture
from evidence_vault import EvidenceVault
from plaintext_collector import collect_plaintext
from uctv_demo_client import DemoFlow
from uctv_rest_client import get_uctv_client


def analyze_vault_capture(vault: EvidenceVault, capture_id: str, principal: str) -> dict:
    loaded = vault.load(capture_id, principal)
    if loaded is None:
        raise LookupError("Capture not found.")
    metadata, payload = loaded
    context = json.loads(metadata["context_json"])
    fact = context["fact"]
    base = {
        "stage": 2, "capture_id": capture_id, "flow_id": metadata["flow_id"],
        "evidence_confidence_score": fact["evidence_confidence_score"],
        "simulation": context["simulation"], "evidence_quotes": [],
        "source": "agent_demo_mock" if context["simulation"] else "agent_demo_vxlan",
    }
    if not payload or fact["evidence_confidence_score"] < 0.4 or fact["detection_status"] != "EVALUATED":
        reason = "no plaintext received" if not payload else "Insufficient Stage-1 evidence confidence."
        return {**base, "verdict": "ABSTAIN", "severity": "NONE",
                "reasoning": reason, "reply": reason, "status": "done"}
    capture = {
        "capture_id": capture_id, "plaintext_payload": payload.decode("utf-8", errors="replace"),
        "ip_address": context["ip_address"], "simulation": context["simulation"],
        "attribution_verified": False, "pid": None, "source": base["source"],
        "window_start": context["prior"]["window_start"],
        "window_end": context["prior"]["window_end"], "created_at": metadata["completed_at"],
    }
    result = explain_capture(capture, context["prior"], decrypt=True)
    quotes = [quote[:200] for quote in result["assessment"]["evidence_quotes"][:5]]
    reasoning = result["assessment"]["explanation"]
    verdict = result["assessment"]["verdict"]
    severity = result["assessment"]["severity"]
    return {
        **base, "verdict": verdict, "severity": severity,
        "stage1_detection_status": result["detection_status"], "stage1_severity": result["severity"],
        "evidence_quotes": quotes, "reasoning": reasoning,
        "reply": (f"{'MOCK: synthetic evidence. ' if context['simulation'] else ''}"
                  f"{verdict} / {severity}\n"
                  + "\n".join(quotes) + "\n" + reasoning),
        "status": "done",
    }


def decrypt_flow(record: dict, fact: dict, prior: dict, flow_id: str, principal: str,
                 vault: EvidenceVault, progress: Callable[[str], None]) -> dict:
    client = get_uctv_client()
    config = client.config
    protocol = record["protocol"].upper()
    if not (protocol == "TCP" or protocol.startswith(("TLS", "SSH", "HTTPS"))):
        raise ValueError("Live plaintext capture supports TCP flows only.")
    flow = DemoFlow(flow_id=flow_id, src_ip=record["src_ip"], dst_ip=record["dst_ip"],
                    src_port=record.get("src_port"), dst_port=record["dst_port"])
    app_name = record.get("application") or ("demo" if config.mode == "mock" else None)
    if not app_name:
        raise ValueError("An observed application name is required for live precryption.")
    started = utc_now().isoformat()
    names = None
    try:
        if config.mode == "mock":
            names = client.enable_flow(flow, app_name)
            progress("waiting for plaintext")
            payload = Path(__file__).with_name("demo_data").joinpath("precryption_sample.txt").read_bytes()
        else:
            def enable():
                nonlocal names
                names = client.enable_flow(flow, app_name)
                progress("waiting for plaintext")

            payload = collect_plaintext(flow, config, enable, vni=config.vni).payload
        if names is None:
            raise RuntimeError("Collector did not enable the scoped controller flow.")
        tunnel_stats = client.stats(names["mirror"])
    finally:
        client.disable_flow(flow_id)
    capture_id = vault.save(flow_id, principal, payload, {
        "fact": fact, "prior": prior, "ip_address": record["src_ip"],
        "source_kind": prior["source_kind"], "simulation": config.mode == "mock",
        "tunnel_stats": tunnel_stats,
    }, started)
    progress("analyzing")
    return {**analyze_vault_capture(vault, capture_id, principal), "tunnel_stats": tunnel_stats}
