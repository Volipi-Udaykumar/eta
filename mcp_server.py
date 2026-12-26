"""Real MCP stdio server. Uses the same persisted metadata and math as REST."""

from datetime import timedelta

from mcp.server.fastmcp import FastMCP

from eta_engine import (
    Analysis, Baseline, Playbook, SourceKind, fetch_host_baseline as baseline,
    retrieve_playbooks as retrieve, utc_now,
)
from eta_service import InvestigationRequest, get_service
from eta_behavior import BehaviorAssessment

mcp = FastMCP("ETA-Hunter")


@mcp.tool()
def analyze_host(ip_address: str, source_kind: SourceKind = "live", window_minutes: int = 60) -> Analysis:
    """Read-only behavioral analysis of received metadata; no LLM or network actions.

    source_kind must be live or demo. Missing data is explicitly inconclusive.
    """
    request = InvestigationRequest(
        ip_address=ip_address, source_kind=source_kind, window_minutes=window_minutes, use_llm=False,
    )
    return get_service().context(request)


@mcp.tool()
def fetch_host_baseline(ip_address: str, source_kind: SourceKind = "live") -> Baseline:
    """Return observed 30-day encrypted host history excluding the last hour."""
    request = InvestigationRequest(ip_address=ip_address, source_kind=source_kind, use_llm=False)
    return baseline(
        get_service().store, request.ip_address, request.source_kind,
        utc_now() - timedelta(hours=1),
    )


@mcp.tool()
def retrieve_playbooks(query: str) -> list[Playbook]:
    """Retrieve local behavioral investigation guidance with stable playbook IDs."""
    return retrieve(query)


@mcp.tool()
def assess_host_behavior(
    ip_address: str, source_kind: SourceKind = "live", window_minutes: int = 60,
) -> BehaviorAssessment:
    """Ask local Ollama to assess behavior using baseline/playbook tools.

    Read-only: no report write or network-policy action. All encrypted records
    in the bounded window are considered; a model decision is not ground truth.
    """
    service = get_service()
    request = InvestigationRequest(
        ip_address=ip_address, source_kind=source_kind, window_minutes=window_minutes,
    )
    return service.assess(service.context(request))


if __name__ == "__main__":
    # stdout is reserved for MCP JSON-RPC; SDK diagnostics use stderr.
    mcp.run(transport="stdio")
