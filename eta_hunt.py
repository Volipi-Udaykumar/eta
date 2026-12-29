"""Opt-in metadata-only hunting. Findings never alter Python verdicts or AI inputs.

Live provenance is not certified by the current collector. Calculated live
observations are therefore NOT_EVALUATED, never production detector verdicts.
"""
from __future__ import annotations

import ipaddress
import math
import os
import statistics
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import timedelta
from time import monotonic

from eta_public_suffix import SuffixListError, load_suffix_list


DETECTORS = (
    "c2_beaconing", "data_exfiltration", "low_slow_exfiltration", "multi_stage",
    "dns_tunneling", "dga", "tls_fingerprint", "network_discovery",
    "encrypted_tunnel", "unusual_application_port",
)
BENIGN = {
    "c2_beaconing": ["Health checks", "Scheduled monitoring and polling"],
    "data_exfiltration": ["Backups", "Authorized uploads or replication"],
    "low_slow_exfiltration": ["Incremental backups", "Log shipping"],
    "multi_stage": ["Scheduled agents followed by authorized backups"],
    "dns_tunneling": ["CDN/cache-busting labels", "Security telemetry identifiers"],
    "dga": ["Tracking identifiers", "Misconfiguration or failed service discovery"],
    "tls_fingerprint": ["Software updates", "Certificate renewal or TLS library changes"],
    "network_discovery": ["Authorized inventory", "Load-balanced service discovery"],
    "encrypted_tunnel": ["VPNs", "Long-lived backup or replication sessions"],
    "unusual_application_port": ["Approved nonstandard ports", "Software deployment changes"],
}
INVESTIGATE = {
    "c2_beaconing": "Compare distinct session starts with health-check schedules and endpoint agent timers.",
    "data_exfiltration": "Verify directional byte counters, upload authorization and backup schedules.",
    "low_slow_exfiltration": "Review aligned five-minute/hour totals and telemetry gaps against log-shipping jobs.",
    "multi_stage": "Correlate callback and transfer evidence chronologically to the same destination service.",
    "dns_tunneling": "Inspect DNS query labels, resolver policy and approved telemetry domains without decrypting traffic.",
    "dga": "Confirm NXDOMAIN response codes and domain suffix classification against an offline approved PSL.",
    "tls_fingerprint": "Compare TLS library deployments, fingerprint pairs and certificate renewal records.",
    "network_discovery": "Compare host/port fan-out with approved inventory and discovery scans.",
    "encrypted_tunnel": "Identify long-lived VPN/replication processes and validate interval duration.",
    "unusual_application_port": "Verify application classification and approved destination-port policy.",
}


@dataclass(frozen=True)
class HuntConfig:
    lookback_hours: int = 168
    max_records: int = 10_000
    max_findings: int = 256
    min_history: int = 20
    min_gaps: int = 20
    beacon_cv: float = 0.05
    history_breaks: int = 3
    history_break_ratio: float = 10
    periodicity_relative_change: float = 0.2
    robust_z: float = 3.5
    outbound_share: float = 0.95
    min_tx_bytes: int = 1_000_000
    min_tx_rate: float = 10_000
    rolling_min_samples: int = 5
    correlation_seconds: int = 600
    dns_entropy: float = 3.5
    dns_label_length: int = 30
    dns_unique_labels: int = 20
    dga_domains: int = 20
    nxdomain_share: float = 0.5
    destination_ips: int = 20
    destination_ports: int = 10
    tunnel_seconds: int = 1800
    tunnel_imbalance: float = 0.95

    def __post_init__(self):
        for key, value in asdict(self).items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"Invalid hunt threshold: {key}")
        if (self.max_records > 10_000 or self.max_findings > 512 or self.lookback_hours > 720 or self.min_history < 2
                or self.min_gaps < 2 or self.rolling_min_samples < 2
                or max(self.outbound_share, self.nxdomain_share, self.tunnel_imbalance) > 1):
            raise ValueError("Invalid hunt bounds")

    @classmethod
    def from_environment(cls):
        defaults = cls()
        return cls(**{key: type(value)(os.environ.get("ETA_HUNT_" + key.upper(), value))
                      for key, value in asdict(defaults).items()})


def entropy(text):
    counts = Counter(text.casefold())
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values()) if text else None


def robust(value, samples, minimum):
    result = {"value": value, "sample_count": len(samples), "median": None, "mad": None, "robust_z": None}
    if value is None or len(samples) < minimum:
        return result, "insufficient_history_or_missing_feature"
    median = statistics.median(samples)
    mad = statistics.median(abs(x - median) for x in samples)
    result.update(median=median, mad=mad)
    if mad == 0:
        return result, "zero_mad"
    result["robust_z"] = 0.6744897501960817 * (value - median) / mad
    return result, None


def periodic(flows, minimum, breaks=0, ratio=10):
    """Timing of distinct starts. `breaks` allows that many long pauses to be left out.

    A pause is a gap at least `ratio` times the median, such as an outage. With
    more pauses than allowed none are left out: stop-and-go traffic is not regular.
    """
    starts = sorted({f.record.started_at for f in flows})
    gaps = [(b - a).total_seconds() for a, b in zip(starts, starts[1:])]
    pauses = [g for g in gaps if g >= ratio * statistics.median(gaps)] if breaks and gaps else []
    used = 0 < len(pauses) <= breaks
    if used:
        gaps = [g for g in gaps if g not in pauses]
    mean = statistics.mean(gaps) if gaps else None
    cv = statistics.pstdev(gaps) / mean if mean and len(gaps) >= minimum else None
    return {"distinct_starts": len(starts), "gap_count": len(gaps),
            "mean_gap_seconds": mean, "gap_cv": cv,
            "pauses_left_out": len(pauses) if used else 0,
            "longest_pause_seconds": max(pauses) if used else None}


def service(flow):
    r = flow.record
    return (r.src_ip, str(ipaddress.ip_address(r.dst_ip)), r.dst_port, r.protocol, r.application)


def result(name, scope, current, history, start, end, thresholds, observed=None,
           flag=False, reason=None, gate=None, integrity=None):
    """Build one finding.

    `gate` withholds a verdict because the source is not trusted; `integrity`
    and `reason` mean the measurement itself cannot be relied on.
    """
    limitations = ["Observation mode: does not change severity or authorize containment.",
                   "Activity span does not prove complete telemetry coverage.",
                   "AMX counter delta semantics and clock accuracy require independent verification."]
    if reason:
        limitations.append(reason)
    if gate:
        limitations.append(gate)
    if integrity and integrity != gate:
        limitations.append(integrity)
    unavailable = gate or integrity or reason
    return {"detector": name, "scope": scope, "mode": "observation",
            "status": "NOT_EVALUATED" if unavailable else "SUSPICIOUS_INDICATOR" if flag else "NO_INDICATOR",
            "reason": unavailable or "evaluated", "observed": observed,
            # Arithmetic only: a gated finding stays NOT_EVALUATED even when true.
            "threshold_exceeded": None if reason or integrity or observed is None else bool(flag),
            "measurement_reason": integrity or reason,
            "historical_baseline": {"window_start": start.isoformat(), "window_end": end.isoformat(),
                                    "session_count": len(history)},
            "threshold": thresholds, "model_version": "eta-hunt-v1",
            "evidence_confidence": {"kind": "coverage_not_probability", "verified_live_provenance": False,
                                    "current_sessions": len(current), "historical_sessions": len(history)},
            "limitations": limitations, "supporting_evidence_ids": {
                "current": sorted(f.evidence_id for f in current),
                "historical": sorted(f.evidence_id for f in history)},
            "possible_benign_explanations": BENIGN[name],
            "investigation_steps": ["Verify exporter/session provenance, clocks and counter units.",
                                    INVESTIGATE[name],
                                    "Correlate evidence IDs with endpoint processes and destination ownership.",
                                    "Review change records and the listed benign explanations before response."]}


def evaluate(current, history, start, end, config=None, *, gate=None, history_start=None):
    """Evaluate already normalized session flows; direct callers must supply a gate.

    Synthetic demo fixtures can evaluate. Live inputs always remain unavailable,
    including caller-marked trusted AMX records. No payloads are decrypted.
    """
    from eta_engine import _session_flows
    c = config or HuntConfig()
    history_start = history_start or start - timedelta(hours=c.lookback_hours)
    if (start.tzinfo is None or end.tzinfo is None or history_start.tzinfo is None
            or start.utcoffset() is None or end.utcoffset() is None or end <= start or history_start >= start):
        return [result(n, {}, [], [], history_start, start, {}, reason="invalid_observation_window") for n in DETECTORS]
    if not current:
        return [result(n, {}, [], [], history_start, start, {}, reason="missing_current_observations", gate=gate) for n in DETECTORS]
    if len(current) > c.max_records or len(history) > c.max_records:
        return [result(n, {}, [], [], history_start, start, {}, reason="raw_record_limit_exceeded") for n in DETECTORS]
    if any(f.source_kind == "live" for f in [*current, *history]):
        gate = gate or "collector_missing_replay_resistant_provenance"
    integrity = None
    # Reject conflicts before deduplication; never count duplicate records as sessions.
    seen = {}
    for f in [*current, *history]:
        if f.evidence_id in seen and seen[f.evidence_id] != f:
            integrity = integrity or "conflicting_duplicate_evidence"
        seen[f.evidence_id] = f
    current = list({f.evidence_id: f for f in current}.values())
    ids = {f.evidence_id for f in current}
    sessions = {(f.record.src_ip, f.amx_session_key, f.amx_generation) for f in current if f.amx_session_key}
    exporters = {f.exporter_id for f in current}
    kinds = {f.source_kind for f in current}
    history = [f for f in {f.evidence_id: f for f in history}.values()
               if f.source_kind in kinds and f.evidence_id not in ids and f.exporter_id not in exporters
               and (f.record.src_ip, f.amx_session_key, f.amx_generation) not in sessions
               and history_start <= f.record.started_at and f.record.ended_at < start
               and f.record.simulated_enrichment is None]
    if any(f.record.started_at < start or f.record.ended_at > end for f in current):
        integrity = integrity or "current_window_crossing_or_future_record"
    # DNS strings are per-record context, not additive encrypted sessions. Keep
    # distinct query observations after evidence deduplication rather than
    # collapsing all UDP updates to the latest query in a session.
    current_dns = [f for f in current if f.record.is_dns]
    historical_dns = [f for f in history if f.record.is_dns]
    current = _session_flows([f for f in current if not f.record.is_dns], preserve_invalid=True) + current_dns
    history = _session_flows([f for f in history if not f.record.is_dns], preserve_invalid=True) + historical_dns
    if any(f.session_error for f in [*current, *history]):
        integrity = integrity or "invalid_or_overlapping_session_intervals"
    # Reject the whole observation before building repeated evidence-reference
    # lists; never truncate history or silently publish a partial hunt result.
    encrypted_current = [f for f in current if f.record.eta_eligible and not f.record.is_dns]
    expected_findings = (2 * len(encrypted_current) + 4 * len({service(f) for f in encrypted_current})
                         + 4 * len({f.record.src_ip for f in current}))
    if expected_findings > c.max_findings:
        return [result(n, {}, [], [], history_start, start, {"max_findings": c.max_findings},
                       reason="finding_budget_exceeded", gate=gate, integrity=integrity) for n in DETECTORS]
    output = []
    groups = defaultdict(list)
    for f in current:
        if f.record.eta_eligible and not f.record.is_dns:
            groups[service(f)].append(f)
    for key, flows in sorted(groups.items(), key=lambda x: str(x[0])):
        prior = [f for f in history if service(f) == key and f.record.eta_eligible and not f.record.is_dns]
        scope = dict(zip(("source_ip", "destination_ip", "destination_port", "protocol", "application"), key))
        missing = "insufficient_service_history" if len(prior) < c.min_history else None
        encryption = "unverified_encryption" if any(not f.record.encrypted for f in flows) else None
        unreliable = integrity or encryption
        p = periodic(flows, c.min_gaps)
        hp = periodic(prior, c.min_gaps, c.history_breaks, c.history_break_ratio)
        change = (abs(p["mean_gap_seconds"] / hp["mean_gap_seconds"] - 1)
                  if p["mean_gap_seconds"] and hp["mean_gap_seconds"] else None)
        beacon_reason = missing or ("insufficient_distinct_start_gaps" if p["gap_cv"] is None or hp["gap_cv"] is None else None)
        beacon = (p["gap_cv"] is not None and p["gap_cv"] <= c.beacon_cv
                  and hp["gap_cv"] is not None and hp["gap_cv"] <= c.beacon_cv
                  and change is not None and change <= c.periodicity_relative_change)
        output.append(result("c2_beaconing", scope, flows, prior, history_start, start,
                             {"min_gaps": c.min_gaps, "max_cv": c.beacon_cv,
                              "max_history_pauses": c.history_breaks, "pause_ratio": c.history_break_ratio,
                              "historical_relative_change": c.periodicity_relative_change},
                             {**p, "historical_periodicity": hp, "relative_gap_change": change},
                             beacon, beacon_reason, gate, unreliable))
        transfer_flags, transfer_reasons = [], []
        for f in flows:
            r = f.record
            share = r.tx_bytes / (r.tx_bytes + r.rx_bytes) if r.tx_bytes + r.rx_bytes else None
            z, why = robust(r.tx_bytes, [h.record.tx_bytes for h in prior], c.min_history)
            flagged = (not why and share is not None and share >= c.outbound_share and r.tx_bytes >= c.min_tx_bytes
                       and r.tx_rate is not None and r.tx_rate >= c.min_tx_rate and z["robust_z"] >= c.robust_z)
            transfer_flags.append((f, bool(flagged)))
            transfer_reasons.append(why)
            output.append(result("data_exfiltration", scope, [f], prior, history_start, start,
                                 {"min_tx_bytes": c.min_tx_bytes, "min_rate": c.min_tx_rate,
                                  "outbound_share": c.outbound_share, "robust_z": c.robust_z},
                                 {"tx_bytes": r.tx_bytes, "outbound_share": share,
                                  "tx_rate": r.tx_rate, "tx_comparison": z}, bool(flagged),
                                 why or ("duration_unavailable" if r.duration is None else None), gate, unreliable))
        rolling = {}
        for minutes in (5, 60):
            width = timedelta(minutes=minutes)
            # Never prorate session counters across windows or invent empty windows.
            samples = defaultdict(list)
            for f in prior:
                bucket = int((f.record.started_at - history_start).total_seconds() // width.total_seconds())
                left = history_start + bucket * width
                if left + width <= start and f.record.ended_at <= left + width:
                    samples[bucket].append(f)
            selected = [f for f in flows if end - width <= f.record.started_at and f.record.ended_at <= end]
            value = sum(f.record.tx_bytes for f in selected) if selected and start <= end - width else None
            rolling[str(minutes)], _ = robust(value, [sum(f.record.tx_bytes for f in rs) for rs in samples.values()], c.rolling_min_samples)
            # An empty interval may be idle or uncaptured; report it, never score it as zero.
            rolling[str(minutes)].update(occupied_windows=len(samples),
                                         possible_windows=int((start - history_start) // width))
        rolling_reason = missing or ("rolling_windows_unavailable_or_zero_mad" if any(v["robust_z"] is None for v in rolling.values()) else None)
        output.append(result("low_slow_exfiltration", scope, flows, prior, history_start, start,
                             {"minutes": [5, 60], "robust_z": c.robust_z, "min_windows": c.rolling_min_samples},
                             rolling, bool(not rolling_reason and all(v["robust_z"] >= c.robust_z for v in rolling.values())),
                             rolling_reason, gate, unreliable))
        correlated = []
        for f, abnormal in transfer_flags:
            before = [other for other in flows if other.record.ended_at <= f.record.started_at
                      and 0 <= (f.record.started_at - other.record.started_at).total_seconds() <= c.correlation_seconds]
            pp = periodic(before, c.min_gaps)
            if abnormal and pp["gap_cv"] is not None and pp["gap_cv"] <= c.beacon_cv and beacon:
                correlated.append(f.evidence_id)
        output.append(result("multi_stage", scope, flows, prior, history_start, start,
                             {"max_followup_seconds": c.correlation_seconds}, {"transfer_evidence_ids": correlated},
                             bool(correlated), beacon_reason or ("transfer_comparison_unavailable"
                             if not any(flag for _, flag in transfer_flags) and "zero_mad" in transfer_reasons else None),
                             gate, unreliable))
        pairs = {(f.record.ja3_hash, f.record.ja3s_hash) for f in prior if f.record.ja3_hash and f.record.ja3s_hash}
        known_ja3 = {f.record.ja3_hash for f in prior if f.record.ja3_hash}
        known_ja3s = {f.record.ja3s_hash for f in prior if f.record.ja3s_hash}
        new_ja3 = sorted({f.record.ja3_hash for f in flows if f.record.ja3_hash and f.record.ja3_hash not in known_ja3})
        new_ja3s = sorted({f.record.ja3s_hash for f in flows if f.record.ja3s_hash and f.record.ja3s_hash not in known_ja3s})
        issuers = {f.record.tls_certificate_issuer for f in prior if f.record.tls_certificate_issuer}
        new_pairs = sorted({(f.record.ja3_hash, f.record.ja3s_hash) for f in flows
                            if f.record.ja3_hash and f.record.ja3s_hash and (f.record.ja3_hash, f.record.ja3s_hash) not in pairs})
        changed = sorted({f.record.tls_certificate_issuer for f in flows if f.record.tls_certificate_issuer
                          and f.record.tls_certificate_issuer not in issuers})
        comparable = bool(pairs and any(f.record.ja3_hash and f.record.ja3s_hash for f in flows)
                          or known_ja3 and any(f.record.ja3_hash for f in flows)
                          or known_ja3s and any(f.record.ja3s_hash for f in flows)
                          or issuers and any(f.record.tls_certificate_issuer for f in flows))
        output.append(result("tls_fingerprint", scope, flows, prior, history_start, start,
                             {"pair_novelty_or_issuer_change": True},
                             {"novel_pairs": new_pairs if pairs else None, "issuer_changes": changed if issuers else None,
                              "novel_ja3": new_ja3 if known_ja3 else None, "novel_ja3s": new_ja3s if known_ja3s else None,
                              "historical_pairs": sorted(pairs), "historical_issuers": sorted(issuers)},
                             bool(pairs and new_pairs or known_ja3 and new_ja3 or known_ja3s and new_ja3s or issuers and changed),
                             missing or (None if comparable else "missing_comparable_tls_metadata"), gate, unreliable))
        for f in flows:
            r = f.record
            imbalance = max(r.tx_bytes, r.rx_bytes) / (r.tx_bytes + r.rx_bytes) if r.tx_bytes + r.rx_bytes else None
            output.append(result("encrypted_tunnel", scope, [f], prior, history_start, start,
                                 {"min_duration_seconds": c.tunnel_seconds, "directional_share": c.tunnel_imbalance},
                                 {"duration_seconds": r.duration, "directional_share": imbalance},
                                 bool(r.duration is not None and r.duration >= c.tunnel_seconds and imbalance is not None and imbalance >= c.tunnel_imbalance),
                                 missing or ("duration_unavailable" if r.duration is None else None), gate, unreliable))
    try:
        suffixes = load_suffix_list()
    except SuffixListError:
        suffixes = None
    psl_version = suffixes.version if suffixes else None
    for host in sorted({f.record.src_ip for f in current}):
        flows = [f for f in current if f.record.src_ip == host and f.record.eta_eligible and not f.record.is_dns]
        prior = [f for f in history if f.record.src_ip == host and f.record.eta_eligible and not f.record.is_dns]
        unreliable = integrity or ("unverified_encryption" if any(not f.record.encrypted for f in flows) else None)
        missing = ("missing_encrypted_current_observations" if not flows else
               "insufficient_host_history" if len(prior) < c.min_history else None)
        scope = {"source_ip": host, "context": "encrypted"}
        ips = sorted({f.record.dst_ip for f in flows})
        ports = sorted({f.record.dst_port for f in flows})
        output.append(result("network_discovery", scope, flows, prior, history_start, start,
                             {"distinct_ips": c.destination_ips, "distinct_ports": c.destination_ports},
                             {"distinct_ip_count": len(ips), "distinct_port_count": len(ports),
                              "historical_distinct_ip_count": len({f.record.dst_ip for f in prior}),
                              "historical_distinct_port_count": len({f.record.dst_port for f in prior})},
                             len(ips) >= c.destination_ips or len(ports) >= c.destination_ports, missing, gate, unreliable))
        known = {(f.record.application, f.record.dst_port, f.record.protocol) for f in prior if f.record.application}
        novel = sorted({(f.record.application, f.record.dst_port, f.record.protocol) for f in flows
                        if f.record.application and (f.record.application, f.record.dst_port, f.record.protocol) not in known})
        output.append(result("unusual_application_port", scope, flows, prior, history_start, start,
                             {"novel_application_port_protocol": True}, {"novel_services": novel, "historical_services": sorted(known)},
                             bool(novel), missing or ("missing_application_metadata" if not known or any(not f.record.application for f in flows) else None), gate, unreliable))
        dns = [f for f in current if f.record.src_ip == host and f.record.is_dns]
        prior_dns = [f for f in history if f.record.src_ip == host and f.record.is_dns]
        dns_scope = {"source_ip": host, "context": "dns_only_not_encrypted_verdict"}
        labels, domains, unknown_suffix = [], set(), False
        for f in dns:
            query = f.record.dns_query_name
            if not query or suffixes is None:
                continue
            # A hosting suffix queried by itself (github.io) is still a registered domain.
            domain = suffixes.registrable_domain(query) or suffixes.registrable_domain(query, private=False)
            if domain is None:
                unknown_suffix = True
                continue
            domains.add(domain)
            labels.append(query.casefold().split(".")[0])
        codes = [str(f.record.dns_reply_code).upper() for f in dns if f.record.dns_reply_code is not None]
        nx = sum(code in {"3", "NXDOMAIN"} for code in codes) / len(codes) if codes else None
        max_entropy = max((entropy(label) for label in labels), default=None)
        max_length = max(map(len, labels), default=None)
        dns_reason = "insufficient_dns_history" if len(prior_dns) < c.min_history else None
        if suffixes is None:
            dns_reason = dns_reason or "public_suffix_list_unavailable"
        elif len(labels) != len(dns):
            dns_reason = dns_reason or "missing_query_or_unsupported_public_suffix"
        output.append(result("dns_tunneling", dns_scope, dns, prior_dns, history_start, start,
                             {"entropy": c.dns_entropy, "label_length": c.dns_label_length, "unique_labels": c.dns_unique_labels,
                              "public_suffix_list": psl_version},
                             {"max_label_entropy": max_entropy, "max_label_length": max_length, "unique_label_count": len(set(labels)),
                              "unique_labels_per_minute": len(set(labels)) / ((end - start).total_seconds() / 60) if end > start else None},
                             bool(max_entropy is not None and max_entropy >= c.dns_entropy and max_length >= c.dns_label_length and len(set(labels)) >= c.dns_unique_labels), dns_reason, gate, integrity))
        output.append(result("dga", dns_scope, dns, prior_dns, history_start, start,
                             {"entropy": c.dns_entropy, "distinct_registrable_domains": c.dga_domains, "nxdomain_share": c.nxdomain_share,
                              "public_suffix_list": psl_version},
                             {"max_label_entropy": max_entropy, "distinct_registrable_domains": len(domains), "nxdomain_share": nx},
                             bool(max_entropy is not None and max_entropy >= c.dns_entropy and len(domains) >= c.dga_domains and nx is not None and nx >= c.nxdomain_share),
                             dns_reason or ("missing_dns_reply_codes" if len(codes) != len(dns) else None)
                             or ("unsupported_public_suffix" if unknown_suffix else None), gate, integrity))
    return output


def observe(store, ip, kind, start, end, current, host_status, config=None):
    """Read bounded SQLite history; fail closed without persisting observations."""
    from eta_engine import AnalysisLimitError
    c = config or HuntConfig.from_environment()
    left = start - timedelta(hours=c.lookback_hours)
    gate = ("existing_python_" + host_status if host_status in {"NOT_EVALUATED", "ABSTAIN_INSUFFICIENT_DATA", "no_data"} else None)
    if kind == "live":
        gate = "collector_missing_replay_resistant_provenance"
    try:
        history = store.flows(ip, kind, left, start, include_context=True,
                              baseline_deadline=monotonic() + 5, trusted_only=kind == "live",
                              exclude_evidence_ids={f.evidence_id for f in current},
                              exclude_exporters={f.exporter_id for f in current})
        return evaluate(current, history, start, end, c, gate=gate, history_start=left)
    except AnalysisLimitError:
        return [result(n, {"source_ip": ip}, [], [], left, start, asdict(c),
                       reason="history_limit_or_deadline_exceeded", gate=gate) for n in DETECTORS]


MAX_PUBLISHED_EVIDENCE = 50


def summarize(observations):
    """Condense findings for display. Counts are findings, not hosts or attacks."""
    summary = []
    for name in DETECTORS:
        items = [item for item in observations if item["detector"] == name]
        matches = []
        for item in items:
            if item["threshold_exceeded"] is not True:
                continue
            evidence = item["supporting_evidence_ids"]
            matches.append({**item, "supporting_evidence_ids": {
                key: ids[:MAX_PUBLISHED_EVIDENCE] for key, ids in evidence.items()},
                "evidence_ids_truncated": any(len(ids) > MAX_PUBLISHED_EVIDENCE for ids in evidence.values())})
        summary.append({
            "detector": name, "findings": len(items),
            "status_counts": dict(sorted(Counter(item["status"] for item in items).items())),
            "reason_counts": dict(sorted(Counter(item["reason"] for item in items).items())),
            "unmeasured_reason_counts": dict(sorted(Counter(
                item["measurement_reason"] for item in items if item["measurement_reason"]).items())),
            "measured": sum(item["threshold_exceeded"] is not None for item in items),
            "threshold_exceeded": len(matches), "matches": matches,
        })
    return summary
