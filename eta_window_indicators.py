"""Window indicator core for isolated synthetic fixtures, never live verification."""
from __future__ import annotations

import ipaddress
import math
import statistics
from dataclasses import dataclass
from datetime import datetime

MAX_RECORDS = 10_000
NAMES = ("volume_spike", "rare_behavior", "new_internal_peers")


@dataclass(frozen=True)
class FixtureRecord:
    evidence_id: str
    session_id: str
    timestamp: datetime
    bytes_observed: int | None
    destination: str | None


@dataclass(frozen=True)
class FixtureWindow:
    start: datetime
    end: datetime
    scope: tuple[str, str, str, str]  # deployment scope, workload ID, protocol, application
    complete: bool
    records: tuple[FixtureRecord, ...]


@dataclass(frozen=True)
class WindowConfig:
    internal_cidrs: tuple[str, ...] = ()
    min_windows: int = 20
    max_windows: int = 720
    max_records: int = MAX_RECORDS
    volume_z_threshold: float = 3.5
    rare_score_threshold: float = -0.6
    forest_seed: int = 42
    forest_trees: int = 100
    new_peer_threshold: int = 1

    def __post_init__(self):
        if not (2 <= self.min_windows <= self.max_windows <= MAX_RECORDS and 1 <= self.max_records <= MAX_RECORDS):
            raise ValueError("Invalid baseline window limits")
        if (not math.isfinite(self.volume_z_threshold) or self.volume_z_threshold <= 0
                or not math.isfinite(self.rare_score_threshold)
                or not 1 <= self.forest_trees <= 500 or self.new_peer_threshold < 1):
            raise ValueError("Invalid detector configuration")


def unavailable_results(reason: str, *, start=None, end=None, count=0, config=None) -> dict:
    """Produce explicit unavailable results without making up observed values."""
    config = config or WindowConfig()
    thresholds = {
        "volume_spike": {"robust_z": config.volume_z_threshold, "metric": "flow_count"},
        "rare_behavior": {"score_samples_below": config.rare_score_threshold,
                          "seed": config.forest_seed, "trees": config.forest_trees},
        "new_internal_peers": {"minimum_new_peers": config.new_peer_threshold,
                               "internal_cidrs": list(config.internal_cidrs)},
    }
    return {name: {"status": "NOT_EVALUATED", "reason": reason,
                   "baseline_start": start, "baseline_end": end, "sample_count": count,
                   "observed": None, "threshold": thresholds[name],
                   "model_version": ("sklearn-isolation-forest" if name == "rare_behavior"
                                     else "median-mad-v1" if name == "volume_spike"
                                     else "internal-peer-set-v1"),
                   "supporting_records": {"baseline": [], "current": []}}
            for name in NAMES}


def evaluate_synthetic_windows(history: list[FixtureWindow], current: FixtureWindow,
                               as_of: datetime, config: WindowConfig | None = None) -> dict:
    """Evaluate synthetic fixtures in memory; caller assertions are not live proof.

    Windows are half-open and must form a continuous sequence of equal duration.
    """
    config = config or WindowConfig()
    all_times = [t for w in [*history, current] for t in (w.start, w.end)] + [as_of]
    if any(t.tzinfo is None or t.utcoffset() is None for t in all_times):
        return unavailable_results("timestamp_timezone_missing", count=len(history), config=config)
    baseline_start = min((w.start for w in history), default=None)
    baseline_end = max((w.end for w in history), default=None)
    results = unavailable_results("incomplete_history", start=baseline_start, end=baseline_end,
                                  count=len(history), config=config)

    def reject(reason):
        for result in results.values():
            result["reason"] = reason
        return results

    if len(history) > config.max_windows:
        return reject("window_limit_exceeded")
    if sum(len(w.records) for w in history) > config.max_records or len(current.records) > config.max_records:
        return reject("scoped_history_or_current_limit_exceeded")
    if len(history) < config.min_windows:
        return reject("insufficient_complete_windows")
    windows = sorted(history, key=lambda w: w.start) + [current]
    duration = current.end - current.start
    if duration.total_seconds() <= 0 or current.end > as_of:
        return reject("current_window_incomplete_or_future")
    if (len(current.scope) != 4 or any(not isinstance(x, str) or not x.strip() for x in current.scope)
            or any(w.scope != current.scope for w in windows)):
        return reject("scope_or_workload_identity_unavailable")
    if any(not w.complete or w.end - w.start != duration for w in windows):
        return reject("incomplete_or_mismatched_windows")
    if any(a.end != b.start for a, b in zip(windows, windows[1:])):
        return reject("noncontiguous_or_overlapping_history")

    seen = {}
    unique = []
    for window in windows:
        records = []
        for record in window.records:
            if (not record.evidence_id or not record.session_id or record.timestamp.tzinfo is None
                    or record.timestamp.utcoffset() is None
                    or not window.start <= record.timestamp < window.end):
                return reject("invalid_or_late_record")
            if record.evidence_id in seen:
                if seen[record.evidence_id] != (window.start, record):
                    return reject("conflicting_duplicate_record")
                continue
            seen[record.evidence_id] = (window.start, record)
            records.append(record)
        unique.append(records)
    if {r.session_id for rs in unique[:-1] for r in rs} & {r.session_id for r in unique[-1]}:
        return reject("current_session_in_baseline")
    for result in results.values():
        result["supporting_records"] = {
            "baseline": sorted(r.evidence_id for rs in unique[:-1] for r in rs),
            "current": sorted(r.evidence_id for r in unique[-1]),
        }

    def finish(name, flagged, observed, reason="evaluated"):
        results[name].update(status="SUSPICIOUS_INDICATOR" if flagged else "NO_INDICATOR",
                             reason=reason, observed=observed)

    counts = [len(rs) for rs in unique[:-1]]
    observed_count = len(unique[-1])
    median = statistics.median(counts)
    mad = statistics.median(abs(value - median) for value in counts)
    if mad == 0:
        results["volume_spike"].update(reason="zero_mad", observed={"flow_count": observed_count,
                                        "baseline_median": median, "baseline_mad": mad, "robust_z": None})
    else:
        z = 0.6744897501960817 * (observed_count - median) / mad
        finish("volume_spike", z >= config.volume_z_threshold,
               {"flow_count": observed_count, "baseline_median": median, "baseline_mad": mad, "robust_z": z})

    features = []
    for records in unique:
        if any(not isinstance(r.bytes_observed, int) or isinstance(r.bytes_observed, bool)
               or not 0 <= r.bytes_observed <= 2**64 - 1 or r.destination is None for r in records):
            break
        try:
            peers = {str(ipaddress.ip_address(r.destination)) for r in records}
        except ValueError:
            break
        features.append((len(records), sum(r.bytes_observed for r in records), len(peers)))
    if len(features) != len(windows):
        results["rare_behavior"]["reason"] = "missing_or_invalid_features"
    else:
        try:
            import sklearn
            from sklearn.ensemble import IsolationForest
        except ImportError:
            results["rare_behavior"]["reason"] = "scikit_learn_unavailable"
        else:
            model = IsolationForest(n_estimators=config.forest_trees, random_state=config.forest_seed,
                                    n_jobs=1, contamination="auto")
            model.fit(features[:-1])
            score = float(model.score_samples([features[-1]])[0])
            results["rare_behavior"]["model_version"] = f"sklearn-isolation-forest-{sklearn.__version__}"
            finish("rare_behavior", score < config.rare_score_threshold,
                   {"flow_count": features[-1][0], "bytes": features[-1][1],
                    "peer_count": features[-1][2], "score_samples": score})

    try:
        networks = [ipaddress.ip_network(cidr, strict=True) for cidr in config.internal_cidrs]
        if not networks:
            raise ValueError("missing CIDRs")
        peer_sets = [{ipaddress.ip_address(r.destination) for r in records} for records in unique]
    except (ValueError, TypeError):
        results["new_internal_peers"]["reason"] = "internal_cidrs_or_destinations_unavailable"
    else:
        known = set().union(*peer_sets[:-1])
        novel = sorted(str(peer) for peer in peer_sets[-1] - known if any(peer in net for net in networks))
        finish("new_internal_peers", len(novel) >= config.new_peer_threshold,
               {"new_internal_peers": novel, "new_peer_count": len(novel)},
               "investigation_signal_not_lateral_movement")
    return results