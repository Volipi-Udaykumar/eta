from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from eta_engine import MetadataBatch
from eta_service import HunterService, InvestigationRequest
from examples.send_demo import expanded_records, original_records


def test_original_demo_has_simulated_amx_details_without_identity():
    records = original_records(datetime.now(timezone.utc))
    batch = MetadataBatch(
        exporter_id="synthetic-hackathon-demo",
        source_kind="demo",
        counter_mode="delta",
        records=records,
    )

    assert len(batch.records) == 12
    assert all(record.ja3_hash and len(record.ja3_hash) == 32 for record in batch.records)
    assert all(record.ja3s_hash and len(record.ja3s_hash) == 32 for record in batch.records)
    assert all(record.tls_version == "TLS 1.3" for record in batch.records)
    assert all(record["simulated_enrichment"] == {"provenance": "synthetic_hackathon_fixture"} for record in records)
    assert all(record.simulated_enrichment is None for record in batch.records)


def test_expanded_scenarios_have_provenance_and_validate_as_demo_only():
    records = list(expanded_records(datetime.now(timezone.utc), 1))
    batch = MetadataBatch(
        exporter_id="synthetic-hackathon-demo",
        source_kind="demo",
        counter_mode="delta",
        records=records,
    )

    assert len(batch.records) == 115
    assert all(record.ja3_hash and record.ja3s_hash for record in batch.records)
    assert all(record["simulated_enrichment"] == {"provenance": "synthetic_hackathon_fixture"} for record in records)

    with pytest.raises(ValueError, match="Simulated enrichment cannot be ingested as live metadata"):
        MetadataBatch(
            exporter_id="synthetic-hackathon-demo",
            source_kind="live",
            counter_mode="delta",
            records=[records[0]],
        )


def test_demo_fixture_produces_deterministic_detection_without_llm():
    now = datetime.now(timezone.utc)
    batch = MetadataBatch(
        exporter_id="synthetic-hackathon-demo",
        source_kind="demo",
        counter_mode="delta",
        records=original_records(now),
    )

    with TemporaryDirectory(prefix="eta-send-demo-test-") as temporary:
        service = HunterService(str(Path(temporary) / "demo.sqlite3"))
        service.store.ingest(batch)
        analysis = service.context(InvestigationRequest(
            ip_address="10.0.5.50",
            source_kind="demo",
            as_of=now,
            use_llm=False,
        ))

    assert analysis.status == "suspicious"
    assert "Behavioral Deviation" in {signal.kind for signal in analysis.signals}
    assert all(flow.source_kind == "demo" for flow in analysis.evidence)
    assert any(
        fact.get("flags", {}).get("extreme_behavioral_deviation") is True
        and fact.get("flags", {}).get("ja3_anomaly") is True
        for fact in analysis.combined_facts
    )
