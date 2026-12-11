import json

from cloudtrace.generator import LogGenerator
from cloudtrace.pipeline import run_pipeline


def write_events(path, events):
    path.write_text("".join(event.model_dump_json() + "\n" for event in events), encoding="utf-8")


def test_pipeline_runs_all_local_stages(tmp_path):
    events, _ = LogGenerator(seed=42).generate()
    events_path = tmp_path / "events.jsonl"
    write_events(events_path, events)

    result = run_pipeline(
        events_path,
        tmp_path / "run",
        tmp_path / "keys",
    )

    assert result.event_count == 316
    assert result.integrity_ok
    assert result.gap_count == 0
    assert result.reconstructed_steps == 5
    assert result.unresolved_count == 0
    assert (tmp_path / "run" / "evidence_store" / "manifest.json").exists()
    manifest = json.loads((tmp_path / "run" / "pipeline_manifest.json").read_text())
    assert manifest["event_count"] == 316
    assert manifest["integrity_ok"] is True


def test_pipeline_reports_tampered_store(tmp_path):
    events, _ = LogGenerator(seed=42).generate()
    events_path = tmp_path / "events.jsonl"
    write_events(events_path, events)
    result = run_pipeline(events_path, tmp_path / "run", tmp_path / "keys")

    segment = next((tmp_path / "run" / "evidence_store" / "segments").rglob("*.jsonl"))
    segment.write_bytes(segment.read_bytes() + b"tampered\n")

    from cloudtrace.evidence_store import load_public_key, verify_store

    report = verify_store(tmp_path / "run" / "evidence_store", load_public_key(tmp_path / "keys"))
    assert not report.ok
    assert any(issue.kind == "SEGMENT_MODIFIED" for issue in report.issues)
    assert result.integrity_ok
