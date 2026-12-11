from cloudtrace.generator import LogGenerator
from cloudtrace.pipeline import run_pipeline
from cloudtrace.report import render_report, write_report


def write_events(path, events):
    path.write_text("".join(event.model_dump_json() + "\n" for event in events), encoding="utf-8")


def test_report_contains_integrity_timeline_and_gap_sections(tmp_path):
    events, _ = LogGenerator(seed=42).generate()
    events_path = tmp_path / "events.jsonl"
    write_events(events_path, events)
    run_dir = tmp_path / "run"
    run_pipeline(events_path, run_dir, tmp_path / "keys")

    report = render_report(run_dir)
    assert "# CloudTrace incident report" in report
    assert "Evidence integrity:** VERIFIED" in report
    assert "## Timeline" in report
    assert "defense_evasion" in report
    assert "## Evidence gaps" in report
    assert "No evidence gaps were detected." in report

    output = write_report(run_dir)
    assert output == run_dir / "incident_report.md"
    assert output.read_text(encoding="utf-8") == report
