import json

import pytest

from cloudtrace.compare_evaluation import compare, print_summary
from cloudtrace.evaluation import evaluate, write_jsonl


def test_compare_reports_recall_and_false_alarm_changes(tmp_path, capsys):
    baseline = tmp_path / "baseline.jsonl"
    degraded = tmp_path / "degraded.jsonl"
    write_jsonl(evaluate(seed=42), baseline)
    write_jsonl(
        evaluate(seed=42, loss_fraction=0.25, loss_source="cloudtrail", loss_seed=1),
        degraded,
    )

    rows = compare(baseline, degraded)
    assert len(rows) == 11
    assert any(row.false_alarm_changed for row in rows)
    print_summary(rows)
    assert "Benign false-alarm rate:" in capsys.readouterr().out


def test_compare_rejects_different_scenario_sets(tmp_path):
    left = tmp_path / "left.jsonl"
    right = tmp_path / "right.jsonl"
    row = {"scenario": "one", "step_recall": None, "false_alarm": False, "false_inferences": 0}
    left.write_text(json.dumps(row) + "\n")
    right.write_text(json.dumps({**row, "scenario": "two"}) + "\n")

    with pytest.raises(ValueError, match="scenario sets differ"):
        compare(left, right)
