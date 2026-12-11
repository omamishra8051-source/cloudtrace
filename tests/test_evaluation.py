import json

from cloudtrace.evaluation import evaluate, evaluate_case, write_jsonl
from cloudtrace.scenarios import build_scenarios


def test_evaluate_one_seed_returns_one_row_per_scenario():
    rows = evaluate(seed=42)

    assert len(rows) == 11
    assert sum(row.malicious for row in rows) == 5
    assert sum(not row.malicious for row in rows) == 6
    assert all(isinstance(row.ordering_ok, bool) for row in rows)
    original = next(row for row in rows if row.scenario == "attack_original")
    assert original.ordering_ok


def test_reference_attack_has_full_step_recall():
    case = next(case for case in build_scenarios(seed=42) if case.name == "attack_original")
    row = evaluate_case(case, seed=42)

    assert row.step_recall == 1.0
    assert row.false_inferences == 0
    assert not row.false_alarm


def test_jsonl_output_is_machine_readable(tmp_path):
    rows = evaluate(seed=42)
    output = tmp_path / "results.jsonl"
    write_jsonl(rows, output)

    parsed = [json.loads(line) for line in output.read_text().splitlines()]
    assert len(parsed) == 11
    assert parsed[0]["scenario"]
    assert "step_recall" in parsed[0]
