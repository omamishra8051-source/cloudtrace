"""Compare two CloudTrace evaluation JSONL files."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Comparison:
    scenario: str
    baseline_recall: float | None
    comparison_recall: float | None
    recall_delta: float | None
    baseline_false_alarm: bool
    comparison_false_alarm: bool
    false_alarm_changed: bool
    baseline_false_inferences: int
    comparison_false_inferences: int
    false_inference_delta: int


def load_rows(path: Path) -> dict[str, dict]:
    with path.open(encoding="utf-8") as handle:
        return {row["scenario"]: row for row in map(json.loads, handle) if row}


def compare(baseline: Path, comparison: Path) -> list[Comparison]:
    base = load_rows(baseline)
    other = load_rows(comparison)
    if set(base) != set(other):
        missing = sorted(set(base) - set(other))
        extra = sorted(set(other) - set(base))
        raise ValueError(f"scenario sets differ; missing={missing}, extra={extra}")

    rows: list[Comparison] = []
    for scenario in sorted(base):
        left = base[scenario]
        right = other[scenario]
        left_recall = left["step_recall"]
        right_recall = right["step_recall"]
        delta = (
            right_recall - left_recall
            if left_recall is not None and right_recall is not None
            else None
        )
        rows.append(
            Comparison(
                scenario=scenario,
                baseline_recall=left_recall,
                comparison_recall=right_recall,
                recall_delta=delta,
                baseline_false_alarm=left["false_alarm"],
                comparison_false_alarm=right["false_alarm"],
                false_alarm_changed=left["false_alarm"] != right["false_alarm"],
                baseline_false_inferences=left["false_inferences"],
                comparison_false_inferences=right["false_inferences"],
                false_inference_delta=right["false_inferences"] - left["false_inferences"],
            )
        )
    return rows


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def print_summary(rows: list[Comparison]) -> None:
    recall_deltas = [row.recall_delta for row in rows if row.recall_delta is not None]
    benign = [row for row in rows if row.baseline_recall is None]
    baseline_fa = sum(row.baseline_false_alarm for row in benign) / len(benign) if benign else 0.0
    comparison_fa = sum(row.comparison_false_alarm for row in benign) / len(benign) if benign else 0.0
    mean_delta = _mean(recall_deltas)

    print(f"Scenarios compared: {len(rows)}")
    print(f"Mean attack recall delta: {'n/a' if mean_delta is None else f'{mean_delta:+.1%}'}")
    print(f"Benign false-alarm rate: {baseline_fa:.1%} -> {comparison_fa:.1%}")
    for row in rows:
        recall = "n/a" if row.recall_delta is None else f"{row.recall_delta:+.1%}"
        print(
            f"- {row.scenario}: recall_delta={recall}, "
            f"false_alarm_changed={row.false_alarm_changed}, "
            f"false_inference_delta={row.false_inference_delta}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare CloudTrace evaluation results")
    parser.add_argument("baseline", type=Path)
    parser.add_argument("comparison", type=Path)
    args = parser.parse_args()
    print_summary(compare(args.baseline, args.comparison))


if __name__ == "__main__":
    main()
