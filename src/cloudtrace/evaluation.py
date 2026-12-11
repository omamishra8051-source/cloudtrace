"""Small reproducible evaluation harness for CloudTrace scenario cases."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path

from cloudtrace.gap_analysis import (
    LIKELY_BENIGN,
    LIKELY_TAMPERING,
    UNEXPLAINED,
    analyze_gaps,
)
from cloudtrace.loss import drop_fraction
from cloudtrace.reconstruction import reconstruct
from cloudtrace.scenarios import ScenarioCase, build_scenarios


@dataclass
class EvaluationRow:
    scenario: str
    family: str
    seed: int
    malicious: bool
    loss_fraction: float
    loss_source: str | None
    original_events: int
    surviving_events: int
    findings: int
    likely_tampering_findings: int
    unexplained_findings: int
    recovered_steps: int
    true_steps: int
    step_recall: float | None
    false_inferences: int
    false_alarm: bool
    ordering_ok: bool


def _order_is_correct(recovered: list[str], truth: list[str]) -> bool:
    expected = [name for name in truth if name in recovered]
    actual = [name for name in recovered if name in truth]
    return actual == expected


def evaluate_case(
    case: ScenarioCase,
    *,
    seed: int,
    loss_fraction: float = 0.0,
    loss_source: str | None = None,
    loss_seed: int = 1,
) -> EvaluationRow:
    """Analyze one case without exposing ground truth to reconstruction."""
    events = case.events
    if loss_fraction:
        events, _ = drop_fraction(
            events,
            loss_fraction,
            seed=loss_seed,
            source=loss_source,
        )

    report = analyze_gaps(
        events,
        case.window_start,
        case.window_end,
        maintenance_windows=case.maintenance_windows,
    )
    reconstruction = reconstruct(events, report)

    truth_names = [step.name for step in case.truth.steps]
    recovered_names = [step.name for step in reconstruction.steps]
    true_set = set(truth_names)
    false_inferences = sum(name not in true_set for name in recovered_names)
    recovered_true = len(set(recovered_names) & true_set)
    step_recall = recovered_true / len(truth_names) if truth_names else None

    suspicious_findings = [
        finding
        for finding in report.findings
        if finding.classification in (LIKELY_TAMPERING, UNEXPLAINED)
    ]
    false_alarm = not case.label.malicious and (
        bool(suspicious_findings) or bool(reconstruction.steps)
    )

    return EvaluationRow(
        scenario=case.name,
        family=case.label.family,
        seed=seed,
        malicious=case.label.malicious,
        loss_fraction=loss_fraction,
        loss_source=loss_source,
        original_events=len(case.events),
        surviving_events=len(events),
        findings=len(report.findings),
        likely_tampering_findings=sum(
            finding.classification == LIKELY_TAMPERING for finding in report.findings
        ),
        unexplained_findings=sum(
            finding.classification == UNEXPLAINED for finding in report.findings
        ),
        recovered_steps=len(reconstruction.steps),
        true_steps=len(truth_names),
        step_recall=step_recall,
        false_inferences=false_inferences,
        false_alarm=false_alarm,
        ordering_ok=_order_is_correct(recovered_names, truth_names),
    )


def evaluate(
    *,
    seed: int = 42,
    loss_fraction: float = 0.0,
    loss_source: str | None = None,
    loss_seed: int = 1,
) -> list[EvaluationRow]:
    """Evaluate every scenario family for one seed and loss condition."""
    return [
        evaluate_case(
            case,
            seed=seed,
            loss_fraction=loss_fraction,
            loss_source=loss_source,
            loss_seed=loss_seed,
        )
        for case in build_scenarios(seed=seed)
    ]


def write_jsonl(rows: list[EvaluationRow], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(asdict(row), sort_keys=True) + "\n")


def _print_summary(rows: list[EvaluationRow]) -> None:
    attacks = [row for row in rows if row.malicious]
    benign = [row for row in rows if not row.malicious]
    recalls = [row.step_recall for row in attacks if row.step_recall is not None]
    mean_recall = sum(recalls) / len(recalls) if recalls else 0.0
    false_alarm_rate = (
        sum(row.false_alarm for row in benign) / len(benign) if benign else 0.0
    )
    print(f"Scenarios: {len(rows)} ({len(attacks)} malicious, {len(benign)} benign)")
    print(f"Mean attack step recall: {mean_recall:.1%}")
    print(f"Benign false-alarm rate: {false_alarm_rate:.1%}")
    for row in rows:
        recall = "n/a" if row.step_recall is None else f"{row.step_recall:.1%}"
        print(
            f"- {row.scenario}: recall={recall}, false_alarm={row.false_alarm}, "
            f"false_inferences={row.false_inferences}, findings={row.findings}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate CloudTrace scenarios")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--loss-fraction", type=float, default=0.0)
    parser.add_argument("--loss-source", default=None)
    parser.add_argument("--loss-seed", type=int, default=1)
    parser.add_argument("--out", type=Path, default=Path("data/evaluation/results.jsonl"))
    args = parser.parse_args()

    rows = evaluate(
        seed=args.seed,
        loss_fraction=args.loss_fraction,
        loss_source=args.loss_source,
        loss_seed=args.loss_seed,
    )
    write_jsonl(rows, args.out)
    _print_summary(rows)
    print(f"Wrote {len(rows)} rows to {args.out}")


if __name__ == "__main__":
    main()
