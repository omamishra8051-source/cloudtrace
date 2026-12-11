"""Render CloudTrace pipeline outputs as a Markdown incident report."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _fmt(value: Any) -> str:
    if value is None:
        return "—"
    return str(value)


def render_report(run_dir: Path) -> str:
    run_dir = Path(run_dir)
    pipeline = _load(run_dir / "pipeline_manifest.json")
    integrity = _load(run_dir / "integrity_report.json")
    gaps = _load(run_dir / "gap_report.json")
    reconstruction = _load(run_dir / "reconstruction.json")

    lines = [
        "# CloudTrace incident report",
        "",
        f"- **Events analyzed:** {pipeline['event_count']}",
        f"- **Evidence integrity:** {'VERIFIED' if integrity['ok'] else 'FAILED'}",
        f"- **Evidence head:** `{pipeline['evidence_head']}`",
        f"- **Gap findings:** {pipeline['gap_count']}",
        f"- **Reconstructed steps:** {pipeline['reconstructed_steps']}",
        f"- **Unresolved items:** {pipeline['unresolved_count']}",
        "",
        "## Suspected identity",
        "",
        f"- **Actor:** {_fmt(reconstruction.get('suspect_actor'))}",
        f"- **IP address:** {_fmt(reconstruction.get('suspect_ip'))}",
        "",
        "## Timeline",
        "",
        "| Time | Step | Technique | Status | Confidence | Evidence |",
        "|---|---|---|---|---:|---|",
    ]

    for step in reconstruction.get("steps", []):
        evidence = len(step.get("primary_event_ids", [])) + len(
            step.get("corroborating_event_ids", [])
        )
        lines.append(
            f"| {step['time_start']} | {step['name']} | {step['technique']} | "
            f"{step['category']} | {step['confidence']:.2f} | {evidence} event(s) |"
        )

    lines.extend(["", "## Evidence gaps", ""])
    if not gaps.get("findings"):
        lines.append("No evidence gaps were detected.")
    else:
        lines.extend([
            "| Source | Classification | Start | End | Duration (s) | Reasons |",
            "|---|---|---|---|---:|---|",
        ])
        for finding in gaps["findings"]:
            gap = finding["gap"]
            reasons = "; ".join(finding.get("reasons", []))
            lines.append(
                f"| {gap['source']} | {finding['classification']} | {gap['start']} | "
                f"{gap['end']} | {gap['duration_s']:.1f} | {reasons} |"
            )

    lines.extend(["", "## Unresolved intervals", ""])
    if not reconstruction.get("unresolved"):
        lines.append("No unresolved blind intervals were reported.")
    else:
        for item in reconstruction["unresolved"]:
            lines.append(
                f"- **{item['source']}** `{item['start']}` to `{item['end']}` "
                f"({item['classification']}): {item['note']}"
            )

    lines.extend(["", "## Integrity issues", ""])
    if integrity.get("ok"):
        lines.append("No integrity issues were detected.")
    else:
        for issue in integrity.get("issues", []):
            lines.append(f"- **{issue['kind']}:** {issue['detail']}")

    lines.extend([
        "",
        "## Interpretation",
        "",
        "Observed steps have surviving primary evidence. Inferred steps rely on "
        "corroborating sources or timing evidence. Unresolved intervals represent "
        "activity that cannot be confirmed or ruled out from the surviving evidence.",
        "",
    ])
    return "\n".join(lines)


def write_report(run_dir: Path, output: Path | None = None) -> Path:
    run_dir = Path(run_dir)
    output = output or run_dir / "incident_report.md"
    output.write_text(render_report(run_dir), encoding="utf-8")
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description="Render a CloudTrace Markdown report")
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args()
    output = write_report(args.run, args.out)
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()
