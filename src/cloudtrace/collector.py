"""Local-first collector for JSONL cloud-log fixtures."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cloudtrace.schema import NormalizedEvent, Outcome, Source, canonical_json, sha256_hex


@dataclass
class CollectionError:
    source_file: str
    line_number: int
    kind: str
    message: str
    raw: Any = None


@dataclass
class CollectionResult:
    batch_id: str
    collected_at: str
    event_count: int
    duplicate_count: int
    error_count: int
    counts_by_source: dict[str, int]
    events_path: str
    errors_path: str
    manifest_path: str
    errors: list[CollectionError] = field(default_factory=list)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_source(value: str) -> Source:
    try:
        return Source(value.lower())
    except ValueError as exc:
        raise ValueError(f"unsupported source: {value}") from exc


def _first(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = record.get(key)
        if value is not None:
            return value
    return None


def _actor(record: dict[str, Any]) -> str | None:
    value = _first(record, "actor")
    if value:
        return str(value)
    identity = record.get("userIdentity") or {}
    if isinstance(identity, dict):
        return _first(identity, "arn", "principalId", "userName")
    return None


def _raw_to_event(
    record: dict[str, Any],
    source: Source,
    source_file: str,
    line_number: int,
    batch_id: str,
    collected_at: datetime,
) -> NormalizedEvent:
    """Accept an existing normalized record or a small AWS-shaped record."""
    provenance = {
        "batch_id": batch_id,
        "source_file": source_file,
        "line_number": line_number,
        "collected_at": collected_at.isoformat(),
    }

    if {"event_id", "event_time", "action", "raw"} <= record.keys():
        event = NormalizedEvent.model_validate(record)
        if event.source != source:
            raise ValueError(
                f"normalized source {event.source.value!r} does not match "
                f"input source {source.value!r}"
            )
        return event.model_copy(update={"provenance": {**event.provenance, **provenance}})

    event_time = _first(record, "eventTime", "event_time")
    if event_time is None:
        raise ValueError("missing eventTime/event_time")
    action = _first(record, "eventName", "action", "type", "operation")
    if not action:
        raise ValueError("missing eventName/action/type/operation")

    raw_hash = sha256_hex(canonical_json(record))
    event_id = str(_first(record, "eventID", "eventId", "id") or f"{source.value}-{raw_hash[:16]}")
    resource = _first(record, "resource", "resourceArn", "resourceId")
    if resource is None:
        params = record.get("requestParameters") or {}
        if isinstance(params, dict):
            resource = _first(params, "name", "resourceArn", "resourceId")
    source_ip = _first(record, "sourceIPAddress", "source_ip", "remoteIp", "srcaddr")
    region = _first(record, "awsRegion", "region")
    ingest_time = _first(record, "ingestTime", "ingest_time") or collected_at

    return NormalizedEvent(
        event_id=event_id,
        source=source,
        event_time=event_time,
        ingest_time=ingest_time,
        actor=_actor(record),
        action=str(action),
        resource=str(resource) if resource is not None else None,
        source_ip=str(source_ip) if source_ip is not None else None,
        region=str(region) if region is not None else None,
        outcome=Outcome.SUCCESS,
        raw=record,
        provenance=provenance,
    )


def _source_for(path: Path, source_map: dict[str, str]) -> Source:
    value = source_map.get(path.name, source_map.get(path.stem, path.stem.lower()))
    return _as_source(value)


def collect_directory(
    input_dir: Path,
    out_dir: Path,
    *,
    source_map: dict[str, str] | None = None,
    batch_id: str = "batch-001",
    collected_at: datetime | None = None,
) -> CollectionResult:
    """Collect sorted ``*.jsonl`` files into a normalized run directory."""
    input_dir = Path(input_dir)
    out_dir = Path(out_dir)
    collected_at = collected_at or _utc_now()
    source_map = source_map or {}
    events: list[NormalizedEvent] = []
    errors: list[CollectionError] = []
    seen: set[tuple[str, str]] = set()
    counts = Counter()
    duplicate_count = 0

    for path in sorted(input_dir.glob("*.jsonl")):
        try:
            source_hint: Source | None = _source_for(path, source_map)
        except ValueError:
            # A normalized mixed-source file, such as the generator's
            # events.jsonl, carries its source on each record.
            source_hint = None

        with path.open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                record: Any = None
                try:
                    record = json.loads(line)
                    if not isinstance(record, dict):
                        raise ValueError("record must be a JSON object")
                    source = source_hint
                    if source is None:
                        record_source = record.get("source")
                        if record_source is None:
                            raise ValueError(
                                f"unsupported source filename {path.name!r}; "
                                "use --map FILE=SOURCE or include source in each record"
                            )
                        source = _as_source(str(record_source))
                    event = _raw_to_event(
                        record,
                        source,
                        path.name,
                        line_number,
                        batch_id,
                        collected_at,
                    )
                    key = (source.value, event.raw_sha256)
                    if key in seen:
                        duplicate_count += 1
                        errors.append(
                            CollectionError(
                                path.name,
                                line_number,
                                "duplicate",
                                f"duplicate raw record of {event.event_id}",
                                record,
                            )
                        )
                        continue
                    seen.add(key)
                    events.append(event)
                    counts[source.value] += 1
                except Exception as exc:  # noqa: BLE001 - errors become evidence metadata
                    errors.append(
                        CollectionError(
                            path.name,
                            line_number,
                            "invalid_record",
                            str(exc),
                            record if record is not None else line.rstrip("\n"),
                        )
                    )

    events.sort(key=lambda event: (event.event_time, event.event_id))
    out_dir.mkdir(parents=True, exist_ok=True)
    events_path = out_dir / "events.jsonl"
    with events_path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(event.model_dump_json() + "\n")

    errors_path = out_dir / "collection_errors.jsonl"
    with errors_path.open("w", encoding="utf-8") as handle:
        for error in errors:
            handle.write(json.dumps(asdict(error), sort_keys=True) + "\n")

    manifest = {
        "version": 1,
        "batch_id": batch_id,
        "collected_at": collected_at.isoformat(),
        "input_directory": str(input_dir),
        "input_files": sorted(path.name for path in input_dir.glob("*.jsonl")),
        "event_count": len(events),
        "duplicate_count": duplicate_count,
        "error_count": len(errors),
        "counts_by_source": dict(sorted(counts.items())),
        "events_path": events_path.name,
        "errors_path": errors_path.name,
    }
    manifest_path = out_dir / "collection_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")

    return CollectionResult(
        batch_id=batch_id,
        collected_at=collected_at.isoformat(),
        event_count=len(events),
        duplicate_count=duplicate_count,
        error_count=len(errors),
        counts_by_source=dict(sorted(counts.items())),
        events_path=str(events_path),
        errors_path=str(errors_path),
        manifest_path=str(manifest_path),
        errors=errors,
    )


def _parse_mapping(values: list[str]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            raise ValueError("--map values must use FILE=SOURCE")
        filename, source = value.split("=", 1)
        mapping[filename] = source
    return mapping


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect local CloudTrace JSONL fixtures")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--batch-id", default="batch-001")
    parser.add_argument("--collected-at", default=None)
    parser.add_argument("--map", action="append", default=[], metavar="FILE=SOURCE")
    args = parser.parse_args()

    collected_at = datetime.fromisoformat(args.collected_at) if args.collected_at else None
    result = collect_directory(
        args.input,
        args.out,
        source_map=_parse_mapping(args.map),
        batch_id=args.batch_id,
        collected_at=collected_at,
    )
    print(f"Collected {result.event_count} events")
    print(f"Duplicates skipped: {result.duplicate_count}")
    print(f"Errors recorded: {result.error_count}")
    print(f"Wrote {result.events_path}")
    print(f"Wrote {result.manifest_path}")


if __name__ == "__main__":
    main()
