import json
from datetime import datetime, timezone

from cloudtrace.collector import collect_directory


COLLECTED_AT = datetime(2026, 10, 25, 12, 0, tzinfo=timezone.utc)


def write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def test_collects_raw_records_with_provenance_and_manifest(tmp_path):
    input_dir = tmp_path / "input"
    output_dir = tmp_path / "run"
    input_dir.mkdir()
    write_jsonl(
        input_dir / "cloudtrail.jsonl",
        [
            {
                "eventTime": "2026-10-25T10:00:00+00:00",
                "eventID": "ct-1",
                "eventName": "ConsoleLogin",
                "awsRegion": "us-east-1",
                "sourceIPAddress": "203.0.113.50",
                "userIdentity": {"arn": "arn:aws:iam::111122223333:user/bob"},
            }
        ],
    )

    result = collect_directory(
        input_dir,
        output_dir,
        batch_id="batch-test",
        collected_at=COLLECTED_AT,
    )

    assert result.event_count == 1
    assert result.error_count == 0
    event = json.loads((output_dir / "events.jsonl").read_text().splitlines()[0])
    assert event["event_id"] == "ct-1"
    assert event["source"] == "cloudtrail"
    assert event["provenance"]["source_file"] == "cloudtrail.jsonl"
    assert event["provenance"]["line_number"] == 1
    assert event["provenance"]["batch_id"] == "batch-test"

    manifest = json.loads((output_dir / "collection_manifest.json").read_text())
    assert manifest["event_count"] == 1
    assert manifest["counts_by_source"] == {"cloudtrail": 1}


def test_records_malformed_and_duplicate_lines_without_stopping(tmp_path):
    input_dir = tmp_path / "input"
    output_dir = tmp_path / "run"
    input_dir.mkdir()
    row = {
        "eventTime": "2026-10-25T10:00:00+00:00",
        "eventID": "ct-1",
        "eventName": "ConsoleLogin",
    }
    path = input_dir / "cloudtrail.jsonl"
    path.write_text(json.dumps(row) + "\n" + json.dumps(row) + "\n{bad json\n", encoding="utf-8")

    result = collect_directory(input_dir, output_dir, collected_at=COLLECTED_AT)

    assert result.event_count == 1
    assert result.duplicate_count == 1
    assert result.error_count == 2
    error_kinds = [error.kind for error in result.errors]
    assert error_kinds == ["duplicate", "invalid_record"]


def test_output_is_deterministic_for_fixed_collection_time(tmp_path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    write_jsonl(
        input_dir / "s3_access.jsonl",
        [
            {"eventTime": "2026-10-25T10:02:00+00:00", "eventName": "GET", "eventID": "s3-2"},
            {"eventTime": "2026-10-25T10:01:00+00:00", "eventName": "GET", "eventID": "s3-1"},
        ],
    )
    first = tmp_path / "run1"
    second = tmp_path / "run2"
    collect_directory(input_dir, first, batch_id="same", collected_at=COLLECTED_AT)
    collect_directory(input_dir, second, batch_id="same", collected_at=COLLECTED_AT)

    assert (first / "events.jsonl").read_bytes() == (second / "events.jsonl").read_bytes()
    assert (first / "collection_manifest.json").read_bytes() == (
        second / "collection_manifest.json"
    ).read_bytes()


def test_collects_mixed_normalized_events_file_using_record_source(tmp_path):
    input_dir = tmp_path / "input"
    output_dir = tmp_path / "run"
    input_dir.mkdir()
    write_jsonl(
        input_dir / "events.jsonl",
        [
            {
                "event_id": "ct-1",
                "source": "cloudtrail",
                "event_time": "2026-10-25T10:00:00+00:00",
                "action": "ConsoleLogin",
                "raw": {"eventName": "ConsoleLogin"},
            },
            {
                "event_id": "s3-1",
                "source": "s3_access",
                "event_time": "2026-10-25T10:01:00+00:00",
                "action": "GET",
                "raw": {"operation": "GET"},
            },
        ],
    )

    result = collect_directory(
        input_dir,
        output_dir,
        batch_id="mixed-test",
        collected_at=COLLECTED_AT,
    )

    assert result.event_count == 2
    assert result.counts_by_source == {"cloudtrail": 1, "s3_access": 1}
    assert result.error_count == 0
