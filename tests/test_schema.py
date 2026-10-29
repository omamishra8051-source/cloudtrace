from datetime import datetime, timedelta, timezone

import pytest

from cloudtrace.schema import NormalizedEvent, Source, canonical_json, sha256_hex


def make_event(**overrides):
    base = dict(
        event_id="evt-001",
        source=Source.CLOUDTRAIL,
        event_time=datetime(2026, 10, 25, 10, 0, tzinfo=timezone.utc),
        actor="arn:aws:iam::111122223333:user/alice",
        action="StopLogging",
        resource="arn:aws:cloudtrail:us-east-1:111122223333:trail/main",
        raw={"eventName": "StopLogging", "awsRegion": "us-east-1"},
    )
    base.update(overrides)
    return NormalizedEvent(**base)


def test_canonical_hash_ignores_key_order():
    a = {"x": 1, "y": {"b": 2, "a": 3}}
    b = {"y": {"a": 3, "b": 2}, "x": 1}
    assert sha256_hex(canonical_json(a)) == sha256_hex(canonical_json(b))


def test_raw_hash_is_filled_automatically():
    event = make_event()
    assert event.raw_sha256 == sha256_hex(canonical_json(event.raw))


def test_naive_timestamp_is_rejected():
    with pytest.raises(ValueError):
        make_event(event_time=datetime(2026, 10, 25, 10, 0))


def test_timestamp_is_converted_to_utc():
    ist = timezone(timedelta(hours=5, minutes=30))
    event = make_event(event_time=datetime(2026, 10, 25, 15, 30, tzinfo=ist))
    assert event.event_time == datetime(2026, 10, 25, 10, 0, tzinfo=timezone.utc)
    assert event.event_time.utcoffset() == timedelta(0)