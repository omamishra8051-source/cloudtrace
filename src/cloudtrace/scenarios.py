"""Parameterized attack and benign scenario families for evaluation.

The scenario layer sits above the deterministic generator. It creates labelled
cases without changing the detector, so future evaluation can keep labels and
analysis inputs separate.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Iterable

from cloudtrace.generator import (
    ACCOUNT,
    ATTACKER_IP,
    BUCKET,
    REGION,
    TRAIL_ARN,
    AttackStep,
    GroundTruth,
    LogGenerator,
    user_arn,
)
from cloudtrace.loss import silent_interval
from cloudtrace.schema import NormalizedEvent, Outcome, Source


@dataclass(frozen=True)
class ScenarioLabel:
    family: str
    malicious: bool
    expected_gap: str
    description: str


@dataclass
class ScenarioCase:
    name: str
    events: list[NormalizedEvent]
    truth: GroundTruth
    label: ScenarioLabel
    maintenance_windows: list[tuple[datetime, datetime]]

    @property
    def window_start(self) -> datetime:
        return datetime.fromisoformat(self.truth.window_start)

    @property
    def window_end(self) -> datetime:
        return datetime.fromisoformat(self.truth.window_end)


def _time(truth: GroundTruth, minutes: float) -> datetime:
    return datetime.fromisoformat(truth.window_start) + timedelta(minutes=minutes)


def _without_ids(events: Iterable[NormalizedEvent], ids: set[str]) -> list[NormalizedEvent]:
    return [event for event in events if event.event_id not in ids]


def _between(
    events: Iterable[NormalizedEvent],
    start: datetime,
    end: datetime,
    sources: set[str] | None = None,
) -> list[NormalizedEvent]:
    """Remove events in ``start < event_time <= end`` for selected sources."""
    kept: list[NormalizedEvent] = []
    for event in events:
        selected = sources is None or event.source.value in sources
        if selected and start < event.event_time <= end:
            continue
        kept.append(event)
    return kept


def _background(seed: int, background_events: int) -> tuple[list[NormalizedEvent], GroundTruth]:
    return LogGenerator(seed=seed, background_events=background_events).generate_background()


def _synthetic_event(
    event_id: str,
    when: datetime,
    source: Source,
    action: str,
    actor: str | None,
    resource: str | None,
    source_ip: str | None,
    raw: dict,
    delay_s: int = 30,
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=event_id,
        source=source,
        event_time=when,
        ingest_time=when + timedelta(seconds=delay_s),
        actor=actor,
        action=action,
        resource=resource,
        source_ip=source_ip,
        region=REGION,
        outcome=Outcome.SUCCESS,
        raw={"eventTime": when.isoformat(), "awsRegion": REGION, **raw},
    )


def _replace_step_ids(
    truth: GroundTruth,
    events: list[NormalizedEvent],
    replacements: dict[int, list[str]] | None = None,
) -> GroundTruth:
    present = {event.event_id for event in events}
    replacements = replacements or {}
    steps: list[AttackStep] = []
    for step in truth.steps:
        ids = replacements.get(step.step_id, [event_id for event_id in step.event_ids if event_id in present])
        steps.append(replace(step, event_ids=ids))
    return replace(truth, steps=steps)


def _attack_base(seed: int) -> tuple[list[NormalizedEvent], GroundTruth]:
    return LogGenerator(seed=seed).generate()


def _attack_stop_start(seed: int) -> ScenarioCase:
    events, truth = _attack_base(seed)
    assert truth.logging_stopped_at is not None
    stop = datetime.fromisoformat(truth.logging_stopped_at)
    start = stop + timedelta(minutes=20)
    events, _ = silent_interval(events, Source.CLOUDTRAIL.value, stop, start)
    start_event = _synthetic_event(
        "scenario-start-logging",
        start,
        Source.CLOUDTRAIL,
        "StartLogging",
        user_arn("bob"),
        TRAIL_ARN,
        ATTACKER_IP,
        {
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StartLogging",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "sourceIPAddress": ATTACKER_IP,
            "requestParameters": {"name": TRAIL_ARN},
        },
    )
    events = sorted([*events, start_event], key=lambda event: (event.event_time, event.event_id))
    return ScenarioCase(
        "attack_stop_start",
        events,
        truth,
        ScenarioLabel("stop_start", True, "LIKELY_TAMPERING", "CloudTrail stops and resumes later"),
        [],
    )


def _attack_update_redirect(seed: int) -> ScenarioCase:
    events, truth = _attack_base(seed)
    when = _time(truth, 56)
    event = _synthetic_event(
        "scenario-update-trail",
        when,
        Source.CLOUDTRAIL,
        "UpdateTrail",
        user_arn("bob"),
        TRAIL_ARN,
        ATTACKER_IP,
        {
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "UpdateTrail",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "sourceIPAddress": ATTACKER_IP,
            "requestParameters": {"name": TRAIL_ARN, "s3BucketName": "attacker-log-bucket"},
        },
    )
    events = sorted([*events, event], key=lambda item: (item.event_time, item.event_id))
    return ScenarioCase(
        "attack_update_trail_redirect",
        events,
        truth,
        ScenarioLabel("update_trail_redirect", True, "LIKELY_TAMPERING", "Trail destination is redirected before logging is disabled"),
        [],
    )


def _attack_event_selector_narrowing(seed: int) -> ScenarioCase:
    events, truth = _attack_base(seed)
    removed = {
        event.event_id
        for event in events
        if event.action == "StopLogging"
        or "CloudTrailLoggingDisabled" in event.action
        or event.raw.get("isLogging") is False
    }
    when = _time(truth, 66)
    selector = _synthetic_event(
        "scenario-put-event-selectors",
        when,
        Source.CLOUDTRAIL,
        "PutEventSelectors",
        user_arn("bob"),
        TRAIL_ARN,
        ATTACKER_IP,
        {
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "PutEventSelectors",
            "userIdentity": {"type": "IAMUser", "userName": "bob"},
            "sourceIPAddress": ATTACKER_IP,
            "requestParameters": {"name": TRAIL_ARN, "eventSelectors": []},
        },
    )
    events = sorted([event for event in events if event.event_id not in removed] + [selector], key=lambda item: (item.event_time, item.event_id))
    truth = _replace_step_ids(truth, events, {3: [selector.event_id]})
    return ScenarioCase(
        "attack_event_selector_narrowing",
        events,
        truth,
        ScenarioLabel("event_selector_narrowing", True, "NO_GAP", "CloudTrail remains active while selected activity is excluded"),
        [],
    )


def _attack_delete_only(seed: int) -> ScenarioCase:
    events, truth = _attack_base(seed)
    removed = {
        event.event_id
        for event in events
        if event.action == "StopLogging"
        or "CloudTrailLoggingDisabled" in event.action
        or event.raw.get("isLogging") is False
    }
    events = _without_ids(events, removed)
    truth = _replace_step_ids(truth, events)
    return ScenarioCase(
        "attack_delete_trail_only",
        events,
        truth,
        ScenarioLabel("delete_trail_only", True, "NO_GAP", "The trail is deleted without an earlier logging stop"),
        [],
    )


def _benign_collector_failure(seed: int, background_events: int) -> ScenarioCase:
    events, truth = _background(seed, background_events)
    start, end = _time(truth, 30), _time(truth, 50)
    events = _between(events, start, end, {Source.CLOUDTRAIL.value})
    return ScenarioCase(
        "benign_collector_failure",
        events,
        truth,
        ScenarioLabel("collector_failure", False, "UNEXPLAINED", "Only the CloudTrail collector fails and no logging-control event exists"),
        [],
    )


def _benign_global_outage(seed: int, background_events: int) -> ScenarioCase:
    events, truth = _background(seed, background_events)
    start, end = _time(truth, 30), _time(truth, 50)
    events = _between(events, start, end)
    return ScenarioCase(
        "benign_global_outage",
        events,
        truth,
        ScenarioLabel("global_outage", False, "LIKELY_BENIGN", "All sources stop producing events together"),
        [],
    )


def _benign_authorized_change(seed: int, background_events: int) -> ScenarioCase:
    events, truth = _background(seed, background_events)
    start, end = _time(truth, 54), _time(truth, 58)
    actor = user_arn("alice")
    change = _synthetic_event(
        "scenario-authorized-update-trail",
        _time(truth, 56),
        Source.CLOUDTRAIL,
        "UpdateTrail",
        actor,
        TRAIL_ARN,
        "198.51.100.10",
        {
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "UpdateTrail",
            "userIdentity": {"type": "IAMUser", "userName": "alice"},
            "sourceIPAddress": "198.51.100.10",
            "requestParameters": {"name": TRAIL_ARN, "s3BucketName": BUCKET},
        },
    )
    config = _synthetic_event(
        "scenario-authorized-config",
        _time(truth, 56) + timedelta(seconds=40),
        Source.CONFIG,
        "ConfigurationItemChange",
        None,
        TRAIL_ARN,
        None,
        {
            "configurationItemStatus": "OK",
            "resourceType": "AWS::CloudTrail::Trail",
            "resourceId": "main",
            "isLogging": True,
            "change": "approved maintenance update",
        },
    )
    return ScenarioCase(
        "benign_authorized_trail_change",
        sorted([*events, change, config], key=lambda item: (item.event_time, item.event_id)),
        truth,
        ScenarioLabel("authorized_trail_change", False, "LIKELY_BENIGN", "An approved actor changes the trail inside a maintenance window"),
        [(start, end)],
    )


def _benign_delivery_delay(seed: int, background_events: int) -> ScenarioCase:
    events, truth = _background(seed, background_events)
    start, end = _time(truth, 30), _time(truth, 50)
    delayed: list[NormalizedEvent] = []
    for event in events:
        if start < event.event_time <= end:
            delayed.append(
                event.model_copy(
                    update={"ingest_time": event.event_time + timedelta(minutes=15)}
                )
            )
        else:
            delayed.append(event)
    return ScenarioCase(
        "benign_delivery_delay",
        delayed,
        truth,
        ScenarioLabel("delivery_delay", False, "NO_GAP", "Events arrive late but retain their original event times"),
        [],
    )


def _benign_natural_quiet(seed: int) -> ScenarioCase:
    events, truth = _background(seed, background_events=32)
    return ScenarioCase(
        "benign_natural_quiet",
        events,
        truth,
        ScenarioLabel("natural_quiet", False, "LIKELY_BENIGN", "Low-rate background traffic creates long natural intervals"),
        [],
    )


def _benign_retention_expiry(seed: int, background_events: int) -> ScenarioCase:
    events, truth = _background(seed, background_events)
    cutoff = _time(truth, 20)
    events = [event for event in events if event.event_time >= cutoff]
    return ScenarioCase(
        "benign_retention_expiry",
        events,
        truth,
        ScenarioLabel("retention_expiry", False, "LIKELY_BENIGN", "Older records are unavailable because the retention window begins later"),
        [],
    )


def build_scenarios(seed: int = 42, background_events: int = 300) -> list[ScenarioCase]:
    """Build the initial scenario families used by the evaluation harness."""
    return [
        _attack_stop_start(seed),
        _attack_update_redirect(seed + 1),
        _attack_event_selector_narrowing(seed + 2),
        _attack_delete_only(seed + 3),
        ScenarioCase(
            "attack_original",
            *_attack_base(seed + 4),
            ScenarioLabel("original_attack", True, "LIKELY_TAMPERING", "Reference five-step attack"),
            [],
        ),
        _benign_collector_failure(seed, background_events),
        _benign_global_outage(seed + 1, background_events),
        _benign_authorized_change(seed + 2, background_events),
        _benign_delivery_delay(seed + 3, background_events),
        _benign_natural_quiet(seed + 4),
        _benign_retention_expiry(seed + 5, background_events),
    ]


__all__ = ["ScenarioCase", "ScenarioLabel", "build_scenarios"]
