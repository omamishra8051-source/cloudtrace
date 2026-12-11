"""Seeded simulator: AWS-shaped events from five sources plus attack ground truth.

This produces the COMPLETE reference world. Evidence loss and tampering effects
are applied later by a separate injector so that evaluation is not circular.
"""

from __future__ import annotations

import argparse
import json
import random
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cloudtrace.schema import NormalizedEvent, Outcome, Source

ACCOUNT = "111122223333"
REGION = "us-east-1"
TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/main"
BUCKET = "corp-data-bucket"
ATTACKER_IP = "203.0.113.50"
OFFICE_IPS = ["198.51.100.10", "198.51.100.11", "198.51.100.12"]
USERS = ["alice", "bob", "carol"]
VICTIM = "bob"

CT_ACTIONS = [
    ("ec2.amazonaws.com", "DescribeInstances"),
    ("s3.amazonaws.com", "ListBuckets"),
    ("sts.amazonaws.com", "GetCallerIdentity"),
    ("cloudtrail.amazonaws.com", "DescribeTrails"),
    ("iam.amazonaws.com", "ListUsers"),
]
S3_KEYS = ["reports/q1.csv", "reports/q2.csv", "logs/app.log", "img/logo.png"]
SECRET_KEYS = [
    "secrets/customers.csv",
    "secrets/payroll.xlsx",
    "secrets/keys.pem",
    "secrets/contracts.zip",
]


def user_arn(name: str) -> str:
    return f"arn:aws:iam::{ACCOUNT}:user/{name}"


@dataclass
class AttackStep:
    step_id: int
    name: str
    technique: str
    time: str
    event_ids: list[str]


@dataclass
class GroundTruth:
    run_id: str
    seed: int
    window_start: str
    window_end: str
    logging_stopped_at: str | None
    steps: list[AttackStep]


class LogGenerator:
    def __init__(
        self,
        seed: int = 42,
        window_minutes: int = 120,
        background_events: int = 300,
    ) -> None:
        self.seed = seed
        self.rng = random.Random(seed)
        # Fixed start time (not "now") so runs are fully reproducible.
        self.window_start = datetime(2026, 10, 25, 9, 0, tzinfo=timezone.utc)
        self.window_minutes = window_minutes
        self.background_events = background_events
        self.events: list[NormalizedEvent] = []
        self._counters: dict[str, int] = {}

    # ---------- helpers ----------

    def _add(
        self,
        source: Source,
        when: datetime,
        action: str,
        actor: str | None,
        resource: str | None,
        ip: str | None,
        raw: dict,
        outcome: Outcome = Outcome.SUCCESS,
    ) -> str:
        n = self._counters.get(source.value, 0) + 1
        self._counters[source.value] = n
        event_id = f"{source.value}-{n:06d}"

        # CloudTrail delivers slowly (minutes); other sources are faster.
        if source == Source.CLOUDTRAIL:
            delay = timedelta(seconds=self.rng.randint(60, 300))
        else:
            delay = timedelta(seconds=self.rng.randint(5, 60))

        full_raw = {"eventTime": when.isoformat(), "awsRegion": REGION, **raw}
        self.events.append(
            NormalizedEvent(
                event_id=event_id,
                source=source,
                event_time=when,
                ingest_time=when + delay,
                actor=actor,
                action=action,
                resource=resource,
                source_ip=ip,
                region=REGION,
                outcome=outcome,
                raw=full_raw,
            )
        )
        return event_id

    def _rand_time(self) -> datetime:
        seconds = self.rng.randint(0, self.window_minutes * 60 - 1)
        return self.window_start + timedelta(seconds=seconds)

    # ---------- benign background ----------

    def _background(self) -> None:
        kinds = ["cloudtrail", "s3_access", "vpc_flow", "config"]
        weights = [50, 20, 25, 5]
        for _ in range(self.background_events):
            kind = self.rng.choices(kinds, weights=weights)[0]
            when = self._rand_time()

            if kind == "cloudtrail":
                user = self.rng.choice(USERS)
                ip = self.rng.choice(OFFICE_IPS)
                event_source, name = self.rng.choice(CT_ACTIONS)
                self._add(
                    Source.CLOUDTRAIL, when, name, user_arn(user), None, ip,
                    {
                        "eventSource": event_source,
                        "eventName": name,
                        "userIdentity": {"type": "IAMUser", "userName": user},
                        "sourceIPAddress": ip,
                    },
                )

            elif kind == "s3_access":
                user = self.rng.choice(USERS)
                ip = self.rng.choice(OFFICE_IPS)
                key = self.rng.choice(S3_KEYS)
                self._add(
                    Source.S3_ACCESS, when, "REST.GET.OBJECT", user_arn(user),
                    f"arn:aws:s3:::{BUCKET}/{key}", ip,
                    {
                        "bucket": BUCKET,
                        "key": key,
                        "operation": "REST.GET.OBJECT",
                        "remoteIp": ip,
                        "httpStatus": 200,
                        "bytesSent": self.rng.randint(1_000, 500_000),
                    },
                )

            elif kind == "vpc_flow":
                src = f"10.0.1.{self.rng.randint(2, 50)}"
                dst = f"10.0.2.{self.rng.randint(2, 50)}"
                self._add(
                    Source.VPC_FLOW, when, "ACCEPT", None, "eni-0a1b2c3d", src,
                    {
                        "srcaddr": src,
                        "dstaddr": dst,
                        "dstport": self.rng.choice([443, 80, 22]),
                        "protocol": 6,
                        "packets": self.rng.randint(5, 500),
                        "bytes": self.rng.randint(500, 200_000),
                        "action": "ACCEPT",
                    },
                )

            else:  # config
                instance = f"i-0abc{self.rng.randint(100, 999)}"
                self._add(
                    Source.CONFIG, when, "ConfigurationItemChange", None,
                    f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{instance}", None,
                    {
                        "configurationItemStatus": "OK",
                        "resourceType": "AWS::EC2::Instance",
                        "resourceId": instance,
                    },
                )

    # ---------- attack ----------

    def _attack(self) -> tuple[list[AttackStep], datetime]:
        t0 = self.window_start + timedelta(minutes=60 + self.rng.randint(-5, 5))
        victim = user_arn(VICTIM)
        steps: list[AttackStep] = []

        # Step 1: valid-account console login from an unfamiliar IP
        when = t0
        ids = [
            self._add(
                Source.CLOUDTRAIL, when, "ConsoleLogin", victim, None, ATTACKER_IP,
                {
                    "eventSource": "signin.amazonaws.com",
                    "eventName": "ConsoleLogin",
                    "userIdentity": {"type": "IAMUser", "userName": VICTIM},
                    "sourceIPAddress": ATTACKER_IP,
                    "responseElements": {"ConsoleLogin": "Success"},
                },
            )
        ]
        steps.append(AttackStep(1, "initial_access", "T1078", when.isoformat(), ids))

        # Step 2: privilege escalation (attach admin policy)
        when = t0 + timedelta(minutes=4)
        ids = [
            self._add(
                Source.CLOUDTRAIL, when, "AttachUserPolicy", victim, victim,
                ATTACKER_IP,
                {
                    "eventSource": "iam.amazonaws.com",
                    "eventName": "AttachUserPolicy",
                    "userIdentity": {"type": "IAMUser", "userName": VICTIM},
                    "sourceIPAddress": ATTACKER_IP,
                    "requestParameters": {
                        "userName": VICTIM,
                        "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    },
                },
            ),
            self._add(
                Source.CONFIG, when + timedelta(seconds=40),
                "ConfigurationItemChange", None, victim, None,
                {
                    "configurationItemStatus": "OK",
                    "resourceType": "AWS::IAM::User",
                    "resourceId": VICTIM,
                    "change": "AdministratorAccess attached",
                },
            ),
        ]
        steps.append(
            AttackStep(2, "privilege_escalation", "T1098", when.isoformat(), ids)
        )

        # Step 3: stop CloudTrail logging
        stop_time = t0 + timedelta(minutes=9)
        ids = [
            self._add(
                Source.CLOUDTRAIL, stop_time, "StopLogging", victim, TRAIL_ARN,
                ATTACKER_IP,
                {
                    "eventSource": "cloudtrail.amazonaws.com",
                    "eventName": "StopLogging",
                    "userIdentity": {"type": "IAMUser", "userName": VICTIM},
                    "sourceIPAddress": ATTACKER_IP,
                    "requestParameters": {"name": TRAIL_ARN},
                },
            ),
            self._add(
                Source.GUARDDUTY, stop_time + timedelta(minutes=3),
                "Stealth:IAMUser/CloudTrailLoggingDisabled", victim, TRAIL_ARN,
                ATTACKER_IP,
                {
                    "type": "Stealth:IAMUser/CloudTrailLoggingDisabled",
                    "severity": 5.0,
                    "title": "CloudTrail logging was disabled",
                },
            ),
            self._add(
                Source.CONFIG, stop_time + timedelta(seconds=50),
                "ConfigurationItemChange", None, TRAIL_ARN, None,
                {
                    "configurationItemStatus": "OK",
                    "resourceType": "AWS::CloudTrail::Trail",
                    "resourceId": "main",
                    "isLogging": False,
                },
            ),
        ]
        steps.append(
            AttackStep(3, "defense_evasion", "T1562.008", stop_time.isoformat(), ids)
        )

        # Step 4: exfiltration (visible in S3 access + VPC flow, NOT CloudTrail)
        start = t0 + timedelta(minutes=12)
        ids = []
        for i, key in enumerate(SECRET_KEYS):
            when = start + timedelta(minutes=2 * i)
            size = self.rng.randint(5_000_000, 50_000_000)
            ids.append(
                self._add(
                    Source.S3_ACCESS, when, "REST.GET.OBJECT", victim,
                    f"arn:aws:s3:::{BUCKET}/{key}", ATTACKER_IP,
                    {
                        "bucket": BUCKET,
                        "key": key,
                        "operation": "REST.GET.OBJECT",
                        "remoteIp": ATTACKER_IP,
                        "httpStatus": 200,
                        "bytesSent": size,
                    },
                )
            )
            ids.append(
                self._add(
                    Source.VPC_FLOW, when + timedelta(seconds=5), "ACCEPT", None,
                    "eni-0a1b2c3d", "10.0.1.10",
                    {
                        "srcaddr": "10.0.1.10",
                        "dstaddr": ATTACKER_IP,
                        "dstport": 443,
                        "protocol": 6,
                        "packets": size // 1400,
                        "bytes": size,
                        "action": "ACCEPT",
                    },
                )
            )
        steps.append(AttackStep(4, "exfiltration", "T1530", start.isoformat(), ids))

        # Step 5: delete the trail to cover tracks
        when = t0 + timedelta(minutes=25)
        ids = [
            self._add(
                Source.CLOUDTRAIL, when, "DeleteTrail", victim, TRAIL_ARN,
                ATTACKER_IP,
                {
                    "eventSource": "cloudtrail.amazonaws.com",
                    "eventName": "DeleteTrail",
                    "userIdentity": {"type": "IAMUser", "userName": VICTIM},
                    "sourceIPAddress": ATTACKER_IP,
                    "requestParameters": {"name": TRAIL_ARN},
                },
            ),
            self._add(
                Source.CONFIG, when + timedelta(seconds=45),
                "ConfigurationItemChange", None, TRAIL_ARN, None,
                {
                    "configurationItemStatus": "ResourceDeleted",
                    "resourceType": "AWS::CloudTrail::Trail",
                    "resourceId": "main",
                },
            ),
        ]
        steps.append(AttackStep(5, "cover_tracks", "T1562.008", when.isoformat(), ids))

        return steps, stop_time

    # ---------- public ----------

    def generate(self) -> tuple[list[NormalizedEvent], GroundTruth]:
        self._background()
        steps, stop_time = self._attack()
        self.events.sort(key=lambda e: (e.event_time, e.event_id))
        window_end = self.window_start + timedelta(minutes=self.window_minutes)
        truth = GroundTruth(
            run_id=f"seed{self.seed}",
            seed=self.seed,
            window_start=self.window_start.isoformat(),
            window_end=window_end.isoformat(),
            logging_stopped_at=stop_time.isoformat(),
            steps=steps,
        )
        return self.events, truth

    def generate_background(self) -> tuple[list[NormalizedEvent], GroundTruth]:
        """Generate benign background activity without the fixed attack."""
        self._background()
        self.events.sort(key=lambda e: (e.event_time, e.event_id))
        window_end = self.window_start + timedelta(minutes=self.window_minutes)
        truth = GroundTruth(
            run_id=f"seed{self.seed}-background",
            seed=self.seed,
            window_start=self.window_start.isoformat(),
            window_end=window_end.isoformat(),
            logging_stopped_at=None,
            steps=[],
        )
        return self.events, truth


def write_run(
    out_dir: Path, events: list[NormalizedEvent], truth: GroundTruth
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "events.jsonl", "w", encoding="utf-8") as f:
        for event in events:
            f.write(event.model_dump_json() + "\n")
    (out_dir / "ground_truth.json").write_text(
        json.dumps(asdict(truth), indent=2), encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a CloudTrace reference run")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", type=Path, default=Path("data/runs/run_001"))
    args = parser.parse_args()

    events, truth = LogGenerator(seed=args.seed).generate()
    write_run(args.out, events, truth)
    print(f"Wrote {len(events)} events and ground truth to {args.out}")


if __name__ == "__main__":
    main()
