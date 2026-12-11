"""Normalized event model shared by every log source in CloudTrace."""

from __future__ import annotations
from pydantic import BaseModel, Field, field_validator, model_validator

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, field_validator, model_validator


class Source(str, Enum):
    CLOUDTRAIL = "cloudtrail"
    CONFIG = "config"
    VPC_FLOW = "vpc_flow"
    S3_ACCESS = "s3_access"
    GUARDDUTY = "guardduty"


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON bytes: same content always gives the same bytes."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class NormalizedEvent(BaseModel):
    event_id: str
    source: Source
    event_time: datetime
    ingest_time: Optional[datetime] = None
    actor: Optional[str] = None
    action: str
    resource: Optional[str] = None
    source_ip: Optional[str] = None
    region: Optional[str] = None
    outcome: Outcome = Outcome.UNKNOWN
    raw: dict[str, Any]
    raw_sha256: str = ""
    provenance: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_time", "ingest_time")
    @classmethod
    def _require_tz_and_use_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        if value is None:
            return value
        if value.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def _fill_raw_hash(self) -> "NormalizedEvent":
        if not self.raw_sha256:
            self.raw_sha256 = sha256_hex(canonical_json(self.raw))
        return self