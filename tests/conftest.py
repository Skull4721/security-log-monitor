from __future__ import annotations

import itertools
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from slm.models import FAILURE, LOGON, SUCCESS, Event
from slm.ruleset import Rule, load_rules, parse_rule

BASE = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
_SEQ = itertools.count(1)


def make_event(
    minutes: float = 0,
    *,
    user: str | None = "alice",
    source_ip: str | None = "203.0.113.10",
    host: str = "bastion01",
    event_type: str = LOGON,
    outcome: str = FAILURE,
    source: str = "linux",
    at: datetime | None = None,
    **attrs: str,
) -> Event:
    ts = at if at is not None else BASE + timedelta(minutes=minutes)
    return Event(
        timestamp=ts,
        host=host,
        user=user,
        source_ip=source_ip,
        event_type=event_type,
        outcome=outcome,
        raw=f"test event {ts.isoformat()} {user} {outcome}",
        source=source,
        attrs=attrs or {"service": "ssh"},
        seq=next(_SEQ),
    )


def make_rule(detection: dict[str, Any], **overrides: Any) -> Rule:
    data: dict[str, Any] = {
        "id": "SLM-900",
        "title": "Test rule",
        "description": "A rule used in unit tests.",
        "severity": "high",
        "attack": [{"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"}],
        "detection": detection,
        "response": "Do the documented response steps.",
    }
    data.update(overrides)
    return parse_rule(data)


@pytest.fixture(scope="session")
def rules() -> list[Rule]:
    return load_rules()


@pytest.fixture
def success() -> str:
    return SUCCESS
