"""Core data types shared by parsers, the detection engine, storage and the UI.

Everything here is plain data with no I/O so it can be used from tests directly.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

# Normalized event types. Parsers map vendor-specific events onto these.
LOGON = "logon"
ACCOUNT_CREATED = "account_created"
GROUP_MEMBER_ADDED = "group_member_added"
LOG_CLEARED = "log_cleared"
SUDO = "sudo"

EVENT_TYPES = frozenset({LOGON, ACCOUNT_CREATED, GROUP_MEMBER_ADDED, LOG_CLEARED, SUDO})

SUCCESS = "success"
FAILURE = "failure"
INFO = "info"

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES, start=1)}

# Top-level fields a rule may reference. Anything else must be "attrs.<name>".
EVENT_FIELDS = frozenset(
    {"timestamp", "host", "user", "source_ip", "event_type", "outcome", "source"}
)


@dataclass(frozen=True, slots=True, eq=False)
class Event:
    """One normalized security event.

    ``timestamp`` is always timezone-aware UTC. ``user`` is the account the event is
    about from the attacker's point of view: the account logging on, or the actor
    who created an account / changed a group (the affected account is in
    ``attrs["target_user"]``).
    """

    timestamp: datetime
    host: str
    user: str | None
    source_ip: str | None
    event_type: str
    outcome: str
    raw: str
    source: str  # "linux" or "windows"
    attrs: Mapping[str, str] = field(default_factory=dict)
    # Position in the engine's input, assigned by Engine.run. Used to de-duplicate
    # evidence; Python object ids cannot be used because they are reused after GC.
    seq: int = 0

    def get(self, path: str) -> Any:
        """Read a field by rule path, e.g. ``user`` or ``attrs.country``."""
        if path.startswith("attrs."):
            return self.attrs.get(path[6:])
        return getattr(self, path, None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp.isoformat(),
            "host": self.host,
            "user": self.user,
            "source_ip": self.source_ip,
            "event_type": self.event_type,
            "outcome": self.outcome,
            "source": self.source,
            "attrs": dict(self.attrs),
            "raw": self.raw,
        }


@dataclass(frozen=True, slots=True)
class Technique:
    id: str
    name: str
    tactic: str

    @property
    def url(self) -> str:
        return attack_url(self.id)


def attack_url(technique_id: str) -> str:
    """Return the attack.mitre.org page for a technique or sub-technique ID."""
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


@dataclass(slots=True)
class Alert:
    """A detection, possibly merged from many repeated rule hits (see suppression)."""

    rule_id: str
    title: str
    severity: str
    techniques: list[Technique]
    response: str
    description: str
    group_key: dict[str, Any]
    first_seen: datetime
    last_seen: datetime
    evidence: list[Event]
    event_count: int
    hit_count: int = 1
    context: dict[str, Any] = field(default_factory=dict)
    fingerprint: str = ""

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "techniques": [
                {"id": t.id, "name": t.name, "tactic": t.tactic, "url": t.url}
                for t in self.techniques
            ],
            "response": self.response,
            "description": self.description,
            "group_key": self.group_key,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "event_count": self.event_count,
            "hit_count": self.hit_count,
            "context": self.context,
            "evidence": [e.to_dict() for e in self.evidence],
        }
