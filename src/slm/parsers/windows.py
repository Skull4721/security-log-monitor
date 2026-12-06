"""Parser for Windows Security events exported as JSON Lines.

The expected shape is what ``scripts/Export-SecurityEvents.ps1`` writes, one object
per line::

    {"TimeCreated": "2026-12-01T14:03:22.1234567Z", "EventId": 4625,
     "RecordId": 81231, "Computer": "SRV-FILE01.clinic.local",
     "Provider": "Microsoft-Windows-Security-Auditing",
     "Data": {"TargetUserName": "Administrator", "IpAddress": "10.20.1.77", ...}}

``Id``/``MachineName`` are accepted as aliases, and the legacy ``/Date(ms)/`` form
that Windows PowerShell 5.1's ConvertTo-Json produces for raw DateTime values is
handled too.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from slm.models import (
    ACCOUNT_CREATED,
    FAILURE,
    GROUP_MEMBER_ADDED,
    INFO,
    LOG_CLEARED,
    LOGON,
    SUCCESS,
    Event,
)
from slm.parsers.base import ParseResult, ParseStats
from slm.timeutil import to_utc

# Logon types worth analysing. 0 (system), 4 (batch), 5 (service) and 9
# (NewCredentials/runas /netonly) are machine noise for this tool's purposes.
INTERESTING_LOGON_TYPES = frozenset({"2", "3", "7", "8", "10", "11"})
SYSTEM_ACCOUNTS = frozenset(
    {"system", "local service", "network service", "anonymous logon", "-", ""}
)
SYSTEM_ACCOUNT_PREFIXES = ("dwm-", "umfd-", "font driver host")
LOGON_TYPE_NAMES = {
    "2": "Interactive",
    "3": "Network",
    "7": "Unlock",
    "8": "NetworkCleartext",
    "10": "RemoteInteractive (RDP)",
    "11": "CachedInteractive",
}
PRIVILEGED_GROUP_EVENT_IDS = {
    4728: "global",
    4732: "local",
    4756: "universal",
}
_LEGACY_DATE_RE = re.compile(r"^/Date\((?P<ms>-?\d+)(?:[+-]\d{4})?\)/$")


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError("missing TimeCreated")
    legacy = _LEGACY_DATE_RE.match(value)
    if legacy:
        return datetime.fromtimestamp(int(legacy.group("ms")) / 1000, tz=UTC)
    return to_utc(datetime.fromisoformat(value))


def _clean(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if text in {"", "-"}:
        return None
    return text


def _clean_ip(value: Any) -> str | None:
    ip = _clean(value)
    if ip is None:
        return None
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    return ip


def _is_system_account(user: str | None) -> bool:
    if user is None:
        return True
    lowered = user.lower()
    return (
        lowered in SYSTEM_ACCOUNTS
        or lowered.endswith("$")
        or lowered.startswith(SYSTEM_ACCOUNT_PREFIXES)
    )


def _logon(event_id: int, data: Mapping[str, Any], common: dict[str, Any]) -> Event | None:
    logon_type = str(data.get("LogonType", "")).strip()
    user = _clean(data.get("TargetUserName"))
    if logon_type not in INTERESTING_LOGON_TYPES or _is_system_account(user):
        return None
    attrs = {
        "event_id": str(event_id),
        "logon_type": logon_type,
        "logon_type_name": LOGON_TYPE_NAMES.get(logon_type, logon_type),
    }
    domain = _clean(data.get("TargetDomainName"))
    if domain:
        attrs["domain"] = domain
    workstation = _clean(data.get("WorkstationName"))
    if workstation:
        attrs["workstation"] = workstation
    if event_id == 4625:
        for key in ("Status", "SubStatus", "FailureReason"):
            value = _clean(data.get(key))
            if value:
                attrs[key.lower()] = value
    return Event(
        # Kept unqualified (no DOMAIN\\) so Linux and Windows usernames line up.
        user=user,
        source_ip=_clean_ip(data.get("IpAddress")),
        event_type=LOGON,
        outcome=SUCCESS if event_id == 4624 else FAILURE,
        attrs=attrs,
        **common,
    )


def _account_created(event_id: int, data: Mapping[str, Any], common: dict[str, Any]) -> Event:
    target = _clean(data.get("TargetUserName"))
    if target is None:
        raise ValueError("4720 without TargetUserName")
    attrs = {"event_id": str(event_id), "target_user": target}
    sid = _clean(data.get("TargetSid"))
    if sid:
        attrs["target_sid"] = sid
    return Event(
        user=_clean(data.get("SubjectUserName")),
        source_ip=None,
        event_type=ACCOUNT_CREATED,
        outcome=SUCCESS,
        attrs=attrs,
        **common,
    )


def _group_member_added(event_id: int, data: Mapping[str, Any], common: dict[str, Any]) -> Event:
    group = _clean(data.get("TargetUserName"))
    if group is None:
        raise ValueError(f"{event_id} without group name")
    # Local group changes log MemberName as "-"; fall back to the SID.
    member = _clean(data.get("MemberName")) or _clean(data.get("MemberSid")) or "unknown"
    return Event(
        user=_clean(data.get("SubjectUserName")),
        source_ip=None,
        event_type=GROUP_MEMBER_ADDED,
        outcome=SUCCESS,
        attrs={
            "event_id": str(event_id),
            "group": group,
            "group_scope": PRIVILEGED_GROUP_EVENT_IDS[event_id],
            "target_user": member,
        },
        **common,
    )


def _log_cleared(event_id: int, data: Mapping[str, Any], common: dict[str, Any]) -> Event:
    return Event(
        user=_clean(data.get("SubjectUserName")),
        source_ip=None,
        event_type=LOG_CLEARED,
        outcome=INFO,
        attrs={"event_id": str(event_id), "log": "Security"},
        **common,
    )


_HANDLERS: dict[int, Callable[[int, Mapping[str, Any], dict[str, Any]], Event | None]] = {
    4624: _logon,
    4625: _logon,
    4720: _account_created,
    4728: _group_member_added,
    4732: _group_member_added,
    4756: _group_member_added,
    1102: _log_cleared,
}
SUPPORTED_EVENT_IDS = frozenset(_HANDLERS)


def parse_record(record: Mapping[str, Any], raw: str) -> Event | None:
    """Convert one exported record. Returns None for unsupported/noise events."""
    event_id_value = record.get("EventId", record.get("Id"))
    if isinstance(event_id_value, bool) or event_id_value is None:
        raise ValueError("missing EventId")
    event_id = int(event_id_value)
    host = _clean(record.get("Computer", record.get("MachineName")))
    if host is None:
        raise ValueError("missing Computer")
    timestamp = _parse_time(record.get("TimeCreated"))
    handler = _HANDLERS.get(event_id)
    if handler is None:
        return None
    data = record.get("Data") or {}
    if not isinstance(data, Mapping):
        raise ValueError("Data must be an object")
    common = {"timestamp": timestamp, "host": host, "raw": raw, "source": "windows"}
    return handler(event_id, data, common)


def parse_lines(lines: Iterable[str], name: str = "security.jsonl") -> ParseResult:
    """Parse JSON Lines; malformed lines are counted in the stats and skipped."""
    stats = ParseStats(name=name)
    events: list[Event] = []
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip().lstrip("﻿")
        if not line:
            continue
        stats.lines += 1
        try:
            record = json.loads(line)
            if not isinstance(record, dict):
                raise ValueError("not a JSON object")
            event = parse_record(record, line)
        except (ValueError, TypeError):
            # json.JSONDecodeError is a ValueError subclass.
            stats.mark_malformed(line_no)
            continue
        if event is None:
            stats.ignored += 1
            continue
        events.append(event)
    stats.events = len(events)
    return ParseResult(events=events, stats=stats)
