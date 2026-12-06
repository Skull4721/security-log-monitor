"""Parser for Linux auth logs (/var/log/auth.log, /var/log/secure).

Supports both timestamp styles rsyslog writes:

* traditional: ``Dec  5 10:15:32 web01 sshd[812]: ...`` (no year, no time zone)
* high precision / ISO 8601: ``2026-12-05T10:15:32.123456+00:00 web01 sshd[812]: ...``

Recognized messages: sshd logon success/failure, sudo (including failures),
useradd account creation and usermod/gpasswd group changes. rsyslog's
``message repeated N times: [ ... ]`` lines are expanded back into N events.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta, tzinfo

from slm.models import (
    ACCOUNT_CREATED,
    FAILURE,
    GROUP_MEMBER_ADDED,
    LOGON,
    SUCCESS,
    SUDO,
    Event,
)
from slm.parsers.base import ParseResult, ParseStats
from slm.timeutil import to_utc

_PROG = r"(?P<prog>[A-Za-z0-9_.\-/()]+?)(?:\[(?P<pid>\d+)\])?:"
TRADITIONAL_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) " + _PROG + r" ?(?P<msg>.*)$"
)
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?) "
    r"(?P<host>\S+) " + _PROG + r" ?(?P<msg>.*)$"
)
_MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}

REPEATED_RE = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*?)\]$")
SSH_FAILED_RE = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S*) "
    r"from (?P<ip>\S+) port \d+"
)
SSH_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+) : (?P<problem>[^;]*?; )?\s*TTY=(?P<tty>[^;]*) ; PWD=(?P<pwd>[^;]*) ; "
    r"USER=(?P<target>[^ ;]+) ;(?: [^;]*;)*? COMMAND=(?P<cmd>.*)$"
)
USERADD_RE = re.compile(r"^new user: name=(?P<name>[^,\s]+), UID=(?P<uid>\d+)")
USERMOD_RE = re.compile(r"^add '(?P<user>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")
GPASSWD_RE = re.compile(r"^(?:user )?(?P<user>\S+) added by (?P<by>\S+) to group (?P<group>\S+)")

SSH_PROGRAMS = frozenset({"sshd", "sshd-session"})
SECURITY_PROGRAMS = SSH_PROGRAMS | {"sudo", "useradd", "usermod", "gpasswd"}


class _Malformed(Exception):
    pass


def _parse_header(
    line: str, reference: datetime, assume_tz: tzinfo
) -> tuple[datetime, str, str, str]:
    m = ISO_RE.match(line)
    if m:
        try:
            ts = to_utc(datetime.fromisoformat(m.group("ts")), assume_tz)
        except ValueError as exc:
            raise _Malformed from exc
        return ts, m.group("host"), m.group("prog"), m.group("msg")
    m = TRADITIONAL_RE.match(line)
    if not m:
        raise _Malformed
    month = _MONTHS.get(m.group("mon"))
    if month is None:
        raise _Malformed
    hh, mm, ss = (int(x) for x in m.group("time").split(":"))
    ts = None
    # Syslog has no year. Use the reference year unless that puts the line in the
    # future (a December line read in January belongs to the previous year).
    for year in (reference.year, reference.year - 1):
        try:
            candidate = to_utc(datetime(year, month, int(m.group("day")), hh, mm, ss), assume_tz)
        except ValueError:
            continue
        if candidate <= reference + timedelta(days=1):
            ts = candidate
            break
    if ts is None:
        raise _Malformed
    return ts, m.group("host"), m.group("prog"), m.group("msg")


def _clean_ip(value: str) -> str | None:
    value = value.strip()
    return value or None


def _message_events(ts: datetime, host: str, prog: str, msg: str, raw: str) -> list[Event] | None:
    """Return events for one message, or None when the message is not relevant."""
    base = {"timestamp": ts, "host": host, "raw": raw, "source": "linux"}
    prog = prog.rsplit("/", 1)[-1]

    if prog in SSH_PROGRAMS:
        m = SSH_FAILED_RE.match(msg)
        if m:
            attrs = {"method": m.group("method"), "service": "ssh"}
            if m.group("invalid"):
                attrs["invalid_user"] = "true"
            return [
                Event(
                    user=m.group("user") or None,
                    source_ip=_clean_ip(m.group("ip")),
                    event_type=LOGON,
                    outcome=FAILURE,
                    attrs=attrs,
                    **base,
                )
            ]
        m = SSH_ACCEPTED_RE.match(msg)
        if m:
            return [
                Event(
                    user=m.group("user"),
                    source_ip=_clean_ip(m.group("ip")),
                    event_type=LOGON,
                    outcome=SUCCESS,
                    attrs={"method": m.group("method"), "service": "ssh"},
                    **base,
                )
            ]
        return None

    if prog == "sudo":
        m = SUDO_RE.match(msg)
        if not m:
            return None
        problem = (m.group("problem") or "").strip(" ;")
        attrs = {"target_user": m.group("target"), "command": m.group("cmd").strip()}
        if problem:
            attrs["problem"] = problem
        return [
            Event(
                user=m.group("user"),
                source_ip=None,
                event_type=SUDO,
                outcome=FAILURE if problem else SUCCESS,
                attrs=attrs,
                **base,
            )
        ]

    if prog == "useradd":
        m = USERADD_RE.match(msg)
        if not m:
            return None
        return [
            Event(
                user=None,
                source_ip=None,
                event_type=ACCOUNT_CREATED,
                outcome=SUCCESS,
                attrs={"target_user": m.group("name"), "uid": m.group("uid")},
                **base,
            )
        ]

    if prog in {"usermod", "gpasswd"}:
        m = USERMOD_RE.match(msg)
        actor = None
        if not m:
            m = GPASSWD_RE.match(msg)
            if not m:
                return None
            actor = m.group("by")
        return [
            Event(
                user=actor,
                source_ip=None,
                event_type=GROUP_MEMBER_ADDED,
                outcome=SUCCESS,
                attrs={"target_user": m.group("user"), "group": m.group("group")},
                **base,
            )
        ]
    return None


def parse_line(line: str, reference: datetime, assume_tz: tzinfo = UTC) -> list[Event] | None:
    """Parse one auth.log line.

    Returns a list of events (more than one for "message repeated" lines), None if
    the line is valid but not security relevant, and raises ValueError if malformed.
    """
    try:
        ts, host, prog, msg = _parse_header(line, reference, assume_tz)
    except _Malformed as exc:
        raise ValueError("not a syslog line") from exc

    repeat = 1
    m = REPEATED_RE.match(msg)
    if m:
        repeat = min(int(m.group("n")), 10_000)
        msg = m.group("msg")
    events = _message_events(ts, host, prog, msg, line)
    if events is None:
        return None
    if repeat > 1:
        # One independent event per repetition; the engine numbers each one.
        events = [replace(e) for _ in range(repeat) for e in events]
    return events


def parse_lines(
    lines: Iterable[str],
    name: str = "auth.log",
    reference: datetime | None = None,
    assume_tz: tzinfo = UTC,
) -> ParseResult:
    """Parse auth.log lines; malformed lines are counted in the stats and skipped."""
    reference = reference or datetime.now(UTC)
    stats = ParseStats(name=name)
    events: list[Event] = []
    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        stats.lines += 1
        try:
            parsed = parse_line(line, reference, assume_tz)
        except ValueError:
            stats.mark_malformed(line_no)
            continue
        if parsed is None:
            stats.ignored += 1
            continue
        events.extend(parsed)
    stats.events = len(events)
    return ParseResult(events=events, stats=stats)


__all__ = ["parse_line", "parse_lines"]
