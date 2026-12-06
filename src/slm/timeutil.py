"""Small time helpers: durations like ``5m`` and timestamp parsing."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, tzinfo

_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


def parse_duration(value: str | int | timedelta) -> timedelta:
    """Parse ``30s``, ``5m``, ``1h``, ``3d`` or ``1w`` into a timedelta.

    Integers are treated as seconds. Zero and negative durations are rejected.
    """
    if isinstance(value, timedelta):
        result = value
    elif isinstance(value, bool):
        raise ValueError(f"invalid duration: {value!r}")
    elif isinstance(value, int):
        result = timedelta(seconds=value)
    elif isinstance(value, str):
        match = _DURATION_RE.match(value)
        if not match:
            raise ValueError(f"invalid duration {value!r}; use forms like 30s, 5m, 1h, 3d")
        result = timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})
    else:
        raise ValueError(f"invalid duration: {value!r}")
    if result <= timedelta(0):
        raise ValueError(f"duration must be positive: {value!r}")
    return result


def format_duration(delta: timedelta) -> str:
    seconds = int(delta.total_seconds())
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds % size == 0 and seconds >= size:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def to_utc(value: datetime, assume: tzinfo = UTC) -> datetime:
    """Return an aware UTC datetime; naive values are interpreted in ``assume``."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=assume)
    return value.astimezone(UTC)


def parse_since(value: str, now: datetime) -> datetime:
    """Parse a ``--since`` value: a duration back from ``now`` or an ISO timestamp."""
    try:
        return now - parse_duration(value)
    except ValueError:
        pass
    try:
        return to_utc(datetime.fromisoformat(value))
    except ValueError as exc:
        raise ValueError(
            f"invalid --since {value!r}; use a duration like 24h or an ISO date"
        ) from exc
