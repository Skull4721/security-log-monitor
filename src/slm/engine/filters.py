"""Compiled event filters.

A filter is a mapping of field path -> expected value or list of allowed values.
All conditions must hold (AND); a list means any of its values (OR). String
comparison is case-insensitive because Windows account and group names are. A
missing field never matches.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from slm.models import Event


def normalize(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).casefold()


class Filter:
    __slots__ = ("_conditions",)

    def __init__(self, spec: Mapping[str, Any] | None = None) -> None:
        conditions = []
        for path, expected in (spec or {}).items():
            options = (
                expected
                if isinstance(expected, Sequence) and not isinstance(expected, str)
                else [expected]
            )
            conditions.append((path, frozenset(normalize(o) for o in options)))
        self._conditions: tuple[tuple[str, frozenset[str]], ...] = tuple(conditions)

    def __bool__(self) -> bool:
        return bool(self._conditions)

    def matches(self, event: Event) -> bool:
        for path, allowed in self._conditions:
            actual = event.get(path)
            if actual is None or normalize(actual) not in allowed:
                return False
        return True


class FilterPair:
    """``filter`` must match and ``exclude`` (if any) must not."""

    __slots__ = ("exclude", "include")

    def __init__(
        self, include: Mapping[str, Any] | None, exclude: Mapping[str, Any] | None = None
    ) -> None:
        self.include = Filter(include)
        self.exclude = Filter(exclude)

    def matches(self, event: Event) -> bool:
        if not self.include.matches(event):
            return False
        return not (self.exclude and self.exclude.matches(event))
