"""Log ingestion: find files, detect their format and parse them into Events."""

from __future__ import annotations

import gzip
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, tzinfo
from pathlib import Path

from slm.models import Event
from slm.parsers import linux, windows
from slm.parsers.base import ParseResult, ParseStats

__all__ = [
    "IngestResult",
    "ParseResult",
    "ParseStats",
    "detect_format",
    "discover_files",
    "ingest",
    "parse_text",
]

LOG_SUFFIXES = (".log", ".jsonl", ".json", ".gz", ".txt")
LOG_NAME_PREFIXES = ("auth.log", "secure", "messages", "syslog")


@dataclass(slots=True)
class IngestResult:
    events: list[Event] = field(default_factory=list)
    files: list[ParseStats] = field(default_factory=list)

    @property
    def malformed(self) -> int:
        return sum(f.malformed for f in self.files)

    @property
    def ignored(self) -> int:
        return sum(f.ignored for f in self.files)


def detect_format(lines: Iterable[str]) -> str:
    """Return "windows" for JSON Lines input, otherwise "linux"."""
    for line in lines:
        stripped = line.strip().lstrip("﻿")
        if stripped:
            return "windows" if stripped.startswith("{") else "linux"
    return "linux"


def _is_log_file(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith("."):
        return False
    return name.endswith(LOG_SUFFIXES) or name.startswith(LOG_NAME_PREFIXES)


def discover_files(paths: Iterable[Path]) -> list[Path]:
    """Expand directories (recursively) into a sorted, de-duplicated file list."""
    found: dict[Path, None] = {}
    for path in paths:
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and _is_log_file(child):
                    found[child] = None
        elif path.is_file():
            found[path] = None
        else:
            raise FileNotFoundError(f"no such file or directory: {path}")
    return list(found)


def _read_lines(path: Path) -> Iterator[str]:
    opener = gzip.open if path.suffix == ".gz" else open
    # errors="replace": binary junk becomes a malformed line instead of a crash.
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        yield from handle


def parse_text(
    lines: list[str],
    name: str,
    reference: datetime | None = None,
    assume_tz: tzinfo = UTC,
) -> ParseResult:
    """Parse already-loaded lines, auto-detecting the format."""
    if detect_format(lines) == "windows":
        return windows.parse_lines(lines, name=name)
    return linux.parse_lines(lines, name=name, reference=reference, assume_tz=assume_tz)


def ingest(
    paths: Iterable[Path],
    reference: datetime | None = None,
    assume_tz: tzinfo = UTC,
    since: datetime | None = None,
) -> IngestResult:
    """Parse every log file under ``paths`` and return time-sorted events."""
    result = IngestResult()
    for path in discover_files(paths):
        lines = list(_read_lines(path))
        parsed = parse_text(lines, name=str(path), reference=reference, assume_tz=assume_tz)
        events = parsed.events
        if since is not None:
            events = [e for e in events if e.timestamp >= since]
            parsed.stats.events = len(events)
        result.events.extend(events)
        result.files.append(parsed.stats)
    result.events.sort(key=lambda e: e.timestamp)
    return result
