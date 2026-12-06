"""Shared parser result types."""

from __future__ import annotations

from dataclasses import dataclass, field

from slm.models import Event

MAX_MALFORMED_SAMPLES = 5


@dataclass(slots=True)
class ParseStats:
    """Counts for one input. Malformed lines are counted and skipped, never fatal.

    * ``malformed``: the line is not valid syslog / JSON or is missing required fields.
    * ``ignored``: the line is well formed but not security-relevant (e.g. cron,
      "Connection closed", service logons) or is a duplicate of another line.
    """

    name: str = ""
    lines: int = 0
    events: int = 0
    malformed: int = 0
    ignored: int = 0
    malformed_samples: list[int] = field(default_factory=list)

    def mark_malformed(self, line_no: int) -> None:
        self.malformed += 1
        if len(self.malformed_samples) < MAX_MALFORMED_SAMPLES:
            self.malformed_samples.append(line_no)


@dataclass(slots=True)
class ParseResult:
    events: list[Event]
    stats: ParseStats
