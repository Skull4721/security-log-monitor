"""Tiny CIDR-based GeoIP lookup backed by a CSV file.

The bundled fixture uses documentation-only address ranges with made-up
countries. To use real data, export a MaxMind/IP2Location country CSV into the
same ``cidr,country_code,country_name`` shape and pass it with ``--geoip``.
"""

from __future__ import annotations

import csv
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, replace
from importlib import resources
from pathlib import Path

from slm.models import Event

INTERNAL = ("LAN", "Internal network")
UNKNOWN = ("??", "Unknown")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class GeoIP:
    networks: tuple[tuple[Network, str, str], ...]

    @classmethod
    def from_rows(cls, rows: Iterable[Iterable[str]]) -> GeoIP:
        entries = []
        for row in rows:
            cells = [c.strip() for c in row]
            if not cells or not cells[0] or cells[0].startswith("#") or cells[0] == "cidr":
                continue
            if len(cells) < 3:
                raise ValueError(f"GeoIP row needs cidr,country_code,country_name: {row}")
            entries.append((ipaddress.ip_network(cells[0], strict=False), cells[1], cells[2]))
        # Most specific prefix first so overlapping ranges resolve correctly.
        entries.sort(key=lambda e: e[0].prefixlen, reverse=True)
        return cls(tuple(entries))

    @classmethod
    def from_csv(cls, path: Path) -> GeoIP:
        with path.open(newline="", encoding="utf-8") as handle:
            return cls.from_rows(csv.reader(handle))

    @classmethod
    def bundled(cls) -> GeoIP:
        text = resources.files("slm.data").joinpath("geoip_fixture.csv").read_text("utf-8")
        return cls.from_rows(csv.reader(text.splitlines()))

    def lookup(self, ip: str | None) -> tuple[str, str]:
        """Return (country_code, country_name). Private ranges map to LAN."""
        if not ip:
            return UNKNOWN
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return UNKNOWN
        # Check the table first: the documentation ranges used by the fixture
        # are flagged "private" by the ipaddress module.
        for network, code, name in self.networks:
            if addr.version == network.version and addr in network:
                return code, name
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return INTERNAL
        return UNKNOWN

    def enrich(self, event: Event, seq: int | None = None) -> Event:
        """Return a copy with country attributes (and ``seq`` if given)."""
        changes: dict[str, object] = {} if seq is None else {"seq": seq}
        if event.source_ip is not None:
            code, name = self.lookup(event.source_ip)
            changes["attrs"] = {**event.attrs, "country": code, "country_name": name}
        return replace(event, **changes) if changes else event
