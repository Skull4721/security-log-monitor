"""SQLite persistence for alerts, their evidence, scan history and baselines."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from slm.models import SEVERITY_RANK, Alert, attack_url

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    severity_rank INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    hit_count INTEGER NOT NULL,
    group_key TEXT NOT NULL,
    context TEXT NOT NULL,
    description TEXT NOT NULL,
    response TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_first_seen ON alerts(first_seen);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);

CREATE TABLE IF NOT EXISTS alert_techniques (
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    technique_id TEXT NOT NULL,
    name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    PRIMARY KEY (alert_id, technique_id)
);

CREATE TABLE IF NOT EXISTS alert_events (
    alert_id INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT,
    source_ip TEXT,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    source TEXT NOT NULL,
    attrs TEXT NOT NULL,
    raw TEXT NOT NULL,
    PRIMARY KEY (alert_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_alert_events_ip ON alert_events(source_ip);

CREATE TABLE IF NOT EXISTS baselines (
    rule_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL,
    files INTEGER NOT NULL,
    events INTEGER NOT NULL,
    malformed INTEGER NOT NULL,
    ignored INTEGER NOT NULL,
    alerts_new INTEGER NOT NULL,
    alerts_updated INTEGER NOT NULL
);
"""

STATUSES = ("open", "acknowledged", "closed")


@dataclass(frozen=True)
class SaveResult:
    new: int
    updated: int


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class AlertStore:
    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(SCHEMA)

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._conn:
            yield self._conn

    # --- writes -----------------------------------------------------------------
    def save_alerts(self, alerts: list[Alert]) -> SaveResult:
        """Insert new alerts; re-scans of the same data update instead of duplicating."""
        new = updated = 0
        now = _now()
        with self._tx() as conn:
            for alert in alerts:
                row = conn.execute(
                    "SELECT id, event_count, hit_count, last_seen FROM alerts "
                    "WHERE fingerprint = ?",
                    (alert.fingerprint,),
                ).fetchone()
                if row is None:
                    alert_id = self._insert(conn, alert, now)
                    new += 1
                elif (
                    alert.event_count > row["event_count"]
                    or alert.last_seen.isoformat() > row["last_seen"]
                ):
                    alert_id = row["id"]
                    conn.execute(
                        "UPDATE alerts SET last_seen = ?, event_count = ?, hit_count = ?, "
                        "context = ?, updated_at = ? WHERE id = ?",
                        (
                            max(alert.last_seen.isoformat(), row["last_seen"]),
                            max(alert.event_count, row["event_count"]),
                            max(alert.hit_count, row["hit_count"]),
                            json.dumps(alert.context, default=str),
                            now,
                            alert_id,
                        ),
                    )
                    conn.execute("DELETE FROM alert_events WHERE alert_id = ?", (alert_id,))
                    self._insert_evidence(conn, alert_id, alert)
                    updated += 1
        return SaveResult(new=new, updated=updated)

    def _insert(self, conn: sqlite3.Connection, alert: Alert, now: str) -> int:
        cur = conn.execute(
            "INSERT INTO alerts (fingerprint, rule_id, title, severity, severity_rank, "
            "first_seen, last_seen, event_count, hit_count, group_key, context, description, "
            "response, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                alert.fingerprint,
                alert.rule_id,
                alert.title,
                alert.severity,
                SEVERITY_RANK[alert.severity],
                alert.first_seen.isoformat(),
                alert.last_seen.isoformat(),
                alert.event_count,
                alert.hit_count,
                json.dumps(alert.group_key, default=str),
                json.dumps(alert.context, default=str),
                alert.description,
                alert.response,
                now,
                now,
            ),
        )
        alert_id = int(cur.lastrowid or 0)
        conn.executemany(
            "INSERT INTO alert_techniques (alert_id, technique_id, name, tactic) VALUES (?,?,?,?)",
            [(alert_id, t.id, t.name, t.tactic) for t in alert.techniques],
        )
        self._insert_evidence(conn, alert_id, alert)
        return alert_id

    @staticmethod
    def _insert_evidence(conn: sqlite3.Connection, alert_id: int, alert: Alert) -> None:
        conn.executemany(
            "INSERT INTO alert_events (alert_id, seq, timestamp, host, user, source_ip, "
            "event_type, outcome, source, attrs, raw) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    alert_id,
                    seq,
                    e.timestamp.isoformat(),
                    e.host,
                    e.user,
                    e.source_ip,
                    e.event_type,
                    e.outcome,
                    e.source,
                    json.dumps(dict(e.attrs)),
                    e.raw,
                )
                for seq, e in enumerate(alert.evidence)
            ],
        )

    def set_status(self, alert_id: int, status: str) -> bool:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
                (status, _now(), alert_id),
            )
        return cur.rowcount > 0

    def record_scan(
        self, files: int, events: int, malformed: int, ignored: int, result: SaveResult
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO scans (started_at, files, events, malformed, ignored, alerts_new, "
                "alerts_updated) VALUES (?,?,?,?,?,?,?)",
                (_now(), files, events, malformed, ignored, result.new, result.updated),
            )

    def save_baselines(self, state: dict[str, dict[str, Any]]) -> None:
        with self._tx() as conn:
            conn.executemany(
                "INSERT INTO baselines (rule_id, state, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(rule_id) DO UPDATE SET state = excluded.state, "
                "updated_at = excluded.updated_at",
                [(rule_id, json.dumps(s), _now()) for rule_id, s in state.items()],
            )

    def load_baselines(self) -> dict[str, dict[str, Any]]:
        rows = self._conn.execute("SELECT rule_id, state FROM baselines").fetchall()
        return {row["rule_id"]: json.loads(row["state"]) for row in rows}

    def reset_baselines(self) -> None:
        with self._tx() as conn:
            conn.execute("DELETE FROM baselines")

    # --- reads ------------------------------------------------------------------
    @staticmethod
    def _alert_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["group_key"] = json.loads(data["group_key"])
        data["context"] = json.loads(data["context"])
        return data

    def _techniques_for(self, ids: list[int]) -> dict[int, list[dict[str, str]]]:
        if not ids:
            return {}
        marks = ",".join("?" for _ in ids)
        rows = self._conn.execute(
            f"SELECT alert_id, technique_id, name, tactic FROM alert_techniques "  # noqa: S608
            f"WHERE alert_id IN ({marks}) ORDER BY technique_id",
            ids,
        ).fetchall()
        result: dict[int, list[dict[str, str]]] = {}
        for row in rows:
            result.setdefault(row["alert_id"], []).append(
                {
                    "id": row["technique_id"],
                    "name": row["name"],
                    "tactic": row["tactic"],
                    "url": attack_url(row["technique_id"]),
                }
            )
        return result

    def list_alerts(
        self,
        severity: str | None = None,
        rule_id: str | None = None,
        status: str | None = None,
        technique: str | None = None,
        source_ip: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("a.severity = ?")
            params.append(severity)
        if rule_id:
            clauses.append("a.rule_id = ?")
            params.append(rule_id)
        if status:
            clauses.append("a.status = ?")
            params.append(status)
        if technique:
            clauses.append("a.id IN (SELECT alert_id FROM alert_techniques WHERE technique_id = ?)")
            params.append(technique)
        if source_ip:
            clauses.append("a.id IN (SELECT alert_id FROM alert_events WHERE source_ip = ?)")
            params.append(source_ip)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        # Only fixed clause strings are interpolated; values are bound parameters.
        sql = (
            f"SELECT a.* FROM alerts a {where} "  # noqa: S608
            "ORDER BY a.first_seen DESC, a.severity_rank DESC LIMIT ?"
        )
        rows = self._conn.execute(sql, [*params, limit]).fetchall()
        alerts = [self._alert_row(r) for r in rows]
        techniques = self._techniques_for([a["id"] for a in alerts])
        for alert in alerts:
            alert["techniques"] = techniques.get(alert["id"], [])
        return alerts

    def get_alert(self, alert_id: int) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if row is None:
            return None
        alert = self._alert_row(row)
        alert["techniques"] = self._techniques_for([alert_id]).get(alert_id, [])
        events = self._conn.execute(
            "SELECT * FROM alert_events WHERE alert_id = ? ORDER BY timestamp, seq",
            (alert_id,),
        ).fetchall()
        alert["evidence"] = [{**dict(e), "attrs": json.loads(e["attrs"])} for e in events]
        return alert

    def related_alerts(self, alert_id: int, limit: int = 10) -> list[dict[str, Any]]:
        """Other alerts whose evidence shares a source IP or user with this alert."""
        rows = self._conn.execute(
            "SELECT DISTINCT a.id, a.rule_id, a.title, a.severity, a.first_seen "
            "FROM alerts a JOIN alert_events e ON e.alert_id = a.id "
            "WHERE a.id != :id AND ("
            " e.source_ip IN (SELECT source_ip FROM alert_events "
            "                 WHERE alert_id = :id AND source_ip IS NOT NULL)"
            " OR e.user IN (SELECT user FROM alert_events WHERE alert_id = :id "
            "               AND user IS NOT NULL)) "
            "ORDER BY a.first_seen LIMIT :limit",
            {"id": alert_id, "limit": limit},
        ).fetchall()
        return [dict(r) for r in rows]

    def stats(self) -> dict[str, Any]:
        conn = self._conn
        by_severity = {
            row["severity"]: row["n"]
            for row in conn.execute(
                "SELECT severity, COUNT(*) n FROM alerts GROUP BY severity"
            ).fetchall()
        }
        by_status = {
            row["status"]: row["n"]
            for row in conn.execute("SELECT status, COUNT(*) n FROM alerts GROUP BY status")
        }
        last_scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return {
            "total": sum(by_severity.values()),
            "by_severity": by_severity,
            "by_status": by_status,
            "last_scan": dict(last_scan) if last_scan else None,
        }

    def alerts_by_technique(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT t.technique_id, t.name, t.tactic, COUNT(*) AS alerts, "
            "SUM(a.event_count) AS events, MAX(a.severity_rank) AS max_rank "
            "FROM alert_techniques t JOIN alerts a ON a.id = t.alert_id "
            "GROUP BY t.technique_id, t.name, t.tactic ORDER BY alerts DESC, t.technique_id"
        ).fetchall()
        return [{**dict(r), "url": attack_url(r["technique_id"])} for r in rows]

    def top_source_ips(self, limit: int = 15) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT e.source_ip, COUNT(DISTINCT e.alert_id) AS alerts, COUNT(*) AS events, "
            "COUNT(DISTINCT e.user) AS users, MIN(e.timestamp) AS first_seen, "
            "MAX(e.timestamp) AS last_seen, MAX(a.severity_rank) AS max_rank "
            "FROM alert_events e JOIN alerts a ON a.id = e.alert_id "
            "WHERE e.source_ip IS NOT NULL "
            "GROUP BY e.source_ip ORDER BY alerts DESC, events DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]
