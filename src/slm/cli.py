"""Command line interface: ``slm scan``, ``slm rules``, ``slm generate``, ``slm serve``..."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from slm import __version__
from slm.engine import Engine
from slm.generator import SCENARIOS, generate
from slm.geoip import GeoIP
from slm.models import SEVERITIES, SEVERITY_RANK, Alert
from slm.parsers import ingest
from slm.ruleset import RuleError, load_rules
from slm.store import AlertStore
from slm.timeutil import parse_since, to_utc

DEFAULT_DB = "slm.db"


def _db_path(value: str | None) -> Path:
    return Path(value or os.environ.get("SLM_DB") or DEFAULT_DB)


def _rules_dir(value: str | None) -> Path | None:
    raw = value or os.environ.get("SLM_RULES_DIR")
    return Path(raw) if raw else None


def _timezone(name: str) -> tzinfo:
    if name.upper() == "UTC":
        return UTC
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise SystemExit(f"error: unknown time zone {name!r}") from exc


def _table(rows: list[list[str]], headers: list[str]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        widths = [max(w, len(c)) for w, c in zip(widths, row, strict=True)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    out = [fmt.format(*headers), fmt.format(*("-" * w for w in widths))]
    out += [fmt.format(*row) for row in rows]
    return "\n".join(out)


def _key_text(alert: Alert) -> str:
    return " ".join(f"{k.removeprefix('attrs.')}={v}" for k, v in alert.group_key.items())


def print_alerts(alerts: list[Alert]) -> None:
    if not alerts:
        print("No alerts.")
        return
    rows = [
        [
            a.severity.upper(),
            a.rule_id,
            ",".join(t.id for t in a.techniques),
            a.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
            str(a.event_count),
            a.title,
            _key_text(a),
        ]
        for a in sorted(alerts, key=lambda a: (-a.severity_rank, a.first_seen))
    ]
    print(
        _table(rows, ["SEVERITY", "RULE", "ATT&CK", "FIRST SEEN (UTC)", "EVENTS", "TITLE", "KEY"])
    )


# --- commands -----------------------------------------------------------------------


def cmd_scan(args: argparse.Namespace) -> int:
    reference = to_utc(datetime.fromisoformat(args.now)) if args.now else datetime.now(UTC)
    since = parse_since(args.since, reference) if args.since else None
    rules = load_rules(_rules_dir(args.rules))
    geoip = GeoIP.from_csv(Path(args.geoip)) if args.geoip else GeoIP.bundled()
    store = None if args.no_store else AlertStore(_db_path(args.db))
    try:
        if store and args.reset_baseline:
            store.reset_baselines()
        state = store.load_baselines() if store else {}
        result = ingest(
            [Path(p) for p in args.paths],
            reference=reference,
            assume_tz=_timezone(args.tz),
            since=since,
        )
        engine = Engine(rules, geoip=geoip, state=state)
        run = engine.run(result.events)
        if store:
            saved = store.save_alerts(run.alerts)
            store.save_baselines(engine.state())
            store.record_scan(
                len(result.files), len(result.events), result.malformed, result.ignored, saved
            )
    finally:
        if store:
            store.close()

    if args.json:
        print(json.dumps([a.to_dict() for a in run.alerts], indent=2))
    else:
        for stats in result.files:
            note = f" (first bad lines: {stats.malformed_samples})" if stats.malformed else ""
            print(
                f"parsed {stats.name}: {stats.events} events, {stats.ignored} ignored, "
                f"{stats.malformed} malformed{note}",
                file=sys.stderr,
            )
        print(
            f"{len(result.events)} events from {len(result.files)} file(s); "
            f"{len(run.alerts)} alert(s) from {len(rules)} rules",
            file=sys.stderr,
        )
        if store:
            print(
                f"stored in {_db_path(args.db)}: {saved.new} new, {saved.updated} updated",
                file=sys.stderr,
            )
        print_alerts(run.alerts)

    if args.fail_on_malformed and result.malformed:
        print(f"error: {result.malformed} malformed line(s)", file=sys.stderr)
        return 3
    if args.fail_on:
        limit = SEVERITY_RANK[args.fail_on]
        if any(a.severity_rank >= limit for a in run.alerts):
            return 2
    return 0


def cmd_rules_list(args: argparse.Namespace) -> int:
    rules = load_rules(_rules_dir(args.rules), include_disabled=True)
    rows = [
        [
            r.id,
            r.severity,
            r.detection.type,
            ",".join(t.id for t in r.attack),
            "yes" if r.enabled else "no",
            r.title,
        ]
        for r in rules
    ]
    print(_table(rows, ["ID", "SEVERITY", "TYPE", "ATT&CK", "ENABLED", "TITLE"]))
    return 0


def cmd_rules_validate(args: argparse.Namespace) -> int:
    rules = load_rules(_rules_dir(args.rules), include_disabled=True)
    print(f"OK: {len(rules)} rule(s) valid")
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    scenarios = _scenario_list(args.scenarios)
    end = to_utc(datetime.fromisoformat(args.end)) if args.end else None
    logs = generate(
        seed=args.seed,
        days=args.days,
        end=end,
        scenarios=scenarios,
        malformed=not args.no_malformed,
    )
    out = Path(args.out)
    paths = logs.write(out)
    print(
        f"wrote {len(paths)} files to {out} covering {logs.start:%Y-%m-%d} to "
        f"{logs.end:%Y-%m-%d} (UTC); scenarios: {', '.join(logs.expected) or 'none'}"
    )
    return 0


def _scenario_list(value: str | None) -> list[str] | None:
    if value is None or value == "all":
        return None
    if value == "none":
        return []
    return [s.strip() for s in value.split(",") if s.strip()]


def cmd_demo(args: argparse.Namespace) -> int:
    out = Path(args.out)
    db = _db_path(args.db)
    logs = generate(seed=args.seed)
    logs.write(out)
    if db.exists():
        db.unlink()
    scan_args = argparse.Namespace(
        paths=[str(out)],
        since=None,
        now=None,
        rules=None,
        geoip=None,
        tz="UTC",
        no_store=False,
        db=str(db),
        json=False,
        fail_on=None,
        fail_on_malformed=False,
        reset_baseline=False,
    )
    cmd_scan(scan_args)
    print(f"\nDemo data in {out}, alerts in {db}. Start the dashboard with:\n  slm serve --db {db}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from slm.web.app import create_app

    app = create_app(_db_path(args.db), rules_dir=_rules_dir(args.rules))
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_evaluate(args: argparse.Namespace) -> int:
    from slm.evaluate import evaluate

    report = evaluate(list(range(1, args.seeds + 1)))
    print(report.to_markdown())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="slm", description="Detect attacks in Windows and Linux security logs."
    )
    parser.add_argument("--version", action="version", version=f"slm {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="parse log files/directories and raise alerts")
    scan.add_argument("paths", nargs="+", help="log files or directories (searched recursively)")
    scan.add_argument("--since", help="only events newer than this: 24h, 7d or an ISO date")
    scan.add_argument("--db", help=f"SQLite database (default $SLM_DB or {DEFAULT_DB})")
    scan.add_argument("--rules", help="directory of rule YAML files (default: bundled rules)")
    scan.add_argument("--geoip", help="CSV of cidr,country_code,country_name")
    scan.add_argument(
        "--tz", default="UTC", help="time zone of classic syslog timestamps (default UTC)"
    )
    scan.add_argument("--now", help=argparse.SUPPRESS)  # fixed clock for tests and replays
    scan.add_argument("--no-store", action="store_true", help="print alerts, do not save them")
    scan.add_argument("--json", action="store_true", help="print alerts as JSON")
    scan.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        help="exit with code 2 if any alert is at least this severe",
    )
    scan.add_argument(
        "--fail-on-malformed",
        action="store_true",
        help="exit with code 3 if any input line could not be parsed",
    )
    scan.add_argument(
        "--reset-baseline", action="store_true", help="forget learned baselines before scanning"
    )
    scan.set_defaults(func=cmd_scan)

    rules = sub.add_parser("rules", help="list or validate detection rules")
    rules_sub = rules.add_subparsers(dest="rules_command", required=True)
    rl = rules_sub.add_parser("list", help="list rules and their ATT&CK techniques")
    rl.add_argument("--rules", help="directory of rule YAML files")
    rl.set_defaults(func=cmd_rules_list)
    rv = rules_sub.add_parser("validate", help="validate rule files against the schema")
    rv.add_argument("rules", nargs="?", help="directory of rule YAML files")
    rv.set_defaults(func=cmd_rules_validate)

    gen = sub.add_parser("generate", help="write a synthetic week of logs with attacks")
    gen.add_argument("--out", required=True, help="output directory")
    gen.add_argument("--seed", type=int, default=7)
    gen.add_argument("--days", type=int, default=7)
    gen.add_argument("--end", help="ISO date; data ends at midnight of this day (default today)")
    gen.add_argument(
        "--scenarios",
        default="all",
        help=f"'all', 'none' or a comma list of: {', '.join(SCENARIOS)}",
    )
    gen.add_argument("--no-malformed", action="store_true", help="do not add corrupted lines")
    gen.set_defaults(func=cmd_generate)

    demo = sub.add_parser("demo", help="generate demo logs and scan them into a fresh database")
    demo.add_argument("--out", default="demo_logs")
    demo.add_argument("--db", default="demo.db")
    demo.add_argument("--seed", type=int, default=7)
    demo.set_defaults(func=cmd_demo)

    serve = sub.add_parser("serve", help="run the web dashboard")
    serve.add_argument("--db", help=f"SQLite database (default $SLM_DB or {DEFAULT_DB})")
    serve.add_argument("--rules", help="directory of rule YAML files")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8105)
    serve.set_defaults(func=cmd_serve)

    ev = sub.add_parser("evaluate", help="measure detection and false positives on generated data")
    ev.add_argument("--seeds", type=int, default=20)
    ev.set_defaults(func=cmd_evaluate)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except RuleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
