"""FastAPI + Jinja dashboard over the alert database.

Intended to run on localhost for one analyst: there is no authentication, so do
not expose it on a network without putting it behind an authenticating proxy.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from slm.geoip import GeoIP
from slm.models import SEVERITIES
from slm.ruleset import load_rules
from slm.store import STATUSES, AlertStore

HERE = Path(__file__).parent
SEVERITY_NAMES = dict(enumerate(SEVERITIES, start=1))


def _fmt_time(value: str | None, with_date: bool = True) -> str:
    if not value:
        return ""
    ts = datetime.fromisoformat(value)
    return ts.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S")


def _delta(current: str, previous: str | None) -> str:
    if previous is None:
        return ""
    seconds = (datetime.fromisoformat(current) - datetime.fromisoformat(previous)).total_seconds()
    if seconds < 60:
        return f"+{seconds:.0f}s"
    if seconds < 3600:
        return f"+{seconds / 60:.1f}m"
    return f"+{seconds / 3600:.1f}h"


def create_app(db_path: Path | str, rules_dir: Path | None = None) -> FastAPI:
    store = AlertStore(db_path)
    geoip = GeoIP.bundled()
    rules = {r.id: r for r in load_rules(rules_dir, include_disabled=True)}
    app = FastAPI(title="security-log-monitor", docs_url="/api/docs", redoc_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["dt"] = _fmt_time
    templates.env.filters["time"] = lambda v: _fmt_time(v, with_date=False)
    templates.env.filters["sevname"] = lambda rank: SEVERITY_NAMES.get(rank, "low")
    templates.env.globals["severities"] = SEVERITIES
    templates.env.globals["statuses"] = STATUSES

    def render(request: Request, name: str, **context: Any) -> HTMLResponse:
        context.setdefault("stats", store.stats())
        return templates.TemplateResponse(request, name, context)

    def country(ip: str) -> str:
        code, label = geoip.lookup(ip)
        return label if code in {"LAN", "??"} else f"{label} ({code})"

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request) -> HTMLResponse:
        techniques = store.alerts_by_technique()
        sources = store.top_source_ips(limit=8)
        for row in sources:
            row["country"] = country(row["source_ip"])
        return render(
            request,
            "overview.html",
            recent=store.list_alerts(limit=10),
            techniques=techniques,
            max_tech=max((t["alerts"] for t in techniques), default=1),
            sources=sources,
            active="overview",
        )

    @app.get("/alerts", response_class=HTMLResponse)
    def alert_list(
        request: Request,
        severity: str | None = None,
        rule: str | None = None,
        status: str | None = None,
        technique: str | None = None,
        ip: str | None = None,
    ) -> HTMLResponse:
        filters = {
            "severity": severity or None,
            "rule": rule or None,
            "status": status or None,
            "technique": technique or None,
            "ip": ip or None,
        }
        alerts = store.list_alerts(
            severity=filters["severity"],
            rule_id=filters["rule"],
            status=filters["status"],
            technique=filters["technique"],
            source_ip=filters["ip"],
            limit=500,
        )
        return render(
            request, "alerts.html", alerts=alerts, filters=filters, rules=rules, active="alerts"
        )

    @app.get("/alerts/{alert_id}", response_class=HTMLResponse)
    def alert_detail(request: Request, alert_id: int) -> HTMLResponse:
        alert = store.get_alert(alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="alert not found")
        previous = None
        for event in alert["evidence"]:
            event["delta"] = _delta(event["timestamp"], previous)
            previous = event["timestamp"]
            if event["source_ip"]:
                event["country"] = country(event["source_ip"])
        rule = rules.get(alert["rule_id"])
        return render(
            request,
            "alert_detail.html",
            alert=alert,
            rule=rule,
            related=store.related_alerts(alert_id),
            active="alerts",
        )

    @app.post("/alerts/{alert_id}/status")
    def update_status(alert_id: int, status: str = Form(...)) -> RedirectResponse:
        if status not in STATUSES:
            raise HTTPException(status_code=400, detail="invalid status")
        if not store.set_status(alert_id, status):
            raise HTTPException(status_code=404, detail="alert not found")
        return RedirectResponse(f"/alerts/{alert_id}", status_code=303)

    @app.get("/techniques", response_class=HTMLResponse)
    def techniques_page(request: Request) -> HTMLResponse:
        techniques = store.alerts_by_technique()
        covered: dict[str, list[str]] = {}
        for rule in rules.values():
            for tech in rule.attack:
                covered.setdefault(tech.id, []).append(rule.id)
        return render(
            request,
            "techniques.html",
            techniques=techniques,
            max_tech=max((t["alerts"] for t in techniques), default=1),
            rules=sorted(rules.values(), key=lambda r: r.id),
            covered=covered,
            active="techniques",
        )

    @app.get("/sources", response_class=HTMLResponse)
    def sources_page(request: Request) -> HTMLResponse:
        sources = store.top_source_ips(limit=50)
        for row in sources:
            row["country"] = country(row["source_ip"])
        return render(request, "sources.html", sources=sources, active="sources")

    @app.get("/api/alerts")
    def api_alerts(
        severity: str | None = None, rule: str | None = None, status: str | None = None
    ) -> JSONResponse:
        return JSONResponse(store.list_alerts(severity=severity, rule_id=rule, status=status))

    @app.get("/api/alerts/{alert_id}")
    def api_alert(alert_id: int) -> JSONResponse:
        alert = store.get_alert(alert_id)
        if alert is None:
            raise HTTPException(status_code=404, detail="alert not found")
        return JSONResponse(alert)

    @app.get("/api/stats")
    def api_stats() -> dict[str, Any]:
        return {
            **store.stats(),
            "techniques": store.alerts_by_technique(),
            "top_source_ips": store.top_source_ips(),
        }

    app.state.store = store
    return app
