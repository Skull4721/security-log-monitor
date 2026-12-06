from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from slm.cli import main
from slm.evaluate import run_logs
from slm.generator import generate
from slm.geoip import GeoIP
from slm.ruleset import load_rules
from slm.store import AlertStore
from slm.web.app import create_app

END = datetime(2026, 3, 16, tzinfo=UTC)
NOW = "2026-03-16T00:00:00+00:00"


@pytest.fixture(scope="module")
def alerts():
    return run_logs(generate(seed=5, end=END), load_rules(), GeoIP.bundled())


@pytest.fixture
def store(tmp_path: Path):
    s = AlertStore(tmp_path / "t.db")
    yield s
    s.close()


def test_save_is_idempotent_and_updates_grown_alerts(store: AlertStore, alerts) -> None:
    first = store.save_alerts(alerts)
    assert (first.new, first.updated) == (len(alerts), 0)
    again = store.save_alerts(alerts)
    assert (again.new, again.updated) == (0, 0)
    brute = next(a for a in alerts if a.rule_id == "SLM-001")
    brute.event_count += 1
    assert store.save_alerts([brute]).updated == 1
    row = store.list_alerts(rule_id="SLM-001")[0]
    assert row["event_count"] == brute.event_count


def test_queries(store: AlertStore, alerts) -> None:
    store.save_alerts(alerts)
    assert len(store.list_alerts()) == len(alerts)
    assert {a["severity"] for a in store.list_alerts(severity="high")} == {"high"}
    spray = store.list_alerts(technique="T1110.003")
    assert [a["rule_id"] for a in spray] == ["SLM-003"]
    by_ip = store.list_alerts(source_ip="203.0.113.66")
    assert [a["rule_id"] for a in by_ip] == ["SLM-001"]
    alert_id = spray[0]["id"]
    detail = store.get_alert(alert_id)
    assert detail is not None
    assert len(detail["evidence"]) == 20
    assert detail["techniques"][0]["url"].endswith("/T1110/003/")
    assert store.get_alert(99999) is None
    techniques = {t["technique_id"]: t for t in store.alerts_by_technique()}
    assert techniques["T1078"]["alerts"] >= 3
    top = store.top_source_ips()
    assert top[0]["source_ip"] in {"203.0.113.66", "10.20.1.99", "10.20.1.77", "203.0.113.45"}
    stats = store.stats()
    assert stats["total"] == len(alerts)
    assert stats["last_scan"] is None


def test_status_and_baselines(store: AlertStore, alerts) -> None:
    store.save_alerts(alerts[:1])
    alert_id = store.list_alerts()[0]["id"]
    assert store.set_status(alert_id, "closed")
    assert store.list_alerts(status="closed")[0]["id"] == alert_id
    assert not store.set_status(424242, "closed")
    with pytest.raises(ValueError):
        store.set_status(alert_id, "deleted")
    store.save_baselines({"SLM-009": {"profiles": {"a": {"count": 1, "values": ["US"]}}}})
    store.save_baselines({"SLM-009": {"profiles": {}}})
    assert store.load_baselines() == {"SLM-009": {"profiles": {}}}
    store.reset_baselines()
    assert store.load_baselines() == {}


# --- CLI ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def log_dir(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("logs")
    assert main(["generate", "--out", str(path), "--seed", "4", "--end", "2026-03-16"]) == 0
    return path


def test_cli_scan_stores_and_rescan_is_idempotent(log_dir: Path, tmp_path: Path, capsys) -> None:
    db = tmp_path / "a.db"
    assert main(["scan", str(log_dir), "--db", str(db), "--now", NOW]) == 0
    out = capsys.readouterr()
    assert "SLM-004" in out.out
    assert "3 malformed" not in out.err  # reported per file
    assert "malformed (first bad lines" in out.err
    assert "13 new, 0 updated" in out.err
    assert main(["scan", str(log_dir), "--db", str(db), "--now", NOW]) == 0
    assert "0 new, 0 updated" in capsys.readouterr().err


def test_cli_scan_json_since_and_fail_on(log_dir: Path, capsys) -> None:
    code = main(
        [
            "scan",
            str(log_dir),
            "--no-store",
            "--json",
            "--now",
            NOW,
            "--since",
            "36h",
            "--fail-on",
            "critical",
        ]
    )
    alerts = json.loads(capsys.readouterr().out)
    assert code == 2  # SLM-004 is critical and happened in the last 36 hours
    assert alerts
    assert all(a["first_seen"] >= "2026-03-14T12:00:00" for a in alerts)
    assert {"techniques", "evidence", "response"} <= set(alerts[0])
    # Baseline rules need history, so a 36h scan with no stored baseline is quieter.
    assert "SLM-008" not in {a["rule_id"] for a in alerts}


def test_cli_fail_on_malformed(log_dir: Path, capsys) -> None:
    code = main(["scan", str(log_dir), "--no-store", "--now", NOW, "--fail-on-malformed"])
    assert code == 3
    assert "3 malformed line(s)" in capsys.readouterr().err


def test_cli_rules_and_errors(tmp_path: Path, capsys) -> None:
    assert main(["rules", "list"]) == 0
    assert "SLM-010" in capsys.readouterr().out
    assert main(["rules", "validate"]) == 0
    (tmp_path / "bad.yaml").write_text("id: nope")
    assert main(["rules", "validate", str(tmp_path)]) == 1
    assert "invalid rule" in capsys.readouterr().err
    assert main(["scan", str(tmp_path / "missing"), "--no-store"]) == 1
    assert main(["scan", ".", "--no-store", "--since", "whenever"]) == 1
    with pytest.raises(SystemExit):
        main(["scan", str(tmp_path), "--no-store", "--tz", "Mars/Olympus"])


def test_cli_generate_benign_only(tmp_path: Path, capsys) -> None:
    out = tmp_path / "benign"
    assert (
        main(
            [
                "generate",
                "--out",
                str(out),
                "--scenarios",
                "none",
                "--end",
                "2026-03-16",
                "--no-malformed",
            ]
        )
        == 0
    )
    assert main(["scan", str(out), "--no-store", "--now", NOW]) == 0
    assert "No alerts." in capsys.readouterr().out


def test_cli_demo(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["demo", "--out", "d", "--db", "demo.db"]) == 0
    assert (tmp_path / "demo.db").exists()
    assert "slm serve --db demo.db" in capsys.readouterr().out


# --- Web ---------------------------------------------------------------------------


@pytest.fixture
def client(tmp_path: Path, alerts):
    db = tmp_path / "web.db"
    s = AlertStore(db)
    s.save_alerts(alerts)
    s.close()
    app = create_app(db)
    with TestClient(app) as c:
        yield c
    app.state.store.close()


def test_web_pages_render(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}
    home = client.get("/")
    assert home.status_code == 200
    assert "Alerts by ATT&amp;CK technique" in home.text
    assert "203.0.113.66" in home.text
    assert "Russia (RU)" in home.text
    assert client.get("/techniques").status_code == 200
    assert "Rule coverage" in client.get("/techniques").text
    assert "North Korea" in client.get("/sources").text
    listing = client.get("/alerts", params={"severity": "critical"})
    assert "Successful logon right after many failures" in listing.text
    assert '<div class="sub mono">SLM-004</div>' in listing.text
    assert '<div class="sub mono">SLM-007</div>' not in listing.text
    assert client.get("/alerts", params={"rule": "", "status": "open"}).status_code == 200


def test_web_alert_detail_and_status(client: TestClient) -> None:
    alerts = client.get("/api/alerts", params={"rule": "SLM-004"}).json()
    alert_id = alerts[0]["id"]
    page = client.get(f"/alerts/{alert_id}")
    assert page.status_code == 200
    assert "Evidence timeline" in page.text
    assert "https://attack.mitre.org/techniques/T1078/" in page.text
    assert "Accepted password for carol" in page.text
    assert "Related alerts" in page.text  # the new-country alert for carol
    assert "Logon from a country new for this user" in page.text
    resp = client.post(
        f"/alerts/{alert_id}/status", data={"status": "acknowledged"}, follow_redirects=False
    )
    assert resp.status_code == 303
    assert client.get(f"/api/alerts/{alert_id}").json()["status"] == "acknowledged"
    assert client.post(f"/alerts/{alert_id}/status", data={"status": "x"}).status_code == 400
    assert client.post("/alerts/999999/status", data={"status": "closed"}).status_code == 404
    assert client.get("/alerts/999999").status_code == 404
    assert client.get("/api/alerts/999999").status_code == 404


def test_web_api_stats(client: TestClient) -> None:
    stats = client.get("/api/stats").json()
    assert stats["total"] == 13
    assert stats["techniques"]
    assert stats["top_source_ips"]


def test_web_escapes_log_content(tmp_path: Path) -> None:
    lines = [
        '{"TimeCreated":"2026-03-15T10:00:00Z","EventId":1102,"Computer":"<script>x</script>",'
        '"Data":{"SubjectUserName":"<b>evil</b>"}}'
    ]
    from slm.engine import Engine
    from slm.parsers import parse_text

    events = parse_text(lines, "x.jsonl").events
    result = Engine(load_rules()).run(events)
    db = tmp_path / "x.db"
    s = AlertStore(db)
    s.save_alerts(result.alerts)
    s.close()
    app = create_app(db)
    with TestClient(app) as c:
        alert_id = c.get("/api/alerts").json()[0]["id"]
        body = c.get(f"/alerts/{alert_id}").text
    app.state.store.close()
    assert "<script>x</script>" not in body
    assert "&lt;script&gt;" in body
