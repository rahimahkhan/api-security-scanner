"""API resilience (online retest finding, 2026-12-03).

During a heavy live scan of a public test site, the deployed app's
database layer started throwing and every DB-backed /api/* route —
demo login, session polling — returned Flask's bare HTML 500 page.
JSON clients cannot parse that, so a transient database outage looked
like a frozen product. These tests pin the fix:

- /api/* routes fail as JSON 503 (never HTML) when the DB layer raises;
- non-API errors and sub-500 HTTP errors keep their normal behavior;
- while a scan is running, /api/sessions/<id> polls are served from a
  short TTL cache so polling cannot stream every finding document from
  the database on every 2 s tick (read amplification).
"""
from datetime import datetime as _dt
from types import SimpleNamespace

import pytest

from dashboard.app import create_app


@pytest.fixture()
def app():
    app = create_app()
    app.config["TESTING"] = True
    app.config["DASHBOARD_AUTH_ENABLED"] = True
    # The test client must exercise the real error handlers.
    app.config["PROPAGATE_EXCEPTIONS"] = False
    yield app


def _firestore_shaped_session(status="running", done=3, total=10):
    now = _dt.utcnow()
    return SimpleNamespace(
        id="AzLY0ESj752tf3Y0Yimb",
        target_url="http://demo.testfire.net",
        status=status,
        scan_start_time=now,
        scan_end_time=now if status != "running" else None,
        updated_at=now,
        progress_updated_at=now,
        progress_done=done,
        progress_total=total,
        progress_stage="Testing endpoints" if status == "running" else "",
        overall_risk_score=12.0,
        overall_severity="LOW",
        total_endpoints_found=62,
        total_vulnerabilities_found=4,
        endpoints=[],
        skipped_endpoints=None,
        user_id=None,
    )


@pytest.fixture()
def fs_session(monkeypatch):
    import dashboard.routes as routes

    state = {"session": _firestore_shaped_session(),
             "findings_calls": 0}
    monkeypatch.setattr(routes, "get_session_for_user",
                        lambda sid, uid: state["session"])

    def fake_findings(sid):
        state["findings_calls"] += 1
        return []

    monkeypatch.setattr(routes, "get_session_findings", fake_findings)
    routes._session_payload_cache.clear()
    return state


def test_api_db_failure_returns_json_503_not_html(app, monkeypatch):
    import dashboard.routes as routes

    def boom(sid, uid):
        raise RuntimeError("firestore unavailable (simulated)")

    monkeypatch.setattr(routes, "get_session_for_user", boom)
    client = app.test_client()
    resp = client.get("/api/sessions/whatever")
    assert resp.status_code == 503
    assert resp.content_type.startswith("application/json")
    body = resp.get_json()
    assert body["status"] == "error"
    assert "retry" in body["message"]


def test_demo_login_db_failure_returns_json_503(app, monkeypatch):
    import dashboard.routes as routes

    def boom(uid):
        raise RuntimeError("firestore unavailable (simulated)")

    monkeypatch.setattr(routes, "get_user_by_firebase_uid", boom)
    client = app.test_client()
    resp = client.post("/api/auth/demo", json={})
    assert resp.status_code == 503
    assert resp.content_type.startswith("application/json")
    assert resp.get_json()["status"] == "error"


def test_api_session_404_stays_json_404(app, monkeypatch):
    import dashboard.routes as routes
    monkeypatch.setattr(routes, "get_session_for_user",
                        lambda sid, uid: None)
    client = app.test_client()
    resp = client.get("/api/sessions/missing")
    assert resp.status_code == 404
    assert resp.get_json()["status"] == "error"


def test_running_session_poll_is_cached(app, fs_session):
    client = app.test_client()
    r1 = client.get("/api/sessions/AzLY0ESj752tf3Y0Yimb")
    r2 = client.get("/api/sessions/AzLY0ESj752tf3Y0Yimb")
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.get_json()["session"]["scan_status"] == "running"
    # Second poll within the TTL must NOT re-stream findings from the DB.
    assert fs_session["findings_calls"] == 1


def test_completed_session_poll_is_not_cached(app, fs_session):
    fs_session["session"] = _firestore_shaped_session(
        status="complete", done=10, total=10)
    client = app.test_client()
    client.get("/api/sessions/AzLY0ESj752tf3Y0Yimb")
    client.get("/api/sessions/AzLY0ESj752tf3Y0Yimb")
    assert fs_session["findings_calls"] == 2
