import json
import uuid
from types import SimpleNamespace

from core.rate_limit import _limiter
from dashboard.app import create_app
from dashboard import routes
from dashboard.results_grouping import build_finding_stats
from database.db import (
    delete_session, get_or_create_firebase_user, get_session_for_user,
    save_endpoint, save_finding, save_scan_session,
)


def _app(auth=False):
    app = create_app(); app.config["TESTING"] = True
    if auth: app.config["DASHBOARD_AUTH_ENABLED"] = True
    return app


def test_scan_requires_test_environment_confirmation(monkeypatch):
    _limiter.reset(); calls = []
    monkeypatch.setattr(routes, "_launch_background_scan", lambda *a, **k: calls.append(a) or 123)
    client = _app().test_client()
    assert client.post("/api/scan", json={"target_url":"http://example.test","authorized":True}).status_code == 400
    assert client.post("/scan", data={"target_url":"http://example.test","authorized":"yes"}).status_code == 400
    assert calls == []
    assert client.post("/api/scan", json={"target_url":"http://example.test","authorized":True,
        "test_environment_confirmed":True}).status_code == 202
    _limiter.reset()


def test_privacy_notice_and_links():
    client = _app().test_client()
    res = client.get("/privacy")
    assert res.status_code == 200
    assert b"canonical endpoint path, parameter name and existing recommendation" in res.data
    assert b"browser session that launched the guest scan" in res.data
    assert b"/privacy" in client.get("/signup").data
    assert b"/privacy" in client.get("/landing").data


def test_guest_scan_bound_to_launching_browser(monkeypatch):
    _limiter.reset()
    s = save_scan_session(target_url="http://guest.test", status="running")
    ep = save_endpoint(s.id, "http://guest.test/a", "GET")
    f = save_finding(s.id, ep.id, "XSS", "High", 50, finding_status="Suspected")
    monkeypatch.setattr(routes, "_launch_background_scan", lambda *a, **k: s.id)
    app = _app(auth=True); owner = app.test_client(); other = app.test_client()
    try:
        res = owner.post("/api/scan", json={"target_url":"http://guest.test","authorized":True,
            "test_environment_confirmed":True})
        assert res.status_code == 202
        assert owner.get(f"/results/{s.id}").status_code == 200
        assert owner.get(f"/api/sessions/{s.id}").status_code == 200
        assert owner.get(f"/export/{s.id}?format=pdf").status_code == 200
        assert owner.get(f"/export/{s.id}?format=html").status_code == 200
        assert owner.get(f"/export/{s.id}?format=json").status_code == 403
        assert owner.get(f"/export/{s.id}?format=sarif").status_code == 403
        results_html = owner.get(f"/results/{s.id}").data
        assert b"export-locked" in results_html and b"Log in to export JSON" in results_html
        assert b"XSS" in owner.get(f"/finding/{f.id}").data
        assert other.get(f"/results/{s.id}").status_code == 404
        assert other.get(f"/api/sessions/{s.id}").status_code == 404
        assert other.get(f"/export/{s.id}?format=json").status_code == 404
        assert b"XSS" not in other.get(f"/finding/{f.id}").data
        assert other.post(f"/scan/{s.id}/cancel").status_code == 404
        assert owner.post(f"/scan/{s.id}/cancel").status_code == 302
        assert get_session_for_user(s.id, None).status == "cancelled"
    finally:
        delete_session(s.id); _limiter.reset()


def test_registered_user_exports_all_four_formats():
    tag = uuid.uuid4().hex[:8]
    user = get_or_create_firebase_user(f"fb-export-{tag}", f"export{tag}@gmail.com", f"export_{tag}")
    s = save_scan_session(target_url="http://registered.test", status="complete", user_id=user.id)
    client = _app(auth=True).test_client()
    try:
        with client.session_transaction() as sess: sess["user_id"] = user.id
        for fmt in ("pdf", "html", "json", "sarif"):
            assert client.get(f"/export/{s.id}?format={fmt}").status_code == 200
    finally:
        delete_session(s.id)


def test_guest_assistant_and_ai_solution_require_login():
    client = _app(auth=True).test_client()
    assert client.get("/ai-assistant").status_code == 302
    assert client.post("/api/assistant/ask", json={"question":"hi"}).status_code == 401
    assert client.post("/api/findings/1/ai-solution", json={}).status_code == 401


def test_assistant_context_status_counts_without_target(monkeypatch):
    session = SimpleNamespace(id="s1", status="complete", target_url="https://secret.example",
        overall_risk_score=80, overall_severity="HIGH", total_vulnerabilities_found=3,
        total_endpoints_found=2)
    findings = [SimpleNamespace(attack_type="XSS", finding_status=x)
                for x in ("Confirmed","Suspected","Informational")]
    monkeypatch.setattr(routes, "_visible_sessions", lambda: [session])
    monkeypatch.setattr(routes, "get_session_findings", lambda sid: findings)
    context = routes._assistant_scan_context()
    assert "Confirmed: 1" in context and "Suspected: 1" in context
    assert "Informational: 1" in context and "secret.example" not in context


def test_alerts_confirmed_critical_only_and_terminal_alerts(monkeypatch):
    monkeypatch.setattr(routes, "url_for", lambda endpoint, **kw: "/" + endpoint)
    stats = build_finding_stats([
        {"severity":"Critical","finding_status":"Confirmed"},
        {"severity":"Critical","finding_status":"Suspected"}])
    assert stats["critical_confirmed"] == 1 and stats["critical_any"] == 2
    base = dict(target_url="https://example.test", scan_start_time=None)
    sessions = [
        SimpleNamespace(id=1, status="complete", finding_stats=json.dumps(
            {"summary":{},"critical_confirmed":0,"critical_any":3}), **base),
        SimpleNamespace(id=2, status="failed", finding_stats=None, **base),
        SimpleNamespace(id=3, status="cancelled", finding_stats=None, **base),
    ]
    alerts = routes._build_alerts(1, sessions=sessions)
    assert not any(a["kind"] == "critical" for a in alerts)
    assert any(a["label"] == "Failed" for a in alerts)
    assert any(a["label"] == "Cancelled" for a in alerts)
    assert any(a["kind"] == "scan" for a in alerts)


def test_compare_accepts_string_ids(monkeypatch):
    seen = []
    monkeypatch.setattr(routes, "get_session_for_user",
        lambda sid, uid: seen.append(sid) or SimpleNamespace(id=sid, target_url="https://example.test"))
    monkeypatch.setattr(routes, "get_session_findings", lambda sid: [])
    res = _app().test_client().get("/compare?ids=abc123,42")
    assert res.status_code == 200 and seen == ["abc123", 42]


def test_account_deletion_identity_failure_aborts_local_delete(monkeypatch):
    tag = uuid.uuid4().hex[:8]
    user = get_or_create_firebase_user(f"fb-del-{tag}", f"del{tag}@gmail.com", f"del_{tag}")
    app = _app(auth=True); client = app.test_client()
    with client.session_transaction() as sess: sess["user_id"] = user.id
    monkeypatch.setattr(routes, "firebase_configured", lambda: True)
    monkeypatch.setattr(routes, "delete_firebase_user",
                        lambda uid: (_ for _ in ()).throw(RuntimeError("identity down")))
    deleted = []
    monkeypatch.setattr(routes, "delete_user", lambda uid: deleted.append(uid))
    res = client.post("/settings/delete-account")
    assert res.status_code == 302 and "/settings" in res.headers["Location"]
    assert deleted == []
    assert b"Account deletion could not be completed" in client.get("/settings").data
    # Success path deletes identity first, then local user.
    order = []
    monkeypatch.setattr(routes, "delete_firebase_user", lambda uid: order.append(("identity", uid)))
    monkeypatch.setattr(routes, "delete_user", lambda uid: order.append(("local", uid)))
    res = client.post("/settings/delete-account")
    assert order == [("identity", user.firebase_uid), ("local", user.id)]


def test_compare_does_not_leak_guest_scan_to_other_browser(monkeypatch):
    _limiter.reset()
    s = save_scan_session(target_url="http://guest-compare-secret.test", status="complete")
    monkeypatch.setattr(routes, "_launch_background_scan", lambda *a, **k: s.id)
    app = _app(auth=True); owner = app.test_client(); other = app.test_client()
    try:
        assert owner.post("/api/scan", json={"target_url":"http://guest-compare-secret.test",
            "authorized":True, "test_environment_confirmed":True}).status_code == 202
        assert b"guest-compare-secret.test" in owner.get(f"/compare?ids={s.id}").data
        assert b"guest-compare-secret.test" not in other.get(f"/compare?ids={s.id}").data
    finally:
        delete_session(s.id); _limiter.reset()


def test_cancel_does_not_change_finished_scan():
    s = save_scan_session(target_url="http://finished.test", status="complete")
    try:
        res = _app().test_client().post(f"/scan/{s.id}/cancel")
        assert res.status_code == 302
        assert get_session_for_user(s.id, None).status == "complete"
    finally:
        delete_session(s.id)
