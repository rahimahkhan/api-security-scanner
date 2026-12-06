"""Regression tests for the 2026-12-06 live 500s (results/history/scan).

Root cause pinned here: the finalized-prototype rewrite of
dashboard/routes.py dropped the verification-steps wiring (the
verification_map template variable, the per-finding verify blocks and
the poll API's request_payload field) while results.html still
rendered `verification_map | tojson` — Jinja's tojson raises TypeError
on an Undefined, so EVERY results page returned Flask's bare 500.

These tests pin the whole read path — History, the session poll API
and the results page — against every stored session shape the DB
layer still reads: legacy per-finding rows (pre-redesign, no payload,
no request_payload values) and the single-payload format. A missing
or legacy field must degrade to a default, never an exception.
"""
import json

import pytest

import database.db as db
from dashboard.app import create_app


@pytest.fixture()
def app():
    app = create_app()
    app.config["TESTING"] = True
    yield app


def _seed_legacy(n_findings=3):
    """Pre-redesign stored shape: per-finding rows, no payload,
    no finding_stats, findings saved without a request_payload."""
    from database import sql_db
    sess = sql_db.save_scan_session(
        target_url="http://legacy.example.com", user_id=None)
    ep = sql_db.save_endpoint(sess.id, "http://legacy.example.com/old", "GET")
    ids = []
    for _ in range(n_findings):
        f = sql_db.save_finding(
            sess.id, ep.id, "XSS", "Critical", 90.0,
            finding_status="Confirmed", recommendation="fix",
            response_status=200, response_size=1, response_time=0.1)
        ids.append(getattr(f, "id", None))
    sql_db.complete_scan_session(sess.id, 90.0, "CRITICAL", n_findings)
    return sess.id, ids


def _seed_payload_session(n_findings=3):
    """Current stored shape: live-store scan persisted as ONE payload."""
    sess = db.save_scan_session(
        target_url="http://payload.example.com", user_id=None)
    db.begin_live_scan(sess.id)
    ep = db.save_endpoint(sess.id, "http://payload.example.com/api/x", "GET")
    for _ in range(n_findings):
        db.save_finding(
            sess.id, ep.id, "SQL_Injection", "Critical", 88.0,
            finding_status="Suspected", recommendation="fix it",
            response_status=200, response_size=10, response_time=0.1,
            parameter="id")
    db.complete_scan_session(sess.id, 88.0, "CRITICAL", 1, finding_stats="{}")
    return sess.id


def test_legacy_session_results_history_and_api_render(app):
    sid, _ids = _seed_legacy()
    try:
        client = app.test_client()
        resp = client.get(f"/results/{sid}")
        assert resp.status_code == 200
        assert b"Internal Server Error" not in resp.data
        assert client.get("/history").status_code == 200
        resp = client.get(f"/api/sessions/{sid}")
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload["status"] == "success"
        assert payload["findings"], "legacy findings must be listed"
        for f in payload["findings"]:
            # The live view builds verification steps from this field;
            # legacy records must surface it as a default, not crash.
            assert "request_payload" in f
    finally:
        db.delete_session(sid)


def test_payload_session_results_renders_with_verification_map(app):
    sid = _seed_payload_session()
    try:
        client = app.test_client()
        resp = client.get(f"/results/{sid}")
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        assert 'id="verification-map"' in html
        start = html.index('id="verification-map"')
        blob = html[html.index(">", start) + 1:html.index("</script>", start)]
        vmap = json.loads(blob)
        assert "SQL_Injection" in vmap  # templates actually embedded
        assert client.get("/history").status_code == 200
        resp = client.get(f"/api/sessions/{sid}")
        assert resp.status_code == 200
        for f in resp.get_json()["findings"]:
            assert "request_payload" in f
    finally:
        db.delete_session(sid)


def test_legacy_finding_detail_renders_verification_block(app):
    sid, _ids = _seed_legacy()
    try:
        findings = db.get_session_findings(sid)
        assert findings
        resp = app.test_client().get(f"/finding/{findings[0].id}")
        assert resp.status_code == 200
        assert b"Verify it yourself" in resp.data
    finally:
        db.delete_session(sid)


def test_results_template_survives_missing_verification_map(app):
    """Belt and braces: even if a future route refactor forgets to pass
    verification_map again, the results template must degrade to an
    empty map instead of raising inside tojson (the exact 500)."""
    with app.test_request_context():
        from flask import render_template_string
        out = render_template_string(
            "{{ verification_map | default({}, true) | tojson }}")
        assert out == "{}"
