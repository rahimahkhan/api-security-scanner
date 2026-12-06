"""Results + Login UX round (2026-12-06).

Zohaib's orders pinned here:

- the finding detail page IS the dedicated verification view:
  overview with an unambiguous status statement (Suspected reads
  "NOT verified"), the verification instructions, proof & evidence
  (or an honest "no proof record" explanation — never fabricated),
  remediation, Back to Results, Previous/Next navigation and copy
  buttons for the endpoint / test input;
- the results stats cards are all present without the phone-hiding
  class (the grid collapses instead of dropping cards);
- the auth pages render with the homepage-snapshot backdrop wired
  in CSS and announce form errors to assistive tech.
"""
import json
import uuid
from pathlib import Path

from dashboard.app import create_app
from database.db import (
    SessionLocal, get_or_create_firebase_user, save_endpoint,
    save_finding, save_scan_session,
)
from database.models import User

ROOT = Path(__file__).resolve().parents[1]


def _app(auth=False):
    app = create_app()
    app.config["TESTING"] = True
    if auth:
        app.config["DASHBOARD_AUTH_ENABLED"] = True
    return app


def _make_user():
    tag = uuid.uuid4().hex[:8]
    return get_or_create_firebase_user(
        f"fb-ux-{tag}", f"ux{tag}@gmail.com", f"ux_user_{tag}",
        name="UX Tester")


def _login(client, user):
    with client.session_transaction() as sess:
        sess["user_id"] = user.id
        sess["username"] = user.username


def _cleanup_user(user):
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.id == user.id).first()
        if u:
            for s in list(u.sessions):
                db.delete(s)
            db.delete(u)
            db.commit()
    finally:
        db.close()


def _seed(user):
    s = save_scan_session(target_url="http://ux.test", status="complete",
                          user_id=user.id)
    ep1 = save_endpoint(session_id=s.id, url="http://ux.test/posts/1",
                        method="GET")
    confirmed = save_finding(
        session_id=s.id, endpoint_id=ep1.id, attack_type="SQL_Injection",
        severity="Critical", finding_status="Confirmed", risk_score=90.0,
        parameter="id", signature_triggered="SQL error signature",
        request_payload="1' OR '1'='1",
        recommendation="Use parameterized queries everywhere.",
        proof_detail=json.dumps({
            "baseline": "id=1 returned one row",
            "test": {"method": "GET",
                     "endpoint": "http://ux.test/posts/1",
                     "payload": "1' OR '1'='1"},
            "expected": "boolean condition evaluated",
            "actual": "Response returned all 42 rows",
            "confidence": "high",
            "reason": "proof",
        }))
    ep2 = save_endpoint(session_id=s.id, url="http://ux.test/login",
                        method="POST")
    suspected = save_finding(
        session_id=s.id, endpoint_id=ep2.id, attack_type="Auth_Weakness",
        severity="Medium", finding_status="Suspected", risk_score=25.0)
    return s, confirmed, suspected


def test_suspected_view_states_not_verified_and_no_proof():
    user = _make_user()
    try:
        s, confirmed, suspected = _seed(user)
        client = _app(auth=True).test_client()
        _login(client, user)
        html = client.get(f"/finding/{suspected.id}").get_data(as_text=True)
        # Status is unambiguous: suspected is NOT verified.
        assert "Suspected — NOT verified" in html
        # No proof record — stated plainly, never fabricated.
        assert "No proof record" in html
        assert "Response returned all 42 rows" not in html
        # Instructions for THIS finding are here.
        assert "Verify it yourself" in html
        assert "http://ux.test/login" in html
        # Back to the results of the same session.
        assert "Back to Results" in html
        assert f'href="/results/{s.id}"' in html
        # Navigation: the Confirmed finding ranks before it.
        assert "Previous finding" in html
        assert f'href="/finding/{confirmed.id}"' in html
        assert "Next finding" not in html
        # Copy endpoint exists; no test input was stored, so no
        # copy-test-input button is offered.
        assert "Copy endpoint" in html
        assert "Copy test input" not in html
    finally:
        _cleanup_user(user)


def test_confirmed_view_shows_proof_and_copyable_test_input():
    user = _make_user()
    try:
        s, confirmed, suspected = _seed(user)
        client = _app(auth=True).test_client()
        _login(client, user)
        html = client.get(f"/finding/{confirmed.id}").get_data(as_text=True)
        html = html.replace("&#39;", "'")
        assert "Confirmed — proven" in html
        # The stored proof is shown (baseline vs test + actual).
        assert "Response returned all 42 rows" in html
        assert "id=1 returned one row" in html
        # The finding's own payload is copyable.
        assert "Copy test input" in html
        assert "1' OR '1'='1" in html
        # Remediation + AI solution stay on the view.
        assert "Use parameterized queries everywhere." in html
        assert "Get AI solution" in html
        # Navigation: first in session order — Next only.
        assert "Next finding" in html
        assert f'href="/finding/{suspected.id}"' in html
        assert "Previous finding" not in html
        assert f'href="/results/{s.id}"' in html
    finally:
        _cleanup_user(user)


def test_results_stats_cards_present_with_icons():
    user = _make_user()
    try:
        s, _c, _x = _seed(user)
        client = _app(auth=True).test_client()
        _login(client, user)
        html = client.get(f"/results/{s.id}").get_data(as_text=True)
        # All four stat cards render (the grid collapses on phones;
        # cards are no longer hidden by a phone class).
        assert "summary-card hide-phone" not in html
        assert html.count("summary-card") >= 4
        assert "stat-ico" in html
    finally:
        _cleanup_user(user)


def test_login_renders_with_snapshot_backdrop_and_alert_roles():
    client = _app(auth=True).test_client()
    resp = client.get("/login")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'class="auth-page"' in html
    assert 'role="alert"' in html
    assert "<iframe" not in html
    css = (ROOT / "dashboard" / "static" / "css" / "style.css").read_text()
    assert "home-backdrop.jpg" in css
    assert "home-backdrop-mobile.jpg" in css
    for name in ("home-backdrop.jpg", "home-backdrop-mobile.jpg"):
        asset = ROOT / "dashboard" / "static" / "img" / name
        assert asset.exists()
        assert asset.stat().st_size < 200_000
