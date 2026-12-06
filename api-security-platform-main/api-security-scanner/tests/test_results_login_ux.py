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


def test_show_password_checkbox_not_stretched_by_field_input_rules():
    # Regression: the checkbox lives inside .field, so the text-input
    # rules (width:100%, height:46px) and the block-label rule made it
    # a huge square above "Show password". The override must keep it
    # normal-sized and inline with its label.
    css = (ROOT / "dashboard" / "static" / "css" / "style.css").read_text()
    assert ".auth-card .field .show-pw { display: flex;" in css
    assert '.auth-card .field .show-pw input[type="checkbox"]' in css
    assert "width: 1.05rem; height: 1.05rem; padding: 0;" in css


def test_hover_is_strong_blue_in_both_themes():
    # Regression: homepage-polish block overrode public-nav hover to
    # a pale tint that read as "no hover". The final block in the
    # stylesheet must reassert blue bg + white text, after it.
    css = (ROOT / "dashboard" / "static" / "css" / "style.css").read_text()
    pale = css.rfind(".public-nav .links a:hover { background: #e8effe")
    strong = css.rfind(".sidebar a:hover,.public-nav .links a:hover")
    assert pale != -1 and strong > pale
    assert "background:#1d4ed8!important;color:#fff!important" in css[strong:]
    assert '[data-theme="dark"] .sidebar a:hover' in css[strong:]


def test_frame_tilt_survives_scroll_reveal():
    # Regression: dashboard.js adds .reveal to .screen-frame and
    # .reveal.in{transform:none} flattened the tilt. Higher-
    # specificity frame+reveal rules must restore tilt + straighten.
    css = (ROOT / "dashboard" / "static" / "css" / "style.css").read_text()
    assert ".screen-frame.reveal.in{transform:perspective(1200px)" in css
    assert ".screen-frame-wide.tilt-right.reveal.in" in css
    assert ".screen-frame.reveal.in:hover" in css


def test_login_fields_open_empty_no_autofill_prefill():
    # Regression: login opened with "admin" + a password already
    # filled (browser autofill of saved credentials, invited by
    # autocomplete="on"/"username"/"current-password" + autofocus).
    # Fields must carry no value and opt out of autofill.
    html = (ROOT / "dashboard" / "templates" / "login.html").read_text()
    assert '<form id="login-form" autocomplete="off">' in html
    for field in ('id="identifier"', 'id="password"'):
        tag = html[html.index(field):html.index(">", html.index(field))]
        assert 'autocomplete="off"' in tag
        assert "value=" not in tag
        assert "autofocus" not in tag
    assert 'autocomplete="username"' not in html
    assert 'autocomplete="current-password"' not in html


def test_new_scan_target_opens_empty_with_example_placeholder():
    # Regression: Target API base URL arrived prefilled with the
    # username (browser form autofill; field had no autocomplete
    # control). It must open empty, placeholder is only a format hint.
    html = (ROOT / "dashboard" / "templates" / "new_scan.html").read_text()
    assert 'id="scan-form" autocomplete="off"' in html
    tag = html[html.index('id="target_url"'):html.index(">", html.index('id="target_url"'))]
    assert 'placeholder="https://example.com"' in tag
    assert 'autocomplete="off"' in tag
    assert "value=" not in tag
