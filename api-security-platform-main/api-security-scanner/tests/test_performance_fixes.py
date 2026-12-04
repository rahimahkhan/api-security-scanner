"""Performance + loading-bar fixes (2026-12-02):

- The deployed site ran on Flask's Werkzeug dev server, recompiled every
  template on every request (Jinja cache disabled), imported torch at app
  boot, fanned out DB reads per page render, and served static uncompressed
  with no-cache. These tests pin the structural fixes.
- The scanning loading bar must be visible from first paint: big %, elapsed
  clock, and an animated indeterminate state while discovery has no total.
"""
import gzip
import subprocess
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from dashboard.app import create_app
from database.db import (
    SessionLocal, save_scan_session, delete_session, update_scan_progress,
)
from database.models import ScanSession, User

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def app():
    app = create_app()
    app.config["TESTING"] = True
    yield app


def test_gzip_applied_to_html(app):
    client = app.test_client()
    resp = client.get("/login", headers={"Accept-Encoding": "gzip"})
    assert resp.status_code == 200
    assert resp.headers.get("Content-Encoding") == "gzip"
    body = gzip.decompress(resp.data)
    assert b"Xploiter" in body or b"Log in" in body or b"login" in body.lower()


def test_static_assets_get_long_cache_and_gzip(app):
    client = app.test_client()
    resp = client.get("/static/css/style.css",
                      headers={"Accept-Encoding": "gzip"})
    assert resp.status_code == 200
    cache = resp.headers.get("Cache-Control", "")
    assert "max-age=604800" in cache, cache
    assert resp.headers.get("Content-Encoding") == "gzip"
    assert len(gzip.decompress(resp.data)) > 10000


def test_no_gzip_without_accept_encoding(app):
    client = app.test_client()
    resp = client.get("/login")
    assert resp.status_code == 200
    assert resp.headers.get("Content-Encoding") is None


def test_template_cache_not_disabled(app):
    # The old factory set jinja_env.cache = {} (recompile on every render)
    # and forced TEMPLATES_AUTO_RELOAD on. Both must stay off in production
    # mode (FLASK_DEBUG unset in the test environment).
    assert app.config["TEMPLATES_AUTO_RELOAD"] is False
    assert app.jinja_env.cache is not None
    assert getattr(app.jinja_env.cache, "capacity", 0) != 0


def test_app_boot_does_not_import_torch_or_pipeline():
    """Boot the app in a clean interpreter: torch and the scan pipeline
    (main) must NOT be imported just to serve pages — they load lazily on
    the first scan instead."""
    code = (
        "import sys;"
        "sys.path.insert(0, r'%s');"
        "from dashboard.app import create_app;"
        "create_app();"
        "assert 'torch' not in sys.modules, 'torch imported at app boot';"
        "assert 'main' not in sys.modules, 'scan pipeline imported at app boot';"
        "assert 'detection.ml_model' not in sys.modules;"
        "print('boot-clean')"
    ) % str(REPO_ROOT)
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True, text=True, cwd=str(REPO_ROOT), timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    assert "boot-clean" in proc.stdout


# --- Loading bar: first paint ---------------------------------------------

def _unique(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


@pytest.fixture()
def user_client():
    app = create_app()
    app.config["TESTING"] = True
    app.config["DASHBOARD_AUTH_ENABLED"] = True
    client = app.test_client()
    username = _unique("perf")
    uid = f"fb-{uuid.uuid4().hex[:8]}"
    claims = {"uid": uid, "email": f"{username}@gmail.com", "name": username}
    with patch("dashboard.routes.verify_firebase_token", return_value=claims):
        resp = client.post("/api/auth/session", json={
            "idToken": "fake-id-token", "username": username})
    assert resp.status_code == 200
    from database.db import get_user_by_username
    user = get_user_by_username(username)
    created = []
    yield client, user, created
    db = SessionLocal()
    try:
        for sid in created:
            delete_session(sid)
        db_user = db.query(User).filter(User.id == user.id).first()
        if db_user:
            db.delete(db_user)
            db.commit()
    finally:
        db.close()


def test_running_results_first_paint_has_pct_elapsed_and_indeterminate(user_client):
    """Discovery phase (total=0): the server-rendered banner must already
    carry the big-% element, the elapsed clock, and the animated
    indeterminate fill — not a flat 0% bar waiting for JS."""
    client, user, created = user_client
    s = save_scan_session(target_url="http://example.com", user_id=user.id)
    created.append(s.id)
    resp = client.get(f"/results/{s.id}")
    assert resp.status_code == 200
    html = resp.data.decode()
    assert 'id="scan-progress"' in html
    assert 'id="scan-progress-pct"' in html
    assert 'id="scan-progress-elapsed"' in html
    assert "indeterminate" in html  # animated while total is unknown
    assert 'id="live-findings-card"' in html


def test_running_results_first_paint_shows_percentage(user_client):
    client, user, created = user_client
    s = save_scan_session(target_url="http://example.com", user_id=user.id)
    created.append(s.id)
    update_scan_progress(s.id, done=1, total=4, stage="Testing endpoints")
    db = SessionLocal()
    try:
        row = db.query(ScanSession).filter(ScanSession.id == s.id).first()
        row.scan_start_time = datetime.utcnow() - timedelta(seconds=30)
        db.commit()
    finally:
        db.close()
    resp = client.get(f"/results/{s.id}")
    assert resp.status_code == 200
    html = resp.data.decode()
    assert 'id="scan-progress-pct"' in html
    assert "25%" in html  # 1 of 4, server-rendered before any poll


def test_new_scan_page_has_submit_feedback(user_client):
    client, user, created = user_client
    resp = client.get("/new-scan")
    assert resp.status_code == 200
    html = resp.data.decode()
    assert 'id="scan-form"' in html
    assert 'id="start-scan-btn"' in html
    assert 'id="starting-banner"' in html
    assert "Starting your scan" in html


# --- Firestore-shaped sessions (string IDs): the live completion bug ------
# On the Firestore backend, session IDs are strings. results.html used to
# interpolate the ID into JavaScript UNQUOTED (var sessionId = abc123…;),
# which is a ReferenceError for string IDs: the entire polling script died,
# so on the live deployment the results page never advanced progress and
# never transitioned to the completed state, while SQL (int IDs) worked.

from types import SimpleNamespace
from datetime import datetime as _dt


def _firestore_shaped_session(status="running", done=0, total=0):
    now = _dt.utcnow()
    return SimpleNamespace(
        id="UvtcJfJfv6jnQm2c0OjW",
        target_url="https://xploiter.onrender.com",
        status=status,
        scan_start_time=now,
        scan_end_time=now if status != "running" else None,
        updated_at=now,
        progress_updated_at=now,
        progress_done=done,
        progress_total=total,
        progress_stage="Testing endpoints" if status == "running" else "",
        overall_risk_score=10.0,
        overall_severity="LOW",
        total_endpoints_found=5,
        total_vulnerabilities_found=1,
        endpoints=[],
        skipped_endpoints=None,
        user_id=None,
    )


@pytest.fixture()
def firestore_shape(monkeypatch):
    import dashboard.routes as routes

    state = {"session": _firestore_shaped_session()}

    def fake_get(session_id, user_id):
        assert str(session_id) == state["session"].id
        return state["session"]

    monkeypatch.setattr(routes, "get_session_for_user", fake_get)
    monkeypatch.setattr(routes, "get_session_findings", lambda sid: [])
    return state


def test_results_page_quotes_string_session_id(app, firestore_shape):
    client = app.test_client()
    resp = client.get("/results/UvtcJfJfv6jnQm2c0OjW")
    assert resp.status_code == 200
    html = resp.data.decode()
    # The poll script must receive a valid JS string, not a bare identifier.
    assert 'var sessionId = "UvtcJfJfv6jnQm2c0OjW";' in html
    assert "var sessionId = UvtcJfJfv6jnQm2c0OjW;" not in html


def test_new_scan_template_quotes_string_id():
    src = (REPO_ROOT / "dashboard" / "templates" / "new_scan.html").read_text()
    assert "running_scan.id | tojson" in src
    assert "var sid = {{ running_scan.id }};" not in src


def test_poll_api_reports_complete_with_totals_for_firestore_shape(app, firestore_shape):
    firestore_shape["session"] = _firestore_shaped_session(
        status="complete", done=5, total=5)
    client = app.test_client()
    resp = client.get("/api/sessions/UvtcJfJfv6jnQm2c0OjW")
    assert resp.status_code == 200
    sess = resp.get_json()["session"]
    assert sess["scan_status"] == "complete"
    assert sess["overall_risk_score"] == 10.0
    assert sess["total_vulnerabilities_found"] == 1
    assert sess["progress_done"] == 5 and sess["progress_total"] == 5


# --- Placeholder content + guide label ------------------------------------

def test_public_pages_have_no_placeholders(app):
    client = app.test_client()
    for path in ["/about", "/contact", "/"]:
        resp = client.get(path)
        assert resp.status_code == 200, path
        html = resp.data.decode()
        for marker in ["[Support email address]", "[Mission statement",
                       "[Short description]", "[Expected response time]",
                       "support@example.com", "[Company name]"]:
            assert marker not in html, (path, marker)
    about = client.get("/about").data.decode()
    assert "three detection layers" in about
    # Scoring truth (2026-12-04 integration): Layer 1 proof decides the
    # verdict; the AI layers add a bounded corroboration contribution.
    assert "The verdict comes from the proof-verified signature rules alone" in about
    assert "corroboration contribution" in about
    assert "advisory scores only" not in about
    assert "scores every response through three detection layers" not in about


def test_sql_injection_owasp_label():
    from dashboard.vuln_guide_content import get_check
    assert get_check("sql-injection")["owasp"] == "A03:2021 Injection"


def test_login_signin_has_anti_wedge_watchdog():
    src = (REPO_ROOT / "dashboard" / "templates" / "login.html").read_text()
    assert "45000" in src  # watchdog timeout present
    assert "auth/timeout" in src
    assert "auth/operation-not-allowed" in src
