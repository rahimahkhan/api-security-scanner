import io, json, uuid
import pytest
from core.openapi_import import parse_openapi_spec, OpenAPIImportError
from dashboard.app import create_app
from dashboard.manual_verify import manual_verify_steps
from database.db import get_or_create_firebase_user, save_scan_session, set_user_role

SPEC = {"openapi": "3.0.0", "servers": [{"url": "https://other.example/api"}],
        "paths": {"/users/{id}": {"get": {"parameters": [{"name": "q", "in": "query"}]}},
                  "/login": {"post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"username": {}, "password": {}}}}}}}}}}

def test_openapi_import_extracts_endpoints_on_authorized_target():
    eps = parse_openapi_spec(json.dumps(SPEC), "https://api.example.com")
    assert {(e["method"], e["url"]) for e in eps} == {
        ("GET", "https://api.example.com/api/users/1"),
        ("POST", "https://api.example.com/api/login")}
    assert eps[0]["query_fields"] == ["q"]
    assert eps[1]["json_fields"] == ["username", "password"]

def test_openapi_import_yaml_and_rejects_invalid():
    eps = parse_openapi_spec("openapi: 3.0.0\npaths:\n  /orders:\n    get: {}\n", "https://api.example.com")
    assert eps[0]["url"] == "https://api.example.com/orders"
    with pytest.raises(OpenAPIImportError):
        parse_openapi_spec('{"hello": "world"}', "https://api.example.com")
    with pytest.raises(OpenAPIImportError):
        parse_openapi_spec("not a spec", "https://api.example.com")

def test_imported_endpoints_feed_discovery():
    from core.discovery import EndpointDiscovery
    eps = parse_openapi_spec(SPEC, "https://api.example.com")
    d = EndpointDiscovery("https://api.example.com", imported_endpoints=eps)
    d._discover_openapi_specs = lambda: None
    d._crawl_page = lambda *a, **k: None
    d._probe_common_paths = lambda: None
    found = d.discover()
    assert {(e["method"], e["url"]) for e in found} == {(e["method"], e["url"]) for e in eps}

def test_manual_verify_steps_per_category():
    assert any("script" in s for s in manual_verify_steps("Reflected XSS", "GET /api/search", "q"))
    assert any("another user" in s for s in manual_verify_steps("BOLA / IDOR", "GET /api/users/{id}", "id"))
    assert manual_verify_steps("CORS policy")[-1].startswith("After the fix")

def _app(auth=True):
    app = create_app(); app.config["TESTING"] = True
    if auth: app.config["DASHBOARD_AUTH_ENABLED"] = True
    return app

def test_public_nav_and_no_pricing_or_owasp_claim():
    client = _app().test_client()
    home = client.get("/").data
    for marker in (b"Why Xploiter", b"How it works", b"Log in", b"Sign up", b"Get Started", b"Dashboard"):
        assert marker in home
    assert b"Pricing" not in home and b"OWASP API Top 10" not in home
    assert client.get("/pricing").status_code == 404

def test_finding_sidebar_empty_state():
    client = _app(auth=False).test_client()
    res = client.get("/finding")
    assert res.status_code in (200, 302)

def test_admin_requires_saved_admin_role():
    tag = uuid.uuid4().hex[:8]
    user = get_or_create_firebase_user(f"fb-adm-{tag}", f"adm{tag}@gmail.com", f"adm_{tag}")
    client = _app().test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = user.id; sess["username"] = user.username
    assert client.get("/admin").status_code == 403
    assert set_user_role(user.id, "admin")
    assert client.get("/admin").status_code == 200
    assert client.get("/admin/users").status_code == 200

def test_scan_upload_invalid_openapi_rejected(monkeypatch):
    import dashboard.routes as routes
    monkeypatch.setattr(routes, "_get_validate_target_url", lambda: (lambda u: (True, u)))
    client = _app(auth=False).test_client()
    res = client.post("/scan", data={"target_url": "https://api.example.com", "authorized": "yes", "test_environment_confirmed": "yes",
        "openapi_file": (io.BytesIO(b'{"hello":1}'), "spec.json")}, content_type="multipart/form-data")
    assert res.status_code == 400
    assert b"not an OpenAPI" in res.data

def test_live_preview_corrections():
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    landing = (root / "dashboard/templates/landing.html").read_text()
    public = (root / "dashboard/templates/base_public.html").read_text()
    css = (root / "dashboard/static/css/style.css").read_text()
    assert "Open app" not in public
    assert "Log in" in public and "Sign up" in public
    # Reports frame is an accurate HTML preview, not the Dashboard screenshot
    assert landing.count("step4-toprisks") == 1
    assert "step3-progress" not in landing
    for fmt in ("PDF", "JSON", "HTML", "SARIF"):
        assert fmt in landing
    # Visible selected states + logo theme colours + capped tilted frames
    assert ".sidebar a.active{background:#1d4ed8!important;color:#fff!important" in css
    assert '[data-theme="dark"] .public-nav .links a.active{background:#1d4ed8;color:#fff}' in css
    assert '[data-theme="dark"] .logo,[data-theme="dark"] .wordmark.logo{color:#fff!important}' in css
    assert ".screen-frame-wide{max-width:860px" in css

def test_hover_dark_sidebar_and_profile_menu():
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    base = (root / "dashboard/templates/base_app.html").read_text()
    css = (root / "dashboard/static/css/style.css").read_text()
    js = (root / "dashboard/static/js/dashboard.js").read_text()
    settings = (root / "dashboard/templates/settings.html").read_text()
    account = (root / "dashboard/templates/account.html").read_text()
    # Profile dropdown with Account/Settings/Log out, aria + Escape
    assert 'id="account-btn"' in base and 'aria-expanded="false"' in base
    assert "dashboard.my_account" in base and "dashboard.settings" in base and "dashboard.logout" in base
    assert 'setAttribute("aria-expanded"' in js and '"Escape"' in js
    # Settings removed from left sidebar (only dropdown + mobile sheet keep it)
    sidebar = base.split('<aside class="sidebar"')[1].split('</aside>')[0]
    assert "Settings" not in sidebar
    # Password change lives on Account, not Settings
    assert 'id="change-pass"' in account and 'id="change-pass"' not in settings
    assert "Member since" in account
    # Hover blue/white + dark sidebar white text
    assert '[data-theme="dark"] .sidebar a{color:#fff!important}' in css
    assert ".btn:hover" in css and ".sidebar a:hover" in css and "background:#1d4ed8!important;color:#fff!important" in css

def test_account_page_ok():
    client = _app(auth=False).test_client()
    assert client.get("/account").status_code in (200, 302)

def test_how_it_works_matches_prototype():
    import pathlib
    root = pathlib.Path(__file__).resolve().parents[1]
    how = (root / "dashboard/templates/how_it_works.html").read_text()
    css = (root / "dashboard/static/css/style.css").read_text()
    js = (root / "dashboard/static/js/dashboard.js").read_text()
    for marker in ("Where proof sits in the flow","Architecture","Inside a scan",
                   "Interface","Scanner Engine","Database","Target API",
                   "Proof Verification","OpenAPI discovery","arch-tabs","nodex"):
        assert marker in how
    assert ".reveal{" in css and "IntersectionObserver" in js
    client = _app().test_client()
    assert client.get("/how-it-works").status_code == 200

def test_login_signup_forms_shown_logged_out_and_logged_in():
    app = _app()
    client = app.test_client()
    for path in ("/login", "/signup", "/forgot-password"):
        assert client.get(path).status_code == 200
    with client.session_transaction() as sess:
        sess["user_id"] = 1
    for path in ("/login", "/signup", "/forgot-password"):
        res = client.get(path)
        assert res.status_code == 200, path
