"""Demo login removed in finalized prototype implementation."""
from dashboard.app import create_app

def _client():
    app = create_app(); app.config["TESTING"] = True
    app.config["DASHBOARD_AUTH_ENABLED"] = True
    return app.test_client()

def test_no_demo_login():
    client = _client()
    page = client.get("/login")
    assert b"demo-btn" not in page.data
    assert b"Try the demo account" not in page.data
    assert client.post("/api/auth/demo", json={}).status_code == 404
