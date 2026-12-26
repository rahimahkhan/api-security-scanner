from core.target_validation import sanitize_url_for_storage, sanitize_urls_in_text
from dashboard.app import create_app
from database.db import save_scan_session, save_endpoint, get_session
from main import _target_access_failure
from core.rate_limit import _limiter


def test_api_scan_requires_authorization(monkeypatch):
    _limiter.reset()
    app = create_app(); app.config["TESTING"] = True
    client = app.test_client(); calls = []
    monkeypatch.setattr("dashboard.routes._launch_background_scan", lambda *a, **k: calls.append(a) or 123)
    for payload in ({"target_url": "http://example.test"},
                    {"target_url": "http://example.test", "authorized": False},
                    {"target_url": "http://example.test", "authorized": "no"}):
        assert client.post("/api/scan", json=payload).status_code == 400
    assert calls == []
    ok = client.post("/api/scan", json={"target_url": "http://example.test", "authorized": True, "test_environment_confirmed": True})
    assert ok.status_code == 202 and len(calls) == 1
    _limiter.reset()


def test_sanitize_url_for_storage():
    raw = "https://user:synthetic-pass@example.test:8443/api/items?token=synthetic-token#frag"
    clean = sanitize_url_for_storage(raw)
    assert clean == "https://example.test:8443/api/items"
    assert "synthetic" not in clean
    assert sanitize_url_for_storage("https://[::1]:8443/a?x=1") == "https://[::1]:8443/a"
    assert sanitize_url_for_storage("not a url?token=synthetic") == ""
    assert "synthetic" not in sanitize_urls_in_text(f"see {raw}")


def test_stored_session_and_endpoint_urls_are_sanitized():
    raw = "https://user:synthetic-pass@example.test/api?token=synthetic-token"
    session = save_scan_session(target_url=raw, status="complete")
    assert session.target_url == "https://example.test/api"
    endpoint = save_endpoint(session.id, raw, "GET")
    assert endpoint.url == "https://example.test/api"
    assert get_session(session.id).target_url == "https://example.test/api"


def test_target_access_failure_classification():
    assert "unreachable" in _target_access_failure([0, 408]).lower()
    assert "authentication rejected" in _target_access_failure([401, 403]).lower()
    assert _target_access_failure([401, 200]) is None
    assert _target_access_failure([0, 200]) is None
    assert _target_access_failure([]) is None
