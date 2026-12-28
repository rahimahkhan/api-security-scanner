"""Probe redirects must not forward scan credentials to a new trust boundary.

The request engine follows redirects manually for SSRF validation, so httpx's
own cross-host Authorization stripping never runs. These tests pin the manual
loop's behaviour: Authorization, X-API-Key and Cookie are stripped when the
hostname changes (subdomains included) or HTTPS downgrades to HTTP, retained
for same-host redirects, and never re-added on a later hop back.
"""
import asyncio

import httpx
import pytest

import core.request_engine as re_mod
import core.target_validation as tv_mod
from core.request_engine import RequestEngine

CREDENTIAL_HEADERS = ("authorization", "x-api-key", "cookie")


@pytest.fixture(autouse=True)
def _public_hosts(monkeypatch):
    monkeypatch.delenv("ALLOW_PRIVATE_SCAN_TARGETS", raising=False)
    monkeypatch.setattr(re_mod, "_host_resolves_to_public_ip", lambda host: True)
    monkeypatch.setattr(tv_mod, "_host_resolves_to_public_ip", lambda host: True)


def _install_transport(monkeypatch, routes):
    """Serve redirects from {path: location}; record (url, headers) per hop."""
    seen = []

    def handler(request):
        seen.append((str(request.url), request.headers))
        route = routes.get(request.url.path)
        if route:
            location, extra = route if isinstance(route, tuple) else (route, {})
            return httpx.Response(302, headers={"Location": location, **extra})
        return httpx.Response(200, text="ok", headers={"Content-Type": "text/plain"})

    def fake_build_client(client_cls=httpx.Client, **kwargs):
        kwargs.pop("trust_env", None)
        return client_cls(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(re_mod, "_build_client", fake_build_client)
    return seen


def _engine():
    # Lowercase/mixed-case credential names on purpose: stripping must be
    # case-insensitive. X-Trace is a non-credential header that must survive.
    return RequestEngine(timeout=1, headers={
        "authorization": "Bearer scan-token",
        "X-Api-Key": "scan-api-key",
        "cookie": "session=scan-session",
        "X-Trace": "keep-me",
    })


def _assert_credentials(headers, present):
    for name in CREDENTIAL_HEADERS:
        if present:
            assert name in headers, f"{name} should have been retained"
        else:
            assert name not in headers, f"{name} leaked across redirect"
    assert headers.get("x-trace") == "keep-me"


@pytest.mark.parametrize("destination", [
    "https://other.example.net/final",        # different host
    "https://cdn.api.example.test/final",     # subdomain of the target host
    "https://example.test/final",             # parent domain
    "http://api.example.test/final",          # HTTPS -> HTTP downgrade, same host
])
def test_sync_redirect_strips_credentials_across_trust_boundary(monkeypatch, destination):
    seen = _install_transport(monkeypatch, {"/start": destination})
    res = _engine().send_request("GET", "https://api.example.test/start")
    assert res["status_code"] == 200
    assert len(seen) == 2
    _assert_credentials(seen[0][1], present=True)
    _assert_credentials(seen[1][1], present=False)
    # Result telemetry reflects the final request actually sent.
    assert not any(k.lower() in CREDENTIAL_HEADERS for k in res["request_headers"])


@pytest.mark.parametrize("start,destination", [
    ("https://api.example.test/start", "https://api.example.test/final"),
    ("https://api.example.test/start", "/final"),                       # relative
    ("https://api.example.test/start", "https://api.example.test:8443/final"),  # port only
    ("http://api.example.test/start", "https://api.example.test/final"),        # upgrade
])
def test_sync_same_host_redirect_retains_credentials(monkeypatch, start, destination):
    seen = _install_transport(monkeypatch, {"/start": destination})
    res = _engine().send_request("GET", start)
    assert res["status_code"] == 200
    assert len(seen) == 2
    _assert_credentials(seen[1][1], present=True)


def test_sync_credentials_not_readded_when_redirect_returns(monkeypatch):
    seen = _install_transport(monkeypatch, {
        "/start": "https://other.example.net/mid",
        "/mid": "https://api.example.test/final",
    })
    res = _engine().send_request("GET", "https://api.example.test/start")
    assert res["status_code"] == 200
    assert len(seen) == 3
    _assert_credentials(seen[1][1], present=False)
    _assert_credentials(seen[2][1], present=False)


def test_sync_custom_authorization_stripped_cross_host(monkeypatch):
    # BOLA-style per-request attacker token via custom_headers.
    seen = _install_transport(monkeypatch, {"/start": "https://other.example.net/final"})
    engine = RequestEngine(timeout=1)
    res = engine.send_request(
        "GET", "https://api.example.test/start",
        custom_headers={"Authorization": "Bearer attacker-token"})
    assert res["status_code"] == 200
    assert seen[0][1].get("authorization") == "Bearer attacker-token"
    assert "authorization" not in seen[1][1]


@pytest.mark.parametrize("destination", [
    "https://other.example.net/final",
    "https://cdn.api.example.test/final",
    "http://api.example.test/final",
])
def test_async_redirect_strips_credentials_across_trust_boundary(monkeypatch, destination):
    seen = _install_transport(monkeypatch, {"/start": destination})
    res = asyncio.run(_engine().send_request_async("GET", "https://api.example.test/start"))
    assert res["status_code"] == 200
    assert len(seen) == 2
    _assert_credentials(seen[0][1], present=True)
    _assert_credentials(seen[1][1], present=False)


@pytest.mark.parametrize("destination", [
    "https://cdn.api.example.test/final",   # Domain cookie would match subdomain
    "http://api.example.test/final",        # non-Secure jar cookie over downgrade
])
def test_sync_cookie_jar_cleared_at_credential_boundary(monkeypatch, destination):
    # No explicit Cookie header: the only credential is a session cookie the
    # first hop sets into the client jar. It must not ride the redirect.
    seen = _install_transport(monkeypatch, {
        "/start": (destination,
                   {"Set-Cookie": "session=jar-session; Domain=example.test; Path=/"}),
    })
    engine = RequestEngine(timeout=1, headers={"X-Trace": "keep-me"})
    res = engine.send_request("GET", "https://api.example.test/start")
    assert res["status_code"] == 200
    assert len(seen) == 2
    assert "cookie" not in seen[1][1]


def test_async_same_host_redirect_retains_credentials(monkeypatch):
    seen = _install_transport(monkeypatch, {"/start": "https://api.example.test/final"})
    res = asyncio.run(_engine().send_request_async("GET", "https://api.example.test/start"))
    assert res["status_code"] == 200
    _assert_credentials(seen[1][1], present=True)
