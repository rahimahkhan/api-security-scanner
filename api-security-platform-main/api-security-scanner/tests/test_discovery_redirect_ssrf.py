"""Discovery must SSRF-validate every redirect hop, like probe requests do.

A public target must not be able to bounce endpoint discovery (OpenAPI
probing, crawling, JS fetching, common-path probing) into private,
loopback, link-local or cloud-metadata addresses.
"""
import httpx
import pytest

import core.discovery as discovery_module
from core.discovery import EndpointDiscovery

# Literal public IP: avoids DNS (sandbox resolvers can return benchmarking
# ranges that ipaddress rightly classifies as private).
PUBLIC = "https://93.184.216.34"
PUBLIC_HOST = "93.184.216.34"

PRIVATE_DESTINATIONS = [
    "http://10.0.0.5/admin",            # RFC1918 private
    "http://127.0.0.1:8080/admin",      # loopback
    "http://169.254.1.1/admin",         # link-local
    "http://169.254.169.254/latest/meta-data/",  # cloud metadata
    "http://[::1]/admin",               # IPv6 loopback
]


@pytest.fixture(autouse=True)
def _no_private_lab_override(monkeypatch):
    monkeypatch.delenv("ALLOW_PRIVATE_SCAN_TARGETS", raising=False)


def _install_transport(monkeypatch, handler):
    """Route discovery's httpx clients through a MockTransport handler."""
    requested = []

    def recording_handler(request):
        requested.append(str(request.url))
        return handler(request)

    def fake_build_client(client_cls=httpx.Client, **kwargs):
        kwargs.pop("trust_env", None)
        return client_cls(transport=httpx.MockTransport(recording_handler), **kwargs)

    monkeypatch.setattr(discovery_module, "build_client", fake_build_client)
    return requested


@pytest.mark.parametrize("destination", PRIVATE_DESTINATIONS)
def test_crawl_redirect_to_private_is_never_fetched(monkeypatch, destination):
    def handler(request):
        if request.url.host == PUBLIC_HOST:
            return httpx.Response(302, headers={"Location": destination})
        return httpx.Response(200, text="<html>internal</html>",
                              headers={"Content-Type": "text/html"})

    requested = _install_transport(monkeypatch, handler)
    disc = EndpointDiscovery(base_url=PUBLIC, timeout=5, max_depth=0)
    disc._crawl_page(PUBLIC + "/", depth=0)

    assert all(PUBLIC_HOST in url for url in requested), requested
    assert disc.discovered_endpoints == []


@pytest.mark.parametrize("destination", PRIVATE_DESTINATIONS)
def test_openapi_redirect_to_private_is_never_fetched(monkeypatch, destination):
    def handler(request):
        if request.url.host == PUBLIC_HOST:
            return httpx.Response(302, headers={"Location": destination})
        return httpx.Response(200, json={"paths": {"/secret": {"get": {}}}})

    requested = _install_transport(monkeypatch, handler)
    disc = EndpointDiscovery(base_url=PUBLIC, timeout=5)
    disc._discover_openapi_specs()

    assert all(PUBLIC_HOST in url for url in requested), requested
    assert disc.discovered_endpoints == []


@pytest.mark.parametrize("destination", PRIVATE_DESTINATIONS)
def test_common_path_redirect_to_private_is_never_fetched(monkeypatch, destination):
    def handler(request):
        if request.url.host == PUBLIC_HOST:
            return httpx.Response(302, headers={"Location": destination})
        return httpx.Response(200, text="internal")

    requested = _install_transport(monkeypatch, handler)
    disc = EndpointDiscovery(base_url=PUBLIC, timeout=5)
    disc._probe_common_paths()

    assert all(PUBLIC_HOST in url for url in requested), requested
    assert disc.discovered_endpoints == []


def test_multi_hop_redirect_blocked_at_private_hop(monkeypatch):
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(302, headers={"Location": "/step2"})
        if request.url.path == "/step2":
            return httpx.Response(302, headers={"Location": "http://10.0.0.5/admin"})
        return httpx.Response(200, text="<html>internal</html>",
                              headers={"Content-Type": "text/html"})

    requested = _install_transport(monkeypatch, handler)
    disc = EndpointDiscovery(base_url=PUBLIC, timeout=5, max_depth=0)
    disc._crawl_page(PUBLIC + "/", depth=0)

    assert requested == [PUBLIC + "/", PUBLIC + "/step2"]
    assert disc.discovered_endpoints == []


def test_public_redirect_is_still_followed(monkeypatch):
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(302, headers={"Location": "/landing"})
        return httpx.Response(200, text="<html><body>ok</body></html>",
                              headers={"Content-Type": "text/html"})

    requested = _install_transport(monkeypatch, handler)
    disc = EndpointDiscovery(base_url=PUBLIC, timeout=5, max_depth=0)
    disc._crawl_page(PUBLIC + "/", depth=0)

    assert requested == [PUBLIC + "/", PUBLIC + "/landing"]
    assert [ep["url"] for ep in disc.discovered_endpoints] == [PUBLIC + "/"]


def test_js_script_redirect_to_private_is_never_fetched(monkeypatch):
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(
                200,
                text='<html><head><script src="/app.js"></script></head></html>',
                headers={"Content-Type": "text/html"},
            )
        if request.url.host == PUBLIC_HOST:
            return httpx.Response(302, headers={"Location": "http://127.0.0.1:9000/app.js"})
        return httpx.Response(200, text='fetch("/api/internal-secret")')

    requested = _install_transport(monkeypatch, handler)
    disc = EndpointDiscovery(base_url=PUBLIC, timeout=5, max_depth=0)
    disc._crawl_page(PUBLIC + "/", depth=0)

    assert all(PUBLIC_HOST in url for url in requested), requested
    assert all("internal-secret" not in ep["url"] for ep in disc.discovered_endpoints)
