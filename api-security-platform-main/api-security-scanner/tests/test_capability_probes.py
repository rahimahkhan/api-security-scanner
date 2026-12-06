"""Capability proof probes (capabilities round, 2026-12-07).

Tickets CT-1..CT-8 from the accuracy round (guide 7.6). The doctrine
is unchanged: each capability Confirms ONLY on its full multi-step
demonstration; every weaker outcome is a Suspected lead naming the
failed beat, or no finding at all. These tests pin both directions —
the positive demonstration AND the negative cases (escaped marker,
missing before/after beat, empty leak source, sanitized DOM flow)
that must never Confirm.
"""
import base64
import json
import logging

from detection.signature import SignatureDetector

logging.disable(logging.CRITICAL)

HTML = {"content-type": "text/html"}
JSON_H = {"content-type": "application/json"}


def _resp(status, body, headers=None, url="http://t/"):
    return {"status_code": status, "response_body": body,
            "response_size": len(body), "response_time": 0.05,
            "response_headers": headers or HTML, "request_headers": {},
            "url": url, "error": None}


def _analyze(**telemetry):
    det = SignatureDetector()
    tele = {"url": "http://t/x", "payload": "p", "status_code": 200,
            "response_size": 100, "response_headers": HTML,
            "response_body": "<html>ok</html>", "response_time": 0.05}
    tele.update(telemetry)
    return det.analyze(tele, baseline_telemetry={
        "status_code": 200, "response_size": 10,
        "response_body": "ok", "response_time": 0.05})


# ------------------------------------------------------- grading gates --

def test_stored_xss_confirms_only_when_marker_rendered_unescaped():
    out = _analyze(stored_xss_probe=True, stored_marker_verified=True)
    assert out["attack_type"] == "XSS"
    assert out["finding_status"] == "Confirmed" and out["has_proof"]
    out = _analyze(stored_xss_probe=True, stored_marker_verified=False,
                   capability_failure="marker rendered ESCAPED")
    assert out["finding_status"] == "Suspected" and not out["has_proof"]
    assert "ESCAPED" in out["proof_of_concept"]


def test_dom_xss_confirms_only_on_verified_trace():
    out = _analyze(dom_xss_probe=True, dom_flow_verified=True,
                   dom_trace_summary="location.search reaches innerHTML")
    assert out["finding_status"] == "Confirmed" and out["has_proof"]
    out = _analyze(dom_xss_probe=True, dom_flow_verified=False)
    assert out["finding_status"] == "Suspected" and not out["has_proof"]


def test_waf_bypass_needs_blocked_control_and_reflected_shape():
    out = _analyze(waf_bypass_probe=True, bypass_reflected_verified=True,
                   script_control_blocked=True)
    assert out["finding_status"] == "Confirmed" and out["has_proof"]
    # Reflection without the blocked plain-script control is not the
    # bypass demonstration — it must not Confirm via this probe.
    out = _analyze(waf_bypass_probe=True, bypass_reflected_verified=True,
                   script_control_blocked=False)
    assert out["finding_status"] == "Suspected" and not out["has_proof"]
    out = _analyze(waf_bypass_probe=True, bypass_reflected_verified=False,
                   script_control_blocked=True)
    assert out["finding_status"] == "Suspected" and not out["has_proof"]


def test_second_order_confirms_only_on_full_chain():
    out = _analyze(second_order_probe=True, chain_verified=True)
    assert out["finding_status"] == "Confirmed" and out["has_proof"]
    out = _analyze(second_order_probe=True, chain_verified=False)
    assert out["finding_status"] == "Suspected" and not out["has_proof"]


def test_mass_assignment_flow_needs_the_after_beat():
    out = _analyze(mass_assignment_flow_probe=True,
                   privilege_change_verified=True)
    assert out["attack_type"] == "Mass_Assignment"
    assert out["finding_status"] == "Confirmed" and out["has_proof"]
    assert out["points"] == 45
    out = _analyze(mass_assignment_flow_probe=True,
                   privilege_change_verified=False,
                   capability_failure="protected resource still refused after")
    assert out["finding_status"] == "Suspected" and not out["has_proof"]


def test_idor_leak_and_verb_tamper_gates():
    out = _analyze(idor_leak_probe=True, leak_replay_verified=True)
    assert out["attack_type"] == "BOLA_IDOR"
    assert out["finding_status"] == "Confirmed" and out["has_proof"]
    out = _analyze(idor_leak_probe=True, leak_replay_verified=False)
    assert out["finding_status"] == "Suspected" and not out["has_proof"]
    out = _analyze(verb_tamper_probe=True, verb_disclosure_verified=True)
    assert out["finding_status"] == "Confirmed" and out["has_proof"]
    out = _analyze(verb_tamper_probe=True, verb_disclosure_verified=False)
    assert out["finding_status"] == "Suspected" and not out["has_proof"]


# ------------------------------------------------------------ CT-3 tracer --

_S14_SCRIPT = """
function doSearchQuery(query) {
  const msgBox = document.getElementById("searchMessage");
  let normalized = query.replace(/x/g, "y");
  msgBox.innerHTML = '<div>' + normalized + '</div>';
}
document.addEventListener("DOMContentLoaded", () => {
  const params = new URLSearchParams(window.location.search);
  const query = params.get("search") || params.get("tab");
  doSearchQuery(query);
});
"""


def test_dom_tracer_finds_location_to_innerhtml_flow():
    from core.capability_probes import trace_dom_flow
    flow = trace_dom_flow(_S14_SCRIPT)
    assert flow is not None
    assert flow["sink"] == "innerHTML"
    assert "location" in flow["source"] or "URLSearchParams" in flow["source"]


def test_dom_probe_skips_framework_bundles_and_dedupes_routes():
    from core.capability_probes import probe_dom_xss
    flow_script = ("<script>var q = new URLSearchParams(location.search);"
                   "document.getElementById('m').innerHTML = q.get('x');</script>")
    page = _resp(200, f"<html>{flow_script}</html>", url="http://t/")
    ctx = _ctx(FakeEngine({}), pages={"http://t/": page})
    results = probe_dom_xss(ctx)
    assert len(results) == 1
    assert results[0]["telemetry"]["dom_flow_verified"] is True
    # A bundle-sized script is out of scope for the static tracer,
    # even with a textbook flow inside it (the duck-store regression:
    # a 643KB React bundle Confirmed on every SPA route).
    big = "<script>" + ("var a=1;" * 20000) + \
        "var q = new URLSearchParams(location.search);" \
        "document.getElementById('m').innerHTML = q.get('x');</script>"
    page2 = _resp(200, f"<html>{big}</html>", url="http://t/")
    ctx2 = _ctx(FakeEngine({}), pages={"http://t/": page2})
    assert probe_dom_xss(ctx2) == []


def test_dom_tracer_respects_sanitizer_and_safe_sinks():
    from core.capability_probes import trace_dom_flow
    sanitized = _S14_SCRIPT.replace(
        "let normalized = query.replace(/x/g, \"y\");",
        "let normalized = DOMPurify.sanitize(query);")
    assert trace_dom_flow(sanitized) is None
    safe_sink = _S14_SCRIPT.replace("msgBox.innerHTML =", "msgBox.textContent =")
    assert trace_dom_flow(safe_sink) is None
    no_source = "el.innerHTML = '<b>static</b>';"
    assert trace_dom_flow(no_source) is None


# ------------------------------------------------------------- fake target --

class FakeEngine:
    """Route-table request engine for capability flow tests."""

    def __init__(self, routes):
        self.routes = routes  # {(method, url): fn(call) -> resp}
        self.calls = []

    def send_request(self, method, url, payload=None, custom_headers=None,
                     json_payload=None, query_params=None, form_data=None,
                     follow_redirects=True):
        call = {"method": method, "url": url, "payload": payload,
                "query_params": query_params, "form_data": form_data,
                "json_payload": json_payload}
        self.calls.append(call)
        fn = self.routes.get((method, url))
        if fn is None:
            return _resp(404, "not found", url=url)
        return fn(call)


def _ctx(engine, forms=None, links=None, pages=None, discovered=None):
    from core.capability_probes import CapabilityContext
    ctx = CapabilityContext("http://t", engine, discovered or [])
    ctx.forms = forms or []
    ctx.links = links or []
    ctx.pages = pages or {}
    return ctx


def test_chain_shapes_cover_positions_and_privilege_fillers():
    from core.capability_probes import _chain_shapes
    marker = "<svg onload=alert(1)>ZZCHTOK"
    shapes = _chain_shapes(3, marker)
    # Marker leads the field literal (position 1).
    assert any(s.startswith(marker + "'") for s in shapes)
    # Marker as a later tuple literal (positions 2 and 3).
    assert any(f"'{marker}'" in s for s in shapes)
    # Privilege-shaped trailing fillers for the gated reading page —
    # including when the marker sits mid-tuple (regression: the priv
    # styling once edited a slice copy and silently vanished for
    # every position past the first).
    assert any("'CRITICAL'" in s and ", 1) -- " in s for s in shapes)
    big = _chain_shapes(5, marker)
    assert any(f"'{marker}'" in s and "'CRITICAL'" in s and ", 1) -- " in s
               for s in big)
    # Every shape closes the tuple and comments out the remainder.
    assert all(s.endswith(") -- ") for s in shapes)


# ------------------------------------------------------------------ CT-2 --

def _stored_app(escape):
    entries = []

    def listing(call):
        rendered = []
        for e in entries:
            rendered.append(e.replace("<", "&lt;").replace('"', "&quot;")
                            if escape else e)
        body = ("<html><form action='/feedback' method='POST'>"
                "<input name='author'><textarea name='comment'></textarea>"
                "</form><div id='list'>" + "\n".join(rendered) + "</div></html>")
        return _resp(200, body, url="http://t/")

    def submit(call):
        data = call["form_data"] or {}
        entries.append(data.get("comment", ""))
        entries.append(data.get("author", ""))
        return _resp(200, "ok", url="http://t/feedback")

    engine = FakeEngine({("GET", "http://t/"): listing,
                         ("POST", "http://t/feedback"): submit})
    form = {"action": "http://t/feedback", "method": "POST",
            "fields": {"author": ("text", ""), "comment": ("textarea", "")},
            "page": "http://t/"}
    return engine, form


def test_stored_flow_confirms_when_marker_unescaped_on_listing():
    from core.capability_probes import probe_stored_xss
    engine, form = _stored_app(escape=False)
    ctx = _ctx(engine, forms=[form])
    results = probe_stored_xss(ctx)
    assert results, "expected a capability result"
    tele = results[0]["telemetry"]
    assert tele["stored_marker_verified"] is True
    out = _analyze(**{k: v for k, v in tele.items()
                      if k in ("stored_xss_probe", "stored_marker_verified")})
    assert out["finding_status"] == "Confirmed"


def test_stored_flow_never_confirms_when_marker_escaped():
    from core.capability_probes import probe_stored_xss
    engine, form = _stored_app(escape=True)
    ctx = _ctx(engine, forms=[form])
    results = probe_stored_xss(ctx)
    for r in results:
        assert r["telemetry"].get("stored_marker_verified") is not True
    assert results and "ESCAPED" in results[0]["telemetry"]["capability_failure"]


# ------------------------------------------------------------------ CT-6 --

_PROFILE_HTML = """
<html><form action="/profile" method="POST">
<input name="full_name" value="Carlos Rivera">
<input name="phone" value="+1-555-0142">
</form>
<script>
const payload = { user_id: 102,
  full_name: document.getElementById("full_name").value,
  phone: document.getElementById("phone").value };
fetch("/api/user/profile/update", { method: "POST",
  headers: {"Content-Type": "application/json"},
  body: JSON.stringify(payload) });
</script></html>
"""


def _mass_app(grant):
    state = {"admin": False}

    def profile(call):
        return _resp(200, _PROFILE_HTML, url="http://t/profile")

    def update(call):
        if grant and (call["json_payload"] or {}).get("role") == "admin":
            state["admin"] = True
        return _resp(200, '{"success": true}', JSON_H, "http://t/api/user/profile/update")

    def admin(call):
        if state["admin"]:
            return _resp(200, "<html>Admin Dashboard — all users</html>",
                         url="http://t/admin/dashboard")
        return _resp(403, "<html>403 Forbidden</html>", url="http://t/admin/dashboard")

    engine = FakeEngine({
        ("GET", "http://t/profile"): profile,
        ("POST", "http://t/api/user/profile/update"): update,
        ("GET", "http://t/admin/dashboard"): admin,
    })
    form = {"action": "http://t/profile", "method": "POST",
            "fields": {"full_name": ("text", "Carlos Rivera"),
                       "phone": ("text", "+1-555-0142")},
            "page": "http://t/profile"}
    ctx = _ctx(engine, forms=[form], links=["http://t/admin/dashboard"],
               pages={"http://t/profile": _resp(200, _PROFILE_HTML, url="http://t/profile")})
    return engine, ctx


def test_mass_assignment_flow_confirms_on_three_beats():
    from core.capability_probes import probe_mass_assignment
    _engine, ctx = _mass_app(grant=True)
    results = probe_mass_assignment(ctx)
    assert results and results[0]["telemetry"]["privilege_change_verified"] is True


def test_mass_assignment_flow_stays_suspected_without_after_beat():
    from core.capability_probes import probe_mass_assignment
    _engine, ctx = _mass_app(grant=False)
    results = probe_mass_assignment(ctx)
    assert results, "accepted-but-unopened update should still record a lead"
    tele = results[0]["telemetry"]
    assert tele["privilege_change_verified"] is False
    out = _analyze(**{k: v for k, v in tele.items() if k in (
        "mass_assignment_flow_probe", "privilege_change_verified",
        "capability_failure")})
    assert out["finding_status"] == "Suspected"


# ------------------------------------------------------------------ CT-8 --

def test_verb_tamper_confirms_when_ruder_method_discloses():
    from core.capability_probes import probe_verb_tamper
    home = ("<html><script>fetch(\"/api/workspaces/tenant-12-carlos/settings\", "
            "{method: \"PUT\"});</script>"
            "<p>Switch workspace: tenant-99-enterprise</p></html>")
    own = json.dumps({"tenant": {"tenant_id": "tenant-12-carlos",
                                 "region": "us-east-1",
                                 "master_secret_key": "sec_own"}})
    cross = json.dumps({"tenant": {"tenant_id": "tenant-99-enterprise",
                                   "region": "eu-west-1",
                                   "master_secret_key": "sec_other"}})
    engine = FakeEngine({
        ("GET", "http://t/api/workspaces/tenant-12-carlos/settings"):
            lambda c: _resp(200, own, JSON_H, c["url"]),
        ("GET", "http://t/api/workspaces/tenant-99-enterprise/settings"):
            lambda c: _resp(403, '{"error": "403 Forbidden: Cross-tenant read denied"}', JSON_H, c["url"]),
        ("PATCH", "http://t/api/workspaces/tenant-99-enterprise/settings"):
            lambda c: _resp(200, cross, JSON_H, c["url"]),
        ("PUT", "http://t/api/workspaces/tenant-99-enterprise/settings"):
            lambda c: _resp(200, cross, JSON_H, c["url"]),
    })
    ctx = _ctx(engine,
               pages={"http://t/": _resp(200, home, url="http://t/")},
               discovered=[{"url": "http://t/api/workspaces/tenant-12-carlos/settings",
                            "method": "GET"}])
    results = probe_verb_tamper(ctx)
    assert results and results[0]["telemetry"]["verb_disclosure_verified"] is True


# ------------------------------------------------------------------ CT-7 --

def test_idor_leak_replay_and_empty_feed_honesty():
    from core.capability_probes import probe_idor_leak
    cross_uuid = "11111111-2222-3333-4444-555555555555"
    own_uuid = "99999999-8888-7777-6666-555555555555"
    token = base64.b64encode(json.dumps(
        {"document_id": cross_uuid, "actor": "cso"}).encode()).decode()
    feed = json.dumps({"feed": [{"telemetry_token": token}]})
    record = json.dumps({"title": "CSO Audit Report", "owner": "CSO",
                         "uuid": cross_uuid, "clearance": "TOP SECRET",
                         "body": "classified contents here"})
    engine = FakeEngine({
        ("GET", "http://t/api/public/audit-feed"):
            lambda c: _resp(200, feed, JSON_H, c["url"]),
        ("GET", f"http://t/documents/{cross_uuid}"):
            lambda c: _resp(200, record, JSON_H, c["url"]),
        ("GET", f"http://t/documents/{own_uuid}"):
            lambda c: _resp(200, record.replace(cross_uuid, own_uuid), JSON_H, c["url"]),
    })
    pages = {"http://t/vault": _resp(
        200, f"<html>my doc {own_uuid}</html>", url="http://t/vault")}
    ctx = _ctx(engine, pages=pages,
               discovered=[{"url": "http://t/api/public/audit-feed", "method": "GET"},
                           {"url": f"http://t/documents/{own_uuid}", "method": "GET"}])
    results = probe_idor_leak(ctx)
    assert results and results[0]["telemetry"]["leak_replay_verified"] is True

    # Empty leak source: no identifiers, no chain, NO finding at all.
    empty = FakeEngine({
        ("GET", "http://t/api/public/audit-feed"):
            lambda c: _resp(200, '{"feed": []}', JSON_H, c["url"]),
    })
    ctx2 = _ctx(empty, pages=pages,
                discovered=[{"url": "http://t/api/public/audit-feed", "method": "GET"},
                            {"url": f"http://t/documents/{own_uuid}", "method": "GET"}])
    assert probe_idor_leak(ctx2) == []


# ------------------------------------------------------------------ CT-1 --

_ERR = ('Traceback: sqlalchemy.exc.OperationalError: '
        '(sqlite3.OperationalError) unrecognized token: "\'"')
_HEALTHY = '{"ok": true}'


def test_performed_error_surface_gets_annotated_lead():
    from main import verify_sql_error_proof

    class Engine:
        def __init__(self, bodies):
            self.bodies = list(bodies)

        def send_request(self, method, url, payload=None, custom_headers=None,
                         json_payload=None, query_params=None, form_data=None,
                         follow_redirects=True):
            return {"status_code": 500, "response_body": self.bodies.pop(0),
                    "response_time": 0.05, "error": None}

    det = SignatureDetector()
    req = {"url": "http://t/s?q='", "payload": "'", "attack_category": "SQL_Injection",
           "status_code": 500, "response_size": len(_ERR),
           "response_headers": {"content-type": "text/html"},
           "response_body": _ERR, "response_time": 0.05}
    base = {"status_code": 200, "response_size": len(_HEALTHY),
            "response_body": _HEALTHY, "response_time": 0.05,
            "response_headers": {"content-type": "application/json"}}
    sig = det.analyze(req, baseline_telemetry=base)
    assert sig["finding_status"] == "Confirmed"
    # repeat errors (same), ordinary control clean, balanced-quote
    # control errors with the SAME fingerprint -> performed surface.
    engine = Engine([_ERR, _HEALTHY, _ERR])
    out = verify_sql_error_proof(
        engine, det, sig, {"type": "SQL_Injection_GET"}, "GET",
        "http://t/s?q='", "'", None, {"q": "'"}, None, None, req, base)
    assert out["finding_status"] == "Suspected"
    assert out.get("performed_error_surface") is True
    assert "error surface appears simulated" in out["proof_of_concept"]
