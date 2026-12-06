"""Per-finding verification steps (2026-12-06).

Zohaib's rule: every finding must tell the user (a) why the issue
matters and (b) exactly how to verify it by hand — which page to
open, what to type/send where, what output proves the issue, and
what a safe page would show instead. The steps are mandatory, in
both Simple ("Verify it yourself") and Technical ("Reproduction")
variants. This file pins:

- completeness — every attack type in friendly_attacks.ATTACK_INFO
  (and every type the runtime code can store, enumerated the same
  way as test_friendly_attacks) has a template with both variants;
- template hygiene — step counts, non-empty expected/safe lines, no
  unknown placeholders, no raw machine tokens in the Simple wording;
- the builder — stored payload/evidence from the finding record win,
  canonical probe payloads fill the gap, passive findings say they
  are observational, unknown types fall back generically, and no
  rendered block ever leaks a "{placeholder}";
- the rendered pages — the finding detail page (the dedicated
  verification view) shows both blocks with the finding's own
  URL/payload substituted, the live view gets the same templates as
  an embedded JSON map plus the payload field on the polled API,
  and the HTML/PDF exports carry the reproduction block;
- the results list is COMPACT (2026-12-06 UX round, Zohaib's order):
  no verification steps, fix text or payloads render in the list —
  each attack is one collapsed row linking to its verification
  view. (PR #18 originally pinned the blocks inline on the results
  page; with 60+ findings the page became endless, so the contract
  changed and this file now pins the compact one.);
- the auth backdrop — login/signup keep their forms; the backdrop
  is a blurred, dimmed static snapshot of the real homepage
  (2026-12-06 UX round: Zohaib ordered the login page to look like
  the homepage behind the card — still no iframe of the live site).
"""
import ast
import json
import re
import uuid
from pathlib import Path

from dashboard.app import create_app
from dashboard.friendly_attacks import ATTACK_INFO
from dashboard.verification_steps import (
    SIMPLE_TITLE, TECHNICAL_TITLE, VERIFICATION, verification_for,
    verification_map,
)
from database.db import (
    SessionLocal, get_or_create_firebase_user, save_endpoint,
    save_finding, save_scan_session,
)
from database.models import User

ROOT = Path(__file__).resolve().parents[1]
_KNOWN_PLACEHOLDERS = {"url", "method", "param", "field", "payload",
                       "origin", "payload_url", "normal_url"}


# --- completeness -----------------------------------------------------------

def _ast_attack_types():
    """Same enumeration as test_friendly_attacks: every string the
    runtime code can place in attack_type / attack_category."""
    found = set()

    def consts(node):
        return {n.value for n in ast.walk(node)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)
                } - {"attack_type", "attack_category"}

    files = [ROOT / "main.py"]
    for folder in ("core", "detection", "dashboard", "database",
                   "reports", "tools"):
        files += sorted((ROOT / folder).glob("*.py"))
    for path in files:
        if path.name in ("friendly_attacks.py", "verification_steps.py"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if (isinstance(key, ast.Constant)
                            and key.value in ("attack_type", "attack_category")):
                        found |= consts(value)
            elif (isinstance(node, ast.keyword)
                    and node.arg in ("attack_type", "attack_category")):
                found |= consts(node.value)
            elif (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "get"
                    and node.args
                    and isinstance(node.args[0], ast.Constant)
                    and node.args[0].value in ("attack_type", "attack_category")):
                for extra in node.args[1:]:
                    found |= consts(extra)
            elif isinstance(node, ast.Assign):
                if any(isinstance(t, ast.Name) and t.id == "attack_type"
                       for t in node.targets):
                    found |= consts(node.value)
    return found - {""}


def test_every_attack_type_has_both_verification_variants():
    assert len(ATTACK_INFO) == 29
    missing = sorted(set(ATTACK_INFO) - set(VERIFICATION))
    assert not missing, (
        f"attack types without verification steps: {missing} — add "
        "them to dashboard/verification_steps.py VERIFICATION")
    for attack, entry in VERIFICATION.items():
        for variant in ("simple", "technical"):
            block = entry[variant]
            assert block["steps"], (attack, variant)
            assert block["expected"].strip(), (attack, variant)
            assert block["safe"].strip(), (attack, variant)


def test_codebase_attack_types_are_covered_via_the_friendly_table():
    # The friendly-attacks test forces every codebase type into
    # ATTACK_INFO; this test chains that guarantee to VERIFICATION.
    types = _ast_attack_types()
    assert types, "enumeration found nothing — the test itself is broken"
    uncovered = sorted(
        t for t in types if t in ATTACK_INFO and t not in VERIFICATION)
    assert not uncovered, f"codebase attack types unverified: {uncovered}"


# --- template hygiene ---------------------------------------------------------

def _strip_placeholders(text):
    return re.sub(r"\{[a-z_]+\}", "", text)


def test_template_hygiene():
    for attack, entry in VERIFICATION.items():
        simple = entry["simple"]
        # Simple steps: 3-5, plain language (no raw machine tokens
        # once the substituted values are removed).
        assert 3 <= len(simple["steps"]) <= 5, attack
        for text in simple["steps"] + [simple["expected"], simple["safe"]]:
            assert "_" not in _strip_placeholders(text), (attack, text)
        for variant in ("simple", "technical"):
            block = entry[variant]
            for text in block["steps"] + [block["expected"], block["safe"]]:
                used = set(re.findall(r"\{([a-z_]+)\}", text))
                assert used <= _KNOWN_PLACEHOLDERS, (attack, variant, used)
        # Query-mode Simple variants obey the same rules (2-5
        # steps: a link test needs fewer moves than a form test).
        query = entry.get("simple_query")
        if query:
            assert 2 <= len(query["steps"]) <= 5, attack
            for text in query["steps"] + [query["expected"],
                                          query["safe"]]:
                assert "_" not in _strip_placeholders(text), (attack, text)
                used = set(re.findall(r"\{([a-z_]+)\}", text))
                assert used <= _KNOWN_PLACEHOLDERS, (attack, used)


def test_observational_templates_say_so():
    for attack in ("Rate_Limit_Observation", "Security_Misconfiguration",
                   "Sensitive_Data_Exposure", "Verbose_Error_Exposure",
                   "CSRF", "Network_Error"):
        assert VERIFICATION[attack]["observational"], attack
        out = verification_for({"attack_type": attack,
                                "url": "http://x.test/a", "method": "GET"})
        assert "noticed this while testing" in out["simple"]["note"]
        assert "Observational finding" in out["technical"]["note"]


# --- builder ------------------------------------------------------------------

def test_builder_confirmed_finding_uses_stored_payload_and_evidence():
    """A GET finding's parameter rides in the URL, so since the
    2026-12-06 wording fix its steps are LINK steps: the stored
    payload appears in plain form in the Technical block and
    URL-encoded inside the complete test link in both blocks;
    the recorded evidence still outranks the template. (This
    finding used to render "the 'id' input field" — the exact
    wording Zohaib's duck-store report exposed as wrong for API
    endpoints.)"""
    out = verification_for({
        "attack_type": "SQL_Injection",
        "url": "http://t.test/posts/1?id=1",
        "method": "GET",
        "parameter": "id",
        "request_payload": "1' OR '1'='1",
        "finding_status": "Confirmed",
        "proof_detail": {"actual": "Response returned all 42 rows"},
    })
    link = "http://t.test/posts/1?id=1%27%20OR%20%271%27%3D%271"
    tech = out["technical"]
    assert link in tech["steps"][0]
    assert any("1' OR '1'='1" in s for s in tech["steps"])
    assert tech["expected"] == (
        "Evidence recorded by the scan: Response returned all 42 rows")
    simple = out["simple"]
    assert "address bar" in simple["steps"][0]
    assert link in simple["steps"][0]
    joined = " ".join(simple["steps"]).lower()
    assert "input field" not in joined
    assert "send the form" not in joined
    blob = json.dumps(out)
    assert not re.search(r"\{[a-z_]+\}", blob), blob


def test_builder_suspected_without_payload_uses_canonical_probe():
    out = verification_for({
        "attack_type": "SQL_Injection_GET",
        "url": "http://t.test/search?q=x",
        "method": "GET",
        "parameter": "q",
        "finding_status": "Suspected",
    })
    assert any("' OR 1=1 --" in s for s in out["technical"]["steps"])
    # The canonical probe also lands, encoded, in the test link —
    # the stored ordinary value (q=x) is replaced, not kept.
    assert ("http://t.test/search?q=%27%20OR%201%3D1%20--"
            in out["simple"]["steps"][0])
    assert not re.search(r"\{[a-z_]+\}", json.dumps(out))


def test_builder_missing_parameter_falls_back_generically():
    out = verification_for({
        "attack_type": "Auth_Weakness",
        "url": "http://t.test/account",
        "method": "GET",
        "finding_status": "Suspected",
    })
    assert any("http://t.test/account" in s for s in out["simple"]["steps"])
    assert not re.search(r"\{[a-z_]+\}", json.dumps(out))


def test_builder_unknown_type_falls_back_with_record_values():
    out = verification_for({
        "attack_type": "Brand_New_Attack",
        "url": "http://t.test/new",
        "method": "POST",
        "parameter": "q",
        "request_payload": "probe-value",
    })
    assert out["simple"]["steps"][0] == "Open this page: http://t.test/new"
    assert out["technical"]["steps"][0] == (
        "Send a POST request to http://t.test/new.")
    assert not re.search(r"\{[a-z_]+\}", json.dumps(out))


def test_verification_map_is_json_ready_and_complete():
    table = verification_map()
    json.dumps(table)  # must serialize for the page embed
    for attack in VERIFICATION:
        assert attack in table
        assert table[attack]["simple"]["steps"]
        assert table[attack]["technical"]["steps"]
    assert table["_generic"]["simple"]["steps"]
    assert table["_titles"] == {"simple": SIMPLE_TITLE,
                                "technical": TECHNICAL_TITLE}
    # The location frames ship too, so a JSON consumer mirrors the
    # server's location-aware rendering exactly.
    assert "{payload_url}" in table["_location"]["query_technical_steps"][0]
    for attack, entry in VERIFICATION.items():
        if entry.get("simple_query"):
            assert table[attack]["simple_query"]["steps"], attack


# --- parameter location (2026-12-06 wording fix) ------------------------------
#
# Zohaib's live report: a finding on a JSON API endpoint told him to
# type the payload into an "input field" and "send the form" — the
# endpoint has neither. The steps now follow how the parameter
# actually travels: URL parameters get link steps, body fields keep
# field wording, path parameters get address steps.

_FORM_PHRASES = ("input field", "type exactly this text",
                 "send the form")


def _assert_no_form_phrasing(block):
    joined = " ".join(
        block["steps"] + [block["expected"], block["safe"]]).lower()
    for phrase in _FORM_PHRASES:
        assert phrase not in joined, (phrase, joined)


def test_duck_store_query_finding_gets_url_steps():
    """The exact reported case: GET SQLi on a JSON API's query
    parameter (featured_only on /api/v1/testimonials/)."""
    out = verification_for({
        "attack_type": "SQL_Injection",
        "url": "https://duck-store.escape.tech/api/v1/testimonials/",
        "method": "GET",
        "parameter": "featured_only",
        "request_payload": "' OR 1=1 --",
        "finding_status": "Suspected",
    })
    link = ("https://duck-store.escape.tech/api/v1/testimonials/"
            "?featured_only=%27%20OR%201%3D1%20--")
    simple = out["simple"]
    assert "address bar" in simple["steps"][0]
    assert link in simple["steps"][0]
    _assert_no_form_phrasing(simple)
    tech = out["technical"]
    assert link in tech["steps"][0]
    assert any("' OR 1=1 --" in s for s in tech["steps"])
    assert not re.search(r"\{[a-z_]+\}", json.dumps(out))


def test_post_field_finding_keeps_field_wording():
    out = verification_for({
        "attack_type": "SQL_Injection",
        "url": "http://t.test/login",
        "method": "POST",
        "parameter": "username",
        "request_payload": "x' OR '1'='1",
        "finding_status": "Suspected",
    })
    joined = " ".join(out["simple"]["steps"])
    assert "the 'username' input field" in joined
    assert "Send the form or press Enter" in joined
    assert "address bar" not in joined
    assert not re.search(r"\{[a-z_]+\}", json.dumps(out))


def test_query_mode_has_no_form_phrasing_for_any_type():
    """Every attack type, rendered as a GET query-parameter
    finding, must come out form-free in the Simple block."""
    for attack in VERIFICATION:
        out = verification_for({
            "attack_type": attack,
            "url": "http://t.test/api/items?featured_only=true",
            "method": "GET",
            "parameter": "featured_only",
            "request_payload": "probe' OR 1=1 --",
            "finding_status": "Suspected",
        })
        _assert_no_form_phrasing(out["simple"])
        assert not re.search(r"\{[a-z_]+\}", json.dumps(out)), attack


def test_path_parameter_finding_uses_address_steps():
    out = verification_for({
        "attack_type": "SQL_Injection",
        "url": "http://t.test/users/1' OR '1'='1",
        "method": "GET",
        "parameter": "path",
        "request_payload": "' OR '1'='1",
        "finding_status": "Suspected",
    })
    assert "inside the address itself" in out["simple"]["steps"][0]
    _assert_no_form_phrasing(out["simple"])
    assert "rides inside the address path" in out["technical"]["steps"][0]


def test_explicit_record_location_wins_over_method():
    """A record that states where its parameter travels outranks
    the method inference, in both directions."""
    as_query = verification_for({
        "attack_type": "SQL_Injection",
        "url": "http://t.test/api/login",
        "method": "POST",
        "parameter": "next",
        "param_location": "query",
        "request_payload": "' OR 1=1 --",
        "finding_status": "Suspected",
    })
    assert "address bar" in as_query["simple"]["steps"][0]
    _assert_no_form_phrasing(as_query["simple"])
    as_field = verification_for({
        "attack_type": "SQL_Injection",
        "url": "http://t.test/search",
        "method": "GET",
        "parameter": "q",
        "param_location": "field",
        "request_payload": "' OR 1=1 --",
        "finding_status": "Suspected",
    })
    assert "the 'q' input field" in " ".join(as_field["simple"]["steps"])


# --- rendered pages -------------------------------------------------------------

def _app(auth=False):
    app = create_app()
    app.config["TESTING"] = True
    if auth:
        app.config["DASHBOARD_AUTH_ENABLED"] = True
    return app


def _make_user():
    tag = uuid.uuid4().hex[:8]
    return get_or_create_firebase_user(
        f"fb-vs-{tag}", f"vs{tag}@gmail.com", f"vs_user_{tag}",
        name="Verification Tester")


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


def _seed_session(user, status="complete"):
    s = save_scan_session(target_url="http://vs.test", status=status,
                          user_id=user.id)
    ep1 = save_endpoint(session_id=s.id, url="http://vs.test/posts/1",
                        method="GET")
    f1 = save_finding(
        session_id=s.id, endpoint_id=ep1.id, attack_type="SQL_Injection",
        severity="Critical", finding_status="Confirmed", risk_score=90.0,
        parameter="id", signature_triggered="SQL error signature",
        request_payload="1' OR '1'='1",
        recommendation="Use parameterized queries everywhere.",
        proof_detail=json.dumps({
            "baseline": "id=1 returned one row",
            "test": {"method": "GET",
                     "endpoint": "http://vs.test/posts/1",
                     "payload": "1' OR '1'='1"},
            "expected": "boolean condition evaluated",
            "actual": "Response returned all 42 rows",
            "confidence": "high",
            "reason": "proof",
        }))
    ep2 = save_endpoint(session_id=s.id, url="http://vs.test/login",
                        method="POST")
    save_finding(session_id=s.id, endpoint_id=ep2.id,
                 attack_type="Auth_Weakness", severity="Medium",
                 finding_status="Suspected", risk_score=25.0)
    return s, f1


def test_results_page_is_compact_and_links_to_verification_view():
    """Compact contract (2026-12-06 UX round): the results list shows
    one collapsed row per attack — badge, name, status, short text
    and a Verify action. The full verification steps, the finding's
    payload and the fix text live ONLY on the finding's verification
    view. (This replaces the PR #18 inline-blocks contract.)"""
    user = _make_user()
    try:
        s, f1 = _seed_session(user)
        client = _app(auth=True).test_client()
        _login(client, user)
        html = client.get(f"/results/{s.id}").get_data(as_text=True)
        html = html.replace("&#39;", "'")

        # The embedded JSON maps legitimately carry the raw
        # templates — strip both embeds before judging what the
        # LIST renders.
        rendered = re.sub(
            r'<script type="application/json" id="(friendly|verification)-map">'
            r".*?</script>", "", html, flags=re.S)

        # Compact rows with a Verify action per attack, linking to
        # the finding's dedicated verification view.
        assert "finding-row" in rendered
        assert "Verify / Reproduce" in rendered
        assert "Verify yourself" in rendered
        assert f'href="/finding/{f1.id}"' in rendered

        # NOT in the list any more: the steps, their titles, the
        # finding's payload, the recorded evidence and the fix line.
        assert "Verify it yourself" not in rendered
        assert "Reproduction" not in rendered
        assert "verify-steps" not in rendered
        assert "verifyBlockHtml" not in rendered
        assert "Open this page: http://vs.test/posts/1" not in rendered
        assert "1' OR '1'='1" not in rendered
        assert "Response returned all 42 rows" not in rendered
        assert "Fix first:" not in rendered
        # No template placeholder ever leaks into the rendered list.
        for token in ("{url}", "{payload}", "{param}", "{field}", "{method}"):
            assert token not in rendered

        # The embedded template table is still shipped and matches
        # the source (the verification view's contract data).
        m = re.search(
            r'<script type="application/json" id="verification-map">(.*?)</script>',
            html, re.S)
        assert m, "verification-map JSON embed missing"
        table = json.loads(m.group(1))
        assert set(VERIFICATION) <= set(table)
        assert table["_titles"]["simple"] == "Verify it yourself"
    finally:
        _cleanup_user(user)


def test_live_api_carries_payload_for_verification_steps():
    user = _make_user()
    try:
        s, _f1 = _seed_session(user, status="running")
        client = _app(auth=True).test_client()
        _login(client, user)
        payload = client.get(f"/api/sessions/{s.id}").get_json()
        by_type = {f["attack_type"]: f for f in payload["findings"]}
        assert by_type["SQL_Injection"]["request_payload"] == "1' OR '1'='1"
    finally:
        _cleanup_user(user)


def test_finding_detail_page_carries_verification_block():
    user = _make_user()
    try:
        _s, f1 = _seed_session(user)
        client = _app(auth=True).test_client()
        _login(client, user)
        html = client.get(f"/finding/{f1.id}").get_data(as_text=True)
        html = html.replace("&#39;", "'")
        assert "Verify it yourself" in html
        # The seeded finding is a GET query-parameter probe, so the
        # block opens with the ready-to-paste test link (payload
        # encoded inside the address), not form instructions.
        assert ("http://vs.test/posts/1?id=1%27%20OR%20%271%27%3D%271"
                in html)
        assert "Reproduction (technical)" in html
        assert not re.search(r"\{(url|payload|param|field|method|payload_url|normal_url)\}", html)
    finally:
        _cleanup_user(user)


# --- exports --------------------------------------------------------------------

def _grouped():
    from dashboard.results_grouping import group_findings
    findings = [{
        "id": 1, "url": "http://ex.test/posts/1", "method": "GET",
        "attack_type": "SQL_Injection", "severity": "Critical",
        "finding_status": "Confirmed", "risk_score": 90.0,
        "signature_score": 40.0, "ml_score": 10.0, "lstm_score": 5.0,
        "recommendation": "Use parameterized queries.",
        "parameter": "id", "signature_triggered": "SQL error signature",
        "request_payload": "1' OR '1'='1", "response_status": 200,
        "proof_detail": {"actual": "Response returned all 42 rows"},
    }]
    return group_findings(findings)["groups"]


def test_html_export_carries_reproduction_block(tmp_path):
    from reports.html_exporter import HTMLReportExporter
    exporter = HTMLReportExporter(output_dir=str(tmp_path))
    session = {"id": 4242, "target_url": "http://ex.test",
               "overall_risk_score": 90.0, "overall_severity": "Critical",
               "total_endpoints_found": 1, "total_vulnerabilities_found": 1}
    path = exporter.export(session, [], endpoint_groups=_grouped())
    import html as _html_mod
    html = _html_mod.unescape(Path(path).read_text(encoding="utf-8"))
    assert "Reproduction" in html
    assert "1' OR '1'='1" in html
    assert "Evidence recorded by the scan: Response returned all 42 rows" in html
    assert "Safe control:" in html


def _pdf_text(pdf_path):
    """Same stdlib extraction as tests/test_reports.py."""
    import base64
    import zlib
    data = Path(pdf_path).read_bytes()
    fragments = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.S):
        raw = match.group(1).strip()
        for decode in (
            lambda b: zlib.decompress(base64.a85decode(b, adobe=True)),
            lambda b: zlib.decompress(b),
        ):
            try:
                stream = decode(raw)
                break
            except Exception:
                stream = b""
        for frag in re.findall(rb"\((?:[^()\\]|\\.)*\)\s*Tj", stream):
            text = frag[1:frag.rfind(b")")]
            text = text.replace(b"\\(", b"(").replace(b"\\)", b")")
            text = text.replace(b"\\\\", b"\\")
            fragments.append(text.decode("latin-1"))
    return re.sub(r"\s+", " ", " ".join(fragments))


def test_pdf_export_carries_reproduction_block(tmp_path):
    from reports.pdf_generator import PDFReportGenerator
    generator = PDFReportGenerator(output_dir=str(tmp_path))
    session = {"id": 4243, "target_url": "http://ex.test",
               "overall_risk_score": 90.0, "overall_severity": "Critical",
               "total_endpoints_found": 1, "total_vulnerabilities_found": 1}
    path = generator.generate(session, [], endpoint_groups=_grouped())
    text = _pdf_text(path)
    assert "Reproduce:" in text
    assert "Evidence recorded by the scan" in text
    assert "Safe control:" in text


# --- auth backdrop ---------------------------------------------------------------

def test_auth_pages_render_with_homepage_snapshot_backdrop():
    """Backdrop contract (2026-12-06 UX round): Zohaib ordered the
    login page to BE the homepage behind the card — a blurred,
    dimmed static snapshot of the real homepage as a CSS background
    image. Still never an iframe of the live site. (PR #18's
    pure-CSS gradient backdrop is superseded by this order.)"""
    client = _app(auth=True).test_client()
    for path, template in (("/login", "login.html"),
                           ("/signup", "signup.html")):
        html = client.get(path).get_data(as_text=True)
        assert 'class="auth-page"' in html
        assert 'class="auth-card"' in html
        assert "<iframe" not in html
        # Forms and auth behaviour are untouched (the form itself
        # only renders when Firebase is configured, so pin it at the
        # template source).
        source = (ROOT / "dashboard" / "templates" / template).read_text()
        assert 'id="login-form"' in source or 'id="signup-form"' in source
        assert "firebase.auth()" in source
    css = (ROOT / "dashboard" / "static" / "css" / "style.css").read_text()
    assert ".auth-page::before" in css
    assert ".auth-page::after" in css
    # The backdrop layer is the homepage snapshot, blurred + dimmed.
    assert "home-backdrop.jpg" in css
    assert "blur(" in css
    asset = ROOT / "dashboard" / "static" / "img" / "home-backdrop.jpg"
    assert asset.exists() and asset.stat().st_size < 200_000
    # The card stays the opaque white surface it always was.
    assert ".auth-card {\n    background: #fff;" in css
