"""Simple/Technical results view (2026-12-03).

Simple view is the default rendering of the results page: friendly
titles, the proper technical name kept small, one plain sentence per
attack, verdicts in words, and the supervisor line listing the proper
names of CONFIRMED attacks only. Technical view is the original
rendering, unchanged. This file pins:

- mapping completeness — every attack type the runtime code can store
  on a finding has a curated friendly entry (enumerated from the
  detector rules, the risk scorer's category tables, and an AST scan
  of attack_type/attack_category values in the runtime sources, so a
  future detector added without wording fails here);
- the fallback (unknown type -> title-cased name, never raw
  underscores);
- the confirmed-names line logic (Confirmed only, deduplicated,
  variant spellings of one attack listed once);
- the rendered page: toggle present + persisted, Simple content and
  the supervisor line correct for a seeded session, Technical markup
  still in the DOM, the friendly table embedded as JSON for the live
  view, and the live data path (the session API carries
  finding_status, which the in-progress line is computed from).
"""
import ast
import json
import re
import uuid
from pathlib import Path

from dashboard.app import create_app
from dashboard.friendly_attacks import (
    ATTACK_INFO, confirmed_attack_names, found_in_text, friendly_for,
    friendly_map, verdict_label,
)
from database.db import (
    SessionLocal, get_or_create_firebase_user, save_endpoint,
    save_finding, save_scan_session,
)
from database.models import User

ROOT = Path(__file__).resolve().parents[1]


# --- mapping completeness ---------------------------------------------------

def _ast_attack_types():
    """Every string the runtime code can place in attack_type /
    attack_category: dict values, keyword arguments, assignments and
    .get() defaults (ternary branches included), via AST so comments
    and log strings cannot pollute the set."""
    found = set()

    def consts(node):
        # A nested .get("attack_type") contributes the key name itself,
        # not a value — the key names are never attack types.
        return {n.value for n in ast.walk(node)
                if isinstance(n, ast.Constant) and isinstance(n.value, str)
                } - {"attack_type", "attack_category"}

    files = [ROOT / "main.py"]
    for folder in ("core", "detection", "dashboard", "database",
                   "reports", "tools"):
        files += sorted((ROOT / folder).glob("*.py"))
    for path in files:
        if path.name == "friendly_attacks.py":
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
    # "" is the absent-value marker; grouping normalizes it to "None".
    return found - {""}


def test_every_codebase_attack_type_has_a_friendly_entry():
    from detection.risk_scorer import RiskScorer
    from detection.signature import SignatureDetector

    types = set(SignatureDetector.REGEX_RULES)
    types |= set(RiskScorer.CATEGORY_SEVERITY)
    types |= set(RiskScorer.EXPECTED_PROOF)
    types |= _ast_attack_types()
    assert types, "enumeration found nothing — the test itself is broken"
    missing = sorted(t for t in types if t not in ATTACK_INFO)
    assert not missing, (
        f"attack types without a friendly entry: {missing} — add them "
        "to dashboard/friendly_attacks.py ATTACK_INFO")


def test_friendly_entries_are_plain_and_complete():
    for attack, (name, friendly, sentence) in ATTACK_INFO.items():
        assert name and friendly and sentence, attack
        # No raw machine tokens leak into the Simple wording.
        assert "_" not in friendly, attack
        assert "_" not in sentence, attack


def test_unknown_attack_type_falls_back_without_underscores():
    info = friendly_for("Brand_New_Attack")
    assert info["name"] == "Brand New Attack"
    assert info["friendly"] == "Brand New Attack"
    assert "_" not in info["sentence"]
    assert friendly_for("")["name"] == "Unclassified"
    assert friendly_for(None)["name"] == "Unclassified"


def test_verdict_labels_match_grade_vocabulary():
    assert verdict_label("Confirmed") == "Confirmed problem"
    assert verdict_label("Suspected") == "Possible problem — needs a manual check"
    assert verdict_label("Informational") == "Low-risk note"


def test_found_in_text():
    assert found_in_text([]) == ""
    assert found_in_text(["q"]) == "Found in the 'q' input field"
    assert found_in_text(["path"]) == "Found in the page address"
    assert found_in_text(["q", "id"]) == "Found in the 'q' input field and the 'id' input field"
    assert found_in_text(["a", "b", "c"]) == (
        "Found in the 'a' input field, the 'b' input field and the 'c' input field")


# --- supervisor line ----------------------------------------------------------

def test_confirmed_attack_names_confirmed_only_deduped():
    items = [
        {"attack_type": "SQL_Injection", "finding_status": "Confirmed"},
        {"attack_type": "SQL_Injection", "finding_status": "Confirmed"},
        {"attack_type": "SQL_Injection_Error", "finding_status": "Confirmed"},
        {"attack_type": "XSS", "finding_status": "Confirmed"},
        {"attack_type": "Auth_Weakness", "finding_status": "Suspected"},
        {"attack_type": "Open_Redirect", "finding_status": "Informational"},
    ]
    # SQL_Injection_Error is the same attack as SQL_Injection (one
    # name); Suspected/Informational never appear.
    assert confirmed_attack_names(items) == [
        "SQL Injection", "Cross-Site Scripting (XSS)"]
    assert confirmed_attack_names([]) == []


def test_friendly_map_is_json_ready_and_complete():
    table = friendly_map()
    json.dumps(table)  # must serialize for the page embed
    for attack in ATTACK_INFO:
        assert table[attack]["name"] == ATTACK_INFO[attack][0]
    assert table["verdicts"]["Confirmed"] == "Confirmed problem"


# --- rendered page --------------------------------------------------------------

def _app(auth=False):
    app = create_app()
    app.config["TESTING"] = True
    if auth:
        app.config["DASHBOARD_AUTH_ENABLED"] = True
    return app


def _make_user():
    tag = uuid.uuid4().hex[:8]
    return get_or_create_firebase_user(
        f"fb-sv-{tag}", f"sv{tag}@gmail.com", f"sv_user_{tag}",
        name="Simple View Tester")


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
    s = save_scan_session(target_url="http://sv.test", status=status,
                          user_id=user.id)
    ep1 = save_endpoint(session_id=s.id, url="http://sv.test/posts/1",
                        method="GET")
    save_finding(session_id=s.id, endpoint_id=ep1.id,
                 attack_type="SQL_Injection", severity="Critical",
                 finding_status="Confirmed", risk_score=90.0,
                 parameter="id", signature_triggered="SQL error signature",
                 request_payload="1'",
                 recommendation="Use parameterized queries everywhere.")
    ep2 = save_endpoint(session_id=s.id, url="http://sv.test/posts/2",
                        method="GET")
    save_finding(session_id=s.id, endpoint_id=ep2.id,
                 attack_type="SQL_Injection", severity="Critical",
                 finding_status="Confirmed", risk_score=85.0,
                 parameter="id", signature_triggered="SQL error signature",
                 request_payload="2'")
    save_finding(session_id=s.id, endpoint_id=ep1.id, attack_type="XSS",
                 severity="High", finding_status="Confirmed",
                 risk_score=70.0, parameter="id",
                 request_payload="<script>alert(1)</script>")
    ep3 = save_endpoint(session_id=s.id, url="http://sv.test/login",
                        method="POST")
    save_finding(session_id=s.id, endpoint_id=ep3.id,
                 attack_type="Auth_Weakness", severity="Medium",
                 finding_status="Suspected", risk_score=25.0)
    return s


def test_results_page_simple_view_default_content():
    user = _make_user()
    try:
        s = _seed_session(user)
        client = _app(auth=True).test_client()
        _login(client, user)
        # Jinja escapes ' as &#39; — normalize for the wording checks.
        html = client.get(f"/results/{s.id}").get_data(as_text=True)
        html = html.replace("&#39;", "'")

        # Toggle + persistence + Simple as the default.
        assert 'data-view-choice="simple"' in html
        assert 'data-view-choice="technical"' in html
        assert "xploiter-results-view" in html
        assert 'localStorage.getItem("xploiter-results-view")' in html

        # Plain header derived from the grouped summary (4 findings,
        # 2 pages, 2 confirmed vulns, 1 suspected vuln).
        assert "4 findings on 2 pages" in html
        assert "2 confirmed problems" in html
        assert "1 possible problem" in html

        # Supervisor line: proper names of Confirmed attacks only.
        assert ("Confirmed attacks: SQL Injection · "
                "Cross-Site Scripting (XSS)") in html
        line = re.search(r"Confirmed attacks: ([^<]+)", html).group(1)
        assert "Authentication Weakness" not in line

        # Simple attack rendering: friendly title big, proper name
        # small, plain sentence, verdict in words, plain "found in".
        assert "Database attack possible" in html
        assert '<span class="tech-name">SQL Injection</span>' in html
        assert "trick this page" in html
        assert "showing, changing, or deleting data" in html
        assert "✓ Confirmed problem" in html
        assert "! Possible problem — needs a manual check" in html
        assert "Found in the 'id' input field" in html
        assert "tested 2 ways" in html
        # Compact results (2026-12-06 UX round): the per-attack
        # "Technical details" expander moved to the finding's
        # verification view — the list row links there instead.
        assert "Technical details" not in html
        assert "Verify yourself" in html

        # Technical rendering is still in the DOM, unchanged.
        assert "SQL_Injection" in html
        assert "L1 " in html

        # The live view's embedded table matches the Python source.
        m = re.search(
            r'<script type="application/json" id="friendly-map">(.*?)</script>',
            html, re.S)
        assert m, "friendly-map JSON embed missing"
        table = json.loads(m.group(1))
        assert set(ATTACK_INFO) <= set(table)
        assert table["SQL_Injection"]["friendly"] == "Database attack possible"
        assert table["verdicts"]["Suspected"] == (
            "Possible problem — needs a manual check")
    finally:
        _cleanup_user(user)


def test_running_results_page_live_simple_hooks_and_api_path():
    user = _make_user()
    try:
        s = _seed_session(user, status="running")
        client = _app(auth=True).test_client()
        _login(client, user)
        html = client.get(f"/results/{s.id}").get_data(as_text=True)

        # Live card: simple header + supervisor line placeholders the
        # poll loop fills in.
        assert 'id="live-findings-count-s"' in html
        assert 'id="live-endpoints-count-s"' in html
        assert 'id="live-confirmed-line"' in html
        assert "Confirmed attacks: none yet" in html
        assert 'id="live-sev-words"' in html

        # The live-update data path: the polled API carries the fields
        # the JS line is computed from (finding_status + attack_type).
        payload = client.get(f"/api/sessions/{s.id}").get_json()
        findings = payload["findings"]
        assert findings and all(
            "finding_status" in f and "attack_type" in f for f in findings)
        confirmed = [f for f in findings
                     if f["finding_status"] == "Confirmed"]
        assert {f["attack_type"] for f in confirmed} == {
            "SQL_Injection", "XSS"}
    finally:
        _cleanup_user(user)


def test_view_toggle_css_defaults_to_simple():
    css = (ROOT / "dashboard" / "static" / "css" / "style.css").read_text()
    # Technical content hidden unless the technical view is chosen;
    # Simple content hidden only in technical view.
    assert 'html:not([data-results-view="technical"]) .tech-only' in css
    assert 'html[data-results-view="technical"] .simple-only' in css
