"""Endpoint-grouped results UI + exports (Order: no duplicate endpoints).

One card per canonical endpoint, every attack nested inside it with its
parameter-level details; exports carry the same grouping; counts on the
page reconcile with the canonical summary.
"""
import json
import uuid

from dashboard.app import create_app
from database.db import (
    SessionLocal, delete_session, get_or_create_firebase_user,
    save_endpoint, save_finding, save_scan_session,
)
from database.models import User


def _app(auth=False):
    app = create_app()
    app.config["TESTING"] = True
    if auth:
        app.config["DASHBOARD_AUTH_ENABLED"] = True
    return app


def _make_user():
    tag = uuid.uuid4().hex[:8]
    return get_or_create_firebase_user(
        f"fb-grp-{tag}", f"grp{tag}@gmail.com", f"grp_user_{tag}",
        name="Grouping Tester")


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


def _seed_multi_attack_session(user):
    """Findings across ID variants of one endpoint + a second endpoint."""
    s = save_scan_session(target_url="http://grp.test", status="complete",
                          user_id=user.id)
    ep1 = save_endpoint(session_id=s.id, url="http://grp.test/posts/1",
                        method="GET")
    save_finding(session_id=s.id, endpoint_id=ep1.id, attack_type="SQL_Injection",
                 severity="High", finding_status="Confirmed", risk_score=80.0,
                 parameter="id", signature_triggered="SQL error signature",
                 request_payload="1'")
    ep2 = save_endpoint(session_id=s.id, url="http://grp.test/posts/2",
                        method="GET")
    save_finding(session_id=s.id, endpoint_id=ep2.id, attack_type="SQL_Injection",
                 severity="High", finding_status="Confirmed", risk_score=78.0,
                 parameter="id", signature_triggered="SQL error signature",
                 request_payload="2'")
    save_finding(session_id=s.id, endpoint_id=ep2.id, attack_type="XSS",
                 severity="Medium", finding_status="Confirmed", risk_score=60.0,
                 parameter="id", request_payload="<script>alert(1)</script>")
    ep3 = save_endpoint(session_id=s.id, url="http://grp.test/login",
                        method="POST")
    save_finding(session_id=s.id, endpoint_id=ep3.id,
                 attack_type="Auth_Weakness", severity="Medium",
                 finding_status="Suspected", risk_score=25.0)
    return s


def test_results_page_one_card_per_endpoint_with_all_attacks():
    app = _app(auth=True)
    client = app.test_client()
    user = _make_user()
    s = _seed_multi_attack_session(user)
    try:
        _login(client, user)
        res = client.get(f"/results/{s.id}")
        assert res.status_code == 200
        body = res.data.decode()
        # The canonical endpoint appears as exactly ONE card heading.
        assert body.count("GET /posts/{id}") == 1
        assert body.count('class="card risk-card endpoint-card"') == 2
        # Both attacks live inside the /posts/{id} card.
        assert "SQL_Injection" in body and "XSS" in body
        # The old duplicated views are gone.
        assert "TOP RISKS" not in body
        assert "Show all" not in body
        assert "all-endpoints-table" not in body
        # Header reconciliation line: 2 endpoints, 3 attacks, 4 findings.
        assert "2 SHOWN" in body
        assert "3 ATTACKS" in body and "4 FINDINGS" in body
        # Parameter detail is visible.
        assert "Parameter" in body
    finally:
        delete_session(s.id)
        _cleanup_user(user)


def test_json_export_carries_endpoint_groups():
    app = _app(auth=True)
    client = app.test_client()
    user = _make_user()
    s = _seed_multi_attack_session(user)
    try:
        _login(client, user)
        res = client.get(f"/export/{s.id}?format=json")
        assert res.status_code == 200
        payload = json.loads(res.data)
        groups = payload["endpoint_groups"]
        paths = {(g["method"], g["path"]) for g in groups}
        assert paths == {("GET", "/posts/{id}"), ("POST", "/login")}
        posts = [g for g in groups if g["path"] == "/posts/{id}"][0]
        assert posts["attack_count"] == 2
        assert posts["finding_count"] == 3
        sqli = [v for v in posts["vulns"]
                if v["attack_type"] == "SQL_Injection"][0]
        # Two probes, same parameter + evidence class -> one instance x2.
        assert len(sqli["instances"]) == 1
        assert sqli["instances"][0]["count"] == 2
        assert sqli["instances"][0]["parameter"] == "id"
        # Discovered endpoints are canonical-deduped too.
        ep_paths = {(e["method"], e["path"]) for e in payload["discovered_endpoints"]}
        assert ("GET", "/posts/{id}") in ep_paths
    finally:
        delete_session(s.id)
        _cleanup_user(user)


def test_html_and_pdf_exports_use_grouped_endpoints():
    app = _app(auth=True)
    client = app.test_client()
    user = _make_user()
    s = _seed_multi_attack_session(user)
    try:
        _login(client, user)
        res = client.get(f"/export/{s.id}?format=html")
        assert res.status_code == 200
        body = res.data.decode()
        assert "Endpoints (2)" in body
        assert body.count("/posts/{id}") == 1
        assert "Appendix: All Findings" not in body
        res = client.get(f"/export/{s.id}?format=pdf")
        assert res.status_code == 200
        assert res.data[:4] == b"%PDF"
        res = client.get(f"/export/{s.id}?format=sarif")
        assert res.status_code == 200  # SARIF stays finding-level by design
    finally:
        delete_session(s.id)
        _cleanup_user(user)


def test_api_session_findings_carry_method_and_parameter():
    app = _app(auth=True)
    client = app.test_client()
    user = _make_user()
    s = _seed_multi_attack_session(user)
    try:
        _login(client, user)
        res = client.get(f"/api/sessions/{s.id}")
        assert res.status_code == 200
        findings = res.get_json()["findings"]
        sqli = [f for f in findings if f["attack_type"] == "SQL_Injection"]
        assert sqli and all(f["method"] == "GET" for f in sqli)
        assert all(f["parameter"] == "id" for f in sqli)
    finally:
        delete_session(s.id)
        _cleanup_user(user)


def test_finding_parameter_persists_roundtrip():
    from database.db import get_session_findings
    user = _make_user()
    s = save_scan_session(target_url="http://param.test", status="complete",
                          user_id=user.id)
    try:
        ep = save_endpoint(session_id=s.id, url="http://param.test/x?a=1",
                           method="GET")
        save_finding(session_id=s.id, endpoint_id=ep.id, attack_type="XSS",
                     severity="Low", finding_status="Suspected",
                     risk_score=10.0, parameter="a")
        findings = get_session_findings(s.id)
        assert findings and findings[0].parameter == "a"
    finally:
        delete_session(s.id)
        _cleanup_user(user)
