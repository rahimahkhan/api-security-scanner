import pytest
from detection.signature import SignatureDetector

def test_signature_sqli_detection():
    detector = SignatureDetector()
    
    # Confirmed SQLi Error Response
    sample_confirmed = {
        "url": "http://localhost:5000/api/users?id=1",
        "payload": "1' OR 1=1 --",
        "status_code": 200,
        "response_size": 120,
        "response_headers": {"Content-Type": "application/json"},
        "response_body": "{\"error\":\"SQLAlchemyError: syntax error at or near OR\"}"
    }
    res_conf = detector.analyze(sample_confirmed)
    assert res_conf["matched"] is True
    assert res_conf["attack_type"] == "SQL_Injection"
    assert res_conf["finding_status"] == "Confirmed"
    assert res_conf["confidence"] == "High"
    assert res_conf["points"] == 40

    # Unconfirmed / Suspected SQLi Parameter Match
    sample_unconfirmed = {
        "url": "http://localhost:5000/api/users?id=1",
        "payload": "1' OR 1=1 --",
        "status_code": 200,
        "response_size": 120,
        "response_headers": {"Content-Type": "application/json"},
        "response_body": "{\"status\":\"ok\"}"
    }
    res_unconf = detector.analyze(sample_unconfirmed)
    assert res_unconf["matched"] is True
    assert res_unconf["attack_type"] == "SQL_Injection"
    assert res_unconf["finding_status"] == "Suspected"
    assert res_unconf["confidence"] == "Low"
    assert res_unconf["points"] == 10

def test_signature_xss_detection():
    detector = SignatureDetector()

    # Confirmed Reflected XSS Response
    sample_reflected = {
        "url": "http://localhost:5000/search",
        "payload": "<script>alert(1)</script>",
        "status_code": 200,
        "response_size": 250,
        "response_headers": {"Content-Type": "text/html"},
        "response_body": "<html><body>Search result: <script>alert(1)</script></body></html>"
    }
    res_refl = detector.analyze(sample_reflected)
    assert res_refl["matched"] is True
    assert res_refl["attack_type"] == "XSS"
    assert res_refl["finding_status"] == "Confirmed"
    assert res_refl["confidence"] == "High"
    assert res_refl["points"] == 40


def test_signature_xss_not_stolen_by_sql_error_evidence():
    """An XSS payload that ALSO triggers a SQL error must stay XSS when
    the reflection proof holds. The cross-category sweep's guard omitted
    XSS, so the finding was stolen by SQL_Injection (php DynaST PH-06,
    2026-11-27: the XSS payload's quote broke the query, the response
    showed both reflection and a SQL error, and the Confirmed XSS never
    reached the findings file)."""
    detector = SignatureDetector()
    payload = "<script>alert('xss')</script>"
    baseline = {
        "response_body": "<html><body>Search results</body></html>",
        "status_code": 200,
        "response_size": 100,
    }
    sample = {
        "url": "http://127.0.0.1:13323/search.php?q=Acme",
        "payload": payload,
        "attack_category": "Cross_Site_Scripting",
        "status_code": 200,
        "response_size": 300,
        "response_headers": {"Content-Type": "text/html"},
        "response_body": "<html><body>Search: <script>alert('xss')</script> "
                         "You have an error in your SQL syntax near ''</body></html>",
    }
    res = detector.analyze(sample, baseline)
    assert res["attack_type"] == "XSS"
    assert res["finding_status"] == "Confirmed"
    assert res["points"] == 40

    # Control: reflection absent, only the SQL error — the steal still
    # applies, and the finding is SQL_Injection.
    sample_no_refl = dict(sample)
    sample_no_refl["response_body"] = (
        "<html><body>You have an error in your SQL syntax near ''</body></html>")
    res2 = detector.analyze(sample_no_refl, baseline)
    assert res2["attack_type"] == "SQL_Injection"
    assert res2["finding_status"] == "Confirmed"

def test_signature_xss_not_stolen_on_error_page():
    """Laravel DynaST LA-02, 2026-11-29: an XSS payload that breaks the
    query returns a 500 whose body holds BOTH a SQL error and the verbatim
    reflection (the error message echoes the full SQL query). The sweep
    guard's XSS clause required a 2xx status, so the guard failed on the
    only condition that did not hold and the finding was stolen to
    SQL_Injection — three Confirmed SQLi on /search, zero XSS. Reflection
    is the evidence whatever the status, so the 2xx gate is gone from both
    the guard and the XSS branch's Confirmed condition."""
    detector = SignatureDetector()
    payload = "<script>alert('xss')</script>"
    baseline = {
        "response_body": "<html><body>Search results</body></html>",
        "status_code": 200,
        "response_size": 100,
    }
    sample = {
        "url": "http://127.0.0.1:13317/search?q=Acme",
        "payload": payload,
        "attack_category": "Cross_Site_Scripting",
        "status_code": 500,
        "response_size": 15000,
        "response_headers": {"Content-Type": "text/html; charset=UTF-8"},
        "response_body": "<html><body><h1>Server Error</h1><p>SQLSTATE[42000]: Syntax error "
                         "or access violation: 1064 You have an error in your SQL syntax; "
                         "check the manual that corresponds to your MariaDB server version "
                         "for the right syntax to use near 'xss')</script>%' OR body LIKE "
                         "'%<script>alert('xss')</script>%')' at line 1 (Connection: mysql, "
                         "SQL: SELECT title, body, slug FROM posts WHERE status = "
                         "'published')</p></body></html>",
    }
    res = detector.analyze(sample, baseline)
    assert res["attack_type"] == "XSS"
    assert res["finding_status"] == "Confirmed"
    assert res["points"] == 40

    # Control: same 500 + SQL error, no reflection — the steal still
    # applies, and the finding is SQL_Injection.
    sample_no_refl = dict(sample)
    sample_no_refl["response_body"] = (
        "<html><body><h1>Server Error</h1><p>SQLSTATE[42000]: Syntax error "
        "or access violation: 1064 You have an error in your SQL syntax; "
        "check the manual that corresponds to your MariaDB server version "
        "for the right syntax to use near '' at line 1</p></body></html>")
    res2 = detector.analyze(sample_no_refl, baseline)
    assert res2["attack_type"] == "SQL_Injection"
    assert res2["finding_status"] == "Confirmed"

def test_waf_status_code_filter():
    detector = SignatureDetector()
    # NOTE: (202, 0) was removed from this list: a 202 Accepted with an empty
    # body is a legitimate async response, not a WAF block.
    for waf_status, waf_size in [(403, 0), (429, 0), (502, 0), (503, 0)]:
        sample_waf = {
            "url": "http://localhost:5000/search",
            "payload": "<script>alert(1)</script>",
            "status_code": waf_status,
            "response_size": waf_size,
            "response_headers": {},
            "response_body": ""
        }
        result = detector.analyze(sample_waf)
        assert result["matched"] is False
        assert result["has_proof"] is False
        assert result["finding_status"] == "BLOCKED_OR_NOT_FOUND"
        assert result["points"] == 0

def test_network_dropped_circuit_breaker():
    detector = SignatureDetector()
    sample_zero = {
        "url": "http://localhost:5000/search",
        "payload": "<script>alert(1)</script>",
        "status_code": 0,
        "response_size": 0,
        "response_headers": {},
        "response_body": ""
    }
    result = detector.analyze(sample_zero)
    assert result["matched"] is False
    assert result["has_proof"] is False
    assert result["finding_status"] == "UNREACHABLE / NETWORK_DROPPED"
    assert result["points"] == 0

def test_404_response_filter():
    detector = SignatureDetector()
    sample_404 = {
        "url": "http://localhost:5000/nonexistent",
        "payload": "' OR 1=1 --",
        "status_code": 404,
        "response_size": 21145,
        "response_headers": {},
        "response_body": "Not found"
    }
    result = detector.analyze(sample_404)
    assert result["matched"] is False
    assert result["has_proof"] is False
    assert result["finding_status"] == "BLOCKED_OR_NOT_FOUND"
    assert result["points"] == 0

def test_bola_verification_rules():
    detector = SignatureDetector()
    
    # 404 response on numeric ID URL should NOT produce BOLA finding
    sample_404 = {
        "url": "http://localhost:5000/users/9999",
        "payload": "",
        "status_code": 404,
        "response_size": 20,
        "response_headers": {},
        "response_body": "Not found"
    }
    res_404 = detector.analyze(sample_404)
    assert res_404["attack_type"] != "BOLA_IDOR"

    # Confirmed BOLA: cross-identity mutation + verified canary (victim login
    # with the changed password succeeded). Without the canary it is only
    # Suspected — a 2xx alone is not proof the mutation happened.
    sample_bola_confirmed = {
        "url": "http://localhost:5000/users/2",
        "payload": "",
        "status_code": 200,
        "response_size": 150,
        "response_headers": {"Content-Type": "application/json"},
        "response_body": "{\"id\":2, \"username\":\"alice\", \"email\":\"alice@example.com\", \"role\":\"admin\"}",
        "request_headers": {"Authorization": "Bearer attacker-token"},
        "cross_identity_probe": True,
        "canary_verified": True
    }
    res_bola = detector.analyze(sample_bola_confirmed)
    assert res_bola["matched"] is True
    assert res_bola["attack_type"] == "BOLA_IDOR"
    assert res_bola["finding_status"] == "Confirmed"
    assert res_bola["points"] == 45

    sample_bola_unverified = dict(sample_bola_confirmed, canary_verified=False)
    res_unverified = detector.analyze(sample_bola_unverified)
    assert res_unverified["finding_status"] == "Suspected"
    assert res_unverified["has_proof"] is False

    # AUDIT-5 (2026-11-27): unauthenticated sensitive data is disclosure,
    # not a proven cross-identity access failure — the endpoint may be
    # public. Confirmed BOLA requires the canary-verified cross-identity
    # proof above; without it the finding is Suspected.
    unauthenticated_bola = dict(sample_bola_confirmed, request_headers={}, cross_identity_probe=False)
    res_unauthenticated = detector.analyze(unauthenticated_bola)
    assert res_unauthenticated["attack_type"] == "BOLA_IDOR"
    assert res_unauthenticated["finding_status"] == "Suspected"
    assert res_unauthenticated["has_proof"] is False
    assert res_unauthenticated["points"] == 15

    mass_assignment = detector.analyze(
        {
            "url": "http://localhost:5000/users/v1/canary_delete_qc",
            "payload": "",
            "status_code": 204,
            "response_size": 0,
            "response_headers": {},
            "response_body": "",
            "request_headers": {"Authorization": "Bearer mass-assign-token"},
            "mass_assignment_probe": True,
            "privilege_verified": True,
        }
    )
    assert mass_assignment["attack_type"] == "Mass_Assignment"
    assert mass_assignment["finding_status"] == "Confirmed"
    assert mass_assignment["points"] == 45

    # Without the privilege canary the same probe is only Suspected.
    mass_assignment_unverified = detector.analyze(
        {
            "url": "http://localhost:5000/users/v1/canary_delete_qc",
            "payload": "",
            "status_code": 204,
            "response_size": 0,
            "response_headers": {},
            "response_body": "",
            "request_headers": {"Authorization": "Bearer mass-assign-token"},
            "mass_assignment_probe": True,
        }
    )
    assert mass_assignment_unverified["attack_type"] == "Mass_Assignment"
    assert mass_assignment_unverified["finding_status"] == "Suspected"
    assert mass_assignment_unverified["has_proof"] is False

def test_signature_missing_headers():
    detector = SignatureDetector()
    sample = {
        "url": "http://localhost:5000/api/normal",
        "payload": "normal_string",
        "status_code": 200,
        "response_size": 100,
        "response_headers": {"Server": "Werkzeug"},
        "response_body": "{\"status\":\"ok\"}"
    }
    result = detector.analyze(sample)
    assert result["matched"] is True
    assert result["attack_type"] == "Security_Misconfiguration"
    assert len(result["missing_headers"]) > 0


def test_bare_quote_error_probe_confirms_on_sql_error():
    """Bare-quote SQLi error probe (ported from the platform's bb5e1b9 queue):
    a lone quote matches no payload-syntax rule, so confirmation must come
    purely from the SQL error in the response — the response-evidence sweep
    re-attributes the finding to SQL_Injection and the error pattern proves it."""
    detector = SignatureDetector()

    # DVWA's MariaDB error text, verbatim shape
    sample_error = {
        "url": "http://localhost:5000/vulnerabilities/sqli/?id='",
        "payload": "'",
        "attack_category": "SQL_Injection",
        "status_code": 200,
        "response_size": 220,
        "response_headers": {"Content-Type": "text/html"},
        "response_body": "You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near ''' at line 1",
    }
    res_err = detector.analyze(sample_error)
    assert res_err["matched"] is True
    assert res_err["attack_type"] == "SQL_Injection"
    assert res_err["finding_status"] == "Confirmed"
    assert res_err["has_proof"] is True
    assert res_err["confidence"] == "High"
    assert res_err["points"] == 40

    # Same bare quote against a clean response: no syntax match, no error
    # evidence — must NOT confirm as SQLi. (The response still yields the
    # routine missing-headers Informational note, as any response does;
    # that is not a vulnerability finding.)
    sample_clean = {
        "url": "http://localhost:5000/api/users?id=1",
        "payload": "'",
        "attack_category": "SQL_Injection",
        "status_code": 200,
        "response_size": 120,
        "response_headers": {"Content-Type": "application/json"},
        "response_body": "{\"status\":\"ok\"}",
    }
    res_clean = detector.analyze(sample_clean)
    assert res_clean["has_proof"] is False
    assert res_clean["finding_status"] != "Confirmed"
    assert res_clean["attack_type"] != "SQL_Injection"
