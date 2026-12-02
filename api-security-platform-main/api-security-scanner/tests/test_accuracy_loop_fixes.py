"""Accuracy-loop fixes (2026-12-03): manual pentest vs Xploiter on the
three local lab targets (vuln / lab / coverage) found three real gaps.
Each test here pins one fix at the signature/queue level; the live
before/after scan tables live in the loop report.

1. GraphQL grading was inverted: a served schema graded Informational,
   a refusal graded Suspected.
2. CORS origin reflection was undetectable: no probe sent an Origin,
   and the passive check only recognised the "*" wildcard.
3. JWT signature-less trust was unreachable: the only auth probe was
   "Bearer null", which a JWT endpoint rejects as unparseable — the
   alg=none fallacy was never actually exercised.
"""
from detection.signature import SignatureDetector

ORIGIN = "https://evil.example.org"
INTROSPECTION = "{ __schema { queryType { fields { name } } } }"


def _graphql(body, status=200):
    return SignatureDetector().analyze(
        {
            "url": "https://example.test/graphql",
            "payload": INTROSPECTION,
            "status_code": status,
            "response_size": len(body),
            "response_time": 0.1,
            "response_headers": {"Content-Type": "application/json"},
            "response_body": body,
            "request_headers": {"Content-Type": "application/json"},
            "attack_category": "GraphQL_Introspection",
        }
    )


def test_graphql_schema_served_is_confirmed():
    result = _graphql(
        '{"data":{"__schema":{"queryType":{"name":"Query",'
        '"fields":[{"name":"hero"},{"name":"secretConfig"}]}}}}'
    )
    assert result["attack_type"] == "GraphQL_Introspection"
    assert result["finding_status"] == "Confirmed"
    assert result["has_proof"] is True
    assert result["points"] == 40


def test_graphql_introspection_refusal_is_not_a_finding():
    result = _graphql(
        '{"errors":[{"message":"GraphQL introspection is disabled"}]}',
        status=400,
    )
    # No GraphQL finding of any grade on a working control.
    assert result["attack_type"] != "GraphQL_Introspection"
    assert result["finding_status"] not in ("Confirmed", "Suspected")


def test_graphql_ambiguous_response_stays_suspected():
    result = _graphql('{"data":{"hero":{"name":"R2-D2"}}}')
    assert result["attack_type"] == "GraphQL_Introspection"
    assert result["finding_status"] == "Suspected"
    assert result["has_proof"] is False


def _cors(acao, acac=None, origin=ORIGIN):
    headers = {"Content-Type": "application/json",
               "Access-Control-Allow-Origin": acao}
    if acac is not None:
        headers["Access-Control-Allow-Credentials"] = acac
    return SignatureDetector().analyze(
        {
            "url": "https://example.test/api/data",
            "payload": "",
            "status_code": 200,
            "response_size": 30,
            "response_time": 0.1,
            "response_headers": headers,
            "response_body": '{"data":"account-summary"}',
            "request_headers": {"Origin": origin},
            "attack_category": "CORS_Misconfiguration",
        }
    )


def test_cors_reflected_origin_with_credentials_is_confirmed():
    result = _cors(ORIGIN, acac="true")
    assert result["attack_type"] == "CORS_Misconfiguration"
    assert result["finding_status"] == "Confirmed"
    assert result["has_proof"] is True
    assert result["is_vulnerable"] is True


def test_cors_reflected_origin_without_credentials_is_suspected():
    result = _cors(ORIGIN)
    assert result["attack_type"] == "CORS_Misconfiguration"
    assert result["finding_status"] == "Suspected"
    assert result["has_proof"] is False


def test_cors_fixed_allowlist_is_not_a_finding():
    result = _cors("https://app.example.com", acac="true")
    assert result["attack_type"] != "CORS_Misconfiguration"


def test_jwt_alg_none_helper_decodes_header():
    from main import _alg_none_jwt

    assert SignatureDetector._jwt_alg_is_none(f"Bearer {_alg_none_jwt()}")
    assert not SignatureDetector._jwt_alg_is_none("Bearer null")
    assert not SignatureDetector._jwt_alg_is_none("")
    assert not SignatureDetector._jwt_alg_is_none("Basic dXNlcjpwYXNz")


def _auth_probe(token, status, body, baseline_status=401):
    return SignatureDetector().analyze(
        {
            "url": "https://example.test/auth/jwt_admin",
            "payload": "",
            "status_code": status,
            "response_size": len(body),
            "response_time": 0.1,
            "response_headers": {"Content-Type": "application/json"},
            "response_body": body,
            "request_headers": {"Authorization": f"Bearer {token}"},
            "attack_category": "Auth_Weakness",
        },
        baseline_telemetry={
            "status_code": baseline_status,
            "response_body": '{"error":"unauthorized"}',
            "response_size": 24,
            "response_time": 0.05,
        },
    )


def test_jwt_alg_none_unlocking_admin_data_is_confirmed():
    from main import _alg_none_jwt

    result = _auth_probe(
        _alg_none_jwt(), 200,
        '{"email":"alice@example.com","role":"admin","admin_panel":true}',
    )
    assert result["attack_type"] == "Auth_Weakness"
    assert result["finding_status"] == "Confirmed"
    assert result["has_proof"] is True


def test_jwt_alg_none_rejected_is_not_confirmed():
    from main import _alg_none_jwt

    result = _auth_probe(_alg_none_jwt(), 401, '{"error":"unauthorized"}')
    assert result["finding_status"] != "Confirmed"
    assert result["has_proof"] is False


# --- Online retest 2026-12-03 (demo.testfire.net): false Confirmed -------
# The forged-token probe against a classic form login (POST /doLogin)
# Confirmed an "auth bypass" that manual testing could not reproduce
# with any payload: the probe response was just a slightly larger login
# FAILURE page (200, size-delta differential, zero sensitive data).
# Confirmed must require sensitive data in the probe response.

_LOGIN_FAILURE_PAGE = (
    "<html><head><title>Altoro Mutual - Login</title></head><body>"
    "<form action=\"doLogin\" method=\"post\">"
    "<input name=\"uid\"><input name=\"passw\" type=\"password\">"
    "<p>Login Failed: Please verify your username and password.</p>"
    + ("x" * 300) + "</body></html>"
)


def test_jwt_probe_against_form_login_failure_is_not_confirmed():
    from main import _alg_none_jwt

    result = SignatureDetector().analyze(
        {
            "url": "http://demo.testfire.net/doLogin",
            "payload": "",
            "status_code": 200,
            "response_size": len(_LOGIN_FAILURE_PAGE),
            "response_time": 0.2,
            "response_headers": {"Content-Type": "text/html"},
            "response_body": _LOGIN_FAILURE_PAGE,
            "request_headers": {"Authorization": f"Bearer {_alg_none_jwt()}"},
            "attack_category": "Auth_Weakness",
        },
        baseline_telemetry={
            "status_code": 200,
            "response_body": _LOGIN_FAILURE_PAGE[: len(_LOGIN_FAILURE_PAGE) - 200],
            "response_size": len(_LOGIN_FAILURE_PAGE) - 200,
            "response_time": 0.15,
        },
    )
    assert result["attack_type"] == "Auth_Weakness"
    assert result["finding_status"] == "Suspected"
    assert result["has_proof"] is False
    assert "not proven" in result["proof_of_concept"]


def test_auth_probe_no_header_differential_only_is_not_confirmed():
    body = "<html><body><h1>Welcome</h1>" + ("y" * 400) + "</body></html>"
    result = SignatureDetector().analyze(
        {
            "url": "http://example.test/login",
            "payload": "Bearer null",
            "status_code": 200,
            "response_size": len(body),
            "response_time": 0.2,
            "response_headers": {"Content-Type": "text/html"},
            "response_body": body,
            "request_headers": {},
            "attack_category": "Auth_Weakness",
        },
        baseline_telemetry={
            "status_code": 200,
            "response_body": body[: len(body) - 200],
            "response_size": len(body) - 200,
            "response_time": 0.15,
        },
    )
    assert result["finding_status"] != "Confirmed"
    assert result["has_proof"] is False


def test_auth_queue_includes_jwt_probe_and_cors_probe():
    from main import _select_test_queue

    queue = [
        {"type": "Broken_Authentication", "method": "GET", "payload": ""},
        {"type": "Broken_Authentication_JWT", "method": "GET", "payload": "",
         "attack_category": "Auth_Weakness"},
        {"type": "CORS_Misconfiguration", "method": "GET", "payload": "",
         "attack_category": "CORS_Misconfiguration"},
        {"type": "Baseline_Inspection", "method": "GET", "payload": ""},
    ]
    selected = _select_test_queue(
        {"url": "https://example.test/auth/jwt_admin", "method": "GET"}, queue)
    types = [item["type"] for item in selected]
    assert "Broken_Authentication_JWT" in types
    assert "CORS_Misconfiguration" in types


def test_default_queue_includes_cors_probe():
    from main import _select_test_queue

    queue = [
        {"type": "SQL_Injection_GET", "method": "GET", "payload": "' OR 1=1 --"},
        {"type": "Cross_Site_Scripting", "method": "GET", "payload": "<script>"},
        {"type": "Command_Injection", "payload": "; cat /etc/passwd"},
        {"type": "CORS_Misconfiguration", "method": "GET", "payload": "",
         "attack_category": "CORS_Misconfiguration"},
        {"type": "Baseline_Inspection", "method": "GET", "payload": ""},
    ]
    selected = _select_test_queue(
        {"url": "https://example.test/api/data", "method": "GET"}, queue)
    assert "CORS_Misconfiguration" in [item["type"] for item in selected]
