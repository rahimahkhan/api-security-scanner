"""Proof-quality accuracy round (2026-12-06): the by-color autopsy.

On duck-store.escape.tech, GET /api/v1/products/filter/by-color was
reported SQL Injection CRITICAL Confirmed at 100.0/100 with an XSS
payload recorded as the proof probe. The full autopsy (manual probes
against the live demo, 2026-12-06):

- the baseline was the parameter-less request — a 422 "Field
  required" validation error (91 bytes), not the same request with an
  ordinary color value;
- the probe binder blanked the sibling `sort` parameter to "", and
  an empty ORDER BY is itself a Postgres syntax error, so EVERY probe
  bound to the endpoint received a genuine database error body;
- the matched signature was the catch-all "(?i)SyntaxError.*SQL";
- the balanced-quote control returned None for quote-less payloads,
  so XSS/CMDi/LFI probes skipped the control gate entirely, while the
  one genuine quote probe was downgraded because its control still
  carried the blanked sibling and errored too.

These tests pin the hardened rules: concrete DB error signatures, a
fair (ordinary-value) baseline for proof, an SQLi family gate on the
proof probe, an ordinary-value control that always runs, sibling
parameters that are never blanked, verification-block family
coherence, and the session severity cap without a Confirmed finding.
"""
import logging

from detection.signature import SignatureDetector

logging.disable(logging.CRITICAL)

JSON = {"content-type": "application/json"}
PG_ERROR = (
    '{"detail":"Query error: (sqlalchemy.dialects.postgresql.asyncpg.'
    'ProgrammingError) <class \'asyncpg.exceptions.PostgresSyntaxError\'>: '
    'unterminated quoted string at or near \\"\'\\"\\n'
    '[SQL: SELECT * FROM products WHERE color LIKE \'%\'%\' ORDER BY name]"}'
)
HEALTHY = '{"username": "name1", "email": "n@example.com"}'


class FakeEngine:
    """Scripted request engine: returns canned responses per call."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def send_request(self, method, url, payload=None, custom_headers=None,
                     json_payload=None, query_params=None, form_data=None,
                     follow_redirects=True):
        self.calls.append({
            "method": method, "url": url, "payload": payload,
            "query_params": query_params, "form_data": form_data,
            "json_payload": json_payload,
        })
        if not self.responses:
            raise AssertionError("fake engine called more times than scripted")
        return self.responses.pop(0)


def _ok(body):
    return {"status_code": 200, "response_body": body,
            "response_time": 0.1, "error": None}


def _err(body):
    return {"status_code": 500, "response_body": body,
            "response_time": 0.1, "error": None}


# ---------------------------------------------------------- signatures --

def test_loose_sql_error_catchalls_are_gone():
    patterns = SignatureDetector.SQL_ERROR_PATTERNS
    assert r"(?i)SyntaxError.*SQL" not in patterns
    assert r"(?i)PostgreSQL.*ERROR" not in patterns
    assert r"(?i)SQL syntax" not in patterns


def test_prose_mentioning_syntax_error_and_sql_is_not_db_evidence():
    """A page that merely TALKS about a SyntaxError and SQL (docs,
    tutorials) matched the old catch-all. It must not even attribute
    an SQLi finding's proof."""
    det = SignatureDetector()
    res = det.analyze({
        "url": "http://t/docs", "payload": "' OR 1=1 --",
        "attack_category": "SQL_Injection", "status_code": 200,
        "response_size": 120, "response_headers": JSON,
        "response_body": '{"page":"SyntaxError while parsing — see the SQL guide"}',
        "response_time": 0.1,
    }, baseline_telemetry={
        "status_code": 200, "response_size": 30,
        "response_body": '{"page":"docs"}', "response_time": 0.1,
        "response_headers": JSON,
    })
    assert res["attack_type"] == "SQL_Injection"
    assert res["finding_status"] == "Suspected"
    assert res["has_proof"] is False


def test_real_postgres_error_still_confirms_at_analyze_level():
    det = SignatureDetector()
    res = det.analyze({
        "url": "http://t/filter?color='", "payload": "'",
        "attack_category": "SQL_Injection", "status_code": 400,
        "response_size": len(PG_ERROR), "response_headers": JSON,
        "response_body": PG_ERROR, "response_time": 0.1,
    }, baseline_telemetry={
        "status_code": 200, "response_size": 2, "response_body": "[]",
        "response_time": 0.1, "response_headers": JSON,
    })
    assert res["attack_type"] == "SQL_Injection"
    assert res["finding_status"] == "Confirmed"
    assert res["has_proof"] is True


# ------------------------------------------------------- fair baseline --

def test_param_validation_error_baseline_detector():
    det = SignatureDetector()
    fair_api_body = (
        '{"detail":[{"type":"missing","loc":["query","color"],'
        '"msg":"Field required","input":null}]}')
    assert det._baseline_is_param_validation_error(
        {"status_code": 422, "response_body": fair_api_body}, "color") is True
    # A healthy response is not a validation error.
    assert det._baseline_is_param_validation_error(
        {"status_code": 200, "response_body": "[]"}, "color") is False
    # A validation error naming a DIFFERENT parameter does not count.
    assert det._baseline_is_param_validation_error(
        {"status_code": 422, "response_body": fair_api_body}, "sort") is False
    # No bound parameter -> nothing to judge.
    assert det._baseline_is_param_validation_error(
        {"status_code": 422, "response_body": fair_api_body}, "") is False


def test_sql_error_cannot_confirm_without_fair_baseline():
    """Rule 1: with the baseline marked unusable for proof (no fair
    ordinary-value baseline exists), SQL error evidence grades as a
    lead, never a Confirmed."""
    det = SignatureDetector()
    res = det.analyze({
        "url": "http://t/filter?color='", "payload": "'",
        "attack_category": "SQL_Injection", "status_code": 400,
        "response_size": len(PG_ERROR), "response_headers": JSON,
        "response_body": PG_ERROR, "response_time": 0.1,
        "bound_parameter": "color",
    }, baseline_telemetry={
        "status_code": 422, "response_size": 91,
        "response_body": '{"detail":"Field required"}',
        "response_time": 0.1, "response_headers": JSON,
        "proof_baseline_invalid": True,
    })
    assert res["finding_status"] == "Suspected"
    assert res["has_proof"] is False
    assert "no fair" in res["proof_of_concept"]


def test_manufactured_error_in_baseline_and_probe_confirms_nothing():
    """The exact by-color wire shape under the old binder: the probe
    (an XSS payload) and the ordinary-value request BOTH return the
    manufactured Postgres error (blanked sibling). Error evidence
    that is not new against the fair baseline confirms nothing."""
    det = SignatureDetector()
    probe_body = (
        '{"detail":"Query error: PostgresSyntaxError: syntax error at '
        'end of input\\n[SQL: SELECT * FROM products WHERE color LIKE '
        '\'%<script>alert(1)</script>%\' ORDER BY ]"}')
    baseline_body = (
        '{"detail":"Query error: PostgresSyntaxError: syntax error at '
        'end of input\\n[SQL: SELECT * FROM products WHERE color LIKE '
        '\'%test%\' ORDER BY ]"}')
    res = det.analyze({
        "url": "http://t/filter", "payload": "<script>alert(1)</script>",
        "attack_category": "Cross_Site_Scripting", "status_code": 400,
        "response_size": len(probe_body), "response_headers": JSON,
        "response_body": probe_body, "response_time": 0.1,
        "bound_parameter": "color",
    }, baseline_telemetry={
        "status_code": 400, "response_size": len(baseline_body),
        "response_body": baseline_body, "response_time": 0.1,
        "response_headers": JSON,
    })
    assert res["finding_status"] != "Confirmed"
    assert res["has_proof"] is False


# --------------------------------------------------------- family gate --

def test_cross_family_probe_cannot_carry_sqli_proof():
    """Rule 2: an XSS probe can never produce SQLi proof — the
    verification must downgrade WITHOUT sending a single request."""
    from main import verify_sql_error_proof
    det = SignatureDetector()
    sig_res = {
        "has_proof": True, "finding_status": "Confirmed",
        "attack_type": "SQL_Injection",
        "proof_of_concept": "SQL Error signature matched: X",
        "is_vulnerable": True, "confidence": "High", "points": 40,
    }
    engine = FakeEngine([])
    out = verify_sql_error_proof(
        engine, det, sig_res, {"type": "Cross_Site_Scripting"}, "GET",
        "http://t/filter", "<script>alert(1)</script>", None,
        {"color": "<script>alert(1)</script>"}, None, None, {}, {})
    assert out["finding_status"] == "Suspected"
    assert out["has_proof"] is False
    assert "different attack family" in out["proof_of_concept"]
    assert engine.calls == []


def test_sqli_family_probe_detection():
    from main import _is_sqli_family_probe
    assert _is_sqli_family_probe({"type": "SQL_Injection_Error"}, "'") is True
    assert _is_sqli_family_probe({"type": "SQL_Injection_GET"}, "x") is True
    assert _is_sqli_family_probe({"type": "Cross_Site_Scripting"},
                                 "<script>alert('x')</script>") is False
    assert _is_sqli_family_probe({"type": "Command_Injection"},
                                 "; cat /etc/passwd") is False
    assert _is_sqli_family_probe({}, "'") is True
    assert _is_sqli_family_probe({}, "<script>alert(1)</script>") is False
    assert _is_sqli_family_probe({}, "' OR 1=1 --") is True


def test_quoteless_probe_still_gets_ordinary_value_control():
    """Before 2026-12-06 a quote-less payload skipped EVERY control
    (the balanced-quote control is None without a quote). The
    ordinary-value control now always runs."""
    from main import verify_sql_error_proof
    det = SignatureDetector()
    sig_res = {
        "has_proof": True, "finding_status": "Confirmed",
        "attack_type": "SQL_Injection",
        "proof_of_concept": "SQL Error signature matched: X",
        "is_vulnerable": True, "confidence": "High", "points": 40,
    }
    # Ordinary value errors too -> downgrade at the benign gate.
    engine = FakeEngine([_err(PG_ERROR), _err(PG_ERROR)])
    out = verify_sql_error_proof(
        engine, det, dict(sig_res), {"type": "SQL_Injection_GET"}, "GET",
        "http://t/search", "1 OR 1=1", None, {"q": "1 OR 1=1"},
        None, None, {}, {})
    assert out["finding_status"] == "Suspected"
    assert "ordinary-value control" in out["proof_of_concept"]
    # Ordinary value clean -> Confirmed stands, benign control recorded.
    engine = FakeEngine([_err(PG_ERROR), _ok(HEALTHY)])
    out = verify_sql_error_proof(
        engine, det, dict(sig_res), {"type": "SQL_Injection_GET"}, "GET",
        "http://t/search", "1 OR 1=1", None, {"q": "1 OR 1=1"},
        None, None, {}, {})
    assert out["finding_status"] == "Confirmed"
    assert out["proof_control"]["ordinary_value_control"]
    assert "balanced_quote_control" not in out["proof_control"]


# -------------------------------------------------------------- binder --

def test_query_binder_never_blanks_sibling_parameters():
    """The by-color binding bug: siblings get their ordinary value
    (spec default / required placeholder) or are omitted — never ""."""
    from main import _bind_payload_to_endpoint
    ep = {
        "query_fields": ["color", "sort"],
        "query_defaults": {"color": "test", "sort": "name"},
    }
    q, f = _bind_payload_to_endpoint(ep, "GET", "' OR 1=1 --", "color")
    assert q == {"color": "' OR 1=1 --", "sort": "name"}
    assert f is None
    q, f = _bind_payload_to_endpoint(ep, "GET", "'", "sort")
    assert q == {"color": "test", "sort": "'"}
    # Optional sibling without a recorded ordinary value is omitted.
    ep2 = {"query_fields": ["color", "sort"]}
    q, f = _bind_payload_to_endpoint(ep2, "GET", "x", "color")
    assert q == {"color": "x"}


def test_openapi_import_records_query_defaults():
    from core.openapi_import import parse_openapi_spec
    spec = {
        "openapi": "3.0.0",
        "paths": {"/filter": {"get": {
            "parameters": [
                {"name": "color", "in": "query", "required": True,
                 "schema": {"type": "string"}},
                {"name": "sort", "in": "query",
                 "schema": {"type": "string", "default": "name"}},
                {"name": "page", "in": "query",
                 "schema": {"type": "integer"}},
            ]}}},
    }
    eps = parse_openapi_spec(spec, "http://t")
    assert eps[0]["query_fields"] == ["color", "sort", "page"]
    assert eps[0]["query_defaults"] == {"color": "test", "sort": "name"}


# ------------------------------------------------- verification blocks --

def _rendered_text(blocks):
    parts = []
    for variant in ("simple", "technical"):
        parts.extend(blocks[variant]["steps"])
        parts.append(blocks[variant]["expected"])
        parts.append(blocks[variant]["safe"])
    return "\n".join(parts)


def test_verification_block_never_mixes_families():
    """Rule 5: payload, steps, expected line and proof text of a
    finding all come from the finding's own family — including the
    exact by-color record (SQL_Injection + the XSS string)."""
    from dashboard.verification_steps import verification_for, VERIFICATION
    cases = [
        ("SQL_Injection", "<script>alert(1)</script>"),
        ("SQL_Injection", "; cat /etc/passwd"),
        ("SQL_Injection", "../../../../../../etc/passwd"),
        ("Cross_Site_Scripting", "' OR 1=1 --"),
        ("Command_Injection", "' OR 1=1 --"),
        ("Local_File_Inclusion", "<script>alert(1)</script>"),
    ]
    for attack, foreign_payload in cases:
        blocks = verification_for({
            "attack_type": attack, "url": "http://t/filter",
            "method": "GET", "parameter": "color",
            "payload": foreign_payload,
        })
        text = _rendered_text(blocks)
        assert foreign_payload not in text, (attack, foreign_payload)
        # The type's own canonical payload takes its place.
        assert VERIFICATION[attack]["payload"] in text, attack


def test_verification_block_keeps_own_family_payload():
    from dashboard.verification_steps import verification_for
    blocks = verification_for({
        "attack_type": "SQL_Injection", "url": "http://t/filter",
        "method": "GET", "parameter": "color",
        "payload": "' OR '1'='1",
    })
    assert "' OR '1'='1" in _rendered_text(blocks)


# --------------------------------------------------------- session cap --

def test_session_severity_caps_at_medium_without_confirmed():
    from dashboard.results_grouping import summarize_findings

    def f(status, score):
        return {"url": "http://t/a", "method": "GET",
                "attack_type": "SQL_Injection", "severity": "High",
                "finding_status": status, "risk_score": score}

    s = summarize_findings([f("Suspected", 45.0)])
    assert s["severity"] == "MEDIUM"
    s = summarize_findings([f("Suspected", 69.99)])
    assert s["severity"] == "MEDIUM"
    s = summarize_findings([f("Confirmed", 45.0)])
    assert s["severity"] == "HIGH"
    s = summarize_findings([f("Confirmed", 95.0)])
    assert s["severity"] == "CRITICAL"
