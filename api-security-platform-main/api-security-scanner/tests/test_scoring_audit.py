"""Scoring audit tests (2026-11-29): severity is per-category impact,
confidence is the proof status, and Confirmed findings carry a structured
proof record. See scoring-audit-design-2026-11-29.md."""
import pytest
from detection.risk_scorer import RiskScorer


def _score(attack_type, has_proof, points=40.0):
    scorer = RiskScorer()
    return scorer.calculate_risk(
        {"matched": True, "has_proof": has_proof, "attack_type": attack_type,
         "points": points,
         "finding_status": "Confirmed" if has_proof else "Suspected",
         "proof_of_concept": "test proof"},
        {"is_anomaly": False, "points": 0.0},
        {"lstm_points": 0.0, "autoencoder_points": 0.0},
        "http://localhost/api", "GET",
        telemetry_data={"status_code": 200, "response_size": 100,
                        "response_time": 0.1},
        baseline_telemetry={"status_code": 200, "response_size": 90,
                            "response_body": "ok"},
        payload="<script>alert(1)</script>",
    )


@pytest.mark.parametrize("attack_type,expected", [
    ("SQL_Injection", "CRITICAL"),
    ("Command_Injection", "CRITICAL"),
    ("BOLA_IDOR", "CRITICAL"),
    ("Cross_Site_Scripting", "HIGH"),
    ("XSS", "HIGH"),
    ("Local_File_Inclusion", "HIGH"),
    ("Mass_Assignment", "HIGH"),
    ("XXE", "HIGH"),
    ("Open_Redirect", "MEDIUM"),
    ("Sensitive_Data_Exposure", "MEDIUM"),
    ("Verbose_Error_Exposure", "MEDIUM"),
    ("Auth_Weakness", "MEDIUM"),
    ("Security_Misconfiguration", "LOW"),
    ("CORS_Misconfiguration", "LOW"),
    ("Rate_Limit_Observation", "LOW"),
])
def test_category_severity_mapping(attack_type, expected):
    res = _score(attack_type, True)
    assert res["severity"] == expected
    assert res["confidence"] == "Confirmed"
    assert res["total_score"] == 70.0  # numeric score unchanged by the audit


def test_confirmed_open_redirect_is_medium_not_critical():
    res = _score("Open_Redirect", True)
    assert res["severity"] == "MEDIUM"
    assert res["confidence"] == "Confirmed"
    assert res["total_score"] == 70.0


def test_unknown_category_falls_back_to_score_severity():
    res = _score("Something_New", True)
    assert res["severity"] == "CRITICAL"  # 70 -> CRITICAL by score
    res2 = _score("Something_New", False, points=10.0)
    assert res2["severity"] == "LOW"  # 10 -> LOW by score


def test_no_signal_has_no_severity():
    scorer = RiskScorer()
    res = scorer.calculate_risk(
        {"matched": False, "has_proof": False, "attack_type": "SQL_Injection",
         "points": 40.0},
        {"is_anomaly": False, "points": 0.0},
        {"lstm_points": 0.0, "autoencoder_points": 0.0},
        "http://localhost/api", "GET",
        telemetry_data={"status_code": 200, "response_size": 100,
                        "response_time": 0.1},
    )
    assert res["total_score"] == 0.0
    assert res["severity"] == "NONE"
    assert res["finding_status"] == "Informational"
    assert res["proof_detail"] is None


def test_proof_detail_present_only_for_confirmed():
    res = _score("Cross_Site_Scripting", True)
    detail = res["proof_detail"]
    assert detail is not None
    for field in ("baseline", "test", "control", "expected", "actual",
                  "confidence", "reason"):
        assert field in detail, field
    assert detail["baseline"] == "HTTP 200, 90 bytes"
    assert detail["test"]["endpoint"] == "http://localhost/api"
    assert detail["test"]["payload"] == "<script>alert(1)</script>"
    assert detail["control"] is None  # no control step ran for this category
    assert "XSS" in detail["reason"] or "reflection" in detail["expected"]

    res_sus = _score("Cross_Site_Scripting", False)
    assert res_sus["proof_detail"] is None
    assert res_sus["confidence"] == "Suspected"


def test_proof_detail_records_sql_control():
    scorer = RiskScorer()
    res = scorer.calculate_risk(
        {"matched": True, "has_proof": True, "attack_type": "SQL_Injection",
         "points": 40.0, "finding_status": "Confirmed",
         "proof_of_concept": "SQL Error signature matched",
         "proof_control": {
             "type": "balanced-quote control",
             "control_payload": "''",
             "repeat": "SQL error reproduced on sequential identical repeat",
             "control": "SQL error absent on balanced-quote control",
         }},
        {"is_anomaly": False, "points": 0.0},
        {"lstm_points": 0.0, "autoencoder_points": 0.0},
        "http://localhost/api", "GET",
        telemetry_data={"status_code": 500, "response_size": 120,
                        "response_time": 0.1},
        baseline_telemetry={"status_code": 200, "response_size": 90,
                            "response_body": "ok"},
        payload="'",
    )
    detail = res["proof_detail"]
    assert detail is not None
    assert detail["control"]["type"] == "balanced-quote control"
    assert detail["control"]["control_payload"] == "''"
    assert detail["confidence"].startswith("Control passed")


def test_severity_rank_orders_risk():
    assert RiskScorer.SEVERITY_RANK["CRITICAL"] < RiskScorer.SEVERITY_RANK["HIGH"]
    assert RiskScorer.SEVERITY_RANK["HIGH"] < RiskScorer.SEVERITY_RANK["MEDIUM"]
    assert RiskScorer.SEVERITY_RANK["MEDIUM"] < RiskScorer.SEVERITY_RANK["LOW"]


def test_finding_detail_renders_proof_and_confidence():
    """Display step: the finding page labels finding_status as Confidence
    and renders the structured proof record when one is stored."""
    import json as _json
    from dashboard.app import create_app
    from database.db import save_scan_session, save_endpoint, save_finding

    proof = {
        "baseline": "HTTP 200, 25 bytes",
        "test": {"endpoint": "http://t/sqli?id=1", "method": "GET",
                 "payload": "'"},
        "control": {"type": "balanced-quote control",
                    "control_payload": "''",
                    "repeat": "SQL error reproduced on sequential identical repeat",
                    "control": "SQL error absent on balanced-quote control"},
        "expected": "SQL error signature in the probe response",
        "actual": "SQL Error signature matched",
        "confidence": "Control passed: balanced-quote control",
        "reason": "signature.py error-based SQLi branch",
    }
    session = save_scan_session(target_url="http://t", total_endpoints=1)
    ep = save_endpoint(session.id, "http://t/sqli?id=1", "GET")
    finding = save_finding(
        session_id=session.id, endpoint_id=ep.id,
        attack_type="SQL_Injection", severity="CRITICAL", risk_score=70.0,
        finding_status="Confirmed",
        signature_triggered="SQL error pattern",
        proof_detail=_json.dumps(proof),
    )

    app = create_app()
    app.config["TESTING"] = True
    client = app.test_client()

    detail = client.get(f"/finding/{finding.id}")
    assert detail.status_code == 200
    assert b"Confidence" in detail.data
    assert b"balanced-quote control" in detail.data
    assert b"SQL Error signature matched" in detail.data

    api = client.get(f"/api/sessions/{session.id}")
    assert api.status_code == 200
    findings = api.get_json()["findings"]
    assert len(findings) == 1
    assert findings[0]["confidence"] == "Confirmed"
    assert findings[0]["severity"] == "CRITICAL"
    assert findings[0]["proof_detail"]["control"]["type"] == "balanced-quote control"


def test_exporters_carry_confidence_and_proof():
    """Display step: HTML/PDF/SARIF exports show Confidence and carry
    the proof record; JSON passes the fields through as-is."""
    import json as _json
    from reports.html_exporter import HTMLReportExporter
    from reports.pdf_generator import PDFReportGenerator
    from reports.sarif_exporter import build_sarif_document

    proof = {"baseline": "HTTP 200, 25 bytes",
             "test": {"endpoint": "http://t/sqli?id=1", "method": "GET",
                      "payload": "'"},
             "control": None, "expected": "x", "actual": "y",
             "confidence": "c", "reason": "r"}
    finding = {"url": "http://t/sqli?id=1", "attack_type": "SQL_Injection",
               "severity": "CRITICAL", "risk_score": 70.0,
               "finding_status": "Confirmed", "confidence": "Confirmed",
               "proof_detail": proof, "recommendation": "Fix it."}
    session_data = {"id": 999991, "target_url": "http://t",
                    "overall_risk_score": 70.0, "overall_severity": "CRITICAL",
                    "total_endpoints_found": 1,
                    "total_vulnerabilities_found": 1}

    html_path = HTMLReportExporter().export(
        session_data, [finding], top_risks=[])
    html = open(html_path, encoding="utf-8").read()
    assert "Confidence" in html
    assert "Confirmed" in html

    pdf_path = PDFReportGenerator().generate(session_data, [finding])
    assert pdf_path.endswith(".pdf")

    doc = build_sarif_document(session_data, [finding])
    result = doc["runs"][0]["results"][0]
    assert result["properties"]["confidence"] == "Confirmed"
    assert result["properties"]["proof_detail"] == proof
    assert result["level"] == "error"  # Critical severity -> SARIF error
