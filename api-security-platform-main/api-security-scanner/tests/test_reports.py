import os
import json
import pytest
from pathlib import Path
from reports.pdf_generator import PDFReportGenerator
from reports.json_exporter import JSONReportExporter
from reports.html_exporter import HTMLReportExporter

def test_pdf_report_generation():
    generator = PDFReportGenerator()
    dummy_session = {
        "id": 999,
        "target_url": "http://example-target.org",
        "overall_risk_score": 55.5,
        "overall_severity": "Medium",
        "total_endpoints_found": 2,
        "total_vulnerabilities_found": 1
    }
    dummy_findings = [{
        "url": "http://example-target.org/api",
        "attack_type": "Security_Misconfiguration",
        "severity": "Medium",
        "risk_score": 55.5,
        "recommendation": "Enforce strict CSP and frame options."
    }]

    file_path = generator.generate(dummy_session, dummy_findings)
    assert os.path.exists(file_path)
    assert file_path.endswith(".pdf")

def _pdf_text(pdf_path):
    """Extract the text reportlab embedded in a generated PDF (stdlib only).

    Content streams are ASCII85 + Flate encoded; text is drawn as
    ``(fragment) Tj`` operations whose fragments are joined in order.
    """
    import base64
    import re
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
            text = frag[1 : frag.rfind(b")")]
            text = text.replace(b"\\(", b"(").replace(b"\\)", b")")
            text = text.replace(b"\\\\", b"\\")
            fragments.append(text.decode("latin-1"))
    return re.sub(r"\s+", " ", " ".join(fragments))


def test_pdf_report_describes_scoring_truthfully(tmp_path):
    """Regression (2026-12-04): the PDF report once claimed the three
    detection layers compose the score ("three independent detection
    layers", "composite score"); the wording fix then said the AI
    layers "do not add to the score" (true while their weights were
    0). Reality since the 2026-12-04 scoring integration: the
    Confirmed grading is Layer 1's proof alone; the risk score is
    anchored by Layer 1 with Layers 2/3 adding a small measured
    corroboration contribution, bounded so no unproven finding can
    reach the Critical band."""
    generator = PDFReportGenerator(output_dir=str(tmp_path))
    dummy_session = {
        "id": 1002,
        "target_url": "http://example-target.org",
        "overall_risk_score": 55.5,
        "overall_severity": "Medium",
        "total_endpoints_found": 2,
        "total_vulnerabilities_found": 1,
    }
    dummy_findings = [{
        "url": "http://example-target.org/api",
        "attack_type": "Security_Misconfiguration",
        "severity": "Medium",
        "risk_score": 55.5,
        "recommendation": "Enforce strict CSP and frame options.",
    }]

    file_path = generator.generate(dummy_session, dummy_findings)
    text = _pdf_text(file_path)

    # The corrected, truthful wording is present (executive summary +
    # methodology).
    assert "determined by Layer 1's proof-verified signature results" in text
    assert "corroboration" in text.lower()
    # The stale claims from both earlier eras are gone.
    assert "do not add to the score" not in text
    assert "carries no weight in the risk score" not in text
    assert "composite score" not in text.lower()
    assert "three independent detection layers" not in text.lower()


def test_html_report_describes_scoring_truthfully(tmp_path):
    exporter = HTMLReportExporter(output_dir=str(tmp_path))
    dummy_session = {"id": 1003, "target_url": "http://example-target.org", "overall_risk_score": 55.5, "overall_severity": "Medium"}
    dummy_findings = [{"url": "http://example-target.org/api", "attack_type": "Security_Misconfiguration", "severity": "Medium", "risk_score": 55.5, "recommendation": "Check CSP headers."}]

    file_path = exporter.export(dummy_session, dummy_findings)
    html = Path(file_path).read_text(encoding="utf-8")
    assert "determined by Layer 1's proof-verified signature results" in html
    assert "corroboration contribution" in html
    assert "do not add to the score" not in html


def test_risk_scorer_docstring_matches_integration_design():
    from detection.risk_scorer import RiskScorer

    doc = RiskScorer.__doc__ or ""
    assert "Combines point contributions" not in doc
    assert "weighted 0" not in doc
    # Zohaib's order (2026-12-04): every layer is used in scoring; the
    # weights are the grid-search choice, both positive.
    assert RiskScorer.ML_WEIGHT == 0.60
    assert RiskScorer.BODY_MODEL_WEIGHT == 1.00
    assert RiskScorer.UNPROVEN_SCORE_CAP < 70.0


def test_json_report_export():
    exporter = JSONReportExporter()
    dummy_session = {"id": 999, "target_url": "http://example-target.org", "overall_risk_score": 55.5, "overall_severity": "Medium"}
    dummy_eps = [{"url": "http://example-target.org/api", "method": "GET"}]
    dummy_findings = [{"attack_type": "Security_Misconfiguration", "risk_score": 55.5}]

    file_path = exporter.export(dummy_session, dummy_eps, dummy_findings)
    assert os.path.exists(file_path)
    assert file_path.endswith(".json")

def test_html_report_export():
    exporter = HTMLReportExporter()
    dummy_session = {"id": 999, "target_url": "http://example-target.org", "overall_risk_score": 55.5, "overall_severity": "Medium"}
    dummy_findings = [{"url": "http://example-target.org/api", "attack_type": "Security_Misconfiguration", "severity": "Medium", "risk_score": 55.5, "recommendation": "Check CSP headers."}]

    file_path = exporter.export(dummy_session, dummy_findings)
    assert os.path.exists(file_path)
    assert file_path.endswith(".html")


def test_sarif_report_export_contains_structured_proof_and_status(tmp_path):
    from reports.sarif_exporter import SARIFReportExporter

    session = {
        "id": 1001,
        "target_url": "https://example.test",
        "overall_risk_score": 40.0,
        "overall_severity": "High",
        "total_endpoints_found": 1,
        "total_vulnerabilities_found": 1,
    }
    findings = [
        {
            "url": "https://example.test/api/users/1",
            "method": "GET",
            "attack_type": "BOLA_IDOR",
            "finding_status": "Confirmed",
            "severity": "High",
            "risk_score": 40.0,
            "signature_triggered": "Unauthorized object access returned sensitive object properties",
            "request_payload": "id=1",
            "response_status": 200,
            "recommendation": "Enforce object-level authorization.",
        },
        {
            "url": "https://example.test/health",
            "method": "GET",
            "attack_type": "Security_Misconfiguration",
            "finding_status": "Informational",
            "severity": "Low",
            "risk_score": 3.5,
            "signature_triggered": "Missing headers",
        },
    ]

    path = SARIFReportExporter(output_dir=str(tmp_path)).export(session, findings)
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    results = document["runs"][0]["results"]
    assert document["version"] == "2.1.0"
    assert len(results) == 2
    assert results[0]["properties"]["confirmed"] is True
    assert results[0]["level"] == "error"
    assert results[0]["locations"][0]["logicalLocations"][0]["kind"] == "endpoint"
    assert "Unauthorized object access" in results[0]["message"]["text"]
    assert results[1]["properties"]["confirmed"] is False
    assert "apiSecurityIdentity" in results[0]["partialFingerprints"]
