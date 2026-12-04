import pytest
from detection.risk_scorer import RiskScorer

def test_risk_scorer_calculations():
    scorer = RiskScorer()
    
    mock_sig = {"matched": True, "has_proof": True, "attack_type": "SQL_Injection", "points": 40.0, "finding_status": "Confirmed"}
    mock_ml = {"is_anomaly": True, "anomaly_score": 0.5, "points": 12.5}
    mock_dl = {"lstm_probability": 0.85, "lstm_points": 7.5}

    res = scorer.calculate_risk(mock_sig, mock_ml, mock_dl, "http://localhost/api", "GET")
    
    # Scoring integration (2026-12-04; round-2 weights): 40 signature
    # + 30 verified-proof bonus + bounded AI corroboration at the
    # measured weights — ML 12.5 x 0.60 = 7.5, Layer 3 7.5 x 1.00 =
    # 7.5 -> 85.0.
    assert res["total_score"] == 85.0
    assert res["severity"] == "CRITICAL"
    # confidence_level was a misnomer for the triggered-layer count
    # (scoring audit 2026-11-29); layers_triggered is the real field.
    assert res["layers_triggered"] == 3
    assert res["confidence"] == "Confirmed"
    assert res["finding_status"] == "Confirmed"
    assert "recommendation" in res

def test_risk_scorer_layer_caps_and_boundaries():
    scorer = RiskScorer()

    # Enforce layer caps (Sig=40, ML=25, LSTM=15, Total=100)
    mock_sig_over = {"matched": True, "has_proof": True, "points": 90.0, "finding_status": "Confirmed"}
    mock_ml_over = {"is_anomaly": True, "points": 50.0}
    mock_dl_over = {"lstm_points": 30.0}

    res_cap = scorer.calculate_risk(mock_sig_over, mock_ml_over, mock_dl_over)
    assert res_cap["points_breakdown"]["signature_points"] == 40.0
    assert res_cap["points_breakdown"]["ml_points"] == 25.0
    assert res_cap["points_breakdown"]["lstm_points"] == 15.0
    # Layer caps still apply to each layer's points before the weights:
    # 40 + 0.60 x 25 + 1.00 x 15 + 30 proof bonus = 100 (raw exactly
    # 100 at the round-2 weights; the total cap would bind above it).
    assert res_cap["total_score"] == 100.0
    assert res_cap["severity"] == "CRITICAL"

    # Updated severity boundaries: 0=NONE, 0-15=LOW, 15-39=MEDIUM, 40-69=HIGH, 70+=CRITICAL
    assert RiskScorer.classify_severity(0.0) == "NONE"
    assert RiskScorer.classify_severity(14.0) == "LOW"
    assert RiskScorer.classify_severity(15.0) == "MEDIUM"
    assert RiskScorer.classify_severity(39.0) == "MEDIUM"
    assert RiskScorer.classify_severity(40.0) == "HIGH"
    assert RiskScorer.classify_severity(69.0) == "HIGH"
    assert RiskScorer.classify_severity(70.0) == "CRITICAL"

def test_ml_layer_points_alone_create_no_score():
    """Integration invariant (2026-12-04): The ML layers' points now contribute to
    the score at measured weights, but ONLY as corroboration of a
    signature finding. A pure ML anomaly (Layers 2-3) with NO signature match
    creates no scored finding — it is recorded as Informational, not a
    Suspected vulnerability."""
    scorer = RiskScorer()
    
    # 1. Clean request with zero signature/ML points -> Total score 0.0
    clean_sig = {"matched": False, "has_proof": False, "attack_type": "None", "points": 0.0}
    clean_ml = {"is_anomaly": False, "points": 0.0}
    clean_body = {"lstm_points": 0.0}

    res_clean = scorer.calculate_risk(clean_sig, clean_ml, clean_body, "http://localhost/api", "GET")
    assert res_clean["total_score"] == 0.0
    assert res_clean["severity"] == "NONE"
    assert res_clean["is_vulnerable"] is False

    # 2. The ML layers detect anomalies but the signature did not match: the
    # AI points are recorded in the breakdown, but the score is 0
    # and the status is Informational — statistical signal alone is not a
    # vulnerability.
    mock_sig_no_proof = {"matched": False, "has_proof": False, "attack_type": "SQL_Injection", "points": 40.0}
    mock_ml = {"is_anomaly": True, "points": 12.5}
    mock_dl = {"lstm_points": 7.5}

    res_anom = scorer.calculate_risk(mock_sig_no_proof, mock_ml, mock_dl, "http://localhost/api", "GET")
    assert res_anom["total_score"] == 0.0
    assert res_anom["severity"] == "NONE"
    assert res_anom["finding_status"] == "Informational"
    assert res_anom["points_breakdown"]["ml_points"] == 12.5
    assert res_anom["points_breakdown"]["lstm_points"] == 7.5


def test_confirmed_proof_gets_full_confidence_without_layer_agreement():
    scorer = RiskScorer()
    result = scorer.calculate_risk(
        {"matched": True, "has_proof": True, "points": 40.0, "finding_status": "Confirmed"},
        {"is_anomaly": False, "points": 0.0},
        {"lstm_points": 0.0}
    )

    assert result["confidence_multiplier"] == 1.0
    assert result["layers_triggered"] == 1
    # Verified proof carries a +30 bonus: a lone confirmed signature (40)
    # reaches 70 = CRITICAL, per "CRITICAL is reserved for verified proof".
    assert result["total_score"] == 70.0
    assert result["severity"] == "CRITICAL"
    assert result["finding_status"] == "Confirmed"


def test_suspected_findings_keep_category_severity():
    """Scoring audit (2026-11-29): the old rule that capped Suspected
    findings at HIGH is REMOVED — it conflated severity with confidence.
    Severity is now the category's impact; confidence is the proof
    status. A Suspected SQLi is Critical severity with Suspected
    confidence; a Confirmed XSS is High severity with Confirmed
    confidence (not CRITICAL)."""
    scorer = RiskScorer()
    mock_sig = {"matched": True, "has_proof": False, "attack_type": "XSS", "points": 40.0}
    mock_ml = {"is_anomaly": True, "points": 20.0}
    mock_dl = {"is_anomaly": True, "lstm_points": 15.0}

    res = scorer.calculate_risk(
        mock_sig, mock_ml, mock_dl, "http://localhost/api", "GET",
        telemetry_data={"status_code": 200, "response_size": 100, "response_time": 0.1},
    )
    # 40 signature + 0.60 x 20 ML + 1.00 x 15 body model = 67.0 (unproven, and
    # below the 69.99 cap).
    assert res["total_score"] == 67.0
    assert res["severity"] == "HIGH"   # XSS impact, not a proof cap
    assert res["confidence"] == "Suspected"
    assert res["is_vulnerable"] is False
    assert res["finding_status"] == "Suspected"

    # With proof, the confidence changes — the severity does not.
    mock_sig["has_proof"] = True
    res_confirmed = scorer.calculate_risk(
        mock_sig, mock_ml, mock_dl, "http://localhost/api", "GET",
        telemetry_data={"status_code": 200, "response_size": 100, "response_time": 0.1},
    )
    assert res_confirmed["total_score"] == 97.0  # 67.0 + 30 proof bonus
    assert res_confirmed["severity"] == "HIGH"  # audit change: was CRITICAL
    assert res_confirmed["confidence"] == "Confirmed"
    assert res_confirmed["finding_status"] == "Confirmed"

    # A Suspected SQLi keeps Critical severity (impact) with Suspected
    # confidence — the cap is gone.
    mock_sqli = {"matched": True, "has_proof": False, "attack_type": "SQL_Injection", "points": 40.0}
    res_sqli = scorer.calculate_risk(
        mock_sqli, mock_ml, mock_dl, "http://localhost/api", "GET",
        telemetry_data={"status_code": 200, "response_size": 100, "response_time": 0.1},
    )
    assert res_sqli["severity"] == "CRITICAL"
    assert res_sqli["confidence"] == "Suspected"


def test_passive_informational_note_stays_informational():
    """D3: the signature layer labels missing security headers as
    Informational (a hygiene note, no exploit proof). The ML layers' points
    contribute a bounded share to the numeric score, but the status
    must not be promoted to Suspected — status is what vulnerability
    counts are driven by."""
    scorer = RiskScorer()
    sig = {
        "matched": True,
        "has_proof": False,
        "is_vulnerable": False,
        "attack_type": "Security_Misconfiguration",
        "points": 10.0,
        "finding_status": "Informational",
        "pattern_matched": "Missing headers: X-Content-Type-Options",
    }
    # ML sees an anomaly in the same response; the body model contributes nothing.
    ml = {"is_anomaly": True, "points": 20.0, "supervised_points": 5.0}
    body = {"lstm_points": 0.0}
    res = scorer.calculate_risk(
        sig, ml, body, "http://localhost/api", "GET",
        telemetry_data={"status_code": 200, "response_size": 500, "response_time": 0.2},
    )
    assert res["total_score"] > 0.0       # numeric signal preserved for triage
    assert res["finding_status"] == "Informational"
    assert res["is_vulnerable"] is False
    # And the counting layer must not register it as a vulnerability.
    from dashboard.results_grouping import summarize_findings
    s = summarize_findings([{
        "url": "http://localhost/api", "method": "GET",
        "attack_type": "Security_Misconfiguration",
        "severity": res["severity"], "finding_status": res["finding_status"],
        "risk_score": res["risk_score"],
    }])
    assert s["vulnerabilities"] == 0
    assert s["informational"] == 1


def test_ml_only_anomaly_is_informational():
    """A pure ML anomaly lead with NO signature match is Informational —
    statistical signal alone is not a vulnerability, and AI points alone
    never create a score. The AI points are still recorded in the
    breakdown."""
    scorer = RiskScorer()
    res = scorer.calculate_risk(
        {"matched": False, "has_proof": False, "points": 0.0},
        {"is_anomaly": True, "points": 22.0},
        {"lstm_points": 0.0},
        "http://localhost/api", "GET",
        telemetry_data={"status_code": 200, "response_size": 500, "response_time": 0.2},
    )
    assert res["total_score"] == 0.0
    assert res["finding_status"] == "Informational"
    assert res["points_breakdown"]["ml_points"] == 22.0


def test_confirmed_note_not_pinned_to_informational():
    """A signature-labeled Confirmed/Informational-with-proof edge case:
    proof always wins over the Informational pin."""
    scorer = RiskScorer()
    res = scorer.calculate_risk(
        {"matched": True, "has_proof": True, "points": 40.0,
         "finding_status": "Informational"},  # weird but possible input
        {"is_anomaly": False, "points": 0.0},
        {"lstm_points": 0.0},
        "http://localhost/api", "GET",
        telemetry_data={"status_code": 200, "response_size": 500, "response_time": 0.2},
    )
    assert res["finding_status"] == "Confirmed"
