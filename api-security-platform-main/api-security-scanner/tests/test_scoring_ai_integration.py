"""Scoring-integration invariants (2026-12-04).

Zohaib's order: every layer is used in scoring — ML_WEIGHT and
DL_WEIGHT are positive (chosen by the grid search in
evaluation/measure_score_weights.py). These tests pin the inviolable
rules of that integration:

(a) maximum AI points with NO signature trigger score 0;
(b) an unproven finding can never reach the Critical band (< 70),
    even at maximum AI corroboration — and the cap mechanism itself
    holds even if the weights are raised to full;
(c) a proven finding with maximum AI corroboration climbs above 70
    and never above 100;
(d) AI points never change finding_status (grades are proof-only);
(e) points_breakdown still records every component and the weights.
"""
import pytest

from detection.risk_scorer import RiskScorer

TELEMETRY = {"status_code": 200, "response_size": 500, "response_time": 0.2}

MAX_ML = {"is_anomaly": True, "points": 25.0, "supervised_points": 10.0}
MAX_DL = {"is_anomaly": True, "lstm_probability": 1.0, "lstm_points": 15.0}
NO_AI_ML = {"is_anomaly": False, "points": 0.0, "supervised_points": 0.0}
NO_AI_DL = {"is_anomaly": False, "lstm_probability": 0.0, "lstm_points": 0.0}


def _sig(matched=True, proof=False, points=40.0, status=None, attack="SQL_Injection"):
    sig = {"matched": matched, "has_proof": proof, "points": points,
           "attack_type": attack}
    if status:
        sig["finding_status"] = status
    return sig


def test_weights_are_positive_and_recorded():
    assert RiskScorer.ML_WEIGHT > 0.0
    assert RiskScorer.DL_WEIGHT > 0.0


def test_a_max_ai_without_signature_scores_zero():
    res = RiskScorer().calculate_risk(
        _sig(matched=False, proof=False, points=0.0), MAX_ML, MAX_DL,
        "http://localhost/api", "GET", telemetry_data=TELEMETRY)
    assert res["total_score"] == 0.0
    assert res["finding_status"] == "Informational"
    assert res["is_vulnerable"] is False


def test_b_unproven_max_ai_stays_below_critical_band():
    res = RiskScorer().calculate_risk(
        _sig(matched=True, proof=False), MAX_ML, MAX_DL,
        "http://localhost/api", "GET", telemetry_data=TELEMETRY)
    # 40 + 0.05*35 + 0.10*15 = 43.25 at the shipped weights.
    assert res["total_score"] == 43.25
    assert res["total_score"] < 70.0
    assert res["finding_status"] == "Suspected"


def test_b_unproven_cap_holds_even_at_full_weights(monkeypatch):
    monkeypatch.setattr(RiskScorer, "ML_WEIGHT", 1.0)
    monkeypatch.setattr(RiskScorer, "DL_WEIGHT", 1.0)
    res = RiskScorer().calculate_risk(
        _sig(matched=True, proof=False), MAX_ML, MAX_DL,
        "http://localhost/api", "GET", telemetry_data=TELEMETRY)
    # Raw would be 40 + 35 + 15 = 90; the cap pins it below 70.
    assert res["total_score"] == RiskScorer.UNPROVEN_SCORE_CAP
    assert res["total_score"] < 70.0
    assert res["finding_status"] == "Suspected"


def test_c_proven_max_ai_climbs_above_70_within_100():
    res = RiskScorer().calculate_risk(
        _sig(matched=True, proof=True), MAX_ML, MAX_DL,
        "http://localhost/api", "GET", telemetry_data=TELEMETRY)
    # 40 + 30 proof + 0.05*35 + 0.10*15 = 73.25.
    assert res["total_score"] == 73.25
    assert 70.0 < res["total_score"] <= 100.0
    assert res["finding_status"] == "Confirmed"


def test_c_proven_total_never_exceeds_100_at_full_weights(monkeypatch):
    monkeypatch.setattr(RiskScorer, "ML_WEIGHT", 1.0)
    monkeypatch.setattr(RiskScorer, "DL_WEIGHT", 1.0)
    res = RiskScorer().calculate_risk(
        _sig(matched=True, proof=True), MAX_ML, MAX_DL,
        "http://localhost/api", "GET", telemetry_data=TELEMETRY)
    # Raw would be 40 + 35 + 15 + 30 = 120; the scale caps at 100.
    assert res["total_score"] == 100.0


@pytest.mark.parametrize("proof,status", [(True, None), (False, None),
                                          (False, "Informational")])
def test_d_ai_points_never_change_finding_status(proof, status):
    scorer = RiskScorer()
    sig = _sig(matched=True, proof=proof, points=20.0, status=status,
               attack="Security_Misconfiguration" if status else "SQL_Injection")
    plain = scorer.calculate_risk(sig, NO_AI_ML, NO_AI_DL,
                                  "http://localhost/api", "GET",
                                  telemetry_data=TELEMETRY)
    boosted = scorer.calculate_risk(sig, MAX_ML, MAX_DL,
                                    "http://localhost/api", "GET",
                                    telemetry_data=TELEMETRY)
    assert boosted["finding_status"] == plain["finding_status"]
    assert boosted["is_vulnerable"] == plain["is_vulnerable"]
    assert boosted["severity"] == plain["severity"]
    if not proof:
        assert boosted["total_score"] > plain["total_score"]


def test_e_points_breakdown_records_all_components():
    res = RiskScorer().calculate_risk(
        _sig(matched=True, proof=True), MAX_ML, MAX_DL,
        "http://localhost/api", "GET", telemetry_data=TELEMETRY)
    bd = res["points_breakdown"]
    for key in ("signature_points", "ml_points", "lstm_points",
                "supervised_points", "raw_total_points",
                "ml_weight", "dl_weight", "confidence_multiplier"):
        assert key in bd, key
    assert bd["signature_points"] == 40.0
    assert bd["ml_points"] == 25.0
    assert bd["supervised_points"] == 10.0
    assert bd["lstm_points"] == 15.0
    assert bd["ml_weight"] == RiskScorer.ML_WEIGHT
    assert bd["dl_weight"] == RiskScorer.DL_WEIGHT
