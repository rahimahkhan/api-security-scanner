"""Scoring-integration invariants (2026-12-04).

Zohaib's order: every layer is used in scoring — ML_WEIGHT and
BODY_MODEL_WEIGHT are positive (chosen by the grid search in
evaluation/measure_score_weights.py). Round 2 (2026-12-04): after
the second dataset growth and retrain, the grid search was re-run on
the enlarged pool (n=3,058 pairs) and, on Zohaib's instruction that
the weights follow the training, the retrained models' measured
optimum ships: ML_WEIGHT 0.60, BODY_MODEL_WEIGHT 1.00 (max AI contribution
36 points). These tests pin the inviolable rules of that integration:

(a) maximum AI points with NO signature trigger score 0;
(b) an unproven finding can never reach the Critical band (< 70),
    even at maximum AI corroboration — at the round-2 weights the raw
    score reaches 76, so UNPROVEN_SCORE_CAP itself is what pins it to
    69.99 (the cap is load-bearing), and the cap mechanism also holds
    if the weights are raised to full;
(c) a proven finding with maximum AI corroboration reaches the 100
    ceiling (raw 106, capped) and never above 100;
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
    assert RiskScorer.BODY_MODEL_WEIGHT > 0.0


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
    # Raw at the round-2 weights: 40 + 0.60*35 + 1.00*15 = 76 — above
    # the Critical band. The UNPROVEN_SCORE_CAP is load-bearing here:
    # it, and only it, pins the score to 69.99.
    assert res["total_score"] == RiskScorer.UNPROVEN_SCORE_CAP == 69.99
    assert res["total_score"] < 70.0
    assert res["finding_status"] == "Suspected"


def test_b_unproven_cap_holds_even_at_full_weights(monkeypatch):
    monkeypatch.setattr(RiskScorer, "ML_WEIGHT", 1.0)
    monkeypatch.setattr(RiskScorer, "BODY_MODEL_WEIGHT", 1.0)
    res = RiskScorer().calculate_risk(
        _sig(matched=True, proof=False), MAX_ML, MAX_DL,
        "http://localhost/api", "GET", telemetry_data=TELEMETRY)
    # Raw would be 40 + 35 + 15 = 90; the cap pins it below 70.
    assert res["total_score"] == RiskScorer.UNPROVEN_SCORE_CAP
    assert res["total_score"] < 70.0
    assert res["finding_status"] == "Suspected"


def test_c_proven_max_ai_reaches_100_ceiling():
    res = RiskScorer().calculate_risk(
        _sig(matched=True, proof=True), MAX_ML, MAX_DL,
        "http://localhost/api", "GET", telemetry_data=TELEMETRY)
    # Raw at the round-2 weights: 40 + 30 proof + 0.60*35 + 1.00*15
    # = 106 — the MAX_TOTAL_POINTS cap binds, so the proven ceiling
    # is exactly 100.0, reachable only with proof + full AI agreement.
    assert res["total_score"] == 100.0
    assert 70.0 < res["total_score"] <= 100.0
    assert res["finding_status"] == "Confirmed"


def test_c_proven_total_never_exceeds_100_at_full_weights(monkeypatch):
    monkeypatch.setattr(RiskScorer, "ML_WEIGHT", 1.0)
    monkeypatch.setattr(RiskScorer, "BODY_MODEL_WEIGHT", 1.0)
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
                "ml_weight", "body_model_weight", "confidence_multiplier"):
        assert key in bd, key
    assert bd["signature_points"] == 40.0
    assert bd["ml_points"] == 25.0
    assert bd["supervised_points"] == 10.0
    assert bd["lstm_points"] == 15.0
    assert bd["ml_weight"] == RiskScorer.ML_WEIGHT
    assert bd["body_model_weight"] == RiskScorer.BODY_MODEL_WEIGHT
