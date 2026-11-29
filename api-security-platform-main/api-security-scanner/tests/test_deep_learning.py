import pytest
from detection.deep_learning import DeepLearningDetector
from ml_pipeline.feature_extractor import FEATURE_KEYS

def test_deep_learning_detector_inference():
    detector = DeepLearningDetector()

    # The target's response body to a probe: a real SQL error page.
    sql_error_body = ("Warning: mysql_fetch_array() expects parameter 1 to be "
                      "resource, boolean given. You have an error in your SQL "
                      "syntax near '' OR 1=1 --''")
    # Response-differential features: anomalous SQL-error-style response.
    sample_features = {k: 0 for k in FEATURE_KEYS}
    sample_features.update({
        "status_changed": 1,
        "body_diff_ratio": 0.6,
        "error_keyword_delta": 3,
        "error_keyword_count": 3,
        "status_class": 5,
        "response_size_log": 2.0,
        "response_time_s": 0.3,
        "payload_length_log": 1.0,
        "encoded_method": 2,
    })

    res = detector.analyze(sql_error_body, sample_features)
    assert "lstm_probability" in res
    assert "lstm_points" in res
    assert 0.0 <= res["lstm_points"] <= 15.0
    # The response-body LSTM is trained on real response bodies: an
    # exploit-effect body must score higher than a normal response body.
    benign = detector.analyze('{"status":"ok","version":"1.0"}', sample_features)
    assert res["lstm_probability"] > benign["lstm_probability"]
    assert res["lstm_points"] > benign["lstm_points"]


def test_response_lstm_actually_loads():
    """Regression: the production response-body LSTM artifacts must exist
    and load, or Layer 3's LSTM silently scores 0 on every scan."""
    from pathlib import Path
    models_dir = Path(__file__).resolve().parent.parent / "models"
    assert (models_dir / "response_lstm.pt").exists()
    assert (models_dir / "response_char_vocab.json").exists()
    detector = DeepLearningDetector()
    assert detector.lstm_model is not None
