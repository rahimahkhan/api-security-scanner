import pytest
from detection.deep_learning import ResponseBodyModelDetector
from ml_pipeline.feature_extractor import FEATURE_KEYS

def test_deep_learning_detector_inference():
    detector = ResponseBodyModelDetector()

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
    # The response-body model is trained on real response bodies: an
    # exploit-effect body must score higher than a normal response body.
    benign = detector.analyze('{"status":"ok","version":"1.0"}', sample_features)
    assert res["lstm_probability"] > benign["lstm_probability"]
    assert res["lstm_points"] > benign["lstm_points"]


def test_response_body_model_actually_loads():
    """Regression: the production Layer-3 body-model artifact must exist
    and load, or Layer 3 silently scores 0 on every scan."""
    from pathlib import Path
    models_dir = Path(__file__).resolve().parent.parent / "models"
    assert (models_dir / "response_body_model.pkl").exists()
    detector = ResponseBodyModelDetector()
    assert detector.body_model is not None
    # Legacy alias kept for interface stability.
    assert detector.lstm_model is detector.body_model


def test_runtime_import_path_has_no_torch():
    """Regression (2026-12-04): PyTorch must not be importable through
    the serving path. Its ~440 MB resident cost on the 512 MB instance
    is why Layer 3 was replaced with a light model. Boot the scanner
    and dashboard modules in a clean interpreter and assert torch was
    never imported."""
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    code = (
        "import sys; sys.path.insert(0, r'%s');"
        "import main;"
        "import detection.deep_learning, detection.ml_model;"
        "assert 'torch' not in sys.modules, 'torch imported by the serving path';"
        "print('torch-free')"
    ) % root
    out = subprocess.run([sys.executable, "-c", code],
                         capture_output=True, text=True, timeout=180)
    assert out.returncode == 0, out.stderr
    assert "torch-free" in out.stdout
