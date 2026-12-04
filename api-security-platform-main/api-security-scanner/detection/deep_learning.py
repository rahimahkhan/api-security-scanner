import os
import sys
import threading
from pathlib import Path
from typing import Dict, Any, Optional

import joblib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection.numpy_compat import ensure_numpy2_pickle_compat  # noqa: E402  (applies NumPy 2.x pickle shim)

ensure_numpy2_pickle_compat()

from config.logging_config import logger
from config.settings import MODELS_DIR, RESPONSE_BODY_MODEL_PATH


class ResponseBodyModelDetector:
    """
    Layer 3 — Response Body Model (ML).

    (This module keeps its historical filename, detection/deep_learning.py,
    and the class was named DeepLearningDetector until 2026-12-04: Layer 3
    began as a PyTorch LSTM, but the live model below is classical ML —
    renamed on Zohaib's order so the name states the truth.)

    Scores the TARGET'S RESPONSE BODY (first 512 chars) with a lightweight
    character n-gram TF-IDF + logistic-regression model trained on real
    captured response bodies (exploit-effect responses vs normal
    responses — see ml_pipeline/train_response_body_model.py). The model
    measures the target's behavior, never our own payload text. Its
    points enter the risk score at BODY_MODEL_WEIGHT (1.00 since the
    2026-12-04 round-2 re-measurement, chosen by the grid search in
    evaluation/measure_score_weights.py)
    as bounded corroboration: recorded alongside findings, able to
    raise a score, never able to create one or decide a grade. (From
    2026-11-27 to 2026-12-04 its weight was 0 — the labeled pilot
    measurement then showed full-weight AI points lowering the score's
    quality; the round-1 integration set it to 0.10, and the round-2
    retrain on the enlarged corpora measured the full weight as the
    optimum; see the ML_WEIGHT note in detection/risk_scorer.py.)

    History: Layer 3 was a PyTorch character LSTM until 2026-12-04. The
    LSTM's weights were 116 KB, but the torch runtime cost ~440 MB of
    resident memory — on the 512 MB production instance that contributed
    to scan-time crashes. A grouped-holdout bake-off on the response-body
    corpus (ml_pipeline/train_response_body_model.py) showed the light
    TF-IDF model matches or beats the LSTM, so the serving path was
    replaced and torch left the runtime entirely. The LSTM trainer is
    kept offline (ml_pipeline/train_response_lstm.py) for comparison
    measurements only; nothing in the serving path imports it.

    The Layer 3 reconstruction-error model was removed 2026-11-29: the
    retrain (evaluation/retrain-v4.md) measured it at PR-AUC 0.026 vs
    chance 0.021 — near chance in every block — so it was dead weight,
    not a capability.
    """

    BODY_MAX_LEN = 512  # must match ml_pipeline/train_response_body_model.py

    # Process-wide artifact cache (Render-crash fix, 2026-12-03): the
    # model artifact is loaded ONCE per process, keyed by (path, mtime,
    # size). Before this pattern existed, every scan re-deserialized
    # every model — part of why a scan's peak RSS reached ~494 MB on
    # the 512 MB instance.
    _artifact_cache = {}
    _artifact_cache_lock = threading.Lock()

    @classmethod
    def _cached_load(cls, key, loader):
        with cls._artifact_cache_lock:
            if key not in cls._artifact_cache:
                cls._artifact_cache[key] = loader()
            return cls._artifact_cache[key]

    @staticmethod
    def _file_sig(path):
        try:
            st = Path(path).stat()
            return (str(path), st.st_mtime_ns, st.st_size)
        except OSError:
            return (str(path), None, None)

    def __init__(self, models_dir: Optional[str] = None):
        self.models_dir = Path(models_dir) if models_dir else Path(MODELS_DIR)
        self.body_model = self._cached_load(
            ("body_model",) + self._file_sig(self._artifact_path()),
            self._load_body_model)

    @property
    def lstm_model(self):
        """Legacy alias: pre-2026-12 code/tests read `.lstm_model` for
        'the Layer 3 model object'. Returns the current body model."""
        return self.body_model

    def _artifact_path(self) -> Path:
        default = Path(RESPONSE_BODY_MODEL_PATH)
        if self.models_dir == Path(MODELS_DIR):
            return default
        return self.models_dir / default.name

    def _load_body_model(self):
        path = self._artifact_path()
        if not path.exists():
            logger.warning("Response-body model file missing at %s. Layer 3 set to fallback.", path)
            return None
        try:
            artifact = joblib.load(path)
            model = artifact.get("model") if isinstance(artifact, dict) else artifact
            if model is None or not hasattr(model, "predict_proba"):
                logger.error("Response-body artifact at %s has no usable model.", path)
                return None
            return model
        except Exception as exc:
            logger.error(f"Error loading response-body model: {exc}")
            return None

    def analyze(self, response_body: str, feature_dict: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Executes Layer 3 inference on the TARGET'S RESPONSE.
        Returns points breakdown:
          - body-model points: 0 to 15 (response-body anomaly signal)

        The result keys keep their historical names (`lstm_probability`,
        `lstm_points`) — they are the interface consumed by
        detection/risk_scorer.py, the dataset logger and the stored
        per-layer score records; the values are the current body model's
        probability and its points mapping.

        feature_dict is accepted for call-site compatibility; only the
        response body is scored (the response-feature reconstruction
        model was removed 2026-11-29 — see the class docstring).
        """
        prob = 0.0
        if self.body_model is not None and response_body:
            try:
                prob = float(self.body_model.predict_proba(
                    [str(response_body)[:self.BODY_MAX_LEN]])[0][1])
            except Exception as exc:
                logger.warning(f"Layer 3 body-model inference failed: {exc}")
                prob = 0.0
            prob = min(max(prob, 0.0), 1.0)

        points = min(round(prob * 15.0, 2), 15.0)

        return {
            "lstm_probability": round(prob, 4),
            "lstm_points": points,
            "total_layer3_points": round(points, 2)
        }


# Legacy alias (pre-rename name) — kept so any older import or test that
# still references DeepLearningDetector keeps working. New code should use
# ResponseBodyModelDetector: the live Layer 3 model is not deep learning.
DeepLearningDetector = ResponseBodyModelDetector


if __name__ == "__main__":
    detector = ResponseBodyModelDetector()
    # The target's response to a probe: a real SQL error page body.
    sample_body = ("Warning: mysql_fetch_array() expects parameter 1 to be resource, "
                   "boolean given. You have an error in your SQL syntax near "
                   "'' OR 1=1 --''")
    res = detector.analyze(sample_body)
    print("\n[+] Layer 3 Response-Body Model Test Output:")
    for k, v in res.items():
        print(f"  {k}: {v}")
