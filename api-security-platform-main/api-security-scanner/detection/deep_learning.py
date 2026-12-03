import os
import sys
import json
import threading
from pathlib import Path
from typing import Dict, Any, List, Optional
import torch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection.numpy_compat import ensure_numpy2_pickle_compat  # noqa: E402  (applies NumPy 2.x pickle shim)

ensure_numpy2_pickle_compat()

from config.logging_config import logger
from config.settings import MODELS_DIR, RESPONSE_LSTM_PATH
from detection.models import PayloadLSTM, encode_text

class DeepLearningDetector:
    """
    Layer 3 — Deep Learning advisory signals (experimental).
    A character-level LSTM trained on real TARGET RESPONSE BODIES
    (exploit-effect responses vs normal responses — see
    ml_pipeline/train_response_lstm.py). The model measures the target's
    behavior, never our own payload text. Its score is advisory only: it
    is recorded alongside findings but contributes 0 to the risk score
    (weight 0 since 2026-11-27 — the labeled pilot measurement showed
    it lowers the score's quality; see evaluation/README.md).

    The Layer 3 reconstruction-error model was removed 2026-11-29: the
    retrain (evaluation/retrain-v4.md) measured it at PR-AUC 0.026 vs
    chance 0.021 — near chance in every block — so it was dead weight,
    not a capability. Only the LSTM path remains.
    """

    LSTM_MAX_LEN = 512  # must match ml_pipeline/train_response_lstm.py

    # Process-wide artifact cache (Render-crash fix, 2026-12-03): the
    # LSTM weights + vocab are loaded ONCE per process, keyed by (path,
    # mtime, size). Before this, every scan re-ran torch.load — part of
    # why a scan's peak RSS reached ~494 MB on the 512 MB instance.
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

        self.lstm_model = self._cached_load(
            ("lstm",) + self._file_sig(Path(RESPONSE_LSTM_PATH))
            + self._file_sig(self.models_dir / "response_char_vocab.json"),
            self._load_lstm)
        self.vocab = self._cached_load(
            ("vocab",) + self._file_sig(
                self.models_dir / "response_char_vocab.json"),
            self._load_vocab)

    def _load_vocab(self) -> Dict[str, int]:
        vocab_path = self.models_dir / "response_char_vocab.json"
        if vocab_path.exists():
            with open(vocab_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"<PAD>": 0, "<UNK>": 1}

    def _load_lstm(self) -> Optional[PayloadLSTM]:
        lstm_path = Path(RESPONSE_LSTM_PATH)
        vocab_path = self.models_dir / "response_char_vocab.json"
        if not lstm_path.exists() or not vocab_path.exists():
            logger.warning("Response LSTM model file or character vocab missing. Layer 3 LSTM set to fallback.")
            return None
        try:
            with open(vocab_path, "r", encoding="utf-8") as f:
                vocab = json.load(f)
            model = PayloadLSTM(vocab_size=len(vocab))
            # weights_only=True: these are plain state_dict tensors; never
            # execute pickle payloads from model files. map_location="cpu"
            # keeps GPU-trained checkpoints loadable on CPU-only hosts.
            model.load_state_dict(torch.load(lstm_path, map_location="cpu", weights_only=True))
            model.eval()
            return model
        except Exception as exc:
            logger.error(f"Error loading LSTM model: {exc}")
            return None

    def analyze(self, response_body: str, feature_dict: Dict[str, Any] = None) -> Dict[str, Any]:
        """
        Executes Layer 3 LSTM inference on the TARGET'S RESPONSE.
        Returns points breakdown:
          - LSTM points: 0 to 15 (response-body anomaly signal)

        feature_dict is accepted for call-site compatibility; only the
        response body is scored now (the response-feature reconstruction
        model was removed 2026-11-29 — see the class docstring).
        """
        # Response-body LSTM Inference
        # The LSTM is trained on real response bodies (exploit-effect vs
        # normal), so its probability is evidence about the TARGET: a
        # response that looks like a SQL error page, a sensitive data dump,
        # or an unescaped reflection scores high; a normal response scores
        # low — regardless of what payload we sent. (The previous payload-
        # text LSTM could only describe our own input and earned 0 points;
        # it was replaced by this model.) Left-pad to match training.
        lstm_prob = 0.0
        if self.lstm_model is not None and response_body:
            seq = encode_text(response_body[:self.LSTM_MAX_LEN], self.vocab)
            padded = [0] * (self.LSTM_MAX_LEN - len(seq)) + seq
            inp_tensor = torch.tensor([padded], dtype=torch.long)
            with torch.no_grad():
                lstm_prob = float(self.lstm_model(inp_tensor).item())

        lstm_points = min(round(lstm_prob * 15.0, 2), 15.0)

        return {
            "lstm_probability": round(lstm_prob, 4),
            "lstm_points": lstm_points,
            "total_layer3_points": round(lstm_points, 2)
        }


if __name__ == "__main__":
    detector = DeepLearningDetector()
    # The target's response to a probe: a real SQL error page body.
    sample_body = ("Warning: mysql_fetch_array() expects parameter 1 to be resource, "
                   "boolean given. You have an error in your SQL syntax near "
                   "'' OR 1=1 --''")
    # Response-differential features: SQL error page vs clean baseline.
    sample_features = {
        "status_changed": 1, "size_delta_ratio": -0.85, "time_delta_ratio": 0.2,
        "body_diff_ratio": 0.9, "content_type_changed": 1, "error_keyword_delta": 3,
        "payload_reflected": 0, "status_class": 5, "response_size_log": 1.8,
        "response_time_s": 0.15, "error_keyword_count": 3, "sensitive_field_count": 0,
        "payload_length_log": 1.6, "encoded_method": 2,
    }
    res = detector.analyze(sample_body, sample_features)
    print("\n[+] Layer 3 Deep Learning Test Output:")
    for k, v in res.items():
        print(f"  {k}: {v}")
