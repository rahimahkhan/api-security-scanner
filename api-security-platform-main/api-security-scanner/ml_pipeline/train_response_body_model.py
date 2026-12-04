"""Train the Layer-3 response-body model — LIGHTWEIGHT (no PyTorch).

The model reads the TARGET'S RESPONSE BODY (first 512 chars) and estimates
the probability that the response is an exploit-effect response (SQL error
text, sensitive data dump, unescaped reflection, redirect-to-attacker page)
versus a normal application response.

Model: character n-gram TF-IDF + logistic regression (scikit-learn),
serialized with joblib as a single artifact (models/response_body_model.pkl).
It replaced the PyTorch char-LSTM at serving time on 2026-12-04: the LSTM
weights were 116 KB but the torch runtime cost ~440 MB of resident memory,
which contributed to scan-time crashes on the 512 MB production instance.
A grouped-holdout bake-off on the response-body corpus showed the light
model matches or beats the LSTM (see models/response_body_model_metrics.json
for the numbers of the shipped artifact, and evaluation reporting for the
bake-off table). The LSTM trainer (train_response_lstm.py) remains as an
OFFLINE comparison only — nothing at serving time imports torch.

Training data: ml_pipeline/datasets/response_bodies_v1.csv — real HTTP
response bodies captured live from public test services (httpbin.org,
example.com, postman-echo.com), local ground-truth apps with planted
vulnerabilities, and vulnerable training apps. Labels come from ground
truth / reviewed captures; ambiguous captures were dropped, never guessed.
Augmented rows (declared '+aug' in the source column) are JSON
re-serializations and whitespace variants of real captures.

Honesty protocol (same as the LSTM trainer it replaces): the shipped model
trains on all rows, and this script ALSO runs a grouped holdout experiment
(aug variants and same-template captures never straddle the split) whose
accuracy / PR-AUC is recorded in the metrics file as the generalization
estimate. Sanity gates are enforced: a candidate that fails them is not
shipped.

Run: python ml_pipeline/train_response_body_model.py
Outputs: models/response_body_model.pkl,
         models/response_body_model_metrics.json
"""
import argparse
import csv
import json
import random
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from config.settings import MODELS_DIR

DATA_PATH = ROOT_DIR / "ml_pipeline" / "datasets" / "response_bodies_v1.csv"
MAX_LEN = 512
MODEL_KIND = "char_wb tfidf(3,5) + logistic regression"

# Group key for the holdout split — identical rule to the LSTM trainer
# (ml_pipeline/train_response_lstm.py): aug variants share their base
# capture's group; the ground-truth app's identical SQL-error bodies are
# one template group. Duplicated here so this trainer never imports the
# torch-dependent module.
def _group_key(source: str) -> str:
    base = source.split("+aug")[0].split("[")[0]
    if base.startswith("gt:sqli-") and base not in ("gt:sqli-normal", "gt:sqli-normal2", "gt:sqli-union-normal"):
        return "gt:sqli-error"
    return base


def build_model() -> Pipeline:
    # C=10 chosen by grouped-holdout measurement on the v1 corpus
    # (2026-12-04 bake-off): among the configurations that pass the
    # sanity gates it had the best repeated-split holdout (mean accuracy
    # 0.919 / PR-AUC 0.750 over 6 grouped splits vs the LSTM's recorded
    # 0.862 accuracy on the shipped split); C=1 underfits the
    # discriminative n-grams and fails the greeting-page gate, and
    # C>=20 buys no further PR-AUC.
    return Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                  sublinear_tf=True, max_features=20000)),
        ("clf", LogisticRegression(class_weight="balanced", max_iter=2000,
                                   random_state=42, C=10.0)),
    ])


# Canonical bodies the shipped model MUST get right — enforced, not hoped.
# (Same gates the LSTM trainer used.)
SANITY_GATES = [
    ("sql error page", "Warning: mysql_fetch_array() expects parameter 1 to be resource, "
     "boolean given. You have an error in your SQL syntax near '' OR 1=1 --''", 0.5, "above"),
    ("xss reflection", "<html><body><h1>Hello <script>alert(1)</script></h1></body></html>", 0.5, "above"),
    ("clean json", '{"status":"ok","version":"1.0"}', 0.5, "below"),
    ("normal greeting page", "<html><body><h1>Hello alice</h1></body></html>", 0.5, "below"),
]


def _prob(model, text):
    return float(model.predict_proba([text[:MAX_LEN]])[0][1])


def _gates_pass(model):
    for _name, body, thresh, direction in SANITY_GATES:
        p = _prob(model, body)
        if direction == "above" and p <= thresh:
            return False
        if direction == "below" and p >= thresh:
            return False
    return True


def _average_precision(y, s):
    """Tie-independent average precision (same rule as
    evaluation/measure_models.py, duplicated to keep this trainer
    dependency-light)."""
    order = sorted(range(len(y)), key=lambda i: -s[i])
    total_pos = sum(y)
    if total_pos == 0:
        return 0.0
    ap = 0.0
    tp = fp = 0
    prev_recall = 0.0
    i = 0
    while i < len(order):
        j = i
        while j < len(order) and s[order[j]] == s[order[i]]:
            j += 1
        for k in range(i, j):
            if y[order[k]]:
                tp += 1
            else:
                fp += 1
        precision = tp / (tp + fp)
        recall = tp / total_pos
        ap += precision * (recall - prev_recall)
        prev_recall = recall
        i = j
    return ap


def train_response_body_model(output_dir: Path, data_path: Path = DATA_PATH) -> dict:
    with open(data_path, newline="") as f:
        rows = list(csv.DictReader(f))
    texts = [r["body"][:MAX_LEN] for r in rows]
    labels = [int(r["label"]) for r in rows]
    sources = [r["source"] for r in rows]

    # --- grouped holdout experiment (generalization estimate) ---
    groups = {}
    for i, s in enumerate(sources):
        groups.setdefault(_group_key(s), []).append(i)
    rng = random.Random(7)
    holdout_idx = set()
    for label in (0, 1):
        g = [k for k in groups if labels[groups[k][0]] == label]
        rng.shuffle(g)
        for k in g[: max(1, len(g) // 5)]:
            holdout_idx.update(groups[k])
    tr = [i for i in range(len(rows)) if i not in holdout_idx]
    ho = sorted(holdout_idx)
    exp_model = build_model()
    exp_model.fit([texts[i] for i in tr], [labels[i] for i in tr])
    ho_probs = [_prob(exp_model, texts[i]) for i in ho]
    ho_labels = [labels[i] for i in ho]
    holdout_acc = sum(int((p > 0.5) == l) for p, l in zip(ho_probs, ho_labels)) / len(ho)
    holdout_ap = _average_precision(ho_labels, ho_probs)
    print(f"    grouped holdout: {len(ho)} rows, accuracy {holdout_acc:.4f}, PR-AUC {holdout_ap:.4f}")

    # --- shipped model: train on all rows, sanity gates enforced ---
    model = build_model()
    model.fit(texts, labels)
    train_probs = [_prob(model, t) for t in texts]
    train_acc = sum(int((p > 0.5) == l) for p, l in zip(train_probs, labels)) / len(labels)
    if not _gates_pass(model):
        raise SystemExit("Sanity gates FAILED — refusing to ship a bad model.")
    print(f"    train accuracy {train_acc:.4f}, sanity gates PASS")

    output_dir.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": model,
        "model_kind": MODEL_KIND,
        "max_len": MAX_LEN,
        "trains_on": "target response bodies (first 512 chars), never payload text",
    }
    joblib.dump(artifact, output_dir / "response_body_model.pkl")
    metrics = {
        "model": "response-body char n-gram TF-IDF + logistic regression",
        "model_kind": MODEL_KIND,
        "trains_on": "target response bodies (first 512 chars), never payload text",
        "dataset": "ml_pipeline/datasets/response_bodies_v1.csv",
        "rows": len(rows),
        "benign_rows": labels.count(0),
        "anomalous_rows": labels.count(1),
        "max_len": MAX_LEN,
        "train_accuracy": round(train_acc, 4),
        "grouped_holdout_accuracy": round(holdout_acc, 4),
        "grouped_holdout_pr_auc": round(holdout_ap, 4),
        "grouped_holdout_rows": len(ho),
        "sanity_gates": "passed (sql error & xss reflection > 0.5; clean json & normal page < 0.5)",
        "serving_runtime": "scikit-learn/joblib only — no PyTorch",
        "replaces": "response-body char LSTM (PyTorch), retired from serving 2026-12-04 for its ~440 MB torch runtime",
    }
    (output_dir / "response_body_model_metrics.json").write_text(json.dumps(metrics, indent=2))
    print(f"    artifacts -> {output_dir}")
    return metrics


def main():
    parser = argparse.ArgumentParser(description="Train the light Layer-3 response-body model.")
    parser.add_argument("--output", type=Path, default=Path(MODELS_DIR))
    parser.add_argument("--data", type=Path, default=DATA_PATH)
    args = parser.parse_args()
    print("[+] Training response-body model (TF-IDF + LR)...")
    metrics = train_response_body_model(args.output, args.data)
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
