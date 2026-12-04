#!/usr/bin/env python3
"""Choose ML_WEIGHT / BODY_MODEL_WEIGHT for RiskScorer by measurement (2026-12-04).

Usage:
    python3 evaluation/measure_score_weights.py <labeled.jsonl> [...]

Zohaib's order (2026-12-04): every layer is used in scoring — both
weights must be POSITIVE. This script decides HOW MUCH each layer
contributes, never whether: it grid-searches positive (ML_WEIGHT,
BODY_MODEL_WEIGHT) pairs and scores each candidate combined score on the
labeled pairs under two protocols:

- Standard rescore (pooled): PR-AUC of the combined score over all
  pairs, and over effective-only positives — the same columns
  evaluation/measure_models.py reports.
- Grouped (leave-one-group-out) evaluation: the combined score is a
  fixed function (the shipped models are frozen), so the grouped
  protocol computes PR-AUC inside each target group separately and
  averages across groups. No group can dominate through pair count
  (testfire contributes 576 of the 852 pairs), and no pair is ever
  ranked against a same-target twin in another fold's metric. This is
  the stricter protocol; when the two disagree, it wins.

The combined score reproduces RiskScorer.calculate_risk's arithmetic
exactly, including the 2026-12-04 integration rules:

    raw = min(sig_points, 40)
        + ML_WEIGHT * (ml_points + supervised_points)
        + BODY_MODEL_WEIGHT * lstm_points
        + 30 if proof verified
    total = min(100, raw);  unproven findings are capped below the
    Critical band (min(total, UNPROVEN cap));  a pair whose signature
    layer never fired scores 0 whatever the AI layers say.

Component points are RECOMPUTED with the shipped detectors
(MLAnomalyDetector.predict on the logged feature vector,
ResponseBodyModelDetector.analyze on the logged probe response body), so
the measurement describes the models actually deployed — not the
scores logged at scan time. The signature column is the logged raw
signature points, matching the established rescore (its PR-AUC
reproduces the published 0.616 / 0.821). The production
payload_had_effect zeroing is not reproduced offline (it is not a
logged field); the established rescore shares this limitation.

Selection rule (fixed before the results were seen): maximise the
grouped (LOGO) PR-AUC; break ties by the effective-only pooled
PR-AUC, then by the SMALLER total AI budget (ML_WEIGHT + BODY_MODEL_WEIGHT).
Metrics are compared at the precision this project reports (3
decimals): on the 2026-12-04 run, 84 positive candidates tie at
LOGO 0.780 / eff 0.985 — the plateau is flat, so the smallest budget
on the plateau (0.05, 0.10) is the measurement's answer, not the
largest. Both weights are constrained positive per the order above;
the (0, 0) shipped baseline is printed for reference only.

Round 2 (2026-12-04, later the same day): after the corpora grew
(response_diff 5,667 rows / response_bodies 1,115) and both models
were retrained, this script was re-run on the enlarged labeled pool
(n=3,058 pairs, 925 positives, 722 effective, 11 groups). Baseline
(0, 0): pooled 0.535, eff 0.557, LOGO 0.694, within-Suspected
0.315. The previously shipped weights (0.05, 0.10), scored with the
retrained models on this pool: pooled 0.760, eff 0.768, LOGO 0.826,
within-Suspected 0.603. The old models' optimum on this pool was
(0.25, 0.15) = 0.729 / 0.737 / 0.832 / 0.588. The retrained models'
optimum under the same fixed rule: (0.60, 1.00) = pooled 0.789,
eff 0.804, LOGO 0.832, within-Suspected 0.665 — and those are the
weights RiskScorer now ships (Zohaib's instruction: the weights
follow the training).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from measure_models import average_precision  # noqa: E402
from detection.ml_model import MLAnomalyDetector  # noqa: E402
from detection.deep_learning import ResponseBodyModelDetector  # noqa: E402

UNPROVEN_CAP = 69.99
PROOF_BONUS = 30.0
GRID = [round(0.05 * i, 2) for i in range(1, 21)]  # 0.05 .. 1.00


def load(paths):
    records, seen = [], set()
    for path in paths:
        for line in open(path):
            if not line.strip() or line.strip() in seen:
                continue
            seen.add(line.strip())
            records.append(json.loads(line))
    return records


def components(records, ml_detector, body_detector):
    """Per-pair (base_sig, ml_points, supervised_points, lstm_points,
    has_proof) with the AI components recomputed by the shipped models."""
    out = []
    for r in records:
        ls = r.get("layer_scores") or {}
        raw_sig = float(ls.get("signature_points") or 0.0)
        proof = bool((r.get("finding") or {}).get("has_proof"))
        t = r.get("telemetry") or {}
        vec = t.get("feature_vector")
        feature_dict = {"feature_vector": vec} if vec else dict(t)
        ml = ml_detector.predict(feature_dict)
        body = body_detector.analyze((r.get("probe") or {}).get("response_body") or "")
        out.append({
            "base": min(raw_sig, 40.0) if (raw_sig > 0 or proof) else 0.0,
            "triggered": raw_sig > 0 or proof,
            "ml": float(ml.get("points") or 0.0),
            "sup": float(ml.get("supervised_points") or 0.0),
            "body": float(body.get("lstm_points") or 0.0),
            "proof": proof,
            "label": int(r.get("label") or 0),
            "effective": bool(r.get("probe_effective")),
            "group": r.get("group", "?"),
            "suspected": (t.get("scanner_finding_status")
                          or (r.get("finding") or {}).get("finding_status")) == "Suspected",
        })
    return out


def total(c, w_ml, w_body):
    if not c["triggered"]:
        return 0.0
    t = (c["base"] + w_ml * (c["ml"] + c["sup"]) + w_body * c["body"]
         + (PROOF_BONUS if c["proof"] else 0.0))
    t = min(100.0, t)
    if not c["proof"]:
        t = min(t, UNPROVEN_CAP)
    return t


def ap(rows, scores):
    y = [r["label"] for r in rows]
    if sum(y) == 0:
        return 0.0
    return average_precision(y, list(scores))


def evaluate(comp):
    eff = [c for c in comp if c["label"] == 0 or c["effective"]]
    groups = sorted({c["group"] for c in comp})
    susp = [c for c in comp if c["suspected"]]
    results = []
    for w_ml in [0.0] + GRID:
        for w_body in [0.0] + GRID:
            if (w_ml == 0.0) != (w_body == 0.0):
                continue  # both zero (baseline) or both positive (order)
            s_all = [total(c, w_ml, w_body) for c in comp]
            s_eff = [total(c, w_ml, w_body) for c in eff]
            per_group = []
            for g in groups:
                rows = [c for c in comp if c["group"] == g]
                if sum(r["label"] for r in rows) >= 1:
                    per_group.append(ap(rows, [total(c, w_ml, w_body) for c in rows]))
            logo = sum(per_group) / len(per_group) if per_group else 0.0
            results.append({
                "w_ml": w_ml, "w_body": w_body,
                "pooled": ap(comp, s_all),
                "eff": ap(eff, s_eff),
                "logo": logo,
                "susp": ap(susp, [total(c, w_ml, w_body) for c in susp]) if sum(r["label"] for r in susp) else 0.0,
            })
    return results


def main():
    ap_arg = argparse.ArgumentParser(description=__doc__)
    ap_arg.add_argument("labeled", nargs="+")
    args = ap_arg.parse_args()
    records = load(args.labeled)
    ml_detector = MLAnomalyDetector()
    body_detector = ResponseBodyModelDetector()
    comp = components(records, ml_detector, body_detector)
    n_pos = sum(c["label"] for c in comp)
    n_eff = sum(1 for c in comp if c["label"] and c["effective"])
    print(f"n={len(comp)}  positives={n_pos}  effective positives={n_eff}  "
          f"groups={sorted({c['group'] for c in comp})}")
    results = evaluate(comp)
    base = next(r for r in results if r["w_ml"] == 0.0)
    print(f"\nBaseline (0, 0) shipped: pooled {base['pooled']:.3f}  "
          f"eff {base['eff']:.3f}  LOGO {base['logo']:.3f}  "
          f"within-Suspected {base['susp']:.3f}")
    ranked = sorted(
        (r for r in results if r["w_ml"] > 0),
        key=lambda r: (-round(r["logo"], 3), -round(r["eff"], 3),
                       r["w_ml"] + r["w_body"], -r["susp"]))
    print(f"\n{'ML_W':>5s} {'BODY_W':>6s} {'pooled':>7s} {'eff':>7s} "
          f"{'LOGO':>7s} {'susp':>7s}")
    for r in ranked[:20]:
        print(f"{r['w_ml']:5.2f} {r['w_body']:5.2f} {r['pooled']:7.3f} "
              f"{r['eff']:7.3f} {r['logo']:7.3f} {r['susp']:7.3f}")
    best = ranked[0]
    print(f"\nCHOSEN by the fixed rule (max LOGO, then eff, then smaller "
          f"budget): ML_WEIGHT={best['w_ml']}, BODY_MODEL_WEIGHT={best['w_body']} "
          f"(pooled {best['pooled']:.3f}, eff {best['eff']:.3f}, "
          f"LOGO {best['logo']:.3f}, within-Suspected {best['susp']:.3f})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
