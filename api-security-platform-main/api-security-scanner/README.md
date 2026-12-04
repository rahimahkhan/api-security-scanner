# Xploiter — API Security Platform

An API security scanner with a web dashboard (**Xploiter**), built with **Python 3.12**, **Flask**, **scikit-learn (Isolation Forest + tabular ranker + response body model)** and **SQLAlchemy / Cloud Firestore**. It scans live API targets without requiring an OpenAPI document: it discovers endpoints, replays bounded non-destructive probes, and grades every result through a strict proof gate — a finding is only **Confirmed** when the response itself proves the vulnerability (error signature, verbatim reflection, reproduced timing delay, session-token auth bypass, file/command output). Everything else is honestly labelled **Suspected** or **Informational**.

This repository is the merged, fixed version of two codebases (see [What this version fixes](#what-this-version-fixes)).

---

## Quick start (local, zero credentials)

```bash
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python main.py --dashboard        # http://localhost:5000
python main.py --url http://localhost:5001   # or scan from the CLI
```

With **no environment variables set**, the app boots on a local SQLite database (`database.db` in the repo root, created automatically) and needs **no Firebase or cloud credentials**.

**Local login:** open the dashboard and use **“Try the demo”** (or `POST /api/auth/demo`) — it signs you in as `demo@xploiter.local` with no password and no Firebase project. Disable it with `XPLOITER_DEMO_LOGIN=0`. Full Firebase Auth (email/password + Google) activates automatically when `FIREBASE_SERVICE_ACCOUNT_JSON` is configured.

Scanning private/lab targets (localhost, LAN) is blocked by an SSRF guard by default; enable lab mode with `ALLOW_PRIVATE_SCAN_TARGETS=1`.

Docker: `docker compose up --build` (dashboard on :5000, VAmPI target on :5001).

---

## How a scan works (no blank waiting, live results)

1. Starting a scan redirects immediately to the results page, which shows a **progress banner from the first second**: overall **%**, current **stage** (“Testing endpoints”, “Finalizing results”…), and an **ETA** (“about 2 minutes left”), all backed by progress fields stored on the scan session in the database.
2. The page polls the session API every 3 seconds. **Findings appear live in the “Findings so far” list as they are saved** — severity, attack type, URL and the three layer scores — while testing continues. When the scan completes, the page reloads into the final grouped report view.
3. Results are grouped per endpoint with severity, proof status and remediation; a per-finding detail page shows the proof and the detection-layer breakdown. Exports: **PDF, JSON, HTML, SARIF** (`/export/<session_id>?format=…`).

---

## Detection architecture — three layers, real stored scores

Every finding stores **all three layer scores in the database** (`signature_score`, `ml_score`, `lstm_score` columns/fields on both backends) and displays them on the results page, the finding/report page and in exports. Layer 1's score is the risk scorer's real signature points — it is **stored at scan time, never derived** (an earlier version reconstructed it as `risk − ml − lstm`, which is wrong whenever caps or weights apply).

1. **Layer 1 — Signature engine** (drives the risk score, cap 40 of the signature points): deterministic rules + proof verifiers over responses — SQL error signatures, verbatim XSS reflection, command/file output signatures, credential-bypass proof, sensitive-data exposure (credentials **and PII**, e.g. SSNs), verbose errors, BOLA cross-identity checks, missing-header hygiene.
2. **Layer 2 — ML anomaly** (displayed 0–25; enters the score at ML_WEIGHT 0.60 since the 2026-12-04 round-2 re-measurement): 15 response-differential features (`response-diff-14-v1`, `ml_pipeline/feature_extractor.py`) scored by an **Isolation Forest** and a **supervised tabular ranker**. The displayed Layer 2 score is the stronger of the two signals (the ranker's signal was previously recorded but never used for the score; on the 2026-12-04 re-measurement the two signals are comparable — see the dataset section below).
3. **Layer 3 — Response Body Model (ML)** (displayed 0–15; enters the score at BODY_MODEL_WEIGHT 1.00 since the 2026-12-04 round-2 re-measurement): a character n-gram **TF-IDF + logistic-regression model over response bodies** (exploit-effect vs normal). It replaced a PyTorch character LSTM on 2026-12-04: on the grouped holdout the light model scored accuracy 0.966 vs the LSTM's 0.862 (same split), and removing the torch runtime cut the scanner's peak memory from ~496 MB to ~182 MB on the 512 MB production instance class. The LSTM trainer remains in `ml_pipeline/` as an offline comparison only. A response-body autoencoder was removed in 2026-11 after measuring at chance (PR-AUC ≈ 0.12 vs 0.12 chance on fresh data) and stays removed.

**How the score is composed (2026-12-04, round-2 weights):** `score = signature points (≤40) + 0.60 × (Layer 2 points ≤25 + supervised points ≤10) + 1.00 × (Layer 3 points ≤15) + 30 proof bonus`, capped at 100. The AI layers' maximum combined contribution is **36 points** — corroboration, never authority: **grades stay proof-only** (Confirmed requires verified proof, whatever the AI says), AI points alone score **0** (no signature trigger, no score), and an **unproven finding is capped at 69.99**, just below the Critical band — at these weights an unproven raw score can reach 76, so the cap is load-bearing, and only proof crosses 70. A proven finding with full AI agreement now reaches the **100** ceiling (raw 106, capped). The models also keep their triage role: Suspected groups tied on score are ordered by their combined Layer 2 + Layer 3 ML signal in the results view.

*History:* from 2026-11-27 to 2026-12-04 the AI weights were 0 (advisory only): on the labeled pilot (n=429 unseen apps), adding full-weight ML/DL points to the signature score *lowered* ranking quality (signature alone PR-AUC 0.751; signature+ML 0.730; shipped total 0.768; effective-only signature 0.909). After the dataset growth and retrain below, Zohaib ordered every layer used in scoring; the weights were then chosen by measurement, not by feel (round 1: 0.05 / 0.10 — see the integration entry under the dataset section and fix-table row 18; round 2 re-measurement on the enlarged pool moved them to 0.60 / 1.00 — fix-table row 19).

### Measured model accuracy (audit 2026-12-02)

Fresh held-out measurement on a labeled local target set (n=50 pairs, 6 positives, base rate 0.12; harness: `evaluation/label_dataset.py` + `evaluation/measure_models.py`; small n — read with the confidence intervals the tool prints):

| Signal | Before | After fixes |
|---|---|---|
| Isolation Forest anomaly | PR-AUC 0.218, recall@FPR 0.10 = 0.00 | PR-AUC 0.234 (unchanged role — see ranker) |
| Tabular ranker probability | PR-AUC 0.593, R@FPR 0.10 = 0.67 — **but unused for the score** | Now drives the Layer 2 display score (`max(IF, ranker)`) |
| Response-body LSTM | PR-AUC 0.515, R@FPR 0.10 = 0.50 | **PR-AUC 1.000, R@FPR 0.10 = 1.00** after corpus enlargement + retrain |
| Signature points | PR-AUC 1.000 | PR-AUC 1.000 |
| Autoencoder | PR-AUC 0.120 ≈ chance | stays removed |

What was wrong and what changed:

- **Ranker signal ignored:** Layer 2 points came only from the Isolation Forest; the stronger ranker output was logged and discarded. Fixed in `detection/ml_model.py`: when the models are present (the shipped configuration), the Layer 2 score is max(IF, ranker). The deliberate missing-model contract is unchanged: with the forest file absent the ranker signal is recorded but does not by itself flag anomalies.
- **LSTM data scarcity:** the LSTM was trained on 130 bodies with only **16 anomalous** examples (train accuracy 1.0 — memorization risk). The corpus was enlarged with verified response bodies from a second vulnerable app (`ml_pipeline/datasets/response_bodies_v1.csv`: 142 rows, 21 anomalous) and retrained; sanity gates pass (SQL error & XSS reflection > 0.5; clean JSON & normal page < 0.5). Grouped-holdout accuracy 0.862 on 29 rows (was 0.905 on 21 rows — a larger, harder holdout).
- **No train/serve skew found:** serving features were verified to match `FEATURE_KEYS`/`response-diff-14-v1` exactly, and LSTM tokenization (vocab, left-padding) matches training. One stale doc string was corrected: `models/model_manifest.json` claimed a retired `runtime-http-17-v1` schema.

### Dataset audit, growth and retrain (2026-12-04)

Both training corpora were audited row by row, then grown and retrained. Full accounting: the dataset card (`evaluation/dataset_card.py` + `evaluation/dataset-sessions.yaml`, version v5).

- **Audit verdict — labels trustworthy, corpora shallow.** `response_diff_v1.csv` (686 rows): **0 confirmed label errors** — every label verified by construction against the builder recipe (42 live base pairs × template variants); but ~630 of 686 rows derive from ~42 base pairs (effective independent samples ≈ 98), the raw telemetry was not retained, and base traffic came from 3 echo services. `response_bodies_v1.csv` (142 rows): **0 label errors** (every attack body verified by content), but only 21 positives.
- **Growth** (labels only from ground truth / documented target design; positives additionally required a measured probe effect, and body positives visible exploit evidence): diff corpus 686 → **4,098 rows** (2,551 benign / 1,547 anomalous; 53% real scanner/lab telemetry), bodies 142 → **563 rows** (301 / 262). Sources: the labeled session logs, payload libraries (PayloadsAllTheThings, SecLists, CSIC-2010 values) driven against the local lab targets and their safe twins, DVWA (pentest-ground, security=low), Google Firing Range bodies, benign public-web bodies. CSIC 2010 was used only as a payload-value library (it has no responses; none were fabricated). Juice Shop stayed untouched per the held-out rule; testphp.vulnweb.com was unreachable from the build network; HttpParamsDataset was not fetchable without Kaggle credentials.
- **Retrain + re-measurement** on the 852 labeled session pairs (28 positives; the new models saw rows derived from these logs in training, so treat this as an upper bound — the leave-one-group-out harness below is the honest generalization check): Isolation Forest PR-AUC 0.048 → **0.181**, ranker 0.130 → 0.163, Layer 2 (max) 0.126 → 0.188, Layer 3 body model 0.469 → **0.584** (effective-only: 0.652 → 0.811); signature unchanged 0.616; what-if signature+ML 0.682 → 0.751. Leave-one-group-out retraining (`evaluation/retrain.py`): no ML candidate beats the signature score on the primary within-Suspected measure, and intervals are wide (8 positives) — so at ship time **the weights stayed at 0**. *Superseded the same day by the scoring-integration round directly below (Zohaib's order): the weights are now positive, chosen by grid search over the combined score itself.*
- **Memory:** the retrained stack profiles at 219 MB peak RSS (boot 75 MB; no torch imported) — up from 182 MB because the models are bigger, still far under the 512 MB instance.

### Scoring integration — every layer in the score (2026-12-04)

On Zohaib's order ("let them in — use them specifically in the best way within 100"), ML/DL points now contribute to the risk score at measured weights, under inviolable rules: grades stay proof-only; AI alone scores 0; unproven findings are capped at 69.99 (below the Critical band); proven findings may climb from 70 toward 100 on corroboration. The weights were chosen by grid search (`evaluation/measure_score_weights.py`) over positive (ML_WEIGHT, DL_WEIGHT) pairs on the same 852 labeled pairs, AI components recomputed with the shipped models, scored by pooled rescore and grouped leave-one-group-out (LOGO — the stricter protocol, primary):

| Weights (ML, DL) | Pooled PR-AUC | Effective-only | LOGO (grouped) | Within-Suspected |
|---|---|---|---|---|
| 0, 0 (previous ship) | 0.616 | 0.821 | 0.711 | 0.044 |
| **0.05, 0.10 (chosen)** | **0.769** | **0.985** | **0.780** | **0.496** |
| 0.10, 0.85 (largest budget on the plateau) | 0.765 | 0.985 | 0.780 | 0.459 |

84 positive candidates tie at the top (LOGO 0.780, effective-only 0.985 at 3-decimal precision) — the ranking benefit saturates almost immediately, so the fixed selection rule (max LOGO → max effective-only → smallest total AI budget) chose the smallest budget on the plateau. Session severity in `dashboard/results_grouping.py` was checked for coherence: its standing rule (session CRITICAL requires a Confirmed finding) still holds — the scorer's unproven cap now guarantees it from the score side too, and the grouping cap remains as the backstop for legacy stored scores. No change was needed there.

### Scoring weights follow the training — round 2 (2026-12-04)

The round-2 dataset growth (response_diff 4,098 → 5,667 rows; response_bodies 563 → 1,115; new target families — WebGoat, local DVWA low/impossible, bWAPP, Mutillidae II, DVGA, DVWS, Firing Range re-scan; labels strictly from ground truth, dataset card v6) retrained both models, and the grid search was re-run on the enlarged labeled pool (n=3,058 pairs, 925 positives, 722 effective, 11 groups) under the same fixed selection rule. Zohaib's instruction: the weights are changed according to the training. The retrained models extract more signal from the same pairs, and their measured optimum is far larger than round 1's:

| Weights (ML, DL) | Pooled PR-AUC | Effective-only | LOGO (grouped) | Within-Suspected |
|---|---|---|---|---|
| 0, 0 (no AI) | 0.535 | 0.557 | 0.694 | 0.315 |
| 0.05, 0.10 (round-1 ship, retrained models) | 0.760 | 0.768 | 0.826 | 0.603 |
| 0.25, 0.15 (old models' optimum on this pool) | 0.729 | 0.737 | 0.832 | 0.588 |
| **0.60, 1.00 (round-2 optimum — now shipped)** | **0.789** | **0.804** | **0.832** | **0.665** |

Consequences, pinned by `tests/test_scoring_ai_integration.py`: the maximum AI contribution is 36 points; a proven finding's raw maximum is 106, so the 100 cap binds and the proven ceiling is **100.0** — reachable only by a proven finding with full AI agreement; an unproven finding's raw maximum is 76, so the 69.99 unproven cap is now **load-bearing**. All fences are unchanged: grades proof-only, AI alone scores 0, category severity untouched. Session severity was re-checked for coherence at the new weights: a no-Confirmed session still cannot reach CRITICAL (its top score is capped at 69.99 < 70, and the grouping rule independently requires a Confirmed finding).

Retrain commands (artifacts land in `models/`):

```bash
python -m ml_pipeline.train_response_body_model  # Layer 3 (light, no torch)
python evaluation/retrain.py <labeled.jsonl>       # Layer 2 compare/retrain harness
```

---

## Database — dual backend, one contract

`database/db.py` dispatches on `DB_BACKEND`:

| Setting | Backend | Where data lives |
|---|---|---|
| *(default, nothing set)* | SQL via SQLAlchemy | Local SQLite file **`database.db`** in the repo root |
| `DATABASE_URL=postgres://…` / `mysql://…` | SQL via SQLAlchemy | Your Postgres/MySQL server (`postgres://` is auto-fixed to `postgresql://`, MySQL gets the `pymysql` driver) |
| `DB_BACKEND=firestore` | Cloud Firestore | Google Cloud project from `FIREBASE_SERVICE_ACCOUNT_JSON`; users come from Firebase Auth |

Both backends implement the **identical function contract** (users, sessions with progress + ETA fields, endpoints, findings — including `signature_score` — cascade deletes, stale-scan reaping).

### Deploying on Render (or any ephemeral host)

- The app reads `PORT`, sets secure cookies automatically when `RENDER` is present, and generates an ephemeral `SECRET_KEY` with a warning if none is set (set `SECRET_KEY` in production so sessions survive restarts).
- **Ephemeral-disk caveat:** on Render's free/stateless tiers the local disk is wiped on redeploy/restart. With the default SQLite backend, **scan history stored in `database.db` is lost** on every deploy. For durable hosted data use **Postgres via `DATABASE_URL`** (e.g. Render Postgres / Neon) or **Firestore via `DB_BACKEND=firestore`**. The trained models in `models/` ship in the repo image, so scanning itself works on any tier; only stored data needs the external database.

---

## Accuracy testing loop (manual vs tool)

The scanner is validated with a manual-first loop, and the fixtures ship in the repo:

- `vuln_target.py` (repo root) — deliberately vulnerable target; ground truth: `evaluation/vuln-target-ground-truth.yaml`.
- `tools/lab_target.py` — second fixture with five vulnerable endpoints **and safe twins** (SQLi login, XSS, IDOR/PII, command injection, LFI); ground truth: `evaluation/lab-target-ground-truth.yaml`.
- Method: (1) pentest the target by hand (curl) and record verified findings; (2) scan with untouched settings; (3) diff — both / manual-only (miss) / tool-only (re-probe by hand before calling it a false positive); (4) fix the scanner class-wide, re-scan **all** targets.

Latest loop results (2026-12-02): Target 1 — XSS ✓ Confirmed, Open Redirect ✓ Confirmed, SQLi detected Suspected (proof gate requires an error/timing proof the target's quote-naive simulation cannot produce — it errors on *any* quote, including the balanced control; loosening the gate would false-positive real quote-rejecting apps). Target 2 — SQLi login ✓ Confirmed (was: **not detected at all**), XSS ✓, Command Injection ✓, LFI ✓ Confirmed, IDOR/PII ✓ detected Suspected (unauthenticated ≠ proven cross-identity, by design), **zero false Confirmed on the safe twins**.

---

## What this version fixes

Gaps found in the upstream codebase during the merge audit → the fix in this version:

| # | Gap (with evidence) | Fix here | Verified by |
|---|---|---|---|
| 1 | No stored Layer 1 score: `report.html` derived signature points as `risk_score − ml_score − lstm_score` (wrong under caps/weights) | `signature_score` stored end-to-end: DB column + migration (SQL), doc field (Firestore), written from the risk scorer's real points breakdown at both save sites, exposed in APIs and shown as real L1/L2/L3 bars on results + finding pages and in exports | Full test suite; live scan — findings carry `signature_score` (e.g. 40.0 on Confirmed) |
| 2 | Layer 2's strongest signal unused: points came only from the Isolation Forest (PR-AUC 0.218); the ranker (0.593) was logged and ignored | Layer 2 score = max(IF, ranker) when the models are present (`detection/ml_model.py`); the bounded missing-model contract is kept | Fresh labeled measurement; unit tests |
| 3 | LSTM trained on 130 bodies / 16 anomalous | Corpus enlarged to 142 / 21 with verified bodies from a second app; retrained; metrics + manifest updated | `models/response_lstm_metrics.json`; held-out PR-AUC 0.515 → 1.000 |
| 4 | Results page polled progress but showed **no findings until the scan finished** | “Findings so far” live list streams findings during the scan (3s poll), alongside % / stage / ETA | Live dashboard smoke test: findings grew 0 → 1 → 29 → 42 mid-scan |
| 5 | Login endpoints never received SQLi probes (dispatch sent only Broken_Authentication unless the path ended `/auth/login`) | Login/auth dispatch also sends credential + generic SQLi probes | Lab target LAB-01: undetected → **Confirmed** |
| 6 | Credential-SQLi evidence graded inconsistently: a probe returning a session token after a rejected baseline was only “Suspected”, and the credential payload lacked a comment terminator so the password clause neutralized it | Token-issuance after rejected baseline is a Confirmed auth-bypass proof for SQLi probes; credential payload comment-terminated | Lab re-scan: SQLi /login Confirmed ×2 |
| 7 | `/profile`-style read endpoints got Mass_Assignment as their *only* probe — IDOR/PII exposure invisible | Profile/account branch claims write endpoints only; read endpoints get the generic queue | Lab target LAB-03: no finding → BOLA Suspected |
| 8 | Baseline inspection blanked query values (`?id=1` → `?id=`), so passive checks graded a 404 instead of the real response | Baseline probes request the endpoint exactly as discovered | Lab re-scan dataset log: baseline body = real 200 response |
| 9 | Sensitive-data patterns covered credentials only — an SSN in a response matched nothing | High-precision PII patterns (SSN field / SSN format) added to the exposure check | Signature tests; lab profile response now detected |
| 10 | File-content evidence misattributed: `; cat /etc/passwd` in a **file** parameter “proved” Command Injection on a file-read endpoint | Evidence bound into a file parameter with only the passwd signature is graded as LFI evidence, not command execution | Lab target: false CMDi Confirmed on /read eliminated; real CmdI still Confirmed |
| 11 | `models/model_manifest.json` documented a retired feature schema (`runtime-http-17-v1`) | Corrected to the verified schema `response-diff-14-v1` | Artifact `feature_keys` compared to `FEATURE_KEYS` |
| 12 | Responsive gaps at phone width (wide tables, filter bars, layer rows) | CSS hardening pass: no-overflow guards, touch-scrolling table cards, single-column reflows | Headless Chromium at 360px: 21/21 screens, zero horizontal overflow |
| 13 | *(from the other predecessor repo)* No trained models at all (Layers 2–3 always 0), synchronous scans with a blank wait, no Firestore backend, no background progress/ETA, no evaluation harness | All supplied by the merge base and completed by rows 1–12 | This README + test suite (378+ tests) |
| 14 | Results read as raw detector output (`SQL_Injection`, `via q ×2 probes`, `L1 10.0 · L2 22.7 · L3 0.1`, the same 10.0 on every row) — unreadable to a non-technical reader, and the verdict (is it real?) buried | Simple/Technical toggle on the results page (live in-progress view + completed grouped view), Simple by default and remembered per browser: friendly title + one plain sentence per attack, the proper technical name kept small underneath, verdict in words (“Confirmed problem” / “Possible problem — needs a manual check”), “Found in the ‘q’ input field”, scores/probes/evidence moved under a “Technical details” expander, and a supervisor line — “Confirmed attacks: SQL Injection · Cross-Site Scripting (XSS) · …” — naming the confirmed attacks in proper terms, updated live while scanning. Wording lives in one place (`dashboard/friendly_attacks.py`) shared by the server render and the live JS; Technical view is the original rendering, unchanged | `tests/test_friendly_attacks.py` (mapping completeness enumerated from the codebase itself, confirmed-line logic, rendered page + live data path); headless Chromium screenshots at 360px and desktop, zero horizontal overflow |
| 15 | Layer 3's PyTorch LSTM made the whole runtime carry torch (~440 MB resident; scan peak ~496 MB on the 512 MB production instance) — a standing OOM/crash risk for a 116 KB model | Layer 3 serving replaced with a light char n-gram TF-IDF + logistic-regression response-body model (joblib, scikit-learn only); torch removed from `requirements.txt` and from every runtime import path; the LSTM trainer stays offline for comparisons. Grouped-holdout bake-off on the body corpus: light model accuracy 0.966 / repeated-split mean 0.919 vs the LSTM's 0.862 on the shipped split; sanity gates enforced at train time | `models/response_body_model_metrics.json`; memory profile (boot 379 → 75 MB, scan peak 496 → 182 MB); `tests/test_deep_learning.py` incl. a subprocess test asserting `torch` is never imported by the serving path |
| 16 | CI went red after row 15: the workflow's model-artifact preflight still required the deleted `response_lstm.pt` / `response_char_vocab.json` and described an "LSTM, autoencoder" stack | Artifact list updated to the artifacts the detectors actually load (forest, ranker, scaler, calibration, response-body model) and the comment corrected | GitHub Actions main run green after the fix (run 47319215925) |
| 17 | Training corpora too shallow to trust the advisory models: diff corpus labels unverified, ~42 independent base pairs behind 686 rows, body corpus only 21 attack examples | Row-by-row audit (0 label errors in either corpus — verified by construction/content), then ground-truth growth to 4,098 diff pairs / 563 bodies and a retrain; every AI signal improved on re-measurement (Layer 3 PR-AUC 0.469 → 0.584) but leave-one-group-out still does not beat the signature score within Suspected, so the advisory weights stay 0 | Dataset card v5 (`evaluation/dataset-sessions.yaml`); rescore + LOGO reports; memory profile 219 MB peak, no torch |
| 18 | AI layers contributed 0 to the risk score (weights 0 since 2026-11-27): the 100-point scale's corroboration zone (70–100) was unreachable and proven findings flat-lined at exactly 70 | On Zohaib's order, all layers now score: ML_WEIGHT 0.05 / DL_WEIGHT 0.10 chosen by grid search on the 852 labeled pairs (pooled rescore + grouped LOGO; 84-way tie at the top → smallest AI budget, max +3.25 points). Invariants: grades proof-only, AI alone scores 0, unproven capped at 69.99 below the Critical band, proven may climb 70 → 100. Combined score PR-AUC: pooled 0.616 → 0.769, effective-only 0.821 → 0.985, LOGO 0.711 → 0.780, within-Suspected 0.044 → 0.496. All "weight 0 / advisory only" wording across reports, About, guides and docstrings updated to the new truth | `evaluation/measure_score_weights.py`; `tests/test_scoring_ai_integration.py` (invariants a–e); updated pins in `tests/test_reports.py`, `tests/test_performance_fixes.py`, `tests/test_risk_scorer.py` |
| 19 | After the round-2 retrain (corpora 5,667 / 1,115 rows, new target families), the shipped weights (0.05 / 0.10) no longer matched what the retrained models measured — the measurement had moved but the score had not | On Zohaib's instruction ("weight will be changed according to the training"), the grid search was re-run on the enlarged pool (n=3,058 pairs, 925 positives, 722 effective, 11 groups) and the retrained models' optimum applied: ML_WEIGHT 0.60 / DL_WEIGHT 1.00 (pooled 0.789, effective-only 0.804, LOGO 0.832, within-Suspected 0.665; the old weights score 0.760 / 0.768 / 0.826 / 0.603 on the same pool). Max AI contribution 36 points; proven ceiling now 100.0 (raw 106 capped — only proof + full AI agreement reaches it); unproven raw max 76, so the 69.99 cap is now load-bearing. Fences unchanged: grades proof-only, AI alone scores 0, category severity untouched; session-severity coherence re-verified at the new weights. All scoring wording (reports, About, vuln guide, docstrings, README) updated; the round-1 numbers survive only as dated history (row 18) | `evaluation/measure_score_weights.py` (round-2 run recorded in its docstring); `tests/test_scoring_ai_integration.py` (re-pinned invariants); updated pins in `tests/test_reports.py`, `tests/test_risk_scorer.py` |
| 20 | Layer 3 was still *named* "DL / deep learning" (DL_WEIGHT, DeepLearningDetector) after its live model had stopped being deep learning — the serving model since row 15 is a classical TF-IDF + logistic-regression model, so the name claimed a technique the code no longer uses | On Zohaib's order, Layer 3 renamed to its truthful name everywhere it is presented: **Layer 3 — Response Body Model (ML)**. `DL_WEIGHT` → `BODY_MODEL_WEIGHT`, `DeepLearningDetector` → `ResponseBodyModelDetector` (legacy alias kept), `MAX_LSTM_POINTS` → `MAX_BODY_MODEL_POINTS`, the scorer's Layer 3 input is `body_result`, and all current-state text (About, vuln guide, report page, PDF/HTML exports, README, docstrings) uses the new name. Stored interface keys (`lstm_probability`, `lstm_points`, `lstm_score`, `dl_result`) deliberately kept — stored scan payloads carry them; comments at each site state the values are the body model's. Dated history (rows 15–19, measurement records) keeps its original wording | Grep proof over current-state surfaces; full test suite green |

---

## Datasets

- `ml_pipeline/datasets/response_diff_v1.csv` — 4,098 (baseline, probe) response pairs (2,551 benign, 1,547 anomalous) used to train the Isolation Forest + ranker (`ml_pipeline/build_response_dataset.py`, `ml_pipeline/train_csic.py`). Grown 2026-12-04 from 686 rows; per-source accounting in the dataset card (v5).
- `ml_pipeline/datasets/response_bodies_v1.csv` — 563 captured response bodies (301 benign, 262 anomalous) used to train the Layer 3 Response Body Model (`ml_pipeline/build_response_body_dataset.py`, `ml_pipeline/train_response_body_model.py`). Grown 2026-12-04 from 142 rows (21 anomalous).
- `evaluation/` — ground-truth YAMLs for 15+ apps, `label_dataset.py`, `measure_models.py`, `score_scan.py`, `retrain.py`, methodology notes.

## Test targets

`vuln_target.py` and `tools/lab_target.py` (above), plus external fixtures: **VAmPI** (`erev0s/vampi`, port 5001 via docker compose), **DVWA**, **WebGoat**, and the ground-truth apps under `evaluation/`.

## License

No `LICENSE` file is currently included in this repository — add one before distributing.
