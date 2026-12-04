# Xploiter — API Security Platform

An API security scanner with a web dashboard (**Xploiter**), built with **Python 3.12**, **Flask**, **scikit-learn (Isolation Forest + tabular ranker + response-body text model)** and **SQLAlchemy / Cloud Firestore**. It scans live API targets without requiring an OpenAPI document: it discovers endpoints, replays bounded non-destructive probes, and grades every result through a strict proof gate — a finding is only **Confirmed** when the response itself proves the vulnerability (error signature, verbatim reflection, reproduced timing delay, session-token auth bypass, file/command output). Everything else is honestly labelled **Suspected** or **Informational**.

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
2. **Layer 2 — ML anomaly** (advisory, displayed 0–25): 15 response-differential features (`response-diff-14-v1`, `ml_pipeline/feature_extractor.py`) scored by an **Isolation Forest** and a **supervised tabular ranker**. The displayed Layer 2 score is the stronger of the two signals (see accuracy notes — the ranker measures far above the forest, and previously its signal was recorded but never used for the score).
3. **Layer 3 — Response-body text model** (advisory, displayed 0–15): a character n-gram **TF-IDF + logistic-regression model over response bodies** (exploit-effect vs normal). It replaced a PyTorch character LSTM on 2026-12-04: on the grouped holdout the light model scored accuracy 0.966 vs the LSTM's 0.862 (same split), and removing the torch runtime cut the scanner's peak memory from ~496 MB to ~182 MB on the 512 MB production instance class. The LSTM trainer remains in `ml_pipeline/` as an offline comparison only. A response-body autoencoder was removed in 2026-11 after measuring at chance (PR-AUC ≈ 0.12 vs 0.12 chance on fresh data) and stays removed.

**Why Layers 2–3 are advisory (weight 0 in the risk score):** on the labeled pilot (n=429 unseen apps), adding ML/DL points to the signature score *lowered* ranking quality (signature alone PR-AUC 0.751; signature+ML 0.730; shipped total 0.768; effective-only signature 0.909). So the risk score is proof-driven, and the models do what they measurably do best: **triage** — Suspected groups tied on score are ordered by their combined ML+DL advisory signal in the results view.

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

---

## Datasets

- `ml_pipeline/datasets/response_diff_v1.csv` — 686 (baseline, probe) response pairs (434 benign, 252 anomalous) used to train the Isolation Forest + ranker (`ml_pipeline/build_response_dataset.py`, `ml_pipeline/train_csic.py`).
- `ml_pipeline/datasets/response_bodies_v1.csv` — 142 captured response bodies (121 benign, 21 anomalous) used to train the Layer 3 response-body text model (`ml_pipeline/build_response_body_dataset.py`, `ml_pipeline/train_response_body_model.py`).
- `evaluation/` — ground-truth YAMLs for 15+ apps, `label_dataset.py`, `measure_models.py`, `score_scan.py`, `retrain.py`, methodology notes.

## Test targets

`vuln_target.py` and `tools/lab_target.py` (above), plus external fixtures: **VAmPI** (`erev0s/vampi`, port 5001 via docker compose), **DVWA**, **WebGoat**, and the ground-truth apps under `evaluation/`.

## License

No `LICENSE` file is currently included in this repository — add one before distributing.
