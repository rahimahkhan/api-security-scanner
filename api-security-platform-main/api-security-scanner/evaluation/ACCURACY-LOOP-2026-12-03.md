# Accuracy Loop — 2026-12-03 (manual pentest vs Xploiter, 3 lab targets)

Method: every endpoint×attack on the three local lab targets was probed
BY HAND first (independent hand-written probes, no scanner code), verdicts
recorded with concrete evidence (`manual_verdicts.json`, 28 verdicts —
re-run and reproduced verbatim on 2026-12-03). Xploiter then scanned the
same targets; grades below are the scanner's grouped per-endpoint×attack
verdicts. Fixes were made only where the tool disagreed with the manual
evidence, then ALL targets were re-scanned.

Targets: `vuln_target.py` (:8765), `tools/lab_target.py` (:8766),
`tools/coverage_target.py` (:8767). Ground truths:
`evaluation/{vuln,lab,coverage}-target-ground-truth.yaml`.

## Per-target tables (manual → tool BEFORE → tool AFTER)

### vuln_target
| Endpoint × attack | Manual | Before | After |
|---|---|---|---|
| GET /search × XSS | vulnerable (raw reflection) | Confirmed | Confirmed |
| GET /user × SQL_Injection | vulnerable (500 + SQL error text on quote) | Suspected | Suspected — documented limit D1 |
| GET /go × Open_Redirect | vulnerable (302 to attacker URL) | Confirmed | Confirmed |
| GET /health × clean | safe | Informational only | Informational only |

### lab_target
| Endpoint × attack | Manual | Before | After |
|---|---|---|---|
| POST /login × SQL_Injection | vulnerable (tautology → admin token) | Confirmed | Confirmed |
| POST /login_safe × SQL_Injection | safe (401) | Suspected | Suspected (no Confirmed) |
| GET /comment × XSS | vulnerable (raw reflection) | Confirmed | Confirmed |
| GET /comment_safe × XSS | safe (escaped) | Suspected | Suspected (no Confirmed) |
| GET /api/profile × BOLA_IDOR | vulnerable (no auth; other user's SSN) | Suspected | Suspected — documented limit D2 |
| GET /api/profile_safe × BOLA_IDOR | safe (403) | no finding | no finding |
| GET /ping × Command_Injection | vulnerable (`;id` → uid= output) | Confirmed | Confirmed |
| GET /ping_safe × Command_Injection | safe (400) | Suspected | Suspected (no Confirmed) |
| GET /read × Local_File_Inclusion | vulnerable (passwd content) | Confirmed | Confirmed |
| GET /read_safe × LFI | safe (400) | Suspected | Suspected (no Confirmed) |

### coverage_target
| Endpoint × attack | Manual | Before | After |
|---|---|---|---|
| POST /graphql × GraphQL_Introspection | vulnerable (full schema served) | **Informational** | **Confirmed** (fix F1) |
| POST /graphql_safe × GraphQL_Introspection | safe (400, disabled) | **Suspected** | **no finding** (fix F1) |
| POST /xml × XXE | vulnerable (passwd via SYSTEM entity) | Confirmed | Confirmed |
| POST /xml_safe × XXE | safe (400) | Suspected | Suspected (no Confirmed) |
| GET /api/data × CORS_Misconfiguration | vulnerable (Origin reflected + credentials) | **missed entirely** | **Confirmed** (fix F2) |
| GET /api/data_safe × CORS | safe (fixed allowlist) | no finding | no finding |
| GET /auth/protected × Auth_Weakness | vulnerable (Bearer null → admin data) | Confirmed | Confirmed |
| GET /auth/protected_safe × Auth_Weakness | safe (401) | Suspected | Suspected (no Confirmed) |
| GET /auth/jwt_admin × Auth_Weakness (JWT) | vulnerable (alg=none admin token accepted) | Suspected | **Confirmed** (fix F3) |
| GET /auth/jwt_admin_safe × Auth_Weakness (JWT) | safe (401) | Suspected | Suspected (no Confirmed) |
| GET /redirect × Open_Redirect | vulnerable | Confirmed | Confirmed |
| GET /redirect_safe × Open_Redirect | safe (400) | Suspected | Suspected (no Confirmed) |
| GET /user_safe × SQL_Injection | safe (404, no error text) | BOLA Suspected only | BOLA Suspected only — note N1 |
| POST /auth/login × enumeration / no rate limit | vulnerable | not probed | not probed — documented limit D3 |

**Safe-twin guarantee: ZERO false Confirmed on every safe twin, before
and after.** Suspected-grade leads on safe twins remain (see N2).

## Fixes (each driven by the manual evidence above)

- **F1 — GraphQL grading was inverted** (`detection/signature.py`).
  Serving the schema graded Informational (points 0, "not a
  vulnerability"); refusing it graded Suspected. Now: a 200 response
  containing the `__schema`/`queryType` object to the introspection
  query is reproducible proof → **Confirmed** (40 pts); an explicit
  refusal (4xx, errors-only body, "introspection disabled") → **no
  finding**; anything else stays Suspected. Two pinned regression tests
  that encoded the old doctrine were revised with the reasoning inline.
- **F2 — CORS origin reflection was undetectable** (`main.py` +
  `detection/signature.py`). No probe ever sent an `Origin` header, and
  the passive check only recognised `Access-Control-Allow-Origin: *`.
  Added a passive CORS probe (Origin: https://evil.example.org, never
  bound into endpoint fields, skipped for seed/CSRF endpoints) and
  reflection grading: reflected origin + credentials → **Confirmed**
  (30 pts); reflected without credentials → Suspected; fixed allowlist
  → no finding. The `*` + credentials case stays Informational (pinned
  test — browsers reject credentialed wildcard reads).
- **F3 — JWT alg=none trust was unreachable** (`main.py` +
  `detection/signature.py`). The only auth probe was `Bearer null`,
  which JWT endpoints reject as unparseable. Added a forged unsigned
  JWT probe (`Broken_Authentication_JWT`, admin claims) to the auth
  queue, and taught the signature layer to decode the bearer token's
  header segment: alg=none now categorises as Auth_Weakness and counts
  as proof context. It Confirms only when the forged token actually
  returns sensitive data the unauthenticated baseline could not see.

## Grouping (Order 1) verification on this loop's real scans

`dashboard/results_grouping.py` groups by canonical endpoint (method +
normalized path template; ID segments and payload residue collapse,
query strings never split). On the three AFTER scans: endpoint groups
are unique per scan (5 / 11 / 20 groups, no duplicates), every distinct
attack is nested inside its endpoint with parameter-level instances
(type, severity, grade, proof/evidence class, parameters, L1/L2/L3,
recommendation), true duplicates collapse with a repeat count, and the
canonical summary reconciles with the stored session totals on all
three scans (9/9, 27/27, 16/16 vulnerabilities). Example:
`GET /auth/jwt_admin` is ONE group carrying SQL_Injection (Suspected)
and Auth_Weakness (Confirmed, instances: alg=none proof + Bearer null).

## Documented design limits (unchanged, deliberate)

- **D1** — vuln_target `/user` SQLi stays Suspected: the proof gate
  requires a balanced-quote control, and this app errors on ANY quote
  (balanced included), so error-reproduction cannot attribute the error
  to the payload. Honest Suspected, not a missed detection.
- **D2** — BOLA/IDOR Confirmed requires a canary-verified cross-identity
  proof (two accounts). An unauthenticated scanner that merely sees
  PII returned without auth reports Suspected: it cannot distinguish
  broken access control from a public-by-design endpoint.
- **D3** — User enumeration and missing rate limiting on login
  endpoints (`/auth/login` reference case) are not probed classes;
  the scanner records rate-limit observations only.
- **N1** — `/user_safe` draws a BOLA Suspected: it returns other users'
  name+email with no auth. Low-sensitivity data, no proof of an
  access-control failure — Suspected is the honest grade (see D2).
- **N2** — Suspected is the scanner's "lead" tier: payload-syntax or
  response-differential signals without proof. Safe twins attract
  Suspected leads (e.g. escaped XSS reflection, 400-refused XXE/redirect
  probes) but never a false Confirmed. Headline vulnerability counts
  include the Suspected tier by the app's standing counting rule
  (`summarize_findings`), which is also what makes the results page,
  History, and exports agree with each other.

Tests: full suite 417 passed (406 before this round; +11 accuracy-loop
tests, 2 GraphQL doctrine tests revised). New:
`tests/test_accuracy_loop_fixes.py`; grouping:
`tests/test_results_grouping.py`, `tests/test_endpoint_grouping_ui.py`.
