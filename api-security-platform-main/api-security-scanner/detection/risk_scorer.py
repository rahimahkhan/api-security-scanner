import os
import sys
from datetime import datetime
from typing import Dict, Any, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.logging_config import logger

class RiskScorer:
    """
    Risk Scoring Engine
    Layer 1 (Signature) anchors the score: signature points plus the
    proof bonus. Layer 2 (Isolation Forest ML + supervised ranker) and
    Layer 3 (Response Body Model, ML) add a measured corroboration
    contribution at ML_WEIGHT / BODY_MODEL_WEIGHT (the round-2 grid-search
    optimum, re-measured 2026-12-04 in
    evaluation/measure_score_weights.py on the enlarged labeled pool;
    see the ML_WEIGHT note below). The AI layers contribute points,
    never the grade: Confirmed remains proof-only, a finding whose
    signature layer never fired scores 0 whatever the AI layers say,
    and an unproven finding is capped below the Critical band
    (UNPROVEN_SCORE_CAP) — only verified proof takes a score to 70 or
    beyond, and the 100 ceiling is reachable only by a proven finding
    with full AI agreement. Severity is assigned per category
    (impact), separately from the score.
    """

    MAX_SIG_POINTS = 40.0
    MAX_ML_POINTS = 25.0
    MAX_BODY_MODEL_POINTS = 15.0
    MAX_SUPERVISED_POINTS = 10.0
    MAX_TOTAL_POINTS = 100.0

    # The two ML layers' weights in the aggregate score (Layer 2 at
    # ML_WEIGHT, Layer 3 — the Response Body Model — at
    # BODY_MODEL_WEIGHT).
    # History: on the labeled pilot set (n=429 pairs, 30 positives;
    # evaluation/measure_models.py) adding full-weight ML/DL points to
    # the signature score LOWERED pooled PR-AUC (0.797 signature alone
    # -> 0.769 shipped total), and the ML anomaly score (0.225) and the
    # then-LSTM (0.339) both lost to a simple rule baseline (0.452), so
    # both weights were set to 0 on 2026-11-27 and the AI layers were
    # advisory only. The Layer 3 reconstruction-error model was removed
    # 2026-11-29 after the retrain (evaluation/retrain-v4.md measured
    # it at PR-AUC 0.026 vs chance 0.021, near chance in every block).
    # 2026-12-04: after the dataset audit/growth (4,098 response-diff
    # rows / 563 response bodies) and the retrain of both models, and
    # on Zohaib's order that every layer be used in scoring, the
    # weights were re-chosen by grid search
    # (evaluation/measure_score_weights.py) on the 852 labeled session
    # pairs (28 positives, 19 effective), with the AI components
    # recomputed by the shipped models. Protocols: pooled rescore and
    # grouped leave-one-group-out (LOGO — the stricter protocol, and
    # the primary one). Baseline at (0, 0): pooled PR-AUC 0.616,
    # effective-only 0.821, LOGO 0.711, within-Suspected 0.044.
    # 84 positive candidates tie at the top (LOGO 0.780 and
    # effective-only 0.985 at the reported 3-decimal precision): the
    # ranking benefit saturates almost immediately, so the fixed
    # selection rule (max LOGO, then effective-only, then the smallest
    # total AI budget) chose the smallest budget on the plateau —
    # ML_WEIGHT 0.05, DL_WEIGHT 0.10 -> pooled 0.769, effective-only
    # 0.985, LOGO 0.780, within-Suspected 0.496. The maximum AI
    # contribution at those weights was 0.05*(25+10) + 0.10*15 =
    # 3.25 points: enough to corroborate and to order the unproven
    # pile, far too small to manufacture a grade. (Superseded by the
    # round-2 paragraph below.) All components are still recorded
    # (points_breakdown, ml_result, dl_result) for the UI and exports.
    #
    # ROUND 2 (2026-12-04, later the same day): the corpora grew again
    # (response_diff 4,098 -> 5,667 rows; response_bodies 563 -> 1,115)
    # from new target families (WebGoat, local DVWA low/impossible,
    # bWAPP, Mutillidae II, DVGA, DVWS, Firing Range re-scan), both
    # models were retrained, and the grid search was re-run on the
    # enlarged labeled pool (n=3,058 pairs, 925 positives, 722
    # effective, 11 groups; same fixed selection rule). On that pool:
    # baseline (0, 0) = pooled 0.535, effective-only 0.557, LOGO
    # 0.694, within-Suspected 0.315; the previously shipped weights
    # (0.05, 0.10) with the retrained models = 0.760 / 0.768 / 0.826 /
    # 0.603; the OLD models' optimum on this pool was (0.25, 0.15) =
    # 0.729 / 0.737 / 0.832 / 0.588. The RETRAINED models' optimum is
    # ML_WEIGHT 0.60, BODY_MODEL_WEIGHT 1.00 (the second weight was
    # named DL_WEIGHT until the rename note below) = pooled 0.789,
    # effective-only 0.804, LOGO 0.832, within-Suspected 0.665 — the
    # retrained models extract more signal from the same pairs, so
    # the measurement now supports a much larger AI share. On
    # Zohaib's instruction ("weight will be changed by you according
    # to the training") the measured optimum is what ships:
    #   maximum AI contribution = 0.60*(25+10) + 1.00*15 = 36.0 points;
    #   a proven finding's raw maximum is 40 + 30 + 36 = 106, so the
    #   MAX_TOTAL_POINTS cap binds and the proven ceiling is 100.0 —
    #   reachable ONLY by a proven finding with full AI agreement;
    #   an unproven finding's raw maximum is 40 + 36 = 76, so
    #   UNPROVEN_SCORE_CAP (69.99) now binds at full corroboration —
    #   the cap is load-bearing at these weights, not a formality.
    # The fences are unchanged: grades stay proof-only, AI alone
    # scores 0, and no unproven finding crosses 70.
    #
    # RENAME (2026-12-04, on Zohaib's order): DL_WEIGHT is now
    # BODY_MODEL_WEIGHT. Layer 3's live model is the char n-gram
    # TF-IDF + logistic-regression Response Body Model — classical
    # ML, not deep learning (the PyTorch LSTM it replaced was
    # retired the same day; see detection/deep_learning.py). The old
    # name survives only in the dated history above and in stored
    # interface keys (lstm_probability / lstm_points / lstm_score /
    # dl_result), which are kept so stored scan payloads stay
    # readable; the values behind those keys are the body model's.
    ML_WEIGHT = 0.60
    BODY_MODEL_WEIGHT = 1.00
    # Bonus added to the raw total when exploit proof is verified. A lone
    # confirmed signature scores 40; with this bonus it reaches 70.
    # NOTE (2026-11-29, scoring audit): 70 no longer means CRITICAL by
    # itself. Severity is now a per-category impact (CATEGORY_SEVERITY
    # below); the +30 bonus still lifts a Confirmed finding's numeric
    # score, but severity and confidence are separate fields.
    PROOF_BONUS_POINTS = 30.0
    # Unproven findings are capped just below the Critical band (70):
    # AI corroboration may raise an unproven score, but only verified
    # proof (the bonus above) can take a finding to 70 or beyond
    # (2026-12-04 integration rule). At the round-2 weights
    # (ML_WEIGHT 0.60 / BODY_MODEL_WEIGHT 1.00) an unproven finding's raw score
    # can reach 76, so this cap is LOAD-BEARING: it is the only thing
    # standing between maximum AI agreement and the Critical band for
    # a finding with no proof. Do not raise it.
    UNPROVEN_SCORE_CAP = 69.99

    # Scoring audit (2026-11-29): severity is IMPACT, not proof.
    # A Confirmed XSS, a Confirmed SQLi and a Confirmed open redirect
    # used to all score 70 CRITICAL, because severity was just thresholds
    # on the proof-based score. Now severity comes from this mapping
    # (OWASP API Top 10 impact reasoning) and confidence is the separate
    # finding_status (Confirmed / Suspected / Informational). Unknown or
    # missing categories fall back to the score-derived severity
    # (category_severity), so unmapped types keep the old behaviour.
    # The mapping is a judgment call: correct a row here, with a dated
    # comment, rather than silently in a branch.
    CATEGORY_SEVERITY = {
        "SQL_Injection": "CRITICAL",
        "SQL_Injection_Credential": "CRITICAL",
        "SQL_Injection_Time": "CRITICAL",
        "SQL_Injection_GET": "CRITICAL",
        "SQL_Injection_Error": "CRITICAL",
        "Command_Injection": "CRITICAL",
        "Command_Injection_Time": "CRITICAL",
        "BOLA_IDOR": "CRITICAL",
        "Cross_Site_Scripting": "HIGH",
        "XSS": "HIGH",
        "Local_File_Inclusion": "HIGH",
        "Mass_Assignment": "HIGH",
        "XXE": "HIGH",
        "Open_Redirect": "MEDIUM",
        "Sensitive_Data_Exposure": "MEDIUM",
        "Verbose_Error_Exposure": "MEDIUM",
        "Auth_Weakness": "MEDIUM",
        "Security_Misconfiguration": "LOW",
        "CORS_Misconfiguration": "LOW",
        "Rate_Limit_Observation": "LOW",
        "GraphQL_Introspection": "LOW",
        "CSRF": "LOW",
    }
    # Prefix rules for the SQLi / CMDi families (probe-type variants
    # such as SQL_Injection_GET share the base category's impact).
    CATEGORY_SEVERITY_PREFIXES = (
        ("SQL_Injection", "CRITICAL"),
        ("Command_Injection", "CRITICAL"),
    )
    SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}

    # What counts as proof, per category (the "expected" half of the
    # formal proof record). These are the conditions the signature
    # branches actually check — not aspirations.
    EXPECTED_PROOF = {
        "SQL_Injection": (
            "SQL error signature in the probe response, absent from the "
            "fair baseline (the same request with an ordinary value), "
            "reproduced on a sequential repeat and absent on "
            "ordinary-value and balanced-quote controls; the proof "
            "probe must itself be an SQL-injection probe",
            "signature.py error-based SQLi branch + verify_sql_error_proof "
            "(family gate + repeat + fair-baseline/benign + balanced-quote "
            "controls, 2026-12-06)",
        ),
        "Cross_Site_Scripting": (
            "payload reflected verbatim in the probe response body, absent "
            "from the baseline body, in an HTML/XML context",
            "signature.py XSS branch — baseline-relative reflection (AUDIT-1)",
        ),
        "XSS": (
            "payload reflected verbatim in the probe response body, absent "
            "from the baseline body, in an HTML/XML context",
            "signature.py XSS branch — baseline-relative reflection (AUDIT-1)",
        ),
        "Command_Injection": (
            "command output marker in the probe response, absent from the "
            "baseline",
            "signature.py Command_Injection branch — baseline-relative "
            "output evidence",
        ),
        "Local_File_Inclusion": (
            "file content marker in the probe response, absent from the "
            "baseline",
            "signature.py LFI branch — baseline-relative evidence",
        ),
        "Open_Redirect": (
            "redirect Location header pointing to the injected host, absent "
            "from the baseline",
            "signature.py Open_Redirect branch — redirect must go to the "
            "injected host (AUDIT-2)",
        ),
        "BOLA_IDOR": (
            "canary verification passed: a follow-up check confirmed the "
            "cross-identity effect",
            "canary verification in main.py (BOLA probe)",
        ),
        "Mass_Assignment": (
            "canary verification passed: a follow-up check confirmed the "
            "privilege escalation",
            "canary verification in main.py (mass-assignment probe)",
        ),
        "XXE": (
            "external entity resolved in the probe response, absent from "
            "the baseline",
            "signature.py XXE branch (AUDIT-4)",
        ),
        "Auth_Weakness": (
            "authentication bypass demonstrated relative to the baseline "
            "(differential)",
            "signature.py Auth_Weakness branch — baseline differential "
            "required (AUDIT-3)",
        ),
        "Sensitive_Data_Exposure": (
            "sensitive data present in the probe response, absent from the "
            "baseline",
            "signature.py passive-exposure branch — unauthenticated "
            "disclosure alone is Suspected, not Confirmed (AUDIT-5)",
        ),
        "Verbose_Error_Exposure": (
            "error traceback present in the probe response, absent from "
            "the baseline",
            "signature.py passive-exposure branch — a property of the "
            "response itself",
        ),
    }

    SEVERITY_RECOMMENDATIONS = {
        "Low": "Baseline telemetry parameters normal. Maintain routine security monitoring and header hardening.",
        "Medium": "Elevated structural anomaly or header misconfiguration detected. Audit API endpoint input parameters.",
        "High": "Significant anomaly or signature match detected. Review input validation and database query parameterization.",
        "Critical": "Critical attack pattern detected across multiple engine layers. Immediately enforce WAF filtering and remediate underlying endpoint code."
    }

    @staticmethod
    def classify_severity(score: float) -> str:
        if score >= 70.0:
            return "CRITICAL"
        elif score >= 40.0:
            return "HIGH"
        elif score >= 15.0:
            return "MEDIUM"
        elif score > 0.0:
            return "LOW"
        else:
            return "NONE"

    @classmethod
    def category_severity(cls, attack_type, fallback_score: float) -> str:
        """Severity as impact (2026-11-29 scoring audit).

        Returns the mapped severity for the attack category. Unknown or
        missing categories fall back to the score-derived severity, so
        unmapped types keep the old behaviour instead of breaking.
        """
        attack_type = str(attack_type or "")
        if attack_type in cls.CATEGORY_SEVERITY:
            return cls.CATEGORY_SEVERITY[attack_type]
        for prefix, severity in cls.CATEGORY_SEVERITY_PREFIXES:
            if attack_type.startswith(prefix):
                return severity
        return cls.classify_severity(fallback_score)

    @staticmethod
    def build_proof_detail(signature_result, telemetry_data,
                           baseline_telemetry, endpoint_url, http_method,
                           payload):
        """Formal proof record for one Confirmed finding (2026-11-29).

        Returns None when there is no verified proof (Suspected /
        Informational findings carry no proof record). Every field is
        built from data that actually exists at the call site; where a
        control did not run for the category, the control field is None
        with the reason — never invented.
        """
        if not bool((signature_result or {}).get("has_proof")):
            return None
        attack_type = str((signature_result or {}).get("attack_type") or "None")
        expected, reason = RiskScorer.EXPECTED_PROOF.get(
            attack_type,
            ("response evidence of the vulnerability class, absent from "
             "the baseline",
             "signature.py %s branch" % attack_type),
        )
        # Capability probes (2026-12-07) carry their own proof standard:
        # the multi-step demonstration the probe actually performed
        # (stored-flow, DOM trace, before/after privilege change, ...).
        # When the signature result names it, the record uses it — the
        # "expected" half of the record must describe the proof that
        # was required, not a different branch's standard.
        if (signature_result or {}).get("proof_expected"):
            expected = str(signature_result["proof_expected"])
        if (signature_result or {}).get("proof_reason"):
            reason = str(signature_result["proof_reason"])
        baseline = None
        if baseline_telemetry:
            baseline = (
                "HTTP %s, %s bytes" % (
                    baseline_telemetry.get("status_code"),
                    baseline_telemetry.get("response_size"),
                )
            )
        probe = telemetry_data or {}
        control = None
        proof_control = (signature_result or {}).get("proof_control")
        if isinstance(proof_control, dict) and proof_control:
            control = proof_control
        elif probe.get("time_proof_repro_delta") is not None:
            control = {
                "type": "time-based re-probe",
                "reproduced_delay_s": probe.get("time_proof_repro_delta"),
                "repro_failed": bool(probe.get("time_proof_repro_failed")),
            }
        elif probe.get("canary_verified") or probe.get("privilege_verified"):
            control = {
                "type": "canary verification",
                "canary_verified": bool(probe.get("canary_verified")),
                "privilege_verified": bool(probe.get("privilege_verified")),
            }
        if control is not None:
            confidence = "Control passed: %s" % (
                control.get("type") or "control check",
            )
        else:
            confidence = (
                "Baseline-relative evidence: the indicator is present in "
                "the probe response and absent from the baseline."
            )
        payload_text = "" if payload is None else str(payload)
        return {
            "baseline": baseline,
            "test": {
                "endpoint": endpoint_url,
                "method": str(http_method or "GET").upper(),
                "payload": payload_text[:500],
            },
            "control": control,
            "expected": expected,
            "actual": str(
                (signature_result or {}).get("proof_of_concept") or ""
            )[:1000],
            "confidence": confidence,
            "reason": reason,
            "probe_status": probe.get("status_code"),
            "probe_size": probe.get("response_size"),
        }

    @staticmethod
    def calculate_hybrid_confidence(sig_matched: bool, ml_is_anomaly: bool, body_is_suspicious: bool):
        layers_triggered = sum([
            1 if sig_matched else 0,
            1 if ml_is_anomaly else 0,
            1 if body_is_suspicious else 0
        ])

        if layers_triggered == 3:
            return 1.0, layers_triggered    # All three agree - high conf
        elif layers_triggered == 2:
            return 0.75, layers_triggered   # Two agree - medium conf
        elif layers_triggered == 1:
            return 0.35, layers_triggered   # Only one - low confidence
        else:
            return 0.0, layers_triggered    # Nothing detected

    def calculate_risk(
        self,
        signature_result: Dict[str, Any],
        ml_result: Dict[str, Any],
        body_result: Dict[str, Any],
        endpoint_url: str = "",
        http_method: str = "GET",
        **kwargs
    ) -> Dict[str, Any]:
        """
        Calculates the combined risk score from all 3 detection layers.

        Composition (2026-12-04 integration):
        - raw = signature points (<= 40)
              + ML_WEIGHT * (ML points <= 25 + supervised points <= 10)
              + BODY_MODEL_WEIGHT * (Layer 3 points <= 15)
              + PROOF_BONUS_POINTS when exploit proof is verified,
          capped at 100.
        - Confidence is 1.0 when proof is verified OR the signature
          layer fired, and 0.0 only when neither fired — AI points
          alone never create a score, but proof alone is sufficient
          for ML points to contribute.
        - An UNPROVEN finding is further capped at UNPROVEN_SCORE_CAP
          (69.99), just below the Critical band: only verified proof
          takes a score to 70 or beyond. A lone confirmed signature
          (40 pts) + proof bonus (30) = 70 even when only one layer
          triggered — proof, not layer count, is the deciding rule.
          At the round-2 weights the AI share can add up to 36 points,
          so a proven finding with full AI agreement reaches the 100
          ceiling, while an unproven finding's raw 76 is cut back to
          69.99 by the cap — the cap is load-bearing, not decorative.
        - finding_status / is_vulnerable are decided by proof alone;
          the AI layers contribute points, never the grade. Per-finding
          severity is the attack category's impact (CATEGORY_SEVERITY),
          not a threshold on this score.
        """
        telemetry = kwargs.get("telemetry_data", {}) or {}
        resp_status = telemetry.get("status_code", kwargs.get("status_code", 200))
        resp_size = telemetry.get("response_size", kwargs.get("response_size", 0))
        resp_time = telemetry.get("response_time", kwargs.get("response_time", 0.0))

        # Section 1: Hard Response Gate (Circuit Breaker)
        # Status 0/None (connection dropped) or our synthetic 408 (probe timed out
        # with no usable response) -> UNREACHABLE / NETWORK_DROPPED, scored 0.
        # Timeouts must never become findings: there is no response to analyze.
        if resp_status in [0, None, 408]:
            timestamp = datetime.utcnow().isoformat() + "Z"
            proof = ("Probe request timed out with no usable response (HTTP 408); "
                     "target unreachable or network stalled") if resp_status == 408 else \
                    "HTTP request failed or network connection dropped (Status 0/None)"
            return {
                "endpoint": endpoint_url,
                "method": http_method.upper(),
                "timestamp": timestamp,
                "is_vulnerable": False,
                "total_score": 0.0,
                "risk_score": 0.0,
                "severity": "NONE",
                "finding_status": "UNREACHABLE / NETWORK_DROPPED",
                "confidence_level": 0,
                "confidence": None,
                "proof_detail": None,
                "layers_triggered": 0,
                "confidence_multiplier": 0.0,
                "proof_of_concept": proof,
                "telemetry_status": {
                    "status_code": resp_status,
                    "response_size": resp_size,
                    "response_time": resp_time
                },
                "points_breakdown": {
                    "signature_points": 0.0,
                    "ml_points": 0.0,
                    "lstm_points": 0.0,
                    "supervised_points": 0.0,
                    "raw_total_points": 0.0
                },
                "signature_result": signature_result,
                "ml_result": ml_result,
                "dl_result": body_result,
                "recommendation": self.SEVERITY_RECOMMENDATIONS["Low"]
            }

        # Status 403, 404, 405, 429, 502, 503, 504 -> BLOCKED_OR_NOT_FOUND
        # (A 202 Accepted with an empty body is a legitimate async response,
        # not a block — it flows through normal analysis.)
        if resp_status in [403, 404, 405, 429, 502, 503, 504]:
            timestamp = datetime.utcnow().isoformat() + "Z"
            status_desc = "Resource Not Found" if resp_status == 404 else "WAF / Edge Block"
            return {
                "endpoint": endpoint_url,
                "method": http_method.upper(),
                "timestamp": timestamp,
                "is_vulnerable": False,
                "total_score": 0.0,
                "risk_score": 0.0,
                "severity": "NONE",
                "finding_status": "BLOCKED_OR_NOT_FOUND",
                "confidence_level": 0,
                "confidence": None,
                "proof_detail": None,
                "layers_triggered": 0,
                "confidence_multiplier": 0.0,
                "proof_of_concept": f"HTTP {resp_status} {status_desc} - Request dropped or endpoint non-existent",
                "telemetry_status": {
                    "status_code": resp_status,
                    "response_size": resp_size,
                    "response_time": resp_time
                },
                "points_breakdown": {
                    "signature_points": 0.0,
                    "ml_points": 0.0,
                    "lstm_points": 0.0,
                    "supervised_points": 0.0,
                    "raw_total_points": 0.0
                },
                "signature_result": signature_result,
                "ml_result": ml_result,
                "dl_result": body_result,
                "recommendation": self.SEVERITY_RECOMMENDATIONS["Low"]
            }

        # Section 4: Layer Point Calculations
        ml_points = min(float(ml_result.get("points", 0.0)), self.MAX_ML_POINTS)
        body_points = min(float(body_result.get("lstm_points", 0.0)), self.MAX_BODY_MODEL_POINTS)
        supervised_points = min(float(ml_result.get("supervised_points", 0.0)), self.MAX_SUPERVISED_POINTS)

        # Triggered Layer Conditions. A signature match is a detection signal;
        # proof is a stricter condition that is required before declaring a
        # vulnerability. Keeping these concepts separate prevents suspected
        # payload matches from being reported as confirmed findings.
        signature_triggered = bool(signature_result.get("matched", False) or signature_result.get("is_vulnerable", False))
        # has_proof must come from the proof verifiers alone. (Previously a
        # caller-supplied is_vulnerable=True also counted as proof, which let
        # unproven input bypass the proof requirement.)
        has_proof = bool(signature_result.get("has_proof", False))
        sig_points_raw = float(signature_result.get("points", 0.0))
        sig_points = min(sig_points_raw, self.MAX_SIG_POINTS) if signature_triggered else 0.0

        ml_is_anomaly = bool(ml_result.get("is_anomaly", False) or ml_points >= 10.0)
        # body_is_suspicious: the Response Body Model (Layer 3, ML). It is
        # trained on real target response bodies (exploit-effect vs
        # normal), so a high probability IS target evidence — unlike the
        # retired payload-text LSTM, which only described our own input
        # and was excluded for that reason. The 0.8 bar is conservative:
        # on the training corpus the shipped model scores benign bodies
        # <= 0.37 and exploit-effect bodies >= 0.88 (measured 2026-12-04;
        # the PyTorch LSTM it replaced measured <= 0.47 / >= 0.88).
        body_is_suspicious = bool(
            body_result.get("is_anomaly", False)
            or float(body_result.get("lstm_probability", 0.0)) >= 0.8
        )

        # Deterministic proof is stronger evidence than statistical consensus.
        # Keep hybrid confidence for anomaly-only findings, but never discount
        # a confirmed response proof because fewer anomaly layers agreed.
        layers_triggered = sum([
            1 if signature_triggered else 0,
            1 if ml_is_anomaly else 0,
            1 if body_is_suspicious else 0
        ])
        # ML agreement (Layers 2–3) must not discount the signature score either.
        # The old hybrid multiplier shrank a signature-only finding to
        # 0.35x, which is part of why the shipped total underperformed
        # raw signature points in the 2026-11-27 ablation. The
        # multiplier is 1.0 when proof or signature fired;
        # layers_triggered is still counted (all three layers) for display.
        if has_proof:
            confidence, layers_triggered = 1.0, max(layers_triggered, 1)
        else:
            confidence = 1.0 if signature_triggered else 0.0

        # Calculate combined total score with confidence weighting.
        # The ML layers' points enter at their measured weights (see
        # ML_WEIGHT/BODY_MODEL_WEIGHT above): the aggregate is the signature
        # score + bounded AI corroboration (+ proof bonus). All
        # components are recorded in points_breakdown.
        raw_total = (
            sig_points
            + self.ML_WEIGHT * (ml_points + supervised_points)
            + self.BODY_MODEL_WEIGHT * body_points
        )
        if has_proof:
            # Verified exploit proof is the strongest possible signal. A lone
            # confirmed signature (40 pts) could otherwise never reach CRITICAL
            # (70+), contradicting the rule that CRITICAL is reserved for
            # findings with verified proof. The bonus is added before the
            # confidence multiplier so proof is never discounted.
            raw_total += self.PROOF_BONUS_POINTS
        final_risk_score = round(max(0.0, min(self.MAX_TOTAL_POINTS, raw_total * confidence)), 2)
        if not has_proof:
            # Integration rule (2026-12-04): AI corroboration may raise
            # an unproven finding, but never into the Critical band —
            # crossing 70 is reserved for verified proof.
            final_risk_score = min(final_risk_score, self.UNPROVEN_SCORE_CAP)
        # Scoring audit (2026-11-29): severity is the category's IMPACT,
        # not the proof-based score. A Confirmed open redirect is Medium
        # severity with Confirmed confidence; a Suspected SQLi is Critical
        # severity with Suspected confidence. The old rule that capped
        # Suspected findings at HIGH is REMOVED — it conflated the two
        # fields this audit separates. (Session-level overall severity
        # keeps its own score-derived rule with the no-Confirmed cap, in
        # dashboard/results_grouping.py; only per-finding severity changes
        # here.)
        severity = self.category_severity(
            signature_result.get("attack_type"), final_risk_score
        )
        if not signature_triggered and final_risk_score == 0.0:
            # No signal at all (no signature match, zero score): there is
            # no finding, so there is no severity either. Without this
            # guard a matched-nothing probe on an SQLi endpoint would read
            # "Critical" with a 0.0 score.
            severity = "NONE"

        # A high anomaly score is useful for triage, but it is not exploit
        # proof. Only a verified response indicator is a vulnerability.
        is_vulnerable = has_proof
        # No observable effect, no proof, no finding: if the probe's response
        # is byte-identical to the baseline (and error-free), a syntax-only
        # "Suspected" is noise. Downgrade it to Informational instead of
        # reporting a vulnerability that had zero measurable impact.
        payload_had_effect = kwargs.get("payload_had_effect", True)
        if not payload_had_effect and not has_proof:
            final_risk_score = 0.0
            severity = "NONE"
        if has_proof:
            finding_status = "Confirmed"
        elif final_risk_score > 0.0:
            finding_status = "Suspected"
        else:
            finding_status = "Informational"
        # D3: a passive observation the signature layer deliberately labeled
        # "Informational" (e.g. missing security headers — a hygiene note, not
        # an attack signal) must stay Informational when there is no verified
        # proof. The ML layers' points contribute a bounded share to the numeric
        # score, but the status — which is what vulnerability counts are
        # driven by — must not be promoted to "Suspected" by statistical
        # signal alone.
        sig_status = str(signature_result.get("finding_status") or "").lower()
        if signature_triggered and not has_proof and sig_status == "informational":
            finding_status = "Informational"

        # Scoring audit (2026-11-29): the formal proof record is built
        # only for Confirmed findings, from data that exists at this call
        # (baseline + probe telemetry, payload, signature result). The
        # caller passes baseline_telemetry and payload as kwargs; both are
        # optional — a missing baseline records baseline=None honestly.
        proof_detail = self.build_proof_detail(
            signature_result,
            telemetry,
            kwargs.get("baseline_telemetry"),
            endpoint_url,
            http_method,
            kwargs.get("payload"),
        )

        rec_key = severity.capitalize() if severity in ["LOW", "MEDIUM", "HIGH", "CRITICAL"] else "Low"
        recommendation = self.SEVERITY_RECOMMENDATIONS.get(rec_key, self.SEVERITY_RECOMMENDATIONS["Low"])
        timestamp = datetime.utcnow().isoformat() + "Z"

        proof_poc = ""
        if has_proof:
            proof_poc = signature_result.get("proof_of_concept", "") or "Vulnerability signature verified with active response indicators"
        elif signature_triggered:
            proof_poc = signature_result.get("proof_of_concept", "") or signature_result.get("pattern_matched", "Signature matched without proof")
        elif final_risk_score > 0.0:
            proof_poc = f"Signature score ({final_risk_score}/100); exploit proof not established"
            if layers_triggered > 1:
                proof_poc += f" (Layer 2/3 ML corroboration also fired: {layers_triggered}/3 layers)"
        else:
            proof_poc = "No vulnerability or anomaly criteria met"

        result_summary = {
            "endpoint": endpoint_url,
            "method": http_method.upper(),
            "timestamp": timestamp,
            "is_vulnerable": is_vulnerable,
            "total_score": final_risk_score,
            "risk_score": final_risk_score,
            "severity": severity,
            # confidence_level is a deprecated alias for layers_triggered
            # (it never was a confidence — it counted triggered layers).
            # Kept so the dataset logger and old callers keep working.
            "confidence_level": layers_triggered,
            "layers_triggered": layers_triggered,
            "confidence_multiplier": confidence,
            # Scoring audit (2026-11-29): confidence is the proof status
            # (Confirmed / Suspected / Informational) — the same value as
            # finding_status, made explicit. finding_status IS the
            # confidence field; no second column is stored for it.
            "confidence": finding_status,
            "finding_status": finding_status,
            "proof_of_concept": proof_poc,
            "proof_detail": proof_detail,
            "telemetry_status": {
                "status_code": resp_status,
                "response_size": resp_size,
                "response_time": resp_time
            },
            "points_breakdown": {
                "signature_points": sig_points,
                "ml_points": ml_points,
                "lstm_points": body_points,
                "supervised_points": supervised_points,
                "ml_weight": self.ML_WEIGHT,
                "body_model_weight": self.BODY_MODEL_WEIGHT,
                "raw_total_points": raw_total,
                "confidence_multiplier": confidence
            },
            "signature_result": signature_result,
            "ml_result": ml_result,
            "dl_result": body_result,
            "recommendation": recommendation
        }

        logger.info(f"Risk Evaluation [{http_method}] {endpoint_url} -> Score: {final_risk_score}/100 ({severity}) [Proof: {is_vulnerable}]")
        return result_summary


if __name__ == "__main__":
    scorer = RiskScorer()

    mock_sig = {"matched": True, "attack_type": "SQL_Injection", "points": 90, "pattern_matched": "1=1"}
    mock_ml = {"is_anomaly": True, "anomaly_score": 0.65, "points": 26.0}
    mock_body = {"lstm_probability": 0.85, "lstm_points": 25.5}

    res = scorer.calculate_risk(mock_sig, mock_ml, mock_body, "http://localhost:5000/api/users", "GET")
    print("\n[+] Risk Scorer Output:")
    for k, v in res.items():
        print(f"  {k}: {v}")
