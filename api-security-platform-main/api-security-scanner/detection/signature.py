import base64
import difflib
import json
import os
import re
import sys
from typing import Dict, Any, List, Optional
from pathlib import Path
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.logging_config import logger
from config.settings import PAYLOADS_DIR

# --- Time-based proof margin (tightened 2026-10-15) ---------------------------
# A single slow response is not proof that a delay payload executed: target
# slowness under scan load fabricated Confirmed findings live (CMDi @100 on
# /about.php with only 3.64s against a SLEEP-style 5s payload; SQLi @100 on
# /logout.php with a one-off 8.68s spike — neither page has a sink).
# Confirming a time-based proof now requires BOTH:
#   1. proportionality: the observed delay must reach the payload's own
#      injected delay (minus tolerance), not merely clear a 3.0s floor;
#   2. reproduction: an identical re-probe must show the delay again
#      (telemetry key "time_proof_repro_delta", attached by the pipeline).
# Direct analyze() callers without a re-probe keep the old single-measurement
# contract (proportionality only); the live pipeline always re-probes.
TIME_PROOF_FLOOR_SECONDS = 3.0
TIME_PROOF_TOLERANCE_SECONDS = 1.0


def extract_delay_seconds(payload: str) -> Optional[float]:
    """Parse the explicit delay (seconds) a time-based payload asks for.

    Handles SLEEP(n), pg_sleep(n), DBMS_LOCK.SLEEP(n), shell `sleep n`,
    and WAITFOR DELAY 'h:m:s'. Returns None for delay syntax whose real
    duration is unknowable up front (e.g. BENCHMARK iterations), which then
    falls back to the plain 3.0s floor plus the reproduction requirement.
    """
    if not payload:
        return None
    m = re.search(r"(?i)\b(?:pg_sleep|dbms_lock\.sleep|sleep)\s*\(\s*(\d+(?:\.\d+)?)\s*\)", payload)
    if m:
        return float(m.group(1))
    m = re.search(r"(?i)\bsleep(?!\s*\()\s+(\d+(?:\.\d+)?)s?\b", payload)
    if m:
        return float(m.group(1))
    m = re.search(r"(?i)waitfor\s+delay\s+'(\d+):(\d+):(\d+(?:\.\d+)?)'", payload)
    if m:
        return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
    return None


class SignatureDetector:
    """
    Layer 1 — Signature & Response Verification Detection Engine
    Analyzes HTTP telemetry for known attack patterns, enforces response verification gates
    (reflection checks, SQL error traces, WAF status code filtering), security header misconfigurations,
    and sensitive field leaks.
    """

    REGEX_RULES = {
        "SQL_Injection": [
            r"(?i)(\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|UNION|HAVING)\b)",
            r"(?i)('|\"|;|\bOR\b|\bAND\b)\s*1\s*=\s*1",
            r"(?i)(?:'|\")\s*(?:OR|AND)\s*(?:'|\")?\s*\d+\s*(?:'|\")?\s*=\s*(?:'|\")?\s*\d+",
            r"(?i)--\s*$",
            r"(?i)\bSLEEP\s*\(\s*\d+\s*\)",
            r"(?i)\bBENCHMARK\s*\("
        ],
        "XSS": [
            r"(?i)<script[^>]*>.*?</script>",
            r"(?i)javascript\s*:",
            r"(?i)onerror\s*=",
            r"(?i)onload\s*=",
            r"(?i)<iframe[^>]*>"
        ],
        "Command_Injection": [
            r";\s*(cat|ls|whoami|id|pwd|uname|netstat)\b",
            r"\|\s*(cat|ls|whoami|id|pwd|uname)\b",
            r"`.*`",
            r"\$\(.*\)"
        ],
        "Local_File_Inclusion": [
            r"(?i)(?:\.\./){2,}[^\s]+",
            r"(?i)(?:php|file|data)://"
        ],
        "XXE": [
            r"(?is)<!DOCTYPE[^>]+(?:<!ENTITY|SYSTEM)",
            r"(?i)file:///[A-Za-z0-9_./-]+"
        ],
        "GraphQL_Introspection": [
            r"(?i)__schema",
            r"(?i)__typename"
        ],
        "Open_Redirect": [
            r"(?i)(?:https?://|//)[^\s]+"
        ],
        "BOLA_IDOR": [
            r"/users?/\d+",
            r"/accounts?/\d+",
            r"id=\d+"
        ],
        "Auth_Weakness": [
            r"(?i)bearer\s+null",
            r"(?i)bearer\s+undefined",
            r"(?i)alg\s*:\s*\"?none\"?"
        ],
        "Mass_Assignment": [
            r"(?i)\"admin\"\s*:\s*true"
        ]
    }

    # Concrete database error strings, by family (accuracy round,
    # 2026-12-06). The old list carried two catch-alls —
    # "(?i)SyntaxError.*SQL" and "(?i)PostgreSQL.*ERROR" — that matched
    # any page containing the word SyntaxError with SQL anywhere after
    # it. On duck-store's /products/filter/by-color that pattern
    # "Confirmed" SQL injection at 100.0 for XSS, command-injection and
    # LFI probes alike: the response held a real Postgres error, but one
    # manufactured by the scanner's own blanked sibling parameter, and
    # the loose pattern could not tell a database error from prose.
    # Every pattern below is a phrase or class name a real database or
    # driver actually emits — no cross-word catch-alls. All are still
    # baseline-gated (AUDIT-1): they only count when NEW in the probe
    # response, so a page that always shows such text is not proof.
    # Scoping note: the SQLAlchemy class is enumerated, NOT \w+ —
    # IntegrityError (a constraint violation, e.g. a duplicate seed
    # from the scan's own concurrent requests to a /createdb endpoint)
    # is a state error, not injection evidence, and must not Confirm.
    SQL_ERROR_PATTERNS = [
        # MySQL / MariaDB: the server's own error wording and the
        # driver exception names.
        r"(?i)you have an error in your sql syntax",
        r"(?i)MySQL server version",
        r"(?i)MariaDB server version",
        r"(?i)mysql_fetch_(array|assoc|object|row)\b",
        r"(?i)Warning: mysql",
        r"(?i)MySqlException",
        r"(?i)MySQLSyntaxErrorException",
        r"(?i)com\.mysql\.jdbc\.exceptions",
        # PostgreSQL: the server's syntax-error phrases and the
        # psycopg2 / asyncpg / Npgsql / JDBC exception names.
        r"(?i)syntax error at or near",
        r"(?i)syntax error at end of input",
        r"(?i)unterminated quoted string at or near",
        r"(?i)PostgresSyntaxError",
        r"(?i)PG::SyntaxError",
        r"(?i)PG::Undefined(Table|Column|Function)",
        r"(?i)psycopg2\.\w*Error",
        r"(?i)psycopg2\.errors\.SyntaxError",
        r"(?i)asyncpg\.exceptions\.Postgres\w+Error",
        r"(?i)org\.postgresql\.util\.PSQLException",
        r"(?i)Npgsql\.PostgresException",
        # SQLite: server phrases and driver class names.
        r"(?i)SQLite3::SQLException",
        r"(?i)sqlite3\.(Operational|Programming)Error",
        r"(?i)unrecognized token",
        r"(?i)near \".*\": syntax error",
        r"(?i)System\.Data\.SQLite\.SQLiteException",
        r"(?i)SQLITE_ERROR",
        # MSSQL: server wording and SqlClient class names.
        r"(?i)Microsoft OLE DB Provider for SQL Server",
        r"(?i)unclosed quotation mark after the character string",
        r"(?i)Incorrect syntax near",
        r"(?i)System\.Data\.SqlClient\.SqlException",
        r"(?i)ODBC SQL Server Driver",
        # Oracle: the ORA-nnnnn code family and its stock phrases.
        r"(?i)ORA-\d{5}",
        r"(?i)quoted string not properly terminated",
        # Driver-level class names across ecosystems (Manus,
        # 2026-11-27): real Python tracebacks say
        # "sqlalchemy.exc.OperationalError", which the pre-2026-11 list
        # missed entirely — a real SQL error in the response was
        # invisible to the detector.
        r"(?i)SQLAlchemyError",
        r"(?i)sqlalchemy\.exc\.(Operational|Programming|Data|Database|Interface)Error",
        r"(?i)pymysql\.err\.\w+Error",
        r"(?i)java\.sql\.SQLException",
        r"(?i)SQLSTATE\[",
        r"(?i)PDOException",
    ]

    CMD_OUTPUT_PATTERNS = [
        r"root:x:0:0:",
        r"uid=\d+\(.*\)\s+gid=\d+",
        r"Windows\s+IP\s+Configuration"
    ]

    # Parameter names that carry a file path. File-content evidence
    # (e.g. /etc/passwd text) returned for a payload bound into one of
    # these is file-read (LFI) evidence, not command execution.
    FILE_PARAMETER_NAMES = frozenset({
        "file", "filename", "filepath", "path", "page", "include",
        "template", "doc", "document", "view", "dir", "folder",
    })

    LFI_OUTPUT_PATTERNS = [
        r"root:x:0:0:",
        r"daemon:x:\d+:",
        r"nobody:x:\d+:",
        r"\[boot loader\]"
    ]

    # AUDIT-4: the words 'localhost'/'hostname' are NOT file-content proof.
    # They appear in ordinary XML (a <host> element, a config dump). XXE
    # proof needs real file content (the LFI patterns above) or a unique
    # canary value — anything weaker confirms XML that was never exploited.
    XXE_OUTPUT_PATTERNS = LFI_OUTPUT_PATTERNS

    REQUIRED_SECURITY_HEADERS = [
        "Content-Security-Policy",
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Strict-Transport-Security"
    ]

    VERBOSE_ERROR_PATTERNS = [
        r"Traceback \(most recent call last\):",
        r"SyntaxError:",
        r"SQLAlchemyError",
        r"Fatal error:",
        r"Uncaught Exception",
        r"ZeroDivisionError",
        r"NullPointerException"
    ]

    SENSITIVE_DATA_PATTERNS = [
        r"(?i)[\"']?password[\"']?\s*[:=]\s*[\"'][^\"']+[\"']",
        r"(?i)[\"']?secret_key[\"']?\s*[:=]\s*[\"'][^\"']+[\"']",
        r"(?i)[\"']?access_token[\"']?\s*[:=]\s*[\"'][^\"']+[\"']",
        r"(?i)[\"']?api_key[\"']?\s*[:=]\s*[\"'][^\"']+[\"']",
        # PII (merge-pass audit): the credential-only list missed personal
        # data entirely — an unauthenticated profile response carrying a
        # government ID matched nothing and produced no finding at all
        # (lab target LAB-03). Patterns stay high-precision: an SSN-shaped
        # value, or an ssn field with a value.
        r"(?i)[\"']?ssn[\"']?\s*[:=]\s*[\"'][^\"']+[\"']",
        r"\b\d{3}-\d{2}-\d{4}\b"
    ]

    def __init__(self, payloads_dir: Optional[str] = None):
        self.payloads_dir = Path(payloads_dir) if payloads_dir else Path(PAYLOADS_DIR)
        self.custom_patterns: Dict[str, List[str]] = self._load_payload_patterns()

    def _load_payload_patterns(self) -> Dict[str, List[str]]:
        patterns = {}
        if not self.payloads_dir.exists():
            return patterns

        for file_name in ["sqli.txt", "xss.txt", "cmd_injection.txt", "bola.txt", "auth.txt"]:
            file_path = self.payloads_dir / file_name
            category = file_name.replace(".txt", "")
            patterns[category] = []
            if file_path.exists():
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line_clean = line.strip()
                        if line_clean and not line_clean.startswith("#"):
                            patterns[category].append(line_clean)
        return patterns

    @staticmethod
    def _evidence_is_new(pattern: str, response_body: str, baseline_body: str) -> bool:
        """True when `pattern` matches the probe response but NOT the baseline.

        AUDIT-1: a signature already present in the baseline (a docs page
        showing an SQL error example, a page that always prints /etc/passwd
        content) is not evidence the probe caused it. With no baseline any
        match counts, so direct analyze() callers keep the old behaviour.
        """
        if not re.search(pattern, response_body or ""):
            return False
        return not re.search(pattern, baseline_body or "")

    @staticmethod
    def _baseline_is_param_validation_error(baseline_telemetry, bound_parameter) -> bool:
        """True when the baseline response is a parameter-validation
        error NAMING the probed parameter (accuracy rule, 2026-12-06).

        A request that omits a required parameter is answered with a
        framework validation error (FastAPI 422 "Field required",
        DRF "This field is required.", ...). That body is not the
        endpoint's ordinary response, so it can never serve as the
        comparison a proof is measured against: almost any probe
        response looks "different" next to a 91-byte validation error.
        That is exactly how duck-store's by-color endpoint acquired a
        false SQLi Confirmed — the baseline was the parameter-less
        request, not the same request with an ordinary color value.
        """
        if not baseline_telemetry or not bound_parameter:
            return False
        if baseline_telemetry.get("status_code") not in (400, 422):
            return False
        body = baseline_telemetry.get("response_body") or ""
        if bound_parameter not in body:
            return False
        low = body.lower()
        return any(token in low for token in (
            "required", "missing", "may not be blank", "field required"))

    @staticmethod
    def _proof_baseline_ok(baseline_telemetry) -> bool:
        """False when the pipeline marked the baseline unusable for
        proof (no fair, ordinary-value baseline could be obtained).
        Baseline-relative ERROR evidence cannot Confirm against such a
        baseline; content evidence (reflected payload, file contents,
        command output) is unaffected — it is proof by its presence,
        not by the comparison."""
        return not (baseline_telemetry or {}).get("proof_baseline_invalid")

    @staticmethod
    def _jwt_alg_is_none(auth_header: str) -> bool:
        """True when the Authorization header carries a JWT whose header
        segment decodes to alg=none (an unsigned token).

        The wire form is base64url, so the payload-syntax rules can never
        see the literal alg value — decode the header segment and read
        the claim directly. Used both to categorise the forged-token
        probe as Auth_Weakness and as proof context in its branch.
        """
        try:
            value = str(auth_header or "")
            if not value.lower().startswith("bearer "):
                return False
            parts = value.split(" ", 1)[1].strip().split(".")
            if len(parts) < 2 or not parts[0]:
                return False
            segment = parts[0] + "=" * (-len(parts[0]) % 4)
            header = json.loads(base64.urlsafe_b64decode(segment.encode()))
            return str(header.get("alg", "")).lower() == "none"
        except Exception:
            return False

    @staticmethod
    def _body_difference_ratio(baseline_body: str, response_body: str) -> float:
        baseline = (baseline_body or "").strip()
        current = (response_body or "").strip()
        if not baseline and not current:
            return 0.0
        if not baseline or not current:
            return 1.0

        # Mask dynamic runtime noise (timestamps, UUIDs) to prevent false differential drift
        time_uuid_pattern = r'\b(?:\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b'
        norm_baseline = re.sub(time_uuid_pattern, "NORM_VAR", baseline)
        norm_current = re.sub(time_uuid_pattern, "NORM_VAR", current)

        # Use accurate ratio() on contiguous character sequences rather than quick_ratio() approximation
        similarity = difflib.SequenceMatcher(None, norm_baseline, norm_current).ratio()
        difference_ratio = round(1.0 - similarity, 4)
        return float(difference_ratio)

    def _time_proof_gate(self, category: str, time_delta: float, payload: str,
                         repro_delta: Optional[float], repro_failed: bool) -> Dict[str, Any]:
        """Tightened time-based proof gate (2026-10-15).

        Returns one of:
          {"verdict": "confirmed", "proof": <poc text>}
          {"verdict": "rejected",  "reason": <why the delay is not proof>}
          {"verdict": "absent"}   -- no delay syntax / too fast to even attempt

        "confirmed" requires the delay syntax for the category, the observed
        delay to reach the payload's own injected delay (minus tolerance,
        never below the 3.0s floor), and — when the pipeline supplies one —
        the same delay on the reproduction re-probe. A re-probe that failed
        or timed out is never proof, so it downgrades outright.
        """
        delay_syntax = (
            r"(?i)\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\("
            if category == "SQL_Injection" else r"(?i)\bsleep\b"
        )
        if not (time_delta > TIME_PROOF_FLOOR_SECONDS
                and re.search(delay_syntax, payload or "")):
            return {"verdict": "absent"}
        injected = extract_delay_seconds(payload or "")
        required = max(TIME_PROOF_FLOOR_SECONDS,
                       (injected - TIME_PROOF_TOLERANCE_SECONDS)
                       if injected is not None else TIME_PROOF_FLOOR_SECONDS)
        if time_delta < required:
            if injected is not None:
                reason = (f"observed delay {time_delta:.2f}s below the required "
                          f"{required:.2f}s for the injected {injected:g}s delay — "
                          f"the sleep did not execute; likely target slowness")
            else:
                reason = (f"observed delay {time_delta:.2f}s below the required "
                          f"{required:.2f}s")
            return {"verdict": "rejected", "reason": reason}
        if repro_failed:
            return {"verdict": "rejected",
                    "reason": "delay did not reproduce: the verification re-probe "
                              "failed or timed out, so no proof exists"}
        if repro_delta is not None and repro_delta < required:
            return {"verdict": "rejected",
                    "reason": (f"delay did not reproduce on re-probe "
                               f"({repro_delta:.2f}s < required {required:.2f}s) — "
                               f"likely one-off target slowness under load")}
        attack_label = category.replace("_", " ")
        proof = (f"Time-based {attack_label}: explicit delay payload reproduced — "
                 f"delay {time_delta:.2f}s"
                 + (f", re-probe {repro_delta:.2f}s" if repro_delta is not None else "")
                 + f" >= required {required:.2f}s")
        return {"verdict": "confirmed", "proof": proof}


    @staticmethod
    def _is_placeholder_sensitive_value(field: str, value: str) -> bool:
        """True for masked/example/placeholder credential or SSN values.

        Sensitive-data confirmation requires a value that could plausibly
        be a real exposed credential/SSN. Placeholder-only matches are
        retained as Suspected leads rather than proof.
        """
        raw = str(value or "").strip().strip("\"'")
        low = raw.lower().strip()
        compact = re.sub(r"[^a-z0-9]", "", low)
        if not compact or compact in {
            "null", "none", "nil", "undefined", "true", "false", "na",
            "notset", "notavailable", "redacted", "masked", "hidden",
        }:
            return True
        # Masked values: ****, xxxx, ••••, ----, etc.
        if re.fullmatch(r"[\*xX•·._\-#]+", raw):
            return True
        # Repeated character or short repeated pattern: 000000, abcabc.
        if len(set(compact)) == 1:
            return True
        if len(compact) >= 4 and any(
            len(compact) % n == 0 and compact == compact[:n] * (len(compact) // n)
            for n in range(1, min(5, len(compact) // 2 + 1))
        ):
            return True
        # Whole-value known placeholders only. A genuine secret that
        # merely starts with/contain a placeholder word (for example
        # test-9fK2xQ7mZ4pL8s) is not rejected.
        known_placeholders = {
            "example", "placeholder", "changeme", "change-me", "change_me",
            "change-me-now", "yourpassword", "yoursecret", "yourtoken",
            "yourapikey", "your-password", "your-secret", "your-token",
            "your-api-key", "insertpassword", "insert-password",
            "replaceme", "replace-me", "example-api-key", "example-token",
            "example-secret", "test-token", "test-token-123", "test-api-key",
            "test-secret", "demo-secret", "demo-secret-value", "demo-token",
            "sample-token", "sample-secret", "dummy-token", "dummy-secret",
            "fake-token", "fake-secret", "lorem-ipsum",
        }
        if low in known_placeholders or compact in {
            re.sub(r"[^a-z0-9]", "", value) for value in known_placeholders
        }:
            return True
        # Common placeholder/weak-example credentials, with optional
        # trailing digits/symbols (password123, admin123, secret1234 is
        # deliberately not listed: it may be a real weak credential).
        if re.fullmatch(
            r"(?:password|passwd|passw0rd|letmein|admin|administrator|"
            r"apikey|api-key|access-token|default|guest|user)"
            r"[\d!@#$%^&*._-]*",
            low,
        ):
            return True
        if field == "ssn":
            return not SignatureDetector._is_valid_ssn(raw)
        return False

    @staticmethod
    def _is_valid_ssn(value: str) -> bool:
        m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", str(value or "").strip())
        if not m:
            return False
        area, group, serial = (int(part) for part in m.groups())
        if value.strip() in {"123-45-6789", "078-05-1120"}:
            return False
        return 1 <= area <= 665 and area != 666 and 1 <= group <= 99 and 1 <= serial <= 9999

    @classmethod
    def _sensitive_data_match(cls, body: str):
        """Return (pattern, genuine) for credential/SSN matches in body."""
        field_patterns = [
            ("password", r"(?i)[\"']?password[\"']?\s*[:=]\s*[\"']([^\"']+)[\"']"),
            ("secret_key", r"(?i)[\"']?secret_key[\"']?\s*[:=]\s*[\"']([^\"']+)[\"']"),
            ("access_token", r"(?i)[\"']?access_token[\"']?\s*[:=]\s*[\"']([^\"']+)[\"']"),
            ("api_key", r"(?i)[\"']?api_key[\"']?\s*[:=]\s*[\"']([^\"']+)[\"']"),
            ("ssn", r"(?i)[\"']?ssn[\"']?\s*[:=]\s*[\"']([^\"']+)[\"']"),
        ]
        placeholder_pattern = None
        for field, pattern in field_patterns:
            for match in re.finditer(pattern, body or ""):
                if not cls._is_placeholder_sensitive_value(field, match.group(1)):
                    return pattern, True
                placeholder_pattern = placeholder_pattern or pattern
        for match in re.finditer(r"\b\d{3}-\d{2}-\d{4}\b", body or ""):
            if cls._is_valid_ssn(match.group(0)):
                return r"\b\d{3}-\d{2}-\d{4}\b", True
            placeholder_pattern = placeholder_pattern or r"\b\d{3}-\d{2}-\d{4}\b"
        return placeholder_pattern, False

    def analyze(self, telemetry_data: Dict[str, Any], baseline_telemetry: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Analyzes HTTP telemetry for known attack patterns and enforces strict Proof Verifiers.
        Enforces Hard Circuit-Breaker Gates (status 0, None, 403, 404, 429, 502, 503, 504).
        Returns telemetry proof status, proof description, points, and vulnerability classification.
        """
        url = telemetry_data.get("url", "")
        payload = telemetry_data.get("payload", "") or ""
        resp_status = telemetry_data.get("status_code", 200)
        resp_size = telemetry_data.get("response_size", 0)
        resp_time = telemetry_data.get("response_time", 0.0)
        resp_headers = telemetry_data.get("response_headers", {}) or {}
        resp_body = telemetry_data.get("response_body", "") or ""
        baseline_body = (baseline_telemetry or {}).get("response_body", "") or ""
        retry_after = next((str(value) for key, value in resp_headers.items() if str(key).lower() == "retry-after"), "")

        target_string = f"{url} {payload}"
        content_type = str(resp_headers.get("content-type", "") or resp_headers.get("Content-Type", "")).lower()

        # Hard Response Gate 1: Network / Unreachable / Timeout.
        # Status 0/None means the connection dropped; our synthetic 408 means the
        # probe timed out with no usable response. Either way there is no response
        # to analyze, so payload-syntax matching below must not fire.
        # If the baseline was healthy and only the active probe failed,
        # preserve that differential as a suspected request-impact signal.
        if resp_status in [0, None, 408]:
            baseline_status = (baseline_telemetry or {}).get("status_code")
            # A timed-out baseline (408) is not a usable reference: no response
            # was ever received, so no differential can be claimed from it.
            baseline_reachable = (baseline_status is not None
                                  and 200 <= int(baseline_status) < 500
                                  and baseline_status not in (404, 408))
            timed_out = (resp_status == 408)
            if baseline_reachable and payload:
                return {
                    "matched": True,
                    "has_proof": False,
                    "is_vulnerable": False,
                    "attack_type": "Application_Request_Timeout" if timed_out else "Application_Connection_Reset",
                    "pattern_matched": "Active payload caused request timeout" if timed_out else "Active payload caused target connection reset",
                    "finding_status": "Suspected",
                    "confidence": "Low",
                    "points": 10,
                    "proof_of_concept": "Target timed out during an active probe after a healthy baseline; exploit proof not established" if timed_out else "Target disconnected during an active probe after a healthy baseline; exploit proof not established",
                    "missing_headers": []
                }
            return {
                "matched": False,
                "has_proof": False,
                "is_vulnerable": False,
                "attack_type": "Network_Error",
                "pattern_matched": "HTTP 408 / Probe request timed out" if timed_out else "HTTP Status 0 / Network Dropped",
                "finding_status": "UNREACHABLE / NETWORK_DROPPED",
                "confidence": "None",
                "points": 0,
                "proof_of_concept": "Probe request timed out with no usable response (HTTP 408); target unreachable or network stalled" if timed_out else "HTTP request failed or network connection dropped (Status 0/None)",
                "missing_headers": []
            }

        if telemetry_data.get("frontend_shell_response"):
            return {
                "matched": False,
                "has_proof": False,
                "is_vulnerable": False,
                "attack_type": "None",
                "pattern_matched": "Frontend SPA shell returned for API-path probe",
                "finding_status": "Informational",
                "confidence": "High",
                "points": 0,
                "proof_of_concept": "Payload was not processed by an API; target returned the frontend shell",
                "missing_headers": []
            }

        # Rate-limit observation is useful telemetry but is not a vulnerability proof.
        if retry_after:
            return {
                "matched": True,
                "has_proof": False,
                "is_vulnerable": False,
                "attack_type": "Rate_Limit_Observation",
                "pattern_matched": "HTTP 429 or Retry-After response observed",
                "finding_status": "Informational",
                "confidence": "High",
                "points": 0,
                "proof_of_concept": f"Rate-limit signal observed; HTTP {resp_status}, Retry-After={retry_after or 'absent'}",
                "missing_headers": [],
                "response_diff": {"retry_after": retry_after, "status_changed": False, "body_difference_ratio": 0.0, "size_delta": 0, "time_delta": 0.0}
            }

        # Hard Response Gate 2: WAF Block / Edge Block / 404 Not Found
        # (A 202 Accepted with an empty body is a legitimate async response,
        # not a block — it flows through normal analysis.)
        if resp_status in [403, 404, 405, 429, 502, 503, 504]:
            status_desc = "Resource Not Found" if resp_status == 404 else "WAF / Edge Block"
            return {
                "matched": False,
                "has_proof": False,
                "is_vulnerable": False,
                "attack_type": "None",
                "pattern_matched": f"HTTP {resp_status} {status_desc}",
                "finding_status": "BLOCKED_OR_NOT_FOUND",
                "confidence": "None",
                "points": 0,
                "proof_of_concept": f"HTTP {resp_status} {status_desc} - Request blocked or endpoint non-existent",
                "missing_headers": []
            }

        # Check payload syntax matches for injection candidate categories
        candidate_category = None
        candidate_rule = ""
        auth_header_val = telemetry_data.get("request_headers", {}).get("Authorization", "")
        jwt_alg_none = self._jwt_alg_is_none(auth_header_val)
        combined_probe_text = f"{target_string} {auth_header_val}"
        if jwt_alg_none:
            # Surface the decoded claim so the Auth_Weakness syntax rule
            # (alg: "none") can categorise the forged-token probe — the
            # base64 wire form alone never matches it.
            combined_probe_text += ' alg: "none"'

        expected_category = telemetry_data.get("attack_category")
        if (telemetry_data.get("cross_identity_probe")
                or telemetry_data.get("idor_leak_probe")
                or telemetry_data.get("verb_tamper_probe")):
            candidate_category = "BOLA_IDOR"
            candidate_rule = "marker-backed probe"
        elif (telemetry_data.get("mass_assignment_probe")
                or telemetry_data.get("mass_assignment_flow_probe")):
            candidate_category = "Mass_Assignment"
            candidate_rule = "marker-backed probe"
        elif (telemetry_data.get("stored_xss_probe")
                or telemetry_data.get("dom_xss_probe")
                or telemetry_data.get("waf_bypass_probe")
                or telemetry_data.get("second_order_probe")):
            # Capability probes (2026-12-07): multi-step proof probes
            # whose decisive evidence was gathered across several
            # requests by core/capability_probes.py. The verified flags
            # on the telemetry are the proof gates — the branches below
            # Confirm ONLY when the corresponding flag is set, exactly
            # like the canary flags above.
            candidate_category = "XSS"
            candidate_rule = "capability proof probe"
        else:
            credential_probe = expected_category == "SQL_Injection_Credential"
            if credential_probe:
                expected_category = "SQL_Injection"
            categories = [expected_category] if expected_category in self.REGEX_RULES else []
            # BOLA_IDOR is intentionally excluded from keyword auto-categorization:
            # merely scanning a URL like /users/123 must not label the probe as a
            # BOLA test. BOLA is only categorized via the cross_identity_probe
            # marker (set by the dedicated proof probe), or via the response-based
            # fallback check below (sensitive data returned without auth).
            categories += [category for category in ["SQL_Injection", "XSS", "Command_Injection", "Local_File_Inclusion", "XXE", "GraphQL_Introspection", "Open_Redirect", "Auth_Weakness"] if category != expected_category]
            for category in categories:
                rules = self.REGEX_RULES.get(category, [])
                for rule in rules:
                    probe_match = re.search(rule, payload) if category == "Open_Redirect" else (re.search(rule, payload) or re.search(rule, combined_probe_text))
                    if probe_match:
                        candidate_category = category
                        candidate_rule = rule
                        break
                if candidate_category:
                    break

        has_proof = False
        proof_of_concept = ""
        matched = False
        attack_type = "None"
        pattern_matched = ""
        finding_status = "Informational"
        confidence = "Low"
        points = 0

        # Baseline Differential Comparison
        baseline_time = baseline_telemetry.get("response_time", 0.0) if baseline_telemetry else 0.0
        baseline_size = baseline_telemetry.get("response_size", 0) if baseline_telemetry else 0
        baseline_status = baseline_telemetry.get("status_code", 200) if baseline_telemetry else 200

        time_delta = max(0.0, resp_time - baseline_time)
        size_delta = resp_size - baseline_size
        # Time-based proof verification (pipeline): the delay must reproduce on
        # an identical re-probe before it counts as proof. Attached by main.py
        # after re-sending the probe; None means no re-probe was performed
        # (direct analyze() callers keep the single-measurement contract).
        repro_delta = telemetry_data.get("time_proof_repro_delta")
        repro_failed = bool(telemetry_data.get("time_proof_repro_failed"))
        body_difference_ratio = self._body_difference_ratio(baseline_body, resp_body)
        status_changed = resp_status != baseline_status
        differential_signal = bool(baseline_telemetry) and (status_changed or abs(size_delta) >= 64 or body_difference_ratio >= 0.25)

        # Cross-category response-evidence sweep (M2 fix): the server's response
        # is stronger evidence than the payload's syntax guess. If the body
        # proves a DIFFERENT vulnerability class than the payload category
        # suggests (e.g. an XSS payload triggered a SQL error), the response
        # evidence wins and the finding is attributed correctly.
        response_evidence_category = None
        response_evidence_detail = ""
        # Accuracy rule (2026-12-06): SQL-error evidence is
        # baseline-relative. It may still ATTRIBUTE a finding when no
        # fair baseline exists (a database error in the response is a
        # real lead), but it cannot CONFIRM — the SQL_Injection branch
        # below enforces that via _error_proof_baseline_ok.
        _error_proof_baseline_ok = self._proof_baseline_ok(baseline_telemetry)
        _capability_marker = any(telemetry_data.get(k) for k in (
            "stored_xss_probe", "dom_xss_probe", "waf_bypass_probe",
            "second_order_probe", "mass_assignment_flow_probe",
            "idor_leak_probe", "verb_tamper_probe"))
        if payload and not _capability_marker:
            _sql_err = next((err for err in self.SQL_ERROR_PATTERNS if self._evidence_is_new(err, resp_body, baseline_body)), None)
            _cmd_out = next((pat for pat in self.CMD_OUTPUT_PATTERNS if self._evidence_is_new(pat, resp_body, baseline_body)), None)
            _lfi_sig = next((sig for sig in self.LFI_OUTPUT_PATTERNS if self._evidence_is_new(sig, resp_body, baseline_body)), None)
            if _sql_err:
                response_evidence_category, response_evidence_detail = "SQL_Injection", f"SQL Error signature matched: {_sql_err}"
            elif _cmd_out:
                response_evidence_category, response_evidence_detail = "Command_Injection", f"Command execution signature matched: {_cmd_out}"
            elif _lfi_sig and resp_size > 0:
                response_evidence_category, response_evidence_detail = "Local_File_Inclusion", f"Local file content signature matched: {_lfi_sig}"
            if response_evidence_category and response_evidence_category != candidate_category:
                # Don't steal the finding when the payload's own category also
                # has response evidence (e.g. /etc/passwd content matches both
                # the LFI and command-output pattern lists) — the payload
                # context disambiguates. Only re-attribute when the payload's
                # category has no response evidence of its own.
                _candidate_has_evidence = (
                    (candidate_category == "SQL_Injection" and _sql_err is not None)
                    or (candidate_category == "Command_Injection" and _cmd_out is not None)
                    or (candidate_category == "Local_File_Inclusion" and _lfi_sig is not None)
                    or (candidate_category == "XXE" and _lfi_sig is not None)
                    # XSS was missing from this guard (2026-11-27): an XSS
                    # payload whose quote also breaks the query returns BOTH
                    # reflection and a SQL error, and the sweep stole the
                    # finding to SQL_Injection even though the XSS proof
                    # held (php DynaST PH-06). The check mirrors the XSS
                    # branch's own proof condition.
                    # 2026-11-29 (laravel DynaST LA-02): the 2xx gate is
                    # gone — the 500 error page reflected the payload
                    # verbatim inside the echoed SQL query, so the guard
                    # failed on the only condition that did not hold.
                    # Reflection is the evidence whatever the status.
                    or (candidate_category == "XSS" and payload and payload in resp_body
                        and payload not in baseline_body
                        and any(ct in content_type for ct in ("text/html", "application/xml"))
                        and resp_size > 0)
                )
                if not _candidate_has_evidence:
                    candidate_category = response_evidence_category
                    candidate_rule = response_evidence_detail
                    attack_type = candidate_category

        # AUDIT-6: error-differential SQLi. A quote-bearing SQLi probe that
        # errors with a generic 5xx while the baseline is healthy is a
        # differential signal even with no database-error text (real VAmPI
        # behaviour: generic 500, no SQL error). Route it into the
        # SQL_Injection branch so its differential logic can grade it
        # Suspected. Requires a real differential (probe-only 5xx), so a
        # clean 200 response still yields no SQLi finding.
        if (not candidate_category and expected_category == "SQL_Injection"
                and payload and ("'" in payload or '"' in payload)
                and baseline_telemetry
                and int(resp_status or 0) >= 500
                and int((baseline_telemetry or {}).get("status_code") or 0) < 500):
            candidate_category = "SQL_Injection"
            candidate_rule = "error-differential (probe-only 5xx vs healthy baseline)"

        # Strict Proof Verifiers Criteria (Section 3)
        if candidate_category:
            attack_type = candidate_category
            pattern_matched = candidate_rule

            if candidate_category == "XSS":
                if telemetry_data.get("stored_xss_probe"):
                    # CT-2 (2026-12-07): stored-XSS flow proof. The
                    # capability probe submitted a unique marker through
                    # the real form flow, followed the redirect, and
                    # fetched the listing. Confirmed requires the marker
                    # rendered UNESCAPED there; an escaped or absent
                    # marker is not proof, however suspicious the form.
                    matched = True
                    if telemetry_data.get("stored_marker_verified"):
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 40
                        proof_of_concept = (
                            "Stored script injection proven by the form-flow probe: "
                            "a unique marker payload submitted through the form was "
                            "later rendered UNESCAPED on the listing page, while the "
                            "benign marker control rendered as plain text (CT-2)")
                    else:
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 10
                        proof_of_concept = (
                            "Stored-flow probe did not verify: "
                            + str(telemetry_data.get("capability_failure")
                                  or "the submitted marker was escaped or absent on the listing page")
                            + "; stored script injection not proven (CT-2)")
                elif telemetry_data.get("dom_xss_probe"):
                    # CT-3 (2026-12-07): DOM source->sink static trace.
                    # Confirmed requires a user-controlled source
                    # (location.search/hash, document.URL, referrer,
                    # window.name) flowing into an HTML sink with no
                    # sanitizer in between, traced in the page's own
                    # scripts. Response reflection can never prove this
                    # class and is never used here.
                    matched = True
                    if telemetry_data.get("dom_flow_verified"):
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 40
                        proof_of_concept = (
                            "DOM script injection proven by static source-to-sink "
                            "trace in the page's own code: "
                            + str(telemetry_data.get("dom_trace_summary")
                                  or "a location-controlled value reaches an innerHTML-class sink unsanitized")
                            + " (CT-3)")
                    else:
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 10
                        proof_of_concept = (
                            "DOM trace did not verify: "
                            + str(telemetry_data.get("capability_failure")
                                  or "no unsanitized source-to-sink flow found in the page scripts")
                            + "; DOM script injection not proven (CT-3)")
                elif telemetry_data.get("waf_bypass_probe"):
                    # CT-4 (2026-12-07): WAF-bypass proof requires BOTH
                    # halves: the plain <script> attempt was blocked or
                    # stripped (the recorded control) AND a bypass shape
                    # came back verbatim unescaped in an HTML response.
                    # A bypass reflection without the blocked control is
                    # ordinary reflection, graded by the standard branch
                    # on its own probe — this probe claims nothing more.
                    matched = True
                    if (telemetry_data.get("bypass_reflected_verified")
                            and telemetry_data.get("script_control_blocked")):
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 40
                        proof_of_concept = (
                            "Filter-bypass script injection proven: the plain "
                            "<script> probe was blocked/stripped by the filter, "
                            "while a bypass shape was reflected verbatim and "
                            "unescaped in the HTML response (CT-4)")
                    else:
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 10
                        proof_of_concept = (
                            "WAF-bypass probe did not verify: "
                            + str(telemetry_data.get("capability_failure")
                                  or "no bypass shape reflected unescaped, or the plain-script control was not blocked")
                            + "; bypass not proven (CT-4)")
                elif telemetry_data.get("second_order_probe"):
                    # CT-5 (2026-12-07): two-stage chain proof. Stage 1
                    # planted a unique marker through an INSERT-shaped
                    # write probe; stage 2 found the marker ACTIVE and
                    # unescaped on the reading page. Controls at both
                    # stages are recorded in the proof record. Either
                    # stage failing means no chain, no Confirm.
                    matched = True
                    if telemetry_data.get("chain_verified"):
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 40
                        proof_of_concept = (
                            "Second-order chain proven: an INSERT-shaped write "
                            "probe planted a unique marker at the write stage and "
                            "the marker was later rendered ACTIVE and unescaped "
                            "on the reading page, with controls clean at both "
                            "stages (CT-5)")
                    else:
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 10
                        proof_of_concept = (
                            "Second-order chain did not verify: "
                            + str(telemetry_data.get("capability_failure")
                                  or "the planted marker was not found active and unescaped at the read stage")
                            + "; chain not proven (CT-5)")
                else:
                    # Verbatim unescaped Reflection check in text/html or application/xml.
                    # AUDIT-1: the payload must not already be in the baseline — a
                    # page that always prints the literal string is not reflection.
                    # 2026-11-29 (laravel LA-02): no status gate — a verbatim
                    # unescaped reflection in HTML is proof whatever the status;
                    # error pages that echo the request unescaped are a real
                    # reflected-XSS vector.
                    is_html_xml = any(ct in content_type for ct in ["text/html", "application/xml"])
                    if payload and payload in resp_body and payload not in baseline_body and is_html_xml and resp_size > 0:
                        matched = True
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 40
                        proof_of_concept = f"Unescaped string reflection detected in {content_type} body"
                    else:
                        matched = True
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 10
                        proof_of_concept = "Payload syntax matched but missing verbatim HTML/XML unescaped reflection"

            elif candidate_category == "SQL_Injection":
                # Error-based SQL trace verification OR Time-based SQLi
                # (tightened gate: delay must be proportional to the injected
                # sleep AND reproduce on a re-probe). AUDIT-1: the error
                # text must be new in the probe response, not already in
                # the baseline.
                matched_sql_err = next((err for err in self.SQL_ERROR_PATTERNS if self._evidence_is_new(err, resp_body, baseline_body)), None)
                blocked_sql_err = None
                if matched_sql_err and not _error_proof_baseline_ok:
                    # Error text is present, but there is no fair
                    # (ordinary-value) baseline to measure it against,
                    # so it cannot Confirm — it grades as a lead below.
                    blocked_sql_err, matched_sql_err = matched_sql_err, None
                if matched_sql_err:
                    matched = True
                    has_proof = True
                    finding_status = "Confirmed"
                    confidence = "High"
                    points = 40
                    proof_of_concept = f"SQL Error signature matched: {matched_sql_err}"
                elif (resp_status in [200, 201]
                        and baseline_status in [401, 403]
                        and re.search(r'(?i)"(access_token|refresh_token|token|session_id|jwt)"\s*:', resp_body)
                        and not re.search(r'(?i)"(access_token|refresh_token|token|session_id|jwt)"\s*:', baseline_body)):
                    # Auth-bypass proof (merge-pass audit, lab target LAB-01):
                    # the invalid-credential baseline was REJECTED (401/403,
                    # no session artifact), while the SQLi probe response was
                    # issued a session token. The payload alone flipped
                    # rejection into authenticated success — that is proof of
                    # injection-driven authentication bypass, not a mere
                    # differential. Applies to any SQLi probe category: the
                    # generic GET probe proved the bypass in the audit while
                    # the JSON-shaped credential probe could not reach the
                    # form login's sink, so scoping proof to one probe type
                    # graded identical evidence inconsistently.
                    matched = True
                    has_proof = True
                    finding_status = "Confirmed"
                    confidence = "High"
                    points = 40
                    proof_of_concept = "Credential SQLi tautology bypassed authentication: invalid-credential baseline was rejected, probe response issued a session token"
                else:
                    time_gate = self._time_proof_gate("SQL_Injection", time_delta,
                                                      payload, repro_delta, repro_failed)
                    if time_gate["verdict"] == "confirmed":
                        matched = True
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 40
                        proof_of_concept = time_gate["proof"]
                    else:
                        matched = True
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Medium" if differential_signal else "Low"
                        points = 15 if differential_signal else 10
                        if differential_signal:
                            proof_of_concept = (
                                "SQL parameter payload caused a differential response without database-error or timing proof: "
                                f"status_changed={status_changed}, size_delta={size_delta}, "
                                f"body_difference_ratio={body_difference_ratio:.4f}"
                            )
                        else:
                            proof_of_concept = "SQL parameter payload syntax matched without database error, differential response, or execution time delay"
                        if time_gate["verdict"] == "rejected":
                            proof_of_concept += f"; time-based proof rejected: {time_gate['reason']}"
                        if blocked_sql_err:
                            proof_of_concept += ("; SQL error evidence present but no fair "
                                                 "(ordinary-value) baseline exists, so it "
                                                 "cannot Confirm (accuracy rule 2026-12-06)")

            elif candidate_category == "GraphQL_Introspection":
                # Grading revised by the 2026-12-03 accuracy loop (manual
                # pentest vs tool on the coverage lab target). The old rule
                # was inverted: an endpoint that SERVED its full schema was
                # graded Informational (not a vulnerability), while a safe
                # endpoint that REFUSED introspection was graded Suspected.
                # Proof standard, same as every other category: the schema
                # object itself in a 200 response to the introspection
                # query is reproducible proof the schema is exposed.
                schema_proof = (
                    resp_status == 200 and resp_size > 0
                    and '"__schema"' in resp_body and '"queryType"' in resp_body
                )
                refusal = (
                    resp_status >= 400
                    or bool(re.search(
                        r'(?i)introspection[^"<]{0,60}(disabled|not allowed|forbidden|turned off)',
                        resp_body))
                    or ('"errors"' in resp_body and '"data"' not in resp_body)
                )
                if schema_proof:
                    matched = True
                    has_proof = True
                    finding_status = "Confirmed"
                    confidence = "High"
                    points = 40
                    proof_of_concept = "GraphQL introspection returned the schema (__schema/queryType) to an unauthenticated introspection query"
                elif refusal:
                    # The control works: introspection was refused and no
                    # schema data came back. Not a finding — fall through
                    # to the passive checks with matched still False.
                    matched = False
                    attack_type = "None"
                    pattern_matched = ""
                    proof_of_concept = "GraphQL introspection refused; no schema data returned"
                else:
                    matched = True
                    has_proof = False
                    finding_status = "Suspected"
                    confidence = "Low"
                    points = 10
                    proof_of_concept = "GraphQL endpoint accepted an introspection probe without schema proof"

            elif candidate_category == "Open_Redirect":
                location = next((str(value) for key, value in resp_headers.items() if str(key).lower() == "location"), "")
                resolved_location = urlsplit(urljoin(url, location)) if location else None
                base_location = urlsplit(url)
                # Reverse proxies and canonical URL handlers may redirect between
                # schemes or ports on the same host. Treat those as same-site
                # canonicalization, not proof of an unvalidated external redirect.
                resolved_hostname = (resolved_location.hostname or "").lower() if resolved_location else ""
                base_hostname = (base_location.hostname or "").lower()
                is_external = bool(resolved_hostname and resolved_hostname != base_hostname)
                # AUDIT-2: the redirect must go to the host we injected, and
                # the baseline must not already redirect there (e.g. a login
                # page that always sends users to its SSO site). Any external
                # redirect — even to an unrelated host — is not proof.
                injected_hostname = (urlsplit(payload).hostname or "").lower() if payload else ""
                baseline_location = next((str(value) for key, value in (baseline_telemetry or {}).get("response_headers", {}).items() if str(key).lower() == "location"), "")
                baseline_hostname = (urlsplit(urljoin(url, baseline_location)).hostname or "").lower() if baseline_location else ""
                goes_to_injected = bool(injected_hostname and resolved_hostname == injected_hostname)
                already_in_baseline = bool(baseline_hostname and baseline_hostname == resolved_hostname)
                if 300 <= int(resp_status or 0) < 400 and is_external and goes_to_injected and not already_in_baseline:
                    matched = True
                    has_proof = True
                    finding_status = "Confirmed"
                    confidence = "High"
                    points = 40
                    proof_of_concept = f"External redirect confirmed via Location header: {location}"
                else:
                    matched = True
                    has_proof = False
                    finding_status = "Suspected"
                    confidence = "Low"
                    points = 10
                    proof_of_concept = "Redirect payload matched without an external 3xx Location response"

            elif candidate_category == "XXE":
                matched_xxe_sig = next((pattern for pattern in self.XXE_OUTPUT_PATTERNS if self._evidence_is_new(pattern, resp_body, baseline_body)), None)
                is_xml_probe = bool(re.search(r"(?is)<!DOCTYPE[^>]+(?:<!ENTITY|SYSTEM)", payload)) and "xml" in content_type
                if matched_xxe_sig and is_xml_probe and 200 <= resp_status < 300 and resp_size > 0:
                    matched = True
                    has_proof = True
                    finding_status = "Confirmed"
                    confidence = "High"
                    points = 40
                    proof_of_concept = f"XML external entity expansion marker matched: {matched_xxe_sig}"
                else:
                    matched = True
                    has_proof = False
                    finding_status = "Suspected"
                    confidence = "Low"
                    points = 10
                    proof_of_concept = "XXE entity syntax matched without XML content type and local canary proof"

            elif candidate_category == "Local_File_Inclusion":
                matched_lfi_sig = next((pattern for pattern in self.LFI_OUTPUT_PATTERNS if self._evidence_is_new(pattern, resp_body, baseline_body)), None)
                if matched_lfi_sig and 200 <= resp_status < 300 and resp_size > 0:
                    matched = True
                    has_proof = True
                    finding_status = "Confirmed"
                    confidence = "High"
                    points = 40
                    proof_of_concept = f"Local file content signature matched: {matched_lfi_sig}"
                else:
                    matched = True
                    has_proof = False
                    finding_status = "Suspected"
                    confidence = "Low"
                    points = 10
                    proof_of_concept = "File traversal syntax matched without known local-file content"

            elif candidate_category == "Command_Injection":
                # Shell output signature OR Time-based delay
                # (tightened gate: delay must be proportional to the injected
                # sleep AND reproduce on a re-probe).
                matched_cmd_sig = next((cmd_pat for cmd_pat in self.CMD_OUTPUT_PATTERNS if self._evidence_is_new(cmd_pat, resp_body, baseline_body)), None)
                # File-parameter attribution (merge-pass audit): the shared
                # /etc/passwd pattern is file-content evidence. When the
                # payload was bound into a file/path parameter, that content
                # came from the file-read path, not from command execution —
                # the LFI dispatch on the same endpoint claims it. Downgrade
                # to Suspected instead of a false Confirmed CMDi (lab target
                # /read?file= produced a Confirmed Command_Injection purely
                # because the CMDi probe's payload, bound into ?file=,
                # contained the word "passwd").
                _bound_param = str(telemetry_data.get("bound_parameter") or "").lower()
                if (matched_cmd_sig == r"root:x:0:0:"
                        and _bound_param in self.FILE_PARAMETER_NAMES):
                    matched_cmd_sig = None
                    matched = True
                    has_proof = False
                    finding_status = "Suspected"
                    confidence = "Low"
                    points = 10
                    proof_of_concept = ("File content signature matched via a file parameter "
                                        "— classified as Local_File_Inclusion evidence, "
                                        "not command execution")
                elif matched_cmd_sig:
                    matched = True
                    has_proof = True
                    finding_status = "Confirmed"
                    confidence = "High"
                    points = 40
                    proof_of_concept = f"Command execution signature matched: {matched_cmd_sig}"
                else:
                    time_gate = self._time_proof_gate("Command_Injection", time_delta,
                                                      payload, repro_delta, repro_failed)
                    if time_gate["verdict"] == "confirmed":
                        matched = True
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 40
                        proof_of_concept = time_gate["proof"]
                    elif time_delta > 3.0:
                        # Slowness alone is not proof: the shipped payloads contain
                        # no delay function, or the delay did not prove execution,
                        # so a slow response is only a lead.
                        matched = True
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 10
                        if time_gate["verdict"] == "rejected":
                            proof_of_concept = (f"Time-based proof rejected: {time_gate['reason']}; "
                                                f"slow response ({time_delta:.2f}s > 3.00s) is only a lead")
                        else:
                            proof_of_concept = f"Response was slow ({time_delta:.2f}s > 3.00s) but the payload contains no delay function; execution not proven"
                    else:
                        matched = True
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 10
                        proof_of_concept = "Command payload syntax matched without shell output or execution delay"

            elif candidate_category == "Auth_Weakness":
                auth_hdr = telemetry_data.get("request_headers", {}).get("Authorization", "")
                is_jwt_alg_none = bool(re.search(r"(?i)alg\s*:\s*\"?none\"?", target_string)) or jwt_alg_none
                sensitive_fields = ["email", "password", "admin", "token"]
                probe_sensitive_fields = {
                    field for field in sensitive_fields
                    if re.search(rf'"{field}"\s*:', resp_body, re.I)
                }
                baseline_sensitive_fields = {
                    field for field in sensitive_fields
                    if re.search(rf'"{field}"\s*:', baseline_body, re.I)
                }
                new_sensitive_fields = probe_sensitive_fields - baseline_sensitive_fields
                has_sensitive_data = bool(new_sensitive_fields)
                baseline_rejected = baseline_status in (401, 403)
                # AUDIT-3: a public endpoint returning 200 with no auth header
                # is not proof of an auth weakness — the probe must differ
                # from the baseline (e.g. baseline 401 vs probe 200 with
                # data). Without a differential the endpoint is public by
                # default, not vulnerable.
                # ONLINE-RETEST 2026-12-03: the old condition also Confirmed
                # on (no auth header) or (alg=none token presented) with
                # nothing but a size-delta differential. On a real login
                # form (demo.testfire.net /doLogin) the forged-token probe
                # simply produced a slightly larger FAILURE page — no data
                # was unlocked — yet the scanner Confirmed an auth bypass
                # that manual testing could not reproduce with any payload.
                # Confirmed now requires the one thing that is actually
                # proof: sensitive data in the probe response. A token that
                # is merely accepted (200, no sensitive data) is a Suspected
                # lead, matching the F3 doctrine (Confirm only when the
                # forged token returns data the baseline could not see).
                if resp_status in (401, 403):
                    # Properly protected: invalid/manipulated credentials were
                    # rejected, so there is no Broken Authentication finding.
                    matched = False
                    has_proof = False
                    finding_status = "Informational"
                    confidence = "Low"
                    points = 0
                    proof_of_concept = "Invalid or manipulated authentication was rejected; no Broken Authentication finding"
                elif (baseline_rejected and resp_status in [200, 201] and has_sensitive_data):
                    matched = True
                    has_proof = True
                    finding_status = "Confirmed"
                    confidence = "High"
                    points = 40
                    proof_of_concept = "Rejected baseline (401/403) followed by 200/201 probe returning sensitive field(s) absent from baseline: " + ", ".join(sorted(new_sensitive_fields))
                else:
                    matched = True
                    has_proof = False
                    finding_status = "Suspected"
                    confidence = "Low"
                    points = 10
                    if is_jwt_alg_none and resp_status in [200, 201]:
                        proof_of_concept = ("Unsigned (alg=none) token was not rejected, "
                                            "but no sensitive data was returned relative "
                                            "to the baseline; access not proven")
                    else:
                        proof_of_concept = "Unverified auth parameter payload"

            elif candidate_category == "BOLA_IDOR":
                if telemetry_data.get("idor_leak_probe"):
                    # CT-7 (2026-12-07): leaked-identifier replay proof.
                    # The capability probe harvested an object identifier
                    # from a leak source (feed/list/audit API, including
                    # base64-obfuscated tokens), replayed it against the
                    # object endpoint, and got ANOTHER tenant's record —
                    # while a random identifier returned nothing and the
                    # session's own identifier returned only its own
                    # data. All three beats are required; an empty leak
                    # source proves nothing and manufactures nothing.
                    matched = True
                    if telemetry_data.get("leak_replay_verified"):
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 45
                        proof_of_concept = (
                            "Cross-tenant access proven with an identifier the "
                            "site itself exposes (leak source or client-carried "
                            "id field): another tenant's record was read — or "
                            "written and read back with the probe's marker on "
                            "it — and the recorded controls (random identifier "
                            "/ the session's own record) stayed clean (CT-7)")
                    else:
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 15
                        proof_of_concept = (
                            "Leaked-identifier replay did not verify: "
                            + str(telemetry_data.get("capability_failure")
                                  or "no cross-tenant record could be read with a leaked identifier")
                            + "; IDOR not proven (CT-7)")
                elif telemetry_data.get("verb_tamper_probe"):
                    # CT-8 (2026-12-07): verb-tampering proof. The
                    # address is identical; only the method changed. The
                    # polite method's refusal is the control; the ruder
                    # method disclosing the record is the proof. A ruder
                    # method that is also refused, or that returns only
                    # what the polite method showed, proves nothing.
                    matched = True
                    if telemetry_data.get("verb_disclosure_verified"):
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 45
                        proof_of_concept = (
                            "Verb-tampering disclosure proven: the same address "
                            "refused the polite request method, but a ruder "
                            "method returned the protected record (the refusal "
                            "is the recorded control) (CT-8)")
                    else:
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 15
                        proof_of_concept = (
                            "Verb-tampering probe did not verify: "
                            + str(telemetry_data.get("capability_failure")
                                  or "no ruder method disclosed more than the polite method")
                            + "; verb tampering not proven (CT-8)")
                elif telemetry_data.get("cross_identity_probe") and resp_status in [200, 204]:
                    if telemetry_data.get("canary_verified"):
                        matched = True
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 45
                        proof_of_concept = "Authenticated as one user, mutated a different user's object via path parameter, then verified the mutation by authenticating as the victim: object ownership was never checked"
                    else:
                        matched = True
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 15
                        proof_of_concept = "Cross-identity mutation returned 2xx but the mutation was not verified against the victim account; exploit proof not established"
                else:
                    auth_header = telemetry_data.get("request_headers", {}).get("Authorization", "")
                    has_sensitive_data = any(re.search(pat, resp_body, re.I) for pat in [r"\"email\":", r"\"ssn\":", r"\"password\":", r"\"role\":", r"\"token\":", r"\"username\":"])
                    if resp_status in [200, 201] and has_sensitive_data and not auth_header:
                        # AUDIT-5: unauthenticated sensitive data is disclosure,
                        # not proof of a cross-identity access failure — the
                        # endpoint may be public. Confirmed requires the
                        # canary-verified cross-identity proof above.
                        matched = True
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 15
                        proof_of_concept = "Unauthenticated access returned sensitive object properties, but no cross-identity access failure was proven; the endpoint may be public — Confirmed requires a canary-verified cross-identity proof"
                    else:
                        matched = True
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 10
                        proof_of_concept = "Object ID path queried without confirmed sensitive object disclosure"

            elif candidate_category == "Mass_Assignment":
                if telemetry_data.get("mass_assignment_flow_probe"):
                    # CT-6 (2026-12-07): privilege-change proof in three
                    # beats, all recorded: the protected resource REFUSED
                    # before the update, the update carrying an extra
                    # privileged field was ACCEPTED, and the SAME resource
                    # OPENED after. Missing the third beat — the pattern
                    # the old register-only proof could not check on
                    # form/JSON apps — the finding stays Suspected.
                    matched = True
                    if telemetry_data.get("privilege_change_verified"):
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 45
                        proof_of_concept = (
                            "Privilege escalation proven by the before/after flow: "
                            "the protected resource refused access BEFORE, an "
                            "update carrying an extra privileged field was "
                            "accepted, and the SAME resource opened AFTER — the "
                            "privilege actually changed (CT-6)")
                    else:
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 15
                        proof_of_concept = (
                            "Privilege-change flow did not verify: "
                            + str(telemetry_data.get("capability_failure")
                                  or "the protected resource did not open after the extra-field update")
                            + "; mass assignment not proven (CT-6)")
                elif telemetry_data.get("mass_assignment_probe") and resp_status in [200, 204]:
                    if telemetry_data.get("privilege_verified"):
                        matched = True
                        has_proof = True
                        finding_status = "Confirmed"
                        confidence = "High"
                        points = 45
                        proof_of_concept = (
                            "Registered a new account with an unexpected 'admin' field in the request body; "
                            "the server stored the elevated privilege (verified by reading the account back), "
                            "proving unauthorized privilege escalation"
                        )
                    else:
                        matched = True
                        has_proof = False
                        finding_status = "Suspected"
                        confidence = "Low"
                        points = 15
                        proof_of_concept = "Extra 'admin' field accepted at registration but the stored privilege was not verified; exploit proof not established"
                else:
                    matched = True
                    has_proof = False
                    finding_status = "Suspected"
                    confidence = "Low"
                    points = 10
                    proof_of_concept = "Extra field submitted in write request without confirmed privilege change"

        # BOLA / IDOR Proof Verification (fallback)
        if not matched and resp_status in [200, 201]:
            has_bola_pattern = any(re.search(r, combined_probe_text) for r in self.REGEX_RULES["BOLA_IDOR"])
            auth_header = telemetry_data.get("request_headers", {}).get("Authorization", "")
            has_sensitive_data = any(re.search(pat, resp_body, re.I) for pat in [r"\"email\":", r"\"ssn\":", r"\"password\":", r"\"role\":", r"\"token\":", r"\"username\":"])

            if has_bola_pattern and has_sensitive_data and not auth_header:
                # AUDIT-5: same as the branch above — unauthenticated
                # disclosure is not a proven cross-identity failure.
                matched = True
                has_proof = False
                attack_type = "BOLA_IDOR"
                pattern_matched = "Unauthenticated object access returned sensitive user data"
                finding_status = "Suspected"
                confidence = "Low"
                points = 15
                proof_of_concept = "Unauthenticated access returned sensitive object properties, but no cross-identity access failure was proven; the endpoint may be public — Confirmed requires a canary-verified cross-identity proof"

        # Verbose Stack Traces Verification. NOT baseline-scoped: this is a
        # passive exposure check, not a probe-caused claim — a traceback in
        # the response is exposure whether or not the baseline shows it too
        # (the baseline is the same endpoint's normal response). Scoping
        # AUDIT-1 here suppressed real exposure (VAmPI _debug passwords).
        if not matched and resp_status not in [404, 401, 403, 405, 429, 502, 503, 504]:
            for err_pat in self.VERBOSE_ERROR_PATTERNS:
                if re.search(err_pat, resp_body):
                    matched = True
                    has_proof = True
                    attack_type = "Verbose_Error_Exposure"
                    pattern_matched = err_pat
                    finding_status = "Confirmed"
                    confidence = "Medium"
                    points = 25
                    proof_of_concept = f"Verbose stack trace trace exposed in response: {err_pat}"
                    break

        # Sensitive Data Exposure Verification. NOT baseline-scoped, same
        # reason as above: plaintext credentials in the response are
        # exposure as a property of the response, not of the probe.
        if not matched and resp_status not in [404, 401, 403, 405, 429, 502, 503, 504]:
            sens_pat, genuine_sensitive_value = self._sensitive_data_match(resp_body)
            if sens_pat and genuine_sensitive_value:
                matched = True
                has_proof = True
                attack_type = "Sensitive_Data_Exposure"
                pattern_matched = sens_pat
                finding_status = "Confirmed"
                confidence = "High"
                points = 35
                proof_of_concept = f"Non-placeholder sensitive credential/SSN value exposed in response: {sens_pat}"
            elif sens_pat:
                matched = True
                has_proof = False
                attack_type = "Sensitive_Data_Exposure"
                pattern_matched = sens_pat
                finding_status = "Suspected"
                confidence = "Low"
                points = 15
                proof_of_concept = "Sensitive-looking field contains only a masked, placeholder, example or invalid-SSN value; real credential/SSN exposure not proven"

        # CORS policy checks. Two grades:
        # 1. Origin REFLECTION (active proof): the pipeline's CORS probe
        #    sends an attacker-controlled Origin; if the response's
        #    Access-Control-Allow-Origin echoes that exact origin back,
        #    any website can read this API's responses cross-origin.
        #    With credentials enabled that is a proven, reproducible
        #    misconfiguration -> Confirmed. Without credentials it is
        #    still a cross-origin read of unauthenticated data ->
        #    Suspected (credential impact unproven). Added by the
        #    2026-12-03 accuracy loop: the coverage lab target's
        #    reflecting endpoint was missed entirely because no probe
        #    ever sent an Origin and the passive check only knew "*".
        # 2. Wildcard "*" with credentials (passive): informational and
        #    never a confirmed exploit — browsers reject credentialed
        #    reads from a wildcard policy, so exploitability is unproven.
        allow_origin = next((str(value).strip() for key, value in resp_headers.items() if str(key).lower() == "access-control-allow-origin"), "")
        allow_credentials = next((str(value).strip().lower() for key, value in resp_headers.items() if str(key).lower() == "access-control-allow-credentials"), "")
        sent_origin = ""
        for _hk, _hv in (telemetry_data.get("request_headers") or {}).items():
            if str(_hk).lower() == "origin":
                sent_origin = str(_hv).strip()
                break
        if not matched and sent_origin and allow_origin and allow_origin == sent_origin:
            matched = True
            attack_type = "CORS_Misconfiguration"
            if allow_credentials == "true":
                has_proof = True
                pattern_matched = "Access-Control-Allow-Origin reflects the request Origin with credentials enabled"
                finding_status = "Confirmed"
                confidence = "High"
                points = 30
                proof_of_concept = f"Server reflected the probe Origin ({sent_origin}) in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true — any website can make credentialed cross-origin reads of this API"
            else:
                has_proof = False
                pattern_matched = "Access-Control-Allow-Origin reflects the request Origin"
                finding_status = "Suspected"
                confidence = "Medium"
                points = 15
                proof_of_concept = f"Server reflected the probe Origin ({sent_origin}) in Access-Control-Allow-Origin — any website can read unauthenticated responses cross-origin; credentials not enabled, so credentialed impact unproven"
        if not matched and allow_origin == "*" and allow_credentials == "true":
            matched = True
            has_proof = False
            attack_type = "CORS_Misconfiguration"
            pattern_matched = "Access-Control-Allow-Origin: * with credentials enabled"
            finding_status = "Informational"
            confidence = "High"
            points = 0
            proof_of_concept = "Permissive cross-origin policy allows any origin while credentials are enabled; browser exploitability requires origin and cookie-context verification"

        # Missing Security Headers Check
        missing_headers = []
        resp_headers_lower = {k.lower(): v for k, v in resp_headers.items()}
        for req_h in self.REQUIRED_SECURITY_HEADERS:
            if req_h.lower() not in resp_headers_lower:
                missing_headers.append(req_h)

        if not matched and missing_headers and resp_status not in [404, 401, 403, 405, 406, 429, 502, 503, 504] and not (500 <= int(resp_status or 0) < 600):
            matched = True
            has_proof = False  # Header misconfigurations do not constitute injection exploit proof
            attack_type = "Security_Misconfiguration"
            pattern_matched = f"Missing headers: {', '.join(missing_headers)}"
            finding_status = "Informational"
            confidence = "Low"
            points = 10
            proof_of_concept = f"Missing security headers: {', '.join(missing_headers)}"

        return {
            "matched": matched,
            "has_proof": has_proof,
            "is_vulnerable": has_proof and points > 0,
            "attack_type": attack_type,
            "pattern_matched": pattern_matched,
            "finding_status": finding_status,
            "confidence": confidence,
            "points": min(points, 45),
            "proof_of_concept": proof_of_concept or ("No vulnerability proof criteria met" if not has_proof else "Vulnerability proof verified"),
            "missing_headers": missing_headers,
            "cors_policy": {"allow_origin": allow_origin, "allow_credentials": allow_credentials},
            "response_diff": {
                "retry_after": retry_after,
                "status_changed": status_changed,
                "body_difference_ratio": body_difference_ratio,
                "size_delta": size_delta,
                "time_delta": round(time_delta, 4),
                "differential_signal": differential_signal,
            }
        }


if __name__ == "__main__":
    detector = SignatureDetector()
    sample_data = {
        "url": "http://localhost:5000/api/users?id=1' OR 1=1 --",
        "payload": "",
        "status_code": 200,
        "response_size": 120,
        "response_headers": {"Content-Type": "application/json"},
        "response_body": "{\"error\":\"SQLAlchemyError: syntax error at or near OR\"}"
    }
    result = detector.analyze(sample_data)
    print("\n[+] Confirmed Response Verification Test Result:")
    for k, v in result.items():
        print(f"  {k}: {v}")
