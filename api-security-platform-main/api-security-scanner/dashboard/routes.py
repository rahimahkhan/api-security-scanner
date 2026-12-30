import os
import json
import re
import sys
import secrets
import threading
from datetime import datetime, timedelta
from functools import wraps
from typing import Optional
from flask import Blueprint, render_template, request, jsonify, redirect, url_for, session, abort, current_app

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.logging_config import logger
from config.settings import (
    DASHBOARD_AUTH_ENABLED,
    CSRF_ENABLED,
    APP_VERSION,
)
from database.db import (
    save_scan_session, save_endpoint, save_finding, complete_scan_session,
    fail_scan_session, touch_scan_session, format_scan_eta,
    get_all_sessions, get_session_for_user, get_session_findings,
    get_finding_by_id, delete_session, delete_user, get_user_by_id,
    get_user_by_username, get_user_by_firebase_uid,
    get_or_create_firebase_user, update_user_name,
    register_session_write_hook, store_finding_stats, sweep_expired_sessions,
    begin_live_scan, list_users, set_user_role, set_user_disabled,
)
from database.models import parse_skipped_endpoints
from dashboard.auth_validators import (
    validate_signup_email, password_strength_error, EMAIL_RE)
from dashboard.firebase_auth import (
    firebase_web_config, firebase_configured, verify_firebase_token,
    delete_firebase_user,
)
from dashboard.results_grouping import (
    build_finding_stats, canonical_path, group_findings, summarize_findings,
    VULN_STATUSES, TOP_RISKS_COUNT, severity_key, select_top_risks
)
from dashboard.vuln_guide_content import GUIDE_CHECKS, get_check
from dashboard.friendly_attacks import (
    confirmed_attack_names, found_in_text, friendly_for, friendly_map,
    verdict_label,
)
from dashboard.verification_steps import verification_for, verification_map
from dashboard import assistant as assistant_engine
from dashboard.manual_verify import manual_verify_steps
from core.rate_limit import rate_limited, scan_limit, assistant_limit
from core.concurrency import request_stop
from core.target_validation import sanitize_url_for_storage


def __getattr__(name):
    """Lazy heavy imports (PEP 562).

    The scan pipeline (main -> detectors -> torch/joblib) used to be imported
    at blueprint import time, so EVERY app boot — and therefore every page
    view after a restart — paid seconds of torch import and hundreds of MB
    before the first response. The web layer only needs these inside the
    background scan worker and the target-validation calls, so resolve them
    on first use instead. Module-level __getattr__ also preserves the old
    contract for tests: monkeypatching dashboard.routes.run_pipeline sets
    the name in the module dict and shadows this hook.
    """
    if name == "run_pipeline":
        from main import run_pipeline
        globals()["run_pipeline"] = run_pipeline
        return run_pipeline
    if name == "validate_target_url":
        from core.target_validation import validate_target_url
        globals()["validate_target_url"] = validate_target_url
        return validate_target_url
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _get_run_pipeline():
    """Internal resolver (module __getattr__ does not serve in-module
    global lookups). Honors a monkeypatched module attribute first."""
    fn = globals().get("run_pipeline")
    if fn is None:
        from main import run_pipeline as fn
        globals()["run_pipeline"] = fn
    return fn


def _get_validate_target_url():
    fn = globals().get("validate_target_url")
    if fn is None:
        from core.target_validation import validate_target_url as fn
        globals()["validate_target_url"] = fn
    return fn

dashboard_bp = Blueprint("dashboard", __name__)

# A "running" scan whose worker heartbeat is older than this is considered
# dead (e.g. the process was restarted, killing the daemon thread) and is
# reaped as failed so the UI stops polling it forever.
STALE_SCAN_AFTER_SECONDS = 600
HEARTBEAT_INTERVAL_SECONDS = 60
# A "running" scan that made no progress for longer than this is considered
# stuck (the worker is alive — heartbeat is fresh — but wedged on one step)
# and is reaped as failed so the UI shows "Scan failed" instead of
# "Scan in progress..." forever. Must comfortably exceed the worst legitimate
# single-endpoint time (bounded by ENDPOINT_DISPATCH_TIMEOUT in main.py).
PROGRESS_STALL_AFTER_SECONDS = int(os.getenv("PROGRESS_STALL_AFTER_SECONDS", "900"))


def _authorization_confirmed(value) -> bool:
    if value is True:
        return True
    return isinstance(value, str) and value.strip().lower() in {"yes", "true", "1"}


def _scan_worker(target_url: str, session_id: int, extra_headers=None, imported_endpoints=None, max_endpoints=None) -> None:
    """Background thread entry point: run the pipeline against the pre-created session."""
    stop_heartbeat = threading.Event()

    def _heartbeat() -> None:
        while not stop_heartbeat.wait(HEARTBEAT_INTERVAL_SECONDS):
            try:
                touch_scan_session(session_id)
            except Exception:
                pass

    hb_thread = threading.Thread(target=_heartbeat, daemon=True, name=f"heartbeat-{session_id}")
    hb_thread.start()
    try:
        _get_run_pipeline()(target_url, return_session_id=True, session_id=session_id,
                     extra_headers=extra_headers, imported_endpoints=imported_endpoints,
                     max_endpoints=max_endpoints)
    except Exception as exc:  # never let the thread die silently
        logger.error(f"Background scan {session_id} crashed: {exc}")
        try:
            fail_scan_session(session_id, str(exc))
        except Exception:
            pass
    finally:
        stop_heartbeat.set()
        # A user-cancelled scan stays cancelled even if the worker just finished.
        # Ids are normalized to str on both sides: on the SQL backend the
        # worker's session id is an int while the cancel route receives a
        # URL string. Without this the check never matches on SQL.
        if str(session_id) in _cancelled_scans:
            try:
                fail_scan_session(session_id, "Cancelled by user", status="cancelled")
            except Exception:
                pass
        # The worker is done with this scan either way: drop it from the
        # cancelled set so the set can't grow unboundedly.
        _cancelled_scans.discard(str(session_id))


# Session ids the user asked to cancel. The worker checks this after the
# pipeline returns so a late finish can't resurrect a cancelled scan.
_cancelled_scans = set()


def _launch_background_scan(target_url: str, user_id=None, extra_headers=None, imported_endpoints=None, max_endpoints=None) -> int:
    """Create the session row immediately and run the scan in a daemon thread.

    Returns the session id at once so HTTP clients never block on (or time
    out during) a long scan.
    """
    sweep_expired_sessions()  # 24 h retention, throttled — ~free
    session_obj = save_scan_session(target_url=target_url, status="running", user_id=user_id)
    # Activate the in-memory live entry NOW, synchronously: the worker
    # thread takes a moment to import the pipeline and call
    # begin_live_scan itself, and polls landing in that window must
    # already be served from memory (zero database reads), not fall
    # back to the stub row.
    begin_live_scan(session_obj.id)
    _invalidate_sidebar_globals(user_id)
    thread = threading.Thread(
        target=_scan_worker,
        args=(target_url, session_obj.id, extra_headers, imported_endpoints, max_endpoints),
        daemon=True,
        name=f"scan-{session_obj.id}",
    )
    thread.start()
    logger.info(f"Launched background scan {session_obj.id} for {sanitize_url_for_storage(target_url)}")
    return session_obj.id


def reap_stale_scan(session_obj) -> bool:
    """Mark a 'running' scan as failed when its worker heartbeat went stale.

    Backend-agnostic: persists via fail_scan_session and mirrors the change
    onto the passed object. Returns True when the session was reaped.
    """
    if session_obj is None or getattr(session_obj, "status", None) != "running":
        return False
    heartbeat = getattr(session_obj, "updated_at", None) or session_obj.scan_start_time
    if heartbeat is None:
        return False
    if datetime.utcnow() - heartbeat > timedelta(seconds=STALE_SCAN_AFTER_SECONDS):
        fail_scan_session(session_obj.id,
                          f"no worker heartbeat for >{STALE_SCAN_AFTER_SECONDS}s")
        request_stop(session_obj.id)
        session_obj.status = "failed"
        session_obj.scan_end_time = datetime.utcnow()
        logger.warning(
            f"Reaped stale scan {session_obj.id}: no worker heartbeat for "
            f">{STALE_SCAN_AFTER_SECONDS}s; marked failed."
        )
        return True
    # Progress watchdog: the worker is alive (heartbeat fresh) but hasn't
    # recorded any progress for a long time — it's wedged. Fail honestly
    # instead of showing "Scan in progress..." forever.
    progress_ts = getattr(session_obj, "progress_updated_at", None)
    if progress_ts is not None:
        if datetime.utcnow() - progress_ts > timedelta(seconds=PROGRESS_STALL_AFTER_SECONDS):
            fail_scan_session(session_obj.id,
                              f"no progress for >{PROGRESS_STALL_AFTER_SECONDS}s")
            request_stop(session_obj.id)  # stop the wedged worker, not just the label
            session_obj.status = "failed"
            session_obj.scan_end_time = datetime.utcnow()
            logger.warning(
                f"Reaped stuck scan {session_obj.id}: no progress for "
                f">{PROGRESS_STALL_AFTER_SECONDS}s (last: done={session_obj.progress_done}/"
                f"{session_obj.progress_total} stage={session_obj.progress_stage!r}); marked failed."
            )
            return True
    return False


def get_or_create_csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def is_auth_enabled() -> bool:
    if "DASHBOARD_AUTH_ENABLED" in current_app.config:
        return bool(current_app.config["DASHBOARD_AUTH_ENABLED"])
    if current_app.config.get("TESTING"):
        # Existing tests exercise the UI without accounts; keep them green
        # unless a test opts into auth explicitly.
        return False
    return DASHBOARD_AUTH_ENABLED


def get_current_user_id():
    """Logged-in user's id, or None when auth is disabled / not logged in."""
    if not is_auth_enabled():
        return None
    return session.get("user_id")


def _record_guest_scan(session_id) -> None:
    """Bind a guest scan to this browser session when auth is enabled."""
    if is_auth_enabled() and get_current_user_id() is None:
        ids = list(session.get("guest_scan_ids") or [])
        if str(session_id) not in ids:
            ids.append(str(session_id))
        session["guest_scan_ids"] = ids[-20:]


def _can_access_scan(session_id, owner_id) -> bool:
    """Registered ownership, plus same-browser access for guest scans."""
    if not is_auth_enabled():
        return True
    user_id = get_current_user_id()
    if user_id is not None:
        return str(owner_id) == str(user_id)
    return owner_id is None and str(session_id) in (session.get("guest_scan_ids") or [])


def _visible_sessions():
    """Sessions the current visitor is allowed to see.

    Logged in -> own sessions. Logged out (auth on) -> none: never leak
    other users' scans to anonymous visitors. Auth disabled -> everything
    (legacy single-user mode).
    """
    user_id = get_current_user_id()
    if user_id is None and is_auth_enabled():
        return []
    return get_all_sessions(user_id)


def is_csrf_enabled() -> bool:
    if current_app.config.get("TESTING") and "CSRF_ENABLED" not in current_app.config:
        return False
    return current_app.config.get("CSRF_ENABLED", CSRF_ENABLED)


def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if is_auth_enabled():
            user_id = session.get("user_id")
            if user_id:
                _u = get_user_by_id(user_id)
                if _u is not None and getattr(_u, "disabled", False):
                    session.clear()
                    if request.path.startswith("/api/"):
                        return jsonify({"status": "error", "message": "Account disabled"}), 403
                    return redirect(url_for("dashboard.login"))
            if not session.get("user_id"):
                if request.path.startswith("/api/"):
                    return jsonify({"status": "error", "message": "Authentication required"}), 401
                return redirect(url_for("dashboard.login", next=request.path))
        return f(*args, **kwargs)
    return decorated_function


# The context processor below runs on EVERY rendered page. For a logged-in
# user it used to stream all of the user's sessions AND the findings of up
# to 10 sessions (on Firestore: dozens of document reads) on every single
# page view — the sidebar/alert data changes at most when a scan finishes,
# so a short per-user TTL cache removes nearly all of that cost while the
# sidebar stays at most ~15 s stale.
import time as _time_module

_globals_cache = {}
_GLOBALS_CACHE_TTL_SECONDS = 15.0


def _invalidate_sidebar_globals(user_id=None):
    """Drop cached sidebar data (on login, scan launch, delete, cancel).

    Without this, a short-TTL entry keyed by user id could outlive the
    event that changes it — e.g. serve a previous (deleted) account's
    zero-alert entry to a new account that reused the numeric id.
    """
    if user_id is None:
        _globals_cache.clear()
    else:
        for k in [k for k in _globals_cache if k.startswith(f"{user_id}:")]:
            _globals_cache.pop(k, None)


def _cached_sidebar_globals(user_id, username=None):
    # Keyed by id AND username: numeric ids can be reused after an account
    # is deleted, and a bare-id key would then serve the previous owner's
    # cached sidebar to the new account for up to the TTL.
    key = f"{user_id}:{username or ''}"
    now = _time_module.monotonic()
    hit = _globals_cache.get(key)
    if hit and now - hit[0] < _GLOBALS_CACHE_TTL_SECONDS:
        return hit[1], hit[2]
    # One bounded fetch serves both the recent list (5) and the alerts
    # build (10): previously this fetched ALL sessions twice (here and
    # again inside _build_alerts) on every cache miss.
    latest = get_all_sessions(user_id, limit=10)
    recent = latest[:5]
    try:
        alert_count = len(_build_alerts(user_id, sessions=latest))
    except Exception:
        alert_count = 0
    _globals_cache[key] = (now, recent, alert_count)
    return recent, alert_count


# ---------------------------------------------------------------------------
# API resilience (online retest finding, 2026-12-03): when the database
# layer threw during a heavy live scan, the DB-backed /api/* routes
# (demo login, session polling) returned Flask's bare HTML 500 page.
# JSON clients — including the results-page poller — cannot parse that,
# so a transient database outage looked like a frozen scan. API routes
# now always fail as JSON 503 with a retryable message; page routes keep
# their normal error pages.
# ---------------------------------------------------------------------------
from werkzeug.exceptions import HTTPException


@dashboard_bp.errorhandler(Exception)
def _api_error_handler(exc):
    if isinstance(exc, HTTPException):
        if exc.code and exc.code < 500:
            return exc
        if request.path.startswith("/api/"):
            logger.exception("API %s failed (HTTP %s)", request.path, exc.code)
            return jsonify({
                "status": "error",
                "message": "Service temporarily unavailable — please retry in a moment.",
            }), 503
        return exc
    if request.path.startswith("/api/"):
        logger.exception("API %s raised", request.path)
        return jsonify({
            "status": "error",
            "message": "Database temporarily unavailable — please retry in a moment.",
        }), 503
    raise exc


# Poll-path read-amplification guard: the results page polls
# /api/sessions/<id> every 2 s, and every poll used to stream EVERY
# finding document from the database (on Firestore: one billed read per
# finding per poll — a 500-finding scan polled for 10 minutes costs
# ~75k reads). While a scan is running, polls are served from a short
# per-session cache; progress granularity at human scale is unchanged.
_session_payload_cache = {}
_SESSION_PAYLOAD_TTL_SECONDS = 4.0


def _invalidate_session_payload(session_id):
    for k in [k for k in _session_payload_cache
              if k.startswith(f"{session_id}:")]:
        _session_payload_cache.pop(k, None)


# Write-invalidation (CI flake fix, 2026-12-03): every session-row write
# through database.db (progress update, completion, failure — from the
# scan worker thread or a route) drops this session's cached payload, so
# the next poll re-reads fresh state instead of serving up to 4 s of
# pre-write data. The cache still absorbs the polls BETWEEN writes.
register_session_write_hook(_invalidate_session_payload)


@dashboard_bp.context_processor
def inject_globals():
    user_id = get_current_user_id()
    if is_auth_enabled() and user_id is None:
        recent = []  # logged out: never leak other users' scans in the sidebar
        alert_count = 0
    else:
        recent, alert_count = _cached_sidebar_globals(
            user_id, session.get("username"))
    authed = bool(session.get("user_id")) or not is_auth_enabled()
    return dict(
        recent_sessions=recent,
        csrf_token=get_or_create_csrf_token,
        auth_enabled=is_auth_enabled(),
        is_authenticated=authed,
        current_username=session.get("username"),
        current_email=session.get("email"),
        is_admin=bool(session.get("is_admin")),
        app_version=APP_VERSION,
        alert_count=alert_count,
    )


def _session_finding_stats(session_obj):
    """Denormalized finding aggregates stored on the session at completion
    (data-usage pass, 2026-12-03): {"summary", "severity_counts",
    "critical_vuln", "critical_any"}.

    Returns None for sessions completed before the pass (or still
    running) — callers then fall back to streaming the findings, which
    yields identical numbers.
    """
    raw = getattr(session_obj, "finding_stats", None)
    if not raw:
        return None
    try:
        stats = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError):
        return None
    if not isinstance(stats, dict) or "summary" not in stats:
        return None
    return stats


def _maybe_backfill_stats(session_obj, finding_dicts):
    """Lazy backfill of finding_stats for legacy sessions.

    A session completed before the aggregates existed has them computed
    by whichever page just had to stream its findings anyway — and
    written back exactly once, so every later view of history,
    dashboard and alerts reads the aggregates off the session row
    (~1 read per listed session) instead of streaming its findings
    again. Sessions completed under the new architecture always carry
    stats already. Returns the stats dict, or None when not applicable
    (running session, stats already stored, or the write failed — a
    failed backfill must never break the page that triggered it).
    """
    if session_obj is None:
        return None
    if (getattr(session_obj, "status", None) or "complete") == "running":
        return None
    if _session_finding_stats(session_obj) is not None:
        return None
    try:
        stats = build_finding_stats(finding_dicts)
        if store_finding_stats(session_obj.id, json.dumps(stats)):
            return stats
    except Exception:
        logger.exception("finding_stats backfill failed for session %s",
                         getattr(session_obj, "id", "?"))
    return None


def _sweep_orphaned_scans() -> int:
    """Startup sweep: fail 'running' sessions no live worker owns.

    Live scans live in process memory (database/live_store) now, so a
    restart loses them; their stub rows would otherwise show 'running'
    until the 600 s staleness reaper notices. At startup this process
    owns no scans yet, so any running row whose heartbeat is older than
    the reaper's own window is an orphan — fail it honestly, now.
    Sessions owned by a live scan in THIS process (tests, dev servers
    creating a second app mid-scan) are skipped, and the age bar
    matches reap_stale_scan's so the sweep never condemns a scan the
    reaper would still consider alive. Best-effort: never breaks boot.
    """
    try:
        from database import live_store
        sessions = get_all_sessions(limit=50)
    except Exception:
        return 0
    now = datetime.utcnow()
    swept = 0
    for s in sessions:
        if (getattr(s, "status", None) or "") != "running":
            continue
        entry = live_store.get(s.id)
        if entry is not None and entry["active"]:
            continue
        heartbeat = getattr(s, "updated_at", None) \
            or getattr(s, "scan_start_time", None)
        if heartbeat is None:
            continue
        if getattr(heartbeat, "tzinfo", None) is not None:
            heartbeat = heartbeat.replace(tzinfo=None)
        if now - heartbeat > timedelta(seconds=STALE_SCAN_AFTER_SECONDS):
            try:
                fail_scan_session(
                    s.id, "Scan worker lost (application restart)")
                request_stop(s.id)
                swept += 1
            except Exception:
                pass
    if swept:
        logger.warning("Startup sweep failed %d orphaned scan(s)", swept)
    return swept


def _build_alerts(user_id, sessions=None):
    """Alert items derived from the user's recent scan sessions.

    Each alert: id, kind (badge class), label, message, when, url, action.
    Pure presentation over existing session rows — no new state.
    """
    alerts = []
    if user_id is None and is_auth_enabled():
        return []
    if sessions is None:
        sessions = get_all_sessions(user_id, limit=10)
    sessions = sessions[:10]
    for s in sessions:
        when = s.scan_start_time.strftime("%Y-%m-%d %H:%M") if s.scan_start_time else ""
        target = s.target_url
        if (s.status or "complete") in ("failed", "cancelled"):
            alerts.append({
                "id": f"failed-{s.id}", "kind": "failed",
                "label": "Cancelled" if s.status == "cancelled" else "Failed",
                "message": (f"Scan of {target} was cancelled."
                            if s.status == "cancelled" else
                            f"Scan of {target} could not reach the target."),
                "when": when, "url": url_for("dashboard.new_scan"), "action": "Try again",
            })
        elif (s.status or "complete") == "running":
            continue  # a running scan is progress, not an alert
        else:
            stats = _session_finding_stats(s)
            if stats is not None:
                critical = stats.get("critical_confirmed", 0)
            else:
                _findings = get_session_findings(s.id)
                critical = sum(
                    1 for f in _findings
                    if severity_key(f.severity) == "Critical"
                    and f.finding_status == "Confirmed"
                )
                _maybe_backfill_stats(
                    s, _finding_dicts(_findings, s.target_url))
            if critical:
                alerts.append({
                    "id": f"critical-{s.id}", "kind": "critical", "label": "Critical",
                    "message": f"Scan of {target} finished with {critical} confirmed critical finding{'s' if critical != 1 else ''}.",
                    "when": when, "url": url_for("dashboard.results", session_id=s.id), "action": "View results",
                })
            alerts.append({
                "id": f"scan-{s.id}", "kind": "scan", "label": "Scan",
                "message": f"Scan of {target} completed.",
                "when": when, "url": url_for("dashboard.results", session_id=s.id), "action": "View results",
            })
            alerts.append({
                "id": f"report-{s.id}", "kind": "report", "label": "Report",
                "message": f"Report for {target} is ready to download.",
                "when": when, "url": url_for("dashboard.reports"), "action": "Open reports",
            })
    return alerts


@dashboard_bp.before_request
def validate_csrf():
    get_or_create_csrf_token()
    if request.method in ["POST", "PUT", "DELETE", "PATCH"]:
        if not request.path.startswith("/api/"):
            if is_csrf_enabled():
                submitted_token = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
                expected_token = session.get("csrf_token")
                if not submitted_token or not expected_token or not secrets.compare_digest(str(submitted_token), str(expected_token)):
                    abort(400, description="CSRF token missing or invalid.")


# ---------------------------------------------------------------------------
# Firebase Authentication
# ---------------------------------------------------------------------------
# Identity lives in Firebase (email/password + Google sign-in via the Firebase
# JS SDK in the browser). The browser signs in with Firebase, then POSTs the
# Firebase ID token to /api/auth/session; this backend verifies the token with
# the Admin SDK and creates the server session. Password resets are handled
# entirely by Firebase (sendPasswordResetEmail in the browser) — the reset
# email and reset page are Firebase's, so this backend needs no reset code.

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _unique_username(base: str) -> str:
    """First available username derived from base (suffixes with a number)."""
    base = re.sub(r"[^A-Za-z0-9_.-]", "", base.replace(" ", "."))[:20] or "user"
    if len(base) < 3:
        base = (base + "user")[:20]
    candidate = base
    i = 0
    while get_user_by_username(candidate):
        i += 1
        candidate = f"{base}{i}"[:32]
    return candidate


@dashboard_bp.route("/login", methods=["GET"])
def login():
    # Always show the form (prototype behaviour), even with a live session:
    # a nav click must never silently auto-enter the dashboard.
    next_url = request.args.get("next") or url_for("dashboard.dashboard")
    if not next_url.startswith("/"):
        next_url = url_for("dashboard.dashboard")
    return render_template("login.html", next_url=next_url,
                           registered=request.args.get("registered") == "1",
                           firebase_config=firebase_web_config(),
                           firebase_configured=firebase_configured())


@dashboard_bp.route("/signup", methods=["GET"])
def signup():
    # Always show the form, even with a live session.
    return render_template("signup.html",
                           firebase_config=firebase_web_config(),
                           firebase_configured=firebase_configured())


@dashboard_bp.route("/forgot-password", methods=["GET"])
def forgot_password():
    return render_template("forgot_password.html",
                           firebase_config=firebase_web_config(),
                           firebase_configured=firebase_configured())


@dashboard_bp.route("/api/auth/session", methods=["POST"])
def firebase_session():
    """Exchange a verified Firebase ID token for a server session.

    Body (JSON): {"idToken": "<firebase id token>", "username": "<optional>"}.
    The username is only used the first time a Firebase user signs in.
    """
    if not is_auth_enabled():
        return jsonify({"status": "error", "message": "Authentication is disabled"}), 400
    data = request.get_json(silent=True) or {}
    id_token = (data.get("idToken") or "").strip()
    if not id_token:
        return jsonify({"status": "error", "message": "Missing sign-in token"}), 400
    try:
        claims = verify_firebase_token(id_token)
    except Exception as exc:
        logger.warning(f"Firebase ID token verification failed: {exc}")
        return jsonify({"status": "error", "message": "Invalid sign-in token — please sign in again"}), 401

    email = (claims.get("email") or "").strip()
    if not email:
        return jsonify({"status": "error", "message": "This sign-in has no email address"}), 400
    # Server-side enforcement of the email allow-list (the signup form also
    # checks this in JS, but the verified token email is authoritative here).
    email_error = validate_signup_email(email)
    if email_error:
        return jsonify({"status": "error", "message": email_error}), 400

    uid = claims["uid"]
    user = get_user_by_firebase_uid(uid)
    if user is None:
        username = (data.get("username") or "").strip()
        if username:
            if not USERNAME_RE.match(username):
                return jsonify({"status": "error", "message":
                                "Username must be 3-32 characters: letters, numbers, dot, dash, underscore."}), 400
            if get_user_by_username(username):
                return jsonify({"status": "error", "message": "That username is already taken."}), 400
        else:
            # Google sign-in (or any flow without a typed username): derive one.
            username = _unique_username(claims.get("name") or email.split("@")[0])
        # Optional display name from the signup form (falls back to Firebase).
        display_name = (data.get("name") or "").strip() or claims.get("name")
        user = get_or_create_firebase_user(
            uid, email, username,
            name=display_name, avatar_url=claims.get("picture"))
        logger.info(f"New dashboard user via Firebase: {username} ({email})")

    if getattr(user, "disabled", False):
        return jsonify({"status": "error", "message": "This account has been disabled."}), 403
    # Admin bootstrap: only emails listed server-side in
    # XPLOITER_ADMIN_EMAILS get the saved admin role. Signup data can
    # never self-assign it.
    admin_emails = {e.strip().lower() for e in os.environ.get("XPLOITER_ADMIN_EMAILS", "").split(",") if e.strip()}
    if email.strip().lower() in admin_emails and getattr(user, "role", "user") != "admin":
        set_user_role(user.id, "admin")
        user.role = "admin"
    if data.get("register_only"):
        # Signup registers first, then returns to Log in (finalized flow).
        return jsonify({"status": "ok", "registered": True,
                        "redirect": url_for("dashboard.login", registered=1)})
    session["user_id"] = user.id
    session["username"] = user.username
    session["email"] = user.email
    session["is_admin"] = getattr(user, "role", "user") == "admin"
    _invalidate_sidebar_globals(user.id)
    next_url = (data.get("next") or "").strip()
    if not next_url.startswith("/"):
        next_url = url_for("dashboard.dashboard")
    return jsonify({"status": "ok", "redirect": next_url})


@dashboard_bp.route("/api/auth/resolve", methods=["POST"])
def resolve_login_identifier():
    """Resolve an email-or-username login identifier to the account email.

    Firebase signs in with email+password, so a typed username has to be
    mapped to its email first. Returns {"email": ...} or an error.
    """
    if not is_auth_enabled():
        return jsonify({"status": "error", "message": "Authentication is disabled"}), 400
    data = request.get_json(silent=True) or {}
    identifier = (data.get("identifier") or "").strip()
    if not identifier:
        return jsonify({"status": "error", "message": "Enter your email or username."}), 400
    if "@" in identifier:
        email = identifier.lower()
        if not EMAIL_RE.match(email):
            return jsonify({"status": "error", "message": "That doesn't look like an email address."}), 400
        return jsonify({"status": "ok", "email": email})
    user = get_user_by_username(identifier)
    if user is None or not user.email:
        return jsonify({"status": "error", "message":
                        "No account found for that email or username."}), 404
    return jsonify({"status": "ok", "email": user.email})


@dashboard_bp.route("/logout")
def logout():
    session.pop("user_id", None)
    session.pop("username", None)
    session.pop("email", None)
    session.pop("is_admin", None)
    session.pop("authenticated", None)  # legacy key, harmless
    # The login/signup pages also sign out of the Firebase JS SDK client-side.
    return redirect(url_for("dashboard.index"))



@dashboard_bp.route("/")
def index():
    # Public front door: the landing page for visitors and signed-in users
    # alike (the sidebar "Home" link points here).
    return render_template("landing.html", active_page="landing")


@dashboard_bp.route("/new-scan")
def new_scan():
    return _render_new_scan()


def _render_new_scan():
    """Shared renderer for / and /new-scan."""
    user_id = get_current_user_id()
    running_scan = None
    for s in get_all_sessions(user_id):
        if (s.status or "complete") == "running":
            running_scan = s
            break
    return render_template("new_scan.html", running_scan=running_scan)


def _auth_headers_from_form():
    """Translate the New Scan auth fields into probe headers (or None).

    Returns None when auth type is "none"/empty so the pipeline behaves
    exactly as before.
    """
    auth_type = (request.form.get("auth_type") or "none").strip().lower()
    auth_value = (request.form.get("auth_value") or "").strip()
    if auth_type in ("", "none") or not auth_value:
        return None
    if auth_type == "bearer":
        return {"Authorization": f"Bearer {auth_value}"}
    if auth_type == "api_key":
        return {"X-API-Key": auth_value}
    if auth_type == "cookie":
        return {"Cookie": auth_value}
    return None


@dashboard_bp.route("/scan", methods=["POST"])
@rate_limited(limit=scan_limit(), scope="scan")
def start_scan():
    target_url = request.form.get("target_url")
    if not target_url:
        return redirect(url_for("dashboard.new_scan"))

    valid, normalized_or_reason = _get_validate_target_url()(target_url)
    if not valid:
        return f"Invalid target URL: {normalized_or_reason}", 400

    if not _authorization_confirmed(request.form.get("authorized")):
        return "Please confirm you are authorized to test this target.", 400
    if not _authorization_confirmed(request.form.get("test_environment_confirmed")):
        return "Please confirm this is a test or staging environment.", 400
    extra_headers = _auth_headers_from_form()
    imported_endpoints = None
    spec_file = request.files.get("openapi_file")
    if spec_file is not None and spec_file.filename:
        from core.openapi_import import parse_openapi_spec, OpenAPIImportError
        try:
            imported_endpoints = parse_openapi_spec(spec_file.read(), normalized_or_reason)
        except OpenAPIImportError as exc:
            return str(exc), 400
    max_endpoints = None
    try:
        budget = int(request.form.get("endpoint_budget") or 0)
        if budget > 0:
            max_endpoints = budget
    except (TypeError, ValueError):
        max_endpoints = None

    # Scans run in the background; the results page polls until completion.
    # extra_headers is only passed when set, so the monkeypatched launcher in
    # older tests (target_url, user_id=None) keeps working unchanged.
    launch_kwargs = {}
    if extra_headers:
        launch_kwargs["extra_headers"] = extra_headers
    if imported_endpoints:
        launch_kwargs["imported_endpoints"] = imported_endpoints
    if max_endpoints:
        launch_kwargs["max_endpoints"] = max_endpoints
    session_id = _launch_background_scan(normalized_or_reason, user_id=get_current_user_id(), **launch_kwargs)
    _record_guest_scan(session_id)
    return redirect(url_for("dashboard.results", session_id=session_id))


@dashboard_bp.route("/scan/<session_id>/cancel", methods=["POST"])
def cancel_scan(session_id):
    """Cancel a running scan: mark it cancelled so polling stops.

    The worker checks the cancelled set when the pipeline returns, so a
    late finish can't resurrect the session back to "complete".
    """
    session_obj = get_session_for_user(session_id, get_current_user_id())
    if not session_obj or not _can_access_scan(session_id, getattr(session_obj, "user_id", None)):
        return "Session not found", 404
    if session_obj.status != "running":
        return redirect(url_for("dashboard.results", session_id=session_id))
    # Normalized to str: the worker compares str(session id) too, so cancel
    # works on the SQL backend (int ids) as well as Firestore (string ids).
    _cancelled_scans.add(str(session_id))
    fail_scan_session(session_id, "Cancelled by user", status="cancelled")
    request_stop(session_id)  # tell the worker to stop launching/continuing endpoints
    return redirect(url_for("dashboard.results", session_id=session_id))

@dashboard_bp.route("/results/<session_id>")
def results(session_id):
    user_id = get_current_user_id()
    session_data = get_session_for_user(session_id, user_id)
    if not session_data or not _can_access_scan(session_id, getattr(session_data, "user_id", None)):
        return "Session not found", 404

    # If the worker died (restart/crash), the row would sit at "running"
    # forever and the progress banner would poll forever -- reap it.
    reap_stale_scan(session_data)

    findings = get_session_findings(session_id)

    # Group findings by endpoint for the Top Risks view (deduped,
    # scored, sorted). Raw findings stay untouched for charts/detail.
    finding_dicts = [{
        "id": f.id,
        "url": f.endpoint.url if f.endpoint else session_data.target_url,
        "method": f.endpoint.method if f.endpoint else "GET",
        "attack_type": f.attack_type,
        "severity": f.severity,
        "finding_status": f.finding_status,
        "risk_score": f.risk_score,
        "signature_score": getattr(f, "signature_score", 0.0) or 0.0,
        "ml_score": f.ml_score,
        "lstm_score": f.lstm_score,
        "recommendation": f.recommendation,
        "parameter": getattr(f, "parameter", "") or "",
        "signature_triggered": f.signature_triggered,
        "proof_detail": _proof_detail(f),
        # Legacy findings (stored before the payload column existed, or
        # read back from older payload formats) may not carry the
        # attribute at all — default instead of raising.
        "request_payload": getattr(f, "request_payload", "") or "",
        "response_status": f.response_status,
    } for f in findings]
    # Legacy completed session opened directly: its aggregates are
    # computed from these dicts on other pages anyway — backfill them
    # here too so history/dashboard stop streaming it (no-op when the
    # session already carries stats or is still running).
    _maybe_backfill_stats(session_data, finding_dicts)
    grouped = group_findings(finding_dicts)
    endpoint_groups = grouped["groups"]
    # Simple-view presentation fields (2026-12-03): friendly titles,
    # proper technical names, plain sentences, verdicts in words. The
    # grouped data itself is untouched — these are extra display keys
    # the Simple rendering reads; Technical view ignores them.
    all_vulns = [v for g in endpoint_groups for v in g["vulns"]]
    for v in all_vulns:
        info = friendly_for(v["attack_type"])
        v["friendly_title"] = info["friendly"]
        v["proper_name"] = info["name"]
        v["plain_sentence"] = info["sentence"]
        v["verdict_label"] = verdict_label(v["finding_status"])
        v["found_in_text"] = found_in_text(v.get("parameters") or [])
        n = v.get("finding_count") or 0
        v["tested_text"] = f"tested {n} ways" if n > 1 else ""
        # Verification steps are NOT computed here any more
        # (2026-12-06 UX round): the results list is compact — one
        # row per attack linking to the finding's verification view —
        # and finding_detail() computes the steps for the single
        # finding being verified. (PR #18 originally rendered the
        # blocks inline for every finding; with 60+ findings the page
        # became endless, which is why they moved.)
    confirmed_names = confirmed_attack_names(all_vulns)
    confirmed_problems = sum(
        1 for v in all_vulns if v["finding_status"] == "Confirmed")
    possible_problems = sum(
        1 for v in all_vulns if v["finding_status"] == "Suspected")
    # The single scoring rule: header numbers always match history/dashboard.
    scan_summary = summarize_findings(finding_dicts)
    # "Endpoints scanned" is the discovery count stored on the session —
    # the same number the progress bar used. (Endpoint ROWS are created
    # per probe and would inflate this into the hundreds.)
    total_endpoints = (getattr(session_data, "total_endpoints_found", None)
                       or len(session_data.endpoints or []))
    passed_count = max(0, total_endpoints - len(endpoint_groups))

    # Categorize stats for Chart.js
    severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    attack_counts = {}

    for f in findings:
        sev = severity_key(f.severity)
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        att = f.attack_type
        attack_counts[att] = attack_counts.get(att, 0) + 1

    return render_template(
        "results.html",
        session_data=session_data,
        skipped_endpoints=parse_skipped_endpoints(getattr(session_data, "skipped_endpoints", None)),
        findings=findings,
        severity_counts=severity_counts,
        attack_counts=attack_counts,
        progress_eta=format_scan_eta(session_data),
        endpoint_groups=endpoint_groups,
        top_risks=select_top_risks(endpoint_groups),
        group_summary=grouped["summary"],
        scan_summary=scan_summary,
        total_endpoints=total_endpoints,
        passed_count=passed_count,
        friendly_map=friendly_map(),
        verification_map=verification_map(),
        confirmed_names=confirmed_names,
        confirmed_problems=confirmed_problems,
        possible_problems=possible_problems,
    )

@dashboard_bp.route("/history")
def history():
    sweep_expired_sessions()  # 24 h retention, throttled — ~free
    user_id = get_current_user_id()
    sessions = _visible_sessions()
    # Reap dead "running" scans here too, so history never shows a scan
    # stuck "in progress" forever (the reaper is cheap: no-ops unless stale).
    for s in sessions:
        reap_stale_scan(s)
    q = (request.args.get("q") or "").strip().lower()
    severity = (request.args.get("severity") or "").strip()
    date = (request.args.get("date") or "").strip()
    if q:
        sessions = [s for s in sessions
                    if q in (s.target_url or "").lower() or q in str(s.id)]
    if severity:
        sessions = [s for s in sessions if (s.overall_severity or "") == severity]
    if date in ("today", "week", "month"):
        days = {"today": 1, "week": 7, "month": 30}[date]
        cutoff = datetime.utcnow() - timedelta(days=days)
        sessions = [s for s in sessions
                    if s.scan_start_time and s.scan_start_time >= cutoff]
    rows = []
    for s in sessions:
        stats = _session_finding_stats(s)
        if stats is not None:
            summary = stats["summary"]
        else:
            _dicts = _finding_dicts(get_session_findings(s.id), s.target_url)
            # Legacy session: this stream just paid for its aggregates —
            # store them so every later view is ~1 read for this row.
            backfilled = _maybe_backfill_stats(s, _dicts)
            summary = backfilled["summary"] if backfilled else summarize_findings(_dicts)
        rows.append({"session": s, "summary": summary})
    return render_template("history.html", rows=rows,
                           q=request.args.get("q") or "",
                           severity=severity, date=date)

def _proof_detail(finding):
    """Parse the stored proof JSON (2026-11-29 scoring audit).

    Returns the proof record dict, or None when the finding carries no
    proof (Suspected / Informational, or a pre-audit row).
    """
    raw = getattr(finding, "proof_detail", None)
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


@dashboard_bp.route("/finding/<finding_id>")
def finding_detail(finding_id):
    finding = get_finding_by_id(finding_id)
    user_id = get_current_user_id()
    if finding:
        owner_id = finding.session.user_id if finding.session else None
        # Guests (None) may only see findings from ownerless sessions;
        # logged-in users only their own. Never skip this check.
        if not _can_access_scan(getattr(finding, "session_id", None), owner_id):
            finding = None
    if finding:
        current_app.logger.info(
            "Finding %s scores: risk_score=%r, ml_score=%r, lstm_score=%r",
            finding.id,
            finding.risk_score,
            finding.ml_score,
            finding.lstm_score,
        )
    _proof = _proof_detail(finding) if finding else None
    _verify = None
    # Verification-view context (2026-12-06 UX round): this page IS the
    # dedicated verification view for one finding — friendly overview
    # wording, the session to go Back to, and Previous/Next neighbours
    # in the same session (results order: status first, then risk).
    _friendly = friendly_for(finding.attack_type) if finding else None
    _session_id = getattr(finding, "session_id", None) if finding else None
    _prev_id = _next_id = None
    if finding and _session_id is not None:
        def _rank(f):
            return (0 if f.finding_status == "Confirmed" else
                    1 if f.finding_status == "Suspected" else 2,
                    -(f.risk_score or 0), str(f.id))
        _siblings = sorted(get_session_findings(_session_id), key=_rank)
        _ids = [f.id for f in _siblings]
        if finding.id in _ids:
            _i = _ids.index(finding.id)
            _prev_id = _ids[_i - 1] if _i > 0 else None
            _next_id = _ids[_i + 1] if _i + 1 < len(_ids) else None
    if finding:
        _verify = verification_for({
            "attack_type": finding.attack_type,
            "url": finding.endpoint.url if finding.endpoint else "",
            "method": finding.endpoint.method if finding.endpoint else "GET",
            "parameter": getattr(finding, "parameter", "") or "",
            "request_payload": getattr(finding, "request_payload", "") or "",
            "proof_detail": _proof,
            "finding_status": finding.finding_status,
        })
    return render_template(
        "report.html",
        finding=finding,
        proof_detail=_proof,
        verify_simple=_verify["simple"] if _verify else None,
        verify_technical=_verify["technical"] if _verify else None,
        manual_steps=manual_verify_steps(
            finding.attack_type,
            finding.endpoint.url if finding and finding.endpoint else "",
            getattr(finding, "parameter", "") or "") if finding else [],
        friendly_title=_friendly["friendly"] if _friendly else None,
        proper_name=_friendly["name"] if _friendly else None,
        plain_sentence=_friendly["sentence"] if _friendly else None,
        verdict_text=verdict_label(finding.finding_status) if finding else None,
        session_id=_session_id,
        prev_finding_id=_prev_id,
        next_finding_id=_next_id,
        test_input=(getattr(finding, "request_payload", "") or "") if finding else "",
    )


@dashboard_bp.route("/finding")
def finding_latest():
    """Sidebar Finding Detail: most serious finding, or an honest empty state."""
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    best = None
    for sess in _visible_sessions()[:10]:
        for f in get_session_findings(sess.id):
            rank = (0 if f.finding_status == "Confirmed" else 1,
                    order.get(severity_key(f.severity), 4), -(f.risk_score or 0))
            if best is None or rank < best[0]:
                best = (rank, f)
    if best is None:
        return render_template("report.html", finding=None, proof_detail=None,
                               verify_simple=None, verify_technical=None,
                               manual_steps=[], empty_state=True,
                               friendly_title=None, proper_name=None,
                               plain_sentence=None, verdict_text=None,
                               session_id=None, prev_finding_id=None,
                               next_finding_id=None, test_input="")
    return redirect(url_for("dashboard.finding_detail", finding_id=best[1].id))

@dashboard_bp.route("/export/<session_id>")
def export_report(session_id):
    fmt = request.args.get("format", "pdf").lower()
    user_id = get_current_user_id()
    session_obj = get_session_for_user(session_id, user_id)
    if not session_obj or not _can_access_scan(session_id, getattr(session_obj, "user_id", None)):
        return "Session not found", 404
    # Guests may export human-readable PDF/HTML only; machine-readable
    # JSON/SARIF require a registered account.
    if is_auth_enabled() and user_id is None and fmt in ("json", "sarif"):
        return "Log in to export JSON or SARIF reports.", 403

    session_data = {
        "id": session_obj.id,
        "target_url": session_obj.target_url,
        "scan_start_time": session_obj.scan_start_time,
        "overall_risk_score": session_obj.overall_risk_score,
        "overall_severity": session_obj.overall_severity,
        "total_endpoints_found": session_obj.total_endpoints_found,
        "total_vulnerabilities_found": session_obj.total_vulnerabilities_found,
        "skipped_endpoints": parse_skipped_endpoints(getattr(session_obj, "skipped_endpoints", None))
    }

    # Canonical endpoint list for exports: endpoint ROWS are created per
    # probe (payload-bound URLs), so dedupe them to one entry per
    # canonical endpoint template, keeping one concrete example URL.
    from dashboard.results_grouping import canonical_path
    _seen_eps = {}
    for ep in session_obj.endpoints or []:
        _ckey = ((ep.method or "GET").upper(), canonical_path(ep.url or ""))
        if _ckey not in _seen_eps:
            _seen_eps[_ckey] = {"url": ep.url, "method": ep.method,
                                "path": _ckey[1]}
    endpoints_list = list(_seen_eps.values())
    findings = get_session_findings(session_id)
    findings_data = []
    for f in findings:
        findings_data.append({
            "id": f.id,
            "url": f.endpoint.url if f.endpoint else session_obj.target_url,
            "method": f.endpoint.method if f.endpoint else "GET",
            "parameter": getattr(f, "parameter", "") or "",
            "attack_type": f.attack_type,
            "finding_status": f.finding_status,
            # Scoring audit (2026-11-29): finding_status IS the confidence
            # field; proof_detail is the structured proof record.
            "confidence": f.finding_status,
            "proof_detail": _proof_detail(f),
            "severity": f.severity,
            "risk_score": f.risk_score,
            "signature_triggered": f.signature_triggered,
            "ml_score": f.ml_score,
            "lstm_score": f.lstm_score,
            "signature_score": getattr(f, "signature_score", 0.0) or 0.0,
            "recommendation": f.recommendation,
            # Verification steps in exports read the same record
            # (2026-12-06); getattr for legacy findings.
            "request_payload": getattr(f, "request_payload", "") or "",
            "response_status": f.response_status,
            "response_size": f.response_size,
            "response_time": f.response_time
        })

    from reports.pdf_generator import PDFReportGenerator
    from reports.json_exporter import JSONReportExporter
    from reports.html_exporter import HTMLReportExporter
    from reports.sarif_exporter import SARIFReportExporter
    from flask import send_file
    from dashboard.results_grouping import group_findings, select_top_risks, TOP_RISKS_COUNT

    grouped = group_findings(findings_data)
    top_risks = select_top_risks(grouped["groups"])
    # Order findings by their endpoint group's score so top risks come
    # first in every export (SARIF keeps the flat finding list).
    group_rank = {}
    for rank, g in enumerate(grouped["groups"]):
        for v in g["vulns"]:
            for fid in v["finding_ids"]:
                group_rank[fid] = rank
    findings_data.sort(key=lambda f: (group_rank.get(f["id"], 10**9), -(f["risk_score"] or 0)))

    if fmt == "json":
        exporter = JSONReportExporter()
        out_file = exporter.export(session_data, endpoints_list, findings_data,
                                   top_risks=top_risks,
                                   endpoint_groups=grouped["groups"])
        return send_file(out_file, as_attachment=True, download_name=f"scan_report_{session_id}.json")
    elif fmt == "html":
        exporter = HTMLReportExporter()
        out_file = exporter.export(session_data, findings_data, top_risks=top_risks,
                                   endpoint_groups=grouped["groups"])
        return send_file(out_file, as_attachment=True, download_name=f"scan_report_{session_id}.html")
    elif fmt == "sarif":
        # SARIF is intentionally finding-level: the format's results are
        # individual rule violations, so it keeps the flat list.
        exporter = SARIFReportExporter()
        out_file = exporter.export(session_data, findings_data)
        return send_file(out_file, as_attachment=True, download_name=f"scan_report_{session_id}.sarif")
    else:
        generator = PDFReportGenerator()
        out_file = generator.generate(session_data, findings_data, top_risks=top_risks,
                                      endpoint_groups=grouped["groups"])
        return send_file(out_file, as_attachment=True, download_name=f"scan_report_{session_id}.pdf")


@dashboard_bp.route("/delete_scan/<session_id>", methods=["POST"])
@login_required
def delete_scan(session_id):
    if not get_session_for_user(session_id, get_current_user_id()):
        return "Session not found", 404
    delete_session(session_id)
    _invalidate_sidebar_globals(get_current_user_id())
    return redirect(url_for("dashboard.history"))

# ---------------------------------------------------------
# New UI pages (wireframes): dashboard, targets, reports, alerts,
# settings, vulnerability guide, AI assistant, public pages.
# All read existing session rows; none change the scan pipeline.
# ---------------------------------------------------------

def _finding_dicts(findings, fallback_url=""):
    return [{
        "id": f.id,
        "url": f.endpoint.url if f.endpoint else fallback_url,
        "method": f.endpoint.method if f.endpoint else "GET",
        "attack_type": f.attack_type,
        "severity": f.severity,
        "finding_status": f.finding_status,
        "risk_score": f.risk_score,
        "signature_score": getattr(f, "signature_score", 0.0) or 0.0,
        "ml_score": f.ml_score,
        "lstm_score": f.lstm_score,
        "recommendation": f.recommendation,
        "parameter": getattr(f, "parameter", "") or "",
    } for f in findings]


def _current_user():
    return get_user_by_id(get_current_user_id())


@dashboard_bp.route("/dashboard")
def dashboard():
    sweep_expired_sessions()  # 24 h retention, throttled — ~free
    user_id = get_current_user_id()
    sessions = _visible_sessions()
    # Reap dead "running" scans here too, so the dashboard never shows a
    # scan stuck "in progress" forever (the reaper no-ops unless stale).
    for s in sessions:
        reap_stale_scan(s)

    scans_run = len(sessions)
    scored = [s for s in sessions if s.overall_risk_score is not None]
    avg_score = round(sum(s.overall_risk_score for s in scored) / len(scored), 1) if scored else 0
    last = sessions[0].scan_start_time if sessions and sessions[0].scan_start_time else None

    # Headline stats come from the per-session aggregates stored at
    # completion (data-usage pass): no findings are streamed just to
    # count them. Sessions without stored stats fall back to one stream
    # each, and those findings are reused for Top Endpoints below
    # (previously the first five sessions were streamed twice).
    critical_findings = 0
    severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    _findings_by_session = {}
    for s in sessions[:10]:
        stats = _session_finding_stats(s)
        if stats is not None:
            critical_findings += stats.get("critical_vuln", 0) or 0
            for _k, _v in (stats.get("severity_counts") or {}).items():
                severity_counts[_k] = severity_counts.get(_k, 0) + (_v or 0)
            continue
        _fs = get_session_findings(s.id)
        _findings_by_session[s.id] = _fs
        critical_findings += sum(
            1 for f in _fs
            if severity_key(f.severity) == "Critical" and (f.finding_status or "Informational") in VULN_STATUSES)
        for f in _fs:
            sev = severity_key(f.severity)
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        # Legacy session: the stream above just paid for its aggregates
        # — store them so no later view ever streams it again.
        _maybe_backfill_stats(s, _finding_dicts(_fs, s.target_url))

    trend = [s for s in sessions[:10] if s.scan_start_time][::-1]
    risk_over_time = {
        "labels": [s.scan_start_time.strftime("%m-%d") for s in trend],
        "scores": [round(s.overall_risk_score or 0, 1) for s in trend],
    }

    top_endpoints = []
    for s in sessions[:5]:
        _fs = _findings_by_session.get(s.id)
        if _fs is None:
            _fs = get_session_findings(s.id)
        top_endpoints.extend(_finding_dicts(_fs, s.target_url))
    top_endpoints = group_findings(top_endpoints)["groups"][:5]

    return render_template(
        "dashboard.html",
        stats={
            "scans_run": scans_run,
            "critical_findings": critical_findings,
            "avg_score": avg_score,
            "last_scan": last.strftime("%Y-%m-%d") if last else None,
        },
        severity_counts=severity_counts,
        risk_over_time=risk_over_time,
        top_endpoints=top_endpoints,
    )


@dashboard_bp.route("/compare")
def compare():
    user_id = get_current_user_id()
    ids = []
    for raw in request.args.getlist("ids"):
        for part in raw.split(","):
            part = part.strip()
            if part:
                ids.append(int(part) if part.isdigit() else part)
    compared = []
    for sid in ids[:4]:
        s = get_session_for_user(sid, user_id)
        if not s or not _can_access_scan(sid, getattr(s, "user_id", None)):
            continue
        findings = get_session_findings(sid)
        fd = _finding_dicts(findings, s.target_url)
        _maybe_backfill_stats(s, fd)
        compared.append({
            "session": s,
            "summary": summarize_findings(fd),
            "critical": sum(1 for f in fd if severity_key(f["severity"]) == "Critical" and f["finding_status"] in VULN_STATUSES),
            "high": sum(1 for f in fd if severity_key(f["severity"]) == "High" and f["finding_status"] in VULN_STATUSES),
        })
    return render_template("compare.html", compared=compared)


@dashboard_bp.route("/targets")
def targets():
    user_id = get_current_user_id()
    q = (request.args.get("q") or "").strip().lower()
    grouped = {}
    for s in _visible_sessions():
        key = (s.target_url or "").strip()
        if not key:
            continue
        g = grouped.setdefault(key, {"target_url": key, "scans_run": 0,
                                     "last_scan": None, "latest_score": 0,
                                     "severity": "Low", "latest_session_id": None})
        g["scans_run"] += 1
        if g["last_scan"] is None or (s.scan_start_time and s.scan_start_time > g["last_scan"]):
            g["last_scan"] = s.scan_start_time
            g["latest_score"] = s.overall_risk_score or 0
            g["severity"] = s.overall_severity or "Low"
            g["latest_session_id"] = s.id
    rows = sorted(grouped.values(), key=lambda r: r["last_scan"] or datetime.min, reverse=True)
    if q:
        rows = [r for r in rows if q in r["target_url"].lower()]
    return render_template("targets.html", targets=rows, q=request.args.get("q") or "")


@dashboard_bp.route("/reports")
def reports():
    user_id = get_current_user_id()
    sessions = [s for s in _visible_sessions()
                if (s.status or "complete") == "complete"]
    q = (request.args.get("q") or "").strip().lower()
    date = (request.args.get("date") or "").strip()
    if q:
        sessions = [s for s in sessions if q in (s.target_url or "").lower()]
    if date in ("today", "week", "month"):
        days = {"today": 1, "week": 7, "month": 30}[date]
        cutoff = datetime.utcnow() - timedelta(days=days)
        sessions = [s for s in sessions
                    if s.scan_start_time and s.scan_start_time >= cutoff]
    return render_template("reports.html", sessions=sessions,
                           q=request.args.get("q") or "", date=date)


@dashboard_bp.route("/notifications")
def alerts():
    return render_template("alerts.html", alerts=_build_alerts(get_current_user_id()))


@dashboard_bp.route("/account", methods=["GET", "POST"])
@login_required
def my_account():
    """My Account: user details, editable name, and data actions."""
    notice = None
    if request.method == "POST" and request.form.get("form") == "account":
        name = (request.form.get("name") or "").strip()
        if update_user_name(get_current_user_id(), name):
            notice = "Account name saved."
        else:
            notice = "Could not save \u2014 please try again."
    user = _current_user()
    scan_count = len(get_all_sessions(user.id)) if user else 0
    return render_template("account.html", user=user, notice=notice,
                           scan_count=scan_count,
                           firebase_config=firebase_web_config(),
                           firebase_configured=firebase_configured())


@dashboard_bp.route("/settings")
@login_required
def settings():
    notice = session.pop("settings_notice", None)
    return render_template("settings.html", notice=notice, user=_current_user(),
                           firebase_config=firebase_web_config(),
                           firebase_configured=firebase_configured(),
                           ai_live=(assistant_engine.engine_mode() == "live"),
                           ai_error=assistant_engine.last_llm_error())


@dashboard_bp.route("/settings/export")
@login_required
def export_my_data():
    """Download everything about the user's account as JSON (privacy)."""
    user = _current_user()
    sessions = get_all_sessions(get_current_user_id())
    data = {
        "user": {
            "username": user.username if user else None,
            "email": user.email if user else None,
            "name": user.name if user else None,
        },
        "sessions": [{
            "id": s.id,
            "target_url": s.target_url,
            "status": s.status,
            "scan_start_time": s.scan_start_time.isoformat() if s.scan_start_time else None,
            "scan_end_time": s.scan_end_time.isoformat() if s.scan_end_time else None,
            "overall_risk_score": s.overall_risk_score,
            "overall_severity": s.overall_severity,
            "total_endpoints_found": s.total_endpoints_found,
            "total_vulnerabilities_found": s.total_vulnerabilities_found,
        } for s in sessions],
    }
    return jsonify(data), 200, {
        "Content-Disposition": "attachment; filename=xploiter-my-data.json"}


@dashboard_bp.route("/settings/delete-scans", methods=["POST"])
@login_required
def delete_my_scans():
    for s in get_all_sessions(get_current_user_id()):
        delete_session(s.id)
    return redirect(url_for("dashboard.settings"))


@dashboard_bp.route("/settings/delete-account", methods=["POST"])
@login_required
def delete_my_account():
    user_id = get_current_user_id()
    user = get_user_by_id(user_id)
    firebase_uid = getattr(user, "firebase_uid", None) if user else None
    if firebase_uid and firebase_configured():
        try:
            delete_firebase_user(firebase_uid)
        except Exception:
            logger.exception("Identity deletion failed for user %s", user_id)
            session["settings_notice"] = (
                "Account deletion could not be completed. "
                "Your account and data have not been deleted; please try again."
            )
            return redirect(url_for("dashboard.settings"))
    delete_user(user_id)
    session.clear()
    return redirect(url_for("dashboard.landing"))


@dashboard_bp.route("/vuln-guide")
def vuln_guide():
    q = (request.args.get("q") or "").strip().lower()
    checks = [c for c in GUIDE_CHECKS
              if not q or q in c["title"].lower() or q in c["what"].lower()]
    slug = request.args.get("check") or ""
    active = get_check(slug) if slug else (checks[0] if checks else GUIDE_CHECKS[0])
    return render_template("vuln_guide.html", checks=checks, active=active,
                           q=request.args.get("q") or "")


@dashboard_bp.route("/ai-assistant")
@login_required
def ai_assistant():
    return render_template("ai_assistant.html",
                           prefill=(request.args.get("q") or "").strip() or None,
                           ai_mode=assistant_engine.engine_mode(),
                           show_ai_fab=False)


def _assistant_scan_context():
    """Short, honest summary of the latest completed scan (or None)."""
    visible = _visible_sessions()
    sessions = [s for s in visible
                if (s.status or "complete") == "complete"]
    if not sessions:
        return None
    s = sessions[0]
    findings = get_session_findings(s.id)
    types = sorted({f.attack_type for f in findings})
    status_counts = {
        status: sum(1 for f in findings if f.finding_status == status)
        for status in ("Confirmed", "Suspected", "Informational")
    }
    return (
        f"Latest completed scan: score {s.overall_risk_score}/100 "
        f"({s.overall_severity}), {s.total_vulnerabilities_found} findings "
        f"across {s.total_endpoints_found} endpoints. "
        f"Confirmed: {status_counts['Confirmed']}; "
        f"Suspected: {status_counts['Suspected']}; "
        f"Informational: {status_counts['Informational']}. "
        f"Finding types: {', '.join(types) if types else 'none'}."
    )


@dashboard_bp.route("/api/assistant/ask", methods=["POST"])
@login_required
@rate_limited(limit=assistant_limit(), scope="assistant")
def assistant_ask():
    data = request.get_json(silent=True) or {}
    question = (data.get("question") or "").strip()
    if not question:
        return jsonify({"status": "error", "message": "Ask a question first."}), 400
    language = (data.get("language") or "auto").strip().lower()
    if language not in ("auto", "en", "ur", "ar", "es"):
        language = "auto"
    scan_context = None
    if (data.get("context") or "latest") == "latest":
        scan_context = _assistant_scan_context()
    answer_html, actions = assistant_engine.answer(question, language, scan_context)
    return jsonify({"status": "ok", "answer_html": answer_html, "actions": actions})


@dashboard_bp.route("/api/findings/<finding_id>/ai-solution", methods=["POST"])
@login_required
@rate_limited(limit=assistant_limit(), scope="assistant")
def finding_ai_solution(finding_id):
    """AI remediation steps for one finding the current user may view."""
    finding = get_finding_by_id(finding_id)
    if not finding:
        return jsonify({"status": "error", "message": "Finding not found."}), 404
    owner_id = finding.session.user_id if finding.session else None
    if str(owner_id) != str(get_current_user_id()):
        return jsonify({"status": "error", "message": "Finding not found."}), 404

    data = request.get_json(silent=True) or {}
    language = (data.get("language") or "en").strip().lower()
    if language not in ("en", "ur", "ar", "es"):
        language = "en"

    endpoint = finding.endpoint
    endpoint_url = endpoint.url if endpoint else (
        finding.session.target_url if finding.session else "")
    finding_context = {
        "attack_type": finding.attack_type,
        "finding_status": finding.finding_status,
        "severity": finding.severity,
        "method": endpoint.method if endpoint else "GET",
        # Canonical path only: never send the target host, query string,
        # payload, proof text or response data to the AI provider.
        "path": canonical_path(endpoint_url or ""),
        "parameter": (getattr(finding, "parameter", "") or "")[:100],
        "recommendation": (finding.recommendation or "")[:500],
    }
    solution_html, engine = assistant_engine.solution_for_finding(
        finding_context, language)
    return jsonify({
        "status": "ok",
        "solution_html": solution_html,
        "engine": engine,
        "ai_mode": "live" if engine in ("gemini", "openai") else "offline",
    })



# ---------------------------------------------------------
# Admin (saved role, server-checked on every request).
# Admin manages users/scans only; it never changes scanner
# behaviour, findings or scores.
# ---------------------------------------------------------

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if is_auth_enabled():
            user = get_user_by_id(session.get("user_id"))
            if user is None or getattr(user, "role", "user") != "admin" or getattr(user, "disabled", False):
                abort(403)
            session["is_admin"] = True
        return f(*args, **kwargs)
    return decorated


@dashboard_bp.route("/admin")
@admin_required
def admin_overview():
    users = list_users()
    scans = get_all_sessions(limit=200)
    return render_template("admin.html", section="overview", users=users, scans=scans,
                           total_users=len(users),
                           active_users=sum(1 for u in users if not getattr(u, "disabled", False)),
                           admins=sum(1 for u in users if getattr(u, "role", "user") == "admin"),
                           total_scans=len(scans))


@dashboard_bp.route("/admin/users")
@admin_required
def admin_users():
    return render_template("admin.html", section="users", users=list_users(), scans=[])


@dashboard_bp.route("/admin/users/<user_id>/toggle-disabled", methods=["POST"])
@admin_required
def admin_toggle_disabled(user_id):
    target = get_user_by_id(user_id)
    if target is not None and str(target.id) != str(session.get("user_id")):
        set_user_disabled(target.id, not bool(getattr(target, "disabled", False)))
    return redirect(url_for("dashboard.admin_users"))


@dashboard_bp.route("/admin/scans")
@admin_required
def admin_scans():
    return render_template("admin.html", section="scans", users=[], scans=get_all_sessions(limit=200))


@dashboard_bp.route("/admin/scans/<session_id>/delete", methods=["POST"])
@admin_required
def admin_delete_scan(session_id):
    delete_session(session_id)
    return redirect(url_for("dashboard.admin_scans"))


# ---------------------------------------------------------
# Public pages (no login required)
# ---------------------------------------------------------

@dashboard_bp.route("/landing")
def landing():
    return render_template("landing.html", active_page="landing")


@dashboard_bp.route("/how-it-works")
def how_it_works():
    return render_template("how_it_works.html", active_page="how_it_works")


@dashboard_bp.route("/docs")
def docs():
    return render_template("docs.html", active_page="docs")


@dashboard_bp.route("/why-xploiter")
def why_xploiter():
    return render_template("why.html", active_page="why")


@dashboard_bp.route("/about")
def about():
    return render_template("about.html", active_page="about")


@dashboard_bp.route("/privacy")
def privacy():
    return render_template("privacy.html", active_page="privacy")


@dashboard_bp.route("/contact")
def contact():
    return render_template("contact.html", active_page="contact")


# ---------------------------------------------------------
# REST API Endpoints for Programmatic Client Access
# ---------------------------------------------------------

@dashboard_bp.route("/api/sessions", methods=["GET"])
def api_list_sessions():
    sessions = _visible_sessions()
    sessions_data = []
    for s in sessions:
        sessions_data.append({
            "id": s.id,
            "target_url": s.target_url,
            "scan_start_time": s.scan_start_time.isoformat() if s.scan_start_time else None,
            "scan_end_time": s.scan_end_time.isoformat() if s.scan_end_time else None,
            "overall_risk_score": s.overall_risk_score,
            "overall_severity": s.overall_severity,
            "total_endpoints_found": s.total_endpoints_found,
            "total_vulnerabilities_found": s.total_vulnerabilities_found
        })
    return jsonify({"status": "success", "sessions": sessions_data}), 200


@dashboard_bp.route("/api/sessions/<session_id>", methods=["GET"])
def api_get_session(session_id):
    user_id = get_current_user_id()
    session_obj = get_session_for_user(session_id, user_id)
    if not session_obj or not _can_access_scan(session_id, getattr(session_obj, "user_id", None)):
        return jsonify({"status": "error", "message": "Session not found"}), 404
    cache_key = f"{session_id}:{user_id}:{','.join(session.get('guest_scan_ids') or [])}"
    hit = _session_payload_cache.get(cache_key)
    if hit and _time_module.monotonic() - hit[0] < _SESSION_PAYLOAD_TTL_SECONDS:
        return jsonify(hit[1]), 200

    # Reap scans whose worker died, so API pollers see a terminal state.
    reap_stale_scan(session_obj)

    findings = get_session_findings(session_id)
    findings_data = []
    for f in findings:
        findings_data.append({
            "id": f.id,
            "url": f.endpoint.url if f.endpoint else session_obj.target_url,
            "method": f.endpoint.method if f.endpoint else "GET",
            "parameter": getattr(f, "parameter", "") or "",
            "attack_type": f.attack_type,
            "severity": f.severity,
            "risk_score": f.risk_score,
            "finding_status": f.finding_status,
            "confidence": f.finding_status,
            "proof_detail": _proof_detail(f),
            "signature_triggered": f.signature_triggered,
            "ml_score": f.ml_score,
            "lstm_score": f.lstm_score,
            "signature_score": getattr(f, "signature_score", 0.0) or 0.0,
            "recommendation": f.recommendation,
            # The live results view renders each finding's
            # verification steps from its own record (2026-12-06).
            # getattr: legacy findings may not carry the attribute.
            "request_payload": getattr(f, "request_payload", "") or "",
            "response_status": f.response_status,
            "response_size": f.response_size,
            "response_time": f.response_time
        })

    endpoints_data = [{"url": ep.url, "method": ep.method} for ep in session_obj.endpoints]

    payload = {
        "status": "success",
        "session": {
            "id": session_obj.id,
            "target_url": session_obj.target_url,
            "scan_start_time": session_obj.scan_start_time.isoformat() if session_obj.scan_start_time else None,
            "scan_end_time": session_obj.scan_end_time.isoformat() if session_obj.scan_end_time else None,
            "scan_status": getattr(session_obj, "status", "complete"),
            "overall_risk_score": session_obj.overall_risk_score,
            "overall_severity": session_obj.overall_severity,
            "total_endpoints_found": session_obj.total_endpoints_found,
            "total_vulnerabilities_found": session_obj.total_vulnerabilities_found,
            "progress_done": int(session_obj.progress_done or 0),
            "progress_total": int(session_obj.progress_total or 0),
            "progress_stage": session_obj.progress_stage or "",
            "progress_eta": format_scan_eta(session_obj),
            "skipped_endpoints": parse_skipped_endpoints(getattr(session_obj, "skipped_endpoints", None))
        },
        "endpoints": endpoints_data,
        "findings": findings_data
    }
    # Cache only while running: a completed payload is fetched once by the
    # results-page reload flow, and caching it could serve a stale body
    # after deletion/repair. Running payloads are the poll-amplified ones.
    if payload["session"]["scan_status"] == "running":
        _session_payload_cache[cache_key] = (
            _time_module.monotonic(), payload)
    return jsonify(payload), 200


@dashboard_bp.route("/api/sessions/<session_id>", methods=["DELETE"])
@login_required
def api_delete_session(session_id):
    if not get_session_for_user(session_id, get_current_user_id()):
        return jsonify({"status": "error", "message": "Session not found"}), 404
    _invalidate_session_payload(session_id)
    success = delete_session(session_id)
    if success:
        return jsonify({"status": "success", "message": f"Session {session_id} deleted"}), 200
    return jsonify({"status": "error", "message": "Session not found"}), 404


@dashboard_bp.route("/api/scan", methods=["POST"])
@rate_limited(limit=scan_limit(), scope="scan")
def api_trigger_scan():
    req_json = request.get_json(silent=True) or {}
    target_url = req_json.get("target_url") or request.form.get("target_url")
    if not target_url:
        return jsonify({"status": "error", "message": "target_url is required"}), 400

    valid, normalized_or_reason = _get_validate_target_url()(target_url)
    if not valid:
        return jsonify({"status": "error", "message": f"Invalid target_url: {normalized_or_reason}"}), 400
    authorized = req_json.get("authorized", request.form.get("authorized"))
    if not _authorization_confirmed(authorized):
        return jsonify({"status": "error", "message": "Please confirm you are authorized to test this target."}), 400
    test_environment_confirmed = req_json.get(
        "test_environment_confirmed", request.form.get("test_environment_confirmed"))
    if not _authorization_confirmed(test_environment_confirmed):
        return jsonify({"status": "error", "message": "Please confirm this is a test or staging environment."}), 400

    # Run in the background: return 202 immediately so long scans never hit
    # HTTP timeouts. Poll GET /api/sessions/<id> (scan_status) for completion.
    imported_endpoints = None
    if req_json.get("openapi_spec") is not None:
        from core.openapi_import import parse_openapi_spec, OpenAPIImportError
        try:
            imported_endpoints = parse_openapi_spec(req_json["openapi_spec"], normalized_or_reason)
        except OpenAPIImportError as exc:
            return jsonify({"status": "error", "message": str(exc)}), 400
    launch_kwargs = {"imported_endpoints": imported_endpoints} if imported_endpoints else {}
    session_id = _launch_background_scan(normalized_or_reason, user_id=get_current_user_id(), **launch_kwargs)
    _record_guest_scan(session_id)
    return jsonify({
        "status": "accepted",
        "message": "Scan started in background; poll the session until scan_status is complete.",
        "session_id": session_id,
        "target_url": sanitize_url_for_storage(normalized_or_reason),
        "status_url": url_for("dashboard.api_get_session", session_id=session_id),
        "results_url": url_for("dashboard.results", session_id=session_id),
        "sarif_url": url_for("dashboard.export_report", session_id=session_id, format="sarif"),
    }), 202
