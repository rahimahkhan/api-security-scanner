"""Database backend dispatcher.

DB_BACKEND=firestore  -> Google Cloud Firestore (NoSQL), via database/firestore_db.py
anything else         -> SQL (SQLite/Postgres/MySQL), via database/sql_db.py

Both backends expose the same function names, so every `from database.db
import ...` keeps working unchanged. Firestore document IDs are strings;
the SQL backend keeps integer IDs.

Data-architecture redesign (2026-12-03): this dispatcher is also where
the live-scan architecture lives. While a scan runs, its endpoints,
findings and progress are kept in process memory (database/live_store)
and served from there — a running scan costs ZERO database reads and
zero per-finding writes. Persistence happens as: one session stub at
start (the backend's save_scan_session), coalesced progress writes
(stage-phase change / slow interval / final counter), and ONE result
payload at completion or failure (backend.persist_scan_result +
database/result_payload). Sessions that never become live scans
(bookkeeping flows, direct test seeding) keep the exact legacy
write-through behavior, and sessions stored in the legacy per-finding
shape remain readable forever (the payload path is additive).
"""
import json
import os
import re
import time
from datetime import datetime, timedelta
from types import SimpleNamespace

if os.getenv("DB_BACKEND", "").strip().lower() == "firestore":
    from database.firestore_db import *  # noqa: F401,F403
    from database import firestore_db as _backend
else:
    from database.sql_db import *  # noqa: F401,F403
    from database import sql_db as _backend

from config.logging_config import logger
from database import live_store, result_payload
from core.target_validation import sanitize_url_for_storage, sanitize_urls_in_text

# ---------------------------------------------------------------------------
# Session-write hooks (CI flake fix, 2026-12-03).
#
# The results-page poll cache (dashboard.routes) serves /api/sessions/<id>
# from a 4 s per-session cache while a scan runs. Without invalidation, a
# poll landing right after a progress write could serve the pre-write
# payload for up to the TTL — in production a beat of stale progress, in
# CI a hard failure (test_api_session_exposes_progress_fields read
# progress_done=0 after writing 2 when a recycled session id collided
# with a stale cache entry).
#
# The session-row writes therefore notify registered hooks, and the
# routes layer registers its cache invalidator. The cache then only
# absorbs polls BETWEEN writes; the first poll after any write is always
# fresh, on both backends (the wrappers live here, above the backends).
# ---------------------------------------------------------------------------
_session_write_hooks = []


def register_session_write_hook(fn) -> None:
    """Register fn(session_id), called after every session-row write."""
    if fn not in _session_write_hooks:
        _session_write_hooks.append(fn)


def _notify_session_write(session_id) -> None:
    for fn in list(_session_write_hooks):
        try:
            fn(session_id)
        except Exception:
            pass  # a broken hook must never break the write path


# ---------------------------------------------------------------------------
# Completed-result payload cache.
#
# A completed session's payload is immutable, and the session document
# fetch (get_session_for_user / get_all_sessions) already carries the
# payload string on Firestore and SQL alike — so the first fetch primes
# this cache and get_session_findings then costs ZERO extra reads for a
# typical (single-document) result. Invalidated on delete / terminal
# transitions via the session-write path below.
# ---------------------------------------------------------------------------
_payload_cache = {}
_PAYLOAD_CACHE_MAX = 32


def _cache_payload(session_id, payload) -> None:
    key = str(session_id)
    _payload_cache.pop(key, None)
    _payload_cache[key] = payload
    while len(_payload_cache) > _PAYLOAD_CACHE_MAX:
        _payload_cache.pop(next(iter(_payload_cache)))


def _prime_payload_cache(session_ns) -> None:
    """Cache the payload a fetched session row already carries."""
    raw = getattr(session_ns, "results_payload", None)
    if not raw:
        return
    if int(getattr(session_ns, "results_chunks", 0) or 0) > 0:
        return  # multi-document payload: the load path fetches chunks
    payload = result_payload.parse_payload(raw)
    if payload is not None:
        _cache_payload(session_ns.id, payload)


# Terminal snapshots: the persist call knows the session's final state,
# so the poll that observes completion (and the results page opened
# right after) can be served without re-reading the row just written.
# Immutable once stored; evicted on delete. Capped like the payload
# cache.
_terminal_sessions = {}
_TERMINAL_CACHE_MAX = 32


def _cache_terminal(session_id, ns) -> None:
    key = str(session_id)
    _terminal_sessions.pop(key, None)
    _terminal_sessions[key] = ns
    while len(_terminal_sessions) > _TERMINAL_CACHE_MAX:
        _terminal_sessions.pop(next(iter(_terminal_sessions)))


def _load_payload(session_id):
    """The session's stored payload dict, or None (legacy session)."""
    key = str(session_id)
    if key in _payload_cache:
        return _payload_cache[key]
    raw = _backend.load_result_payload(session_id)
    if not raw:
        return None
    payload = result_payload.parse_payload(raw)
    if payload is not None:
        _cache_payload(session_id, payload)
    return payload


def _attach_payload(session_ns):
    """Prime the payload cache from a fetched session row and, when the
    payload is the session's result form, expose its endpoints on the
    row (the legacy endpoints collection/rows are empty for payload
    sessions)."""
    if session_ns is None:
        return None
    _prime_payload_cache(session_ns)
    payload = _payload_cache.get(str(session_ns.id))
    if payload is None and int(getattr(session_ns, "results_chunks", 0) or 0) > 0:
        payload = _load_payload(session_ns.id)
    if payload is not None and not getattr(session_ns, "endpoints", None):
        eps = result_payload.payload_endpoints(payload)
        if hasattr(session_ns, "_sa_instance_state"):
            # SQLAlchemy relationship collections only accept mapped
            # instances; build detached Endpoint objects (never
            # flushed — the backend session is already closed).
            from database.models import Endpoint
            session_ns.endpoints = [
                Endpoint(url=ep["url"], method=ep["method"]) for ep in eps
            ]
        else:
            session_ns.endpoints = [
                SimpleNamespace(url=ep["url"], method=ep["method"])
                for ep in eps
            ]
    return session_ns


# ---------------------------------------------------------------------------
# Live-session views
# ---------------------------------------------------------------------------

def _live_session_ns(entry):
    """A session-shaped namespace built entirely from memory."""
    snap = live_store.snapshot(entry["session_id"])
    ns = SimpleNamespace(
        id=snap["session_id"],
        target_url=snap["target_url"],
        user_id=snap["user_id"],
        status=snap["status"],
        scan_start_time=snap["scan_start_time"],
        scan_end_time=snap["scan_end_time"],
        total_endpoints_found=snap["total_endpoints_found"],
        total_vulnerabilities_found=snap["total_vulnerabilities_found"],
        overall_risk_score=snap["overall_risk_score"],
        overall_severity=snap["overall_severity"],
        progress_done=snap["progress_done"],
        progress_total=snap["progress_total"],
        progress_stage=snap["progress_stage"],
        progress_updated_at=snap["progress_updated_at"],
        updated_at=snap["updated_at"],
        finding_stats=snap["finding_stats"],
        skipped_endpoints=snap["skipped_endpoints"],
        endpoints=[SimpleNamespace(url=ep["url"], method=ep["method"])
                   for ep in snap["endpoints"]],
    )
    return ns


def begin_live_scan(session_id) -> None:
    """Mark a created session as a real running scan: from here its
    endpoints/findings/progress live in memory until it terminates.
    Called by the scan pipeline (and implicitly by the first
    save_endpoint/save_finding for the session)."""
    live_store.activate(session_id)


# ---------------------------------------------------------------------------
# Session creation / deletion
# ---------------------------------------------------------------------------

def save_scan_session(*args, **kwargs):
    if "target_url" in kwargs:
        kwargs["target_url"] = sanitize_url_for_storage(kwargs["target_url"])
    elif args:
        args = (sanitize_url_for_storage(args[0]),) + args[1:]
    result = _backend.save_scan_session(*args, **kwargs)
    target_url = kwargs.get("target_url") or (args[0] if args else "")
    live_store.register(
        result.id,
        target_url=target_url,
        user_id=kwargs.get("user_id"),
        status=kwargs.get("status", "running"),
        scan_start_time=getattr(result, "scan_start_time", None),
    )
    # A freshly created session can recycle a just-deleted session's id
    # (SQLite rowid reuse); drop any payload a predecessor left cached
    # under this id so the new session never inherits it.
    _payload_cache.pop(str(result.id), None)
    _terminal_sessions.pop(str(result.id), None)
    _notify_session_write(result.id)
    return result


def delete_session(session_id) -> bool:
    live_store.drop(session_id)
    _payload_cache.pop(str(session_id), None)
    _terminal_sessions.pop(str(session_id), None)
    result = _backend.delete_session(session_id)
    _notify_session_write(session_id)
    return result


# ---------------------------------------------------------------------------
# Endpoints & findings: memory while a scan is live, backend otherwise
# ---------------------------------------------------------------------------

def save_endpoint(session_id, url: str, method: str = "GET"):
    url = sanitize_url_for_storage(url)
    entry = live_store.get(session_id)
    if entry is None:
        return _backend.save_endpoint(session_id, url, method)
    live_store.activate(session_id)
    idx = live_store.add_endpoint(session_id, url, method)
    return SimpleNamespace(
        id=result_payload.endpoint_id(session_id, idx),
        session_id=session_id,
        url=url,
        method=(method or "GET").upper(),
        created_at=datetime.utcnow(),
    )


def save_finding(
    session_id,
    endpoint_id,
    attack_type: str,
    severity: str,
    risk_score: float,
    finding_status: str = "Informational",
    signature_triggered: str = "",
    ml_score: float = 0.0,
    lstm_score: float = 0.0,
    signature_score: float = 0.0,
    recommendation: str = "",
    request_payload: str = "",
    response_status: int = 200,
    response_size: int = 0,
    response_time: float = 0.0,
    proof_detail=None,
    parameter: str = "",
):
    proof_detail = sanitize_urls_in_text(proof_detail)
    entry = live_store.get(session_id)
    if entry is None:
        return _backend.save_finding(
            session_id, endpoint_id, attack_type, severity, risk_score,
            finding_status=finding_status,
            signature_triggered=signature_triggered, ml_score=ml_score,
            lstm_score=lstm_score, signature_score=signature_score,
            recommendation=recommendation, request_payload=request_payload,
            response_status=response_status, response_size=response_size,
            response_time=response_time, proof_detail=proof_detail,
            parameter=parameter)
    # Resolve the endpoint reference to a live-store index. References
    # minted by this dispatcher's save_endpoint parse back directly; a
    # bare integer index is also accepted. Anything else belongs to a
    # backend-owned endpoint row — fall through to the backend so the
    # finding is never lost.
    ep_index = None
    parsed = result_payload.parse_endpoint_id(endpoint_id) \
        if isinstance(endpoint_id, str) else None
    if parsed is not None and parsed[0] == str(session_id):
        ep_index = parsed[1]
    elif isinstance(endpoint_id, int) and \
            0 <= endpoint_id < len(entry["endpoints"]):
        ep_index = endpoint_id
    if ep_index is None:
        return _backend.save_finding(
            session_id, endpoint_id, attack_type, severity, risk_score,
            finding_status=finding_status,
            signature_triggered=signature_triggered, ml_score=ml_score,
            lstm_score=lstm_score, signature_score=signature_score,
            recommendation=recommendation, request_payload=request_payload,
            response_status=response_status, response_size=response_size,
            response_time=response_time, proof_detail=proof_detail,
            parameter=parameter)
    live_store.activate(session_id)
    finding = {
        "attack_type": attack_type,
        "severity": severity,
        "risk_score": float(risk_score or 0.0),
        "finding_status": finding_status,
        "signature_triggered": signature_triggered,
        "ml_score": float(ml_score or 0.0),
        "lstm_score": float(lstm_score or 0.0),
        "signature_score": float(signature_score or 0.0),
        "recommendation": recommendation,
        "request_payload": request_payload,
        "parameter": parameter or "",
        "response_status": response_status,
        "response_size": response_size,
        "response_time": response_time,
        "proof_detail": proof_detail,
        "created_at": datetime.utcnow(),
        "endpoint_index": ep_index,
    }
    idx = live_store.add_finding(session_id, finding)
    return result_payload.finding_namespace(
        finding, session_id, idx, live_store.endpoints(session_id),
        entry["target_url"])


def get_session_findings(session_id):
    entry = live_store.get(session_id)
    if entry is not None and entry["active"]:
        snap = live_store.snapshot(session_id)
        return result_payload.findings_to_namespaces(
            snap["findings"], session_id, snap["endpoints"],
            snap["target_url"])
    payload = _load_payload(session_id)
    if payload is not None:
        return result_payload.findings_to_namespaces(
            payload, session_id, result_payload.payload_endpoints(payload))
    return _backend.get_session_findings(session_id)


def get_finding_by_id(finding_id):
    parsed = result_payload.parse_finding_id(finding_id) \
        if isinstance(finding_id, str) else None
    if parsed is not None:
        sid_str, _idx = parsed
        for ns in get_session_findings(sid_str):
            if ns.id == finding_id:
                ns.session = _backend.get_session(sid_str)
                return ns
        return None
    return _backend.get_finding_by_id(finding_id)


# ---------------------------------------------------------------------------
# Session fetches: memory for live scans (zero reads), backend + payload
# priming otherwise
# ---------------------------------------------------------------------------

def get_session(session_id):
    """Internal fetch without an ownership check — for the scan worker only.
    Web routes MUST use get_session_for_user."""
    terminal = _terminal_sessions.get(str(session_id))
    if terminal is not None:
        return _attach_payload(terminal)
    entry = live_store.get(session_id)
    if entry is not None and entry["active"]:
        return _live_session_ns(entry)
    return _attach_payload(_backend.get_session(session_id))


def get_session_for_user(session_id, user_id):
    """Fetch one session only if it belongs to the given user (else None).

    A logged-out visitor (user_id None) may only see sessions that also
    have no owner — never another user's scans.
    """
    terminal = _terminal_sessions.get(str(session_id))
    if terminal is not None:
        if str(terminal.user_id) != str(user_id):
            return None
        return _attach_payload(terminal)
    entry = live_store.get(session_id)
    if entry is not None and entry["active"]:
        # Same ownership rule as the backends (guests match only
        # ownerless sessions), evaluated on the in-memory record.
        if str(entry["user_id"]) != str(user_id):
            return None
        return _live_session_ns(entry)
    return _attach_payload(_backend.get_session_for_user(session_id, user_id))


def get_all_sessions(user_id=None, limit=None):
    sessions = _backend.get_all_sessions(user_id, limit=limit)
    for s in sessions:
        _prime_payload_cache(s)
    return sessions


# ---------------------------------------------------------------------------
# Progress & heartbeat: memory always; database writes coalesced for
# live scans (stage-phase change, a slow interval, or the final count)
# ---------------------------------------------------------------------------
_PROGRESS_MIN_INTERVAL_SECONDS = 180.0
_TOUCH_MIN_INTERVAL_SECONDS = 300.0


def _stage_phase(stage):
    """The stage's identity with volatile counters removed, so
    'Discovering pages (12 endpoints found)' and '(13 endpoints found)'
    count as the SAME phase and don't each force a database write."""
    return re.sub(r"\d+", "#", stage or "")


def update_scan_progress(session_id, done=None, total=None, stage=None) -> None:
    entry = live_store.get(session_id)
    if entry is None:
        return _backend.update_scan_progress(
            session_id, done=done, total=total, stage=stage)
    live_store.set_progress(session_id, done=done, total=total, stage=stage)
    if not entry["active"]:
        # Bookkeeping flow (no running scan): exact legacy write-through.
        _backend.update_scan_progress(
            session_id, done=done, total=total, stage=stage)
        _notify_session_write(session_id)
        return
    now = time.monotonic()
    phase = _stage_phase(entry["progress_stage"])
    write = (
        entry["last_progress_write"] == 0.0
        or phase != entry["last_progress_phase"]
        or now - entry["last_progress_write"] >= _PROGRESS_MIN_INTERVAL_SECONDS
        or (entry["progress_total"] > 0
            and entry["progress_done"] >= entry["progress_total"])
    )
    if write:
        _backend.update_scan_progress(
            session_id,
            done=entry["progress_done"],
            total=entry["progress_total"],
            stage=entry["progress_stage"],
        )
        entry["last_progress_write"] = now
        entry["last_progress_phase"] = phase
        if entry["total_endpoints_dirty"]:
            _backend.set_session_total_endpoints(
                session_id, entry["total_endpoints_found"])
            entry["total_endpoints_dirty"] = False
        _notify_session_write(session_id)


def touch_scan_session(session_id) -> None:
    """Heartbeat: memory immediately; the database touch (the stale-scan
    reaper's input) is throttled — the reaper's window is 600 s, so a
    300 s cadence keeps a live scan's row permanently fresh at ~2
    writes per 10-minute scan."""
    entry = live_store.get(session_id)
    if entry is None or not entry["active"]:
        return _backend.touch_scan_session(session_id)
    live_store.heartbeat(session_id)
    now = time.monotonic()
    if now - entry["last_touch_write"] >= _TOUCH_MIN_INTERVAL_SECONDS:
        entry["last_touch_write"] = now
        _backend.touch_scan_session(session_id)


def set_session_total_endpoints(session_id, count) -> None:
    entry = live_store.get(session_id)
    if entry is not None and entry["active"]:
        # Memory now; flushed to the row by the next progress write.
        live_store.set_total_endpoints(session_id, count)
        return
    return _backend.set_session_total_endpoints(session_id, count)


# ---------------------------------------------------------------------------
# Terminal transitions: persist ONE result payload, then drop the
# in-memory state. The legacy per-finding rows are never written for a
# live scan.
# ---------------------------------------------------------------------------

def _persist_terminal(session_id, status, overall_risk_score=None,
                      overall_severity=None, total_vulnerabilities=None,
                      skipped_endpoints=None, finding_stats=None):
    """Persist the live entry's payload + terminal fields in one
    backend operation. Returns a session-shaped namespace."""
    snap = live_store.snapshot(session_id)
    payload = result_payload.build_payload(snap["endpoints"], snap["findings"])
    payload_str = result_payload.serialize_payload(payload)
    _backend.persist_scan_result(
        session_id, payload_str, status=status,
        overall_risk_score=overall_risk_score,
        overall_severity=overall_severity,
        total_vulnerabilities=total_vulnerabilities,
        skipped_endpoints=skipped_endpoints,
        finding_stats=finding_stats)
    _cache_payload(session_id, payload)
    terminal = SimpleNamespace(
        id=session_id, status=status,
        target_url=snap["target_url"], user_id=snap["user_id"],
        scan_start_time=snap["scan_start_time"],
        scan_end_time=datetime.utcnow(),
        total_endpoints_found=snap["total_endpoints_found"],
        total_vulnerabilities_found=(
            total_vulnerabilities if total_vulnerabilities is not None
            else snap["total_vulnerabilities_found"]),
        overall_risk_score=(
            overall_risk_score if overall_risk_score is not None
            else snap["overall_risk_score"]),
        overall_severity=(
            overall_severity if overall_severity is not None
            else snap["overall_severity"]),
        progress_done=snap["progress_done"],
        progress_total=snap["progress_total"],
        progress_stage=snap["progress_stage"],
        progress_updated_at=snap["progress_updated_at"],
        updated_at=datetime.utcnow(),
        finding_stats=finding_stats,
        skipped_endpoints=skipped_endpoints,
        endpoints=[SimpleNamespace(url=ep["url"], method=ep["method"])
                   for ep in snap["endpoints"]],
    )
    _cache_terminal(session_id, terminal)
    live_store.drop(session_id)
    _notify_session_write(session_id)
    return terminal


def complete_scan_session(session_id, overall_risk_score: float,
                          overall_severity: str, total_vulnerabilities: int,
                          skipped_endpoints=None, finding_stats=None):
    entry = live_store.get(session_id)
    if entry is not None and (entry["active"] or entry["findings"]
                              or entry["endpoints"]):
        return _persist_terminal(
            session_id, "complete",
            overall_risk_score=overall_risk_score,
            overall_severity=overall_severity,
            total_vulnerabilities=total_vulnerabilities,
            skipped_endpoints=skipped_endpoints,
            finding_stats=finding_stats)
    result = _backend.complete_scan_session(
        session_id, overall_risk_score, overall_severity,
        total_vulnerabilities, skipped_endpoints=skipped_endpoints,
        finding_stats=finding_stats)
    _notify_session_write(session_id)
    return result


def clear_live_results(session_id) -> None:
    live_store.clear_results(session_id)


def fail_scan_session(session_id, error: str = "", status: str = "failed"):
    """Mark a background scan as failed so the UI stops polling it.
    A live scan's partial findings are persisted as its result payload
    first, exactly as the legacy incremental writes used to leave them
    visible on the results page."""
    entry = live_store.get(session_id)
    if entry is not None and (entry["active"] or entry["findings"]
                              or entry["endpoints"]):
        if error:
            logger.error(f"Scan session {session_id} failed: {error}")
        return _persist_terminal(session_id, status)
    result = _backend.fail_scan_session(session_id, error, status=status)
    _notify_session_write(session_id)
    return result


def store_finding_stats(session_id, finding_stats) -> bool:
    """Write back denormalized finding aggregates for a session that
    was completed before they existed (lazy backfill, dashboard.routes):
    one write, once, and every later view reads the aggregates from the
    session row instead of streaming the session's findings."""
    ok = _backend.update_finding_stats(
        session_id,
        finding_stats if isinstance(finding_stats, str)
        else json.dumps(finding_stats))
    _notify_session_write(session_id)
    return ok


# ---------------------------------------------------------------------------
# Retention: scan history is kept for 24 hours from completion, then
# deleted with ALL stored data (payload + chunks, legacy finding and
# endpoint rows — the backend delete cascades). Running scans are never
# touched. The sweep is lazy (no external scheduler on the free tier):
# it runs at most once per _SWEEP_MIN_INTERVAL_SECONDS per process,
# triggered from scan start, History/dashboard loads and startup, and
# costs one bounded query when there is nothing to delete.
# ---------------------------------------------------------------------------
_RETENTION_WINDOW = timedelta(hours=24)
_SWEEP_MIN_INTERVAL_SECONDS = 600.0
_last_sweep_monotonic = [0.0]


def sweep_expired_sessions(force: bool = False) -> int:
    """Delete terminal sessions whose completion is older than 24 h.
    Returns how many sessions were deleted."""
    now = time.monotonic()
    if not force and now - _last_sweep_monotonic[0] < _SWEEP_MIN_INTERVAL_SECONDS:
        return 0
    _last_sweep_monotonic[0] = now
    cutoff = datetime.utcnow() - _RETENTION_WINDOW
    try:
        ids = _backend.find_expired_session_ids(cutoff, limit=100)
    except Exception:
        logger.exception("Retention sweep: expiry query failed")
        return 0
    deleted = 0
    for sid in ids:
        try:
            if delete_session(sid):
                deleted += 1
        except Exception:
            logger.exception("Retention sweep: delete of %s failed", sid)
    if deleted:
        logger.info("Retention sweep deleted %d expired session(s)", deleted)
    return deleted
