"""Google Cloud Firestore backend (NoSQL) for Xploiter.

Exposes the SAME function names as database/sql_db.py, so every
`from database.db import ...` keeps working unchanged when
DB_BACKEND=firestore. Selected by database/db.py.

Design notes:
- Document IDs are Firestore auto-IDs (strings), not integers.
- No JOINs in Firestore: each finding stores its endpoint's url/method
  (denormalized at write time), and session lookups attach `.endpoints`.
- Only single-field equality queries are used (no composite indexes
  needed); filtering/sorting happens in Python. The app's scale
  (dozens of sessions per user) makes this fast and free-tier friendly.
- Auth reuses the Firebase Admin app initialised from
  FIREBASE_SERVICE_ACCOUNT_JSON (dashboard/firebase_auth.py) — no
  GOOGLE_APPLICATION_CREDENTIALS file needed.
"""
import functools
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from types import SimpleNamespace
from typing import List, Optional

from config.logging_config import logger
from core.target_validation import sanitize_url_for_storage, sanitize_urls_in_text

# ---------------------------------------------------------------------------
# Firestore client resilience (online-retest follow-up, 2026-12-03).
#
# Incident: during a heavy live scan the deployed app's DB routes failed
# for ~30+ minutes (bare 500s, then JSON 503s) and only a redeploy
# revived them. The client was a process-lifetime singleton: once its
# gRPC channel wedged, every operation hung or failed until the process
# restarted. This layer wraps every public operation (see the bottom of
# this module) with:
#   * a bounded wait (FIRESTORE_OP_TIMEOUT_SECONDS, default 20 s) — a
#     wedged call fails fast as a clean error instead of hanging the
#     request (the routes layer turns it into a retryable JSON 503);
#   * failure-triggered re-initialisation — after
#     FIRESTORE_REINIT_FAILURE_THRESHOLD (default 3) consecutive
#     failures, the client is rebuilt from the same credentials and the
#     operation retried once; the counter resets on any success.
# Thread-safe: scans run in background threads against this singleton.
# Nested calls (one public op calling another) run inline under the
# outer call's timeout/retry via a thread-local depth guard.
#
# SCOPE NOTE: this recovers a wedged CLIENT (dead gRPC channel). It
# cannot fix Firestore quota exhaustion (RESOURCE_EXHAUSTED fails every
# call identically until the quota window resets) — the preventive fix
# for quota is the read-reduction work in PR #6, not retries.
# ---------------------------------------------------------------------------


def _env_number(name, default, cast):
    try:
        return cast(os.getenv(name, "") or default)
    except (TypeError, ValueError):
        return cast(default)


_OP_TIMEOUT_SECONDS = _env_number("FIRESTORE_OP_TIMEOUT_SECONDS", 20, float)
_REINIT_FAILURE_THRESHOLD = _env_number(
    "FIRESTORE_REINIT_FAILURE_THRESHOLD", 3, int)

_client = None
_client_lock = threading.Lock()
_failure_lock = threading.Lock()
_consecutive_failures = 0
_executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="firestore-op")
_op_state = threading.local()


def _build_client():
    """Construct a brand-new Firestore client from the service account."""
    from dashboard.firebase_auth import _admin_app
    _admin_app()  # raises a clear error if the service account is missing
    from firebase_admin import firestore
    return firestore.client()


def _fs():
    """Lazily return the Firestore client (singleton)."""
    global _client
    if _client is None:
        with _client_lock:
            if _client is None:
                _client = _build_client()
    return _client


def _rebuild_client() -> bool:
    """Replace the singleton with a freshly built client.

    Returns True when a new client was installed. Concurrent callers
    serialise on the client lock; the old client is closed best-effort.
    """
    global _client
    with _client_lock:
        old = _client
        try:
            new = _build_client()
        except Exception:
            logger.exception("Firestore client rebuild failed")
            return False
        _client = new
    if old is not None:
        try:
            old.close()
        except Exception:
            pass
    logger.warning("Firestore client re-initialised after repeated failures")
    return True


def _note_failure() -> int:
    global _consecutive_failures
    with _failure_lock:
        _consecutive_failures += 1
        return _consecutive_failures


def _note_success() -> None:
    global _consecutive_failures
    with _failure_lock:
        _consecutive_failures = 0


def _run_bounded(fn):
    """Run fn() in the pool, waiting at most _OP_TIMEOUT_SECONDS.

    The depth marker is set in the pool thread (where fn actually runs)
    so nested public ops called by fn run inline under this call.
    """
    def _target():
        _op_state.depth = getattr(_op_state, "depth", 0) + 1
        try:
            return fn()
        finally:
            _op_state.depth -= 1

    future = _executor.submit(_target)
    return future.result(timeout=_OP_TIMEOUT_SECONDS)


def _execute(op_name, fn):
    """Run one public Firestore operation: bounded wait, and after
    _REINIT_FAILURE_THRESHOLD consecutive failures, rebuild the client
    and retry the operation once."""
    if getattr(_op_state, "depth", 0) > 0:
        return fn()  # nested call: the outer op owns timeout/retry
    try:
        result = _run_bounded(fn)
    except Exception as exc:
        failures = _note_failure()
        logger.warning(
            "Firestore op %s failed (%d consecutive): %r",
            op_name, failures, exc)
        if failures < _REINIT_FAILURE_THRESHOLD:
            raise
        # Threshold reached: rebuild the client and retry ONCE. The
        # fresh client starts with a clean failure slate; a failing
        # retry counts as failure #1 of the new era.
        if not _rebuild_client():
            raise
        _note_success()
        try:
            result = _run_bounded(fn)
        except Exception:
            _note_failure()
            raise
    else:
        _note_success()
    return result


def _now():
    return datetime.utcnow()


def _doc_to_ns(doc, extra=None):
    """Firestore document -> SimpleNamespace with .id attribute.

    Firestore returns timezone-aware datetimes, but the rest of the app
    (and the SQL backend) works in naive UTC — e.g. the stale-scan reaper
    subtracts datetime.utcnow(). Normalize to naive UTC here so both
    backends behave identically; otherwise naive/aware arithmetic raises
    TypeError on the Firestore backend.
    """
    data = doc.to_dict() or {}
    data.pop("id", None)
    for k, v in data.items():
        if isinstance(v, datetime) and v.tzinfo is not None:
            data[k] = v.replace(tzinfo=None)
    ns = SimpleNamespace(id=doc.id, **data)
    if extra:
        for k, v in extra.items():
            setattr(ns, k, v)
    return ns


# ---------------------------------------------------------------------------
# Boot
# ---------------------------------------------------------------------------

_init_verified = False


def init_db():
    """Verify Firestore connectivity (collections are created on first write).

    The connectivity probe runs ONCE per process: run_pipeline calls
    init_db() at the start of every scan, and re-probing would bill one
    read per scan for no benefit — the resilience envelope already
    rebuilds the client if operations start failing.
    """
    global _init_verified
    if _init_verified:
        return
    db = _fs()
    list(db.collection("users").limit(1).stream())  # 1 read; fails fast on bad creds
    _init_verified = True
    logger.info("Firestore backend ready.")


# ---------------------------------------------------------------------------
# Scan sessions
# ---------------------------------------------------------------------------

_SESSION_DEFAULTS = {
    "total_endpoints_found": 0,
    "total_vulnerabilities_found": 0,
    "overall_risk_score": 0.0,
    "overall_severity": "Low",
    "status": "running",
    "scan_end_time": None,
    "progress_done": 0,
    "progress_total": 0,
    "progress_stage": "",
    "progress_updated_at": None,
    "user_id": None,
}


def save_scan_session(
    target_url: str,
    total_endpoints: int = 0,
    total_vulnerabilities: int = 0,
    overall_risk_score: float = 0.0,
    overall_severity: str = "Low",
    status: str = "running",
    user_id=None,
):
    db = _fs()
    data = dict(_SESSION_DEFAULTS)
    data.update({
        "target_url": sanitize_url_for_storage(target_url),
        "scan_start_time": _now(),
        "total_endpoints_found": total_endpoints,
        "total_vulnerabilities_found": total_vulnerabilities,
        "overall_risk_score": overall_risk_score,
        "overall_severity": overall_severity,
        "status": status,
        "updated_at": _now(),
        "user_id": user_id,
    })
    _, ref = db.collection("scan_sessions").add(data)
    # The namespace is built from the data just written — re-reading the
    # document (ref.get()) would bill a read for every scan stub.
    return _doc_to_ns(_WrittenDoc(ref.id, data))


class _WrittenDoc:
    """Minimal document-snapshot shape for _doc_to_ns: a document whose
    contents are already known locally because this process just wrote
    them."""

    def __init__(self, doc_id, data):
        self.id = doc_id
        self._data = data

    def to_dict(self):
        return dict(self._data)


def _get_session_doc(session_id):
    return _fs().collection("scan_sessions").document(str(session_id)).get()


def touch_scan_session(session_id) -> None:
    """Heartbeat: mark a running scan as alive (stale-scan reaper input)."""
    _fs().collection("scan_sessions").document(str(session_id)).update(
        {"updated_at": _now()})


def update_scan_progress(session_id, done=None, total=None, stage=None) -> None:
    """Record scan progress for the live 'time left' banner."""
    updates = {"updated_at": _now(), "progress_updated_at": _now()}
    if done is not None:
        updates["progress_done"] = max(0, int(done))
    if total is not None:
        updates["progress_total"] = max(0, int(total))
    if stage is not None:
        updates["progress_stage"] = str(stage)[:80]
    _fs().collection("scan_sessions").document(str(session_id)).update(updates)


def format_scan_eta(scan) -> str:
    """Human-friendly remaining-time estimate, e.g. 'about 2 minutes left'."""
    try:
        done = int(scan.progress_done or 0)
        total = int(scan.progress_total or 0)
        if total <= 0 or done <= 0:
            return ""
        start = scan.scan_start_time
        if not start:
            return ""
        if getattr(start, "tzinfo", None) is not None:
            start = start.replace(tzinfo=None)
        elapsed = (_now() - start).total_seconds()
        if elapsed <= 0:
            return ""
        remaining = elapsed / done * (total - done)
        if remaining < 15:
            return "less than 15 seconds left"
        if remaining < 90:
            return f"about {int(round(remaining / 5) * 5)} seconds left"
        minutes = remaining / 60
        if minutes < 90:
            return f"about {int(round(minutes))} minute{'s' if int(round(minutes)) != 1 else ''} left"
        return f"about {int(round(minutes / 5) * 5)} minutes left"
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

def _user_ns(doc):
    return _doc_to_ns(doc)


def get_user_by_firebase_uid(firebase_uid: str):
    docs = list(_fs().collection("users").where("firebase_uid", "==", firebase_uid).limit(1).stream())
    return _user_ns(docs[0]) if docs else None


def get_or_create_firebase_user(firebase_uid: str, email, username: str,
                                name=None, avatar_url=None):
    """Find the local user for a Firebase UID, creating it on first sign-in."""
    existing = get_user_by_firebase_uid(firebase_uid)
    if existing:
        return existing
    data = {
        "firebase_uid": firebase_uid,
        "username": username,
        "email": email,
        "email_lower": (email or "").strip().lower() or None,
        "name": name,
        "avatar_url": avatar_url,
        "role": "user",
        "disabled": False,
        "created_at": _now(),
    }
    _, ref = _fs().collection("users").add(data)
    return _doc_to_ns(ref.get())


def get_user_by_username(username: str):
    docs = list(_fs().collection("users").where("username", "==", username).limit(1).stream())
    return _user_ns(docs[0]) if docs else None


def get_user_by_email(email: str):
    """Case-insensitive email lookup (emails are matched ignoring case)."""
    key = (email or "").strip().lower()
    if not key:
        return None
    docs = list(_fs().collection("users").where("email_lower", "==", key).limit(1).stream())
    return _user_ns(docs[0]) if docs else None


def get_user_by_id(user_id):
    doc = _fs().collection("users").document(str(user_id)).get()
    return _user_ns(doc) if doc.exists else None


def update_user_name(user_id, name) -> bool:
    doc_ref = _fs().collection("users").document(str(user_id))
    if not doc_ref.get().exists:
        return False
    doc_ref.update({"name": (name or "").strip() or None})
    return True


# ---------------------------------------------------------------------------
# Endpoints & findings
# ---------------------------------------------------------------------------

def save_endpoint(session_id, url: str, method: str = "GET"):
    data = {
        "session_id": str(session_id),
        "url": sanitize_url_for_storage(url),
        "method": (method or "GET").upper(),
        "created_at": _now(),
    }
    _, ref = _fs().collection("endpoints").add(data)
    return _doc_to_ns(_WrittenDoc(ref.id, data))


def get_session_endpoints(session_id) -> list:
    docs = _fs().collection("endpoints").where("session_id", "==", str(session_id)).stream()
    return [_doc_to_ns(d) for d in docs]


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
    db = _fs()
    # Denormalize the endpoint's url/method onto the finding (no JOINs in Firestore).
    ep_url, ep_method = None, "GET"
    if endpoint_id:
        ep_doc = db.collection("endpoints").document(str(endpoint_id)).get()
        if ep_doc.exists:
            ep_data = ep_doc.to_dict() or {}
            ep_url = ep_data.get("url")
            ep_method = ep_data.get("method") or "GET"
    _, ref = db.collection("findings").add({
        "session_id": str(session_id),
        "endpoint_id": str(endpoint_id) if endpoint_id else None,
        "endpoint_url": sanitize_url_for_storage(ep_url),
        "endpoint_method": ep_method,
        "attack_type": attack_type,
        "finding_status": finding_status,
        "severity": severity,
        "risk_score": float(risk_score or 0.0),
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
        "proof_detail": sanitize_urls_in_text(proof_detail),
        "created_at": _now(),
    })
    return _doc_to_ns(ref.get())


def _finding_ns(doc, session_url=None):
    ns = _doc_to_ns(doc)
    ns.endpoint = SimpleNamespace(
        url=getattr(ns, "endpoint_url", None) or session_url,
        method=getattr(ns, "endpoint_method", None) or "GET",
    )
    return ns


def get_session_findings(session_id) -> List:
    docs = _fs().collection("findings").where("session_id", "==", str(session_id)).stream()
    out = []
    for d in docs:
        ns = _finding_ns(d)
        # Zero-score passive notes (e.g. the CSRF candidate note, saved with
        # finding_status='Informational') must still surface in results;
        # they were silently dropped by the score-only filter before.
        if (ns.risk_score or 0) > 0 or (ns.finding_status or "") == "Informational":
            out.append(ns)
    return out


def get_finding_by_id(finding_id):
    doc = _fs().collection("findings").document(str(finding_id)).get()
    if not doc.exists:
        return None
    ns = _finding_ns(doc)
    sid = getattr(ns, "session_id", None)
    ns.session = _doc_to_ns(_get_session_doc(sid)) if sid else None
    return ns


def complete_scan_session(session_id, overall_risk_score: float,
                          overall_severity: str, total_vulnerabilities: int,
                          skipped_endpoints=None, finding_stats=None):
    doc_ref = _fs().collection("scan_sessions").document(str(session_id))
    if not doc_ref.get().exists:
        return None
    updates = {
        "overall_risk_score": overall_risk_score,
        "overall_severity": overall_severity,
        "total_vulnerabilities_found": total_vulnerabilities,
        "scan_end_time": _now(),
        "status": "complete",
    }
    if skipped_endpoints is not None:
        from database.models import normalize_skipped_endpoints
        updates["skipped_endpoints"] = normalize_skipped_endpoints(skipped_endpoints)
    if finding_stats is not None:
        # Stored as a JSON string, exactly like the SQL backend, so the
        # routes layer parses one uniform shape on both backends.
        updates["finding_stats"] = (
            finding_stats if isinstance(finding_stats, str)
            else json.dumps(finding_stats))
    doc_ref.update(updates)
    return _doc_to_ns(doc_ref.get())


def fail_scan_session(session_id, error: str = "", status: str = "failed"):
    """Mark a background scan as failed so the UI stops polling it."""
    doc_ref = _fs().collection("scan_sessions").document(str(session_id))
    if not doc_ref.get().exists:
        return None
    if error:
        logger.error(f"Scan session {session_id} failed: {error}")
    doc_ref.update({"status": status, "scan_end_time": _now()})
    return _doc_to_ns(doc_ref.get())


def get_all_sessions(user_id=None, limit=None) -> List:
    """List scan sessions, newest first (per-user isolation when given).

    With `limit`, the fetch is bounded server-side (ordered query) so
    sidebar/alert callers stop streaming the user's whole history; any
    failure of the ordered query falls back to the full stream + sort +
    slice, which returns the identical slice.
    """
    db = _fs()
    if limit:
        try:
            from google.cloud import firestore as _gfs
            query = db.collection("scan_sessions")
            if user_id is not None:
                query = query.where("user_id", "==", str(user_id))
            query = query.order_by(
                "scan_start_time", direction=_gfs.Query.DESCENDING).limit(limit)
            return [_doc_to_ns(d) for d in query.stream()]
        except Exception:
            pass  # fall through to the unbounded path below
    if user_id is not None:
        docs = db.collection("scan_sessions").where("user_id", "==", str(user_id)).stream()
    else:
        docs = db.collection("scan_sessions").stream()
    sessions = [_doc_to_ns(d) for d in docs]
    sessions.sort(key=lambda s: getattr(s, "scan_start_time", None) or datetime.min, reverse=True)
    return sessions[:limit] if limit else sessions


def get_session(session_id):
    """Internal fetch without an ownership check — for the scan worker only.
    Web routes MUST use get_session_for_user."""
    doc = _get_session_doc(session_id)
    if not doc.exists:
        return None
    ns = _doc_to_ns(doc)
    ns.endpoints = get_session_endpoints(session_id)
    return ns


def get_session_for_user(session_id, user_id):
    """Fetch one session only if it belongs to the given user (else None).

    A logged-out visitor (user_id None) may only see sessions that also
    have no owner — never another user's scans.
    """
    doc = _get_session_doc(session_id)
    if not doc.exists:
        return None
    ns = _doc_to_ns(doc)
    # Never skip this check: guests (None) match only ownerless sessions,
    # logged-in users match only their own. The str() comparison mirrors the
    # pre-existing convention (Firestore stores the id raw).
    if str(getattr(ns, "user_id", None)) != str(user_id):
        return None
    ns.endpoints = get_session_endpoints(session_id)
    return ns


def delete_session(session_id) -> bool:
    db = _fs()
    sid = str(session_id)
    if not db.collection("scan_sessions").document(sid).get().exists:
        return False
    batch = db.batch()
    count = 0

    def _flush(b):
        b.commit()

    for coll in ("findings", "endpoints", "session_result_chunks"):
        for d in db.collection(coll).where("session_id", "==", sid).stream():
            batch.delete(d.reference)
            count += 1
            if count % 400 == 0:
                _flush(batch)
                batch = db.batch()
    _flush(batch)
    db.collection("scan_sessions").document(sid).delete()
    return True


def set_session_total_endpoints(session_id, count) -> None:
    """Update a session's discovered-endpoint count (scan reuse path)."""
    _fs().collection("scan_sessions").document(str(session_id)).update(
        {"total_endpoints_found": int(count), "updated_at": _now()})


def delete_user(user_id) -> bool:
    """Delete a user and all their sessions (findings/endpoints cascade)."""
    db = _fs()
    for d in db.collection("scan_sessions").where("user_id", "==", str(user_id)).stream():
        delete_session(d.id)
    user_ref = db.collection("users").document(str(user_id))
    if not user_ref.get().exists:
        return False
    user_ref.delete()
    return True


# ---------------------------------------------------------------------------
# Single-document result payloads (data-architecture redesign, 2026-12-03).
# The dispatcher persists a live scan's whole result with ONE call at its
# terminal transition. The payload's main part rides on the session
# document itself; overflow (payloads over the codec's byte budget) goes
# to session_result_chunks documents. All writes are blind updates/adds
# — persisting a result costs ZERO reads.
# ---------------------------------------------------------------------------

def persist_scan_result(session_id, payload_str, status="complete",
                        overall_risk_score=None, overall_severity=None,
                        total_vulnerabilities=None, skipped_endpoints=None,
                        finding_stats=None) -> bool:
    """Store the result payload + terminal session fields in one update."""
    from database import result_payload as _rp
    db = _fs()
    sid = str(session_id)
    updates = {
        "status": status,
        "scan_end_time": _now(),
        "updated_at": _now(),
    }
    if overall_risk_score is not None:
        updates["overall_risk_score"] = overall_risk_score
    if overall_severity is not None:
        updates["overall_severity"] = overall_severity
    if total_vulnerabilities is not None:
        updates["total_vulnerabilities_found"] = total_vulnerabilities
    if skipped_endpoints is not None:
        from database.models import normalize_skipped_endpoints
        updates["skipped_endpoints"] = normalize_skipped_endpoints(skipped_endpoints)
    if finding_stats is not None:
        updates["finding_stats"] = (
            finding_stats if isinstance(finding_stats, str)
            else json.dumps(finding_stats))
    if payload_str is not None:
        payload = _rp.parse_payload(payload_str)
        main_str, chunks = _rp.split_payload(payload)
        updates["results_payload"] = main_str
        updates["results_chunks"] = len(chunks)
        chunks_coll = db.collection("session_result_chunks")
        # Deterministic chunk ids: a re-persist of the same session
        # (fail after a partial terminal write) overwrites in place —
        # no stale-chunk cleanup reads on the persist path. Chunks past
        # the stored results_chunks count are ignored by the loader and
        # deleted with the session.
        for i, chunk in enumerate(chunks):
            chunks_coll.document(f"{sid}:{i}").set(
                {"session_id": sid, "idx": i, "data": chunk})
    db.collection("scan_sessions").document(sid).update(updates)
    return True


def load_result_payload(session_id):
    """The stored result payload string for a session, or None."""
    from database import result_payload as _rp
    doc = _get_session_doc(session_id)
    if not doc.exists:
        return None
    data = doc.to_dict() or {}
    main = data.get("results_payload")
    if not main:
        return None
    n_chunks = int(data.get("results_chunks") or 0)
    if n_chunks <= 0:
        return main
    docs = _fs().collection("session_result_chunks").where(
        "session_id", "==", str(session_id)).stream()
    parts = sorted(
        ((d.to_dict() or {}).get("idx", 0), (d.to_dict() or {}).get("data", ""))
        for d in docs)
    # Only the first n_chunks belong to the current payload; a chunk
    # left by an earlier, larger persist is ignored (and dies with the
    # session's delete cascade).
    payload = _rp.join_payload(main, [p[1] for p in parts[:n_chunks]])
    return _rp.serialize_payload(payload)


def update_finding_stats(session_id, finding_stats_str) -> bool:
    """Lazy-backfill write: store finding aggregates on a legacy session."""
    doc_ref = _fs().collection("scan_sessions").document(str(session_id))
    try:
        doc_ref.update({"finding_stats": finding_stats_str})
    except Exception:
        return False  # session gone; a failed backfill must not break reads
    return True


def find_expired_session_ids(cutoff, limit: int = 100) -> list:
    """Terminal sessions completed before `cutoff` (retention sweep).

    A single-field range query on scan_end_time: an empty result bills
    one read. Running scans never carry a past scan_end_time, and the
    status check below is a free in-Python guard on top.
    """
    docs = _fs().collection("scan_sessions").where(
        "scan_end_time", "<", cutoff).limit(limit).stream()
    out = []
    for d in docs:
        data = d.to_dict() or {}
        if (data.get("status") or "complete") != "running":
            out.append(d.id)
    return out


# ---------------------------------------------------------------------------
# Resilience wrapping: every public operation above runs through
# _execute (bounded wait + failure-triggered client re-init + one
# retry). Internal cross-calls resolve through these same module
# globals and run inline under the outer call via the depth guard, so
# each user-visible operation gets exactly one timeout/retry envelope.
# ---------------------------------------------------------------------------

_RESILIENT_OPS = (
    "init_db",
    "save_scan_session",
    "touch_scan_session",
    "update_scan_progress",
    "get_user_by_firebase_uid",
    "get_or_create_firebase_user",
    "get_user_by_username",
    "get_user_by_email",
    "get_user_by_id",
    "update_user_name",
    "save_endpoint",
    "get_session_endpoints",
    "save_finding",
    "get_session_findings",
    "get_finding_by_id",
    "complete_scan_session",
    "fail_scan_session",
    "get_all_sessions",
    "get_session",
    "get_session_for_user",
    "delete_session",
    "set_session_total_endpoints",
    "delete_user",
    "persist_scan_result",
    "load_result_payload",
    "update_finding_stats",
    "find_expired_session_ids",
)



def list_users(limit=200):
    docs = list(_fs().collection("users").limit(limit).stream())
    return [_user_ns(d) for d in docs]

def set_user_role(user_id, role) -> bool:
    if role not in ("user", "admin"): return False
    ref = _fs().collection("users").document(str(user_id))
    if not ref.get().exists: return False
    ref.update({"role": role}); return True

def set_user_disabled(user_id, disabled) -> bool:
    ref = _fs().collection("users").document(str(user_id))
    if not ref.get().exists: return False
    ref.update({"disabled": bool(disabled)}); return True

def _make_resilient(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        return _execute(fn.__name__, lambda: fn(*args, **kwargs))

    return wrapper


for _op_name in _RESILIENT_OPS:
    globals()[_op_name] = _make_resilient(globals()[_op_name])
del _op_name, _make_resilient
