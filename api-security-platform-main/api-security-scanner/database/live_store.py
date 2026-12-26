"""In-memory state for running scans (data-architecture redesign).

While a scan runs, its endpoints, findings and progress live HERE —
in process memory — not in the database. The live poll endpoint and
the results page read from this store, so a running scan costs ZERO
database reads and ZERO per-finding writes no matter how many findings
it produces. The database only sees:

  * one session stub row at scan start (written by the backend's
    save_scan_session, before the store entry exists),
  * coarse progress writes, coalesced by the dispatcher (stage-phase
    change, a slow interval, or the final counter),
  * ONE result payload at completion/failure (database/result_payload).

The store is process-local by design: production serves with ONE
gunicorn worker (see wsgi.py) precisely so scan state and the polls
that watch it share a process — the same reason the cancel registry
(core/concurrency.py) is in-memory.

Thread safety: endpoint workers append findings concurrently, routes
read snapshots concurrently; every operation takes the store lock and
snapshots are copies, so callers never iterate live lists.

Lifecycle: save_scan_session registers an entry (inactive — plain
bookkeeping flows that never scan keep legacy write-through behavior);
begin_live_scan() (called by the pipeline) activates it; completion /
failure / deletion drops it after the payload has been persisted. If
the process restarts, entries vanish with it and the orphaned "running"
stub row in the database is failed by the startup sweep / stale-scan
reaper in dashboard.routes — a restarted scan never spins forever.
"""
import threading
import time
from datetime import datetime

_lock = threading.RLock()
_entries = {}

# Terminal entries are dropped at the terminal transition itself (the
# payload is persisted first); these bounds only guard against leaks
# from flows that register but never terminate.
_MAX_ENTRIES = 512
_ENTRY_TTL_SECONDS = 6 * 3600


def _key(session_id):
    return str(session_id)


def register(session_id, target_url="", user_id=None, status="running",
             scan_start_time=None):
    """Create the bookkeeping entry for a freshly created session."""
    with _lock:
        _sweep_locked()
        _entries[_key(session_id)] = {
            "session_id": session_id,
            "target_url": target_url or "",
            "user_id": user_id,
            "status": status or "running",
            "active": False,
            "scan_start_time": scan_start_time or datetime.utcnow(),
            "scan_end_time": None,
            "total_endpoints_found": 0,
            "total_vulnerabilities_found": 0,
            "overall_risk_score": 0.0,
            "overall_severity": "Low",
            "progress_done": 0,
            "progress_total": 0,
            "progress_stage": "",
            "progress_updated_at": None,
            "updated_at": datetime.utcnow(),
            "endpoints": [],          # [{"url","method"}]; index = endpoint id
            "findings": [],           # full-name dicts with endpoint_index
            "finding_stats": None,
            "skipped_endpoints": None,
            "registered_monotonic": time.monotonic(),
            # Dispatcher write-coalescing state (not persisted as-is):
            "last_progress_write": 0.0,
            "last_progress_phase": None,
            "last_touch_write": time.monotonic(),
            "total_endpoints_dirty": False,
        }
    return _entries[_key(session_id)]


def get(session_id):
    with _lock:
        return _entries.get(_key(session_id))


def is_active(session_id) -> bool:
    entry = get(session_id)
    return bool(entry and entry["active"])


def activate(session_id) -> None:
    """Mark the entry as a real running scan (the pipeline started)."""
    with _lock:
        entry = _entries.get(_key(session_id))
        if entry is not None:
            entry["active"] = True
            entry["status"] = "running"


def drop(session_id) -> None:
    with _lock:
        _entries.pop(_key(session_id), None)


def _sweep_locked():
    if len(_entries) < _MAX_ENTRIES:
        return
    now = time.monotonic()
    stale = [k for k, e in _entries.items()
             if now - e["registered_monotonic"] > _ENTRY_TTL_SECONDS]
    for k in stale:
        _entries.pop(k, None)
    # Still over the cap: drop the oldest inactive entries first.
    if len(_entries) >= _MAX_ENTRIES:
        by_age = sorted(_entries.items(),
                        key=lambda kv: kv[1]["registered_monotonic"])
        for k, e in by_age:
            if len(_entries) < _MAX_ENTRIES:
                break
            if not e["active"]:
                _entries.pop(k, None)


# ---------------------------------------------------------------------------
# Scan data
# ---------------------------------------------------------------------------

def add_endpoint(session_id, url, method):
    """Append an endpoint; returns its index (the in-store endpoint id)."""
    with _lock:
        entry = _entries[_key(session_id)]
        entry["endpoints"].append(
            {"url": url, "method": (method or "GET").upper()})
        return len(entry["endpoints"]) - 1


def endpoint_at(session_id, index):
    entry = get(session_id)
    if entry is None or not (0 <= index < len(entry["endpoints"])):
        return None
    return entry["endpoints"][index]


def add_finding(session_id, finding: dict) -> int:
    """Append a finding dict (full field names + endpoint_index).
    Returns the finding's index (its synthetic-id component)."""
    with _lock:
        entry = _entries[_key(session_id)]
        entry["findings"].append(finding)
        return len(entry["findings"]) - 1


def clear_results(session_id):
    with _lock:
        entry = _entries.get(_key(session_id))
        if entry is not None:
            entry["endpoints"] = []
            entry["findings"] = []
            entry["total_vulnerabilities_found"] = 0
            entry["overall_risk_score"] = 0.0
            entry["overall_severity"] = "Low"
            entry["finding_stats"] = None


def snapshot(session_id):
    """A shallow-copied view of the entry (lists copied) for readers."""
    with _lock:
        entry = _entries.get(_key(session_id))
        if entry is None:
            return None
        snap = dict(entry)
        snap["endpoints"] = [dict(ep) for ep in entry["endpoints"]]
        snap["findings"] = [dict(f) for f in entry["findings"]]
        return snap


def endpoints(session_id):
    """A copy of just the entry's endpoint dicts (cheap per-finding)."""
    with _lock:
        entry = _entries.get(_key(session_id))
        return [dict(ep) for ep in entry["endpoints"]] if entry else []


def set_progress(session_id, done=None, total=None, stage=None):
    with _lock:
        entry = _entries.get(_key(session_id))
        if entry is None:
            return
        if done is not None:
            entry["progress_done"] = max(0, int(done))
        if total is not None:
            entry["progress_total"] = max(0, int(total))
        if stage is not None:
            entry["progress_stage"] = str(stage)[:80]
        entry["progress_updated_at"] = datetime.utcnow()
        entry["updated_at"] = datetime.utcnow()


def set_total_endpoints(session_id, count):
    with _lock:
        entry = _entries.get(_key(session_id))
        if entry is not None:
            entry["total_endpoints_found"] = int(count)
            entry["total_endpoints_dirty"] = True


def heartbeat(session_id):
    """Worker heartbeat in memory (the DB touch is throttled by the
    dispatcher; the reaper reads the DB row, whose updated_at is also
    refreshed by progress writes)."""
    with _lock:
        entry = _entries.get(_key(session_id))
        if entry is not None:
            entry["updated_at"] = datetime.utcnow()
