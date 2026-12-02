"""Database backend dispatcher.

DB_BACKEND=firestore  -> Google Cloud Firestore (NoSQL), via database/firestore_db.py
anything else         -> SQL (SQLite/Postgres/MySQL), via database/sql_db.py

Both backends expose the same function names, so every `from database.db
import ...` keeps working unchanged. Firestore document IDs are strings;
the SQL backend keeps integer IDs.
"""
import os

if os.getenv("DB_BACKEND", "").strip().lower() == "firestore":
    from database.firestore_db import *  # noqa: F401,F403
    from database import firestore_db as _backend
else:
    from database.sql_db import *  # noqa: F401,F403
    from database import sql_db as _backend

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


def _wrap_session_write(name):
    orig = getattr(_backend, name)

    def wrapper(session_id, *args, **kwargs):
        result = orig(session_id, *args, **kwargs)
        _notify_session_write(session_id)
        return result

    wrapper.__name__ = name
    wrapper.__doc__ = getattr(orig, "__doc__", None)
    return wrapper


def _wrap_session_create(name):
    orig = getattr(_backend, name)

    def wrapper(*args, **kwargs):
        result = orig(*args, **kwargs)
        # A freshly created session can recycle a just-deleted session's
        # id (SQLite rowid reuse); drop any payload a predecessor left in
        # the cache under this id so the new session never inherits it.
        sid = getattr(result, "id", None)
        if sid is not None:
            _notify_session_write(sid)
        return result

    wrapper.__name__ = name
    wrapper.__doc__ = getattr(orig, "__doc__", None)
    return wrapper


update_scan_progress = _wrap_session_write("update_scan_progress")
complete_scan_session = _wrap_session_write("complete_scan_session")
fail_scan_session = _wrap_session_write("fail_scan_session")
delete_session = _wrap_session_write("delete_session")
save_scan_session = _wrap_session_create("save_scan_session")
