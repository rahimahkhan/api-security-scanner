import json
import os
import sys
from datetime import datetime
from typing import List, Optional, Dict, Any
from sqlalchemy import create_engine, or_
from sqlalchemy.orm import sessionmaker, joinedload

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.settings import DATABASE_URL, IS_MYSQL, IS_REMOTE_DB
from config.logging_config import logger
from core.target_validation import sanitize_url_for_storage, sanitize_urls_in_text
from database.models import Base, ScanSession, Endpoint, Finding, Report, User

if not IS_REMOTE_DB:
    db_path = DATABASE_URL.replace("sqlite:///", "")
    if os.path.dirname(db_path):
        os.makedirs(os.path.dirname(db_path), exist_ok=True)

_connect_args = {}
if DATABASE_URL.startswith("sqlite"):
    _connect_args = {"check_same_thread": False}
elif IS_MYSQL:
    # Cloud MySQL (e.g. TiDB Cloud Serverless) requires TLS. Local MySQL
    # usually has none, so only enable it for non-local hosts.
    _host = DATABASE_URL.split("@")[-1].split("/")[0].split(":")[0]
    if _host not in ("localhost", "127.0.0.1"):
        import certifi
        _connect_args = {"ssl": {"ca": certifi.where()}}

engine = create_engine(
    DATABASE_URL,
    connect_args=_connect_args,
    # Free-tier databases sleep when idle; verify pooled connections so the
    # app doesn't serve "server closed the connection" errors after waking.
    pool_pre_ping=IS_REMOTE_DB,
    pool_recycle=1800 if IS_REMOTE_DB else -1,
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def init_db():
    """Creates all database tables on initial startup and applies migrations."""
    Base.metadata.create_all(bind=engine)
    if IS_REMOTE_DB:
        # A fresh remote DB gets the full schema from create_all; the
        # PRAGMA-based migrations below are SQLite-only.
        logger.info("Database tables initialized successfully (remote DB).")
        return
    # Ensure finding_status column exists for existing SQLite database
    with engine.connect() as conn:
        try:
            from sqlalchemy import text
            result = conn.execute(text("PRAGMA table_info(findings)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "finding_status" not in columns:
                conn.execute(text("ALTER TABLE findings ADD COLUMN finding_status VARCHAR(30) DEFAULT 'Informational' NOT NULL"))
                conn.commit()
                logger.info("Migrated findings table: added finding_status column.")
            # Structured proof record (2026-11-29 scoring audit): JSON text,
            # NULL for Suspected/Informational findings.
            if columns and "proof_detail" not in columns:
                conn.execute(text("ALTER TABLE findings ADD COLUMN proof_detail TEXT"))
                conn.commit()
                logger.info("Migrated findings table: added proof_detail column.")
            # Real per-layer signature points (merge pass): stored, never derived.
            if columns and "signature_score" not in columns:
                conn.execute(text("ALTER TABLE findings ADD COLUMN signature_score FLOAT DEFAULT 0.0"))
                conn.commit()
                logger.info("Migrated findings table: added signature_score column.")
            # Bound-parameter name per finding (endpoint-grouping pass):
            # lets the results page show which parameter each attack hit.
            if columns and "parameter" not in columns:
                conn.execute(text("ALTER TABLE findings ADD COLUMN parameter VARCHAR(255) DEFAULT ''"))
                conn.commit()
                logger.info("Migrated findings table: added parameter column.")
            # Ensure scan_sessions.status exists for existing SQLite database.
            # Backfill as 'complete': every pre-existing row finished its scan.
            result = conn.execute(text("PRAGMA table_info(scan_sessions)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "status" not in columns:
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN status VARCHAR(20) DEFAULT 'complete' NOT NULL"))
                conn.commit()
                logger.info("Migrated scan_sessions table: added status column.")
            # Heartbeat for the stale-scan reaper (worker died -> "running" forever).
            result = conn.execute(text("PRAGMA table_info(scan_sessions)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "updated_at" not in columns:
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN updated_at DATETIME"))
                conn.execute(text("UPDATE scan_sessions SET updated_at = scan_start_time WHERE updated_at IS NULL"))
                conn.commit()
                logger.info("Migrated scan_sessions table: added updated_at column.")
            # Owner of each scan for per-user isolation.
            result = conn.execute(text("PRAGMA table_info(scan_sessions)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "user_id" not in columns:
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE CASCADE"))
                conn.commit()
                logger.info("Migrated scan_sessions table: added user_id column.")
            # Live progress tracking for the "time left" banner (done/total + stage).
            result = conn.execute(text("PRAGMA table_info(scan_sessions)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "progress_done" not in columns:
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN progress_done INTEGER DEFAULT 0"))
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN progress_total INTEGER DEFAULT 0"))
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN progress_stage VARCHAR(80) DEFAULT ''"))
                conn.commit()
                logger.info("Migrated scan_sessions table: added progress tracking columns.")
            # Watchdog timestamp: last real progress (see ScanSession.progress_updated_at).
            result = conn.execute(text("PRAGMA table_info(scan_sessions)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "progress_updated_at" not in columns:
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN progress_updated_at DATETIME"))
                conn.execute(text("UPDATE scan_sessions SET progress_updated_at = updated_at WHERE progress_updated_at IS NULL"))
                conn.commit()
                logger.info("Migrated scan_sessions table: added progress_updated_at column.")
            # Skipped endpoints (abandoned mid-scan): JSON list, shown in the
            # UI/report so a completed scan with skips is honest about coverage.
            result = conn.execute(text("PRAGMA table_info(scan_sessions)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "skipped_endpoints" not in columns:
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN skipped_endpoints TEXT"))
                conn.commit()
                logger.info("Migrated scan_sessions table: added skipped_endpoints column.")
            # Denormalized finding aggregates (data-usage pass): JSON text,
            # NULL for sessions completed before the pass.
            result = conn.execute(text("PRAGMA table_info(scan_sessions)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "finding_stats" not in columns:
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN finding_stats TEXT"))
                conn.commit()
                logger.info("Migrated scan_sessions table: added finding_stats column.")
            # Single-document result payload (data-architecture redesign):
            # the whole scan result as one JSON document on the session.
            result = conn.execute(text("PRAGMA table_info(scan_sessions)"))
            columns = [row[1] for row in result.fetchall()]
            if columns and "results_payload" not in columns:
                conn.execute(text("ALTER TABLE scan_sessions ADD COLUMN results_payload TEXT"))
                conn.commit()
                logger.info("Migrated scan_sessions table: added results_payload column.")
            # Email + Google OAuth columns for dashboard accounts.
            result = conn.execute(text("PRAGMA table_info(users)"))
            columns = [row[1] for row in result.fetchall()]
            if columns:
                if "email" not in columns:
                    conn.execute(text("ALTER TABLE users ADD COLUMN email VARCHAR(255)"))
                    conn.commit()
                    logger.info("Migrated users table: added email column.")
                if "google_id" not in columns:
                    conn.execute(text("ALTER TABLE users ADD COLUMN google_id VARCHAR(255)"))
                    conn.commit()
                    logger.info("Migrated users table: added google_id column.")
                if "name" not in columns:
                    conn.execute(text("ALTER TABLE users ADD COLUMN name VARCHAR(120)"))
                    conn.commit()
                    logger.info("Migrated users table: added name column.")
                if "avatar_url" not in columns:
                    conn.execute(text("ALTER TABLE users ADD COLUMN avatar_url VARCHAR(500)"))
                    conn.commit()
                    logger.info("Migrated users table: added avatar_url column.")
                if "cli_token" not in columns:
                    conn.execute(text("ALTER TABLE users ADD COLUMN cli_token VARCHAR(64)"))
                    conn.commit()
                    logger.info("Migrated users table: added cli_token column.")
        except Exception as exc:
            logger.warning(f"Database migration check: {exc}")
    logger.info("Database tables initialized successfully.")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# --- Database Data Access Functions ---

def save_scan_session(
    target_url: str,
    total_endpoints: int = 0,
    total_vulnerabilities: int = 0,
    overall_risk_score: float = 0.0,
    overall_severity: str = "Low",
    status: str = "running",
    user_id: Optional[int] = None
) -> ScanSession:
    db = SessionLocal()
    try:
        session_obj = ScanSession(
            target_url=sanitize_url_for_storage(target_url),
            scan_start_time=datetime.utcnow(),
            total_endpoints_found=total_endpoints,
            total_vulnerabilities_found=total_vulnerabilities,
            overall_risk_score=overall_risk_score,
            overall_severity=overall_severity,
            status=status,
            updated_at=datetime.utcnow(),
            user_id=user_id
        )
        db.add(session_obj)
        db.commit()
        db.refresh(session_obj)
        return session_obj
    finally:
        db.close()


def touch_scan_session(session_id: int) -> None:
    """Heartbeat: mark a running scan as alive (stale-scan reaper input)."""
    db = SessionLocal()
    try:
        session_obj = db.query(ScanSession).filter(ScanSession.id == session_id).first()
        if session_obj:
            session_obj.updated_at = datetime.utcnow()
            db.commit()
    finally:
        db.close()


def update_scan_progress(session_id: int, done: int = None, total: int = None,
                         stage: str = None) -> None:
    """Record scan progress for the live 'time left' banner. Only the
    arguments that are not None are updated, so the worker can bump just
    the counter per endpoint without rewriting the rest. Also refreshes
    progress_updated_at, which the stale-progress watchdog uses to detect
    a stuck worker (unlike updated_at, the heartbeat can't advance this)."""
    db = SessionLocal()
    try:
        session_obj = db.query(ScanSession).filter(ScanSession.id == session_id).first()
        if not session_obj:
            return
        if done is not None:
            session_obj.progress_done = max(0, int(done))
        if total is not None:
            session_obj.progress_total = max(0, int(total))
        if stage is not None:
            session_obj.progress_stage = str(stage)[:80]
        session_obj.updated_at = datetime.utcnow()
        session_obj.progress_updated_at = datetime.utcnow()
        db.commit()
    finally:
        db.close()


def format_scan_eta(scan) -> str:
    """Human-friendly remaining-time estimate for a running scan, e.g.
    'about 2 minutes left'. Returns '' when there is nothing sensible to say."""
    try:
        done = int(scan.progress_done or 0)
        total = int(scan.progress_total or 0)
        if total <= 0 or done <= 0:
            return ""
        start = scan.scan_start_time
        if not start:
            return ""
        elapsed = (datetime.utcnow() - start).total_seconds()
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


def get_user_by_firebase_uid(firebase_uid: str) -> Optional[User]:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.firebase_uid == firebase_uid).first()
        if user:
            db.expunge(user)
        return user
    finally:
        db.close()


def get_or_create_firebase_user(firebase_uid: str, email: Optional[str],
                                username: str, name: Optional[str] = None,
                                avatar_url: Optional[str] = None) -> User:
    """Find the local user for a Firebase UID, creating it on first sign-in.

    The caller must have verified the ID token and validated the username.
    """
    existing = get_user_by_firebase_uid(firebase_uid)
    if existing:
        return existing
    db = SessionLocal()
    try:
        user = User(firebase_uid=firebase_uid, username=username,
                    email=email, name=name, avatar_url=avatar_url)
        db.add(user)
        db.commit()
        db.refresh(user)
        # Detach so the caller can use user.id/username after close.
        db.expunge(user)
        return user
    finally:
        db.close()


def get_user_by_username(username: str) -> Optional[User]:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == username).first()
        if user:
            db.expunge(user)
        return user
    finally:
        db.close()


def update_user_name(user_id: int, name: Optional[str]) -> bool:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if not user:
            return False
        user.name = (name or "").strip() or None
        db.commit()
        return True
    finally:
        db.close()


def get_user_by_email(email: str) -> Optional[User]:
    """Case-insensitive email lookup (emails are matched ignoring case)."""
    from sqlalchemy import func
    db = SessionLocal()
    try:
        user = db.query(User).filter(func.lower(User.email) == email.strip().lower()).first()
        if user:
            db.expunge(user)
        return user
    finally:
        db.close()


def get_user_by_id(user_id: int) -> Optional[User]:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            db.expunge(user)
        return user
    finally:
        db.close()


def save_endpoint(session_id: int, url: str, method: str = "GET") -> Endpoint:
    db = SessionLocal()
    try:
        endpoint_obj = Endpoint(
            session_id=session_id,
            url=sanitize_url_for_storage(url),
            method=method.upper()
        )
        db.add(endpoint_obj)
        db.commit()
        db.refresh(endpoint_obj)
        return endpoint_obj
    finally:
        db.close()

def save_finding(
    session_id: int,
    endpoint_id: Optional[int],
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
    proof_detail: Optional[str] = None,
    parameter: str = ""
) -> Finding:
    db = SessionLocal()
    try:
        finding_obj = Finding(
            session_id=session_id,
            endpoint_id=endpoint_id,
            attack_type=attack_type,
            finding_status=finding_status,
            severity=severity,
            risk_score=risk_score,
            proof_detail=sanitize_urls_in_text(proof_detail),
            signature_triggered=signature_triggered,
            ml_score=ml_score,
            lstm_score=lstm_score,
            signature_score=signature_score,
            recommendation=recommendation,
            request_payload=request_payload,
            parameter=parameter or "",
            response_status=response_status,
            response_size=response_size,
            response_time=response_time
        )
        db.add(finding_obj)
        db.commit()
        db.refresh(finding_obj)
        return finding_obj
    finally:
        db.close()

def complete_scan_session(
    session_id: int,
    overall_risk_score: float,
    overall_severity: str,
    total_vulnerabilities: int,
    skipped_endpoints=None,
    finding_stats=None
) -> Optional[ScanSession]:
    db = SessionLocal()
    try:
        session_obj = db.query(ScanSession).filter(ScanSession.id == session_id).first()
        if session_obj:
            session_obj.overall_risk_score = overall_risk_score
            session_obj.overall_severity = overall_severity
            session_obj.total_vulnerabilities_found = total_vulnerabilities
            session_obj.scan_end_time = datetime.utcnow()
            session_obj.status = "complete"
            if skipped_endpoints is not None:
                from database.models import dump_skipped_endpoints
                session_obj.skipped_endpoints = dump_skipped_endpoints(skipped_endpoints)
            if finding_stats is not None:
                session_obj.finding_stats = (
                    finding_stats if isinstance(finding_stats, str)
                    else json.dumps(finding_stats))
            db.commit()
            db.refresh(session_obj)
            return session_obj
        return None
    finally:
        db.close()

def fail_scan_session(session_id: int, error: str = "", status: str = "failed") -> Optional[ScanSession]:
    """Mark a background scan as failed so the UI stops polling it."""
    db = SessionLocal()
    try:
        session_obj = db.query(ScanSession).filter(ScanSession.id == session_id).first()
        if session_obj:
            session_obj.status = status
            session_obj.scan_end_time = datetime.utcnow()
            if error:
                logger.error(f"Scan session {session_id} failed: {error}")
            db.commit()
            db.refresh(session_obj)
            return session_obj
        return None
    finally:
        db.close()

def get_all_sessions(user_id: Optional[int] = None, limit: Optional[int] = None) -> List[ScanSession]:
    """List scan sessions, newest first. When user_id is given, only that
    user's sessions are returned (per-user isolation). `limit` bounds the
    fetch for callers that only need the most recent few (sidebar,
    alerts) instead of streaming the user's whole history."""
    db = SessionLocal()
    try:
        query = db.query(ScanSession)
        if user_id is not None:
            query = query.filter(ScanSession.user_id == user_id)
        query = query.order_by(ScanSession.scan_start_time.desc())
        if limit:
            query = query.limit(limit)
        return query.all()
    finally:
        db.close()


def get_session(session_id: int) -> Optional[ScanSession]:
    """Internal fetch without an ownership check — for the scan worker only.
    Web routes MUST use get_session_for_user."""
    db = SessionLocal()
    try:
        return db.query(ScanSession).options(joinedload(ScanSession.endpoints)).filter(ScanSession.id == session_id).first()
    finally:
        db.close()


def get_session_for_user(session_id: int, user_id: Optional[int]) -> Optional[ScanSession]:
    """Fetch one session only if it belongs to the given user (else None,
    so callers can 404 without leaking other users' scans).

    A logged-out visitor (user_id None) may only see sessions that also
    have no owner — never another user's scans.
    """
    db = SessionLocal()
    try:
        query = db.query(ScanSession).options(joinedload(ScanSession.endpoints)).filter(ScanSession.id == session_id)
        # NOTE: `user_id == None` compiles to IS NULL, so guests only match
        # ownerless (guest-started) sessions. Never skip this filter.
        query = query.filter(ScanSession.user_id == user_id)
        return query.first()
    finally:
        db.close()

def get_session_findings(session_id: int) -> List[Finding]:
    db = SessionLocal()
    try:
        return db.query(Finding).options(
            joinedload(Finding.endpoint)
        ).filter(
            Finding.session_id == session_id,
            or_(
                Finding.risk_score > 0,
                # Zero-score passive notes (e.g. the CSRF candidate note,
                # saved with finding_status='Informational') must still
                # surface in results; they were silently dropped before.
                Finding.finding_status == "Informational"
            )
        ).all()
    finally:
        db.close()

def get_finding_by_id(finding_id: int) -> Optional[Finding]:
    db = SessionLocal()
    try:
        return db.query(Finding).options(joinedload(Finding.endpoint)).options(joinedload(Finding.session)).filter(Finding.id == finding_id).first()
    finally:
        db.close()

def delete_session(session_id: int) -> bool:
    db = SessionLocal()
    try:
        session_obj = db.query(ScanSession).filter(ScanSession.id == session_id).first()
        if session_obj:
            db.delete(session_obj)
            db.commit()
            return True
        return False
    finally:
        db.close()


if __name__ == "__main__":
    init_db()
    print("\n[+] Database initialized. Creating dummy test session...")
    
    sess = save_scan_session("http://example.com/api", total_endpoints=1, total_vulnerabilities=1, overall_risk_score=75.0, overall_severity="High")
    ep = save_endpoint(sess.id, "http://example.com/api/users", "GET")
    fnd = save_finding(
        session_id=sess.id,
        endpoint_id=ep.id,
        attack_type="SQL_Injection",
        severity="High",
        risk_score=75.0,
        signature_triggered="1=1",
        ml_score=20.0,
        lstm_score=15.0,
        recommendation="Sanitize query parameters using prepared statements."
    )

    print(f"[+] Dummy session saved: ID #{sess.id}")
    print(f"[+] Dummy finding saved: ID #{fnd.id} [{fnd.attack_type}] Severity: {fnd.severity}")

    fetched_findings = get_session_findings(sess.id)
    print(f"[+] Retrieved {len(fetched_findings)} findings from database for Session #{sess.id}")
    
    # Cleanup test session
    delete_session(sess.id)
    print(f"[+] Test session #{sess.id} cleaned up.")


def set_session_total_endpoints(session_id, count) -> None:
    """Update a session's discovered-endpoint count (scan reuse path)."""
    db = SessionLocal()
    try:
        s = db.query(ScanSession).filter(ScanSession.id == session_id).first()
        if s:
            s.total_endpoints_found = int(count)
            db.commit()
    finally:
        db.close()


def delete_user(user_id) -> bool:
    """Delete a user and all their sessions (findings/endpoints cascade)."""
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if user:
            db.delete(user)  # sessions cascade via the relationship
            db.commit()
            return True
        return False
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Single-document result payloads (data-architecture redesign, 2026-12-03).
# The dispatcher persists a live scan's whole result with ONE call at its
# terminal transition; the payload lives on the session row itself, so it
# is deleted with the row and read back with it.
# ---------------------------------------------------------------------------

def persist_scan_result(session_id, payload_str, status="complete",
                        overall_risk_score=None, overall_severity=None,
                        total_vulnerabilities=None, skipped_endpoints=None,
                        finding_stats=None) -> bool:
    """Store the result payload + terminal session fields in one commit."""
    db = SessionLocal()
    try:
        s = db.query(ScanSession).filter(ScanSession.id == session_id).first()
        if not s:
            return False
        if payload_str is not None:
            s.results_payload = payload_str
        s.status = status
        s.scan_end_time = datetime.utcnow()
        if overall_risk_score is not None:
            s.overall_risk_score = overall_risk_score
        if overall_severity is not None:
            s.overall_severity = overall_severity
        if total_vulnerabilities is not None:
            s.total_vulnerabilities_found = total_vulnerabilities
        if skipped_endpoints is not None:
            from database.models import dump_skipped_endpoints
            s.skipped_endpoints = dump_skipped_endpoints(skipped_endpoints)
        if finding_stats is not None:
            s.finding_stats = (
                finding_stats if isinstance(finding_stats, str)
                else json.dumps(finding_stats))
        db.commit()
        return True
    finally:
        db.close()


def load_result_payload(session_id):
    """The stored result payload string for a session, or None."""
    db = SessionLocal()
    try:
        try:
            sid = int(session_id)
        except (TypeError, ValueError):
            return None
        s = db.query(ScanSession).filter(ScanSession.id == sid).first()
        return s.results_payload if s else None
    finally:
        db.close()


def update_finding_stats(session_id, finding_stats_str) -> bool:
    """Lazy-backfill write: store finding aggregates on a legacy session."""
    db = SessionLocal()
    try:
        s = db.query(ScanSession).filter(ScanSession.id == session_id).first()
        if not s:
            return False
        s.finding_stats = finding_stats_str
        db.commit()
        return True
    finally:
        db.close()


def find_expired_session_ids(cutoff, limit: int = 100) -> list:
    """Terminal sessions completed before `cutoff` (retention sweep).

    Age is measured from completion (scan_end_time), falling back to
    the start time for ancient rows that never recorded an end. Running
    scans are never returned.
    """
    from sqlalchemy import func, or_
    db = SessionLocal()
    try:
        rows = (
            db.query(ScanSession.id)
            .filter(or_(ScanSession.status.is_(None),
                        ScanSession.status != "running"))
            .filter(func.coalesce(ScanSession.scan_end_time,
                                  ScanSession.scan_start_time) < cutoff)
            .order_by(func.coalesce(ScanSession.scan_end_time,
                                    ScanSession.scan_start_time))
            .limit(limit)
            .all()
        )
        return [r[0] for r in rows]
    finally:
        db.close()


def list_users(limit=200):
    db = SessionLocal()
    try:
        users = db.query(User).order_by(User.created_at.desc()).limit(limit).all()
        for u in users: db.expunge(u)
        return users
    finally: db.close()

def set_user_role(user_id, role) -> bool:
    if role not in ("user", "admin"): return False
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.id == user_id).first()
        if not u: return False
        u.role = role; db.commit(); return True
    finally: db.close()

def set_user_disabled(user_id, disabled) -> bool:
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.id == user_id).first()
        if not u: return False
        u.disabled = bool(disabled); db.commit(); return True
    finally: db.close()
