import json
import os
from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, Text, Boolean
from sqlalchemy.orm import relationship, declarative_base

Base = declarative_base()


def parse_skipped_endpoints(value):
    """Normalize the stored skipped-endpoints value to a list of dicts.

    The SQL backend stores JSON text, Firestore stores a native list, and
    old rows have neither (None). Returns [] for anything unparseable.
    """
    if not value:
        return []
    if isinstance(value, list):
        return [item for item in value
                if isinstance(item, dict) and item.get("url")]
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (json.JSONDecodeError, TypeError, ValueError):
            return []
        if isinstance(parsed, list):
            return [item for item in parsed
                    if isinstance(item, dict) and item.get("url")]
    return []


def normalize_skipped_endpoints(skipped):
    """Normalize skipped endpoints to [{"url": ..., "reason": ...}].

    Accepts (url, reason) tuples (the pipeline's in-memory form) or dicts
    (already-normalized), and drops anything without a URL.
    """
    items = []
    for entry in (skipped or []):
        if isinstance(entry, dict):
            url, reason = entry.get("url"), entry.get("reason", "")
        else:
            try:
                url, reason = entry
            except (TypeError, ValueError):
                continue
        if url:
            items.append({"url": str(url), "reason": str(reason or "")})
    return items


def dump_skipped_endpoints(skipped):
    """Serialize skipped endpoints for the SQL Text column (JSON text)."""
    items = normalize_skipped_endpoints(skipped)
    return json.dumps(items) if items else None

class ScanSession(Base):
    __tablename__ = "scan_sessions"

    id = Column(Integer, primary_key=True, index=True)
    target_url = Column(String(500), nullable=False)
    scan_start_time = Column(DateTime, default=datetime.utcnow)
    scan_end_time = Column(DateTime, nullable=True)
    total_endpoints_found = Column(Integer, default=0)
    total_vulnerabilities_found = Column(Integer, default=0)
    overall_risk_score = Column(Float, default=0.0)
    overall_severity = Column(String(20), default="Low")
    # Lifecycle: "running" -> "complete" | "failed". Web scans run in a
    # background thread so long targets don't hit HTTP timeouts.
    status = Column(String(20), default="running")
    # Heartbeat touched by the scan worker; a "running" session whose
    # heartbeat goes stale is treated as failed (worker died, e.g. restart).
    updated_at = Column(DateTime, default=datetime.utcnow)
    # Owner of the scan; NULL for pre-auth legacy rows (hidden from everyone).
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    # Scan progress for live ETA display: done/total work units plus a
    # human-readable stage label ("Discovering endpoints", "Testing endpoints", ...).
    progress_done = Column(Integer, default=0)
    progress_total = Column(Integer, default=0)
    progress_stage = Column(String(80), default="")
    # Last time real progress was recorded (any update_scan_progress call).
    # Unlike updated_at (the worker heartbeat, which only proves the process
    # is alive), a stale progress_updated_at on a "running" scan means the
    # worker is stuck and the scan is reaped as failed instead of hanging
    # on "Scan in progress..." forever.
    progress_updated_at = Column(DateTime, nullable=True)
    # Endpoints abandoned mid-scan (per-endpoint wall-clock budget or stop),
    # stored as JSON [{"url": ..., "reason": ...}]. A completed scan with
    # entries here is partial coverage, not full coverage — the UI and
    # reports say so instead of showing a bare "COMPLETE 50/50".
    skipped_endpoints = Column(Text, nullable=True)
    # Denormalized finding aggregates computed once at completion
    # (data-usage pass, 2026-12-03): JSON {"summary": ..., "severity_counts":
    # ..., "critical_vuln": n, "critical_any": n}. Dashboard, history and
    # the alerts build read these instead of streaming every finding just
    # to count them. NULL for sessions completed before the pass — readers
    # fall back to streaming, with identical numbers.
    finding_stats = Column(Text, nullable=True)
    # Single-document result payload (data-architecture redesign,
    # 2026-12-03): the scan's endpoints + findings as ONE compact JSON
    # document (database/result_payload.py), written once at completion.
    # NULL for legacy sessions, whose findings live in the findings
    # table — readers fall back to those rows. Deleted with the row.
    results_payload = Column(Text, nullable=True)

    endpoints = relationship("Endpoint", back_populates="session", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="session", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="session", cascade="all, delete-orphan")
    user = relationship("User", back_populates="sessions")


class User(Base):
    """Dashboard account. Identity lives in Firebase Auth; each Firebase user
    gets one local row (keyed by firebase_uid) so scan sessions stay
    per-user isolated."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    firebase_uid = Column(String(128), unique=True, nullable=True, index=True)
    username = Column(String(80), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=True, index=True)
    name = Column(String(120), nullable=True)
    avatar_url = Column(String(500), nullable=True)
    # Saved role: "user" or "admin". Admin is granted server-side only
    # (XPLOITER_ADMIN_EMAILS bootstrap), never self-assigned at signup.
    role = Column(String(20), default="user", nullable=False)
    disabled = Column(Boolean, default=False, nullable=False)
    cli_token = Column(String(64), unique=True, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    sessions = relationship("ScanSession", back_populates="user", cascade="all, delete-orphan")


class Endpoint(Base):
    __tablename__ = "endpoints"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("scan_sessions.id", ondelete="CASCADE"), nullable=False)
    url = Column(String(500), nullable=False)
    method = Column(String(10), nullable=False, default="GET")
    discovered_at = Column(DateTime, default=datetime.utcnow)

    session = relationship("ScanSession", back_populates="endpoints")
    findings = relationship("Finding", back_populates="endpoint", cascade="all, delete-orphan")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("scan_sessions.id", ondelete="CASCADE"), nullable=False)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id", ondelete="CASCADE"), nullable=True)
    
    attack_type = Column(String(100), nullable=False, default="None")
    finding_status = Column(String(30), nullable=False, default="Informational")
    severity = Column(String(20), nullable=False, default="Low")
    risk_score = Column(Float, default=0.0)
    # Scoring audit (2026-11-29): structured proof record (JSON) for a
    # Confirmed finding — baseline/test/control/expected/actual/
    # confidence/reason. NULL for Suspected/Informational findings.
    # No separate confidence column: finding_status IS the confidence
    # field (Confirmed / Suspected / Informational).
    proof_detail = Column(Text, nullable=True, default=None)
    signature_triggered = Column(String(255), default="")
    # Real Layer 1 (signature) points for this finding, as calculated by
    # the risk scorer's points_breakdown (capped, trigger-gated). Stored
    # explicitly so the UI never has to derive it from the total score
    # (the old report page subtracted ml/lstm from risk_score, which is
    # wrong whenever caps, weights or the proof bonus apply).
    signature_score = Column(Float, default=0.0)
    ml_score = Column(Float, default=0.0)
    # Layer 3 (Response Body Model, ML) points. The column name is the
    # legacy "lstm" from the retired LSTM era — kept because stored
    # data and the Firestore field use it; the values are the current
    # body model's points, not an LSTM's.
    lstm_score = Column(Float, default=0.0)
    recommendation = Column(Text, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    
    request_payload = Column(Text, nullable=True, default="")
    # The parameter the probe payload was bound to ("id", "q", "path", ...).
    # Recorded at scan time so results can group attacks per parameter
    # without guessing; "" when no single parameter carried the payload
    # (fixed JSON bodies, baselines) and for pre-existing rows.
    parameter = Column(String(255), nullable=True, default="")
    response_status = Column(Integer, default=200)
    response_size = Column(Integer, default=0)
    response_time = Column(Float, default=0.0)

    session = relationship("ScanSession", back_populates="findings")
    endpoint = relationship("Endpoint", back_populates="findings")


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("scan_sessions.id", ondelete="CASCADE"), nullable=False)
    format = Column(String(10), nullable=False) # pdf, json, html
    file_path = Column(String(500), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    session = relationship("ScanSession", back_populates="reports")
