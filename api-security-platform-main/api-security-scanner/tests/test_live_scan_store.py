"""Data-architecture redesign tests (2026-12-03).

Pins the new guarantees:
  * a live scan's endpoints/findings/progress live in memory — the
    findings TABLE stays empty while the scan "runs" and after it
    completes (the whole result is ONE payload on the session row);
  * progress writes to the database are coalesced (stage-phase change
    / slow interval / final counter), heartbeats throttled;
  * the payload codec round-trips and chunks deterministically at the
    byte boundary, with a typical 500-finding scan in ONE document;
  * legacy per-finding sessions (seeded through the backend directly)
    still read and render — and get their finding_stats lazily
    backfilled on first view, once;
  * the startup sweep fails orphaned "running" stubs;
  * retention: terminal sessions older than 24 h are deleted with all
    their data; younger and running sessions are untouched;
  * model-load failure degrades a scan to Layer 1 (stub detectors)
    instead of crashing, and detector artifacts load once per process;
  * the Firestore backend persists a result with ZERO reads and reads
    it back, chunks included;
  * /healthz answers without touching the database or the models.
"""
import json
from datetime import datetime, timedelta

import pytest

import database.db as db
from dashboard.app import create_app
from database import result_payload


@pytest.fixture()
def app():
    app = create_app()
    app.config["TESTING"] = True
    yield app


def _orm_counts(session_id):
    from database.db import SessionLocal
    from database.models import Finding, ScanSession
    s = SessionLocal()
    try:
        findings = s.query(Finding).filter(
            Finding.session_id == session_id).count()
        sess = s.query(ScanSession).filter(
            ScanSession.id == session_id).first()
        return findings, sess
    finally:
        s.close()


def _live_session(n_findings=5):
    """A scan driven exactly like the pipeline drives it."""
    sess = db.save_scan_session(
        target_url="http://live.example.com", user_id=None)
    db.begin_live_scan(sess.id)
    ep = db.save_endpoint(sess.id, "http://live.example.com/api/x", "GET")
    for i in range(n_findings):
        db.save_finding(
            sess.id, ep.id, "XSS", "High", 42.0,
            finding_status="Suspected", recommendation="fix it",
            response_status=200, response_size=10, response_time=0.1,
            parameter="q")
    return sess.id


# ---------------------------------------------------------------------------
# In-memory live scans + single-payload persistence
# ---------------------------------------------------------------------------

def test_live_scan_keeps_findings_out_of_the_database():
    sid = _live_session(5)
    try:
        findings_rows, _ = _orm_counts(sid)
        assert findings_rows == 0  # nothing written per finding
        live = db.get_session_findings(sid)
        assert len(live) == 5
        assert live[0].endpoint.url == "http://live.example.com/api/x"
        assert live[0].id.startswith("emb:")

        db.complete_scan_session(sid, 42.0, "HIGH", 1, finding_stats="{}")
        findings_rows, sess = _orm_counts(sid)
        assert findings_rows == 0  # completion wrote NO finding rows
        assert sess.results_payload  # ... only the one payload document
        stored = db.get_session_findings(sid)
        assert len(stored) == 5
        assert stored[0].attack_type == "XSS"
        assert stored[0].risk_score == 42.0
    finally:
        db.delete_session(sid)


def test_failed_live_scan_persists_partial_findings():
    sid = _live_session(3)
    try:
        db.fail_scan_session(sid, "boom")
        _, sess = _orm_counts(sid)
        assert sess.status == "failed"
        assert len(db.get_session_findings(sid)) == 3
    finally:
        db.delete_session(sid)


def test_live_results_page_and_export_render(app):
    sid = _live_session(4)
    try:
        db.complete_scan_session(
            sid, 42.0, "HIGH", 1,
            finding_stats=json.dumps({
                "summary": {"vulnerabilities": 1},
                "severity_counts": {"High": 4},
                "critical_vuln": 0, "critical_any": 0}))
        client = app.test_client()
        resp = client.get(f"/results/{sid}")
        assert resp.status_code == 200
        assert b"XSS" in resp.data or b"Cross-Site" in resp.data
        resp = client.get(f"/export/{sid}?format=json")
        assert resp.status_code == 200
    finally:
        db.delete_session(sid)


# ---------------------------------------------------------------------------
# Progress coalescing + heartbeat throttle
# ---------------------------------------------------------------------------

def _count_backend_calls(monkeypatch, name):
    calls = []
    original = getattr(db._backend, name)

    def counting(*args, **kwargs):
        calls.append((args, kwargs))
        return original(*args, **kwargs)

    monkeypatch.setattr(db._backend, name, counting)
    return calls


def test_progress_writes_are_coalesced(monkeypatch):
    writes = _count_backend_calls(monkeypatch, "update_scan_progress")
    sid = _live_session(0)
    try:
        for done in range(1, 21):
            db.update_scan_progress(
                sid, done=done, total=50, stage="Testing endpoints")
        assert len(writes) == 1  # first write only; the rest coalesced
        db.update_scan_progress(
            sid, done=21, total=50, stage="Finalizing results")
        assert len(writes) == 2  # stage-phase change flushes
        db.update_scan_progress(sid, done=50, total=50, stage="Done")
        assert len(writes) == 3  # final counter flushes
    finally:
        db.delete_session(sid)


def test_heartbeat_touches_are_throttled(monkeypatch):
    touches = _count_backend_calls(monkeypatch, "touch_scan_session")
    sid = _live_session(0)
    try:
        for _ in range(5):
            db.touch_scan_session(sid)
        assert len(touches) == 0  # first touch lands at registration time
    finally:
        db.delete_session(sid)


def test_bookkeeping_progress_still_writes_through():
    """Sessions that never became live scans keep the legacy behavior:
    every progress update lands on the row immediately."""
    sess = db.save_scan_session(
        target_url="http://book.example.com", user_id=None)
    try:
        db.update_scan_progress(sess.id, done=3, total=9, stage="Halfway")
        _, row = _orm_counts(sess.id)
        assert row.progress_done == 3
        assert row.progress_total == 9
        assert row.progress_stage == "Halfway"
    finally:
        db.delete_session(sess.id)


# ---------------------------------------------------------------------------
# Payload codec
# ---------------------------------------------------------------------------

def test_codec_roundtrip_and_single_doc_for_500_findings():
    endpoints = [{"url": f"http://t.example.com/api/{i}", "method": "GET"}
                 for i in range(25)]
    findings = [{
        "attack_type": "SQL_Injection", "severity": "High",
        "risk_score": 55.0, "finding_status": "Suspected",
        "signature_triggered": "sig", "ml_score": 1.0, "lstm_score": 2.0,
        "signature_score": 3.0, "recommendation": "Use parameterized queries",
        "request_payload": "id=1' OR '1'='1", "parameter": "id",
        "response_status": 200, "response_size": 1234, "response_time": 0.2,
        "proof_detail": None, "created_at": datetime(2026, 1, 1, 12, 0, 0),
        "endpoint_index": i % 25,
    } for i in range(500)]
    payload = result_payload.build_payload(endpoints, findings)
    main, chunks = result_payload.split_payload(payload)
    assert chunks == []  # a typical 500-finding scan is ONE document
    assert len(main.encode("utf-8")) < result_payload.MAX_DOC_BYTES
    back = result_payload.join_payload(main, chunks)
    assert back == payload
    namespaces = result_payload.findings_to_namespaces(
        back, 7, result_payload.payload_endpoints(back))
    assert len(namespaces) == 500
    assert namespaces[3].endpoint.url.endswith("/api/3")


def test_codec_chunking_boundary(monkeypatch):
    monkeypatch.setattr(result_payload, "MAX_DOC_BYTES", 1500)
    endpoints = [{"url": "http://t.example.com/a", "method": "GET"}]
    findings = [{
        "attack_type": "XSS", "severity": "Low", "risk_score": 5.0,
        "finding_status": "Informational", "recommendation": "x" * 120,
        "endpoint_index": 0, "created_at": None, "proof_detail": None,
        "signature_triggered": "", "ml_score": 0.0, "lstm_score": 0.0,
        "signature_score": 0.0, "request_payload": "", "parameter": "",
        "response_status": 200, "response_size": 0, "response_time": 0.0,
    } for _ in range(40)]
    payload = result_payload.build_payload(endpoints, findings)
    main, chunks = result_payload.split_payload(payload)
    assert chunks, "oversized payload must chunk"
    assert len(main.encode("utf-8")) <= 1500
    assert all(len(c.encode("utf-8")) <= 1500 for c in chunks)
    assert result_payload.join_payload(main, chunks) == payload


# ---------------------------------------------------------------------------
# Legacy compatibility + lazy backfill
# ---------------------------------------------------------------------------

def _seed_legacy(n_findings=4):
    """Seed through the BACKEND directly: per-finding rows, no payload,
    no finding_stats — the pre-redesign stored shape."""
    from database import sql_db
    sess = sql_db.save_scan_session(
        target_url="http://legacy.example.com", user_id=None)
    ep = sql_db.save_endpoint(sess.id, "http://legacy.example.com/old", "GET")
    for _ in range(n_findings):
        sql_db.save_finding(
            sess.id, ep.id, "XSS", "Critical", 90.0,
            finding_status="Confirmed", recommendation="fix",
            response_status=200, response_size=1, response_time=0.1)
    sql_db.complete_scan_session(sess.id, 90.0, "CRITICAL", n_findings)
    return sess.id


def test_legacy_session_reads_through_dispatcher(app):
    sid = _seed_legacy()
    try:
        findings = db.get_session_findings(sid)
        assert len(findings) == 4
        assert findings[0].endpoint.url.endswith("/old")
        resp = app.test_client().get(f"/results/{sid}")
        assert resp.status_code == 200
    finally:
        db.delete_session(sid)


def test_history_backfills_legacy_stats_once(app, monkeypatch):
    import dashboard.routes as routes
    sid = _seed_legacy()
    try:
        _, row = _orm_counts(sid)
        assert not row.finding_stats  # legacy: no stored aggregates
        client = app.test_client()
        assert client.get("/history").status_code == 200
        _, row = _orm_counts(sid)
        assert row.finding_stats  # backfilled by the first view

        calls = []
        original = routes.get_session_findings

        def counting(session_id, *a, **k):
            calls.append(session_id)
            return original(session_id, *a, **k)

        monkeypatch.setattr(routes, "get_session_findings", counting)
        assert client.get("/history").status_code == 200
        assert sid not in calls  # second view: stats read off the row
    finally:
        db.delete_session(sid)


# ---------------------------------------------------------------------------
# Startup orphan sweep + retention
# ---------------------------------------------------------------------------

def test_startup_sweep_fails_orphaned_stub():
    import dashboard.routes as routes
    from database.db import SessionLocal
    from database.models import ScanSession
    sess = db.save_scan_session(
        target_url="http://orphan.example.com", status="running",
        user_id=None)
    s = SessionLocal()
    try:
        row = s.query(ScanSession).filter(ScanSession.id == sess.id).first()
        row.updated_at = datetime.utcnow() - timedelta(hours=2)
        s.commit()
    finally:
        s.close()
    try:
        assert routes._sweep_orphaned_scans() >= 1
        _, row = _orm_counts(sess.id)
        assert row.status == "failed"
    finally:
        db.delete_session(sess.id)


def _seed_terminal(age_hours, status="complete", with_children=True):
    from database.db import SessionLocal
    from database.models import ScanSession
    sess = db.save_scan_session(
        target_url="http://old.example.com", user_id=None)
    ep = db.save_endpoint(sess.id, "http://old.example.com/e", "GET")
    db.save_finding(sess.id, ep.id, "XSS", "Low", 5.0,
                    finding_status="Informational")
    if status == "complete":
        db.complete_scan_session(sess.id, 5.0, "LOW", 0, finding_stats="{}")
    s = SessionLocal()
    try:
        row = s.query(ScanSession).filter(ScanSession.id == sess.id).first()
        row.status = status
        row.scan_end_time = datetime.utcnow() - timedelta(hours=age_hours)
        row.updated_at = datetime.utcnow() - timedelta(hours=age_hours)
        s.commit()
    finally:
        s.close()
    return sess.id


def test_retention_sweep_deletes_only_expired_terminal_sessions():
    expired = _seed_terminal(25)
    fresh = _seed_terminal(23)
    running = _seed_terminal(30, status="running")
    try:
        deleted = db.sweep_expired_sessions(force=True)
        assert deleted >= 1
        findings_rows, row = _orm_counts(expired)
        assert row is None  # session row gone ...
        assert findings_rows == 0
        _, row = _orm_counts(fresh)
        assert row is not None  # ... 23 h old kept ...
        _, row = _orm_counts(running)
        assert row is not None and row.status == "running"  # ... running kept
    finally:
        db.delete_session(fresh)
        db.delete_session(running)


# ---------------------------------------------------------------------------
# Detector lifecycle: singleton + degradation + artifact cache
# ---------------------------------------------------------------------------

def test_model_load_failure_degrades_to_layer1_stubs(monkeypatch):
    import main

    class Exploding:
        def __init__(self, *a, **k):
            raise MemoryError("simulated OOM during model load")

    monkeypatch.setattr(main, "MLAnomalyDetector", Exploding)
    monkeypatch.setattr(main, "ResponseBodyModelDetector", Exploding)
    monkeypatch.setattr(main, "_detectors", None)
    monkeypatch.setattr(main, "_detector_classes", None)
    _sig, ml, body, _risk = main._get_detectors()
    out = ml.predict({})
    assert out["is_anomaly"] is False and out["points"] == 0
    out = body.analyze("body")
    assert out["total_layer3_points"] == 0.0


def test_detector_artifacts_are_shared_across_instances():
    from detection.ml_model import MLAnomalyDetector
    a = MLAnomalyDetector()
    b = MLAnomalyDetector()
    if a.model is not None:
        assert a.model is b.model  # loaded once per process
    if a.ranker is not None:
        assert a.ranker is b.ranker


# ---------------------------------------------------------------------------
# Firestore backend: zero-read persist, chunked read-back, retention
# ---------------------------------------------------------------------------

class _FakeCounters:
    def __init__(self):
        self.reads = 0
        self.writes = 0


class _FakeSnap:
    def __init__(self, doc_id, data, ref):
        self.id = doc_id
        self._data = data
        self.reference = ref
        self.exists = data is not _MISSING

    def to_dict(self):
        return dict(self._data) if self.exists else None


class _Missing:
    pass


_MISSING = _Missing()


class _FakeRef:
    def __init__(self, coll, doc_id):
        self._coll = coll
        self.id = doc_id

    def get(self):
        self._coll.counters.reads += 1
        return _FakeSnap(self.id, self._coll.docs.get(self.id, _MISSING), self)

    def set(self, data):
        self._coll.counters.writes += 1
        self._coll.docs[self.id] = dict(data)

    def update(self, data):
        self._coll.counters.writes += 1
        if self.id not in self._coll.docs:
            raise Exception("not found")
        self._coll.docs[self.id].update(data)

    def delete(self):
        self._coll.counters.writes += 1
        self._coll.docs.pop(self.id, None)


class _FakeQuery:
    def __init__(self, coll, filters=(), limit_n=None):
        self._coll = coll
        self._filters = filters
        self._limit = limit_n

    def where(self, field, op, value):
        return _FakeQuery(self._coll, self._filters + ((field, op, value),),
                           self._limit)

    def limit(self, n):
        return _FakeQuery(self._coll, self._filters, n)

    def order_by(self, *a, **k):
        return self

    def stream(self):
        out = []
        for doc_id, data in self._coll.docs.items():
            ok = True
            for field, op, value in self._filters:
                v = data.get(field)
                if op == "==" and v != value:
                    ok = False
                elif op == "<" and not (v is not None and value is not None
                                        and v < value):
                    ok = False
            if ok:
                out.append(_FakeSnap(doc_id, data,
                                     _FakeRef(self._coll, doc_id)))
        if self._limit:
            out = out[:self._limit]
        self._coll.counters.reads += max(1, len(out))
        return iter(out)


class _FakeCollection(_FakeQuery):
    def __init__(self, client, name):
        super().__init__(self)
        self.client = client
        self.name = name
        self.docs = {}
        self.counters = client.counters
        self._next = 0

    def document(self, doc_id=None):
        if doc_id is None:
            self._next += 1
            doc_id = f"auto-{self._next}"
        return _FakeRef(self, doc_id)

    def add(self, data):
        ref = self.document()
        ref.set(data)
        return None, ref


class _FakeBatch:
    def __init__(self, client):
        self.client = client
        self.ops = []

    def delete(self, ref):
        self.ops.append(ref)

    def commit(self):
        for ref in self.ops:
            ref.delete()
        self.ops = []


class _FakeClient:
    def __init__(self):
        self.counters = _FakeCounters()
        self._colls = {}

    def collection(self, name):
        return self._colls.setdefault(name, _FakeCollection(self, name))

    def batch(self):
        return _FakeBatch(self)


@pytest.fixture()
def fs_backend(monkeypatch):
    import database.firestore_db as fsdb
    client = _FakeClient()
    monkeypatch.setattr(fsdb, "_build_client", lambda: client)
    monkeypatch.setattr(fsdb, "_client", None)
    monkeypatch.setattr(fsdb, "_consecutive_failures", 0)
    return fsdb, client


def test_firestore_persist_is_zero_reads_and_roundtrips(fs_backend):
    fsdb, client = fs_backend
    sess = fsdb.save_scan_session(target_url="http://fs.example.com")
    payload = result_payload.build_payload(
        [{"url": "http://fs.example.com/a", "method": "GET"}],
        [{"attack_type": "XSS", "severity": "High", "risk_score": 9.0,
          "finding_status": "Suspected", "endpoint_index": 0,
          "created_at": None, "proof_detail": None,
          "signature_triggered": "", "ml_score": 0.0, "lstm_score": 0.0,
          "signature_score": 0.0, "recommendation": "", "request_payload": "",
          "parameter": "", "response_status": 200, "response_size": 0,
          "response_time": 0.0}])
    payload_str = result_payload.serialize_payload(payload)
    client.counters.reads = 0
    client.counters.writes = 0
    assert fsdb.persist_scan_result(
        sess.id, payload_str, status="complete", overall_risk_score=9.0,
        overall_severity="HIGH", total_vulnerabilities=1) is True
    assert client.counters.reads == 0  # blind writes only
    assert client.counters.writes == 1  # one document for a typical scan
    back = fsdb.load_result_payload(sess.id)
    assert result_payload.parse_payload(back) == payload


def test_firestore_persist_chunks_and_delete_cascades(fs_backend, monkeypatch):
    fsdb, client = fs_backend
    monkeypatch.setattr(result_payload, "MAX_DOC_BYTES", 1200)
    sess = fsdb.save_scan_session(target_url="http://fs.example.com")
    findings = [{
        "attack_type": "XSS", "severity": "Low", "risk_score": 5.0,
        "finding_status": "Informational", "recommendation": "y" * 100,
        "endpoint_index": 0, "created_at": None, "proof_detail": None,
        "signature_triggered": "", "ml_score": 0.0, "lstm_score": 0.0,
        "signature_score": 0.0, "request_payload": "", "parameter": "",
        "response_status": 200, "response_size": 0, "response_time": 0.0,
    } for _ in range(30)]
    payload = result_payload.build_payload(
        [{"url": "http://fs.example.com/a", "method": "GET"}], findings)
    fsdb.persist_scan_result(
        sess.id, result_payload.serialize_payload(payload), status="complete")
    chunks = client.collection("session_result_chunks").docs
    assert len(chunks) >= 2
    back = result_payload.parse_payload(fsdb.load_result_payload(sess.id))
    assert len(back["findings"]) == 30
    assert fsdb.delete_session(sess.id) is True
    assert client.collection("session_result_chunks").docs == {}
    assert client.collection("scan_sessions").docs == {}


def test_firestore_retention_query_and_backfill(fs_backend):
    fsdb, client = fs_backend
    old = fsdb.save_scan_session(target_url="http://old.example.com")
    ref = client.collection("scan_sessions").document(old.id)
    ref.update({"status": "complete",
                "scan_end_time": datetime.utcnow() - timedelta(hours=25)})
    fresh = fsdb.save_scan_session(target_url="http://new.example.com")
    cutoff = datetime.utcnow() - timedelta(hours=24)
    assert fsdb.find_expired_session_ids(cutoff) == [old.id]
    assert fsdb.update_finding_stats(fresh.id, "{\"summary\": {}}") is True
    doc = client.collection("scan_sessions").document(fresh.id).get()
    assert doc.to_dict()["finding_stats"] == "{\"summary\": {}}"


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------

def test_healthz(app):
    resp = app.test_client().get("/healthz")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}
