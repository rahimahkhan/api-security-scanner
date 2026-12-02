"""Firestore client resilience (online-retest follow-up, 2026-12-03).

The deployed incident: the Firestore client is a process-lifetime
singleton; once its gRPC channel wedged, every DB operation hung or
failed until the process was redeployed. database/firestore_db.py now
wraps every public op with a bounded wait and, after a threshold of
consecutive failures, rebuilds the client and retries once.

These tests drive the REAL firestore_db module against fake clients
(monkeypatched _build_client): a down fake (every call raises), a
hanging fake (calls sleep far beyond the op timeout), and a healthy
in-memory fake. They prove: clean errors while down, rebuild after
the threshold, recovery WITHOUT a process restart, timeouts failing
fast, success resetting the failure counter, and nested/threaded use.
"""
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import database.firestore_db as fsdb


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeSnapshot:
    def __init__(self, doc_id, data):
        self.id = doc_id
        self._data = data
        self.exists = data is not None

    def to_dict(self):
        return dict(self._data) if self._data else {}


class FakeDocRef:
    def __init__(self, coll, doc_id):
        self._coll = coll
        self.id = doc_id

    def get(self):
        self._coll.db._gate()
        return FakeSnapshot(self.id, self._coll.docs.get(self.id))

    def update(self, data):
        self._coll.db._gate()
        self._coll.docs.setdefault(self.id, {}).update(data)

    def delete(self):
        self._coll.db._gate()
        self._coll.docs.pop(self.id, None)


class FakeQuery:
    def __init__(self, coll, filters=(), limit_n=None):
        self._coll = coll
        self._filters = filters
        self._limit = limit_n

    def where(self, field, _op, value):
        return FakeQuery(self._coll, self._filters + ((field, value),),
                         self._limit)

    def limit(self, n):
        return FakeQuery(self._coll, self._filters, n)

    def order_by(self, *args, **kwargs):
        return self

    def stream(self):
        self._coll.db._gate()
        items = [(i, d) for i, d in self._coll.docs.items()
                 if all(d.get(f) == v for f, v in self._filters)]
        if self._limit:
            items = items[:self._limit]
        return iter([FakeSnapshot(i, d) for i, d in items])


class FakeCollection:
    def __init__(self, db, name):
        self.db = db
        self.name = name
        self.docs = {}

    def document(self, doc_id):
        return FakeDocRef(self, str(doc_id))

    def add(self, data):
        self.db._gate()
        doc_id = f"fake{len(self.docs) + 1}"
        self.docs[doc_id] = dict(data)
        return None, FakeDocRef(self, doc_id)

    def where(self, field, op, value):
        return FakeQuery(self).where(field, op, value)

    def limit(self, n):
        return FakeQuery(self, limit_n=n)

    def stream(self):
        return FakeQuery(self).stream()


class FakeFirestore:
    """mode='down': every gated call raises. sleep_s: calls hang."""

    def __init__(self, mode="ok", sleep_s=0.0):
        self.mode = mode
        self.sleep_s = sleep_s
        self.collections = {}
        self.close_calls = 0

    def _gate(self):
        if self.sleep_s:
            time.sleep(self.sleep_s)
        if self.mode == "down":
            raise RuntimeError("firestore unavailable (simulated wedge)")

    def collection(self, name):
        return self.collections.setdefault(name, FakeCollection(self, name))

    def close(self):
        self.close_calls += 1


# ---------------------------------------------------------------------------
# Fixture: controllable builder + clean module state
# ---------------------------------------------------------------------------

@pytest.fixture
def fs_env(monkeypatch):
    state = {"builds": 0, "queue": []}

    def builder():
        state["builds"] += 1
        return state["queue"].pop(0)

    monkeypatch.setattr(fsdb, "_build_client", builder)
    monkeypatch.setattr(fsdb, "_client", None)
    monkeypatch.setattr(fsdb, "_consecutive_failures", 0)
    monkeypatch.setattr(fsdb, "_REINIT_FAILURE_THRESHOLD", 3)
    monkeypatch.setattr(fsdb, "_OP_TIMEOUT_SECONDS", 5.0)
    return state


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_ops_fail_clean_while_down_and_trigger_rebuild(fs_env):
    down = FakeFirestore(mode="down")
    fs_env["queue"] = [down, FakeFirestore(mode="down")]
    start = time.monotonic()
    for _ in range(2):
        with pytest.raises(RuntimeError):
            fsdb.get_user_by_id("u1")
    # Third consecutive failure crosses the threshold: the client is
    # rebuilt and the op retried once — still down, still a clean error.
    with pytest.raises(RuntimeError):
        fsdb.get_user_by_id("u1")
    assert fs_env["builds"] == 2  # initial build + one rebuild
    assert down.close_calls == 1  # wedged client closed on rebuild
    assert time.monotonic() - start < 10  # nothing hung


def test_recovery_without_process_restart(fs_env):
    down = FakeFirestore(mode="down")
    healthy = FakeFirestore(mode="ok")
    fs_env["queue"] = [down, healthy]
    with pytest.raises(RuntimeError):
        fsdb.get_user_by_id("u1")
    with pytest.raises(RuntimeError):
        fsdb.get_user_by_id("u1")
    # Third failure rebuilds onto the healthy client; the retry succeeds.
    assert fsdb.get_user_by_id("u1") is None
    assert fsdb._client is healthy
    assert fsdb._consecutive_failures == 0
    # And the backend is fully usable again in the same process.
    session = fsdb.save_scan_session("http://example.test", user_id="u1")
    assert session.id
    fsdb.update_scan_progress(session.id, done=1, total=2, stage="testing")
    fetched = fsdb.get_session(session.id)  # nested op (endpoints) inline
    assert fetched.id == session.id
    assert fetched.endpoints == []


def test_hanging_op_fails_fast_on_timeout(fs_env, monkeypatch):
    monkeypatch.setattr(fsdb, "_OP_TIMEOUT_SECONDS", 0.3)
    fs_env["queue"] = [FakeFirestore(mode="ok", sleep_s=30.0)]
    start = time.monotonic()
    with pytest.raises(Exception):
        fsdb.get_user_by_id("u1")
    assert time.monotonic() - start < 5  # did NOT wait out the 30 s hang


def test_success_resets_failure_counter(fs_env):
    flaky = FakeFirestore(mode="down")
    fs_env["queue"] = [flaky]
    for _ in range(2):
        with pytest.raises(RuntimeError):
            fsdb.get_user_by_id("u1")
    flaky.mode = "ok"
    assert fsdb.get_user_by_id("u1") is None  # success resets the count
    flaky.mode = "down"
    for _ in range(2):
        with pytest.raises(RuntimeError):
            fsdb.get_user_by_id("u1")
    # Never 3 in a row -> never rebuilt.
    assert fs_env["builds"] == 1


def test_concurrent_ops_are_thread_safe(fs_env):
    fs_env["queue"] = [FakeFirestore(mode="ok")]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(fsdb.get_user_by_id,
                                [f"u{i}" for i in range(16)]))
    assert results == [None] * 16
    assert fs_env["builds"] == 1  # singleton built exactly once
