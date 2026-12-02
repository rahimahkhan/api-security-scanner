"""Read-budget tests (data-usage pass, 2026-12-03).

Measured BEFORE the pass (12 completed sessions x 40 findings + 1
running, cold caches, documents = rows/documents returned by the DB
fetch functions — the Firestore billed-read shape):

    dashboard 919 | history 879 | results 427 | alerts page 759 |
    compare 468 | reports 399 | targets 399 | new-scan 386 | export 41

The waste: the sidebar/alert build streamed ~9 sessions' findings on
EVERY page, the dashboard streamed 10 sessions for stats plus the first
5 AGAIN for Top Endpoints, and history streamed every session's
findings just to summarize them.

The pass: per-session finding aggregates are stored at completion
(finding_stats), get_all_sessions gained a bounded `limit`, and the
sidebar fetches its 10 sessions once. These tests pin the new budgets
by counting get_session_findings calls per seeded session. Sessions
WITHOUT stored stats keep the legacy streaming path (identical
numbers — see the parity test).
"""
import json

import pytest

from dashboard.app import create_app
from dashboard.results_grouping import summarize_findings, severity_key, VULN_STATUSES
from database.db import (
    save_scan_session, save_endpoint, save_finding, complete_scan_session,
    delete_session, get_all_sessions, get_session_findings,
)


@pytest.fixture()
def app():
    app = create_app()
    app.config["TESTING"] = True
    yield app


def _stats_for(dicts):
    sev_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for d in dicts:
        k = severity_key(d["severity"])
        sev_counts[k] = sev_counts.get(k, 0) + 1
    return {
        "summary": summarize_findings(dicts),
        "severity_counts": sev_counts,
        "critical_vuln": sum(1 for d in dicts
                             if severity_key(d["severity"]) == "Critical"
                             and d["finding_status"] in VULN_STATUSES),
        "critical_any": sum(1 for d in dicts
                            if severity_key(d["severity"]) == "Critical"),
    }


def _seed_session(with_stats=True, findings=6):
    sess = save_scan_session(target_url="http://budget.example.com", user_id=None)
    ep = save_endpoint(sess.id, "http://budget.example.com/api/x", "GET")
    dicts = []
    for i in range(findings):
        sev = ["Critical", "High", "Medium", "Low"][i % 4]
        status = ["Confirmed", "Suspected", "Informational"][i % 3]
        save_finding(
            session_id=sess.id, endpoint_id=ep.id, attack_type="XSS",
            severity=sev, risk_score=70.0 if status == "Confirmed" else 10.0,
            ml_score=0.0, lstm_score=0.0, signature_triggered="t",
            recommendation="fix", response_status=200, response_size=10,
            response_time=0.1, finding_status=status, parameter="q",
            signature_score=1.0)
        dicts.append({"url": ep.url, "method": "GET", "attack_type": "XSS",
                      "severity": sev, "finding_status": status,
                      "risk_score": 70.0 if status == "Confirmed" else 10.0})
    stats = _stats_for(dicts)
    kwargs = {"finding_stats": json.dumps(stats)} if with_stats else {}
    complete_scan_session(sess.id, stats["summary"]["risk_score"],
                          stats["summary"]["severity"],
                          stats["summary"]["vulnerabilities"], **kwargs)
    return sess.id, dicts


@pytest.fixture()
def seeded():
    ids = []
    yield ids
    for sid in ids:
        delete_session(sid)


@pytest.fixture()
def finding_calls(monkeypatch):
    """Count get_session_findings calls the routes layer makes, per id."""
    import dashboard.routes as routes
    calls = []
    orig = routes.get_session_findings

    def counted(session_id, *a, **kw):
        calls.append(session_id)
        return orig(session_id, *a, **kw)

    monkeypatch.setattr(routes, "get_session_findings", counted)
    return calls


def test_history_reads_no_findings_for_stats_sessions(app, seeded, finding_calls):
    for _ in range(3):
        sid, _ = _seed_session(with_stats=True)
        seeded.append(sid)
    with app.test_client() as client:
        assert client.get("/history").status_code == 200
    assert [c for c in finding_calls if c in seeded] == []


def test_alerts_read_no_findings_for_stats_sessions(app, seeded, finding_calls):
    for _ in range(3):
        sid, _ = _seed_session(with_stats=True)
        seeded.append(sid)
    with app.test_client() as client:
        assert client.get("/notifications").status_code == 200
    assert [c for c in finding_calls if c in seeded] == []


def test_dashboard_streams_only_top_endpoint_sessions(app, seeded, finding_calls):
    for _ in range(12):
        sid, _ = _seed_session(with_stats=True)
        seeded.append(sid)
    with app.test_client() as client:
        assert client.get("/dashboard").status_code == 200
    mine = [c for c in finding_calls if c in seeded]
    # Stats for all 12 come from stored aggregates; only the Top
    # Endpoints block streams, and only the five newest sessions.
    assert len(mine) == 5
    assert set(mine) == set(seeded[-5:])


def test_get_all_sessions_limit_is_newest_first_slice():
    all_sessions = get_all_sessions(None)
    if len(all_sessions) < 3:
        pytest.skip("need at least 3 sessions in the shared test DB")
    limited = get_all_sessions(None, limit=3)
    assert len(limited) == 3
    assert [s.id for s in limited] == [s.id for s in all_sessions[:3]]


def test_stored_stats_match_streamed_summary(seeded):
    """Parity: the stored aggregate equals what the legacy streaming
    path computes from the same findings — the numbers on the pages do
    not change."""
    sid, _dicts = _seed_session(with_stats=True)
    seeded.append(sid)
    import dashboard.routes as routes
    from database.db import get_session
    sess = get_session(sid)
    stats = routes._session_finding_stats(sess)
    assert stats is not None
    streamed = summarize_findings(routes._finding_dicts(
        get_session_findings(sid), sess.target_url))
    assert stats["summary"] == streamed
    assert stats["critical_any"] == sum(
        1 for f in get_session_findings(sid)
        if severity_key(f.severity) == "Critical")
