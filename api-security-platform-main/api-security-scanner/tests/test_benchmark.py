"""Release-gate benchmark: expectations hygiene + comparison logic.

The benchmark's ground truth lives in
evaluation/benchmark_expectations.json and comes only from manual
verification (guide section 7). These tests pin the file's shape and
the grading rules — above all that an unexplained Confirmed (a
possible false positive) fails the gate, and that a capped lead
(s11's performed error surface) fails it the moment it is Confirmed.
No network: the comparison logic is graded on synthetic findings.
"""
import json
import os

from evaluation.benchmark import evaluate_target, load_expectations

EXPECTATIONS_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "evaluation", "benchmark_expectations.json")


def _spec():
    with open(EXPECTATIONS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _target(name):
    return next(t for t in _spec()["targets"] if t["name"] == name)


def _f(attack_type, url, status, score=50.0):
    return {"attack_type": attack_type, "url": url,
            "finding_status": status, "risk_score": score,
            "severity": "High", "method": "GET", "parameter": "",
            "request_payload": ""}


def _ok(rows):
    return all(r[1] for r in rows)


def test_expectations_file_is_wellformed():
    spec = load_expectations(EXPECTATIONS_PATH)
    names = [t["name"] for t in spec["targets"]]
    assert len(names) == len(set(names)) == 14
    for t in spec["targets"]:
        assert t["url"].startswith("http")
        for e in t.get("expect") or []:
            assert e["attack_type"]
            assert e.get("min_status") or e.get("max_status")
    # The zero-Confirmed targets are pinned as such.
    for name in ("zero", "s18", "s20"):
        assert _target(name)["max_confirmed"] == 0


def test_met_expectations_pass():
    rows = evaluate_target(_target("s13"), [
        _f("XSS", "https://s13.offensivegrid.com/feedback", "Confirmed", 70.0),
        _f("SQL_Injection", "https://s13.offensivegrid.com/feedback", "Suspected"),
    ])
    assert _ok(rows), rows


def test_missing_designed_vulnerability_fails():
    rows = evaluate_target(_target("s13"), [
        _f("XSS", "https://s13.offensivegrid.com/feedback", "Suspected"),
    ])
    assert not _ok(rows)


def test_unexplained_confirmed_fails_the_gate():
    rows = evaluate_target(_target("duck-store"), [
        _f("SQL_Injection", "https://duck-store.escape.tech/api/v1/products/filter/by-color",
           "Confirmed", 100.0),
        _f("Command_Injection", "https://duck-store.escape.tech/api/v1/testimonials/",
           "Confirmed", 90.0),
    ])
    assert not _ok(rows)
    assert any("UNEXPLAINED" in r[2] for r in rows if not r[1])


def test_forbidden_confirmed_fails_even_when_explainable_shape():
    rows = evaluate_target(_target("duck-store"), [
        _f("SQL_Injection", "https://duck-store.escape.tech/api/v1/products/filter/by-color",
           "Confirmed", 100.0),
        _f("SQL_Injection", "https://duck-store.escape.tech/api/v1/testimonials/",
           "Confirmed", 88.0),
    ])
    assert not _ok(rows)


def test_capped_lead_fails_the_moment_it_confirms():
    # s11: the performed error surface must stay Suspected (CT-1).
    rows = evaluate_target(_target("s11"), [
        _f("SQL_Injection", "https://s11.offensivegrid.com/", "Suspected"),
    ])
    assert _ok(rows), rows
    rows = evaluate_target(_target("s11"), [
        _f("SQL_Injection", "https://s11.offensivegrid.com/", "Confirmed", 87.0),
    ])
    assert not _ok(rows)


def test_zero_confirmed_targets_fail_on_any_confirmed():
    for name in ("zero", "s18", "s20"):
        rows = evaluate_target(_target(name), [
            _f("XSS", _target(name)["url"], "Confirmed", 70.0),
        ])
        assert not _ok(rows), name
