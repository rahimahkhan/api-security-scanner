"""Deduplication + endpoint grouping + scoring for the results page/exports."""
from dashboard.results_grouping import group_findings, select_top_risks, TOP_RISKS_COUNT


def _f(id, url="https://api.example.com/users", method="GET",
       attack="SQLi", severity="High", status="Suspected", risk=50.0,
       rec="Use parameterized queries.", **extra):
    finding = {"id": id, "url": url, "method": method, "attack_type": attack,
               "severity": severity, "finding_status": status,
               "risk_score": risk, "recommendation": rec}
    finding.update(extra)
    return finding


def test_dedup_merges_same_check_into_one_vuln():
    findings = [_f(i, risk=40.0 + i) for i in range(5)]
    grouped = group_findings(findings)
    assert len(grouped["groups"]) == 1
    g = grouped["groups"][0]
    assert len(g["vulns"]) == 1
    v = g["vulns"][0]
    assert v["evidence_count"] == 5
    assert v["risk_score"] == 44.0  # strongest kept
    assert sorted(v["finding_ids"]) == [0, 1, 2, 3, 4]


def test_groups_by_endpoint():
    findings = [_f(1, url="https://api.example.com/users", attack="SQLi"),
                _f(2, url="https://api.example.com/users", attack="XSS"),
                _f(3, url="https://api.example.com/orders", attack="SQLi")]
    grouped = group_findings(findings)
    assert len(grouped["groups"]) == 2
    users = [g for g in grouped["groups"] if g["path"] == "/users"][0]
    assert len(users["vulns"]) == 2


def test_query_strings_group_into_same_endpoint():
    findings = [_f(1, url="https://api.example.com/search?q=a"),
                _f(2, url="https://api.example.com/search?q=b")]
    grouped = group_findings(findings)
    assert len(grouped["groups"]) == 1
    assert grouped["groups"][0]["path"] == "/search"


def test_method_distinguishes_groups():
    findings = [_f(1, method="GET"), _f(2, method="POST")]
    grouped = group_findings(findings)
    assert len(grouped["groups"]) == 2


def test_top_risks_confirmed_group_above_needs_verification():
    findings = [
        _f(1, url="https://api.example.com/a", severity="High",
           status="Suspected", risk=80.0),
        _f(2, url="https://api.example.com/b", severity="Low",
           status="Confirmed", risk=20.0),
        _f(3, url="https://api.example.com/c", severity="Critical",
           status="Suspected", risk=60.0),
        _f(4, url="https://api.example.com/d", severity="Critical",
           status="Informational", risk=90.0),
    ]
    groups = group_findings(findings)["groups"]
    assert [g["path"] for g in groups] == ["/b", "/c", "/a", "/d"]
    top = select_top_risks(groups)
    assert [g["path"] for g in top] == ["/b", "/c", "/a"]
    assert [g["top_risk_group"] for g in top] == [
        "Confirmed", "Needs verification", "Needs verification"]


def test_group_takes_highest_severity_and_status():
    findings = [_f(1, severity="Low", status="Informational"),
                _f(2, severity="Critical", status="Suspected")]
    g = group_findings(findings)["groups"][0]
    assert g["severity"] == "Critical"
    assert g["finding_status"] == "Suspected"
    assert g["score"] == 50.0


def test_fix_first_uses_top_recommendation():
    findings = [_f(1, rec="Use parameterized queries. Never concatenate input.")]
    g = group_findings(findings)["groups"][0]
    assert g["fix_first"] == "Use parameterized queries"


def test_empty_findings():
    grouped = group_findings([])
    assert grouped["groups"] == []
    assert grouped["summary"]["vulnerable_endpoints"] == 0


def test_summary_counts():
    findings = [_f(1, url="https://api.example.com/a", severity="Critical",
                    status="Confirmed"),
                _f(2, url="https://api.example.com/b", severity="High")]
    summary = group_findings(findings)["summary"]
    assert summary["vulnerable_endpoints"] == 2
    assert summary["critical_endpoints"] == 1
    assert summary["confirmed_endpoints"] == 1


def test_top_risks_slice_is_six():
    assert TOP_RISKS_COUNT == 6


def test_uppercase_scorer_severities_sort_correctly():
    """D4: the risk scorer stores UPPERCASE severities ("CRITICAL"/"HIGH").
    Grouping must sort by meaning, not by case — CRITICAL outranks Low."""
    findings = [
        _f(1, url="https://api.example.com/low", severity="Low",
           status="Informational", risk=5.0),
        _f(2, url="https://api.example.com/crit", severity="CRITICAL",
           status="Confirmed", risk=85.0),
        _f(3, url="https://api.example.com/high", severity="HIGH",
           status="Suspected", risk=50.0),
    ]
    groups = group_findings(findings)["groups"]
    assert [g["path"] for g in groups] == ["/crit", "/high", "/low"]
    assert [g["score"] for g in groups] == [85.0, 50.0, 5.0]
    assert [g["path"] for g in select_top_risks(groups)] == ["/crit", "/high"]
    # Stored severities are normalized to canonical title case on ingest.
    assert groups[0]["severity"] == "Critical"
    assert groups[2]["severity"] == "Low"
    assert group_findings(findings)["summary"]["critical_endpoints"] == 1


# ------------------------------------------------- summarize_findings ---
from dashboard.results_grouping import summarize_findings


def test_summarize_counts_only_confirmed_and_suspected():
    findings = [_f(1, status="Confirmed", risk=80.0),
                _f(2, attack="XSS", status="Suspected", risk=30.0),
                _f(3, url="https://api.example.com/health", attack="Info",
                    severity="Low", status="Informational", risk=5.0)]
    s = summarize_findings(findings)
    assert s["vulnerabilities"] == 2
    assert s["vulnerable_endpoints"] == 1  # /health is notes-only
    assert s["confirmed"] == 1 and s["suspected"] == 1 and s["informational"] == 1
    assert s["risk_score"] == 80.0


def test_summarize_dedupes_like_the_results_page():
    findings = [_f(1, risk=40.0), _f(2, risk=45.0), _f(3, risk=42.0)]
    s = summarize_findings(findings)
    assert s["vulnerabilities"] == 1
    assert s["vulnerable_endpoints"] == 1


def test_summarize_proof_cap_no_confirmed_no_critical():
    findings = [_f(1, status="Suspected", severity="High", risk=75.0)]
    s = summarize_findings(findings)
    # Strengthened 2026-12-06 (accuracy round): without a Confirmed
    # finding the session label caps at MEDIUM — never CRITICAL, and
    # no longer HIGH either. High/Critical session claims require
    # verified proof.
    assert s["severity"] == "MEDIUM"
    findings = [_f(1, status="Confirmed", severity="Critical", risk=95.0)]
    s = summarize_findings(findings)
    assert s["severity"] == "CRITICAL"


def test_summarize_empty_scan():
    s = summarize_findings([])
    assert s["vulnerabilities"] == 0
    assert s["vulnerable_endpoints"] == 0
    assert s["risk_score"] == 0.0
    assert s["severity"] == "NONE"


# --------------------------------------- canonical endpoint identity ---
from dashboard.results_grouping import canonical_path


def test_canonical_path_collapses_object_ids():
    assert canonical_path("https://api.example.com/posts/1") == "/posts/{id}"
    assert canonical_path("https://api.example.com/posts/2") == "/posts/{id}"
    assert canonical_path("https://api.example.com/posts/987/comments/3") == \
        "/posts/{id}/comments/{id}"
    assert canonical_path(
        "https://api.example.com/users/550e8400-e29b-41d4-a716-446655440000"
    ) == "/users/{id}"
    assert canonical_path(
        "https://api.example.com/items/507f1f77bcf86cd799439011"
    ) == "/items/{id}"


def test_canonical_path_keeps_real_routes_distinct():
    assert canonical_path("https://x.test/login") == "/login"
    assert canonical_path("https://x.test/login_safe") == "/login_safe"
    assert canonical_path("https://x.test/api/v1/profile") == "/api/v1/profile"
    assert canonical_path("https://x.test/search?q=abc") == "/search"
    assert canonical_path("https://x.test/") == "/"


def test_canonical_path_strips_payload_residue():
    # Path-appended probe payloads glue junk onto the last segment.
    assert canonical_path("https://x.test/user/1'") == "/user/{id}"
    assert canonical_path("https://x.test/user/1%27%20OR%201=1") == "/user/{id}"
    assert canonical_path("https://x.test/search%3Cscript%3E") == "/search"


def test_id_variants_form_one_endpoint_group():
    findings = [
        _f(1, url="https://api.example.com/posts/1", attack="SQLi"),
        _f(2, url="https://api.example.com/posts/2", attack="SQLi"),
        _f(3, url="https://api.example.com/posts/3", attack="XSS"),
    ]
    grouped = group_findings(findings)
    assert len(grouped["groups"]) == 1
    g = grouped["groups"][0]
    assert g["path"] == "/posts/{id}"
    assert g["attack_count"] == 2
    assert g["finding_count"] == 3
    assert len(g["example_urls"]) >= 2  # concrete variants kept as examples


def test_multi_attack_endpoint_keeps_every_attack():
    findings = [
        _f(1, attack="SQLi", status="Confirmed", risk=80.0),
        _f(2, attack="XSS", status="Confirmed", risk=70.0),
        _f(3, attack="BOLA_IDOR", status="Suspected", risk=30.0),
    ]
    grouped = group_findings(findings)
    assert len(grouped["groups"]) == 1
    g = grouped["groups"][0]
    assert {v["attack_type"] for v in g["vulns"]} == {"SQLi", "XSS", "BOLA_IDOR"}
    assert g["attack_count"] == 3


def test_instances_split_by_parameter_and_dedupe_true_duplicates():
    base = dict(url="https://api.example.com/users?id=1", attack="SQLi",
                status="Confirmed", risk=80.0)
    findings = [
        _f(1, parameter="id", signature_triggered="SQL error", **base),
        _f(2, parameter="id", signature_triggered="SQL error", **base),
        _f(3, parameter="id", signature_triggered="SQL error", **base),
        _f(4, parameter="name", signature_triggered="SQL error", **base),
        _f(5, parameter="id", signature_triggered="Time delay", **base),
    ]
    g = group_findings(findings)["groups"][0]
    assert len(g["vulns"]) == 1
    v = g["vulns"][0]
    assert v["evidence_count"] == 5
    # 3 distinct instances: (id, SQL error) x3 probes, (name, SQL error),
    # (id, Time delay) — distinct parameters/evidence never merge away.
    assert len(v["instances"]) == 3
    by_key = {(i["parameter"], i["evidence_class"]): i for i in v["instances"]}
    assert by_key[("id", "SQL error")]["count"] == 3
    assert by_key[("name", "SQL error")]["count"] == 1
    assert by_key[("id", "Time delay")]["count"] == 1
    assert sorted(v["parameters"]) == ["id", "name"]
    assert sorted(g["parameters"]) == ["id", "name"]


def test_instance_carries_proof_and_layer_scores():
    findings = [{
        "id": 7, "url": "https://api.example.com/users?id=1", "method": "GET",
        "attack_type": "SQLi", "severity": "High", "finding_status": "Confirmed",
        "risk_score": 80.0, "signature_score": 40.0, "ml_score": 12.0,
        "lstm_score": 3.0, "recommendation": "Use parameterized queries.",
        "parameter": "id", "signature_triggered": "SQL error signature",
        "proof_detail": {"actual": "SQL syntax error in response",
                         "expected": "database error absent from baseline"},
        "request_payload": "1'", "response_status": 500,
    }]
    v = group_findings(findings)["groups"][0]["vulns"][0]
    inst = v["instances"][0]
    assert inst["evidence"] == "SQL syntax error in response"
    assert inst["signature_score"] == 40.0 and inst["ml_score"] == 12.0
    assert inst["payload"] == "1'"
    assert inst["response_status"] == 500
    assert inst["finding_id"] == 7


def test_legacy_parameter_derivation():
    # No stored parameter: a single query key names it; a path-bound probe
    # (raw path != canonical template) is the "path" parameter.
    findings = [
        _f(1, url="https://api.example.com/users?id=1", attack="SQLi"),
        _f(2, url="https://api.example.com/users/2'", attack="SQLi"),
    ]
    groups = {g["path"]: g for g in group_findings(findings)["groups"]}
    v_users = groups["/users"]["vulns"][0]
    assert {i["parameter"] for i in v_users["instances"]} == {"id"}
    v_obj = groups["/users/{id}"]["vulns"][0]
    assert {i["parameter"] for i in v_obj["instances"]} == {"path"}


def test_counts_reconcile_between_summary_and_groups():
    findings = [
        _f(1, url="https://api.example.com/posts/1", attack="SQLi",
           status="Confirmed", risk=80.0),
        _f(2, url="https://api.example.com/posts/2", attack="SQLi",
           status="Confirmed", risk=75.0),
        _f(3, url="https://api.example.com/posts/9", attack="XSS",
           status="Suspected", risk=40.0),
        _f(4, url="https://api.example.com/login", attack="Auth_Weakness",
           status="Suspected", risk=20.0),
    ]
    s = summarize_findings(findings)
    grouped = group_findings(findings)
    assert s["vulnerable_endpoints"] == 2          # /posts/{id}, /login
    assert s["vulnerabilities"] == 3               # SQLi, XSS, Auth_Weakness
    assert grouped["summary"]["attack_count"] == s["vulnerabilities"]
    assert grouped["summary"]["finding_count"] == 4
    assert s["findings_total"] == 4


def test_same_endpoint_suspected_critical_does_not_elevate_confirmed_low():
    findings = [
        _f(1, url="https://api.example.com/mixed", attack="OpenRedirect",
           severity="Low", status="Confirmed", risk=20.0),
        _f(2, url="https://api.example.com/mixed", attack="SQLi",
           severity="Critical", status="Suspected", risk=69.0),
        _f(3, url="https://api.example.com/other", attack="XSS",
           severity="High", status="Confirmed", risk=70.0),
    ]
    groups = group_findings(findings)["groups"]
    mixed = [g for g in groups if g["path"] == "/mixed"][0]
    assert mixed["finding_status"] == "Confirmed"
    assert mixed["severity"] == "Low"
    assert [v["attack_type"] for v in mixed["vulns"]] == ["OpenRedirect", "SQLi"]
    assert [g["path"] for g in select_top_risks(groups)] == ["/other", "/mixed"]
