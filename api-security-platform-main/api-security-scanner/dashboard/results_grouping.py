"""Group scan findings by endpoint for the results page and exports.

Raw findings are per-probe (one row per SQLi/XSS/BOLA probe...), so the
same endpoint repeats many times. This module deduplicates them into
per-endpoint groups so the UI can show ONE card per endpoint with every
attack nested inside it. Stored findings are untouched — grouping is a
presentation concern computed on demand, shared by the results page and
all exports.

Endpoint identity is CANONICAL: method + normalized path template.
Concrete object IDs in the path (``/posts/1``, ``/posts/2``), BOLA sibling
mutations, and path-appended payload residue (``/user/1'``) all collapse
into the single template (``/posts/{id}``, ``/user/{id}``) — the endpoint
the user actually has to fix. Query strings never split an endpoint;
the parameters involved are carried inside the group instead.
"""
import json
import re
from urllib.parse import urlsplit, parse_qsl

# Top Risks is proof-first: every Confirmed endpoint group ranks above every
# Needs verification (Suspected) group. Within each status group, severity
# orders first and risk score breaks ties. Informational-only groups remain
# in endpoint results/exports but are excluded from Top Risks.

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
STATUS_ORDER = {"Confirmed": 0, "Suspected": 1, "Informational": 2}

# Stored severity values arrive in two casings: the risk scorer writes
# UPPERCASE ("CRITICAL"/"HIGH"/"MEDIUM"/"LOW"/"NONE"), while older rows,
# fixtures and UI code use title case ("Critical"). Normalize at the
# grouping boundary so every weight/order lookup succeeds regardless of
# the stored casing (D4: an UPPERCASE "CRITICAL" must outrank "Low").
_CANONICAL_SEVERITY = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "NONE": "None",
}


def _norm_severity(severity):
    """Canonical title-case severity, robust to either stored casing."""
    key = (severity or "").strip().upper()
    return _CANONICAL_SEVERITY.get(key, severity or "Low")

TOP_RISKS_COUNT = 6


def severity_key(severity):
    """Canonical grouping key for a stored severity label.

    The risk scorer persists all-caps labels ("CRITICAL"); other writers may
    use title case. Normalizing at the lookup keeps Top-Risks sorting,
    endpoint weights and severity counts correct regardless of stored case.
    Delegates to _norm_severity so there is a single normalization path.
    """
    return _norm_severity(severity)

# The ONE scoring rule for the whole app. Results page, history, dashboard,
# compare and exports all derive their numbers from this function, so the
# counts can never disagree again.
#
# Rule:
# - A finding counts as a vulnerability when its finding_status is Confirmed
#   or Suspected. Informational findings are notes, not vulnerabilities.
# - "vulnerabilities" dedupes by (method, canonical path, attack_type),
#   the same key the results page groups by.
# - "risk_score" is the highest risk_score across all findings (unchanged).
# - Severity follows the detector thresholds, with the standing proof cap:
#   CRITICAL requires at least one Confirmed finding. (Since 2026-12-04
#   the risk scorer also caps every unproven finding's score below 70,
#   so a no-Confirmed session cannot reach CRITICAL through the top
#   score either; this cap remains as the backstop for legacy stored
#   scores. The two rules agree — checked in the 2026-12-04 scoring
#   integration round, and RE-CHECKED in the round-2 weight round the
#   same day: at ML_WEIGHT 0.60 / BODY_MODEL_WEIGHT 1.00 an unproven finding's
#   raw score can reach 76, so the scorer's 69.99 cap is now
#   load-bearing — a no-Confirmed session's top score still cannot
#   reach the >= 70 CRITICAL band, and this grouping rule still
#   requires a Confirmed finding regardless of score. STRENGTHENED
#   2026-12-06 (accuracy round): the no-Confirmed cap now also demotes
#   HIGH to MEDIUM — without verified proof the session makes no
#   High-or-above claim at all.)
VULN_STATUSES = frozenset({"Confirmed", "Suspected"})


def _classify_score(score: float) -> str:
    if score >= 70.0:
        return "CRITICAL"
    if score >= 40.0:
        return "HIGH"
    if score >= 15.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def summarize_findings(finding_dicts):
    """Canonical session numbers from a list of finding dicts.

    Each dict may carry: url, method, attack_type, severity, finding_status,
    risk_score. Returns {"vulnerabilities", "vulnerable_endpoints",
    "critical_endpoints", "confirmed", "suspected", "informational",
    "risk_score", "severity", "findings_total"}.

    Endpoint identity is canonical (see canonical_path), so the numbers
    here always agree with the grouped results page: /posts/1 and
    /posts/2 are ONE vulnerable endpoint, not two.
    """
    vulns = {}          # (method, canonical path, attack_type) -> True
    vuln_endpoints = set()
    critical_endpoints = set()
    confirmed = suspected = informational = 0
    top_score = 0.0
    for f in finding_dicts or []:
        status = f.get("finding_status") or "Informational"
        if status == "Confirmed":
            confirmed += 1
        elif status == "Suspected":
            suspected += 1
        else:
            informational += 1
        score = float(f.get("risk_score") or 0.0)
        if score > top_score:
            top_score = score
        if status in VULN_STATUSES:
            method = (f.get("method") or "GET").upper()
            path = canonical_path(f.get("url") or "")
            vulns[(method, path, f.get("attack_type") or "None")] = True
            vuln_endpoints.add((method, path))
            if (f.get("severity") or "").lower() == "critical":
                critical_endpoints.add((method, path))
    severity = _classify_score(top_score)
    if confirmed == 0 and severity in ("CRITICAL", "HIGH"):
        # Accuracy order (2026-12-06, after the duck-store false
        # Confirmed): without at least one genuine Confirmed finding,
        # the session label caps at MEDIUM. A pile of Suspected leads,
        # however strong their scores, is not a High session claim —
        # High and Critical are reserved for sessions where proof
        # actually verified. (Before this round the cap demoted
        # CRITICAL to HIGH only.)
        severity = "MEDIUM"
    return {
        "vulnerabilities": len(vulns),
        "vulnerable_endpoints": len(vuln_endpoints),
        "critical_endpoints": len(critical_endpoints),
        "confirmed": confirmed,
        "suspected": suspected,
        "informational": informational,
        "risk_score": round(top_score, 2),
        "severity": severity,
        "findings_total": len(finding_dicts or []),
    }



def build_finding_stats(finding_dicts):
    """The denormalized per-session aggregates stored on the session at
    completion (finding_stats): the canonical summary plus severity
    counts and critical tallies, in the exact shape dashboard.routes
    `_session_finding_stats` validates. Computed once — at completion
    by the pipeline, or by the lazy backfill for legacy sessions — so
    dashboard/history/alerts never stream findings just to count them.
    """
    dicts = list(finding_dicts or [])
    severity_counts = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for d in dicts:
        k = severity_key(d.get("severity"))
        severity_counts[k] = severity_counts.get(k, 0) + 1
    return {
        "summary": summarize_findings(dicts),
        "severity_counts": severity_counts,
        "critical_vuln": sum(
            1 for d in dicts
            if severity_key(d.get("severity")) == "Critical"
            and (d.get("finding_status") or "Informational") in VULN_STATUSES),
        "critical_any": sum(
            1 for d in dicts
            if severity_key(d.get("severity")) == "Critical"),
        "critical_confirmed": sum(
            1 for d in dicts
            if severity_key(d.get("severity")) == "Critical"
            and (d.get("finding_status") or "Informational") == "Confirmed"),
    }


def _split_path(url):
    """Path without query string / fragment."""
    try:
        return urlsplit(url or "").path or "/"
    except Exception:
        return "/"


# --- Canonical endpoint identity -------------------------------------------
# A path segment is an object ID when it is a plain integer, a UUID, a
# MongoDB ObjectId (24 hex), or a long hex token. Payload residue appended
# to a segment (the path-injection probe appends e.g. ' to the last
# segment) makes the segment non-literal: an ID prefix followed by junk is
# still the ID, and a route name followed by junk is still the route name.
_ID_SEGMENT_RE = re.compile(
    r"^(?:\d+"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{24}"
    r"|[0-9a-fA-F]{16,})$"
)
_LITERAL_SEGMENT_RE = re.compile(r"^[\w.\-~]+$", re.UNICODE)
_ID_PREFIX_RE = re.compile(
    r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{12}|[0-9a-fA-F]{24}|[0-9a-fA-F]{16,})"
)


def _canonical_segment(segment):
    if _ID_SEGMENT_RE.match(segment):
        return "{id}"
    if _LITERAL_SEGMENT_RE.match(segment):
        return segment
    # Non-literal segment: payload residue, traversal dots, or an encoded
    # blob glued onto a prefix. Keep a meaningful literal prefix (the
    # route name or the object ID); drop pure junk to the placeholder.
    prefix_match = _ID_PREFIX_RE.match(segment)
    if prefix_match:
        return "{id}"
    prefix = re.match(r"^[\w.\-~]+", segment)
    if prefix and len(prefix.group(0)) >= 2:
        return prefix.group(0)
    return "{id}"


def canonical_path(url):
    """Canonical endpoint template for a concrete URL.

    '/posts/1' -> '/posts/{id}'; '/user/1%27' -> '/user/{id}';
    '/search?q=x' -> '/search'. Static route segments pass through
    unchanged, so genuinely different routes never collapse together.
    """
    path = _split_path(url)
    if path == "/":
        return "/"
    return "/".join(
        _canonical_segment(seg) if seg else seg for seg in path.split("/")
    ) or "/"


def canonical_endpoint_key(method, url):
    """The one endpoint identity used by grouping AND summaries."""
    return ((method or "GET").upper(), canonical_path(url or ""))


def _derive_parameter(finding, url, canon):
    """Best-effort parameter name for findings stored before the
    pipeline recorded the bound parameter explicitly.

    A probe whose payload rode in the path (raw path differs from the
    canonical template) is a "path" parameter; a URL with exactly one
    query key names that key; anything else stays unknown ("").
    """
    if _split_path(url) != canon:
        return "path"
    try:
        keys = [k for k, _ in parse_qsl(urlsplit(url or "").query)]
    except Exception:
        keys = []
    unique = list(dict.fromkeys(keys))
    if len(unique) == 1:
        return unique[0]
    return ""


def _parse_proof(raw):
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except (ValueError, TypeError):
            return None
    return None


def _evidence_of(finding, proof):
    """(evidence_class, evidence_text) for one finding.

    The class is what makes two findings TRUE duplicates of each other:
    same endpoint + attack + parameter + evidence class collapses into
    one instance with a repeat count. The text is the human-readable
    proof/observation shown in the UI.
    """
    triggered = (finding.get("signature_triggered") or "").strip()
    if proof:
        text = (proof.get("actual") or proof.get("reason") or "").strip()
        klass = triggered or (proof.get("expected") or "").strip()
        return klass, text
    return triggered, triggered


def _fix_first_line(group):
    top = group["vulns"][0] if group["vulns"] else None
    if top and top["recommendation"]:
        first = top["recommendation"].split(". ")[0].strip()
        return first[:157] + "..." if len(first) > 160 else first
    if top:
        # The card heading already names the endpoint; repeating it here
        # would render the endpoint twice inside its own card.
        return (f"Review {top['attack_type']} — highest risk on "
                f"this endpoint.")
    return ""


def group_findings(findings):
    """Deduplicate + group finding dicts by canonical endpoint.

    Each finding dict may carry: id, url, method, attack_type, severity,
    finding_status, risk_score, signature_score, ml_score, lstm_score,
    recommendation, and optionally parameter, signature_triggered,
    proof_detail (dict or JSON string), request_payload, response_status.

    Returns {"groups": [...], "summary": {...}} with groups sorted by
    score descending. Each group is ONE endpoint: its attacks (one per
    attack_type) are nested inside, and each attack carries its
    parameter-level instances — distinct parameters / evidence classes
    are never merged away, while true duplicates (same parameter, same
    evidence class) collapse into one instance with a repeat count.
    """
    vulns = {}  # (method, canonical path, attack_type) -> merged attack
    for f in findings or []:
        url = f.get("url") or "Base URL"
        method = (f.get("method") or "GET").upper()
        path = canonical_path(url)
        attack = f.get("attack_type") or "None"
        key = (method, path, attack)
        if key not in vulns:
            vulns[key] = {
                "method": method,
                "path": path,
                "url": url,
                "attack_type": attack,
                "severity": _norm_severity(f.get("severity")),
                "finding_status": f.get("finding_status") or "Informational",
                "risk_score": float(f.get("risk_score") or 0.0),
                "signature_score": float(f.get("signature_score") or 0.0),
                "ml_score": float(f.get("ml_score") or 0.0),
                "lstm_score": float(f.get("lstm_score") or 0.0),
                "recommendation": f.get("recommendation") or "",
                "evidence_count": 0,
                "finding_ids": [],
                "top_finding_id": f.get("id"),
                "parameters": [],
                "instances": [],
                "_instance_map": {},
                "_params_seen": set(),
            }
        v = vulns[key]
        v["evidence_count"] += 1
        if f.get("id") is not None:
            v["finding_ids"].append(f.get("id"))
        risk = float(f.get("risk_score") or 0.0)
        if risk > v["risk_score"]:
            v["risk_score"] = risk
            v["signature_score"] = float(f.get("signature_score") or 0.0)
            v["ml_score"] = float(f.get("ml_score") or 0.0)
            v["lstm_score"] = float(f.get("lstm_score") or 0.0)
            v["top_finding_id"] = f.get("id")
            if f.get("recommendation"):
                v["recommendation"] = f.get("recommendation")
        if SEVERITY_ORDER.get(severity_key(f.get("severity")), 3) < SEVERITY_ORDER.get(severity_key(v["severity"]), 3):
            v["severity"] = _norm_severity(f.get("severity"))
        if STATUS_ORDER.get(f.get("finding_status"), 2) < STATUS_ORDER.get(v["finding_status"], 2):
            v["finding_status"] = f.get("finding_status")

        # Parameter-level instance: never merge distinct parameters or
        # distinct evidence classes; collapse only true duplicates.
        parameter = (f.get("parameter") or "").strip()
        if not parameter:
            parameter = _derive_parameter(f, url, path)
        if parameter and parameter not in v["_params_seen"]:
            v["_params_seen"].add(parameter)
            v["parameters"].append(parameter)
        proof = _parse_proof(f.get("proof_detail"))
        ev_class, ev_text = _evidence_of(f, proof)
        ikey = (parameter, ev_class)
        inst = v["_instance_map"].get(ikey)
        if inst is None:
            inst = {
                "parameter": parameter,
                "evidence_class": ev_class,
                "evidence": ev_text,
                "count": 0,
                "finding_id": f.get("id"),
                "finding_status": f.get("finding_status") or "Informational",
                "severity": _norm_severity(f.get("severity")),
                "risk_score": risk,
                "signature_score": float(f.get("signature_score") or 0.0),
                "ml_score": float(f.get("ml_score") or 0.0),
                "lstm_score": float(f.get("lstm_score") or 0.0),
                "payload": (f.get("request_payload") or "")[:200],
                "response_status": f.get("response_status"),
            }
            v["_instance_map"][ikey] = inst
            v["instances"].append(inst)
        inst["count"] += 1
        if risk > inst["risk_score"]:
            inst["risk_score"] = risk
            inst["signature_score"] = float(f.get("signature_score") or 0.0)
            inst["ml_score"] = float(f.get("ml_score") or 0.0)
            inst["lstm_score"] = float(f.get("lstm_score") or 0.0)
            inst["finding_id"] = f.get("id")
            inst["payload"] = (f.get("request_payload") or "")[:200]
            inst["response_status"] = f.get("response_status")
            if ev_text:
                inst["evidence"] = ev_text
        if STATUS_ORDER.get(f.get("finding_status"), 2) < STATUS_ORDER.get(inst["finding_status"], 2):
            inst["finding_status"] = f.get("finding_status")
        if SEVERITY_ORDER.get(severity_key(f.get("severity")), 3) < SEVERITY_ORDER.get(severity_key(inst["severity"]), 3):
            inst["severity"] = _norm_severity(f.get("severity"))

    groups = {}  # (method, canonical path) -> endpoint group
    for v in vulns.values():
        v.pop("_instance_map", None)
        v.pop("_params_seen", None)
        v["instances"].sort(key=lambda i: (
            STATUS_ORDER.get(i["finding_status"], 2), -i["risk_score"],
            i["parameter"]))
        v["finding_count"] = v["evidence_count"]
        gkey = (v["method"], v["path"])
        if gkey not in groups:
            groups[gkey] = {
                "method": v["method"],
                "path": v["path"],
                "url": v["url"],
                "vulns": [],
                "score": 0.0,
                "severity": "Low",
                "finding_status": "Informational",
                "max_risk": 0.0,
                "example_urls": [],
                "parameters": [],
            }
        g = groups[gkey]
        g["vulns"].append(v)
        if v["url"] not in g["example_urls"] and len(g["example_urls"]) < 3:
            g["example_urls"].append(v["url"])
        for param in v["parameters"]:
            if param not in g["parameters"]:
                g["parameters"].append(param)
        g["max_risk"] = max(g["max_risk"], v["risk_score"])

    result = list(groups.values())
    for g in result:
        g["vulns"].sort(key=lambda v: (
            STATUS_ORDER.get(v["finding_status"], 2),
            SEVERITY_ORDER.get(severity_key(v["severity"]), 4),
            -v["risk_score"], v["attack_type"]))
        # Representative is the first vuln under proof-first ordering. Thus
        # Confirmed Low + Suspected Critical on one endpoint is represented
        # as Confirmed/Low; the suspected item stays nested for verification
        # and does not elevate the endpoint above other Confirmed groups.
        rep = g["vulns"][0]
        g["finding_status"] = rep["finding_status"]
        g["severity"] = rep["severity"]
        g["top_risk_group"] = ("Confirmed" if rep["finding_status"] == "Confirmed"
                               else "Needs verification" if rep["finding_status"] == "Suspected"
                               else "Informational")
        g["score"] = rep["risk_score"]
        for v in g["vulns"]:
            v["score"] = v["risk_score"]
        g["attack_count"] = len(g["vulns"])
        g["finding_count"] = sum(v["evidence_count"] for v in g["vulns"])
        g["fix_first"] = _fix_first_line(g)
        # Advisory tiebreak (merge pass, measured): the ML layers' points now
        # carry a measured weight in risk scores (2026-12-04),
        # but among groups tied on score+risk — the common case for
        # Suspected findings, which all sit at the same pattern points
        # — the group whose responses also look anomalous to Layers 2/3
        # ranks first. This is the triage role the models measured fit
        # for; it never outranks proof/severity.
        g["advisory"] = max(
            (float(v.get("ml_score") or 0.0) + float(v.get("lstm_score") or 0.0)
             for v in g["vulns"]),
            default=0.0,
        )
    result.sort(key=lambda g: (
        STATUS_ORDER.get(g["finding_status"], 2),
        SEVERITY_ORDER.get(severity_key(g["severity"]), 4),
        -g["score"], -g["advisory"], g["path"]))

    summary = {
        "endpoint_groups": len(result),
        "vulnerable_endpoints": len(result),
        "critical_endpoints": sum(
            1 for g in result if any(
                v["severity"] == "Critical" and v["finding_status"] in VULN_STATUSES
                for v in g["vulns"])),
        "confirmed_endpoints": sum(
            1 for g in result if any(
                v["finding_status"] == "Confirmed" for v in g["vulns"])),
        "attack_count": sum(g["attack_count"] for g in result),
        "finding_count": sum(g["finding_count"] for g in result),
    }
    return {"groups": result, "summary": summary}


def select_top_risks(groups, limit=TOP_RISKS_COUNT):
    """Proof-first Top Risks selection from endpoint groups.

    Confirmed groups first, then Needs verification (Suspected), each by
    representative severity and risk. Informational-only groups excluded.
    """
    eligible = [g for g in groups or [] if g.get("finding_status") in VULN_STATUSES]
    eligible.sort(key=lambda g: (
        STATUS_ORDER.get(g.get("finding_status"), 2),
        SEVERITY_ORDER.get(severity_key(g.get("severity")), 4),
        -float(g.get("score") or 0.0),
        -float(g.get("advisory") or 0.0),
        g.get("path") or ""))
    return eligible[:limit]
