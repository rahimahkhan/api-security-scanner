"""Single-document scan-result payloads (data-architecture redesign).

Before this module, every finding was its own database document/row,
written one-by-one during the scan and re-streamed on every page view
and every 2 s live poll — one big scan cost tens of thousands of
Firestore reads. Now a scan's findings live in memory while it runs
(database/live_store.py) and are persisted ONCE at completion as one
compact payload:

    {"v": 1,
     "endpoints": [{"u": url, "m": method}, ...],
     "findings":  [{"e": endpoint_index, "a": attack_type, ...}, ...]}

Findings reference their endpoint by INDEX into the endpoints list, so
the (long) endpoint URL is stored once per endpoint instead of once
per finding. Keys are single letters for the same reason: a typical
finding serializes to ~350-600 bytes, so a 500-finding scan is
~300 KB — comfortably inside Firestore's 1 MiB document limit as ONE
document. Larger payloads split deterministically: the main document
holds the longest prefix that fits MAX_DOC_BYTES and the remainder is
packed into chunk strings of at most MAX_DOC_BYTES each (the Firestore
backend stores them as chunk documents; the SQL backend stores the
whole payload in one TEXT column and never chunks).

This module is pure data transformation — no database access — so both
backends and the dispatcher share exactly one shape.
"""
import json
from datetime import datetime
from types import SimpleNamespace

# Firestore's per-document limit is 1,048,576 bytes; the payload string
# shares the session document with the session's own fields, so keep a
# safety margin.
MAX_DOC_BYTES = 850_000

PAYLOAD_VERSION = 1

# Finding fields, full name -> compact payload key. Order is stable.
# These compact keys are a STORED format: payload documents already in
# the database use them, so they never change. In particular "dl" is
# the legacy tag for the lstm_score field — the Layer 3 (Response Body
# Model) points; the tag predates the 2026-12-04 rename and is kept so
# stored payloads stay readable.
_FIELD_KEYS = [
    ("attack_type", "a"),
    ("severity", "s"),
    ("risk_score", "r"),
    ("finding_status", "fs"),
    ("signature_triggered", "st"),
    ("ml_score", "ml"),
    ("lstm_score", "dl"),
    ("signature_score", "ss"),
    ("recommendation", "rec"),
    ("request_payload", "rp"),
    ("parameter", "p"),
    ("response_status", "rs"),
    ("response_size", "rz"),
    ("response_time", "rt"),
    ("proof_detail", "pd"),
    ("created_at", "ca"),
]
_TO_COMPACT = dict(_FIELD_KEYS)
_FROM_COMPACT = {v: k for k, v in _FIELD_KEYS}

_NUMERIC_FIELDS = {"risk_score", "ml_score", "lstm_score", "signature_score",
                   "response_size", "response_time"}


def finding_to_compact(finding: dict, endpoint_index: int) -> dict:
    """One finding dict (full field names, as save_finding receives
    them) -> compact payload form."""
    out = {"e": endpoint_index}
    for full, compact in _FIELD_KEYS:
        value = finding.get(full)
        if full == "created_at" and isinstance(value, datetime):
            value = value.isoformat()
        elif full == "proof_detail" and value is not None \
                and not isinstance(value, (str, int, float, bool, list, dict)):
            value = str(value)
        if value is not None:
            out[compact] = value
    return out


def compact_to_finding(compact: dict) -> dict:
    """Compact payload form -> finding dict with full field names and
    the defaults the read paths rely on."""
    out = {
        "attack_type": "None",
        "severity": "Low",
        "risk_score": 0.0,
        "finding_status": "Informational",
        "signature_triggered": "",
        "ml_score": 0.0,
        "lstm_score": 0.0,
        "signature_score": 0.0,
        "recommendation": "",
        "request_payload": "",
        "parameter": "",
        "response_status": 200,
        "response_size": 0,
        "response_time": 0.0,
        "proof_detail": None,
        "created_at": None,
        "endpoint_index": 0,
    }
    for compact_key, value in (compact or {}).items():
        if compact_key == "e":
            out["endpoint_index"] = value
        elif compact_key in _FROM_COMPACT:
            out[_FROM_COMPACT[compact_key]] = value
    ca = out.get("created_at")
    if isinstance(ca, str):
        try:
            out["created_at"] = datetime.fromisoformat(ca)
        except ValueError:
            out["created_at"] = None
    return out


def build_payload(endpoints: list, findings: list) -> dict:
    """endpoints: [{"url","method"}]; findings: full-name dicts that
    each carry "endpoint_index". Returns the payload dict."""
    return {
        "v": PAYLOAD_VERSION,
        "endpoints": [
            {"u": ep.get("url") or "", "m": (ep.get("method") or "GET").upper()}
            for ep in endpoints
        ],
        "findings": [
            finding_to_compact(f, int(f.get("endpoint_index") or 0))
            for f in findings
        ],
    }


def payload_endpoints(payload: dict) -> list:
    """Payload -> [{"url","method"}] full-name endpoint dicts."""
    return [
        {"url": ep.get("u") or "", "method": ep.get("m") or "GET"}
        for ep in (payload or {}).get("endpoints") or []
    ]


def payload_findings(payload: dict) -> list:
    """Payload -> list of full-name finding dicts (with endpoint_index)."""
    return [compact_to_finding(c) for c in (payload or {}).get("findings") or []]


def _dumps(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def split_payload(payload: dict):
    """Serialize a payload into (main_str, [chunk_str, ...]).

    Deterministic packing: the main string holds the endpoints plus the
    longest prefix of findings that keeps it <= MAX_DOC_BYTES; the
    remaining findings are packed greedily into chunk strings (each a
    JSON object {"findings": [...]}) of at most MAX_DOC_BYTES. A
    typical scan (<= ~1,400 findings) needs no chunks at all.
    """
    full = _dumps(payload)
    if len(full.encode("utf-8")) <= MAX_DOC_BYTES:
        return full, []
    endpoints = payload.get("endpoints") or []
    findings = payload.get("findings") or []
    finding_strs = [_dumps(f) for f in findings]

    def _pack(strs, base_obj, base_size):
        """Greedily pack finding strings into groups whose serialized
        container stays within MAX_DOC_BYTES. Returns list of groups."""
        groups = []
        current = []
        size = base_size
        for s in strs:
            add = len(s.encode("utf-8")) + 1  # comma
            if current and size + add > MAX_DOC_BYTES:
                groups.append(current)
                current = []
                size = base_size
                add = len(s.encode("utf-8")) + 1
            current.append(s)
            size += add
        if current:
            groups.append(current)
        return groups

    # Main document: {"v":1,"endpoints":[...],"findings":[...]}
    main_base = len(_dumps({"v": PAYLOAD_VERSION, "endpoints": endpoints,
                            "findings": []}).encode("utf-8"))
    groups = _pack(finding_strs, None, main_base)
    main_group = groups[0] if groups else []
    main = {"v": PAYLOAD_VERSION, "endpoints": endpoints,
            "findings": [json.loads(s) for s in main_group]}
    chunks = []
    for group in groups[1:]:
        chunk_base = len(_dumps({"findings": []}).encode("utf-8"))
        # A single group was packed against the main base size; re-pack
        # against the smaller chunk base can only merge groups, never
        # split them, so each group is already within the chunk limit.
        _ = chunk_base
        chunks.append(_dumps({"findings": [json.loads(s) for s in group]}))
    return _dumps(main), chunks


def join_payload(main_str: str, chunk_strs) -> dict:
    """Inverse of split_payload: reassemble the full payload dict."""
    payload = json.loads(main_str)
    findings = payload.get("findings") or []
    for chunk in chunk_strs or []:
        part = json.loads(chunk)
        findings.extend(part.get("findings") or [])
    payload["findings"] = findings
    return payload


def serialize_payload(payload: dict) -> str:
    """Whole payload as one JSON string (the SQL backend's stored form)."""
    return _dumps(payload)


def parse_payload(payload_str: str):
    if not payload_str:
        return None
    try:
        data = json.loads(payload_str)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or "findings" not in data:
        return None
    return data


def visible_finding(finding: dict) -> bool:
    """The read filter both legacy backends apply in
    get_session_findings: a finding surfaces when it scored, or when it
    is a zero-score Informational note (e.g. the CSRF candidate note).
    The payload/memory read paths apply the identical rule so counts
    reconcile everywhere."""
    return (finding.get("risk_score") or 0) > 0 or \
        (finding.get("finding_status") or "") == "Informational"


def finding_id(session_id, index: int) -> str:
    """Stable synthetic id for a payload/memory finding. The 'emb:'
    prefix can never collide with a Firestore auto-id or a SQL integer
    id, so get_finding_by_id can route on it."""
    return f"emb:{session_id}:{index}"


def parse_finding_id(value):
    """'emb:<session_id>:<index>' -> (session_id_str, index) or None."""
    if not isinstance(value, str) or not value.startswith("emb:"):
        return None
    sid, sep, idx = value[4:].rpartition(":")
    if not sep or not idx.isdigit():
        return None
    return sid, int(idx)


def endpoint_id(session_id, index: int) -> str:
    return f"emb-ep:{session_id}:{index}"


def parse_endpoint_id(value):
    if not isinstance(value, str) or not value.startswith("emb-ep:"):
        return None
    sid, sep, idx = value[7:].rpartition(":")
    if not sep or not idx.isdigit():
        return None
    return sid, int(idx)


def finding_namespace(finding: dict, session_id, index: int,
                      endpoints: list, target_url: str = ""):
    """Build the namespace object the routes/templates consume, shaped
    like a legacy finding row: attribute access, .endpoint.url/.method,
    plus the denormalized endpoint_url/endpoint_method the Firestore
    backend used to store per finding."""
    ep_index = finding.get("endpoint_index") or 0
    if 0 <= ep_index < len(endpoints):
        ep = endpoints[ep_index]
        ep_url, ep_method = ep.get("url") or target_url, ep.get("method") or "GET"
    else:
        ep_url, ep_method = target_url, "GET"
    ns = SimpleNamespace(
        id=finding_id(session_id, index),
        session_id=session_id,
        endpoint_id=endpoint_id(session_id, ep_index),
        endpoint=SimpleNamespace(url=ep_url, method=ep_method),
        endpoint_url=ep_url,
        endpoint_method=ep_method,
    )
    for field in ("attack_type", "severity", "finding_status",
                  "signature_triggered", "recommendation", "request_payload",
                  "parameter", "proof_detail", "created_at"):
        setattr(ns, field, finding.get(field))
    for field in ("risk_score", "ml_score", "lstm_score", "signature_score",
                  "response_status", "response_size", "response_time"):
        setattr(ns, field, finding.get(field) or 0)
    return ns


def findings_to_namespaces(payload_or_findings, session_id, endpoints,
                           target_url: str = ""):
    """Full-name finding dicts -> filtered namespace list (read filter
    applied, synthetic ids assigned by stored index)."""
    if isinstance(payload_or_findings, dict):
        findings = payload_findings(payload_or_findings)
    else:
        findings = payload_or_findings
    out = []
    for idx, fd in enumerate(findings):
        if visible_finding(fd):
            out.append(finding_namespace(fd, session_id, idx, endpoints,
                                         target_url))
    return out
