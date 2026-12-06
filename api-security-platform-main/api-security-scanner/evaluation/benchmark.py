#!/usr/bin/env python3
"""Release-gate benchmark: scanner verdicts vs hand-verified ground truth.

The expectations in benchmark_expectations.json come ONLY from manual
verification recorded in the FYP guide (section 7: the accuracy loop;
section 7.7: the capabilities round) — never from the scanner itself.
The gate's rules:

  * every expectation must be met (a designed vulnerability the tool
    must reach at its stated minimum grade);
  * no expectation's maximum grade may be exceeded (s11's performed
    error surface must stay an annotated Suspected lead, never a
    Confirm — loosening that gate is what the by-color false Confirmed
    walked through);
  * EVERY Confirmed finding must be explained by an expectation that
    allows a Confirmed for that attack type (and URL, when scoped) —
    an unexplained Confirmed is treated as a possible false positive
    and fails the gate;
  * per-target Confirmed caps hold (zero-Confirmed targets stay zero).

Usage (from the api-security-scanner directory):
    python -m evaluation.benchmark [--targets s13,s16] [--out report.json]
    python -m evaluation.benchmark --from-dir DIR   # re-grade saved dumps

Each target is scanned in a subprocess with a scratch SQLite database
(the scan driver pattern from the accuracy loop), so the gate never
touches the live service's data. Exit code 0 = gate passed.

Sandboxed networks whose DNS maps public names into private ranges
make the scanner's SSRF guard refuse the (genuinely public) targets;
on such a network only, export the scanner's documented lab override
ALLOW_PRIVATE_SCAN_TARGETS=1 before running the gate. Never set it on
the deployed service.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER_ROOT = os.path.dirname(HERE)
DEFAULT_EXPECTATIONS = os.path.join(HERE, "benchmark_expectations.json")

STATUS_RANK = {"Informational": 0, "Suspected": 1, "Confirmed": 2}


def load_expectations(path: str = DEFAULT_EXPECTATIONS) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _matches(entry: dict, finding: dict) -> bool:
    if entry.get("attack_type") and entry["attack_type"] != finding.get("attack_type"):
        return False
    needle = entry.get("url_contains")
    if needle and needle not in (finding.get("url") or ""):
        return False
    return True


def evaluate_target(expectation: dict, findings: list) -> list:
    """Grade one target's findings against its expectations.

    Returns a list of (check_name, ok, detail) rows. Pure function —
    the comparison logic is unit-tested without any network.
    """
    rows = []
    confirmed = [f for f in findings if f.get("finding_status") == "Confirmed"]
    expects = expectation.get("expect") or []

    for entry in expects:
        label = entry.get("attack_type") or "?"
        if entry.get("url_contains"):
            label += f" @ {entry['url_contains']}"
        matching = [f for f in findings if _matches(entry, f)]
        min_status = entry.get("min_status")
        if min_status:
            need = STATUS_RANK[min_status]
            got = sum(1 for f in matching
                      if STATUS_RANK.get(f.get("finding_status"), 0) >= need)
            want = int(entry.get("min_count", 1))
            rows.append((f"expect {label} >= {min_status} x{want}",
                         got >= want, f"found {got}"))
        max_status = entry.get("max_status")
        if max_status:
            cap = STATUS_RANK[max_status]
            over = [f for f in matching
                    if STATUS_RANK.get(f.get("finding_status"), 0) > cap]
            rows.append((f"expect {label} <= {max_status}",
                         not over,
                         f"{len(over)} finding(s) above the cap" if over else "within cap"))

    for entry in expectation.get("forbid_confirmed") or []:
        label = entry.get("attack_type") or "?"
        if entry.get("url_contains"):
            label += f" @ {entry['url_contains']}"
        bad = [f for f in confirmed if _matches(entry, f)]
        rows.append((f"forbid Confirmed {label}", not bad,
                     f"{len(bad)} forbidden Confirmed" if bad else "clean"))

    for f in confirmed:
        explained = any(
            _matches(e, f) and e.get("min_status") == "Confirmed"
            and STATUS_RANK.get(e.get("max_status", "Confirmed"), 2) >= 2
            for e in expects)
        rows.append((f"Confirmed explained: {f.get('attack_type')} {f.get('url')}",
                     explained,
                     "matches a Confirmed expectation" if explained
                     else "UNEXPLAINED Confirmed — possible false positive"))

    cap = expectation.get("max_confirmed")
    if cap is not None:
        rows.append((f"max_confirmed {cap}", len(confirmed) <= cap,
                     f"{len(confirmed)} Confirmed"))
    return rows


def _scan_one(name: str, url: str, workdir: str) -> str:
    """Scan one target in this process (subprocess entry point)."""
    os.chdir(SCANNER_ROOT)
    if SCANNER_ROOT not in sys.path:
        sys.path.insert(0, SCANNER_ROOT)
    db_path = os.path.join(workdir, f"bench-{name}.db")
    if os.path.exists(db_path):
        os.remove(db_path)
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    os.environ.pop("DB_BACKEND", None)

    import main as scanner
    from database.db import get_session_findings

    session_id = scanner.run_pipeline(url, return_session_id=True)
    findings = []
    for f in get_session_findings(session_id):
        ep = f.endpoint
        findings.append({
            "attack_type": f.attack_type,
            "severity": f.severity,
            "finding_status": f.finding_status,
            "risk_score": f.risk_score,
            "url": ep.url if ep else None,
            "method": ep.method if ep else None,
            "parameter": getattr(f, "parameter", "") or "",
            "request_payload": getattr(f, "request_payload", "") or "",
        })
    out_path = os.path.join(workdir, f"{name}.json")
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump({"target": url, "name": name, "findings": findings},
                  fh, indent=1)
    return out_path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", default="",
                        help="comma-separated target names (default: all)")
    parser.add_argument("--expectations", default=DEFAULT_EXPECTATIONS)
    parser.add_argument("--workdir", default="",
                        help="scratch dir for scan DBs and dumps")
    parser.add_argument("--from-dir", default="",
                        help="grade existing <name>.json dumps instead of scanning")
    parser.add_argument("--out", default="", help="write the JSON report here")
    parser.add_argument("--scan-one", nargs=2, metavar=("NAME", "URL"),
                        help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.scan_one:
        name, url = args.scan_one
        _scan_one(name, url, args.workdir or tempfile.mkdtemp())
        return 0

    spec = load_expectations(args.expectations)
    targets = spec.get("targets") or []
    if args.targets:
        wanted = {t.strip() for t in args.targets.split(",") if t.strip()}
        targets = [t for t in targets if t["name"] in wanted]

    workdir = args.workdir or tempfile.mkdtemp(prefix="xploiter-bench-")
    os.makedirs(workdir, exist_ok=True)

    report = {"targets": []}
    all_ok = True
    print("=" * 78)
    print("XPLOITER RELEASE-GATE BENCHMARK — scanner vs hand-verified truth")
    print("=" * 78)
    for target in targets:
        name = target["name"]
        dump_path = os.path.join(workdir, f"{name}.json")
        if args.from_dir:
            dump_path = os.path.join(args.from_dir, f"{name}.json")
        elif not os.path.exists(dump_path):
            print(f"\n[{name}] scanning {target['url']} ...")
            proc = subprocess.run(
                [sys.executable, "-m", "evaluation.benchmark",
                 "--scan-one", name, target["url"], "--workdir", workdir],
                cwd=SCANNER_ROOT)
            if proc.returncode != 0 or not os.path.exists(dump_path):
                print(f"[{name}] SCAN FAILED (exit {proc.returncode})")
                all_ok = False
                report["targets"].append(
                    {"name": name, "ok": False, "error": "scan failed"})
                continue
        with open(dump_path, encoding="utf-8") as fh:
            dump = json.load(fh)
        findings = dump.get("findings") or []
        rows = evaluate_target(target, findings)
        ok = all(r[1] for r in rows)
        all_ok = all_ok and ok
        n_conf = sum(1 for f in findings
                     if f.get("finding_status") == "Confirmed")
        print(f"\n[{name}] {target['url']} — {len(findings)} findings, "
              f"{n_conf} Confirmed — {'PASS' if ok else 'FAIL'}")
        for check, passed, detail in rows:
            print(f"  [{'ok' if passed else 'XX'}] {check} — {detail}")
        report["targets"].append({
            "name": name, "url": target["url"], "ok": ok,
            "findings": len(findings), "confirmed": n_conf,
            "checks": [{"check": c, "ok": p, "detail": d}
                       for c, p, d in rows],
        })
    print("\n" + "=" * 78)
    print("BENCHMARK:", "PASS" if all_ok else "FAIL")
    print("=" * 78)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1)
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
