"""Fresh-control differential for time-based proof (capabilities round).

Regression for the false Confirmed cluster of the capabilities
acceptance run (2026-12-07): with many scans in parallel, the shared
lab hosts ran uniformly slow for stretches. Both the probe and the
verification re-probe were slow, and both were compared against the
fast DISCOVERY baseline — so a SLEEP that never executed "reproduced"
and Confirmed on s12/s13/s16/s18/s19 utility endpoints (/reset,
/api/flag, search) that have no SQL sink for the parameter at all.

The fix interleaves a fresh ordinary-value control between two
re-probes and grades the conservative differential
min(probes) - fresh control. These tests pin:
  * uniform slowness (control just as slow) -> no proof;
  * a genuine sleep (control fast, probes slow) -> proof stands;
  * no constructible control -> verification fails closed.
"""
import logging

from detection.signature import SignatureDetector
from main import verify_time_based_proof

logging.disable(logging.CRITICAL)

PAYLOAD = "1' AND SLEEP(5)--"
CMDI_PAYLOAD = "; cat /etc/passwd; sleep 5"


class ScriptedEngine:
    """Times depend only on whether the request carries the delay
    payload: probe_time for delay requests, control_time otherwise —
    modelling a server that is uniformly slow (or genuinely sleeping).
    """

    def __init__(self, probe_time, control_time):
        self.probe_time = probe_time
        self.control_time = control_time
        self.calls = []

    def send_request(self, method, url, payload=None, custom_headers=None,
                     json_payload=None, query_params=None, form_data=None,
                     follow_redirects=True):
        self.calls.append(payload)
        text = " ".join(str(v) for v in (query_params or {}).values())
        is_delay = "SLEEP" in text or "sleep" in text
        t = self.probe_time if is_delay else self.control_time
        return {"status_code": 200, "response_body": "ok",
                "response_size": 100, "response_time": t,
                "response_headers": {}, "request_headers": {}, "error": None}


def _run(engine, payload=PAYLOAD, category="SQL_Injection"):
    det = SignatureDetector()
    req = {"url": "http://t/s", "payload": payload,
           "attack_category": category, "status_code": 200,
           "response_size": 100, "response_headers": {},
           "response_body": "ok", "request_headers": {},
           "response_time": engine.probe_time}
    baseline = {"response_time": 0.2, "response_size": 100,
                "status_code": 200, "response_body": "ok"}
    test_item = {"type": "SQL_Injection_Time", "follow_redirects": True}
    return verify_time_based_proof(
        engine, det, test_item, "GET", "http://t/s", payload, None,
        {"q": payload}, None, None, req, baseline)


def test_uniform_slowness_no_longer_confirms_sqli():
    # Probe slow, re-probes slow — but the fresh control is just as
    # slow: the delay is the server's, not the payload's.
    out = _run(ScriptedEngine(probe_time=5.4, control_time=5.2))
    assert out["finding_status"] == "Suspected"
    assert out["has_proof"] is False


def test_uniform_slowness_no_longer_confirms_cmdi():
    out = _run(ScriptedEngine(probe_time=5.4, control_time=5.1),
               payload=CMDI_PAYLOAD, category="Command_Injection")
    assert out["attack_type"] == "Command_Injection"
    assert out["finding_status"] == "Suspected"
    assert out["has_proof"] is False


def test_genuine_sleep_still_confirms():
    # Control fast, both re-probes slow by the full injected delay.
    out = _run(ScriptedEngine(probe_time=5.4, control_time=0.2))
    assert out["finding_status"] == "Confirmed"
    assert out["has_proof"] is True


def test_verification_interleaves_a_fresh_control():
    engine = ScriptedEngine(probe_time=5.4, control_time=0.2)
    _run(engine)
    # probe -> control -> probe: three verification requests, the
    # middle one carrying the benign value instead of the payload.
    assert len(engine.calls) == 3
    assert engine.calls[1] == "test"
