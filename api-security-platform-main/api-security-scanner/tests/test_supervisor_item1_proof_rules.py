import pytest
from detection.signature import SignatureDetector

JSON={"content-type":"application/json"}
def analyze(body, baseline_body='{"error":"unauthorized"}', baseline_status=401, status=200, category="Auth_Weakness"):
    return SignatureDetector().analyze(
        dict(url="http://t/private", payload="Bearer null" if category=="Auth_Weakness" else "", attack_category=category,
             status_code=status, response_size=len(body), response_headers=JSON,
             response_body=body, request_headers={"Authorization":"Bearer null"} if category=="Auth_Weakness" else {}),
        dict(url="http://t/private", status_code=baseline_status,
             response_size=len(baseline_body), response_headers=JSON,
             response_body=baseline_body, response_time=0.1))

def test_auth_confirmed_only_rejected_baseline_new_sensitive_field():
    r=analyze('{"email":"alice@example.com"}')
    assert r["finding_status"]=="Confirmed" and r["has_proof"]

@pytest.mark.parametrize("baseline_status",[200,201,400,404])
def test_auth_no_rejected_baseline_is_suspected(baseline_status):
    r=analyze('{"email":"alice@example.com"}',baseline_status=baseline_status)
    assert r["finding_status"]=="Suspected" and not r["has_proof"]

def test_auth_sensitive_field_already_in_baseline_is_suspected():
    r=analyze('{"email":"alice@example.com","ok":true}',
              baseline_body='{"email":"public@example.com"}')
    assert r["finding_status"]=="Suspected" and not r["has_proof"]

@pytest.mark.parametrize("body",[
 '{"password":"********"}','{"password":"password123"}',
 '{"api_key":"example-api-key"}','{"access_token":"test-token-123"}',
 '{"secret_key":"changeme"}','{"password":"null"}','{"password":"aaaaaa"}',
 '{"ssn":"000-12-3456"}','{"ssn":"666-12-3456"}','{"ssn":"900-12-3456"}',
 '{"ssn":"123-00-6789"}','{"ssn":"123-45-0000"}','{"ssn":"123-45-6789"}',
])
def test_placeholder_sensitive_values_are_suspected(body):
    r=analyze(body,category="Baseline_Inspection")
    assert r["attack_type"]=="Sensitive_Data_Exposure"
    assert r["finding_status"]=="Suspected" and not r["has_proof"]

@pytest.mark.parametrize("body",[
 '{"username":"alice","password":"secret123"}',
 '{"password":"CorrectHorse9!"}','{"api_key":"sk-live-9f8e7d6c5b"}',
 '{"ssn":"078-05-1121"}',
])
def test_genuine_sensitive_values_remain_confirmed(body):
    r=analyze(body,category="Baseline_Inspection")
    assert r["attack_type"]=="Sensitive_Data_Exposure"
    assert r["finding_status"]=="Confirmed" and r["has_proof"]

# --- Item 1 closure: unauthenticated baseline + exact placeholder matching ---
from core.request_engine import RequestEngine
from main import _fetch_unauthenticated_baseline, _is_broken_auth_probe
from detection.risk_scorer import RiskScorer

class _FakeTargetEngine(RequestEngine):
    def __init__(self, public=False, properly_protected=False, cookie_only=False):
        super().__init__(headers={"Authorization":"Bearer valid-token",
            "X-API-Key":"valid-key","Cookie":"session=valid",
            "User-Agent":"test"})
        self.public=public; self.properly_protected=properly_protected; self.cookie_only=cookie_only; self.seen=[]; self.cookie_flags=[]
    def send_request(self, method, url, custom_headers=None, omit_headers=None, disable_cookies=False, **kw):
        headers=self._merged_headers(custom_headers, omit_headers)
        self.seen.append(dict(headers)); self.cookie_flags.append(disable_cookies)
        if self.public:
            status, body=200,'{"email":"public@example.com"}'
        elif self.cookie_only and headers.get("Cookie")=="session=valid":
            status, body=200,'{"email":"alice@example.com"}'
        elif self.cookie_only and "Authorization" in headers:
            status, body=200,'{"email":"alice@example.com"}'
        elif headers.get("Authorization")=="Bearer valid-token" or headers.get("X-API-Key")=="valid-key":
            status, body=200,'{"email":"alice@example.com"}'
        elif "Authorization" in headers and not self.properly_protected:
            status, body=200,'{"email":"alice@example.com"}'
        else:
            status, body=401,'{"error":"unauthorized"}'
        return dict(method=method,url=url,status_code=status,response_body=body,
                    response_size=len(body),response_time=0.01,request_headers=headers,
                    response_headers=JSON,payload="")

def _auth_result(public=False, properly_protected=False, cookie_only=False):
    engine=_FakeTargetEngine(public=public, properly_protected=properly_protected, cookie_only=cookie_only)
    normal=engine.send_request("GET","http://t/private")
    assert normal["status_code"]==200
    baseline=_fetch_unauthenticated_baseline(engine,"GET","http://t/private")
    assert not any(k.lower() in {"authorization","x-api-key","cookie"} for k in engine.seen[-1])
    probe=engine.send_request("GET","http://t/private",
        custom_headers={"Authorization":"Bearer "+"nu"+"ll"},
        omit_headers=("X-API-Key","Cookie"), disable_cookies=True)
    probe.update(attack_category="Auth_Weakness",payload="Bearer "+"nu"+"ll")
    assert engine.cookie_flags[-2:]==[True,True]
    return SignatureDetector().analyze(probe, baseline_telemetry=baseline)

def test_deliberately_flawed_protected_endpoint_confirmed_despite_valid_token_baseline():
    r=_auth_result(public=False)
    assert r["finding_status"]=="Confirmed" and r["has_proof"]

def test_public_endpoint_not_confirmed():
    r=_auth_result(public=True)
    assert r["finding_status"]=="Suspected" and not r["has_proof"]

def test_broken_auth_probe_detection():
    assert _is_broken_auth_probe({"type":"Broken_Authentication_JWT"})
    assert _is_broken_auth_probe({"type":"x","attack_category":"Auth_Weakness"})
    assert not _is_broken_auth_probe({"type":"SQL_Injection"})

@pytest.mark.parametrize("body",[
 '{"password":"contestWinner9!"}','{"api_key":"exampleishSecret9x"}',
 '{"secret_key":"demonstrationKey42!"}','{"access_token":"testamentToken99"}',
])
def test_real_secret_containing_placeholder_substring_not_rejected(body):
    r=analyze(body,category="Baseline_Inspection")
    assert r["finding_status"]=="Confirmed" and r["has_proof"]

@pytest.mark.parametrize("body",[
 '{"api_key":"example-api-key"}','{"access_token":"test-token-123"}',
 '{"secret_key":"demo-secret-value"}','{"password":"change-me-now"}',
])
def test_exact_placeholder_tokens_still_suspected(body):
    r=analyze(body,category="Baseline_Inspection")
    assert r["finding_status"]=="Suspected" and not r["has_proof"]

def _score(has_proof, matched):
    return RiskScorer().calculate_risk(
        signature_result={"has_proof":has_proof,"matched":matched,
            "is_vulnerable":has_proof,"points":0,"attack_type":"SQL_Injection",
            "finding_status":"Confirmed" if has_proof else "Suspected",
            "proof_of_concept":"proof" if has_proof else ""},
        ml_result={"points":25,"supervised_points":10,"is_anomaly":True},
        body_result={"lstm_points":15,"lstm_probability":0.9,"is_anomaly":True},
        endpoint_url="http://t/a", http_method="GET",
        telemetry_data={"status_code":200,"response_size":100,"response_time":0.1})

def test_ml_points_included_with_proof_even_without_signature():
    r=_score(has_proof=True, matched=False)
    assert r["confidence_multiplier"]==1.0
    assert r["total_score"]==66.0

def test_ml_points_zero_when_neither_proof_nor_signature():
    r=_score(has_proof=False, matched=False)
    assert r["confidence_multiplier"]==0.0
    assert r["total_score"]==0.0


def test_properly_protected_endpoint_no_broken_authentication_finding():
    r=_auth_result(properly_protected=True)
    assert not r["matched"] and not r["has_proof"]
    assert r["attack_type"] != "Auth_Weakness" or not r["matched"]

def test_cookie_auth_flawed_endpoint_confirmed_without_cookie_baseline():
    r=_auth_result(cookie_only=True)
    assert r["finding_status"]=="Confirmed" and r["has_proof"]

def test_test_prefixed_random_secret_not_placeholder():
    r=analyze('{"api_key":"test-9fK2xQ7mZ4pL8s"}',category="Baseline_Inspection")
    assert r["finding_status"]=="Confirmed" and r["has_proof"]
