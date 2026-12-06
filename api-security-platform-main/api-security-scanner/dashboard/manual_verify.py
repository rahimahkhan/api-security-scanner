"""Manual verification steps per finding category (Pentest-Tools style)."""

def manual_verify_steps(attack_type, endpoint_url="", parameter=""):
    t=(attack_type or "").lower(); ep=endpoint_url or "the affected endpoint"; param=parameter or "the affected parameter"
    if "xss" in t or "cross-site scripting" in t:
        steps=[f"Open {ep} with a harmless unique marker in {param}, for example xploiter12345.",
        "Check whether the marker is reflected in the response and note the exact place where it appears.",
        "Only on an authorized test target, try a harmless script marker such as <script>alert('xploiter-xss')</script> in the same parameter.",
        "If the script runs in the browser, reflected XSS is verified. If it is encoded or blocked, keep the finding Suspected."]
    elif "bola" in t or "idor" in t or "object" in t:
        steps=["Log in with your own test account and request your own record from "+ep+".",
        "Keep the same login session and change only the object id to another test user's id.",
        "Compare the responses. If the second response returns another user's record, the finding is verified."]
    elif "sql" in t:
        steps=[f"Request {ep} normally and save the baseline response.",
        f"Repeat with a single quote in {param} and compare status, body and timing with the baseline.",
        "A database error or a consistent true/false difference verifies the issue; do not extract real data."]
    elif "command" in t:
        steps=[f"Request {ep} normally and save the baseline response.",
        f"Repeat with a harmless command separator and a benign echo marker in {param}.",
        "If the marker output appears in the response, command injection is verified."]
    elif "cors" in t:
        steps=[f"Send an OPTIONS request to {ep} with an untrusted Origin header, for example Origin: https://example.invalid.",
        "Check the Access-Control-Allow-Origin and Access-Control-Allow-Credentials response headers.",
        "If the untrusted origin is reflected, or * is returned with credentials allowed, the CORS policy is too broad."]
    elif "sensitive" in t or "data exposure" in t or "leak" in t:
        steps=[f"Log in with a test account and request {ep}.","List every field returned in the response.",
        "Check whether fields the client does not need, such as internal ids, roles or private contact details, are included."]
    elif "redirect" in t:
        steps=[f"Request {ep} with {param} set to an external test URL you control.",
        "Check the Location response header. Redirecting to the external URL verifies the open redirect."]
    elif "csrf" in t:
        steps=["Log in with a test account and note the state-changing request for "+ep+".",
        "Replay it from a different origin without a CSRF token using a test account.",
        "If the state change succeeds, CSRF protection is missing."]
    elif "graphql" in t:
        steps=[f"Send a GraphQL introspection query to {ep}.",
        "If the full schema is returned to an unauthenticated or low-privilege user, schema exposure is verified."]
    elif "file" in t or "lfi" in t or "traversal" in t:
        steps=[f"Request {ep} normally and save the baseline response.",
        f"Repeat with a traversal sequence in {param} pointing at a harmless known test file.",
        "If file contents outside the intended directory are returned, the finding is verified."]
    elif "xxe" in t:
        steps=[f"Send a normal XML request to {ep} and save the baseline response.",
        "Repeat with a harmless external-entity test document referencing a file you control.",
        "If the entity content is resolved in the response, XXE is verified."]
    elif "mass assignment" in t:
        steps=["Update your own test record through "+ep+" with only the normal fields.",
        "Repeat including an extra privileged field (for example role) with a harmless test value.",
        "Read the record back. If the privileged field changed, mass assignment is verified."]
    elif "auth" in t:
        steps=[f"Request {ep} without credentials and with wrong credentials; save both responses.",
        "Compare status, body and timing. Access granted, or a clear valid/invalid difference, verifies the weakness."]
    elif "rate" in t:
        steps=[f"Send a small bounded burst of requests to {ep} with a test account.",
        "Check whether throttling (HTTP 429 or a lockout) appears. No throttling verifies the observation."]
    elif "error" in t or "verbose" in t:
        steps=[f"Send a malformed request to {ep}.",
        "Check whether the error response exposes stack traces, SQL, file paths or internal details."]
    elif "misconfiguration" in t or "header" in t:
        steps=[f"Request {ep} and inspect the response headers and default pages.",
        "Compare against the expected secure configuration for this API."]
    else:
        steps=[f"Request {ep} normally and save the baseline response.",
        f"Repeat the request changing only {param} as described in the finding, and compare the two responses.",
        "If the difference matches the finding description, it is verified."]
    steps.append("After the fix, repeat the same steps. The issue should no longer reproduce; then re-scan to confirm.")
    return steps
