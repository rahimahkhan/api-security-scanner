"""Per-finding verification steps (2026-12-06).

Every finding on the results page now carries instructions for
checking the issue by hand: which page to open, what to type or send
where, what output proves the problem, and what a safe page would
show instead. Zohaib's rule: the steps are MANDATORY — a finding
without a way to verify it is only half a finding.

Two variants per attack type, honouring the results page's
Simple/Technical toggle (see dashboard/friendly_attacks.py):

- SIMPLE ("Verify it yourself"): plain-language numbered steps for a
  site owner with a browser. No jargon, no raw machine tokens.
- TECHNICAL ("Reproduction"): the precise request — method, URL,
  parameter, exact payload, the evidence the scan recorded, and the
  safe-control expectation.

Templates are parameterised from the finding record: its URL, method,
parameter, the payload the scanner actually sent (``request_payload``)
and the evidence it stored. Where the record carries no payload, the
detector's canonical probe payload (the one in main.py's active test
queue / payloads library) is used, so the steps never claim a
specific payload the scan did not make. Passive findings (rate-limit
observation, header/error/data observations, connectivity failures)
are marked ``observational``: their steps describe the honest manual
check and say plainly that the finding was noticed, not attacked.

Coverage rule: EVERY attack type in friendly_attacks.ATTACK_INFO has
an entry here, with both variants.
``tests/test_verification_steps.py`` enumerates the types the same
way the friendly-attacks test does and fails if one is missing.
Unknown types fall back to a generic template driven by whatever the
finding record carries — never an empty block.

Parameter location (2026-12-06 wording fix, Zohaib's live report):
the steps must speak the language of how the parameter actually
travels. The first version told users of a JSON API finding to
"type the text in the 'featured_only' input field and send the
form" — but that endpoint has no form and no field; the parameter
rides in the address, and the user got stuck. The builder therefore
resolves the parameter's location from the finding record (an
explicit ``param_location`` when a record carries one, the stored
``path`` marker for path-appended probes, else the method: GET /
DELETE parameters ride in the URL, the rest are body fields) and,
for the URL case, renders link steps: a complete ready-to-paste
address with the payload already inside it (URL-encoded), the
ordinary address to compare against, and no form phrasing anywhere.
Field findings keep the field wording they always had.
"""

# Placeholders a template may use. The builder substitutes every one
# of them from the finding record (or a safe generic phrase), so a
# rendered block never leaks a raw "{...}" token:
#   {url}     the finding's concrete URL
#   {method}  the HTTP method (GET/POST/...)
#   {param}   the parameter name (technical text)
#   {field}   plain phrase: "the 'id' input field" / "the input field"
#   {payload} the stored payload, else the canonical probe payload
#   {origin}  the site's own origin (scheme + host) of {url}
#   {payload_url}  {url} with the payload substituted into the
#                  parameter's query-string slot, URL-encoded — the
#                  complete ready-to-paste test link (query findings)
#   {normal_url}   the finding's ordinary address, for comparison

SIMPLE_TITLE = "Verify it yourself"
TECHNICAL_TITLE = "Reproduction"

_OBSERVATIONAL_SIMPLE_NOTE = (
    "The scanner noticed this while testing — it did not attack the "
    "page. Here is the check to run yourself."
)
_OBSERVATIONAL_TECHNICAL_NOTE = (
    "Observational finding: recorded from the scan's own requests "
    "and responses, not from a dedicated exploit probe."
)


def _v(payload, simple_steps, simple_expected, simple_safe,
       technical_steps, technical_expected, technical_safe,
       observational=False):
    """One VERIFICATION entry (keeps the table below readable)."""
    return {
        "payload": payload,
        "observational": observational,
        "simple": {
            "steps": simple_steps,
            "expected": simple_expected,
            "safe": simple_safe,
        },
        "technical": {
            "steps": technical_steps,
            "expected": technical_expected,
            "safe": technical_safe,
        },
    }


# attack_type -> verification template. Canonical payloads are the
# exact probes main.py's active test queue sends (payloads/*.txt
# library agrees); they are only a fallback — a stored payload from
# the finding record always wins.
VERIFICATION = {
    "SQL_Injection": _v(
        "' OR 1=1 --",
        [
            "Open this page: {url}",
            "In {field}, type exactly this text: {payload}",
            "Send the form or press Enter, and look at what comes back.",
        ],
        "The page answers as if the condition were always true — for "
        "example a login succeeds without a real password, or the "
        "page lists records that a normal search would never show. "
        "That means your text was treated as part of the database "
        "question itself.",
        "The page treats the text as ordinary typing: the login "
        "fails, or the list stays empty — the database never obeys "
        "the typed instruction.",
        [
            "Send a {method} request to {url}.",
            "Put the payload in the {param} parameter: {payload}",
            "Compare the response with the same request carrying a "
            "normal value.",
        ],
        "The injected condition is executed: the response returns "
        "data (or a session) the baseline request could not reach.",
        "The payload is treated as a literal value: no extra rows, "
        "no session, response equivalent to any other invalid input.",
    ),
    "SQL_Injection_GET": _v(
        "' OR 1=1 --",
        [
            "Open this page: {url}",
            "In {field}, type exactly this text: {payload}",
            "Press Enter and look at the results the page shows.",
        ],
        "The page shows far more than it should — for example every "
        "record in the list instead of the one you asked for — "
        "because the database treated your text as an always-true "
        "condition.",
        "The page shows nothing extra: your text is treated as an "
        "ordinary search word that matches no record.",
        [
            "Send a GET request to {url} with the {param} parameter "
            "set to: {payload}",
            "Compare with the same request using a normal value.",
        ],
        "The result set widens (all rows returned) or the response "
        "otherwise proves the condition was evaluated by the database.",
        "The result set stays scoped to the literal value, exactly "
        "like any other non-matching search term.",
    ),
    "SQL_Injection_Error": _v(
        "'",
        [
            "Open this page: {url}",
            "In {field}, type a single quote mark: '",
            "Send the form or press Enter, and read the reply.",
        ],
        "The page answers with a database error message (words like "
        "SQL syntax or the database maker's name) instead of a "
        "normal page — the quote broke the database question, which "
        "proves typed text reaches the database unchanged.",
        "The page answers normally — an empty result or a polite "
        "message — with no database error text anywhere.",
        [
            "Send a {method} request to {url} with the {param} "
            "parameter set to a single quote: '",
            "Read the response body and status.",
        ],
        "The response contains a database error signature (for "
        "example a syntax-error message naming the database engine).",
        "No database error text; the quote is handled as data and "
        "the response matches other invalid input.",
    ),
    "SQL_Injection_Time": _v(
        "1' AND SLEEP(5)--",
        [
            "Open this page: {url} and time how long it takes to answer.",
            "Now send the same page with this text in {field}: {payload}",
            "Time the answer again and compare the two.",
        ],
        "The second answer takes about 5 seconds longer — the "
        "database waited because the typed instruction told it to. "
        "A delay you can switch on and off with the text proves the "
        "database is obeying typed input.",
        "Both answers take about the same time — the text caused no "
        "delay, so the database never treated it as an instruction.",
        [
            "Baseline: send a {method} request to {url} with a normal "
            "value in {param} and record the response time.",
            "Probe: repeat with {param} set to: {payload}",
            "Repeat the probe once to rule out a one-off slow response.",
        ],
        "The probe response is delayed by roughly the requested "
        "sleep (about 5 seconds) against both baselines.",
        "Probe and baseline response times match within normal "
        "jitter; the sleep is never executed.",
    ),
    "SQL_Injection_Credential": _v(
        "x' OR '1'='1' --",
        [
            "Open the login page: {url}",
            "In the password field (or the email field), type exactly "
            "this text: {payload}",
            "Use any made-up email or name, and press the login button.",
        ],
        "You are signed in without knowing any real password — the "
        "database accepted the typed trick as proof of identity.",
        "The login is refused, like any wrong password — the text "
        "was treated as an ordinary (wrong) password.",
        [
            "POST to {url} with the credential fields set to a dummy "
            "account and the password: {payload}",
            "Check whether a session is established (redirect, "
            "session cookie, or an authenticated response).",
        ],
        "Authentication succeeds with fabricated credentials — the "
        "injected always-true condition replaced the password check.",
        "Authentication fails exactly as it does for a wrong "
        "password; no session is created.",
    ),
    "XSS": _v(
        "<script>alert(1)</script>",
        [
            "Open this page: {url}",
            "In {field}, type exactly this text: {payload}",
            "Send the form, then open the page where your text is shown.",
        ],
        "A small popup box appears, or the text is shown exactly as "
        "typed with its code marks — the page ran your text as "
        "instructions instead of printing it as words.",
        "Your text appears as plain words on the page (the code "
        "marks are shown as harmless text or removed) and no popup "
        "appears.",
        [
            "Send a {method} request to {url} with the {param} "
            "parameter set to: {payload}",
            "Open the response (or the page that later renders the "
            "stored value) and inspect how the payload comes back.",
        ],
        "The payload is reflected or stored unencoded — the script "
        "markup reaches the browser as code and executes (alert fires).",
        "The payload comes back HTML-encoded (for example &lt;script&gt;) "
        "or stripped, so the browser shows it as inert text.",
    ),
    "Cross_Site_Scripting": _v(
        "<script>alert(1)</script>",
        [
            "Open this page: {url}",
            "In {field}, type exactly this text: {payload}",
            "Send the form, then open the page where your text is shown.",
        ],
        "A small popup box appears, or the text is shown exactly as "
        "typed with its code marks — the page ran your text as "
        "instructions instead of printing it as words.",
        "Your text appears as plain words on the page (the code "
        "marks are shown as harmless text or removed) and no popup "
        "appears.",
        [
            "Send a {method} request to {url} with the {param} "
            "parameter set to: {payload}",
            "Open the response (or the page that later renders the "
            "stored value) and inspect how the payload comes back.",
        ],
        "The payload is reflected or stored unencoded — the script "
        "markup reaches the browser as code and executes (alert fires).",
        "The payload comes back HTML-encoded (for example &lt;script&gt;) "
        "or stripped, so the browser shows it as inert text.",
    ),
    "Command_Injection": _v(
        "; cat /etc/passwd",
        [
            "Open this page: {url}",
            "In {field}, type exactly this text: {payload}",
            "Send the form and read what the page answers.",
        ],
        "The answer contains the server's own system file contents "
        "(lines of system account names) — the server ran your typed "
        "text as a system command.",
        "The page refuses the text or treats it as ordinary typing — "
        "no system file contents ever appear in the answer.",
        [
            "Send a {method} request to {url} with the {param} "
            "parameter set to: {payload}",
            "Read the response body.",
        ],
        "The response contains command output — the /etc/passwd "
        "contents (root:x:0:0: ...) — proving the input reached a "
        "system shell.",
        "No command output; the input is rejected or passed to the "
        "application as data only.",
    ),
    "Command_Injection_Time": _v(
        "; cat /etc/passwd; sleep 5",
        [
            "Open this page: {url} and time how long it takes to answer.",
            "Now send the same page with this text in {field}: {payload}",
            "Time the answer again and compare the two.",
        ],
        "The second answer takes about 5 seconds longer — the "
        "server paused because the typed text told it to wait. A "
        "delay you can switch on and off proves the server runs "
        "typed text as commands.",
        "Both answers take about the same time — the typed text "
        "caused no pause, so it never reached the server's commands.",
        [
            "Baseline: send a {method} request to {url} with a normal "
            "value in {param} and record the response time.",
            "Probe: repeat with {param} set to: {payload}",
            "Repeat the probe once to rule out a one-off slow response.",
        ],
        "The probe response is delayed by roughly the requested "
        "sleep (about 5 seconds) against both baselines — the sleep "
        "command executed.",
        "Probe and baseline response times match within normal "
        "jitter; no command ran.",
    ),
    "Local_File_Inclusion": _v(
        "../../../../../../etc/passwd",
        [
            "Open this page: {url}",
            "In {field}, type exactly this text: {payload}",
            "Send it and read what the page shows.",
        ],
        "The page displays the server's system account file (lines "
        "of names with numbers) — a private file from inside the "
        "server that no visitor should ever see.",
        "The page shows an error or its normal content — the typed "
        "path is refused and no private file is shown.",
        [
            "Send a {method} request to {url} with the {param} "
            "parameter set to: {payload}",
            "Read the response body.",
        ],
        "The response contains /etc/passwd contents "
        "(root:x:0:0: ...) — the parameter is used as a file path "
        "without confinement.",
        "The traversal is blocked or normalised: an error or the "
        "normal page, never the file contents.",
    ),
    "XXE": _v(
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
        '"file:///etc/passwd">]><foo>&xxe;</foo>',
        [
            "This page accepts data files (XML). Open it: {url}",
            "Send it a small data file containing exactly this text: "
            "{payload}",
            "Read the answer the page gives.",
        ],
        "The answer includes the server's system account file "
        "contents — the page read a private file from inside the "
        "server because the data file told it to.",
        "The data file is refused, or the answer contains no file "
        "contents — outside references in data files are ignored.",
        [
            "POST the XML payload to {url} with Content-Type: "
            "application/xml. Payload: {payload}",
            "Read the response body.",
        ],
        "The external entity is resolved: the response contains "
        "/etc/passwd contents (root:x:0:0: ...) read from the "
        "server's own disk.",
        "The parser rejects the DOCTYPE/entity or never resolves "
        "it; no file contents appear.",
    ),
    "GraphQL_Introspection": _v(
        "{ __schema { queryType { fields { name } } } }",
        [
            "Open this address in your browser or a request tool: {url}",
            "Send it this question as data: {payload}",
            "Read the answer.",
        ],
        "The site hands back a full map of its data — the names of "
        "its record types and operations — to someone who never "
        "signed in. That map is what this finding is about.",
        "The site refuses the question (an error saying this kind "
        "of question is turned off) — the map stays private.",
        [
            "POST JSON to {url}: "
            "{\"query\": \"{ __schema { queryType { fields { name } } } }\"}",
            "Read the response body.",
        ],
        "HTTP 200 with a __schema document listing query/mutation "
        "types and fields — introspection is enabled for "
        "unauthenticated callers.",
        "An error response stating introspection is disabled, or "
        "an authentication challenge.",
    ),
    "Open_Redirect": _v(
        "https://example.com/api-security-redirect-check",
        [
            "Open this page: {url}",
            "In {field}, put this address instead of the normal "
            "value: {payload}",
            "Open the changed link and watch where your browser ends up.",
        ],
        "Your browser leaves this site and lands on the outside "
        "address you supplied — the site bounced you wherever the "
        "link said, with no check.",
        "The site refuses the outside address, or only ever sends "
        "you to pages inside its own site.",
        [
            "Send a GET request to {url} with the {param} parameter "
            "set to: {payload} (do not follow redirects).",
            "Read the Location response header.",
        ],
        "A 3xx response whose Location header is the supplied "
        "external URL — the redirect target is fully "
        "attacker-controlled.",
        "The Location header stays on the site's own origin, or "
        "the request is rejected.",
    ),
    "BOLA_IDOR": _v(
        "",
        [
            "Sign in to the site with a normal account of your own, "
            "and open this page: {url}",
            "Look at the address: it contains a number or code that "
            "names your record. Change just that number to a nearby "
            "one (for example 1 becomes 2).",
            "Press Enter and look at whose record the page shows.",
        ],
        "The page shows a record that is not yours — another "
        "person's details — even though you only changed a number "
        "in the address.",
        "The page refuses (a not allowed or not found message), or "
        "only ever shows your own records — the site checks who "
        "each record belongs to.",
        [
            "Authenticated as a low-privilege user, send a {method} "
            "request to {url}.",
            "Repeat the same request with the object ID in the path "
            "changed to a sibling ID that belongs to another user.",
            "Compare the two responses.",
        ],
        "The sibling-ID request returns the other user's object "
        "(HTTP 200 with their data) — no ownership check is "
        "performed on the object reference.",
        "The sibling-ID request is refused (403/404) or returns "
        "only the caller's own object.",
    ),
    "Mass_Assignment": _v(
        '{"role": "admin", "admin": true}',
        [
            "Use the site normally and find the form or request that "
            "saves your profile or account: {url}",
            "When it is sent, add two extra answers the form never "
            "asked for: role set to admin, and admin set to true.",
            "Then open your profile again and look at what it says "
            "about your account.",
        ],
        "Your account now shows the extra powers (for example it "
        "calls you an administrator) — the site saved answers it "
        "never asked for.",
        "The extra answers are ignored: your profile shows only "
        "the fields the form actually offered.",
        [
            "Send a {method} request to {url} with the normal body "
            "plus the extra fields: {payload}",
            "Read the account back (profile endpoint) and check "
            "whether the privileged fields were stored.",
        ],
        "The read-back shows the injected fields persisted "
        "(admin/role elevated) — the server binds request fields "
        "straight onto the account record.",
        "The extra fields are absent or unchanged on read-back; "
        "only allow-listed fields are bound.",
    ),
    "CORS_Misconfiguration": _v(
        "https://evil.example.org",
        [
            "Open a request tool (or your browser's developer tools) "
            "and call this address: {url}",
            "Add a line to the request saying it comes from another "
            "website: Origin: {payload}",
            "Look at the permission line in the answer (it starts "
            "with Access-Control-Allow-Origin).",
        ],
        "The answer repeats the other website's address in that "
        "permission line — meaning any website a signed-in user "
        "visits may read this site's answers in their name.",
        "The permission line names only this site's own address "
        "(or is absent) — outside websites are not given reading "
        "permission.",
        [
            "Send a GET request to {url} with the header "
            "Origin: https://evil.example.org.",
            "Read the Access-Control-Allow-Origin (and "
            "Access-Control-Allow-Credentials) response headers.",
        ],
        "The response reflects the attacker Origin in "
        "Access-Control-Allow-Origin (with credentials allowed) — "
        "any site can read authenticated responses cross-origin.",
        "The header is absent, '*', without credentials, or "
        "limited to trusted origins — the foreign Origin is not "
        "reflected.",
    ),
    "Security_Misconfiguration": _v(
        "",
        [
            "Open this page in your browser: {url}",
            "Open the browser's developer tools, find the Network "
            "list, and click this page's name to see the answer's "
            "hidden labels (headers).",
            "Look for the safety labels: ones that stop other sites "
            "framing this page, force a secure connection, or stop "
            "the browser guessing file types.",
        ],
        "One or more of those safety labels are missing — that "
        "absence is exactly what the scanner recorded.",
        "The safety labels are present in the answer's headers — "
        "the page is already configured the safe way.",
        [
            "Send a {method} request to {url} and dump the response "
            "headers.",
            "Check for X-Frame-Options / Content-Security-Policy "
            "frame-ancestors, Strict-Transport-Security, and "
            "X-Content-Type-Options.",
        ],
        "The recorded protective headers are missing from the "
        "response, matching the scan's observation.",
        "The protective headers are present with safe values.",
        observational=True,
    ),
    "Sensitive_Data_Exposure": _v(
        "",
        [
            "Sign out of the site completely (or open a private "
            "browser window).",
            "Open this address: {url}",
            "Read carefully what the page hands back.",
        ],
        "Private information is shown — personal details, account "
        "data or secrets — to a visitor who never proved who they "
        "are. That exposure is the finding.",
        "The page asks you to sign in, or shows nothing private — "
        "the data is only served to its owner.",
        [
            "Send an unauthenticated {method} request to {url}.",
            "Read the response body.",
        ],
        "The unauthenticated response contains the sensitive data "
        "the scan recorded (personal fields, tokens, or internal "
        "values).",
        "The endpoint challenges authentication (401/403) or "
        "returns no sensitive fields.",
        observational=True,
    ),
    "Verbose_Error_Exposure": _v(
        "",
        [
            "Open this page: {url}",
            "Make the page fail in the way the scanner did — for "
            "example by typing a single quote mark or an impossible "
            "value in {field} — or simply revisit the address above.",
            "Read the error page that comes back, top to bottom.",
        ],
        "The error page shows the site's insides: file paths, "
        "program code lines, database wording or version numbers. "
        "That detail is a map for attackers, and it is what the "
        "scanner recorded.",
        "The error page is plain and short (a sorry message and "
        "nothing technical) — no insides are shown.",
        [
            "Send a {method} request to {url} that triggers the "
            "error path (malformed value in {param}).",
            "Read the full response body.",
        ],
        "The error response contains stack traces, internal paths, "
        "SQL fragments or framework/version banners.",
        "A generic error body with no internal detail.",
        observational=True,
    ),
    "CSRF": _v(
        "",
        [
            "Open the page with the form: {url}",
            "Look at the form's hidden parts (in your browser: "
            "right-click the form, choose Inspect). Search the form "
            "for a hidden field whose name mentions a token.",
            "Note whether any such hidden token field exists.",
        ],
        "There is no token field at all — the form trusts any "
        "submission that arrives with your login, even one sent "
        "silently by another website. That missing token is the "
        "finding.",
        "A hidden token field is present and its value changes "
        "between visits — submissions from other websites cannot "
        "copy it, so they are refused.",
        [
            "GET {url} and extract the form that submits state-"
            "changing requests.",
            "Inspect its fields for an anti-CSRF token (a hidden, "
            "per-session, unpredictable value).",
        ],
        "The form carries no anti-CSRF token, so a cross-site "
        "POST riding a victim's session would be accepted.",
        "A per-session token field is present (and, on submission "
        "without it, the request is rejected).",
        observational=True,
    ),
    "Auth_Weakness": _v(
        "",
        [
            "Sign out of the site completely (or open a private "
            "browser window).",
            "Open this address: {url}",
            "Look at what the page gives a visitor who never "
            "signed in.",
        ],
        "The page hands over private account data — or lets the "
        "visitor in — without any working sign-in check. That open "
        "door is the finding.",
        "The visitor is sent to the login page or refused — the "
        "sign-in check works.",
        [
            "Send a {method} request to {url} with no credentials "
            "(no cookies, no Authorization header).",
            "Repeat with an invalid credential (for example "
            "Authorization: Bearer null) and compare.",
        ],
        "Protected data is returned to the unauthenticated (or "
        "invalid-credential) request — the authentication check "
        "is missing or accepts invalid proof.",
        "Both requests are challenged or refused (401/403 or a "
        "login redirect); no protected data is returned.",
    ),
    "Broken_Authentication": _v(
        "",
        [
            "Sign out of the site completely (or open a private "
            "browser window).",
            "Open this address: {url}",
            "Look at what the page gives a visitor who never "
            "signed in.",
        ],
        "The page hands over private account data — or lets the "
        "visitor in — without any working sign-in check. That open "
        "door is the finding.",
        "The visitor is sent to the login page or refused — the "
        "sign-in check works.",
        [
            "Send a {method} request to {url} with no credentials "
            "(no cookies, no Authorization header).",
            "Repeat with an invalid credential (for example "
            "Authorization: Bearer null) and compare.",
        ],
        "Protected data is returned to the unauthenticated (or "
        "invalid-credential) request — the authentication check "
        "is missing or accepts invalid proof.",
        "Both requests are challenged or refused (401/403 or a "
        "login redirect); no protected data is returned.",
    ),
    "Broken_Authentication_JWT": _v(
        "",
        [
            "You need a small token-making tool (search the web for "
            "a JWT builder) — no real password is involved.",
            "Make a login token that claims to be an administrator "
            "but has no signature at all: its first part says the "
            "signing method is none, its middle part claims an "
            "admin role, and its last part is left empty.",
            "Use that homemade token to open this address: {url}",
        ],
        "The site accepts the homemade token and shows the "
        "administrator's data — it trusted a token anybody can "
        "print at home.",
        "The site refuses the homemade token (a not-signed-in or "
        "invalid-token reply) — it checks signatures properly.",
        [
            "Build an unsigned JWT: base64url header "
            "{\"alg\": \"none\", \"typ\": \"JWT\"}, base64url claims "
            "{\"sub\": \"2\", \"username\": \"bob\", \"role\": "
            "\"admin\", \"admin\": true}, empty signature "
            "(header.claims.).",
            "Send a GET request to {url} with the header "
            "Authorization: Bearer <that token>.",
            "Compare with the same request carrying no token.",
        ],
        "The forged token is accepted: the response returns the "
        "protected (admin) resource the unauthenticated baseline "
        "could not see.",
        "The token is rejected (401/403) — signatures are "
        "verified and alg=none is refused.",
    ),
    "Rate_Limit_Observation": _v(
        "",
        [
            "Only do this on your own site, or one you are allowed "
            "to test.",
            "Open the page: {url}",
            "Send the same request many times in quick succession "
            "(for example, try signing in with a wrong password 20 "
            "times in a row, without pausing).",
            "Watch whether the site ever slows you down, shows a "
            "waiting message, or blocks you.",
        ],
        "Every attempt is answered at full speed — nothing ever "
        "slows down or blocks the guessing. That is what the "
        "scanner observed.",
        "After a handful of attempts the site slows down, shows a "
        "too-many-requests message, or locks the account for a "
        "while.",
        [
            "From one client, send 20 rapid {method} requests to "
            "{url} (the login or code-check request this finding "
            "is about).",
            "Record the status codes and timing of every response.",
        ],
        "All 20 responses arrive unthrottled (no 429, no "
        "progressive delay, no lockout) — matching the scan's "
        "observation.",
        "Responses turn into 429 (or delays/lockout) after a few "
        "attempts — rate limiting is in force.",
        observational=True,
    ),
    "Network_Error": _v(
        "",
        [
            "Open this address in your browser: {url}",
            "Wait for the page to finish loading, or fail.",
            "Try once more after a short pause, in case it was a "
            "one-off failure.",
        ],
        "The browser also cannot get an answer from the page — "
        "the site or the connection to it is down, which is all "
        "this note records. It is not an attack finding.",
        "The page loads normally in your browser — the problem "
        "was temporary, and a fresh scan can test the page.",
        [
            "Send a {method} request to {url} from any client.",
            "Record whether a connection is established at all.",
        ],
        "The connection fails (DNS, refused, or reset) — the "
        "endpoint was unreachable during the scan as well.",
        "The endpoint answers normally; the scan-time failure "
        "was transient.",
        observational=True,
    ),
    "Application_Request_Timeout": _v(
        "",
        [
            "Open this address in your browser: {url}",
            "Time how long the page takes to answer.",
            "Load it once more and time it again, to see whether "
            "the slowness repeats.",
        ],
        "The page answers very slowly or not at all — the same "
        "slowness the scanner ran into. It is a health note, not "
        "an attack finding.",
        "The page answers quickly — the slowness was temporary, "
        "and a fresh scan can test the page.",
        [
            "Send a {method} request to {url} and record the "
            "response time.",
            "Repeat once to check the slowness is consistent.",
        ],
        "The response exceeds the scan's time budget again — "
        "the endpoint is consistently slow.",
        "The endpoint answers within normal time; the timeout "
        "was transient.",
        observational=True,
    ),
    "Application_Connection_Reset": _v(
        "",
        [
            "Open this address in your browser: {url}",
            "Watch whether the page loads completely or stops "
            "partway.",
            "Try the page a couple more times and compare.",
        ],
        "The connection keeps dropping partway — the same "
        "behaviour the scanner met. It is a health note, not an "
        "attack finding.",
        "The page loads fully and stays up — the dropped "
        "connection was temporary.",
        [
            "Send a {method} request to {url} and watch the "
            "connection through the full response.",
            "Repeat once.",
        ],
        "The server resets the connection mid-response again.",
        "Responses complete normally; the reset was transient.",
        observational=True,
    ),
    "None": _v(
        "",
        [
            "Open this page: {url}",
            "Use the page normally and compare it with how it "
            "usually behaves.",
            "Note anything that looks different from the page's "
            "usual answer.",
        ],
        "The unusual behaviour the scanner noticed is still "
        "there — it could not be matched to a known attack, so "
        "it is recorded for a human to judge.",
        "The page behaves normally — nothing unusual can be "
        "seen, and the note can be closed.",
        [
            "Send a {method} request to {url} and compare the "
            "response with the endpoint's baseline behaviour.",
        ],
        "The anomalous response pattern the scan recorded is "
        "reproduced; it matches no known attack signature.",
        "The response matches the baseline; the anomaly does "
        "not reproduce.",
        observational=True,
    ),
    "Unknown": _v(
        "",
        [
            "Open this page: {url}",
            "Use the page normally and compare it with how it "
            "usually behaves.",
            "Note anything that looks different from the page's "
            "usual answer.",
        ],
        "The unusual behaviour the scanner noticed is still "
        "there — it could not be matched to a known attack, so "
        "it is recorded for a human to judge.",
        "The page behaves normally — nothing unusual can be "
        "seen, and the note can be closed.",
        [
            "Send a {method} request to {url} and compare the "
            "response with the endpoint's baseline behaviour.",
        ],
        "The anomalous response pattern the scan recorded is "
        "reproduced; it matches no known attack signature.",
        "The response matches the baseline; the anomaly does "
        "not reproduce.",
        observational=True,
    ),
}

# --- Query-mode Simple variants -------------------------------------
# When a finding's parameter rides in the URL (see _param_location),
# the field-based Simple steps above would send the user hunting for
# a form that does not exist — the duck-store case Zohaib hit live:
# a JSON API endpoint whose "Verify it yourself" block said to type
# the payload into an input field. These variants re-tell the same
# checks as link tests: paste the ready-made address (payload already
# inside it, encoded), open the ordinary address, compare. Only the
# types whose field steps can actually occur on a URL parameter get
# a curated variant; any other form-assuming type falls back to the
# generated frames further below.

def _qs(steps, expected, safe):
    """One query-mode Simple variant (keeps the table readable)."""
    return {"steps": steps, "expected": expected, "safe": safe}


_LINK_FRAME = [
    "Paste this link into your browser's address bar and open it "
    "— it is the page's own address with the test text placed "
    "inside it: {payload_url}",
    "Now open the ordinary address — a normal value where the "
    "test text sits — and compare what comes back: {normal_url}",
    "Look at how the two answers differ.",
]

_TIME_LINK_FRAME = [
    "Open the ordinary address and time how long it takes to "
    "answer: {normal_url}",
    "Now open the test link — the same address with a waiting "
    "instruction inside it — and time it again: {payload_url}",
    "Compare the two times.",
]

_QUERY_SIMPLE = {
    "SQL_Injection": _qs(
        _LINK_FRAME,
        "The test link's answer breaks the page's own rule — for "
        "example it lists records the ordinary link keeps hidden, "
        "or signs you in without a real password — because the "
        "database treated the text inside the address as part of "
        "its question.",
        "The site refuses the test link, or treats the text inside "
        "it as an ordinary value: an error, an empty list, or "
        "exactly the ordinary answer — the database never obeys "
        "the text in the address.",
    ),
    "SQL_Injection_GET": _qs(
        _LINK_FRAME,
        "The test link shows far more than it should — for example "
        "every record in the list instead of the few the ordinary "
        "link shows — because the database treated the text in the "
        "address as an always-true condition.",
        "The test link shows nothing extra: the text is treated "
        "as an ordinary search word that matches no record, or "
        "the link is refused with an error.",
    ),
    "SQL_Injection_Error": _qs(
        [
            "Paste this link into your browser's address bar and "
            "open it — the address carries a single quote mark "
            "inside it: {payload_url}",
            "Read the reply, then open the ordinary address and "
            "compare: {normal_url}",
        ],
        "The test link answers with a database error message "
        "(words like SQL syntax or the database maker's name) "
        "instead of a normal page — the quote in the address "
        "broke the database question, which proves text from the "
        "address reaches the database unchanged.",
        "The test link answers normally — an empty result or a "
        "polite message — with no database error text anywhere.",
    ),
    "SQL_Injection_Time": _qs(
        _TIME_LINK_FRAME,
        "The test link takes about 5 seconds longer — the "
        "database waited because the text in the address told it "
        "to. A delay you can switch on and off with the link "
        "proves the database obeys text from the address.",
        "Both links answer in about the same time — the waiting "
        "instruction in the address never ran.",
    ),
    "XSS": _qs(
        [
            "Paste this link into your browser's address bar and "
            "open it — the page's address with the test text "
            "placed inside it: {payload_url}",
            "Look at the page that comes back — and, if the text "
            "is saved, at the page where it is later shown.",
            "Compare with the ordinary address: {normal_url}",
        ],
        "A small popup box appears, or the text comes back "
        "exactly as written, code marks and all — the page ran "
        "the text from the address as instructions instead of "
        "printing it as words.",
        "The text comes back as plain words (the code marks "
        "shown as harmless text or removed) and no popup appears.",
    ),
    "Cross_Site_Scripting": _qs(
        [
            "Paste this link into your browser's address bar and "
            "open it — the page's address with the test text "
            "placed inside it: {payload_url}",
            "Look at the page that comes back — and, if the text "
            "is saved, at the page where it is later shown.",
            "Compare with the ordinary address: {normal_url}",
        ],
        "A small popup box appears, or the text comes back "
        "exactly as written, code marks and all — the page ran "
        "the text from the address as instructions instead of "
        "printing it as words.",
        "The text comes back as plain words (the code marks "
        "shown as harmless text or removed) and no popup appears.",
    ),
    "Command_Injection": _qs(
        _LINK_FRAME,
        "The test link's answer contains the server's own system "
        "file contents (lines of system account names) — the "
        "server ran the text inside the address as a system "
        "command.",
        "The test link is refused, or its text is treated as an "
        "ordinary value — no system file contents ever appear in "
        "the answer.",
    ),
    "Command_Injection_Time": _qs(
        _TIME_LINK_FRAME,
        "The test link takes about 5 seconds longer — the server "
        "paused because the text in the address told it to wait. "
        "A delay you can switch on and off with the link proves "
        "the server runs text from the address as commands.",
        "Both links answer in about the same time — the text "
        "caused no pause, so it never reached the server's "
        "commands.",
    ),
    "Local_File_Inclusion": _qs(
        _LINK_FRAME,
        "The test link displays the server's system account file "
        "(lines of names with numbers) — a private file from "
        "inside the server that no visitor should ever see.",
        "The test link shows an error or the normal page — the "
        "path written in the address is refused and no private "
        "file is shown.",
    ),
    "Open_Redirect": _qs(
        [
            "Paste this link into your browser's address bar and "
            "open it — the page's address with an outside address "
            "placed inside it: {payload_url}",
            "Watch where your browser ends up.",
            "Compare with the ordinary address: {normal_url}",
        ],
        "Your browser leaves this site and lands on the outside "
        "address the link carried — the site bounced you wherever "
        "the address said, with no check.",
        "The site refuses the outside address, or the link lands "
        "on a page inside this same site.",
    ),
    "Verbose_Error_Exposure": _qs(
        [
            "Paste this link into your browser's address bar and "
            "open it — the address carries the same broken value "
            "the scanner used: {payload_url}",
            "Read the error page that comes back, top to bottom.",
            "Compare with the ordinary address: {normal_url}",
        ],
        "The error page shows the site's insides: file paths, "
        "program code lines, database wording or version "
        "numbers. That detail is a map for attackers, and it is "
        "what the scanner recorded.",
        "The error page is plain and short (a sorry message and "
        "nothing technical) — no insides are shown.",
    ),
}

for _attack, _variant in _QUERY_SIMPLE.items():
    VERIFICATION[_attack]["simple_query"] = _variant

# Generic fallback frames for form-assuming types with no curated
# query variant (e.g. a credential probe against a GET login form):
# the steps are generated, and the type's own expected/safe lines
# pass through _rephrase_for_link so no form wording survives.
_QUERY_SIMPLE_FALLBACK_STEPS = [
    "Paste this link into your browser's address bar and open it "
    "— the page's own address with the test text placed inside "
    "it: {payload_url}",
    "Now open the ordinary address and compare what comes back: "
    "{normal_url}",
]

# Technical query steps: the FULL test URL, payload already placed
# and encoded, is the reproduction — plus the payload in plain form
# and the baseline to compare against.
_QUERY_TECHNICAL_STEPS = [
    "Send a {method} request to this full URL — the payload "
    "already sits in the {param} query parameter, URL-encoded: "
    "{payload_url}",
    "The payload in plain form: {payload}",
    "Compare with the same request carrying an ordinary value "
    "for {param} (baseline: {normal_url}).",
]

# Path mode: the probe payload was appended inside the address
# itself (the record's parameter is the literal marker "path"), so
# the steps point at the address, never at a field.
_PATH_SIMPLE_STEPS = [
    "Open this link — the test text sits inside the address "
    "itself, at the end: {url}",
    "Now open the same page with the ordinary name or number in "
    "the address instead of the test text.",
    "Compare what the two addresses bring back.",
]

_PATH_TECHNICAL_STEPS = [
    "Send a {method} request to {url} — the payload rides "
    "inside the address path itself.",
    "Compare with the same address carrying the ordinary value "
    "in that path segment.",
]

# Form-flavoured phrases that must not survive into a link test's
# expected/safe lines when a type has no curated query variant.
_LINK_REPHRASES = [
    ("the typed instruction", "the instruction in the link"),
    ("a typed instruction", "an instruction in the link"),
    ("typed instruction", "instruction in the link"),
    ("the typed text", "the text in the link"),
    ("typed text", "text in the link"),
    ("ordinary typing", "ordinary text"),
    ("your text was treated", "the text in the link was treated"),
]


def _rephrase_for_link(text):
    out = text or ""
    for old, new in _LINK_REPHRASES:
        out = out.replace(old, new)
    return out


# Generic template for attack types with no curated entry (a newer
# detector than this dashboard). Driven entirely by the finding
# record, so the block is honest about what it does and does not know.
_GENERIC = {
    "payload": "",
    "observational": False,
    "simple": {
        "steps": [
            "Open this page: {url}",
            "Do again, in {field}, exactly what the scanner did, "
            "and send the form or press Enter.",
            "Compare what comes back with the page's normal answer.",
        ],
        "expected": (
            "The page answers the unusual way the scanner recorded "
            "— that repeated behaviour is the finding."
        ),
        "safe": (
            "The page answers normally and refuses or ignores the "
            "scanner's input — nothing unusual happens."
        ),
    },
    "technical": {
        "steps": [
            "Send a {method} request to {url}.",
            "Repeat the probe the scan recorded for the {param} "
            "parameter and compare with the baseline response.",
        ],
        "expected": (
            "The recorded anomalous response reproduces."
        ),
        "safe": (
            "The response matches the baseline; the anomaly does "
            "not reproduce."
        ),
    },
}

_GENERIC["simple_query"] = _qs(
    [
        "Paste this link into your browser's address bar and "
        "open it — the page's own address with the scanner's "
        "test text placed inside it: {payload_url}",
        "Then open the ordinary address and compare what comes "
        "back: {normal_url}",
    ],
    "The test link brings back the unusual answer the scanner "
    "recorded — that repeated behaviour is the finding.",
    "The test link is refused, or answers exactly like the "
    "ordinary address — nothing unusual happens.",
)

_PLACEHOLDERS = ("url", "method", "param", "field", "payload", "origin",
                 "payload_url", "normal_url")

# Family coherence (accuracy round, 2026-12-06): the steps must never
# show one attack family's payload inside another family's
# instructions. A stored payload CAN be cross-family — the signature
# layer's response sweep attributes a finding to the family the
# RESPONSE evidenced, while the probe that was sent may belong to
# another family (the by-color finding page showed the XSS string
# <script>alert(1)</script> inside SQL-injection steps, under SQLi
# proof text). When the stored payload matches a different family's
# syntax and not its own family's, the steps fall back to the type's
# canonical payload. The finding record itself is untouched — this
# governs only what the verification instructions tell the user to
# send. The syntax sets mirror detection/signature.py REGEX_RULES for
# the families whose payloads are syntactically distinctive.
_FAMILY_SYNTAX = {
    "SQL_Injection": [
        r"(?i)(\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|EXEC|UNION|HAVING)\b)",
        r"(?i)('|\"|;|\bOR\b|\bAND\b)\s*1\s*=\s*1",
        r"(?i)(?:'|\")\s*(?:OR|AND)\s*(?:'|\")?\s*\d+\s*(?:'|\")?\s*=\s*(?:'|\")?\s*\d+",
        r"(?i)\bSLEEP\s*\(\s*\d+\s*\)",
        r"(?i)\bBENCHMARK\s*\(",
    ],
    "XSS": [
        r"(?i)<script[^>]*>.*?</script>",
        r"(?i)javascript\s*:",
        r"(?i)onerror\s*=",
        r"(?i)onload\s*=",
        r"(?i)<iframe[^>]*>",
    ],
    "Command_Injection": [
        r";\s*(cat|ls|whoami|id|pwd|uname|netstat)\b",
        r"\|\s*(cat|ls|whoami|id|pwd|uname)\b",
        r"`.*`",
        r"\$\(.*\)",
    ],
    "Local_File_Inclusion": [
        r"(?i)(?:\.\./){2,}[^\s]+",
        r"(?i)(?:php|file|data)://",
    ],
    "XXE": [
        r"(?is)<!DOCTYPE[^>]+(?:<!ENTITY|SYSTEM)",
        r"(?i)file:///[A-Za-z0-9_./-]+",
    ],
    "Open_Redirect": [
        r"(?i)(?:https?://|//)[^\s]+",
    ],
}


def _attack_family(attack):
    attack = attack or ""
    if attack.startswith("SQL_Injection"):
        return "SQL_Injection"
    if attack in ("XSS", "Cross_Site_Scripting"):
        return "XSS"
    if attack.startswith("Command_Injection"):
        return "Command_Injection"
    if attack == "Local_File_Inclusion":
        return "Local_File_Inclusion"
    if attack == "XXE":
        return "XXE"
    if attack == "Open_Redirect":
        return "Open_Redirect"
    return None


def _payload_family_mismatch(attack, payload):
    """True when the stored payload speaks another family's syntax
    and not its own family's — the by-color incoherence."""
    import re as _re
    own = _attack_family(attack)
    if own is None or not payload:
        return False

    def _matches(family):
        return any(_re.search(rule, payload)
                   for rule in _FAMILY_SYNTAX[family])

    if _matches(own):
        return False
    return any(_matches(fam) for fam in _FAMILY_SYNTAX if fam != own)


def _param_location(finding, method, param):
    """Where the finding's parameter actually travels.

    The record is the authority, in this order: an explicit
    ``param_location`` / ``parameter_location`` value when a record
    carries one; the scanner's stored ``path`` marker (the payload
    was appended inside the address itself — see
    core/request_engine.dataset_bound_param); the method (a GET /
    DELETE parameter can only ride in the URL — the request engine
    binds those probes to the query string or the path, never to a
    body); otherwise a body field (HTML form or JSON). Returns
    "query", "path", "field", or "" when no single parameter
    carried the payload (fixed bodies, baselines, header probes).
    """
    explicit = str(
        finding.get("param_location")
        or finding.get("parameter_location") or "").strip().lower()
    if explicit in ("query", "url", "query_string", "querystring"):
        return "query"
    if explicit == "path":
        return "path"
    if explicit in ("field", "form", "body", "json", "form_field",
                    "json_field"):
        return "field"
    if not param:
        return ""
    if param == "path":
        return "path"
    if method in ("GET", "DELETE", "HEAD"):
        return "query"
    return "field"


def _payload_url(url, param, payload):
    """``url`` with ``payload`` placed in ``param``'s query slot.

    Any existing value for the parameter is replaced (the stored
    address often carries the ordinary value from discovery, e.g.
    ?id=1). The payload is percent-encoded with no safe characters,
    so the link can be pasted into a browser address bar exactly
    as rendered. Non-absolute URLs are returned unchanged.
    """
    from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit
    try:
        parts = urlsplit(url or "")
    except Exception:
        return url
    if not parts.scheme or not parts.netloc or not param:
        return url
    pairs = [(k, v) for k, v in
             parse_qsl(parts.query, keep_blank_values=True)
             if k != param]
    pairs.append((param, payload))
    query = "&".join(
        f"{quote(str(k), safe='')}={quote(str(v), safe='')}"
        for k, v in pairs)
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       query, parts.fragment))


def _form_assuming(template):
    """True when the template's Simple steps send the user to a
    form field — the wording that strands API users."""
    joined = " ".join(template["simple"]["steps"])
    return ("{field}" in joined
            or "type exactly this text" in joined
            or "Send the form" in joined)


def _select_block(template, variant, location):
    """Pick the steps/expected/safe dict for one variant, honouring
    the parameter's location. Observational templates keep their
    own steps in every mode (their checks never assumed a form,
    except Verbose_Error_Exposure, which has a curated variant)."""
    base = template[variant]
    if location == "query":
        if variant == "technical":
            if template.get("observational"):
                return base
            return {"steps": _QUERY_TECHNICAL_STEPS,
                    "expected": base["expected"],
                    "safe": base["safe"]}
        if template.get("simple_query"):
            return template["simple_query"]
        if template.get("observational"):
            return base
        if _form_assuming(template):
            return {"steps": _QUERY_SIMPLE_FALLBACK_STEPS,
                    "expected": _rephrase_for_link(base["expected"]),
                    "safe": _rephrase_for_link(base["safe"])}
        return base
    if location == "path" and _form_assuming(template):
        if variant == "simple":
            return {"steps": _PATH_SIMPLE_STEPS,
                    "expected": _rephrase_for_link(base["expected"]),
                    "safe": _rephrase_for_link(base["safe"])}
        return {"steps": _PATH_TECHNICAL_STEPS,
                "expected": base["expected"],
                "safe": base["safe"]}
    return base


def _origin_of(url):
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(url or "")
        if parts.scheme and parts.netloc:
            return f"{parts.scheme}://{parts.netloc}"
    except Exception:
        pass
    return "the site"


def _substitute(text, subs):
    out = text or ""
    for key in _PLACEHOLDERS:
        out = out.replace("{" + key + "}", subs[key])
    return out


def _render(block, template, subs, stored_evidence, variant):
    rendered = {
        "steps": [_substitute(step, subs) for step in block["steps"]],
        "expected": _substitute(block["expected"], subs),
        "safe": _substitute(block["safe"], subs),
        "note": "",
    }
    if template.get("observational"):
        rendered["note"] = (
            _OBSERVATIONAL_SIMPLE_NOTE if variant == "simple"
            else _OBSERVATIONAL_TECHNICAL_NOTE)
    # The scan's own recorded evidence outranks the template's
    # generic expectation in the Technical block: it is what the
    # probe actually proved on this endpoint.
    if variant == "technical" and stored_evidence:
        rendered["expected"] = (
            "Evidence recorded by the scan: " + stored_evidence)
    return rendered


def verification_for(finding):
    """Rendered verification blocks for one finding.

    ``finding`` is a dict carrying any of: attack_type, url, method,
    parameter, payload (or request_payload), evidence,
    response_status, finding_status, proof_detail (dict with
    ``actual``/``reason``), and optionally param_location (where
    the parameter travels: query / path / field — inferred from
    the method and the stored ``path`` marker when absent).
    Returns {"simple": {...}, "technical": {...}}, each {"steps":
    [...], "expected": str, "safe": str, "note": str} — fully
    substituted, no placeholders left.
    """
    finding = finding or {}
    attack = finding.get("attack_type") or ""
    template = VERIFICATION.get(attack) or _GENERIC

    url = (finding.get("url") or "").strip() or "the page in this finding"
    method = (finding.get("method") or "GET").strip().upper() or "GET"
    param = (finding.get("parameter") or "").strip()
    stored_payload = (
        finding.get("payload") or finding.get("request_payload") or ""
    ).strip()
    payload = stored_payload or template.get("payload") or ""
    if stored_payload and _payload_family_mismatch(attack, stored_payload):
        # Cross-family stored payload (see _FAMILY_SYNTAX): the steps
        # use this type's canonical probe instead of showing another
        # family's payload inside this family's instructions.
        payload = template.get("payload") or stored_payload
    if len(payload) > 160:
        payload = payload[:157] + "..."

    proof = finding.get("proof_detail")
    if isinstance(proof, dict):
        evidence = (proof.get("actual") or proof.get("reason") or "").strip()
    else:
        evidence = ""
    if not evidence:
        evidence = (finding.get("evidence") or "").strip()
    if len(evidence) > 300:
        evidence = evidence[:297] + "..."

    # The steps must match how the parameter travels (see the
    # module docstring): a URL parameter gets link steps with the
    # payload already inside the address; a body field keeps the
    # field wording.
    location = _param_location(finding, method, param)

    subs = {
        "url": url,
        "method": method,
        "param": param or "the tested parameter",
        "field": (f"the '{param}' input field" if param
                  else "the input field"),
        "payload": payload,
        "origin": _origin_of(url),
        "payload_url": (_payload_url(url, param, payload)
                        if location == "query" else url),
        "normal_url": url,
    }
    return {
        "simple": _render(
            _select_block(template, "simple", location),
            template, subs, evidence, "simple"),
        "technical": _render(
            _select_block(template, "technical", location),
            template, subs, evidence, "technical"),
    }


def verification_map():
    """JSON-ready copy of the raw templates, for the live view's JS.

    Shape: {attack_type: {"payload": ..., "observational": bool,
    "simple": {...}, "technical": {...}, and "simple_query" where a
    type carries one}} plus "_generic", "_titles" and "_location"
    (the generated URL/path step frames). Embedded in the results page so the in-progress
    rendering substitutes the exact same templates the server uses
    for the completed view — the two can never drift apart.
    """
    def _variant(block):
        return {
            "steps": list(block["steps"]),
            "expected": block["expected"],
            "safe": block["safe"],
        }

    table = {}
    for attack, entry in VERIFICATION.items():
        row = {
            "payload": entry["payload"],
            "observational": bool(entry.get("observational")),
            "simple": _variant(entry["simple"]),
            "technical": _variant(entry["technical"]),
        }
        if entry.get("simple_query"):
            row["simple_query"] = _variant(entry["simple_query"])
        table[attack] = row
    table["_generic"] = {
        "payload": _GENERIC["payload"],
        "observational": False,
        "simple": _variant(_GENERIC["simple"]),
        "technical": _variant(_GENERIC["technical"]),
        "simple_query": _variant(_GENERIC["simple_query"]),
    }
    # The generated location frames, so a JSON consumer can mirror
    # the server's location-aware rendering exactly.
    table["_location"] = {
        "query_technical_steps": list(_QUERY_TECHNICAL_STEPS),
        "query_simple_fallback_steps": list(
            _QUERY_SIMPLE_FALLBACK_STEPS),
        "path_simple_steps": list(_PATH_SIMPLE_STEPS),
        "path_technical_steps": list(_PATH_TECHNICAL_STEPS),
    }
    table["_titles"] = {"simple": SIMPLE_TITLE, "technical": TECHNICAL_TITLE}
    table["_notes"] = {
        "simple": _OBSERVATIONAL_SIMPLE_NOTE,
        "technical": _OBSERVATIONAL_TECHNICAL_NOTE,
    }
    return table
