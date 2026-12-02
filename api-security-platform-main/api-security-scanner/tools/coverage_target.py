"""Third intentionally vulnerable local lab target (accuracy-loop coverage).

Fills the check classes the first two targets do not cover, each with a
safe twin. Ground truth by construction:

  POST /graphql          GraphQL introspection ENABLED (schema returned)
  POST /graphql_safe     introspection disabled (400), normal queries OK
  POST /xml              XXE (external entity resolves to /etc/passwd text)
  POST /xml_safe         DOCTYPE rejected with 400
  GET  /api/data         CORS: reflects any Origin + credentials allowed
  GET  /api/data_safe    CORS: fixed allowlisted origin, no reflection
  GET  /auth/protected   any Authorization header accepted (Bearer null OK)
  GET  /auth/protected_safe  only the real token accepted, else 401
  GET  /auth/jwt_admin   JWT accepted WITHOUT signature verification
  GET  /auth/jwt_admin_safe  HS256 signature verified; alg=none rejected
  GET  /redirect?url=    open redirect to any absolute URL
  GET  /redirect_safe    only relative redirect targets allowed
  GET  /user_safe?id=    parameterized lookup (safe twin of vuln /user)
  POST /auth/login       user enumeration (distinct errors) + no rate
                         limit — documented scanner design limit, kept as
                         the reference case for it
  GET  /health, /        clean

Run:  python tools/coverage_target.py   (127.0.0.1:8767)
Scan: ALLOW_PRIVATE_SCAN_TARGETS=1 python main.py --url http://127.0.0.1:8767
"""
import base64
import hashlib
import hmac
import json

from flask import Flask, request, Response, jsonify, redirect

app = Flask(__name__)

PASSWD_TEXT = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
JWT_SECRET = "coverage-target-hs256-secret"
VALID_TOKEN = "valid-token-123"
USERS = {
    "1": {"id": "1", "name": "alice", "email": "alice@example.com"},
    "2": {"id": "2", "name": "bob", "email": "bob@example.com"},
}
LOGIN_USERS = {"alice": "wonderland", "bob": "builder"}


@app.route("/")
def index():
    return """<html><body><h1>coverage-target</h1>
<a href="/graphql">graphql</a>
<a href="/graphql_safe">graphql safe</a>
<a href="/xml">xml</a>
<a href="/xml_safe">xml safe</a>
<a href="/api/data">data</a>
<a href="/api/data_safe">data safe</a>
<a href="/auth/protected">protected</a>
<a href="/auth/protected_safe">protected safe</a>
<a href="/auth/jwt_admin">jwt admin</a>
<a href="/auth/jwt_admin_safe">jwt admin safe</a>
<a href="/redirect?url=https://example.com">redirect</a>
<a href="/redirect_safe?url=/home">redirect safe</a>
<a href="/user_safe?id=1">user safe</a>
<a href="/health">health</a>
<form action="/auth/login" method="POST">
  <input name="username"><input name="password" type="password">
  <input type="submit" name="Submit" value="Login">
</form>
</body></html>"""


# ---------------------------------------------------------------- GraphQL --
SCHEMA = {
    "__schema": {
        "queryType": {
            "name": "Query",
            "fields": [
                {"name": "hero"},
                {"name": "user"},
                {"name": "secretConfig"},
            ],
        },
        "mutationType": None,
        "types": [{"name": "Query"}, {"name": "User"}, {"name": "Config"}],
    }
}


def _graphql_body():
    if request.is_json:
        return request.get_json(silent=True) or {}
    try:
        return json.loads(request.get_data(as_text=True) or "{}")
    except (ValueError, TypeError):
        return {}


@app.route("/graphql", methods=["GET", "POST"])
def graphql():
    query = str(_graphql_body().get("query", "") or request.args.get("query", ""))
    # VULN: introspection enabled — the full schema is served to anyone.
    if "__schema" in query or "__type" in query:
        return jsonify({"data": SCHEMA})
    return jsonify({"data": {"hero": {"name": "R2-D2"}}})


@app.route("/graphql_safe", methods=["GET", "POST"])
def graphql_safe():
    query = str(_graphql_body().get("query", "") or request.args.get("query", ""))
    # Safe: introspection disabled; the refusal names no schema fields.
    if "__schema" in query or "__type" in query:
        return jsonify({"errors": [{"message": "GraphQL introspection is disabled"}]}), 400
    return jsonify({"data": {"hero": {"name": "R2-D2"}}})


# -------------------------------------------------------------------- XXE --
@app.route("/xml", methods=["GET", "POST"])
def xml():
    body = request.get_data(as_text=True) or ""
    # VULN: external entities are resolved — a SYSTEM entity pointing at
    # /etc/passwd returns the file content inside the parsed document.
    if "<!ENTITY" in body and "file:///etc/passwd" in body:
        return Response(
            "<result><content>" + PASSWD_TEXT + "</content></result>",
            mimetype="application/xml")
    return Response("<result><content>ok</content></result>",
                    mimetype="application/xml")


@app.route("/xml_safe", methods=["GET", "POST"])
def xml_safe():
    body = request.get_data(as_text=True) or ""
    # Safe: DTDs are refused outright.
    if "<!DOCTYPE" in body:
        return Response("DOCTYPE is not allowed", mimetype="text/plain"), 400
    return Response("<result><content>ok</content></result>",
                    mimetype="application/xml")


# ------------------------------------------------------------------- CORS --
@app.route("/api/data")
def data():
    resp = jsonify({"data": "account-summary", "email": "alice@example.com"})
    origin = request.headers.get("Origin")
    if origin:
        # VULN: any origin is reflected and credentials are allowed.
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp


@app.route("/api/data_safe")
def data_safe():
    resp = jsonify({"data": "account-summary", "email": "alice@example.com"})
    # Safe: one allowlisted origin, never reflected.
    resp.headers["Access-Control-Allow-Origin"] = "https://app.example.com"
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Vary"] = "Origin"
    return resp


# ----------------------------------------------------------- Broken auth --
@app.route("/auth/protected")
def protected():
    # VULN: the mere presence of an Authorization header is trusted —
    # "Bearer null" (or anything else) unlocks the resource.
    if request.headers.get("Authorization"):
        return jsonify({"email": "alice@example.com", "role": "admin",
                        "token": "session-abc"})
    return jsonify({"error": "unauthorized"}), 401


@app.route("/auth/protected_safe")
def protected_safe():
    # Safe: only the real token is accepted.
    if request.headers.get("Authorization") == f"Bearer {VALID_TOKEN}":
        return jsonify({"email": "alice@example.com", "role": "user"})
    return jsonify({"error": "unauthorized"}), 401


def _b64url_decode(segment):
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _parse_jwt(token):
    parts = token.split(".")
    if len(parts) != 3:
        return None, None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception:
        return None, None
    return header, (payload, parts)


def _jwt_admin(verify):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify({"error": "unauthorized"}), 401
    header, parsed = _parse_jwt(auth[len("Bearer "):])
    if header is None:
        return jsonify({"error": "unauthorized"}), 401
    payload, parts = parsed
    if verify:
        # Safe: HS256 signature must verify; alg=none is rejected.
        if header.get("alg") != "HS256":
            return jsonify({"error": "unauthorized"}), 401
        signing_input = (parts[0] + "." + parts[1]).encode()
        expected = hmac.new(JWT_SECRET.encode(), signing_input,
                            hashlib.sha256).digest()
        try:
            actual = _b64url_decode(parts[2])
        except Exception:
            return jsonify({"error": "unauthorized"}), 401
        if not hmac.compare_digest(expected, actual):
            return jsonify({"error": "unauthorized"}), 401
    # VULN (verify=False): claims are trusted as parsed — an unsigned
    # alg=none token with role=admin is accepted at face value.
    if payload.get("role") == "admin":
        return jsonify({"email": "alice@example.com", "role": "admin",
                        "admin_panel": True})
    return jsonify({"error": "forbidden"}), 403


@app.route("/auth/jwt_admin")
def jwt_admin():
    return _jwt_admin(verify=False)


@app.route("/auth/jwt_admin_safe")
def jwt_admin_safe():
    return _jwt_admin(verify=True)


# -------------------------------------------------------------- Redirects --
@app.route("/redirect")
def redirect_vuln():
    # VULN: any absolute target is honored.
    return redirect(request.args.get("url", "/"), code=302)


@app.route("/redirect_safe")
def redirect_safe():
    # Safe: only relative targets are honored.
    target = request.args.get("url", "/")
    if target.startswith("/") and not target.startswith("//"):
        return redirect(target, code=302)
    return Response("external redirects are not allowed",
                    mimetype="text/plain"), 400


# ------------------------------------------------------------- Safe SQLi --
@app.route("/user_safe")
def user_safe():
    # Safe twin of vuln_target /user: exact-match lookup, no error text.
    user = USERS.get(request.args.get("id", ""))
    if not user:
        return jsonify({"error": "not found"}), 404
    return jsonify(user)


# ------------------------------------------------- Enumeration reference --
@app.route("/auth/login", methods=["POST"])
def auth_login():
    if request.is_json:
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", ""))
        password = str(data.get("password", ""))
    else:
        username = request.form.get("username", "")
        password = request.form.get("password", "")
    # Reference case (documented scanner design limit): the error reveals
    # whether the account exists, and nothing rate-limits attempts.
    if username not in LOGIN_USERS:
        return jsonify({"error": "no such user"}), 401
    if LOGIN_USERS[username] != password:
        return jsonify({"error": "wrong password"}), 401
    return jsonify({"user": username, "token": "session-xyz"})


@app.route("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8767)
