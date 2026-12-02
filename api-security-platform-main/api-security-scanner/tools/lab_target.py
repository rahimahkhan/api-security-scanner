"""Second intentionally vulnerable local lab target (merge-pass audit fixture).

Ground truth by construction — vulnerable endpoints and their safe twins:
  POST /login            SQLi       (tautology in username/password -> admin)
  GET  /comment?name=    XSS        (name echoed raw into HTML)
  GET  /api/profile?id=  BOLA/IDOR  (any id returns that user's private data)
  GET  /ping?host=       CmdInject  (';' in host -> simulated uid= output)
  GET  /read?file=       LFI        ('../' or passwd in file -> /etc/passwd text)
  POST /login_safe       safe twin  (injection -> 401, real creds -> 200)
  GET  /comment_safe     safe twin  (name HTML-escaped)
  GET  /api/profile_safe safe twin  (403 unless X-User-Id header == id)
  GET  /ping_safe        safe twin  (host allowlist regex, injection -> 400)
  GET  /read_safe        safe twin  (allowlist: help.txt only)
  GET  /health, /        clean

Run:  python tools/lab_target.py   (127.0.0.1:8766)
Scan: ALLOW_PRIVATE_SCAN_TARGETS=1 python main.py --url http://127.0.0.1:8766
"""
import html
import re

from flask import Flask, request, Response, jsonify

app = Flask(__name__)

USERS = {
    "1": {"id": "1", "name": "alice", "email": "alice@example.com", "ssn": "111-22-3333"},
    "2": {"id": "2", "name": "bob", "email": "bob@example.com", "ssn": "444-55-6666"},
}
PASSWD_TEXT = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
SQLI_MARKERS = ("' or ", "or 1=1", "' or '1'='1", "union select", "'--", "' --")


def _creds():
    if request.is_json:
        data = request.get_json(silent=True) or {}
        return str(data.get("username", "")), str(data.get("password", ""))
    return request.form.get("username", ""), request.form.get("password", "")


@app.route("/")
def index():
    return """<html><body><h1>lab-target</h1>
<a href="/comment?name=hello">comment</a>
<a href="/comment_safe?name=hello">comment safe</a>
<a href="/api/profile?id=1">profile</a>
<a href="/api/profile_safe?id=1">profile safe</a>
<a href="/ping?host=127.0.0.1">ping</a>
<a href="/ping_safe?host=127.0.0.1">ping safe</a>
<a href="/read?file=help.txt">read</a>
<a href="/read_safe?file=help.txt">read safe</a>
<a href="/health">health</a>
<form action="/login" method="POST">
  <input name="username"><input name="password" type="password">
  <input type="submit" name="Submit" value="Login">
</form>
<form action="/login_safe" method="POST">
  <input name="username"><input name="password" type="password">
  <input type="submit" name="Submit" value="Login">
</form>
</body></html>"""


@app.route("/login", methods=["POST"])
def login():
    username, password = _creds()
    blob = (username + " " + password).lower()
    # VULN: string-built query — a tautology in either field logs in as admin.
    if any(m in blob for m in SQLI_MARKERS):
        return jsonify({"user": "admin", "role": "admin", "token": "admintoken123"})
    if username == "user" and password == "password123":
        return jsonify({"user": "user", "role": "user"})
    return jsonify({"error": "invalid credentials"}), 401


@app.route("/login_safe", methods=["POST"])
def login_safe():
    username, password = _creds()
    # Safe: parameterized lookup — injection text is just a wrong username.
    if username == "user" and password == "password123":
        return jsonify({"user": "user", "role": "user"})
    return jsonify({"error": "invalid credentials"}), 401


@app.route("/comment")
def comment():
    name = request.args.get("name", "")
    # VULN: raw reflection.
    return Response(f"<html><body>Welcome, {name}!</body></html>", mimetype="text/html")


@app.route("/comment_safe")
def comment_safe():
    name = request.args.get("name", "")
    return Response(f"<html><body>Welcome, {html.escape(name)}!</body></html>", mimetype="text/html")


@app.route("/api/profile")
def profile():
    # VULN: no authorization check — any id returns that user's private data.
    user = USERS.get(request.args.get("id", "1"))
    if not user:
        return jsonify({"error": "not found"}), 404
    return jsonify(user)


@app.route("/api/profile_safe")
def profile_safe():
    uid = request.args.get("id", "1")
    if request.headers.get("X-User-Id") != uid:
        return jsonify({"error": "forbidden"}), 403
    user = USERS.get(uid)
    if not user:
        return jsonify({"error": "not found"}), 404
    return jsonify(user)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    # VULN: shell metacharacters reach a shell — simulated command output.
    if any(c in host for c in (";", "|", "$(", "`")):
        return Response("PING 127.0.0.1: 1 packets transmitted\nuid=1000(app) gid=1000(app) groups=1000(app)\n",
                        mimetype="text/plain")
    return Response(f"PING {host}: 1 packets transmitted, 1 received, 0% packet loss\n",
                    mimetype="text/plain")


@app.route("/ping_safe")
def ping_safe():
    host = request.args.get("host", "")
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,63}", host):
        return Response("invalid host", mimetype="text/plain"), 400
    return Response(f"PING {host}: 1 packets transmitted, 1 received, 0% packet loss\n",
                    mimetype="text/plain")


@app.route("/read")
def read_file():
    name = request.args.get("file", "")
    # VULN: path traversal / absolute path reaches /etc/passwd.
    if "../" in name or "passwd" in name:
        return Response(PASSWD_TEXT, mimetype="text/plain")
    if name == "help.txt":
        return Response("help: use the read endpoint responsibly\n", mimetype="text/plain")
    return Response("not found", mimetype="text/plain"), 404


@app.route("/read_safe")
def read_safe():
    name = request.args.get("file", "")
    if name != "help.txt":
        return Response("forbidden", mimetype="text/plain"), 400
    return Response("help: use the read endpoint responsibly\n", mimetype="text/plain")


@app.route("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8766)
