import gzip
import os
import sys
from flask import Flask, request
from werkzeug.middleware.proxy_fix import ProxyFix

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.settings import SECRET_KEY, FLASK_DEBUG, SESSION_COOKIE_SECURE
from database.db import init_db

# Response types worth gzipping at the origin. (Cloudflare also compresses
# at the edge, but direct/API traffic and non-CF paths had no compression,
# and the 47 KB stylesheet went over the wire raw.)
_COMPRESSIBLE_TYPES = (
    "text/html", "text/css", "text/plain", "text/xml",
    "application/json", "application/javascript", "text/javascript",
    "application/x-javascript", "image/svg+xml",
)
_COMPRESS_MIN_BYTES = 512
# Static assets are fingerprinted per deploy via ?v=<APP_VERSION> in the
# base templates, so a long cache lifetime cannot strand users on stale
# CSS/JS after a deploy: a new deploy changes the version and the URL.
_STATIC_MAX_AGE = 7 * 24 * 3600


def _gzip_response(response):
    """after_request hook: gzip compressible responses, cache /static hard."""
    try:
        if request.path.startswith("/static/") and response.status_code == 200:
            response.headers["Cache-Control"] = (
                f"public, max-age={_STATIC_MAX_AGE}"
            )
        if (
            response.status_code == 200
            and "Content-Encoding" not in response.headers
            and "gzip" in request.headers.get("Accept-Encoding", "")
            and "Range" not in request.headers
        ):
            content_type = response.headers.get("Content-Type", "")
            if any(content_type.startswith(t) for t in _COMPRESSIBLE_TYPES):
                # Static files arrive streamed; materialize them (they are
                # small) so they can be compressed like everything else.
                if response.is_streamed or response.direct_passthrough:
                    # Static file responses are direct-passthrough; turn
                    # that off so the (small) body can be materialized.
                    response.direct_passthrough = False
                    response.implicit_sequence_conversion = True
                body = response.get_data()
                if body and len(body) >= _COMPRESS_MIN_BYTES:
                    compressed = gzip.compress(body, compresslevel=6)
                    response.set_data(compressed)
                    response.headers["Content-Encoding"] = "gzip"
                    response.headers["Content-Length"] = str(len(compressed))
                    if "ETag" in response.headers:
                        # Body changed; the old validator no longer matches.
                        del response.headers["ETag"]
                    vary = response.headers.get("Vary", "")
                    if "Accept-Encoding" not in vary:
                        response.headers["Vary"] = (
                            (vary + ", Accept-Encoding") if vary else "Accept-Encoding"
                        )
    except Exception:
        # Compression/caching is an optimization; never break a response.
        pass
    return response


def create_app():
    """
    Flask Application Factory
    Initializes SQLite database and registers web dashboard blueprints.
    """
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static"
    )
    app.config["SECRET_KEY"] = SECRET_KEY
    app.config["DEBUG"] = FLASK_DEBUG
    # Template auto-reload + a disabled Jinja cache made EVERY request
    # recompile every template from disk — a major warm-page cost on the
    # small production instance. Only pay it in debug mode.
    app.config["TEMPLATES_AUTO_RELOAD"] = FLASK_DEBUG
    app.jinja_env.auto_reload = FLASK_DEBUG
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = SESSION_COOKIE_SECURE

    app.after_request(_gzip_response)

    # Trust Render's (or any) reverse proxy for scheme/host so url_for and
    # request.url_root produce correct https URLs (matters for OAuth callbacks).
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

    # Initialize Database Tables
    init_db()

    # Register Dashboard Routes Blueprint
    from dashboard.routes import dashboard_bp
    app.register_blueprint(dashboard_bp)

    @app.route("/healthz")
    def healthz():
        """Cheap liveness probe for the host's health checks: touches
        neither the database nor the ML/DL models, so it stays fast and
        free even while a scan is running (or the database is down)."""
        return {"status": "ok"}, 200

    # Startup sweeps (data-architecture redesign, 2026-12-03): fail
    # scans orphaned by a previous process (their state lived in that
    # process's memory) and delete results past the 24 h retention
    # window. Both are best-effort and must never block boot.
    try:
        from dashboard.routes import _sweep_orphaned_scans
        _sweep_orphaned_scans()
    except Exception:
        pass
    try:
        from database.db import sweep_expired_sessions
        sweep_expired_sessions(force=True)
    except Exception:
        pass

    # Styled error pages (JSON for /api/*, app design for browsers).
    @app.errorhandler(404)
    def not_found(error):
        from flask import request, jsonify, render_template, session
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "message": "Not found"}), 404
        base = "base_app.html" if session.get("user_id") else "base_public.html"
        return render_template("404.html", base_template=base), 404

    return app
