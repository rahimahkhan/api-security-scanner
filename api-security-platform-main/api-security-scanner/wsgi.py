"""Production WSGI entry point.

The deployed site previously ran on Flask's built-in Werkzeug development
server (visible in the live `x-render-origin-server: Werkzeug/...` header):
single-process, no production hardening, and a large part of why warm pages
took ~1s+. Serve this module with gunicorn instead:

    gunicorn wsgi:app --workers 1 --threads 8 --timeout 300

One worker is deliberate: background scans run as threads inside the web
process and scan state (cancel flags, heartbeats) is process-local, so
scaling workers would split scans from the polls that watch them. Threads
give the concurrency page views and polling need.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dashboard.app import create_app

app = create_app()
