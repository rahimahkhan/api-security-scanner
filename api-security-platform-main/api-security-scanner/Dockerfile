FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    g++ \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . .

# Expose Web Dashboard Port
EXPOSE 5000

# Start Dashboard by default — via gunicorn (production WSGI server).
# The previous CMD ran Flask's Werkzeug development server in production.
# Shell form so $PORT (injected by Render) expands; 1 worker on purpose
# (background scans are threads in this process), threads for concurrency.
CMD gunicorn wsgi:app --workers 1 --threads 8 --timeout 300 --graceful-timeout 30 --bind 0.0.0.0:${PORT:-5000}
