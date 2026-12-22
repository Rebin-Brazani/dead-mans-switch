# Slim Python base pinned to an exact version (same Python 3.13 as the CI workflow).
FROM python:3.13.18-slim-trixie

# No .pyc files, unbuffered logs (shown by `docker logs` / `kubectl logs`).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install dependencies first so this layer is cached when only the code changes.
COPY requirements.txt .
RUN pip install -r requirements.txt

# Copy the application code (.dockerignore keeps .env, .git, venv, instance/ out).
COPY . .

# Run as a non-root user. The numeric UID lets Kubernetes (runAsNonRoot) verify it.
# The app writes its SQLite DB, log and outbox to instance/, so that folder must
# belong to this user.
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app/instance \
    && chown -R appuser:appuser /app/instance
USER 10001:10001

EXPOSE 5000

# Create the database with the test accounts on first start, then start Flask on
# 0.0.0.0:5000 so it is reachable from outside the container. Debug stays off.
CMD ["sh", "-c", "[ -f \"${DATABASE:-instance/dms.sqlite3}\" ] || flask --app run init-db; exec flask --app run run --host 0.0.0.0 --port 5000"]
