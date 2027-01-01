# WebCheck web app (gunicorn). Build from the repository root:
#
#   docker build -f deploy/Dockerfile -t webcheck-web:2.0.0a3 \
#     --build-arg VCS_REF=$(git rev-parse HEAD) --build-arg BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ) .
#
# Supply chain: the base image is pinned by digest, every Python package is installed from
# requirements-lock.txt with --require-hashes and --only-binary (wheels only: no compiler is ever needed, in
# either stage), and the final image holds no pip, no build tools and no tests. It runs as an unprivileged
# user and works with a read-only root filesystem (writable: /tmp and /dev/shm as tmpfs).
#
# PLACEHOLDER DIGEST: images cannot be pulled where this file was written. Before the first build, replace the
# zeros with the digest of the python:3.12-slim-bookworm image you reviewed:
#   docker buildx imagetools inspect python:3.12-slim-bookworm --format '{{json .Manifest.Digest}}'
# and keep deploy/Dockerfile.worker on the same digest.
ARG PYTHON_IMAGE=python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

# ---- build: a virtual environment from the hash-locked requirements ----------------------------------------------
# (DL3006: the image is tagged and pinned by digest through the PYTHON_IMAGE argument above)
# hadolint ignore=DL3006
FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements-lock.txt /tmp/requirements-lock.txt
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --only-binary=:all: --no-deps -r /tmp/requirements-lock.txt \
 && /opt/venv/bin/pip check \
 && /opt/venv/bin/pip uninstall --yes pip
WORKDIR /app
COPY app.py config.py jobs.py log_safety.py logging_config.py version.py alembic.ini LICENSE ./
COPY webcheck/ webcheck/
COPY scanner/ scanner/
COPY reporting/ reporting/
COPY migrations/ migrations/
COPY templates/ templates/
COPY static/ static/
COPY deploy/__init__.py deploy/gunicorn.conf.py deploy/gunicorn_logging.py deploy/
COPY deploy/healthcheck/ deploy/healthcheck/
# bytecode now, because the root filesystem is read-only at run time; then nothing in /app is writable
RUN /opt/venv/bin/python -m compileall -q /app /opt/venv \
 && mkdir -p /app/reports \
 && chmod -R a+rX,go-w /app /opt/venv

# ---- run -----------------------------------------------------------------------------------------------------------
# (DL3006: the image is tagged and pinned by digest through the PYTHON_IMAGE argument above)
# hadolint ignore=DL3006
FROM ${PYTHON_IMAGE}
ARG VERSION=2.0.0a3
ARG VCS_REF=unknown
ARG BUILD_DATE=unknown
ARG PYTHON_IMAGE
LABEL org.opencontainers.image.title="WebCheck web" \
      org.opencontainers.image.description="WebCheck website quality and security scanner: web application (gunicorn)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.source="https://github.com/malik-almarshdi/WebCheck" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.base.name="${PYTHON_IMAGE}"
# the base image's own pip is not needed at run time either
RUN { python -m pip uninstall --yes pip >/dev/null 2>&1 || true; } \
 && groupadd --system --gid 10001 webcheck \
 && useradd --system --uid 10001 --gid webcheck --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin webcheck
COPY --from=build /opt/venv /opt/venv
COPY --from=build /app /app
ENV PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBCHECK_ENV=production \
    WEBCHECK_EMBEDDED_WORKERS=0 \
    GUNICORN_BIND=0.0.0.0:8000
WORKDIR /app
USER 10001:10001
EXPOSE 8000
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=6s --start-period=30s --retries=3 \
  CMD ["python", "/app/deploy/healthcheck/web_healthcheck.py"]
CMD ["gunicorn", "--config", "/app/deploy/gunicorn.conf.py", "app:app"]
