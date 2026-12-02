# Builds the API image and ships the console UI with it.
#
# The React UI is PRE-BUILT and included in the repo at frontend/build (every
# release zip carries it), so the default image build needs no Node and no
# npm network access — it just copies the compiled files. Developers who
# changed frontend code rebuild it locally first:
#     cd frontend && npm ci && npm run build
# or build the UI inside Docker with:
#     docker compose build --build-arg BUILD_FRONTEND=1
ARG BUILD_FRONTEND=0

# ── optional: compile the UI inside Docker ───────────────────────────────
FROM node:20-alpine AS frontend-src
WORKDIR /app/frontend
COPY frontend/ ./
ARG BUILD_FRONTEND
ENV GENERATE_SOURCEMAP=false
# only runs npm when explicitly requested; otherwise keeps the shipped build
RUN if [ "$BUILD_FRONTEND" = "1" ]; then \
      npm ci --no-audit --no-fund && npm run build; \
    else \
      test -d build || (echo "frontend/build is missing — run 'npm run build' in frontend/ or use --build-arg BUILD_FRONTEND=1" && exit 1); \
    fi

# ── api ─────────────────────────────────────────────────────────────────────
FROM python:3.12-slim AS api

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SENTINEL_IN_DOCKER=1

WORKDIR /app

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc libpq-dev curl \
 && rm -rf /var/lib/apt/lists/*

# Headless Chromium for the VAPT report screenshots (one page per check with a picture
# of what the test saw). Debian's package needs no download at run time. About 300 MB;
# build with --build-arg VAPT_BROWSER=0 to leave it out (reports then show text
# snapshots only and say why).
ARG VAPT_BROWSER=1
# chromium is optional (VAPT browser-based checks). Non-fatal: a flaky apt mirror must not fail the whole
# build. Set VAPT_BROWSER=0 to skip it entirely (faster build, no chromium).
RUN if [ "$VAPT_BROWSER" = "1" ]; then \
      (apt-get update && apt-get install -y --no-install-recommends chromium fonts-dejavu-core && rm -rf /var/lib/apt/lists/*) \
      || echo "WARNING: chromium could not be installed - VAPT browser checks disabled. Retry with network, or build with VAPT_BROWSER=0."; \
    fi
ENV VAPT_CHROMIUM_PATH=/usr/bin/chromium

# v9.3 backups: the GuardLynx self-backup runs pg_dump against the bundled TimescaleDB (PostgreSQL 16).
# pg_dump must be at least the server's major version and Debian's own postgresql-client is older, so the client
# comes from the PostgreSQL apt repository (https://download.postgresql.org/pub/repos/apt/README). Using your own
# PostgreSQL of another major version? Build with --build-arg PG_CLIENT_MAJOR=<major>. When the repository cannot
# be reached the distribution's client is installed instead and the self-backup says which version it needs.
ARG PG_CLIENT_MAJOR=16
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && install -d /usr/share/postgresql-common/pgdg \
 && if curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc \
    && . /etc/os-release \
    && echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${VERSION_CODENAME}-pgdg main" > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update && apt-get install -y --no-install-recommends postgresql-client-${PG_CLIENT_MAJOR}; then \
      echo "postgresql-client-${PG_CLIENT_MAJOR} installed from apt.postgresql.org"; \
    else \
      rm -f /etc/apt/sources.list.d/pgdg.list; apt-get update && apt-get install -y --no-install-recommends postgresql-client \
      && echo "WARNING: apt.postgresql.org not reachable - installed the distribution's postgresql-client; the self-backup refuses a pg_dump older than the server"; \
    fi \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

# non-root runtime user
RUN useradd --create-home --uid 10001 sentinel

COPY --chown=sentinel:sentinel src/ ./src
COPY --chown=sentinel:sentinel VERSION ./VERSION
COPY --chown=sentinel:sentinel alembic.ini ./alembic.ini
COPY --chown=sentinel:sentinel alembic/ ./alembic
# the WAF gateway package: served to gateways by update-gateway.sh and "update available" in the console
COPY --chown=sentinel:sentinel gateway/ ./gateway
COPY --from=frontend-src --chown=sentinel:sentinel /app/frontend/build ./frontend/build
# uploaded agent releases (docker-compose mounts the agent-releases volume here; owned by the runtime user)
# v9.3: backup-staging = temporary files of the GuardLynx self-backup (deleted after each upload)
RUN mkdir -p /app/data/agent-releases /app/data/backup-staging /app/hostcfg && chown -R sentinel:sentinel /app/data

USER sentinel
WORKDIR /app/src
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://localhost:8000/api/health || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
