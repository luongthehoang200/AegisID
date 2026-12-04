# --- build stage: install dependencies into an isolated prefix ---
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
RUN pip install --prefix=/install -r requirements.txt

# --- runtime stage: no build tools, non-root ---
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Base images lag Debian security fixes, so apply them at build time (Trivy blocks fixable High/Critical).
# Then remove pip: the runtime image never installs anything, so it does not need a package installer.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall -y pip
RUN groupadd --system aegis && useradd --system --gid aegis --no-create-home --shell /usr/sbin/nologin aegis
COPY --from=build /install /usr/local
WORKDIR /app
COPY alembic.ini .
COPY alembic ./alembic
COPY app ./app
USER aegis
EXPOSE 8080 9100
# Migrate, then serve. --no-proxy-headers: X-Forwarded-For is NOT trusted unless you deliberately
# enable it behind a load balancer that is the only way in (see README).
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8080 --no-proxy-headers --no-server-header"]
