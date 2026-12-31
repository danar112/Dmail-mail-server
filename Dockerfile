# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim AS web-builder
ARG NODE_MAX_OLD_SPACE_MB=1024
ENV NODE_OPTIONS=--max-old-space-size=${NODE_MAX_OLD_SPACE_MB}
WORKDIR /src/apps/web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY apps/web/ ./
RUN npm run build

FROM rust:1.100.1-bookworm AS server-builder
ARG DMAIL_BUILD_COMMIT=dev
ENV DMAIL_BUILD_COMMIT=${DMAIL_BUILD_COMMIT}
ARG CARGO_BUILD_JOBS
WORKDIR /src
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libsqlite3-dev \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN if [ -n "${CARGO_BUILD_JOBS:-}" ]; then \
        cargo build --release --locked --jobs "$CARGO_BUILD_JOBS" -p dmail-server; \
    else \
        cargo build --release --locked -p dmail-server; \
    fi

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 2000 stalwart \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin dmail \
    && usermod -aG stalwart dmail \
    && mkdir -p /app/web /data /backups/dmail /backups/stalwart \
    && chown -R dmail:dmail /app /data \
    && chmod 755 /backups \
    && chown dmail:dmail /backups/dmail \
    && chmod 700 /backups/dmail \
    && chown 2000:2000 /backups/stalwart \
    && chmod 2775 /backups/stalwart

COPY --from=server-builder /src/target/release/dmail-server /usr/local/bin/dmail-server
COPY --from=server-builder /src/target/release/dmail /usr/local/bin/dmail
COPY --from=web-builder /src/apps/web/build /app/web

WORKDIR /app
USER dmail

ENV DMAIL_BIND_ADDR=0.0.0.0:8080 \
    DMAIL_DATABASE_PATH=/data/dmail.db \
    DMAIL_WEB_DIR=/app/web \
    DMAIL_BACKUP_DIR=/backups

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/dmail-server"]
