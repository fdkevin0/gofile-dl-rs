# syntax=docker/dockerfile:1

FROM lukemathwalker/cargo-chef:latest-rust-1-bookworm AS chef
WORKDIR /src

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json

ARG APP_VERSION=0.0.0-dev
ENV APP_VERSION=${APP_VERSION}

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
RUN cargo build --release --locked

FROM scratch AS binaries
COPY --from=builder /src/target/release/gofile-dl /gofile-dl

FROM debian:bookworm-slim

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

RUN groupadd -r -g 1000 appuser && useradd -r -g appuser -u 1000 appuser
RUN mkdir -p /app /data /config && chown -R appuser:appuser /app /data /config

COPY --from=builder --chown=appuser:appuser /src/target/release/gofile-dl /usr/local/bin/gofile-dl
COPY --chown=appuser:appuser config.yml ./
COPY --chown=appuser:appuser templates ./templates

ENV PORT=2355 \
    HOST="0.0.0.0" \
    BASE_DIR="/data" \
    CONFIG_DIR="/config"

EXPOSE 2355

USER appuser

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl --fail http://localhost:${PORT}/health || exit 1

CMD ["gofile-dl", "serve"]
