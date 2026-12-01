# syntax=docker/dockerfile:1
#
# Builds the pg_cel (CEL) extension with cargo-pgrx and bakes it into the stock
# postgres image, so lang='cel' conditions can be evaluated in-database.
#
# Build from the REPOSITORY ROOT (the build context needs extensions/pg-cel):
#   docker build -f extensions/pg-cel/Dockerfile -t pgauthz-postgres-cel:18.7 .
#   docker build -f extensions/pg-cel/Dockerfile --build-arg POSTGRES_TAG=19.0 \
#     -t pgauthz-postgres-cel:19.0 .
#
# Or via the compose overlay (preferred):
#   docker compose -f compose.yml -f compose-cel.yml up -d --build
#
# Note: pg_cel is built INSIDE the postgres image it will run in, against the
# server-dev package of exactly that image's server version ($PG_VERSION). A
# newer minor's headers are not safe: built against 18.7 headers, the library
# fails to load on 18.6 (undefined symbol DatumGetHeapTupleHeader). The major,
# the pgrx feature and the dev package all follow POSTGRES_TAG, which the
# compose overlay passes through; keep PGRX_VERSION in step with the pgrx
# dependency in Cargo.toml.

ARG POSTGRES_TAG=18.7
ARG PGRX_VERSION=0.20.1

# ---- build stage -----------------------------------------------------------
FROM postgres:${POSTGRES_TAG} AS build
ARG PGRX_VERSION

# The image sets PG_MAJOR / PG_VERSION and already has the PGDG apt source.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl \
        build-essential clang libclang-dev pkg-config \
        libreadline-dev zlib1g-dev libicu-dev \
        "postgresql-server-dev-${PG_MAJOR}=${PG_VERSION}" \
 && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable

RUN cargo install cargo-pgrx --version ${PGRX_VERSION} --locked

RUN cargo pgrx init "--pg${PG_MAJOR}" "$(which pg_config)"

COPY extensions/pg-cel /src/pg-cel
WORKDIR /src/pg-cel
# The pgNN feature is selected explicitly: Cargo.toml's default is pg18.
# The packaged tree mirrors pg_config's install prefix
#   target/release/pg_cel-pgNN/usr/lib/postgresql/NN/lib/pg_cel.so
#   target/release/pg_cel-pgNN/usr/share/postgresql/NN/extension/pg_cel*
# and is moved to /out, so the runtime stage needs no major in its paths.
RUN cargo pgrx package --pg-config "$(which pg_config)" \
        --no-default-features --features "pg${PG_MAJOR}" \
 && mv "target/release/pg_cel-pg${PG_MAJOR}" /out

# ---- runtime stage ---------------------------------------------------------
FROM postgres:${POSTGRES_TAG}

COPY --from=build /out/ /

# The extension is now available; enable it per-database with
#   CREATE EXTENSION pg_cel;
# (init.sh does this automatically when the extension is present.)
