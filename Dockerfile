# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
# Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
#
# Reproduzierbares Multi-Stage-Container-Image für CRADiPa (Edge + Federation + CLI Verifier)
# Reines Rust-Release-Build (inkl. SQLite WAL), minimales Runtime-Image ohne Scriptsprachen.

FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --features sqlite -p cradipa-edge \
 && cargo build --release --features sqlite -p cradipa-federation \
 && cargo build --release -p cradipa-zk --bin cradipa-verify

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --create-home cradipa

WORKDIR /app
COPY --from=builder /src/target/release/cradipa-edge /usr/local/bin/cradipa-edge
COPY --from=builder /src/target/release/cradipa-federation /usr/local/bin/cradipa-federation
COPY --from=builder /src/target/release/cradipa-verify /usr/local/bin/cradipa-verify
COPY fixtures /app/fixtures
COPY policies /app/policies
COPY sbom /app/sbom

RUN mkdir -p /data && chown -R cradipa:cradipa /data /app
USER cradipa

ENV CRADIPA_BIND=0.0.0.0:8787
ENV CRADIPA_VAULT_BACKEND=sqlite
ENV CRADIPA_VAULT_PATH=/data/cradipa-vault.db
ENV CRADIPA_SEED_JSON=/app/fixtures/cce-v0.1-vectors.json

EXPOSE 8787 8788
ENTRYPOINT ["/usr/local/bin/cradipa-edge"]
