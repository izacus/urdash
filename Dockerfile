# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /app

# Cache dependency compilation separately from source changes
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

# Build real application (rust-embed bundles static/ and askama compiles templates/ into the single binary)
COPY src ./src
COPY templates ./templates
COPY static ./static
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked \
    && strip target/release/urui

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin urui

COPY --from=builder /app/target/release/urui /usr/local/bin/urui

ENV URUI_BIND=0.0.0.0:3000 \
    URUI_HTTPS_BIND=0.0.0.0:3443

EXPOSE 3000 3443

USER urui
ENTRYPOINT ["/usr/local/bin/urui"]
