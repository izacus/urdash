# syntax=docker/dockerfile:1

FROM rust:1-alpine AS builder
WORKDIR /app

# musl toolchain needed to compile ring's crypto primitives into a 100% static binary
RUN apk add --no-cache build-base

# Cache dependency compilation separately from source changes
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

# Build static musl binary (rust-embed bundles static/ and askama compiles templates/ inside)
COPY src ./src
COPY templates ./templates
COPY static ./static
RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked \
    && strip target/release/urdash

# ~2 MB static distroless image: no shell, no libc, includes CA roots & nonroot user (65532)
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

COPY --from=builder /app/target/release/urdash /urdash

ENV URDASH_BIND=0.0.0.0:3000 \
    URDASH_HTTPS_BIND=0.0.0.0:3443

EXPOSE 3000 3443

ENTRYPOINT ["/urdash"]
