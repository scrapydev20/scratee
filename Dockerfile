# syntax=docker/dockerfile:1
# scratee-api image. Build from the repository root:
#   docker build -t scratee-api .
#   docker run --rm -p 3000:3000 scratee-api

FROM rust:1.100-bookworm AS builder
WORKDIR /src
# Cargo.lock is committed, so --locked builds the exact dependency versions
# CI tested. The embedded profiles live in crates/scratee-core/profiles.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY fixtures ./fixtures
RUN cargo build --release --locked -p scratee-api

# glibc runtime with no shell or package manager, running as uid 65532.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /src/target/release/scratee-api /usr/local/bin/scratee-api
ENV PORT=3000
EXPOSE 3000
# scratee-api handles SIGTERM itself, so `docker stop` shuts it down gracefully.
ENTRYPOINT ["/usr/local/bin/scratee-api"]
