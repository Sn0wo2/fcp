# Local source build used by docker-compose.yml. The release image is built
# from prebuilt binaries by .github/workflows/release.yml with ./Dockerfile.
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --release --package=fcp-cli --bin=fcp-cli

FROM cgr.dev/chainguard/wolfi-base
WORKDIR /app
RUN apk add --no-cache ca-certificates libgcc && chown 65532:65532 /app
COPY --from=build --chmod=0755 /src/target/release/fcp-cli /usr/local/bin/fcp-cli
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/fcp-cli"]
