# The compiler is the one rust-toolchain.toml pins: that file is copied in with
# the repository below and rustup obeys it. This image carries exactly that
# version (its RUST_VERSION is 1.98.1), by digest, so nothing is downloaded but
# the file's components, and on bookworm so the binary's glibc (2.36) matches
# the debian:bookworm-slim runtime stage. Move it with rust-toolchain.toml.
# Both stages pull from our mirror (100monkeys-ai/image-mirror), which serves
# the same digests anonymously, never from docker.io or public.ecr.aws, whose
# anonymous pulls are rate limited (scripts/ci/base-images.sh refuses both).
FROM ghcr.io/100monkeys-ai/mirror/public.ecr.aws/docker/library/rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS builder
WORKDIR /workspace
COPY aegis-seal-gateway/ ./aegis-seal-gateway/
COPY aegis-proto/ ./aegis-proto/
WORKDIR /workspace/aegis-seal-gateway
# The commit the image is built from, named by aegis_gateway_build_info;
# docker-publish passes it. Empty for a local build, which reads "unknown".
ARG AEGIS_BUILD_COMMIT=""
ENV AEGIS_BUILD_COMMIT=${AEGIS_BUILD_COMMIT}
RUN cargo build --release --locked

FROM ghcr.io/100monkeys-ai/mirror/public.ecr.aws/docker/library/debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    podman \
    fuse-overlayfs \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /workspace/aegis-seal-gateway/target/release/aegis-seal-gateway /usr/local/bin/aegis-seal-gateway
EXPOSE 8089
EXPOSE 50055
CMD ["aegis-seal-gateway"]
