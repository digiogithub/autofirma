# Multi-target image:
#   docker build -f docker/Dockerfile --target server -t autofirma-server .
#   docker build -f docker/Dockerfile --target cli    -t autofirma-cli .

FROM rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p afirma-server -p afirma-cli \
 && strip target/release/autofirma-server target/release/autofirma

FROM debian:bookworm-slim AS runtime-base
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --create-home afirma

FROM runtime-base AS server
COPY --from=builder /src/target/release/autofirma-server /usr/local/bin/autofirma-server
COPY docker/config/ /config/
RUN mkdir -p /data/tmp /data/in /data/out && chown -R afirma /data
USER afirma
ENV AFIRMA_CONFIG_PATH=/config \
    AFIRMA_LISTEN=0.0.0.0:8080
VOLUME ["/data"]
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["/usr/local/bin/autofirma-server", "--version"]
ENTRYPOINT ["/usr/local/bin/autofirma-server"]

FROM runtime-base AS cli
# NSS softokn and OpenSC give access to NSS databases and smart cards (PKCS#11) mounted
# into the container; PKCS#12 files need nothing else.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libnss3 opensc-pkcs11 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/autofirma /usr/local/bin/autofirma
USER afirma
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/autofirma"]
