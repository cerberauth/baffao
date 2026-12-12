FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends cmake && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . ./
RUN --mount=type=secret,id=ARGVIO_API_KEY,required=false \
    ARGVIO_API_KEY="$(cat /run/secrets/ARGVIO_API_KEY 2>/dev/null || true)" \
    cargo build --locked --release -p baffao-server

FROM gcr.io/distroless/cc-debian12:nonroot AS runner

COPY --from=builder /app/target/release/baffao-server /usr/local/bin/baffao-server
COPY config/default.json /etc/baffao/config.json

ENV BAFFAO_CONFIG=/etc/baffao/config.json
# Secrets are provided at runtime only:
#   BAFFAO_CLIENT_SECRET(_FILE), BAFFAO_ENCRYPTION_KEYS(_FILE), BAFFAO_REDIS_URL(_FILE)

USER nonroot
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/baffao-server", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/baffao-server"]
CMD ["serve"]
