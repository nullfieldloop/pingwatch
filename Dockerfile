# syntax=docker/dockerfile:1

# Stage 1: Build React + Vite + Tailwind frontend
FROM node:26-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi
COPY web/ ./
RUN npm run build

# Stage 2: Build static Go binary with embedded web/dist
FROM golang:1.27-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY embed.go ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web-builder /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/pingwatch ./cmd/server

# Stage 3: Minimal non-root runtime image
FROM alpine:3.25
LABEL org.opencontainers.image.title="PingWatch" \
      org.opencontainers.image.description="Self-hosted multi-user web app for continuous multi-host ping and latency monitoring" \
      org.opencontainers.image.source="https://github.com/nullfieldloop/pingwatch" \
      org.opencontainers.image.url="https://github.com/nullfieldloop/pingwatch" \
      org.opencontainers.image.licenses="Elastic-2.0"
# Upgrade base packages so fixes reach the image before the alpine tag is rebuilt.
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates iputils-ping libcap tzdata \
    && addgroup -g 1000 -S appuser \
    && adduser -u 1000 -S -G appuser -h /data appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /data
COPY --from=go-builder /out/pingwatch /usr/local/bin/pingwatch
RUN setcap cap_net_raw+ep /usr/local/bin/pingwatch || true
ENV LISTEN_ADDR=:8080 \
    DATA_DIR=/data
USER appuser
WORKDIR /data
EXPOSE 8080 8443
# Probes whichever listener is enabled (HTTP, or HTTPS when LISTEN_ADDR=off).
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/pingwatch", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/pingwatch"]
