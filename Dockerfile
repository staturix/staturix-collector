# Stage 1: Static Go Build (Multi-Arch: amd64 & arm64)
FROM golang:1.22-alpine AS builder
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/staturix-collector ./cmd/staturix-collector

# Stage 2: Hardened Distroless Runtime (Non-Root, Zero Shell, Zero Inbound Ports)
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/staturix-collector /usr/local/bin/staturix-collector
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/staturix-collector"]
