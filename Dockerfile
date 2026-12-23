# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:24-alpine AS web-builder
WORKDIR /src/web

RUN corepack enable && corepack prepare pnpm@10.33.0 --activate

COPY web/package.json web/pnpm-lock.yaml ./
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm install --frozen-lockfile --store-dir /pnpm/store

COPY web/ ./
RUN pnpm build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS go-builder
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/
COPY --from=web-builder /src/web/dist/ ./internal/webui/dist/

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown
ARG UPDATE_PUBLISHER=Derrors/ohmynet

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOARCH)}" go build \
    -trimpath \
    -buildvcs=false \
    -ldflags "-s -w \
      -X github.com/Derrors/ohmynet/internal/core/version.Version=${VERSION} \
      -X github.com/Derrors/ohmynet/internal/core/version.Commit=${COMMIT} \
      -X github.com/Derrors/ohmynet/internal/core/version.BuildTime=${BUILD_TIME} \
      -X github.com/Derrors/ohmynet/internal/core/version.UpdatePublisher=${UPDATE_PUBLISHER}" \
    -o /out/ohmynet ./cmd/ohmynet

FROM alpine:3.24

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 1000 -S ohmynet \
    && adduser -u 1000 -S -G ohmynet ohmynet \
    && mkdir -p /app/data \
    && chown -R 1000:1000 /app

COPY --from=go-builder /out/ohmynet /usr/local/bin/ohmynet
COPY LICENSE NOTICE /usr/local/share/ohmynet/

RUN apk add --no-cache libcap-setcap \
    && chmod 0644 /usr/local/share/ohmynet/LICENSE /usr/local/share/ohmynet/NOTICE \
    && chmod 0755 /usr/local/bin/ohmynet \
    && setcap cap_net_bind_service=+ep /usr/local/bin/ohmynet \
    && apk del --no-network libcap-setcap \
    && test -z "$(find / -xdev -perm /6000 -type f)"

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown

LABEL org.opencontainers.image.title="ohmynet" \
      org.opencontainers.image.description="Home network unified control plane for NAS / Linux" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}" \
      org.opencontainers.image.created="${BUILD_TIME}" \
      org.opencontainers.image.source="https://github.com/Derrors/ohmynet" \
      org.opencontainers.image.licenses="MIT"

ENV OHMYNET_IN_CONTAINER=1

WORKDIR /app
USER 1000:1000
EXPOSE 8787
VOLUME ["/app/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/ohmynet", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/ohmynet"]
CMD ["serve", "--http", "127.0.0.1:8787", "--dir", "/app/data"]
