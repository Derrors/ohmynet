# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:24-alpine AS web-builder
WORKDIR /src/web

RUN corepack enable && corepack prepare pnpm@10.33.0 --activate

COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

COPY web/ ./
RUN pnpm build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS go-builder
WORKDIR /src

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=unknown

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY migrations/ ./migrations/
COPY --from=web-builder /src/web/dist/ ./internal/webui/dist/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath \
    -ldflags "-s -w \
      -X github.com/Derrors/ohmynet/internal/core/version.Version=${VERSION} \
      -X github.com/Derrors/ohmynet/internal/core/version.Commit=${COMMIT} \
      -X github.com/Derrors/ohmynet/internal/core/version.BuildTime=${BUILD_TIME}" \
    -o /out/ohmynet ./cmd/ohmynet

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 1000 -S ohmynet \
    && adduser -u 1000 -S -G ohmynet ohmynet \
    && mkdir -p /app/data \
    && chown -R 1000:1000 /app

WORKDIR /app
COPY --from=go-builder /out/ohmynet /usr/local/bin/ohmynet

USER 1000:1000
EXPOSE 8787
VOLUME ["/app/data"]

ENTRYPOINT ["/usr/local/bin/ohmynet"]
CMD ["serve", "--dir", "/app/data"]
