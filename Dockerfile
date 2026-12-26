FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS client

WORKDIR /app/client

COPY client/package*.json ./

RUN npm ci && \
    npm cache clean --force

COPY client/ ./

RUN npm run build

# Pinned to the exact patch `go.mod` requires. With a floating `1.27-alpine`
# tag, an image lagging that patch makes `go build` download a second toolchain
# mid-build; a pinned tag keeps the builder hermetic. Renovate bumps this.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS server

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ cmd/
COPY internal/ internal/

ARG BUILD_VERSION=dev
RUN CGO_ENABLED=0 go build -ldflags="-s -w -X main.version=${BUILD_VERSION}" -o /server ./cmd/server

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# `apk upgrade` runs first because the alpine:3.25 tag is rebuilt on Alpine's
# schedule, not on the security advisories' — it lagged the openssl 3.5.8-r0
# patch for CVE-2026-14456 by days, which failed the Trivy image scan on every
# open PR at once. Upgrading against the live branch repo picks up such patches
# the day they land instead of waiting for a base-image respin.
#
# DL3018 (pin apk package versions) is ignored deliberately: Alpine keeps only
# the newest version of each package per branch, so `ca-certificates=X.Y-r0`
# breaks the build the moment Alpine ships a patch — a pin that makes builds
# fail unpredictably rather than reproducibly. The base image above is pinned
# by tag AND digest and Renovate-bumped, which is where reproducibility
# actually lives: a re-pushed tag cannot change what this builds on.
# hadolint ignore=DL3018
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 1000 appuser

WORKDIR /app

COPY --from=server /server ./server
COPY --from=client /app/client/dist ./client/dist
COPY public ./public

ARG BUILD_VERSION=dev
ENV BUILD_VERSION=$BUILD_VERSION \
    PORT=3000 \
    TZ=UTC

USER appuser

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s \
    CMD wget -q --spider http://localhost:3000/api/health || exit 1

CMD ["./server"]
