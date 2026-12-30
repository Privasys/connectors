# Copyright (c) Privasys. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0.
#
# The measured image. Build with ./build.sh, which reads the manifest from its
# one source. The build context is the repository root.

FROM golang:1.26-alpine AS build
WORKDIR /build/check

COPY sdk/go.mod /build/sdk/go.mod
COPY check/go.mod check/go.sum ./
RUN go mod download

COPY sdk /build/sdk
COPY check .

ENV CGO_ENABLED=0 GOOS=linux
RUN go build -mod=readonly -trimpath -ldflags="-s -w" \
      -o /out/check-connector ./cmd/check-connector


FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

RUN apk add --no-cache ca-certificates

COPY --from=build /out/check-connector /usr/local/bin/check-connector

# The platform allocates the port and passes it as $PORT.
ENV PORT=8000
EXPOSE 8000

# The manifest travels with the image. No route is served in the clear.
ARG MANIFEST
LABEL org.privasys.manifest=$MANIFEST
LABEL org.opencontainers.image.source="https://github.com/Privasys/connectors"
LABEL org.opencontainers.image.title="Privasys Connector Check"
LABEL org.opencontainers.image.description="For the test platform: uses the connectors there under its owner's approval, and answers counts and verdicts."
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"

ENTRYPOINT ["/usr/local/bin/check-connector"]
