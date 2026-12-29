# syntax=docker/dockerfile:1

# Trustcore Open in a container: the broker service, the verifier, the
# witness, and a scripted session to try them with. See docs/container.md.
#
#   docker build -t trustcore-open .
#   docker run --rm trustcore-open            play a whole session and check it
#
# The commands are static binaries. They are built in the first stage, for
# the platform the image is for, and copied into a small base.

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" \
        -o /out/trustcore-broker ./cmd/trustcore-broker \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" \
        -o /out/trustcore-verify ./cmd/trustcore-verify \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" \
        -o /out/trustcore-witness ./cmd/trustcore-witness

FROM alpine:3.23

# An account of its own, with a fixed number so that files in a mounted
# directory can be given to it from outside.
RUN addgroup -S -g 10001 trustcore \
 && adduser -S -D -H -u 10001 -G trustcore -h /var/lib/trustcore trustcore \
 && install -d -o trustcore -g trustcore -m 0711 /var/lib/trustcore

COPY --from=build /out/trustcore-broker /out/trustcore-verify /out/trustcore-witness /usr/local/bin/
COPY examples/service/try.sh /usr/local/share/trustcore/try.sh
COPY deploy/container/entrypoint.sh /usr/local/bin/trustcore-entrypoint
COPY LICENSE NOTICE /usr/local/share/trustcore/

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="Trustcore Open" \
      org.opencontainers.image.description="Decides what an AI agent may do on a machine, asks a person before anything leaves, and signs every decision into a log anyone can verify offline." \
      org.opencontainers.image.source="https://github.com/bazylhorsey/trustcore-open" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"

ENV TRUSTCORE_DIR=/var/lib/trustcore
USER trustcore
WORKDIR /var/lib/trustcore
VOLUME /var/lib/trustcore

ENTRYPOINT ["/usr/local/bin/trustcore-entrypoint"]
CMD ["try"]
