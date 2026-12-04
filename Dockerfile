# One image, one container: /auto (the hub), /auto-agent (the agent, for the
# Unraid box itself, which the hub runs) and the Docker gate. The hub also hands out agent builds for every
# platform from /dist.
FROM golang:1.24.9-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w" -o /out/auto ./cmd/auto \
 && go build -trimpath -ldflags="-s -w" -o /out/auto-agent ./cmd/auto-agent \
 && mkdir -p /dist \
 && for p in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
      os=${p%/*}; arch=${p#*/}; ext=; [ "$os" = windows ] && ext=.exe; \
      GOOS=$os GOARCH=$arch go build -trimpath -ldflags="-s -w" -o /dist/auto-agent-$os-$arch$ext ./cmd/auto-agent; \
    done

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata smartmontools bash su-exec \
 && adduser -D -H -u 10001 auto && mkdir -p /data /agent && chown auto:auto /data /agent
COPY --from=build /out/ /
COPY --from=build /dist/ /dist/
COPY deploy/entrypoint.sh /entrypoint.sh
ENV AUTO_DATA=/data AUTO_DIST=/dist
EXPOSE 8140
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8140/health || exit 1
# Starts as root only to run the Docker gate; the hub and agent run as auto.
ENTRYPOINT ["/entrypoint.sh"]
CMD ["serve"]
