FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
ENV CGO_ENABLED=1 CGO_CFLAGS="-O2 -fstack-protector-strong" GOTOOLCHAIN=local GOPROXY=off \
    GOFLAGS="-mod=vendor -trimpath -buildmode=pie"
# Keep the expensive SQLite compilation in a reusable BuildKit layer.
COPY go.mod go.sum build.tags ./
COPY vendor/ vendor/
RUN go build -tags "$(cat build.tags)" github.com/mattn/go-sqlite3 net/http
COPY cmd/ cmd/
COPY internal/ internal/
# A static binary that still loads at a random address.
RUN go build -tags "$(cat build.tags)" \
      -ldflags "-s -w -linkmode external -extldflags -static-pie" -o /out/monitor ./cmd/monitor \
 && mkdir /out/data

# CA certificates, a non-root user (65532) and nothing else: no shell, no package manager.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/monitor /monitor
COPY --from=build --chown=65532:65532 --chmod=700 /out/data /data
USER 65532:65532
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=1s CMD ["/monitor", "healthcheck"]
ENTRYPOINT ["/monitor"]
CMD ["serve"]
