FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/doks-firewall-guard ./cmd/guard

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /out/doks-firewall-guard /usr/local/bin/doks-firewall-guard

USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/doks-firewall-guard"]
