# docker build -t att-verifier .
# Builds for amd64 and arm64. The build stage runs on the build machine
# and cross-compiles, so --platform needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
# Set by the builder to the platform of the image.
ARG TARGETOS TARGETARCH
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /verifier . && mkdir /data

FROM scratch
COPY --from=go /verifier /verifier
COPY --from=go --chown=65532:65532 /data /data
USER 65532:65532
VOLUME /data
EXPOSE 8080
# Keeps memory usage small. Measured: 11 MB idle, 20 MB after 2000 checks.
ENV GOMEMLIMIT=32MiB
HEALTHCHECK --interval=60s --timeout=5s CMD ["/verifier", "healthcheck"]
ENTRYPOINT ["/verifier"]
