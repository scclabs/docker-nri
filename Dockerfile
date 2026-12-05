ARG GO_IMAGE=golang:1.26
ARG DOCKER_VERSION=27.5.1

# Stage 1: Build static docker CLI with /run/devbox-docker/cli-plugins as primary plugin path.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS cli-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG DOCKER_VERSION

WORKDIR /go/src/github.com/docker/cli
RUN curl -fsSL "https://github.com/docker/cli/archive/refs/tags/v${DOCKER_VERSION}.tar.gz" \
	| tar -xz --strip-components=1 \
	&& sed -i 's|"/usr/local/lib/docker/cli-plugins",|"/run/devbox-docker/cli-plugins", "/usr/local/lib/docker/cli-plugins",|' \
		cli-plugins/manager/manager_unix.go \
	&& GO111MODULE=off CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} VERSION=${DOCKER_VERSION} \
		./scripts/build/binary \
	&& cp -L build/docker /docker-cli

# Stage 2: Extract upstream static dockerd, docker-init, docker-proxy, ctr, buildx, and compose.
FROM --platform=linux/${TARGETARCH:-amd64} docker:${DOCKER_VERSION}-dind AS engine-bins

# Stage 3: Build static docker-broker multicall binary (daemon + devbox-runc + --spawn-daemon) and assemble /bundle.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev

WORKDIR /workspace
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
	go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/docker-broker ./cmd/docker-broker

RUN mkdir -p /out/bundle/bin /out/bundle/client/bin /out/bundle/client/cli-plugins
COPY --from=engine-bins /usr/local/bin/dockerd /out/bundle/bin/dockerd
COPY --from=engine-bins /usr/local/bin/docker-init /out/bundle/bin/docker-init
COPY --from=engine-bins /usr/local/bin/docker-proxy /out/bundle/bin/docker-proxy
COPY --from=engine-bins /usr/local/bin/ctr /out/bundle/bin/ctr
COPY --from=cli-builder /docker-cli /out/bundle/client/bin/docker
COPY --from=engine-bins /usr/local/libexec/docker/cli-plugins/docker-buildx /out/bundle/client/cli-plugins/docker-buildx
COPY --from=engine-bins /usr/local/libexec/docker/cli-plugins/docker-compose /out/bundle/client/cli-plugins/docker-compose
RUN chmod 0755 /out/docker-broker /out/bundle/bin/* /out/bundle/client/bin/* /out/bundle/client/cli-plugins/*

# Stage 4: Minimal static distroless runtime image.
FROM gcr.io/distroless/static:nonroot
LABEL org.opencontainers.image.source="https://github.com/scclabs/docker-broker"
USER 0:0
COPY --from=builder /out/docker-broker /docker-broker
COPY --from=builder /out/bundle /bundle
ENTRYPOINT ["/docker-broker"]
