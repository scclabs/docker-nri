ARG GO_IMAGE=golang:1.26
ARG DOCKER_VERSION=27.5.1
ARG RUNC_VERSION=1.6.0

# Stage 1a: Build static docker CLI with /run/devbox-docker/cli-plugins, /run/docker-nri/cli-plugins, and DOCKER_NRI_CLI_PLUGINS_DIR support.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS cli-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG DOCKER_VERSION

WORKDIR /go/src/github.com/docker/cli
RUN curl -fsSL "https://github.com/docker/cli/archive/refs/tags/v${DOCKER_VERSION}.tar.gz" \
	| tar -xz --strip-components=1 \
	&& sed -i 's|"/usr/local/lib/docker/cli-plugins",|"/run/devbox-docker/cli-plugins", "/run/docker-nri/cli-plugins", "/usr/local/lib/docker/cli-plugins",|' \
		cli-plugins/manager/manager_unix.go \
	&& printf '%s\n' \
		'//go:build !windows' \
		'' \
		'package manager' \
		'' \
		'import "os"' \
		'' \
		'func init() {' \
		'	if dir := os.Getenv("DOCKER_NRI_CLI_PLUGINS_DIR"); dir != "" {' \
		'		defaultSystemPluginDirs = append([]string{dir}, defaultSystemPluginDirs...)' \
		'	}' \
		'}' \
		> cli-plugins/manager/nri_plugin_dir_unix.go \
	&& GO111MODULE=off CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} VERSION=${DOCKER_VERSION} \
		./scripts/build/binary \
	&& cp -L build/docker /docker-cli

# Stage 1b: Build static runc (patched for nested child PIDNS under devbox_pid_ns)
# and static musl docker-nri-reaper for the target Linux architecture.
FROM --platform=linux/${TARGETARCH:-amd64} ${GO_IMAGE} AS runc-builder
ARG RUNC_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends \
		libseccomp-dev pkg-config musl-tools git \
	&& rm -rf /var/lib/apt/lists/*
COPY patches/runc-nested-pidns.patch /tmp/runc-nested-pidns.patch
COPY cmd/docker-nri-reaper/reaper.c /tmp/reaper.c
RUN musl-gcc -static -Os -s -fno-ident -fno-asynchronous-unwind-tables \
		/tmp/reaper.c -o /docker-nri-reaper \
	&& mkdir -p /src/runc \
	&& curl -fsSL "https://github.com/opencontainers/runc/archive/refs/tags/v${RUNC_VERSION}.tar.gz" \
		| tar -xz --strip-components=1 -C /src/runc \
	&& cd /src/runc \
	&& git apply /tmp/runc-nested-pidns.patch \
	&& make BUILDTAGS="seccomp" static \
	&& cp /src/runc/runc /runc-real \
	&& chmod 0755 /runc-real /docker-nri-reaper

# Stage 2: Extract upstream static dockerd, docker-init, docker-proxy, ctr, runc-real, docker-nri-reaper, buildx, and compose into /bundle.
FROM --platform=linux/${TARGETARCH:-amd64} docker:${DOCKER_VERSION}-dind AS engine-bins
COPY --from=cli-builder /docker-cli /tmp/docker-cli
COPY --from=runc-builder /runc-real /tmp/runc-real
COPY --from=runc-builder /docker-nri-reaper /tmp/docker-nri-reaper
RUN mkdir -p /out/bundle/bin /out/bundle/client/bin /out/bundle/client/cli-plugins \
	&& cp /usr/local/bin/dockerd /usr/local/bin/docker-init /usr/local/bin/docker-proxy /usr/local/bin/ctr /tmp/runc-real /tmp/docker-nri-reaper /out/bundle/bin/ \
	&& cp /tmp/docker-cli /out/bundle/client/bin/docker \
	&& cp /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-compose /out/bundle/client/cli-plugins/ \
	&& chmod 0755 /out/bundle/bin/* /out/bundle/client/bin/* /out/bundle/client/cli-plugins/*

# Stage 3: Build static docker-nri multicall binary (daemon + docker-nri-runc + --spawn-daemon).
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=dev

WORKDIR /workspace
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
	go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/docker-nri ./cmd/docker-nri \
	&& chmod 0755 /out/docker-nri

# Stage 4: Minimal static distroless runtime image.
FROM gcr.io/distroless/static:nonroot
LABEL org.opencontainers.image.source="https://github.com/scclabs/docker-nri"
USER 0:0
WORKDIR /
COPY --from=engine-bins /out/bundle /bundle
COPY --from=builder /out/docker-nri /docker-nri
ENTRYPOINT ["/docker-nri"]
