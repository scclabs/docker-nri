ARG GO_IMAGE=golang:1.26
ARG DOCKER_VERSION=27.5.1
ARG RUNC_VERSION=1.6.0

# Stage 1: Build static docker CLI with /run/devbox-docker/cli-plugins and /run/docker-nri/cli-plugins in default search dirs,
# and fetch SHA256-verified static runc for inner container execution.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS cli-builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG DOCKER_VERSION
ARG RUNC_VERSION

WORKDIR /go/src/github.com/docker/cli
RUN curl -fsSL "https://github.com/docker/cli/archive/refs/tags/v${DOCKER_VERSION}.tar.gz" \
	| tar -xz --strip-components=1 \
	&& sed -i 's|"/usr/local/lib/docker/cli-plugins",|"/run/devbox-docker/cli-plugins", "/run/docker-nri/cli-plugins", "/usr/local/lib/docker/cli-plugins",|' \
		cli-plugins/manager/manager_unix.go \
	&& sed -i 's/return n == "" || n.IsHost() || validContainer(string(n))/return n == "" || n == "private" || n == "isolated" || n.IsHost() || validContainer(string(n))/' \
		vendor/github.com/docker/docker/api/types/container/hostconfig.go \
	&& GO111MODULE=off CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} VERSION=${DOCKER_VERSION} \
		./scripts/build/binary \
	&& cp -L build/docker /docker-cli \
	&& curl -fsSL -o /runc-real "https://github.com/opencontainers/runc/releases/download/v${RUNC_VERSION}/runc.${TARGETARCH}" \
	&& curl -fsSL -o /tmp/runc.sha256sum "https://github.com/opencontainers/runc/releases/download/v${RUNC_VERSION}/runc.sha256sum" \
	&& expected="$(awk -v f="runc.${TARGETARCH}" '$2 == f || $2 == "*"f {print $1}' /tmp/runc.sha256sum)" \
	&& test -n "${expected}" \
	&& echo "${expected}  /runc-real" | sha256sum -c - \
	&& chmod 0755 /runc-real

# Stage 2: Extract upstream static dockerd, docker-init, docker-proxy, ctr, runc-real, buildx, and compose into /bundle.
FROM --platform=linux/${TARGETARCH:-amd64} docker:${DOCKER_VERSION}-dind AS engine-bins
COPY --from=cli-builder /docker-cli /tmp/docker-cli
COPY --from=cli-builder /runc-real /tmp/runc-real
RUN mkdir -p /out/bundle/bin /out/bundle/client/bin /out/bundle/client/cli-plugins \
	&& cp /usr/local/bin/dockerd /usr/local/bin/docker-init /usr/local/bin/docker-proxy /usr/local/bin/ctr /tmp/runc-real /out/bundle/bin/ \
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
