IMG ?= ghcr.io/scclabs/docker-nri:latest
GOARCH ?= amd64
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: test e2e e2e-k8s vet build docker-build docker-push helm-lint

test:
	go test -race ./...

e2e:
	go test -v -race ./e2e/...

e2e-k8s:
	go test -v -tags=e2e_k8s -timeout=15m ./e2e/... -run TestK8SE2E

vet:
	go vet ./...
	GOOS=linux GOARCH=$(GOARCH) go vet ./...

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) \
		go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/docker-nri ./cmd/docker-nri

docker-build:
	docker build --platform linux/$(GOARCH) --build-arg TARGETARCH=$(GOARCH) --build-arg VERSION=$(VERSION) -t $(IMG) .

docker-push:
	docker push $(IMG)

helm-lint:
	helm lint charts/docker-nri
	helm template docker-nri charts/docker-nri >/dev/null
	helm template docker-nri charts/docker-nri --set metrics.enabled=false >/dev/null
	helm template docker-nri charts/docker-nri \
		--set metrics.networkPolicy.enabled=true \
		--set 'metrics.networkPolicy.allowedNamespaces={monitoring}' >/dev/null
	helm template docker-nri charts/docker-nri \
		--set metrics.enabled=false --set metrics.networkPolicy.enabled=true >/dev/null
	helm lint charts/docker-nri \
		--set metrics.serviceMonitor.enabled=true \
		--set audit.enabled=true \
		--set-string 'registryCerts.my-harbor\.local:5000.ca\.crt=-----BEGIN CERTIFICATE-----'
	helm template docker-nri charts/docker-nri \
		--set metrics.serviceMonitor.enabled=true \
		--set audit.enabled=true \
		--set-string 'registryCerts.my-harbor\.local:5000.ca\.crt=-----BEGIN CERTIFICATE-----' >/dev/null
	helm lint charts/docker-nri \
		--set-string 'daemon.registryMirrors.docker\.io=cr.example.com/proxy/docker.io' \
		--set-string 'daemon.registryMirrors.nvcr\.io=cr.example.com/proxy/nvcr.io' \
		--set daemon.registryMirrorFallback=false \
		--set daemon.registryMirrorAuthSecret=harbor-mirror-pull
	helm template docker-nri charts/docker-nri \
		--set-string 'daemon.registryMirrors.docker\.io=cr.example.com/proxy/docker.io' \
		--set-string 'daemon.registryMirrors.nvcr\.io=cr.example.com/proxy/nvcr.io' \
		--set daemon.registryMirrorFallback=false \
		--set daemon.registryMirrorAuthSecret=harbor-mirror-pull >/dev/null
	helm template docker-nri charts/docker-nri \
		--set 'daemon.registryMirrors={https://mirror.example.com}' >/dev/null
	helm lint charts/docker-nri \
		--set admissionPolicy.enabled=true \
		--set 'admissionPolicy.exemptServiceAccounts={system:serviceaccount:devbox-system:devbox-controller}'
	helm template docker-nri charts/docker-nri \
		--set admissionPolicy.enabled=true \
		--set 'admissionPolicy.exemptServiceAccounts={system:serviceaccount:devbox-system:devbox-controller}' >/dev/null
