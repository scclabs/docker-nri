/*
Copyright 2026 scclabs.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package nri

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// mapHostRoundTripper routes virtual registry hostnames (e.g. nvcr.io, cr.mirror.local)
// to local httptest.Server instances so full OCI v2 mirror/auth/redirect flows can be
// verified offline without modifying system DNS.
type mapHostRoundTripper struct {
	targets map[string]*httptest.Server
}

func (m *mapHostRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	host := strings.ToLower(req.URL.Host)
	srv, ok := m.targets[host]
	if !ok {
		srv, ok = m.targets[hostWithoutDefaultPort(host, "443")]
	}
	if !ok {
		return nil, fmt.Errorf("unexpected outbound host %q", req.URL.Host)
	}
	targetURL, _ := url.Parse(srv.URL)
	clone := req.Clone(req.Context())
	clone.URL.Scheme = targetURL.Scheme
	clone.URL.Host = targetURL.Host
	clone.Host = req.URL.Host
	return srv.Client().Transport.RoundTrip(clone)
}

func newProxyHTTPClient(t *testing.T, proxyURL *url.URL, caCertPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCertPEM) {
		t.Fatal("failed to append ephemeral mirror CA cert")
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

func TestMirrorProxyRejectsUnauthorizedClient(t *testing.T) {
	t.Parallel()

	mirrors := map[string]MirrorTarget{
		"nvcr.io": {Scheme: "https", Host: "cr.mirror.local:7443", PathPrefix: "proxy/nvcr.io"},
	}
	caCert, caKey, err := GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := NewMirrorProxy(MirrorProxyConfig{
		CACertPEM:  caCert,
		CAKeyPEM:   caKey,
		ProxyToken: "secret-token-123",
		Mirrors:    mirrors,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(mp)
	defer proxySrv.Close()

	// Missing Proxy-Authorization must return 407.
	req, _ := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	resp, err := http.DefaultClient.Do(&http.Request{
		Method: http.MethodGet,
		URL:    mustParseURL(t, proxySrv.URL),
		Header: req.Header,
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("missing auth status = %d, want 407", resp.StatusCode)
	}

	// Wrong token must also return 407.
	badReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL, nil)
	badReq.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("docker-nri:wrong")))
	resp2, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("wrong auth status = %d, want 407", resp2.StatusCode)
	}
}

func TestMirrorProxyAnonymousPullHarborBearerAndBlobRedirect(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	var harborHits atomic.Int32
	var s3GotAuth atomic.Bool

	// Simulate external object storage (S3/MinIO) receiving redirected blob pull.
	s3Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			s3GotAuth.Store(true)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, "LAYER-BLOB-DATA")
	}))
	defer s3Srv.Close()

	// Simulate Harbor Proxy Cache with OCI v2 Bearer auth and cross-host 307 blob redirect.
	harborSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		harborHits.Add(1)
		switch r.URL.Path {
		case "/service/token":
			if got := r.URL.Query().Get("scope"); got != "repository:proxy/nvcr.io/nvidia/pytorch:pull" {
				t.Errorf("unexpected harbor token scope %q", got)
			}
			writeTokenJSON(w, "harbor-jwt-1", 120)
		case "/v2/proxy/nvcr.io/nvidia/pytorch/manifests/25.08-py3":
			if r.Header.Get("Authorization") != "Bearer harbor-jwt-1" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://cr.mirror.local:7443/service/token",service="harbor-registry",scope="repository:proxy/nvcr.io/nvidia/pytorch:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if !strings.Contains(strings.Join(r.Header.Values("Accept"), ","), "application/vnd.oci.image.manifest.v1+json") {
				t.Errorf("Accept header not forwarded to harbor: %v", r.Header.Values("Accept"))
			}
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			w.Header().Set("Docker-Content-Digest", "sha256:1111")
			_, _ = io.WriteString(w, `{"schemaVersion":2}`)
		case "/v2/proxy/nvcr.io/nvidia/pytorch/blobs/sha256:2222":
			if r.Header.Get("Authorization") != "Bearer harbor-jwt-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "https://s3.storage.local/blob/2222?sig=ok", http.StatusTemporaryRedirect)
		default:
			http.NotFound(w, r)
		}
	}))
	defer harborSrv.Close()

	// Real upstream must NEVER be contacted during an anonymous mirrored pull (air-gapped guarantee).
	upstreamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer upstreamSrv.Close()

	rt := &mapHostRoundTripper{targets: map[string]*httptest.Server{
		"cr.mirror.local:7443": harborSrv,
		"s3.storage.local":     s3Srv,
		"nvcr.io":              upstreamSrv,
	}}

	mirrors := map[string]MirrorTarget{
		"nvcr.io": {Scheme: "https", Host: "cr.mirror.local:7443", PathPrefix: "proxy/nvcr.io"},
	}
	caCert, caKey, err := GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := NewMirrorProxy(MirrorProxyConfig{
		CACertPEM:             caCert,
		CAKeyPEM:              caKey,
		ProxyToken:            "tok-anon",
		Mirrors:               mirrors,
		Fallback:              false,
		TestUpstreamTransport: rt,
		TestMirrorTransport:   rt,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(mp)
	defer proxySrv.Close()

	pURL := mustParseURL(t, proxySrv.URL)
	pURL.User = url.UserPassword(mirrorProxyUsername, "tok-anon")
	cli := newProxyHTTPClient(t, pURL, caCert)

	// 1. Ping /v2/ -> local challenge.
	pingResp, err := cli.Get("https://nvcr.io/v2/")
	if err != nil {
		t.Fatalf("GET /v2/ error = %v", err)
	}
	_ = pingResp.Body.Close()
	if pingResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /v2/ status = %d, want 401", pingResp.StatusCode)
	}
	realm, service, _, ok := parseBearerChallenge(pingResp.Header.Get("WWW-Authenticate"))
	if !ok || !strings.HasPrefix(realm, proxySrv.URL+"/_docker_nri_mirror/") || !strings.HasSuffix(realm, "/nvcr.io/token") || service != mirrorTokenServiceName {
		t.Fatalf("unexpected local challenge: %q", pingResp.Header.Get("WWW-Authenticate"))
	}

	// Forged capability secret on the loopback token endpoint must return 407.
	forgedResp, err := http.Get(proxySrv.URL + "/_docker_nri_mirror/0000000000000000000000000000000000000000000000000000000000000000/nvcr.io/token?service=docker-nri-mirror&scope=repository:nvidia/pytorch:pull")
	if err != nil {
		t.Fatalf("forged token probe error = %v", err)
	}
	_ = forgedResp.Body.Close()
	if forgedResp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("forged capability token status = %d, want 407", forgedResp.StatusCode)
	}

	// 2. Anonymous token request directly over loopback WITHOUT HTTP_PROXY (mirrors
	// embedded BuildKit authorizer behavior) -> local mirror token without touching upstream.
	tokResp, err := http.Get(realm + "?service=" + service + "&scope=repository:nvidia/pytorch:pull")
	if err != nil {
		t.Fatalf("GET token error = %v", err)
	}
	tokBody, _ := io.ReadAll(tokResp.Body)
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token status = %d body=%s", tokResp.StatusCode, tokBody)
	}
	var tokDoc struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokBody, &tokDoc); err != nil || !strings.HasPrefix(tokDoc.Token, "m.") {
		t.Fatalf("unexpected mirror token payload: %s", tokBody)
	}

	// 3. Manifest pull hits Harbor Proxy Cache and preserves digest header.
	mReq, _ := http.NewRequest(http.MethodGet, "https://nvcr.io/v2/nvidia/pytorch/manifests/25.08-py3", nil)
	mReq.Header.Add("Accept", "application/vnd.oci.image.manifest.v1+json")
	mReq.Header.Set("Authorization", "Bearer "+tokDoc.Token)
	mResp, err := cli.Do(mReq)
	if err != nil {
		t.Fatalf("GET manifest error = %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || string(mBody) != `{"schemaVersion":2}` || mResp.Header.Get("Docker-Content-Digest") != "sha256:1111" {
		t.Fatalf("unexpected manifest response: status=%d digest=%q body=%s", mResp.StatusCode, mResp.Header.Get("Docker-Content-Digest"), mBody)
	}

	// 4. Blob pull follows cross-host redirect to S3 with Authorization stripped.
	bReq, _ := http.NewRequest(http.MethodGet, "https://nvcr.io/v2/nvidia/pytorch/blobs/sha256:2222", nil)
	bReq.Header.Set("Authorization", "Bearer "+tokDoc.Token)
	bResp, err := cli.Do(bReq)
	if err != nil {
		t.Fatalf("GET blob error = %v", err)
	}
	bBody, _ := io.ReadAll(bResp.Body)
	_ = bResp.Body.Close()
	if bResp.StatusCode != http.StatusOK || string(bBody) != "LAYER-BLOB-DATA" {
		t.Fatalf("unexpected blob response: status=%d body=%q", bResp.StatusCode, bBody)
	}
	if s3GotAuth.Load() {
		t.Fatal("Authorization header leaked across host redirect to S3")
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("expected 0 upstream hits on mirrored anonymous pull, got %d", upstreamHits.Load())
	}
	if harborHits.Load() < 3 {
		t.Fatalf("expected Harbor to serve token, manifest, and blob, got %d hits", harborHits.Load())
	}
}

func TestMirrorProxyPrivateAuthAndPushBypassMirror(t *testing.T) {
	t.Parallel()

	var harborHits atomic.Int32
	var upstreamPushed atomic.Bool

	harborSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		harborHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer harborSrv.Close()

	upstreamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token",service="ghcr.io"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/token":
			u, p, ok := r.BasicAuth()
			if !ok || u != "alice" || p != "ghp_secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			writeTokenJSON(w, "real-ghcr-jwt", 300)
		case "/v2/private-org/app/manifests/v1":
			if r.Header.Get("Authorization") != "Bearer real-ghcr-jwt" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Method == http.MethodPut {
				upstreamPushed.Store(true)
				w.WriteHeader(http.StatusCreated)
				return
			}
			w.Header().Set("Docker-Content-Digest", "sha256:priv")
			_, _ = io.WriteString(w, `{"private":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	rt := &mapHostRoundTripper{targets: map[string]*httptest.Server{
		"cr.mirror.local:7443": harborSrv,
		"ghcr.io":              upstreamSrv,
	}}

	mirrors := map[string]MirrorTarget{
		"ghcr.io": {Scheme: "https", Host: "cr.mirror.local:7443", PathPrefix: "proxy/ghcr.io"},
	}
	caCert, caKey, err := GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := NewMirrorProxy(MirrorProxyConfig{
		CACertPEM:             caCert,
		CAKeyPEM:              caKey,
		ProxyToken:            "tok-priv",
		Mirrors:               mirrors,
		Fallback:              false,
		TestUpstreamTransport: rt,
		TestMirrorTransport:   rt,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(mp)
	defer proxySrv.Close()

	pURL := mustParseURL(t, proxySrv.URL)
	pURL.User = url.UserPassword(mirrorProxyUsername, "tok-priv")
	cli := newProxyHTTPClient(t, pURL, caCert)

	// Unauthenticated manifest request (containerd-snapshotter style skipping /v2/)
	// must challenge locally without leaking the private repo name to Harbor.
	unauthResp, err := cli.Get("https://ghcr.io/v2/private-org/app/manifests/v1")
	if err != nil {
		t.Fatalf("unauth GET error = %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized || harborHits.Load() != 0 {
		t.Fatalf("expected local 401 with 0 harbor hits, got status=%d harborHits=%d", unauthResp.StatusCode, harborHits.Load())
	}

	// Authenticated token exchange with docker-login credentials -> opaque u.* handle.
	tokReq, _ := http.NewRequest(http.MethodGet, "https://ghcr.io/_docker_nri_mirror/token?service=docker-nri-mirror&scope=repository:private-org/app:pull,push", nil)
	tokReq.SetBasicAuth("alice", "ghp_secret")
	tokResp, err := cli.Do(tokReq)
	if err != nil {
		t.Fatalf("auth token error = %v", err)
	}
	tokBody, _ := io.ReadAll(tokResp.Body)
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("auth token status = %d body=%s", tokResp.StatusCode, tokBody)
	}
	var tokDoc struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokBody, &tokDoc); err != nil || !strings.HasPrefix(tokDoc.Token, "u.") {
		t.Fatalf("expected u.* upstream token handle, got %s", tokBody)
	}

	// Private pull goes directly to upstream ghcr.io.
	pullReq, _ := http.NewRequest(http.MethodGet, "https://ghcr.io/v2/private-org/app/manifests/v1", nil)
	pullReq.Header.Set("Authorization", "Bearer "+tokDoc.Token)
	pullResp, err := cli.Do(pullReq)
	if err != nil {
		t.Fatalf("private pull error = %v", err)
	}
	pullBody, _ := io.ReadAll(pullResp.Body)
	_ = pullResp.Body.Close()
	if pullResp.StatusCode != http.StatusOK || string(pullBody) != `{"private":true}` {
		t.Fatalf("unexpected private pull response: status=%d body=%s", pullResp.StatusCode, pullBody)
	}

	// Push (PUT) also goes directly to upstream ghcr.io.
	pushReq, _ := http.NewRequest(http.MethodPut, "https://ghcr.io/v2/private-org/app/manifests/v1", strings.NewReader(`{}`))
	pushReq.Header.Set("Authorization", "Bearer "+tokDoc.Token)
	pushResp, err := cli.Do(pushReq)
	if err != nil {
		t.Fatalf("push error = %v", err)
	}
	_ = pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusCreated || !upstreamPushed.Load() {
		t.Fatalf("expected 201 push to upstream, got status=%d pushed=%t", pushResp.StatusCode, upstreamPushed.Load())
	}
	if harborHits.Load() != 0 {
		t.Fatalf("Harbor mirror must never be contacted for private auth pulls or pushes, got %d hits", harborHits.Load())
	}
}

func TestMirrorProxyFallbackAndRegistryPolicyAndBlindConnect(t *testing.T) {
	t.Parallel()

	harborSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer harborSrv.Close()

	upstreamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			writeTokenJSON(w, "anon-up-jwt", 60)
		case "/v2/library/alpine/manifests/3.21":
			if r.Header.Get("Authorization") != "Bearer anon-up-jwt" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://registry-1.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"fallback":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstreamSrv.Close()

	// Non-mirrored TLS server used to verify blind CONNECT passthrough (unmodified server cert).
	nonMirroredSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "DIRECT-PASS")
	}))
	defer nonMirroredSrv.Close()

	rt := &mapHostRoundTripper{targets: map[string]*httptest.Server{
		"cr.mirror.local:7443": harborSrv,
		"registry-1.docker.io": upstreamSrv,
	}}

	mirrors := map[string]MirrorTarget{
		"docker.io": {Scheme: "https", Host: "cr.mirror.local:7443", PathPrefix: "proxy/docker.io"},
	}
	caCert, caKey, err := GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := NewMirrorProxy(MirrorProxyConfig{
		CACertPEM:             caCert,
		CAKeyPEM:              caKey,
		ProxyToken:            "tok-fb",
		Mirrors:               mirrors,
		Fallback:              true,
		AllowedRegistries:     []string{"docker.io/library/*"},
		BlockedRegistries:     []string{"docker.io/library/blocked"},
		TestUpstreamTransport: rt,
		TestMirrorTransport:   rt,
		TestDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(mp)
	defer proxySrv.Close()

	pURL := mustParseURL(t, proxySrv.URL)
	pURL.User = url.UserPassword(mirrorProxyUsername, "tok-fb")
	cli := newProxyHTTPClient(t, pURL, caCert)

	// 1. Blocked repo denied in depth at token endpoint.
	deniedResp, err := cli.Get("https://registry-1.docker.io/_docker_nri_mirror/token?scope=repository:library/blocked:pull")
	if err != nil {
		t.Fatalf("blocked token req error = %v", err)
	}
	_ = deniedResp.Body.Close()
	if deniedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked repo status = %d, want 403", deniedResp.StatusCode)
	}

	// 2. Allowed repo falls back to anonymous upstream when Harbor returns 503.
	tokResp, err := cli.Get("https://registry-1.docker.io/_docker_nri_mirror/token?scope=repository:library/alpine:pull")
	if err != nil {
		t.Fatal(err)
	}
	var tokDoc struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokDoc)
	_ = tokResp.Body.Close()

	pullReq, _ := http.NewRequest(http.MethodGet, "https://registry-1.docker.io/v2/library/alpine/manifests/3.21", nil)
	pullReq.Header.Set("Authorization", "Bearer "+tokDoc.Token)
	pullResp, err := cli.Do(pullReq)
	if err != nil {
		t.Fatalf("fallback pull error = %v", err)
	}
	pullBody, _ := io.ReadAll(pullResp.Body)
	_ = pullResp.Body.Close()
	if pullResp.StatusCode != http.StatusOK || string(pullBody) != `{"fallback":true}` {
		t.Fatalf("unexpected fallback response: status=%d body=%s", pullResp.StatusCode, pullBody)
	}

	// 3. Non-mirrored host passes through blind CONNECT with its own TLS cert (NOT ephemeral CA).
	nonMirrorPool := x509.NewCertPool()
	nonMirrorPool.AddCert(nonMirroredSrv.Certificate())
	directCli := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: nonMirrorPool},
		},
	}
	directResp, err := directCli.Get(nonMirroredSrv.URL)
	if err != nil {
		t.Fatalf("blind CONNECT non-mirrored request failed: %v", err)
	}
	directBody, _ := io.ReadAll(directResp.Body)
	_ = directResp.Body.Close()
	if directResp.StatusCode != http.StatusOK || string(directBody) != "DIRECT-PASS" {
		t.Fatalf("unexpected non-mirrored response: status=%d body=%q", directResp.StatusCode, directBody)
	}

	// 4. Signer refuses non-mirrored hosts.
	if _, err := mp.signer.certForHost("evil.example.com"); err == nil {
		t.Fatal("expected signer to reject non-mirrored hostname")
	}

	// 5. overrideDockerdProxyEnv replaces Pod proxy vars, scopes NO_PROXY to loopback,
	// and wires SSL_CERT_FILE for dockerd's private Name-Constrained mirror CA bundle.
	overridden := overrideDockerdProxyEnv(
		[]string{"PATH=/bin", "HTTPS_PROXY=http://old:3128", "NO_PROXY=nvcr.io", "SSL_CERT_FILE=/old.crt"},
		"http://docker-nri:tok@127.0.0.1:41234",
		"/etc/docker/mirror-ca-bundle.crt",
	)
	joinedEnv := strings.Join(overridden, "\n")
	if !strings.Contains(joinedEnv, "HTTPS_PROXY=http://docker-nri:tok@127.0.0.1:41234") ||
		!strings.Contains(joinedEnv, "NO_PROXY=localhost,127.0.0.1,::1") ||
		!strings.Contains(joinedEnv, "SSL_CERT_FILE=/etc/docker/mirror-ca-bundle.crt") ||
		strings.Contains(joinedEnv, "/old.crt") ||
		strings.Contains(joinedEnv, "old:3128") ||
		strings.Contains(joinedEnv, "nvcr.io") {
		t.Fatalf("unexpected overrideDockerdProxyEnv output: %v", overridden)
	}
}

func TestMirrorProxyRetriesEmptyColdBlobFromMirror(t *testing.T) {
	t.Parallel()

	var blobAttempts atomic.Int32
	var chunkedAttempts atomic.Int32
	var emptyDigestAttempts atomic.Int32
	var upstreamFallbackHits atomic.Int32

	harborSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/proxy/registry.k8s.io/pause/blobs/sha256:1111111111111111111111111111111111111111111111111111111111111111":
			if blobAttempts.Add(1) == 1 {
				// Simulate Harbor 2.13 cold proxy-cache glitch: HTTP 200 Content-Length: 0.
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = io.WriteString(w, "RECOVERED-BLOB-BYTES")
		case "/v2/proxy/registry.k8s.io/pause/blobs/sha256:2222222222222222222222222222222222222222222222222222222222222222":
			// Simulate chunked 0-byte EOF on attempt 1, then real streamed body on attempt 2.
			if chunkedAttempts.Add(1) == 1 {
				fl, _ := w.(http.Flusher)
				w.Header().Set("Content-Type", "application/x-gzip")
				w.WriteHeader(http.StatusOK)
				if fl != nil {
					fl.Flush()
				}
				return
			}
			fl, _ := w.(http.Flusher)
			w.Header().Set("Content-Type", "application/x-gzip")
			w.WriteHeader(http.StatusOK)
			if fl != nil {
				fl.Flush()
			}
			_, _ = io.WriteString(w, "CHUNKED-OK")
		case "/v2/proxy/registry.k8s.io/pause/blobs/" + emptySHA256Digest:
			// Legitimate 0-byte blob matching SHA-256("") must NOT be retried.
			emptyDigestAttempts.Add(1)
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
		case "/v2/proxy/registry.k8s.io/pause/blobs/sha256:3333333333333333333333333333333333333333333333333333333333333333":
			// Persistently broken 0-byte blob -> must fall back to upstream.
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer harborSrv.Close()

	upstreamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/pause/blobs/sha256:3333333333333333333333333333333333333333333333333333333333333333" {
			upstreamFallbackHits.Add(1)
			_, _ = io.WriteString(w, "UPSTREAM-RECOVERED")
			return
		}
		http.NotFound(w, r)
	}))
	defer upstreamSrv.Close()

	rt := &mapHostRoundTripper{targets: map[string]*httptest.Server{
		"cr.mirror.local:7443": harborSrv,
		"registry.k8s.io":      upstreamSrv,
	}}
	mirrors := map[string]MirrorTarget{
		"registry.k8s.io": {Scheme: "https", Host: "cr.mirror.local:7443", PathPrefix: "proxy/registry.k8s.io"},
	}
	caCert, caKey, err := GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := NewMirrorProxy(MirrorProxyConfig{
		CACertPEM:             caCert,
		CAKeyPEM:              caKey,
		ProxyToken:            "tok-retry",
		Mirrors:               mirrors,
		Fallback:              true,
		TestUpstreamTransport: rt,
		TestMirrorTransport:   rt,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(mp)
	defer proxySrv.Close()

	pURL := mustParseURL(t, proxySrv.URL)
	pURL.User = url.UserPassword(mirrorProxyUsername, "tok-retry")
	cli := newProxyHTTPClient(t, pURL, caCert)

	tokResp, err := cli.Get("https://registry.k8s.io/_docker_nri_mirror/token?service=docker-nri-mirror&scope=repository:pause:pull")
	if err != nil {
		t.Fatal(err)
	}
	var tok struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tok)
	_ = tokResp.Body.Close()

	doBlobGet := func(digest string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "https://registry.k8s.io/v2/pause/blobs/"+digest, nil)
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		req.Header.Set("Range", "bytes=0-")
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("GET %s failed: %v", digest, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(body)
	}

	if code, body := doBlobGet("sha256:1111111111111111111111111111111111111111111111111111111111111111"); code != http.StatusOK || body != "RECOVERED-BLOB-BYTES" {
		t.Fatalf("expected Content-Length:0 retry recovery, got status=%d body=%q", code, body)
	}
	if blobAttempts.Load() != 2 {
		t.Fatalf("expected 2 mirror attempts for Content-Length:0 glitch, got %d", blobAttempts.Load())
	}

	if code, body := doBlobGet("sha256:2222222222222222222222222222222222222222222222222222222222222222"); code != http.StatusOK || body != "CHUNKED-OK" {
		t.Fatalf("expected chunked 0-byte retry recovery, got status=%d body=%q", code, body)
	}
	if chunkedAttempts.Load() != 2 {
		t.Fatalf("expected 2 mirror attempts for chunked 0-byte glitch, got %d", chunkedAttempts.Load())
	}

	if code, body := doBlobGet(emptySHA256Digest); code != http.StatusOK || body != "" {
		t.Fatalf("expected legitimate empty digest blob to pass through, got status=%d body=%q", code, body)
	}
	if emptyDigestAttempts.Load() != 1 {
		t.Fatalf("expected no retries for legitimate empty SHA-256 digest, got %d", emptyDigestAttempts.Load())
	}

	if code, body := doBlobGet("sha256:3333333333333333333333333333333333333333333333333333333333333333"); code != http.StatusOK || body != "UPSTREAM-RECOVERED" {
		t.Fatalf("expected fallback after persistent empty blob responses, got status=%d body=%q", code, body)
	}
	if upstreamFallbackHits.Load() != 1 {
		t.Fatalf("expected 1 upstream fallback hit, got %d", upstreamFallbackHits.Load())
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}
	return u
}

func TestMirrorProxyPushScopePreservationAndTokenUpgrade(t *testing.T) {
	t.Parallel()

	var tokenIssuedScopes []string
	upstreamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			user, pass, ok := r.BasicAuth()
			if !ok || user != "dev" || pass != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			scope := r.URL.Query().Get("scope")
			tokenIssuedScopes = append(tokenIssuedScopes, scope)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"token":"up-jwt-for-%s","expires_in":300}`, scope)
		case r.Method == http.MethodGet && r.URL.Path == "/v2/":
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://nvcr.io/token",service="nvcr.io"`)
			w.WriteHeader(http.StatusUnauthorized)
		case r.Method == http.MethodPost && r.URL.Path == "/v2/org/app/blobs/uploads/":
			if !strings.Contains(r.Header.Get("Authorization"), "repository:org/app:pull,push") {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://nvcr.io/token",service="nvcr.io",scope="repository:org/app:pull,push"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Location", "https://nvcr.io/v2/org/app/blobs/uploads/uuid-1")
			w.WriteHeader(http.StatusAccepted)
		case r.Method == http.MethodPut && r.URL.Path == "/v2/org/app/manifests/v1":
			if !strings.Contains(r.Header.Get("Authorization"), "repository:org/app:pull,push") {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://nvcr.io/token",service="nvcr.io",scope="repository:org/app:pull,push"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstreamSrv.Close()

	mirrorSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mirrorSrv.Close()

	rt := &mapHostRoundTripper{
		targets: map[string]*httptest.Server{
			"nvcr.io":              upstreamSrv,
			"cr.mirror.local:7443": mirrorSrv,
		},
	}
	mirrors := map[string]MirrorTarget{
		"nvcr.io": {Scheme: "https", Host: "cr.mirror.local:7443", PathPrefix: "proxy/nvcr.io"},
	}
	caCert, caKey, err := GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatal(err)
	}
	mp, err := NewMirrorProxy(MirrorProxyConfig{
		CACertPEM:             caCert,
		CAKeyPEM:              caKey,
		ProxyToken:            "tok-push",
		Mirrors:               mirrors,
		TestUpstreamTransport: rt,
		TestMirrorTransport:   rt,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(mp)
	defer proxySrv.Close()

	pURL := mustParseURL(t, proxySrv.URL)
	pURL.User = url.UserPassword(mirrorProxyUsername, "tok-push")
	cli := newProxyHTTPClient(t, pURL, caCert)

	// 1. Unauthenticated POST /v2/org/app/blobs/uploads/ hits upstream and must preserve
	// upstream's WWW-Authenticate scope="repository:org/app:pull,push" verbatim.
	reqNoAuth, _ := http.NewRequest(http.MethodPost, "https://nvcr.io/v2/org/app/blobs/uploads/", nil)
	respNoAuth, err := cli.Do(reqNoAuth)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated upload status = %d, want 401", respNoAuth.StatusCode)
	}
	realm1, _, scope1, ok1 := parseBearerChallenge(respNoAuth.Header.Get("WWW-Authenticate"))
	if !ok1 || scope1 != "repository:org/app:pull,push" {
		t.Fatalf("WWW-Authenticate = %q, want Bearer challenge with scope=repository:org/app:pull,push", respNoAuth.Header.Get("WWW-Authenticate"))
	}

	// 2. Presenting an anonymous m. mirror token on a cross-repo blob mount POST must challenge
	// with repository:org/app:pull,push + repository:org/base:pull so docker push upgrades to u. token.
	mTok, err := mp.mintMirrorToken("nvcr.io", 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	reqWithMirrorTok, _ := http.NewRequest(http.MethodPost, "https://nvcr.io/v2/org/app/blobs/uploads/?from=org/base&mount=sha256:abcd", nil)
	reqWithMirrorTok.Header.Set("Authorization", "Bearer "+mTok)
	respMirrorTok, err := cli.Do(reqWithMirrorTok)
	if err != nil {
		t.Fatal(err)
	}
	_ = respMirrorTok.Body.Close()
	if respMirrorTok.StatusCode != http.StatusUnauthorized {
		t.Fatalf("m. token on POST upload status = %d, want 401", respMirrorTok.StatusCode)
	}
	_, _, scope2, ok2 := parseBearerChallenge(respMirrorTok.Header.Get("WWW-Authenticate"))
	if !ok2 || scope2 != "repository:org/app:pull,push repository:org/base:pull" {
		t.Fatalf("m. token challenge scope = %q, want %q", scope2, "repository:org/app:pull,push repository:org/base:pull")
	}

	// 3. Presenting an expired/unknown u. token on PUT /v2/org/app/manifests/v1 must also emit pull,push scope
	// (while an expired u. token on GET /v2/org/app/manifests/v1 still emits pull scope).
	reqExpPut, _ := http.NewRequest(http.MethodPut, "https://nvcr.io/v2/org/app/manifests/v1", strings.NewReader("{}"))
	reqExpPut.Header.Set("Authorization", "Bearer u.expiredhandle")
	respExpPut, err := cli.Do(reqExpPut)
	if err != nil {
		t.Fatal(err)
	}
	_ = respExpPut.Body.Close()
	if respExpPut.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired u. token PUT status = %d, want 401", respExpPut.StatusCode)
	}
	_, _, scope3, ok3 := parseBearerChallenge(respExpPut.Header.Get("WWW-Authenticate"))
	if !ok3 || scope3 != "repository:org/app:pull,push" {
		t.Fatalf("expired u. token PUT challenge scope = %q, want repository:org/app:pull,push", scope3)
	}

	reqExpGet, _ := http.NewRequest(http.MethodGet, "https://nvcr.io/v2/org/app/manifests/v1", nil)
	reqExpGet.Header.Set("Authorization", "Bearer u.expiredhandle")
	respExpGet, err := cli.Do(reqExpGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = respExpGet.Body.Close()
	_, _, scopeGet, _ := parseBearerChallenge(respExpGet.Header.Get("WWW-Authenticate"))
	if scopeGet != "repository:org/app:pull" {
		t.Fatalf("expired u. token GET challenge scope = %q, want repository:org/app:pull", scopeGet)
	}

	// 4. Exchange the push challenge with credentials via the local realm and complete POST upload + PUT manifest.
	tokURL, err := url.Parse(realm1)
	if err != nil {
		t.Fatal(err)
	}
	q := tokURL.Query()
	q.Set("service", "docker-nri-mirror")
	q.Set("scope", scope3)
	tokURL.RawQuery = q.Encode()
	tokReq, _ := http.NewRequest(http.MethodGet, tokURL.String(), nil)
	tokReq.SetBasicAuth("dev", "secret")
	// Embedded BuildKit hits loopback HTTP realm directly without HTTPS_PROXY.
	tokResp, err := http.DefaultClient.Do(tokReq)
	if err != nil {
		t.Fatalf("token exchange failed: %v", err)
	}
	var issued struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&issued)
	_ = tokResp.Body.Close()
	if !strings.HasPrefix(issued.Token, "u.") {
		t.Fatalf("expected u. upstream handle token, got %q", issued.Token)
	}

	reqUploadOK, _ := http.NewRequest(http.MethodPost, "https://nvcr.io/v2/org/app/blobs/uploads/", nil)
	reqUploadOK.Header.Set("Authorization", "Bearer "+issued.Token)
	respUploadOK, err := cli.Do(reqUploadOK)
	if err != nil {
		t.Fatal(err)
	}
	_ = respUploadOK.Body.Close()
	if respUploadOK.StatusCode != http.StatusAccepted {
		t.Fatalf("authenticated POST upload status = %d, want 202", respUploadOK.StatusCode)
	}

	reqPutOK, _ := http.NewRequest(http.MethodPut, "https://nvcr.io/v2/org/app/manifests/v1", strings.NewReader(`{"schemaVersion":2}`))
	reqPutOK.Header.Set("Authorization", "Bearer "+issued.Token)
	respPutOK, err := cli.Do(reqPutOK)
	if err != nil {
		t.Fatal(err)
	}
	_ = respPutOK.Body.Close()
	if respPutOK.StatusCode != http.StatusCreated {
		t.Fatalf("authenticated PUT manifest status = %d, want 201", respPutOK.StatusCode)
	}
}

func generateTestCAAndLeaf(t *testing.T, cn string, dnsNames []string, isClient bool, parentCert *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: parentCert == nil,
		IsCA:                  parentCert == nil,
	}
	if parentCert == nil {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		parentCert = tmpl
		parentKey = key
	} else if isClient {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = dnsNames
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return cert, key, certPEM, keyPEM
}

func TestMirrorProxyCustomCertsDirMTLSAndInsecureRegistries(t *testing.T) {
	t.Parallel()

	// 1. Custom CA + mTLS client cert for both mirror (mirror.corp.local:7443) and upstream (reg.corp.local).
	srvCA, srvCAKey, srvCAPEM, _ := generateTestCAAndLeaf(t, "corp-server-ca", nil, false, nil, nil)
	_, _, regLeafPEM, regLeafKeyPEM := generateTestCAAndLeaf(t, "reg.corp.local", []string{"reg.corp.local"}, false, srvCA, srvCAKey)
	_, _, mirLeafPEM, mirLeafKeyPEM := generateTestCAAndLeaf(t, "mirror.corp.local", []string{"mirror.corp.local"}, false, srvCA, srvCAKey)

	cliCA, cliCAKey, _, _ := generateTestCAAndLeaf(t, "corp-client-ca", nil, false, nil, nil)
	_, _, cliCertPEM, cliKeyPEM := generateTestCAAndLeaf(t, "docker-nri-mtls-client", nil, true, cliCA, cliCAKey)
	clientCAPool := x509.NewCertPool()
	clientCAPool.AddCert(cliCA)

	regTLSCert, err := tls.X509KeyPair(regLeafPEM, regLeafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	mirTLSCert, err := tls.X509KeyPair(mirLeafPEM, mirLeafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	regUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/v2/team/app/manifests/v1" {
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	regUpstream.TLS = &tls.Config{
		Certificates: []tls.Certificate{regTLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAPool,
	}
	regUpstream.StartTLS()
	defer regUpstream.Close()

	corpMirror := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/proxy/reg.corp.local/team/app/manifests/latest" {
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = io.WriteString(w, `{"schemaVersion":2,"from":"corp-mirror-mtls"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	corpMirror.TLS = &tls.Config{
		Certificates: []tls.Certificate{mirTLSCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAPool,
	}
	corpMirror.StartTLS()
	defer corpMirror.Close()

	// 2. Untrusted self-signed servers allowed via InsecureRegistries.
	insecureUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/v2/dev/img/manifests/latest" {
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer insecureUpstream.Close()

	insecureMirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/proxy/selfsigned.local/dev/img/manifests/latest" {
			_, _ = io.WriteString(w, `{"schemaVersion":2,"from":"insecure-mirror"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer insecureMirror.Close()

	mirrors := map[string]MirrorTarget{
		"reg.corp.local":   {Scheme: "https", Host: "mirror.corp.local:7443", PathPrefix: "proxy/reg.corp.local"},
		"selfsigned.local": {Scheme: "https", Host: "selfsigned-mirror.local:8443", PathPrefix: "proxy/selfsigned.local"},
		"spoof.corp.local": {Scheme: "https", Host: "spoof-mirror.corp.local:9443", PathPrefix: "proxy/spoof.corp.local"},
	}
	caCert, caKey, err := GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatal(err)
	}

	// 3. Spoofed server presenting a certificate signed by the ephemeral mirror CA itself!
	// Even when CertsDir/<host>/ca.crt contains caCert (written by StageEphemeralMirrorCA),
	// upstream/mirror verification MUST ignore the ephemeral mirror CA and reject the connection.
	tmpSigner, err := newMirrorCertSigner(caCert, caKey, mirrors)
	if err != nil {
		t.Fatal(err)
	}
	spoofLeaf, err := tmpSigner.certForHost("spoof.corp.local")
	if err != nil {
		t.Fatal(err)
	}
	spoofUpstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	spoofUpstream.TLS = &tls.Config{Certificates: []tls.Certificate{*spoofLeaf}}
	spoofUpstream.StartTLS()
	defer spoofUpstream.Close()

	customCertsDir := t.TempDir()
	certsDir := t.TempDir()

	// CustomCertsDir holds real upstream/mirror custom CAs + mTLS client certs, while CertsDir
	// has been populated with the ephemeral mirror CA (simulating StageEphemeralMirrorCA).
	for _, hostDir := range []string{"reg.corp.local", "mirror.corp.local:7443"} {
		d := filepath.Join(customCertsDir, hostDir)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "ca.crt"), srvCAPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "client.cert"), cliCertPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "client.key"), cliKeyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, hostDir := range []string{"reg.corp.local", "spoof.corp.local"} {
		d := filepath.Join(certsDir, hostDir)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "ca.crt"), caCert, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	addrMap := map[string]string{
		"reg.corp.local:443":           regUpstream.Listener.Addr().String(),
		"mirror.corp.local:7443":       corpMirror.Listener.Addr().String(),
		"selfsigned.local:443":         insecureUpstream.Listener.Addr().String(),
		"selfsigned-mirror.local:8443": insecureMirror.Listener.Addr().String(),
		"spoof.corp.local:443":         spoofUpstream.Listener.Addr().String(),
		"spoof-mirror.corp.local:9443": spoofUpstream.Listener.Addr().String(),
	}
	var dialer net.Dialer
	mp, err := NewMirrorProxy(MirrorProxyConfig{
		CACertPEM:          caCert,
		CAKeyPEM:           caKey,
		ProxyToken:         "tok-tls",
		Mirrors:            mirrors,
		CertsDir:           certsDir,
		CustomCertsDir:     customCertsDir,
		InsecureRegistries: []string{"selfsigned.local", "selfsigned-mirror.local:8443"},
		TestDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			target, ok := addrMap[strings.ToLower(addr)]
			if !ok {
				return nil, fmt.Errorf("unexpected dial address %q", addr)
			}
			return dialer.DialContext(ctx, network, target)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(mp)
	defer proxySrv.Close()

	pURL := mustParseURL(t, proxySrv.URL)
	pURL.User = url.UserPassword(mirrorProxyUsername, "tok-tls")
	cli := newProxyHTTPClient(t, pURL, caCert)

	// A. Mirrored GET + direct upstream PUT succeed with CustomCertsDir CA + mTLS client cert
	// even though CertsDir/reg.corp.local/ca.crt was overwritten with the ephemeral mirror CA!
	mTokCorp, _ := mp.mintMirrorToken("reg.corp.local", 5*time.Minute)
	reqMirGet, _ := http.NewRequest(http.MethodGet, "https://reg.corp.local/v2/team/app/manifests/latest", nil)
	reqMirGet.Header.Set("Authorization", "Bearer "+mTokCorp)
	respMirGet, err := cli.Do(reqMirGet)
	if err != nil {
		t.Fatalf("mTLS mirrored GET error: %v", err)
	}
	mirBody, _ := io.ReadAll(respMirGet.Body)
	_ = respMirGet.Body.Close()
	if respMirGet.StatusCode != http.StatusOK || !strings.Contains(string(mirBody), "corp-mirror-mtls") {
		t.Fatalf("mTLS mirrored GET = (%d, %q), want 200 corp-mirror-mtls", respMirGet.StatusCode, string(mirBody))
	}

	reqUpPut, _ := http.NewRequest(http.MethodPut, "https://reg.corp.local/v2/team/app/manifests/v1", strings.NewReader("{}"))
	respUpPut, err := cli.Do(reqUpPut)
	if err != nil {
		t.Fatalf("mTLS upstream PUT error: %v", err)
	}
	_ = respUpPut.Body.Close()
	if respUpPut.StatusCode != http.StatusCreated {
		t.Fatalf("mTLS upstream PUT status = %d, want 201", respUpPut.StatusCode)
	}

	// B. InsecureRegistries allows self-signed TLS on both mirrorClients and per-host upstreamClient.
	mTokInsec, _ := mp.mintMirrorToken("selfsigned.local", 5*time.Minute)
	reqInsecGet, _ := http.NewRequest(http.MethodGet, "https://selfsigned.local/v2/dev/img/manifests/latest", nil)
	reqInsecGet.Header.Set("Authorization", "Bearer "+mTokInsec)
	respInsecGet, err := cli.Do(reqInsecGet)
	if err != nil {
		t.Fatalf("insecure mirrored GET error: %v", err)
	}
	insecBody, _ := io.ReadAll(respInsecGet.Body)
	_ = respInsecGet.Body.Close()
	if respInsecGet.StatusCode != http.StatusOK || !strings.Contains(string(insecBody), "insecure-mirror") {
		t.Fatalf("insecure mirrored GET = (%d, %q), want 200 insecure-mirror", respInsecGet.StatusCode, string(insecBody))
	}

	reqInsecPut, _ := http.NewRequest(http.MethodPut, "https://selfsigned.local/v2/dev/img/manifests/latest", strings.NewReader("{}"))
	respInsecPut, err := cli.Do(reqInsecPut)
	if err != nil {
		t.Fatalf("insecure upstream PUT error: %v", err)
	}
	_ = respInsecPut.Body.Close()
	if respInsecPut.StatusCode != http.StatusCreated {
		t.Fatalf("insecure upstream PUT status = %d, want 201", respInsecPut.StatusCode)
	}

	// C. Ephemeral mirror CA in CertsDir MUST NOT be trusted for upstream TLS verification.
	reqSpoof, _ := http.NewRequest(http.MethodPut, "https://spoof.corp.local/v2/team/app/manifests/v1", strings.NewReader("{}"))
	respSpoof, err := cli.Do(reqSpoof)
	if err != nil {
		t.Fatalf("spoof upstream request transport error: %v", err)
	}
	_ = respSpoof.Body.Close()
	if respSpoof.StatusCode != http.StatusBadGateway {
		t.Fatalf("spoof upstream signed by ephemeral mirror CA got status %d, want 502 Bad Gateway", respSpoof.StatusCode)
	}
}
