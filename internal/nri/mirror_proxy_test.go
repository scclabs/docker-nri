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
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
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
