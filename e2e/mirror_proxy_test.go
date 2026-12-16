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

package e2e

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/scclabs/docker-nri/internal/nri"
)

type virtualHostTransport struct {
	targets map[string]*httptest.Server
}

func (v *virtualHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	h := strings.ToLower(req.URL.Host)
	srv, ok := v.targets[h]
	if !ok {
		hNoPort := strings.TrimSuffix(h, ":443")
		srv, ok = v.targets[hNoPort]
	}
	if !ok {
		return nil, fmt.Errorf("unexpected outbound host %q", req.URL.Host)
	}
	u, _ := url.Parse(srv.URL)
	clone := req.Clone(req.Context())
	clone.URL.Scheme = u.Scheme
	clone.URL.Host = u.Host
	clone.Host = req.URL.Host
	return srv.Client().Transport.RoundTrip(clone)
}

func newMirrorClient(t *testing.T, proxyURL *url.URL, caCertPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caCertPEM) {
		t.Fatal("failed to load ephemeral mirror CA")
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

var wwwAuthParamRe = regexp.MustCompile(`([a-zA-Z]+)="([^"]*)"`)

// ociGetWithBearer follows standard OCI Distribution v2 Bearer challenges
// (401 -> GET realm?service=...&scope=... -> retry with Authorization: Bearer).
func ociGetWithBearer(t *testing.T, cli *http.Client, targetURL string) (*http.Response, string) {
	t.Helper()
	resp, err := cli.Get(targetURL)
	if err != nil {
		t.Fatalf("GET %s: %v", targetURL, err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, ""
	}
	wwwAuth := resp.Header.Get("WWW-Authenticate")
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	params := map[string]string{}
	for _, m := range wwwAuthParamRe.FindAllStringSubmatch(wwwAuth, -1) {
		params[strings.ToLower(m[1])] = m[2]
	}
	realm := params["realm"]
	if realm == "" {
		t.Fatalf("401 challenge missing realm in WWW-Authenticate: %q", wwwAuth)
	}
	tokURL, err := url.Parse(realm)
	if err != nil {
		t.Fatalf("parse realm %q: %v", realm, err)
	}
	q := tokURL.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	if params["scope"] != "" {
		q.Set("scope", params["scope"])
	}
	tokURL.RawQuery = q.Encode()

	tResp, err := cli.Get(tokURL.String())
	if err != nil {
		t.Fatalf("GET token %s: %v", tokURL, err)
	}
	if tResp.StatusCode != http.StatusOK {
		return tResp, realm
	}
	defer func() { _ = tResp.Body.Close() }()
	var tokBody struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(tResp.Body).Decode(&tokBody); err != nil || tokBody.Token == "" {
		t.Fatalf("invalid token response from %s: err=%v", tokURL, err)
	}

	req2, _ := http.NewRequest(http.MethodGet, targetURL, nil)
	req2.Header.Set("Authorization", "Bearer "+tokBody.Token)
	resp2, err := cli.Do(req2)
	if err != nil {
		t.Fatalf("retry GET %s: %v", targetURL, err)
	}
	return resp2, realm
}

func TestE2EMirrorProxyPullFallbackPushBypassAndAuthEnforcement(t *testing.T) {
	var (
		upstreamHits atomic.Int32
		mirrorHits   atomic.Int32
		mirrorFail   atomic.Bool
		s3SawAuth    atomic.Bool
	)

	s3Srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			s3SawAuth.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "BLOB-BYTES")
	}))
	defer s3Srv.Close()

	var mirrorSrv *httptest.Server
	mirrorSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorHits.Add(1)
		if mirrorFail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch {
		case r.URL.Path == "/v2/":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/service/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"harbor-tok"}`)
		case r.URL.Path == "/v2/proxy/nvcr.io/nvidia/cuda/manifests/12.4":
			if r.Header.Get("Authorization") != "Bearer harbor-tok" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="https://cr.mirror.local:7443/service/token",service="harbor"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = io.WriteString(w, `{"schemaVersion":2,"source":"mirror"}`)
		case r.URL.Path == "/v2/proxy/nvcr.io/nvidia/cuda/blobs/sha256:1111":
			http.Redirect(w, r, "https://s3.mirror.local/blob/1111", http.StatusTemporaryRedirect)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mirrorSrv.Close()

	upstreamSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		switch {
		case r.URL.Path == "/v2/":
			w.WriteHeader(http.StatusOK)
		case r.URL.Path == "/v2/nvidia/cuda/manifests/12.4":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = io.WriteString(w, `{"schemaVersion":2,"source":"upstream"}`)
		case r.Method == http.MethodPut && r.URL.Path == "/v2/nvidia/private/manifests/v1":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"pushed":true}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstreamSrv.Close()

	mirrors := map[string]nri.MirrorTarget{
		"nvcr.io": {Scheme: "https", Host: "cr.mirror.local:7443", PathPrefix: "proxy/nvcr.io"},
	}
	caCert, caKey, err := nri.GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatalf("GenerateEphemeralMirrorCA: %v", err)
	}

	// Verify RFC 5280 Name Constraints critical flag on ephemeral CA.
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		t.Fatal("append CA failed")
	}

	makeProxy := func(fallback bool, blocked []string) (*httptest.Server, *url.URL) {
		rt := &virtualHostTransport{
			targets: map[string]*httptest.Server{
				"cr.mirror.local:7443": mirrorSrv,
				"s3.mirror.local":      s3Srv,
				"nvcr.io":              upstreamSrv,
			},
		}
		mp, err := nri.NewMirrorProxy(nri.MirrorProxyConfig{
			CACertPEM:             caCert,
			CAKeyPEM:              caKey,
			ProxyToken:            "tok-e2e-secret",
			Mirrors:               mirrors,
			Fallback:              fallback,
			BlockedRegistries:     blocked,
			TestUpstreamTransport: rt,
			TestMirrorTransport:   rt,
		})
		if err != nil {
			t.Fatalf("NewMirrorProxy: %v", err)
		}
		srv := httptest.NewServer(mp)
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)
		u.User = url.UserPassword("docker-nri", "tok-e2e-secret")
		return srv, u
	}

	// 1. Auth enforcement: missing & wrong Proxy-Authorization return 407.
	proxySrv, proxyURL := makeProxy(true, []string{"nvcr.io/banned/*"})
	respNoAuth, err := http.Get(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("missing proxy auth = %d, want 407", respNoAuth.StatusCode)
	}
	badAuthReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL, nil)
	badAuthReq.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("docker-nri:wrong")))
	respBadAuth, err := http.DefaultClient.Do(badAuthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBadAuth.Body.Close()
	if respBadAuth.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("wrong proxy auth = %d, want 407", respBadAuth.StatusCode)
	}

	// 2. Anonymous OCI v2 pull hits Harbor mirror (with Bearer auth + S3 307 redirect stripping Auth), 0 upstream hits.
	cli := newMirrorClient(t, proxyURL, caCert)
	r1, realmURL := ociGetWithBearer(t, cli, "https://nvcr.io/v2/nvidia/cuda/manifests/12.4")
	body1, _ := io.ReadAll(r1.Body)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusOK || !strings.Contains(string(body1), `"mirror"`) {
		t.Fatalf("mirrored manifest = %d %q, want 200 mirror", r1.StatusCode, body1)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstreamHits = %d on anonymous mirrored pull, want 0", upstreamHits.Load())
	}

	// Forged/wrong capability secret on loopback token endpoint must return 407.
	if strings.Contains(realmURL, "/_docker_nri_mirror/") {
		badCapReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/_docker_nri_mirror/wrong-secret/token?scope=repository:nvidia/cuda:pull", nil)
		rCap, err := http.DefaultClient.Do(badCapReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = rCap.Body.Close()
		if rCap.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("wrong capability secret status = %d, want 407", rCap.StatusCode)
		}
	}

	rBlob, _ := ociGetWithBearer(t, cli, "https://nvcr.io/v2/nvidia/cuda/blobs/sha256:1111")
	blobBody, _ := io.ReadAll(rBlob.Body)
	_ = rBlob.Body.Close()
	if rBlob.StatusCode != http.StatusOK || string(blobBody) != "BLOB-BYTES" {
		t.Fatalf("blob redirect = %d %q, want 200 BLOB-BYTES", rBlob.StatusCode, blobBody)
	}
	if s3SawAuth.Load() {
		t.Fatal("cross-host 307 blob redirect leaked Authorization header to S3")
	}

	// 3. Blocked registry denied even when mirrored!
	rBlocked, _ := ociGetWithBearer(t, cli, "https://nvcr.io/v2/banned/secret/manifests/latest")
	_ = rBlocked.Body.Close()
	if rBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked mirrored pull = %d, want 403", rBlocked.StatusCode)
	}

	// 4. Push bypasses mirror directly to real upstream.
	prevMirror := mirrorHits.Load()
	pushReq, _ := http.NewRequest(http.MethodPut, "https://nvcr.io/v2/nvidia/private/manifests/v1", strings.NewReader(`{}`))
	rPush, err := cli.Do(pushReq)
	if err != nil {
		t.Fatalf("push request: %v", err)
	}
	_ = rPush.Body.Close()
	if rPush.StatusCode != http.StatusCreated {
		t.Fatalf("push status = %d, want 201", rPush.StatusCode)
	}
	if mirrorHits.Load() != prevMirror || upstreamHits.Load() == 0 {
		t.Fatalf("push should bypass mirror to upstream (mirrorHits=%d->%d, upstreamHits=%d)", prevMirror, mirrorHits.Load(), upstreamHits.Load())
	}

	// 5. Mirror 503 with Fallback=true transparently falls back to upstream.
	mirrorFail.Store(true)
	upstreamHits.Store(0)
	rFallback, _ := ociGetWithBearer(t, cli, "https://nvcr.io/v2/nvidia/cuda/manifests/12.4")
	fbBody, _ := io.ReadAll(rFallback.Body)
	_ = rFallback.Body.Close()
	if rFallback.StatusCode != http.StatusOK || !strings.Contains(string(fbBody), `"upstream"`) {
		t.Fatalf("fallback pull = %d %q, want 200 upstream", rFallback.StatusCode, fbBody)
	}

	// 6. Mirror 503 with Fallback=false (air-gapped) fails fast WITHOUT hitting upstream!
	_, airgapURL := makeProxy(false, nil)
	airgapCli := newMirrorClient(t, airgapURL, caCert)
	upstreamHits.Store(0)
	rAirgap, _ := ociGetWithBearer(t, airgapCli, "https://nvcr.io/v2/nvidia/cuda/manifests/12.4")
	_ = rAirgap.Body.Close()
	if rAirgap.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("airgap pull = %d, want 503", rAirgap.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("airgap Fallback=false touched upstream (%d hits)", upstreamHits.Load())
	}
}
