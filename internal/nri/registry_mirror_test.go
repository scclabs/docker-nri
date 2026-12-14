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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRegistryMirrorsConfigJSONRoundTrip(t *testing.T) {
	t.Parallel()

	// Legacy v0.4 array form.
	var legacy RegistryMirrorsConfig
	if err := json.Unmarshal([]byte(`["https://mirror-a.local","https://mirror-b.local"]`), &legacy); err != nil {
		t.Fatalf("unmarshal legacy array: %v", err)
	}
	if legacy.HasHostMirrors() || len(legacy.LegacyURLs) != 2 {
		t.Fatalf("unexpected legacy decode: %+v", legacy)
	}
	rawLegacy, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if string(rawLegacy) != `["https://mirror-a.local","https://mirror-b.local"]` {
		t.Fatalf("marshaled legacy = %s", rawLegacy)
	}

	// DevBox-aligned map form.
	var mapCfg RegistryMirrorsConfig
	if err := json.Unmarshal([]byte(`{
		"docker.io": "cr.example.com:7443/proxy/docker.io",
		"nvcr.io": "https://cr.example.com:7443/proxy/nvcr.io/"
	}`), &mapCfg); err != nil {
		t.Fatalf("unmarshal map: %v", err)
	}
	if !mapCfg.HasHostMirrors() || !mapCfg.HasDockerHubMirror() {
		t.Fatalf("expected map host mirrors including docker.io: %+v", mapCfg)
	}
	targets, err := mapCfg.NormalizeAndValidate(nil)
	if err != nil {
		t.Fatalf("NormalizeAndValidate() error = %v", err)
	}
	if got := targets["docker.io"]; got.Scheme != "https" || got.Host != "cr.example.com:7443" || got.PathPrefix != "proxy/docker.io" {
		t.Fatalf("docker.io target = %+v", got)
	}
	if got := targets["nvcr.io"]; got.Scheme != "https" || got.Host != "cr.example.com:7443" || got.PathPrefix != "proxy/nvcr.io" {
		t.Fatalf("nvcr.io target = %+v", got)
	}

	rawMap, err := json.Marshal(mapCfg)
	if err != nil {
		t.Fatalf("marshal map: %v", err)
	}
	var roundTrip RegistryMirrorsConfig
	if err := json.Unmarshal(rawMap, &roundTrip); err != nil {
		t.Fatalf("unmarshal round-trip: %v", err)
	}
	if roundTrip.ByHost["nvcr.io"] != "cr.example.com:7443/proxy/nvcr.io" {
		t.Fatalf("round-trip ByHost = %+v", roundTrip.ByHost)
	}

	// Null / empty decodes cleanly.
	var empty RegistryMirrorsConfig
	if err := json.Unmarshal([]byte(`null`), &empty); err != nil {
		t.Fatalf("unmarshal null: %v", err)
	}
	if empty.HasHostMirrors() || len(empty.LegacyURLs) != 0 {
		t.Fatalf("unexpected non-empty null decode: %+v", empty)
	}

	// Invalid type fails cleanly.
	if err := json.Unmarshal([]byte(`"https://bad.local"`), &empty); err == nil {
		t.Fatal("expected string registryMirrors to fail")
	}
}

func TestRegistryMirrorsValidationErrors(t *testing.T) {
	t.Parallel()

	badMaps := []struct {
		name     string
		m        map[string]string
		insecure []string
	}{
		{"plain http without insecureRegistries", map[string]string{"nvcr.io": "http://cr.local:5000/proxy/nvcr.io"}, nil},
		{"wildcard source host", map[string]string{"*.io": "cr.example.com/proxy"}, nil},
		{"source host with scheme", map[string]string{"https://nvcr.io": "cr.example.com/proxy"}, nil},
		{"source host with path", map[string]string{"nvcr.io/nvidia": "cr.example.com/proxy"}, nil},
		{"self loop", map[string]string{"nvcr.io": "nvcr.io/proxy/nvcr.io"}, nil},
		{"docker hub alias self loop", map[string]string{"docker.io": "registry-1.docker.io/proxy"}, nil},
		{"loopback mirror", map[string]string{"docker.io": "127.0.0.1:5000/proxy"}, nil},
		{"localhost mirror", map[string]string{"docker.io": "localhost:5000/proxy"}, nil},
		{"path traversal in target", map[string]string{"docker.io": "cr.example.com/proxy/../secret"}, nil},
		{"query in target", map[string]string{"docker.io": "cr.example.com/proxy?a=1"}, nil},
		{"conflicting docker hub aliases", map[string]string{
			"docker.io":            "cr-a.example.com/proxy/docker.io",
			"registry-1.docker.io": "cr-b.example.com/proxy/docker.io",
		}, nil},
		{"chained mirrors", map[string]string{
			"docker.io": "nvcr.io/proxy/docker.io",
			"nvcr.io":   "cr.example.com/proxy/nvcr.io",
		}, nil},
	}

	for _, tc := range badMaps {
		cfg := RegistryMirrorsConfig{ByHost: tc.m}
		if _, err := cfg.NormalizeAndValidate(tc.insecure); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}

	// Plain HTTP succeeds when explicitly allowlisted in daemon.insecureRegistries.
	okHTTP := RegistryMirrorsConfig{ByHost: map[string]string{"nvcr.io": "http://cr.local:5000/proxy/nvcr.io"}}
	targets, err := okHTTP.NormalizeAndValidate([]string{"cr.local:5000"})
	if err != nil {
		t.Fatalf("expected http mirror with insecureRegistries to succeed: %v", err)
	}
	if targets["nvcr.io"].Scheme != "http" || targets["nvcr.io"].Host != "cr.local:5000" {
		t.Fatalf("unexpected http target: %+v", targets["nvcr.io"])
	}
}

func TestOCIV2PathParsingAndRewriting(t *testing.T) {
	t.Parallel()

	repo, kind, ref, ok := ParseOCIV2PullPath("/v2/nvidia/pytorch/manifests/25.08-py3")
	if !ok || repo != "nvidia/pytorch" || kind != "manifests" || ref != "25.08-py3" {
		t.Fatalf("ParseOCIV2PullPath manifest = (%q,%q,%q,%t)", repo, kind, ref, ok)
	}
	repo, kind, ref, ok = ParseOCIV2PullPath("/v2/alpine/blobs/sha256:deadbeef")
	if !ok || repo != "alpine" || kind != "blobs" || ref != "sha256:deadbeef" {
		t.Fatalf("ParseOCIV2PullPath blob = (%q,%q,%q,%t)", repo, kind, ref, ok)
	}

	for _, bad := range []string{
		"/v2/",
		"/v2/_catalog",
		"/v2/nvidia/pytorch/blobs/uploads/",
		"/v2/nvidia/../evil/manifests/latest",
		"/v2/nvidia/pytorch/tags/list",
	} {
		if _, _, _, ok := ParseOCIV2PullPath(bad); ok {
			t.Errorf("ParseOCIV2PullPath(%q) should return false", bad)
		}
	}

	hubTarget := MirrorTarget{Scheme: "https", Host: "cr.example.com:7443", PathPrefix: "proxy/docker.io"}
	if got := BuildMirrorOCIV2Path(hubTarget, "docker.io", "alpine", "manifests", "3.21"); got != "/v2/proxy/docker.io/library/alpine/manifests/3.21" {
		t.Fatalf("single-segment docker.io rewrite = %q", got)
	}
	if got := BuildMirrorOCIV2Path(hubTarget, "docker.io", "library/alpine", "manifests", "3.21"); got != "/v2/proxy/docker.io/library/alpine/manifests/3.21" {
		t.Fatalf("library/ docker.io rewrite = %q", got)
	}

	nvcrTarget := MirrorTarget{Scheme: "https", Host: "cr.example.com:7443", PathPrefix: "proxy/nvcr.io"}
	if got := BuildMirrorOCIV2Path(nvcrTarget, "nvcr.io", "nvidia/pytorch", "blobs", "sha256:abc"); got != "/v2/proxy/nvcr.io/nvidia/pytorch/blobs/sha256:abc" {
		t.Fatalf("nvcr.io rewrite = %q", got)
	}

	rootTarget := MirrorTarget{Scheme: "https", Host: "mirror.corp.local"}
	if got := BuildMirrorOCIV2Path(rootTarget, "ghcr.io", "org/app", "manifests", "v1"); got != "/v2/org/app/manifests/v1" {
		t.Fatalf("root mirror rewrite = %q", got)
	}
}

func TestBuildDockerDaemonConfigSuppressesDockerHubMirrorsWhenMapActive(t *testing.T) {
	t.Parallel()

	rc := DefaultRuntimeConfig()
	rc.Daemon.RegistryMirrors = RegistryMirrorsConfig{
		ByHost: map[string]string{
			"docker.io": "cr.example.com:7443/proxy/docker.io",
			"nvcr.io":   "cr.example.com:7443/proxy/nvcr.io",
		},
	}
	if err := rc.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	pol := Policy{
		PodKey:            "pod-map",
		PodCgroup:         "/kubepods.slice/pod-map.slice",
		PrivateDir:        "/run/docker-nri/pod-map/private",
		DataDir:           "/var/lib/docker-nri/pod-map",
		StorageLimitBytes: 20 << 30,
		Daemon:            &rc.Daemon,
	}
	dc := BuildDockerDaemonConfig(pol, "/opt/docker-nri", "/run/containerd/containerd.sock", "/d.sock", "/exec", 1500,
		[]string{"https://host-discovered.local"}, nil)
	if len(dc.RegistryMirrors) != 0 {
		t.Fatalf("expected daemon.json registry-mirrors to be omitted when docker.io map mirror is active, got %v", dc.RegistryMirrors)
	}
}

func TestStageEphemeralMirrorCAPreservesExistingCerts(t *testing.T) {
	t.Parallel()

	etcUpper := t.TempDir()
	existingPath := filepath.Join(etcUpper, "docker", "certs.d", "nvcr.io", "ca.crt")
	if err := os.MkdirAll(filepath.Dir(existingPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existingPath, []byte("EXISTING-CA\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	targets := map[string]MirrorTarget{
		"docker.io": {Scheme: "https", Host: "cr.example.com", PathPrefix: "proxy/docker.io"},
		"nvcr.io":   {Scheme: "https", Host: "cr.example.com", PathPrefix: "proxy/nvcr.io"},
	}
	caCert, caKey, err := GenerateEphemeralMirrorCA(targets)
	if err != nil {
		t.Fatalf("GenerateEphemeralMirrorCA() error = %v", err)
	}
	if err := StageEphemeralMirrorCA(etcUpper, caCert, targets); err != nil {
		t.Fatalf("StageEphemeralMirrorCA() error = %v", err)
	}

	wantHosts := []string{"docker.io", "index.docker.io", "nvcr.io", "registry-1.docker.io"}
	if got := CertHostsForMirrors(targets); !slices.Equal(got, wantHosts) {
		t.Fatalf("CertHostsForMirrors() = %v, want %v", got, wantHosts)
	}
	nvcrRaw, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(nvcrRaw), "EXISTING-CA\n") || !strings.Contains(string(nvcrRaw), "BEGIN CERTIFICATE") {
		t.Fatalf("expected existing CA preserved alongside ephemeral CA: %q", string(nvcrRaw))
	}
	// Mirror target host directory must NOT receive the ephemeral CA.
	if _, err := os.Stat(filepath.Join(etcUpper, "docker", "certs.d", "cr.example.com", "ca.crt")); !os.IsNotExist(err) {
		t.Fatalf("ephemeral CA must not be staged under mirror target host: err=%v", err)
	}

	// Verify StageDockerdMirrorCABundle combines host system roots + ephemeral CA.
	fakeHostRoot := t.TempDir()
	fakeSysBundle := filepath.Join(fakeHostRoot, "etc", "ssl", "certs", "ca-certificates.crt")
	if err := os.MkdirAll(filepath.Dir(fakeSysBundle), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeSysBundle, []byte("HOST-SYSTEM-ROOTS\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bundlePath, err := StageDockerdMirrorCABundle(etcUpper, caCert, fakeHostRoot)
	if err != nil {
		t.Fatalf("StageDockerdMirrorCABundle() error = %v", err)
	}
	if bundlePath != "/etc/docker/mirror-ca-bundle.crt" {
		t.Fatalf("StageDockerdMirrorCABundle() path = %q, want /etc/docker/mirror-ca-bundle.crt", bundlePath)
	}
	bundleRaw, err := os.ReadFile(filepath.Join(etcUpper, "docker", "mirror-ca-bundle.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(bundleRaw), "HOST-SYSTEM-ROOTS\n") || !strings.Contains(string(bundleRaw), "BEGIN CERTIFICATE") {
		t.Fatalf("expected system roots + ephemeral CA in bundle: %q", string(bundleRaw))
	}
	if _, err := StageDockerdMirrorCABundle(etcUpper, caCert, t.TempDir()); err == nil {
		t.Fatal("expected StageDockerdMirrorCABundle() to fail when no host CA bundle exists")
	}

	// Verify X.509 Name Constraints cryptographically reject non-mirrored hosts/IPs
	// even if a rogue leaf certificate is signed directly with the CA private key.
	caBlock, _ := pem.Decode(caCert)
	parsedCA, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, _ := pem.Decode(caKey)
	parsedKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsedCA)

	signTestLeaf := func(dnsName string, ip net.IP) *x509.Certificate {
		t.Helper()
		lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(42),
			Subject:      pkix.Name{CommonName: dnsName},
			NotBefore:    time.Now().Add(-time.Minute),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if dnsName != "" {
			tmpl.DNSNames = []string{dnsName}
		}
		if ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parsedCA, &lk.PublicKey, parsedKey)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}

	// Allowed mirrored upstream hosts MUST verify.
	for _, okHost := range []string{"registry-1.docker.io", "docker.io", "nvcr.io"} {
		leaf := signTestLeaf(okHost, nil)
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: okHost, Roots: pool}); err != nil {
			t.Fatalf("expected mirrored host %q to verify under constrained CA, got error: %v", okHost, err)
		}
	}
	// Non-mirrored DNS hostnames and arbitrary IPs MUST be rejected by X.509 Name Constraints.
	for _, badHost := range []string{"evil.example.com", "cr.example.com", "github.com"} {
		leaf := signTestLeaf(badHost, nil)
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: badHost, Roots: pool}); err == nil {
			t.Fatalf("expected non-mirrored host %q to be rejected by X.509 Name Constraints", badHost)
		}
	}
	badIPLeaf := signTestLeaf("", net.ParseIP("1.2.3.4"))
	if _, err := badIPLeaf.Verify(x509.VerifyOptions{DNSName: "1.2.3.4", Roots: pool}); err == nil {
		t.Fatal("expected arbitrary IP SAN to be rejected by X.509 ExcludedIPRanges")
	}

	// Empty targets must fail closed.
	if _, _, err := GenerateEphemeralMirrorCA(nil); err == nil {
		t.Fatal("expected GenerateEphemeralMirrorCA(nil) to fail closed")
	}
}
