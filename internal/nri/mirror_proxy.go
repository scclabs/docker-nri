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
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpproxy"
)

const (
	mirrorProxyUsername     = "docker-nri"
	mirrorTokenEndpointPath = "/_docker_nri_mirror/token"
	mirrorTokenServiceName  = "docker-nri-mirror"
	emptySHA256Digest       = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	maxMirrorCacheEntries   = 256
	defaultLocalTokenTTL    = 5 * time.Minute
	challengeCacheTTL       = 5 * time.Minute
	maxTokenResponseBytes   = 1 << 20 // 1 MiB
	maxTokenFormBytes       = 64 << 10
)

// MirrorProxyConfig is passed over an anonymous pipe from --spawn-daemon to
// --mirror-proxy so neither the ephemeral CA private key, the proxy auth token,
// nor optional mirror registry credentials are ever written to disk.
type MirrorProxyConfig struct {
	CACertPEM          []byte                  `json:"caCertPem"`
	CAKeyPEM           []byte                  `json:"caKeyPem"`
	ProxyToken         string                  `json:"proxyToken"`
	Mirrors            map[string]MirrorTarget `json:"mirrors"`
	Fallback           bool                    `json:"fallback"`
	CertsDir           string                  `json:"certsDir,omitempty"`
	CustomCertsDir     string                  `json:"customCertsDir,omitempty"`
	InsecureRegistries []string                `json:"insecureRegistries,omitempty"`
	MirrorAuthJSON     []byte                  `json:"mirrorAuthJson,omitempty"`
	UpstreamProxyEnv   []string                `json:"upstreamProxyEnv,omitempty"`
	AllowedRegistries  []string                `json:"allowedRegistries,omitempty"`
	BlockedRegistries  []string                `json:"blockedRegistries,omitempty"`
	ParentPID          int                     `json:"parentPid,omitempty"`
	ParentStartTicks   uint64                  `json:"parentStartTicks,omitempty"`

	// Test-only hooks (never serialized over pipe).
	TestUpstreamTransport http.RoundTripper                                                 `json:"-"`
	TestMirrorTransport   http.RoundTripper                                                 `json:"-"`
	TestDialContext       func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
	TestAllowLoopback     bool                                                              `json:"-"`
	Logf                  func(format string, args ...any)                                  `json:"-"`
}

// GenerateEphemeralMirrorCA generates an in-memory ECDSA P-256 CA certificate
// and private key scoped to a single per-Pod dockerd lifetime. The CA embeds
// critical RFC 5280 X.509 Name Constraints (PermittedDNSDomains /
// PermittedIPRanges / ExcludedIPRanges) so Go's x509 verifier cryptographically
// refuses certificates signed by this CA for any hostname outside targets.
func GenerateEphemeralMirrorCA(targets map[string]MirrorTarget) (certPEM, keyPEM []byte, err error) {
	if len(targets) == 0 {
		return nil, nil, errors.New("cannot generate ephemeral mirror CA without mirror targets")
	}
	var permittedDNS []string
	var permittedIPs []*net.IPNet
	seenDNS := make(map[string]struct{}, len(targets)+2)
	seenIP := make(map[string]struct{})
	for _, rawHost := range CertHostsForMirrors(targets) {
		h := stripPort443(rawHost)
		if splitH, _, sErr := net.SplitHostPort(h); sErr == nil {
			h = splitH
		}
		h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			key := ip.String()
			if _, ok := seenIP[key]; ok {
				continue
			}
			seenIP[key] = struct{}{}
			if ip4 := ip.To4(); ip4 != nil {
				permittedIPs = append(permittedIPs, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
			} else {
				permittedIPs = append(permittedIPs, &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)})
			}
		} else {
			if _, ok := seenDNS[h]; ok {
				continue
			}
			seenDNS[h] = struct{}{}
			permittedDNS = append(permittedDNS, h)
		}
	}
	if len(permittedDNS) == 0 && len(permittedIPs) == 0 {
		return nil, nil, errors.New("cannot generate ephemeral mirror CA: no valid mirror hosts")
	}
	slices.Sort(permittedDNS)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate mirror CA key: %w", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "docker-nri ephemeral registry mirror CA",
			Organization: []string{"scclabs"},
		},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.AddDate(10, 0, 0),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
	}
	if len(permittedDNS) > 0 {
		tmpl.PermittedDNSDomains = permittedDNS
	} else {
		// Constrain DNS SANs to an RFC 2606 .invalid domain when only IP targets exist.
		tmpl.PermittedDNSDomains = []string{"docker-nri-ip-only.invalid"}
	}
	if len(permittedIPs) > 0 {
		tmpl.PermittedIPRanges = permittedIPs
	} else {
		tmpl.ExcludedIPRanges = []*net.IPNet{
			{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create mirror CA cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal mirror CA key: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// GenerateRandomHexToken returns a cryptographically random hex string of nBytes bytes.
func GenerateRandomHexToken(nBytes int) (string, error) {
	if nBytes <= 0 {
		nBytes = 32
	}
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// StageEphemeralMirrorCA appends the ephemeral mirror CA public certificate into
// <etcUpper>/docker/certs.d/<host>/ca.crt for every intercepted upstream host.
func StageEphemeralMirrorCA(etcUpper string, caCertPEM []byte, targets map[string]MirrorTarget) error {
	if len(caCertPEM) == 0 || len(targets) == 0 {
		return nil
	}
	hosts := CertHostsForMirrors(targets)
	certsRoot := filepath.Join(etcUpper, "docker", "certs.d")
	for _, host := range hosts {
		dst := filepath.Join(certsRoot, host, "ca.crt")
		var combined []byte
		if existing, err := os.ReadFile(dst); err == nil && len(existing) > 0 {
			combined = append(combined, existing...)
			if combined[len(combined)-1] != '\n' {
				combined = append(combined, '\n')
			}
		}
		combined = append(combined, caCertPEM...)
		if err := writeCertFileAtomic(dst, combined, 0o644); err != nil {
			return fmt.Errorf("stage ephemeral mirror CA for %s: %w", host, err)
		}
	}
	return nil
}

// standardSystemCABundlePaths mirrors Go's crypto/x509 Linux system root files.
var standardSystemCABundlePaths = []string{
	"/etc/ssl/certs/ca-certificates.crt",                // Debian/Ubuntu/Gentoo
	"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora/RHEL 6
	"/etc/ssl/ca-bundle.pem",                            // OpenSUSE
	"/etc/pki/tls/cacert.pem",                           // OpenELEC
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS/RHEL 7+
	"/etc/ssl/cert.pem",                                 // Alpine Linux
}

// StageDockerdMirrorCABundle builds a private CA bundle inside dockerd's /etc
// overlay (<etcUpper>/docker/mirror-ca-bundle.crt) containing the host system
// root CAs plus the Name-Constrained ephemeral mirror CA. Passing this file via
// SSL_CERT_FILE to dockerd alone (never to workload containers or --mirror-proxy)
// satisfies both Moby's overlay2 puller (which skips certs.d for official
// docker.io) and containerd-snapshotter's token authorizer (which uses system
// roots for Bearer realm requests), while X.509 Name Constraints prevent the
// ephemeral CA from validating any non-mirrored domain.
func StageDockerdMirrorCABundle(etcUpper string, caCertPEM []byte, hostRoot string) (string, error) {
	if len(caCertPEM) == 0 {
		return "", nil
	}
	var candidates []string
	if hostRoot == "" {
		if envFile := strings.TrimSpace(os.Getenv("SSL_CERT_FILE")); envFile != "" {
			candidates = append(candidates, envFile)
		}
	}
	for _, p := range standardSystemCABundlePaths {
		if hostRoot != "" {
			candidates = append(candidates, filepath.Join(hostRoot, strings.TrimPrefix(p, "/")))
		} else {
			candidates = append(candidates, p)
		}
	}

	var sysBundle []byte
	for _, cand := range candidates {
		b, err := readLimitedFile(cand, 16<<20)
		if err == nil && len(bytes.TrimSpace(b)) > 0 {
			sysBundle = b
			break
		}
	}
	if len(sysBundle) == 0 {
		certsDir := "/etc/ssl/certs"
		if hostRoot != "" {
			certsDir = filepath.Join(hostRoot, "etc", "ssl", "certs")
		}
		if entries, err := os.ReadDir(certsDir); err == nil {
			const maxTotal = 16 << 20
			for _, ent := range entries {
				name := ent.Name()
				if !strings.HasSuffix(name, ".pem") && !strings.HasSuffix(name, ".crt") {
					continue
				}
				b, rErr := readLimitedFile(filepath.Join(certsDir, name), 1<<20)
				if rErr != nil || len(bytes.TrimSpace(b)) == 0 {
					continue
				}
				if len(sysBundle)+len(b)+1 > maxTotal {
					break
				}
				sysBundle = append(sysBundle, b...)
				if sysBundle[len(sysBundle)-1] != '\n' {
					sysBundle = append(sysBundle, '\n')
				}
			}
		}
	}
	if len(sysBundle) == 0 {
		return "", errors.New("could not locate host system root CA bundle for dockerd mirror TLS trust")
	}

	combined := make([]byte, 0, len(sysBundle)+1+len(caCertPEM))
	combined = append(combined, sysBundle...)
	if combined[len(combined)-1] != '\n' {
		combined = append(combined, '\n')
	}
	combined = append(combined, caCertPEM...)

	dst := filepath.Join(etcUpper, "docker", "mirror-ca-bundle.crt")
	if err := writeCertFileAtomic(dst, combined, 0o644); err != nil {
		return "", fmt.Errorf("stage dockerd mirror CA bundle: %w", err)
	}
	return "/etc/docker/mirror-ca-bundle.crt", nil
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	return n, nil
}

type mirrorCertSigner struct {
	caCert       *x509.Certificate
	caKey        *ecdsa.PrivateKey
	allowedHosts map[string]struct{}

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

func newMirrorCertSigner(certPEM, keyPEM []byte, interceptHosts map[string]MirrorTarget) (*mirrorCertSigner, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("decode mirror CA cert PEM failed")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse mirror CA cert: %w", err)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("decode mirror CA key PEM failed")
	}
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse mirror CA key: %w", err)
	}
	allowed := make(map[string]struct{}, len(interceptHosts))
	for h := range interceptHosts {
		allowed[stripPort443(h)] = struct{}{}
	}
	return &mirrorCertSigner{
		caCert:       caCert,
		caKey:        caKey,
		allowedHosts: allowed,
		cache:        make(map[string]*tls.Certificate, len(allowed)),
	}, nil
}

func (s *mirrorCertSigner) certForHost(hostPort string) (*tls.Certificate, error) {
	host := stripPort443(hostPort)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if _, ok := s.allowedHosts[stripPort443(hostPort)]; !ok {
		if _, okBare := s.allowedHosts[host]; !okBare {
			return nil, fmt.Errorf("docker-nri mirror proxy refuses to sign certificate for non-mirrored host %q", hostPort)
		}
	}

	s.mu.RLock()
	if cert, ok := s.cache[host]; ok {
		s.mu.RUnlock()
		return cert, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if cert, ok := s.cache[host]; ok {
		return cert, nil
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key for %s: %w", host, err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.caCert, &leafKey.PublicKey, s.caKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, s.caCert.Raw},
		PrivateKey:  leafKey,
	}
	s.cache[host] = tlsCert
	return tlsCert, nil
}

type mirrorAuthEntry struct {
	Username      string `json:"username,omitempty"`
	Password      string `json:"password,omitempty"`
	Auth          string `json:"auth,omitempty"`
	IdentityToken string `json:"identitytoken,omitempty"`
}

func parseMirrorDockerConfigAuth(raw []byte) map[string]mirrorAuthEntry {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var doc struct {
		Auths map[string]mirrorAuthEntry `json:"auths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Auths) == 0 {
		return nil
	}
	out := make(map[string]mirrorAuthEntry, len(doc.Auths))
	for rawKey, entry := range doc.Auths {
		host := normalizeInsecureHost(rawKey)
		if host == "" {
			continue
		}
		if entry.Username == "" && entry.Password == "" && entry.Auth != "" {
			if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(entry.Auth)); err == nil {
				if u, p, ok := strings.Cut(string(decoded), ":"); ok {
					entry.Username = u
					entry.Password = p
				}
			}
		}
		if entry.Username == "" && entry.Password == "" && entry.IdentityToken == "" {
			continue
		}
		out[host] = entry
	}
	return out
}

type cachedAuthValue struct {
	authHeader string
	expiresAt  time.Time
}

type cachedChallenge struct {
	noAuth  bool
	isBasic bool
	realm   string
	service string
	expires time.Time
}

// MirrorProxy is a Pod-scoped transparent HTTP/HTTPS proxy that selectively
// terminates TLS only for configured upstream mirror hosts and rewrites anonymous
// OCI Distribution v2 pulls to configured pull-through mirror prefixes (such as
// Harbor Proxy Cache), while passing non-mirrored hosts, authenticated private
// pulls, and pushes directly to their real destinations inside the Pod NetNS.
type MirrorProxy struct {
	cfg             MirrorProxyConfig
	interceptHosts  map[string]MirrorTarget
	signer          *mirrorCertSigner
	expectedAuth    string
	tokenPathSecret string
	hmacKey         []byte
	certsDir        string
	customCertsDir  string
	mirrorAuths     map[string]mirrorAuthEntry
	proxyFunc       func(*url.URL) (*url.URL, error)

	upstreamClient  *http.Client
	upstreamMu      sync.RWMutex
	upstreamClients map[string]*http.Client
	mirrorMu        sync.RWMutex
	mirrorClients   map[string]*http.Client

	cacheMu            sync.Mutex
	upstreamTokens     map[string]cachedAuthValue // opaque u.<rand> -> real upstream Authorization header
	mirrorTokens       map[string]cachedAuthValue // mirrorHost + "\x00" + scope -> "Bearer ..."
	anonUpstreamTokens map[string]cachedAuthValue // upstreamHost + "\x00" + scope -> "Bearer ..."
	upstreamChallenges map[string]cachedChallenge // upstreamHost -> /v2/ challenge
}

// NewMirrorProxy validates cfg and constructs a ready-to-serve MirrorProxy.
func NewMirrorProxy(cfg MirrorProxyConfig) (*MirrorProxy, error) {
	if strings.TrimSpace(cfg.ProxyToken) == "" {
		return nil, errors.New("docker-nri mirror proxy: empty proxyToken")
	}
	intercept := InterceptHosts(cfg.Mirrors)
	if len(intercept) == 0 {
		return nil, errors.New("docker-nri mirror proxy: empty mirrors map")
	}
	signer, err := newMirrorCertSigner(cfg.CACertPEM, cfg.CAKeyPEM, intercept)
	if err != nil {
		return nil, err
	}
	hmacKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, hmacKey); err != nil {
		return nil, fmt.Errorf("generate mirror proxy HMAC key: %w", err)
	}
	tokenPathSecret, err := GenerateRandomHexToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate mirror token endpoint secret: %w", err)
	}
	certsDir := strings.TrimSpace(cfg.CertsDir)
	if certsDir == "" {
		certsDir = "/etc/docker/certs.d"
	}

	proxyFunc := buildUpstreamProxyFunc(cfg.UpstreamProxyEnv)
	expectedCred := base64.StdEncoding.EncodeToString([]byte(mirrorProxyUsername + ":" + cfg.ProxyToken))

	var upstreamRT http.RoundTripper
	if cfg.TestUpstreamTransport != nil {
		upstreamRT = cfg.TestUpstreamTransport
	} else {
		dialFn := cfg.TestDialContext
		if dialFn == nil {
			dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
			dialFn = dialer.DialContext
		}
		upstreamRT = &http.Transport{
			Proxy: func(req *http.Request) (*url.URL, error) {
				if proxyFunc == nil {
					return nil, nil
				}
				return proxyFunc(req.URL)
			},
			DialContext:           dialFn,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			DisableCompression:    true,
		}
	}

	mp := &MirrorProxy{
		cfg:             cfg,
		interceptHosts:  intercept,
		signer:          signer,
		expectedAuth:    "Basic " + expectedCred,
		tokenPathSecret: tokenPathSecret,
		hmacKey:         hmacKey,
		certsDir:        certsDir,
		customCertsDir:  strings.TrimSpace(cfg.CustomCertsDir),
		mirrorAuths:     parseMirrorDockerConfigAuth(cfg.MirrorAuthJSON),
		proxyFunc:       proxyFunc,
		upstreamClient: &http.Client{
			Transport:     upstreamRT,
			CheckRedirect: stripAuthOnCrossHostRedirect,
		},
		upstreamClients:    make(map[string]*http.Client),
		mirrorClients:      make(map[string]*http.Client),
		upstreamTokens:     make(map[string]cachedAuthValue),
		mirrorTokens:       make(map[string]cachedAuthValue),
		anonUpstreamTokens: make(map[string]cachedAuthValue),
		upstreamChallenges: make(map[string]cachedChallenge),
	}
	return mp, nil
}

func (mp *MirrorProxy) logf(format string, args ...any) {
	if mp.cfg.Logf != nil {
		mp.cfg.Logf(format, args...)
		return
	}
	_, _ = fmt.Fprintf(os.Stderr, "docker-nri --mirror-proxy: "+format+"\n", args...)
}

// ServeHTTP authenticates Proxy-Authorization and dispatches CONNECT, direct
// loopback capability-token requests (used by embedded BuildKit whose token
// authorizer does not route realm fetches through HTTPS_PROXY), and plain HTTP
// proxy requests from dockerd.
func (mp *MirrorProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if mp.tryHandleLoopbackTokenEndpoint(w, r) {
		return
	}
	if !mp.authorized(r) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="docker-nri"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		mp.handleConnect(w, r)
		return
	}
	mp.handlePlainHTTP(w, r)
}

// tryHandleLoopbackTokenEndpoint serves GET/POST requests to
// "/_docker_nri_mirror/<tokenPathSecret>/<upstreamHost>/token" addressed to
// this proxy's own loopback listener. Only callers that received the 256-bit
// capability secret inside an authenticated TLS WWW-Authenticate challenge can
// invoke it; any mismatch falls through to HTTP 407.
func (mp *MirrorProxy) tryHandleLoopbackTokenEndpoint(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return false
	}
	if r.URL == nil {
		return false
	}
	localAddr := localAddrFromRequest(r)
	if r.URL.Host != "" && (localAddr == "" || !strings.EqualFold(r.URL.Host, localAddr)) {
		return false
	}
	const prefix = "/_docker_nri_mirror/"
	rest, ok := strings.CutPrefix(r.URL.Path, prefix)
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[2] != "token" {
		return false
	}
	secret := parts[0]
	if len(secret) != len(mp.tokenPathSecret) ||
		subtle.ConstantTimeCompare([]byte(secret), []byte(mp.tokenPathSecret)) != 1 {
		return false
	}
	upstreamHost, err := url.PathUnescape(parts[1])
	if err != nil {
		return false
	}
	upstreamHost = strings.ToLower(strings.TrimSpace(upstreamHost))
	if _, mirrored := mp.interceptHosts[upstreamHost]; !mirrored {
		return false
	}
	mp.handleLocalTokenEndpoint(w, r, upstreamHost, LogicalHostForIntercept(upstreamHost))
	return true
}

func localAddrFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && addr != nil {
		return addr.String()
	}
	return ""
}

func (mp *MirrorProxy) authorized(r *http.Request) bool {
	got := r.Header.Get("Proxy-Authorization")
	if len(got) != len(mp.expectedAuth) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(mp.expectedAuth)) == 1
}

func (mp *MirrorProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port := splitConnectHostPort(r.Host)
	if host == "" {
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	lookupKey := strings.ToLower(host)
	if port != "443" {
		lookupKey = net.JoinHostPort(lookupKey, port)
	}
	target, mirrored := mp.interceptHosts[lookupKey]
	if !mirrored {
		mp.handleBlindConnect(w, r, net.JoinHostPort(host, port))
		return
	}
	mp.handleMirroredConnect(w, r, lookupKey, target)
}

func (mp *MirrorProxy) handleBlindConnect(w http.ResponseWriter, r *http.Request, targetAddr string) {
	upConn, err := mp.dialUpstreamTCP(r.Context(), targetAddr)
	if err != nil {
		http.Error(w, fmt.Sprintf("dial %s: %v", targetAddr, err), http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upConn.Close()
		return
	}

	var src io.Reader = clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		src = io.MultiReader(clientBuf.Reader, clientConn)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := proxyBufferPool.Get()
		defer proxyBufferPool.Put(buf)
		_, _ = io.CopyBuffer(upConn, src, buf)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		buf := proxyBufferPool.Get()
		defer proxyBufferPool.Put(buf)
		_, _ = io.CopyBuffer(clientConn, upConn, buf)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = clientConn.Close()
	_ = upConn.Close()
}

func (mp *MirrorProxy) handleMirroredConnect(w http.ResponseWriter, r *http.Request, interceptHost string, target MirrorTarget) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		return
	}

	baseConn := clientConn
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		baseConn = &prefixedConn{Conn: clientConn, r: io.MultiReader(clientBuf.Reader, clientConn)}
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := interceptHost
			if hello != nil && strings.TrimSpace(hello.ServerName) != "" {
				sni := strings.ToLower(strings.TrimRight(strings.TrimSpace(hello.ServerName), "."))
				if sni == stripPort443(interceptHost) {
					name = interceptHost
				}
			}
			return mp.signer.certForHost(name)
		},
	}
	tlsConn := tls.Server(baseConn, tlsCfg)
	if err := tlsConn.HandshakeContext(r.Context()); err != nil {
		_ = tlsConn.Close()
		return
	}

	ln := newSingleConnListener(tlsConn)
	srv := &http.Server{
		Handler:           mp.ociHandler(interceptHost, target),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	_ = srv.Serve(ln)
}

func (mp *MirrorProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "missing request host", http.StatusBadRequest)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")
	cli, err := mp.upstreamClientForHost(outReq.URL.Host)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream client error: %v", err), http.StatusBadGateway)
		return
	}
	resp, err := cli.Do(outReq)
	if err != nil {
		http.Error(w, fmt.Sprintf("upstream http error: %v", err), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	streamBody(w, resp.Body)
}

func (mp *MirrorProxy) ociHandler(upstreamHost string, target MirrorTarget) http.Handler {
	logicalHost := LogicalHostForIntercept(upstreamHost)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch p {
		case "/v2/", "/v2":
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				mp.writeLocalChallenge(w, r, upstreamHost)
				return
			}
		case mirrorTokenEndpointPath:
			if r.Method == http.MethodGet || r.Method == http.MethodPost {
				mp.handleLocalTokenEndpoint(w, r, upstreamHost, logicalHost)
				return
			}
		default:
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				if repo, kind, ref, ok := ParseOCIV2PullPath(p); ok {
					mp.handleOCIPull(w, r, upstreamHost, logicalHost, target, repo, kind, ref)
					return
				}
			}
		}
		// Any write method (POST/PUT/PATCH/DELETE) or non-pull path bypasses the
		// pull-through mirror and goes directly to the real upstream registry.
		mp.forwardDirectUpstream(w, r, upstreamHost)
	})
}

func (mp *MirrorProxy) writeLocalChallenge(w http.ResponseWriter, r *http.Request, upstreamHost string) {
	mp.writeLocalChallengeRawScope(w, r, upstreamHost, "")
}

func (mp *MirrorProxy) writeLocalChallengeWithScope(w http.ResponseWriter, r *http.Request, upstreamHost, repo string) {
	rawScope := ""
	if repo != "" {
		rawScope = fmt.Sprintf("repository:%s:pull", repo)
	}
	mp.writeLocalChallengeRawScope(w, r, upstreamHost, rawScope)
}

func (mp *MirrorProxy) writeLocalChallengeRawScope(w http.ResponseWriter, r *http.Request, upstreamHost, rawScope string) {
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	realm := fmt.Sprintf("https://%s%s", upstreamHost, mirrorTokenEndpointPath)
	if localAddr := localAddrFromRequest(r); localAddr != "" && mp.tokenPathSecret != "" {
		// Point realm directly at our loopback capability endpoint so clients
		// whose Bearer authorizer does not honor HTTPS_PROXY (notably embedded
		// BuildKit in Moby 27.x) reach the token endpoint over loopback without
		// ever dialing the public upstream registry.
		realm = fmt.Sprintf(
			"http://%s/_docker_nri_mirror/%s/%s/token",
			localAddr, mp.tokenPathSecret, url.PathEscape(upstreamHost),
		)
	}
	chal := fmt.Sprintf(`Bearer realm="%s",service="%s"`, realm, mirrorTokenServiceName)
	if cleanScope := sanitizeChallengeScope(rawScope); cleanScope != "" {
		chal += fmt.Sprintf(`,scope="%s"`, cleanScope)
	}
	w.Header().Set("WWW-Authenticate", chal)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`)
}

func sanitizeChallengeScope(rawScope string) string {
	s := strings.TrimSpace(rawScope)
	if s == "" || strings.ContainsAny(s, "\r\n\x00") {
		return ""
	}
	if !strings.ContainsAny(s, `"\\`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (mp *MirrorProxy) handleLocalTokenEndpoint(w http.ResponseWriter, r *http.Request, upstreamHost, logicalHost string) {
	hasAuthHeader := strings.TrimSpace(r.Header.Get("Authorization")) != ""
	var scopes []string
	var hasPostCreds bool
	var postForm url.Values

	if r.Method == http.MethodPost {
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxTokenFormBytes+1))
		if err != nil || int64(len(raw)) > maxTokenFormBytes {
			writeOCIError(w, http.StatusBadRequest, "INVALID_REQUEST", "token request body too large or unreadable")
			return
		}
		postForm, err = url.ParseQuery(string(raw))
		if err != nil {
			writeOCIError(w, http.StatusBadRequest, "INVALID_REQUEST", "invalid token form payload")
			return
		}
		scopes = postForm["scope"]
		if strings.TrimSpace(postForm.Get("refresh_token")) != "" ||
			strings.TrimSpace(postForm.Get("password")) != "" ||
			strings.TrimSpace(postForm.Get("username")) != "" {
			hasPostCreds = true
		}
	} else {
		scopes = r.URL.Query()["scope"]
	}

	// Defense-in-depth: validate every requested repository scope against
	// policy.allowedRegistries / policy.blockedRegistries using the original
	// logical upstream host before issuing any mirror token.
	if len(mp.cfg.AllowedRegistries) > 0 || len(mp.cfg.BlockedRegistries) > 0 {
		for _, repo := range extractReposFromScopes(scopes) {
			if err := CheckRegistryAllowed(mp.cfg.AllowedRegistries, mp.cfg.BlockedRegistries, logicalHost+"/"+repo); err != nil {
				writeOCIError(w, http.StatusForbidden, "DENIED", err.Error())
				return
			}
		}
	}

	if !hasAuthHeader && !hasPostCreds && isPurePullScopes(scopes) {
		tok, err := mp.mintMirrorToken(logicalHost, defaultLocalTokenTTL)
		if err != nil {
			writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "mint mirror token failed")
			return
		}
		writeTokenJSON(w, tok, int(defaultLocalTokenTTL.Seconds()))
		return
	}

	// Authenticated private pull, docker login, or push scope -> forward
	// authentication directly to the real upstream registry.
	mp.exchangeRealUpstreamAuth(w, r, upstreamHost, postForm)
}

func (mp *MirrorProxy) handleOCIPull(
	w http.ResponseWriter,
	r *http.Request,
	upstreamHost, logicalHost string,
	target MirrorTarget,
	repo, kind, ref string,
) {
	if len(mp.cfg.AllowedRegistries) > 0 || len(mp.cfg.BlockedRegistries) > 0 {
		if err := CheckRegistryAllowed(mp.cfg.AllowedRegistries, mp.cfg.BlockedRegistries, logicalHost+"/"+repo); err != nil {
			writeOCIError(w, http.StatusForbidden, "DENIED", err.Error())
			return
		}
	}

	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader == "" {
		// Always challenge unauthenticated pulls locally (0.1ms loopback) so
		// containerd-snapshotter and BuildKit clients that skip GET /v2/ still
		// present docker-login credentials on the local token endpoint before
		// any request (or private repo name) is sent to the public mirror.
		mp.writeLocalChallengeWithScope(w, r, upstreamHost, repo)
		return
	}
	if bearer, ok := cutPrefixFold(authHeader, "Bearer "); ok {
		bearer = strings.TrimSpace(bearer)
		if strings.HasPrefix(bearer, "u.") {
			mp.forwardDirectUpstream(w, r, upstreamHost)
			return
		}
		if strings.HasPrefix(bearer, "m.") {
			if !mp.verifyMirrorToken(bearer, logicalHost) {
				mp.writeLocalChallengeWithScope(w, r, upstreamHost, repo)
				return
			}
		} else {
			// Client supplied an external/upstream Bearer token directly.
			mp.forwardDirectUpstream(w, r, upstreamHost)
			return
		}
	} else {
		// Client supplied Basic or another explicit Authorization scheme.
		mp.forwardDirectUpstream(w, r, upstreamHost)
		return
	}

	mirrorPath := BuildMirrorOCIV2Path(target, logicalHost, repo, kind, ref)
	mirrorRepo := strings.TrimPrefix(strings.TrimSuffix(mirrorPath, "/"+kind+"/"+ref), "/v2/")
	resp, firstByte, hasFirstByte, err := mp.doMirrorPullWithEmptyRetry(r.Context(), r, target, mirrorPath, mirrorRepo, kind, ref)
	if err == nil && isMirrorSuccessStatus(resp.StatusCode) {
		defer func() { _ = resp.Body.Close() }()
		copyOCIResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		if r.Method != http.MethodHead {
			if hasFirstByte {
				_, _ = w.Write([]byte{firstByte})
			}
			streamBody(w, resp.Body)
		}
		return
	}

	var mirrorStatus int
	var mirrorErrBody []byte
	var mirrorContentType string
	if resp != nil {
		mirrorStatus = resp.StatusCode
		mirrorContentType = resp.Header.Get("Content-Type")
		mirrorErrBody, _ = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}

	if mp.cfg.Fallback {
		if err != nil {
			mp.logf("Mirror pull failed, falling back to upstream upstream=%s mirror=%s repo=%s err=%v",
				logicalHost, target.Prefix(), repo, err)
		} else {
			mp.logf("Mirror pull returned status %d, falling back to upstream upstream=%s mirror=%s repo=%s",
				mirrorStatus, logicalHost, target.Prefix(), repo)
		}
		if fbErr := mp.serveAnonymousUpstream(w, r, upstreamHost, repo); fbErr == nil {
			return
		} else {
			mp.logf("Upstream fallback failed upstream=%s repo=%s err=%v", logicalHost, repo, fbErr)
		}
	}

	if mirrorStatus != 0 {
		if mirrorContentType != "" {
			w.Header().Set("Content-Type", mirrorContentType)
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(mirrorStatus)
		if r.Method != http.MethodHead && len(mirrorErrBody) > 0 {
			_, _ = w.Write(mirrorErrBody)
		}
		return
	}

	writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE",
		fmt.Sprintf("docker-nri registry mirror %s unreachable: %v", target.Prefix(), err))
}

func isMirrorSuccessStatus(code int) bool {
	return code == http.StatusOK || code == http.StatusPartialContent || code == http.StatusNotModified
}

// expectsNonEmptyMirrorBody returns true when a successful GET response for the
// given OCI pull resource must carry at least 1 byte of payload. Harbor Proxy
// Cache can intermittently return HTTP 200 Content-Length: 0 during a cold
// cache race on a newly pulled blob; detecting and retrying avoids propagating
// a spurious empty body that causes containerd/BuildKit to abort with
// "unexpected EOF".
func expectsNonEmptyMirrorBody(r *http.Request, resp *http.Response, kind, ref string) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch resp.StatusCode {
	case http.StatusOK:
		// Always non-empty unless pulling the exact SHA-256 of the empty payload.
	case http.StatusPartialContent:
		rng := strings.TrimSpace(r.Header.Get("Range"))
		if rng != "" && !strings.HasPrefix(strings.ToLower(rng), "bytes=0-") {
			return false
		}
	default:
		return false
	}
	if kind == "manifests" {
		return true
	}
	if kind == "blobs" {
		return !strings.EqualFold(ref, emptySHA256Digest)
	}
	return false
}

// doMirrorPullWithEmptyRetry performs doMirrorRequest and retries briefly when
// a pull-through mirror returns an unexpected 0-byte body on a non-empty OCI
// blob or manifest (Harbor Proxy Cache cold-miss race).
func (mp *MirrorProxy) doMirrorPullWithEmptyRetry(
	ctx context.Context,
	clientReq *http.Request,
	target MirrorTarget,
	mirrorPath, mirrorRepo, kind, ref string,
) (*http.Response, byte, bool, error) {
	delays := []time.Duration{500 * time.Millisecond, 1 * time.Second, 2 * time.Second}
	if mp.cfg.TestMirrorTransport != nil {
		delays = []time.Duration{5 * time.Millisecond, 5 * time.Millisecond, 5 * time.Millisecond}
	}

	for attempt := 0; attempt <= len(delays); attempt++ {
		resp, err := mp.doMirrorRequest(ctx, clientReq, target, mirrorPath, mirrorRepo)
		if err != nil {
			return nil, 0, false, err
		}
		if !isMirrorSuccessStatus(resp.StatusCode) || !expectsNonEmptyMirrorBody(clientReq, resp, kind, ref) {
			return resp, 0, false, nil
		}

		var emptyBody bool
		var firstByte byte
		var hasFirstByte bool
		if resp.ContentLength == 0 {
			emptyBody = true
		} else if resp.ContentLength < 0 {
			// Unknown length (chunked/HTTP2 stream): probe 1 byte to detect 0-byte EOF.
			var probe [1]byte
			for {
				n, rErr := resp.Body.Read(probe[:])
				if n > 0 {
					firstByte = probe[0]
					hasFirstByte = true
					break
				}
				if rErr == io.EOF {
					emptyBody = true
					break
				}
				if rErr != nil {
					_ = resp.Body.Close()
					return nil, 0, false, fmt.Errorf("read mirror response body: %w", rErr)
				}
			}
		}

		if !emptyBody {
			return resp, firstByte, hasFirstByte, nil
		}

		_ = resp.Body.Close()
		if attempt == len(delays) {
			return nil, 0, false, fmt.Errorf("mirror returned empty body for non-empty %s %s", kind, ref)
		}
		mp.logf("Mirror returned empty body on cold %s pull, retrying mirror=%s path=%s attempt=%d",
			kind, target.Host, mirrorPath, attempt+1)
		timer := time.NewTimer(delays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, 0, false, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, 0, false, errors.New("mirror pull retries exhausted")
}

func (mp *MirrorProxy) doMirrorRequest(
	ctx context.Context,
	clientReq *http.Request,
	target MirrorTarget,
	mirrorPath, mirrorRepo string,
) (*http.Response, error) {
	cli, err := mp.mirrorClientForHost(target.Host)
	if err != nil {
		return nil, err
	}
	targetURL := target.Scheme + "://" + target.Host + mirrorPath
	scope := "repository:" + mirrorRepo + ":pull"
	cacheKey := target.Host + "\x00" + scope

	sendOnce := func(authHeader string) (*http.Response, error) {
		req, reqErr := http.NewRequestWithContext(ctx, clientReq.Method, targetURL, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		copyPullRequestHeaders(req.Header, clientReq.Header)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		return cli.Do(req)
	}

	cachedAuth := mp.getCachedToken(mp.mirrorTokens, cacheKey)
	resp, err := sendOnce(cachedAuth)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}

	wwwAuth := resp.Header.Get("WWW-Authenticate")
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()

	if realm, service, chalScope, ok := parseBearerChallenge(wwwAuth); ok {
		if chalScope == "" {
			chalScope = scope
		}
		tok, ttl, tokErr := mp.fetchMirrorBearerToken(ctx, cli, target, realm, service, chalScope)
		if tokErr != nil {
			return nil, tokErr
		}
		bearerHeader := "Bearer " + tok
		mp.putCachedToken(mp.mirrorTokens, cacheKey, bearerHeader, ttl)
		return sendOnce(bearerHeader)
	}

	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(wwwAuth)), "basic") {
		if auth, ok := mp.mirrorAuths[target.Host]; ok && (auth.Username != "" || auth.Password != "") {
			basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(auth.Username+":"+auth.Password))
			mp.putCachedToken(mp.mirrorTokens, cacheKey, basic, defaultLocalTokenTTL)
			return sendOnce(basic)
		}
	}

	// Re-issue without cached auth if the cached token was rejected with no challenge.
	if cachedAuth != "" {
		mp.deleteCachedToken(mp.mirrorTokens, cacheKey)
		return sendOnce("")
	}
	return sendOnce("")
}

func (mp *MirrorProxy) fetchMirrorBearerToken(
	ctx context.Context,
	cli *http.Client,
	target MirrorTarget,
	realm, service, scope string,
) (string, time.Duration, error) {
	u, err := url.Parse(realm)
	if err != nil || u.Host == "" {
		return "", 0, fmt.Errorf("invalid mirror bearer realm %q", realm)
	}
	if err := mp.validateRealmURL(u, target.Scheme == "http" || mp.isInsecureRegistry(u.Host)); err != nil {
		return "", 0, err
	}
	q := u.Query()
	if service != "" {
		q.Set("service", service)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", 0, err
	}
	// Only attach configured mirror credentials when the token realm shares the
	// mirror host (prevents credential exfiltration via malicious realm redirects).
	if sameRegistryHost(u.Host, target.Host) {
		if auth, ok := mp.mirrorAuths[target.Host]; ok {
			if auth.Username != "" || auth.Password != "" {
				req.SetBasicAuth(auth.Username, auth.Password)
			}
		}
	}

	resp, err := cli.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("request mirror bearer token: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err != nil {
		return "", 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("mirror bearer token exchange status %d", resp.StatusCode)
	}
	return parseTokenResponse(body)
}

func (mp *MirrorProxy) serveAnonymousUpstream(w http.ResponseWriter, clientReq *http.Request, upstreamHost, repo string) error {
	ctx := clientReq.Context()
	targetURL := "https://" + upstreamHost + clientReq.URL.RequestURI()
	scope := "repository:" + repo + ":pull"
	cacheKey := upstreamHost + "\x00" + scope

	cli, err := mp.upstreamClientForHost(upstreamHost)
	if err != nil {
		return err
	}
	sendOnce := func(authHeader string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, clientReq.Method, targetURL, nil)
		if err != nil {
			return nil, err
		}
		copyPullRequestHeaders(req.Header, clientReq.Header)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		return cli.Do(req)
	}

	cachedAuth := mp.getCachedToken(mp.anonUpstreamTokens, cacheKey)
	resp, err := sendOnce(cachedAuth)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		wwwAuth := resp.Header.Get("WWW-Authenticate")
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
		_ = resp.Body.Close()

		realm, service, chalScope, ok := parseBearerChallenge(wwwAuth)
		if !ok {
			return errors.New("upstream requires non-bearer authentication")
		}
		if chalScope == "" {
			chalScope = scope
		}
		tok, ttl, tokErr := mp.fetchAnonymousUpstreamToken(ctx, realm, service, chalScope)
		if tokErr != nil {
			return tokErr
		}
		bearerHeader := "Bearer " + tok
		mp.putCachedToken(mp.anonUpstreamTokens, cacheKey, bearerHeader, ttl)
		resp, err = sendOnce(bearerHeader)
		if err != nil {
			return err
		}
	}
	defer func() { _ = resp.Body.Close() }()
	copyOCIResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if clientReq.Method != http.MethodHead {
		streamBody(w, resp.Body)
	}
	return nil
}

func (mp *MirrorProxy) fetchAnonymousUpstreamToken(ctx context.Context, realm, service, scope string) (string, time.Duration, error) {
	u, err := url.Parse(realm)
	if err != nil || u.Host == "" {
		return "", 0, fmt.Errorf("invalid upstream bearer realm %q", realm)
	}
	if err := mp.validateRealmURL(u, mp.isInsecureRegistry(u.Host)); err != nil {
		return "", 0, err
	}
	q := u.Query()
	if service != "" {
		q.Set("service", service)
	}
	if scope != "" {
		q.Set("scope", scope)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", 0, err
	}
	cli, err := mp.upstreamClientForHost(u.Host)
	if err != nil {
		return "", 0, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	if err != nil {
		return "", 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("upstream anonymous token exchange status %d", resp.StatusCode)
	}
	return parseTokenResponse(body)
}

func (mp *MirrorProxy) exchangeRealUpstreamAuth(w http.ResponseWriter, r *http.Request, upstreamHost string, postForm url.Values) {
	chal, err := mp.discoverUpstreamChallenge(r.Context(), upstreamHost)
	if err != nil {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", fmt.Sprintf("contact upstream %s: %v", upstreamHost, err))
		return
	}

	clientAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if chal.noAuth {
		handle, err := mp.storeUpstreamToken("", defaultLocalTokenTTL)
		if err != nil {
			writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "store upstream token failed")
			return
		}
		writeTokenJSON(w, handle, int(defaultLocalTokenTTL.Seconds()))
		return
	}

	if chal.isBasic {
		// Validate Basic credentials against upstream /v2/.
		req, reqErr := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://"+upstreamHost+"/v2/", nil)
		if reqErr != nil {
			writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "build upstream auth check failed")
			return
		}
		if clientAuth != "" {
			req.Header.Set("Authorization", clientAuth)
		}
		cli, cliErr := mp.upstreamClientForHost(upstreamHost)
		if cliErr != nil {
			writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", fmt.Sprintf("upstream client failed: %v", cliErr))
			return
		}
		resp, doErr := cli.Do(req)
		if doErr != nil {
			writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", fmt.Sprintf("upstream auth check failed: %v", doErr))
			return
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			copyResponseHeaders(w.Header(), resp.Header)
			w.WriteHeader(resp.StatusCode)
			_, _ = w.Write(body)
			return
		}
		handle, err := mp.storeUpstreamToken(clientAuth, defaultLocalTokenTTL)
		if err != nil {
			writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "store upstream token failed")
			return
		}
		writeTokenJSON(w, handle, int(defaultLocalTokenTTL.Seconds()))
		return
	}

	u, err := url.Parse(chal.realm)
	if err != nil || u.Host == "" {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", "invalid upstream bearer realm")
		return
	}
	if err := mp.validateRealmURL(u, mp.isInsecureRegistry(u.Host)); err != nil {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", err.Error())
		return
	}

	var upReq *http.Request
	if r.Method == http.MethodPost {
		formCopy := url.Values{}
		for k, vs := range postForm {
			formCopy[k] = append([]string(nil), vs...)
		}
		if chal.service != "" {
			formCopy.Set("service", chal.service)
		} else {
			formCopy.Del("service")
		}
		encoded := formCopy.Encode()
		upReq, err = http.NewRequestWithContext(r.Context(), http.MethodPost, u.String(), strings.NewReader(encoded))
		if err == nil {
			upReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		q := u.Query()
		for k, vs := range r.URL.Query() {
			if k == "service" {
				continue
			}
			for _, v := range vs {
				q.Add(k, v)
			}
		}
		if chal.service != "" {
			q.Set("service", chal.service)
		}
		u.RawQuery = q.Encode()
		upReq, err = http.NewRequestWithContext(r.Context(), http.MethodGet, u.String(), nil)
	}
	if err != nil {
		writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "build upstream token request failed")
		return
	}
	if clientAuth != "" {
		upReq.Header.Set("Authorization", clientAuth)
	}
	if ua := r.Header.Get("User-Agent"); ua != "" {
		upReq.Header.Set("User-Agent", ua)
	}

	cli, err := mp.upstreamClientForHost(u.Host)
	if err != nil {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", fmt.Sprintf("upstream token client failed: %v", err))
		return
	}
	resp, err := cli.Do(upReq)
	if err != nil {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", fmt.Sprintf("upstream token exchange failed: %v", err))
		return
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes))
	_ = resp.Body.Close()
	if readErr != nil {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", "read upstream token response failed")
		return
	}
	if resp.StatusCode != http.StatusOK {
		copyResponseHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	realTok, ttl, err := parseTokenResponse(body)
	if err != nil {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", fmt.Sprintf("parse upstream token response: %v", err))
		return
	}
	handle, err := mp.storeUpstreamToken("Bearer "+realTok, ttl)
	if err != nil {
		writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "store upstream token failed")
		return
	}
	writeTokenJSON(w, handle, int(ttl.Seconds()))
}

func (mp *MirrorProxy) discoverUpstreamChallenge(ctx context.Context, upstreamHost string) (cachedChallenge, error) {
	now := time.Now()
	mp.cacheMu.Lock()
	if c, ok := mp.upstreamChallenges[upstreamHost]; ok && now.Before(c.expires) {
		mp.cacheMu.Unlock()
		return c, nil
	}
	mp.cacheMu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+upstreamHost+"/v2/", nil)
	if err != nil {
		return cachedChallenge{}, err
	}
	cli, err := mp.upstreamClientForHost(upstreamHost)
	if err != nil {
		return cachedChallenge{}, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return cachedChallenge{}, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	_ = resp.Body.Close()

	var chal cachedChallenge
	chal.expires = now.Add(challengeCacheTTL)
	switch resp.StatusCode {
	case http.StatusOK:
		chal.noAuth = true
	case http.StatusUnauthorized:
		wwwAuth := resp.Header.Get("WWW-Authenticate")
		if realm, service, _, ok := parseBearerChallenge(wwwAuth); ok {
			chal.realm = realm
			chal.service = service
		} else if strings.HasPrefix(strings.ToLower(strings.TrimSpace(wwwAuth)), "basic") {
			chal.isBasic = true
		} else {
			return cachedChallenge{}, fmt.Errorf("unsupported upstream WWW-Authenticate %q", wwwAuth)
		}
	default:
		return cachedChallenge{}, fmt.Errorf("unexpected upstream /v2/ status %d", resp.StatusCode)
	}

	mp.cacheMu.Lock()
	if len(mp.upstreamChallenges) >= maxMirrorCacheEntries {
		clear(mp.upstreamChallenges)
	}
	mp.upstreamChallenges[upstreamHost] = chal
	mp.cacheMu.Unlock()
	return chal, nil
}

func (mp *MirrorProxy) forwardDirectUpstream(w http.ResponseWriter, r *http.Request, upstreamHost string) {
	targetURL := "https://" + upstreamHost + r.URL.RequestURI()
	var body io.Reader
	if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		body = r.Body
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, body)
	if err != nil {
		writeOCIError(w, http.StatusInternalServerError, "INTERNAL", "build upstream request failed")
		return
	}
	if r.ContentLength > 0 {
		upReq.ContentLength = r.ContentLength
	}
	copyDirectRequestHeaders(upReq.Header, r.Header)

	// Translate opaque u.<rand> token back to the real upstream Authorization header.
	if authHeader := strings.TrimSpace(r.Header.Get("Authorization")); authHeader != "" {
		if bearer, ok := cutPrefixFold(authHeader, "Bearer "); ok {
			bearer = strings.TrimSpace(bearer)
			if strings.HasPrefix(bearer, "u.") {
				realAuth, found := mp.lookupUpstreamToken(bearer)
				if !found {
					mp.writeLocalChallengeRawScope(w, r, upstreamHost, directChallengeScopeForRequest(r, true))
					return
				}
				if realAuth == "" {
					upReq.Header.Del("Authorization")
				} else {
					upReq.Header.Set("Authorization", realAuth)
				}
			} else if strings.HasPrefix(bearer, "m.") {
				// Mirror token cannot be used on write/non-pull endpoints; force re-auth
				// with push scope so docker push / buildx push obtains a push-capable token.
				mp.writeLocalChallengeRawScope(w, r, upstreamHost, directChallengeScopeForRequest(r, false))
				return
			}
		}
	}

	cli, err := mp.upstreamClientForHost(upstreamHost)
	if err != nil {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", fmt.Sprintf("upstream %s client error: %v", upstreamHost, err))
		return
	}
	resp, err := cli.Do(upReq)
	if err != nil {
		writeOCIError(w, http.StatusBadGateway, "UNAVAILABLE", fmt.Sprintf("upstream %s error: %v", upstreamHost, err))
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized {
		// Re-issue local challenge preserving any upstream WWW-Authenticate scope
		// (e.g. "repository:org/app:pull,push") so dockerd/BuildKit exchanges
		// credentials through our local token endpoint with the required scope.
		_, _, chalScope, _ := parseBearerChallenge(resp.Header.Get("WWW-Authenticate"))
		mp.writeLocalChallengeRawScope(w, r, upstreamHost, chalScope)
		return
	}
	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		streamBody(w, resp.Body)
	}
}

// directChallengeScopeForRequest derives the WWW-Authenticate scope for a
// request rejected locally in forwardDirectUpstream before reaching upstream.
// Write/non-pull endpoints request "repository:<repo>:pull,push" (plus any
// cross-repo blob-mount "?from=<repo>" pull scope); GET/HEAD pull paths with an
// expired u. token request "repository:<repo>:pull" when allowPullScope is true.
func directChallengeScopeForRequest(r *http.Request, allowPullScope bool) string {
	if r == nil || r.URL == nil {
		return ""
	}
	if allowPullScope && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		if repo, _, _, ok := ParseOCIV2PullPath(r.URL.Path); ok {
			return "repository:" + repo + ":pull"
		}
	}
	repo, ok := extractOCIV2Repo(r.URL.Path)
	if !ok {
		return ""
	}
	scope := "repository:" + repo + ":pull,push"
	if r.Method == http.MethodPost &&
		(strings.HasSuffix(r.URL.Path, "/blobs/uploads/") || strings.HasSuffix(r.URL.Path, "/blobs/uploads")) {
		if fromRepo := strings.TrimSpace(r.URL.Query().Get("from")); fromRepo != "" && fromRepo != repo && isValidOCIRepoName(fromRepo) {
			scope += " repository:" + fromRepo + ":pull"
		}
	}
	return scope
}

func extractOCIV2Repo(rawPath string) (string, bool) {
	rest, hasPrefix := strings.CutPrefix(rawPath, "/v2/")
	if !hasPrefix || rest == "" || strings.ContainsAny(rest, "?#\r\n\x00\\") {
		return "", false
	}
	var repo string
	switch {
	case strings.HasSuffix(rest, "/blobs/uploads/"):
		repo = strings.TrimSuffix(rest, "/blobs/uploads/")
	case strings.HasSuffix(rest, "/blobs/uploads"):
		repo = strings.TrimSuffix(rest, "/blobs/uploads")
	default:
		if idx := strings.LastIndex(rest, "/blobs/uploads/"); idx > 0 {
			tail := rest[idx+len("/blobs/uploads/"):]
			if tail != "" && tail != "." && tail != ".." && !strings.Contains(tail, "/") {
				repo = rest[:idx]
			}
		}
		if repo == "" {
			if lastSlash := strings.LastIndexByte(rest, '/'); lastSlash > 0 && lastSlash < len(rest)-1 {
				ref := rest[lastSlash+1:]
				beforeRef := rest[:lastSlash]
				if kindSlash := strings.LastIndexByte(beforeRef, '/'); kindSlash > 0 {
					kind := beforeRef[kindSlash+1:]
					switch kind {
					case "manifests", "blobs", "tags", "referrers":
						if ref != "." && ref != ".." {
							repo = beforeRef[:kindSlash]
						}
					}
				}
			}
		}
	}
	if !isValidOCIRepoName(repo) {
		return "", false
	}
	return repo, true
}

func isValidOCIRepoName(repo string) bool {
	if repo == "" || strings.ContainsAny(repo, "?#\"\\\r\n\t ") {
		return false
	}
	for seg := range strings.SplitSeq(repo, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func (mp *MirrorProxy) upstreamClientForHost(hostPort string) (*http.Client, error) {
	if mp.cfg.TestUpstreamTransport != nil {
		return mp.upstreamClient, nil
	}
	key := strings.ToLower(strings.TrimSpace(hostPort))
	if key == "" {
		return mp.upstreamClient, nil
	}
	mp.upstreamMu.RLock()
	if cli, ok := mp.upstreamClients[key]; ok {
		mp.upstreamMu.RUnlock()
		return cli, nil
	}
	mp.upstreamMu.RUnlock()

	mp.upstreamMu.Lock()
	defer mp.upstreamMu.Unlock()
	if cli, ok := mp.upstreamClients[key]; ok {
		return cli, nil
	}

	tlsCfg, err := mp.buildRegistryTLSConfig(key)
	if err != nil {
		return nil, err
	}
	dialFn := mp.cfg.TestDialContext
	if dialFn == nil {
		dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = dialer.DialContext
	}
	rt := &http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if mp.proxyFunc == nil {
				return nil, nil
			}
			return mp.proxyFunc(req.URL)
		},
		DialContext:           dialFn,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		DisableCompression:    true,
	}
	cli := &http.Client{
		Transport:     rt,
		CheckRedirect: stripAuthOnCrossHostRedirect,
	}
	mp.upstreamClients[key] = cli
	return cli, nil
}

func (mp *MirrorProxy) mirrorClientForHost(mirrorHost string) (*http.Client, error) {
	mp.mirrorMu.RLock()
	if cli, ok := mp.mirrorClients[mirrorHost]; ok {
		mp.mirrorMu.RUnlock()
		return cli, nil
	}
	mp.mirrorMu.RUnlock()

	mp.mirrorMu.Lock()
	defer mp.mirrorMu.Unlock()
	if cli, ok := mp.mirrorClients[mirrorHost]; ok {
		return cli, nil
	}

	var rt http.RoundTripper
	if mp.cfg.TestMirrorTransport != nil {
		rt = mp.cfg.TestMirrorTransport
	} else {
		tlsCfg, err := mp.buildRegistryTLSConfig(mirrorHost)
		if err != nil {
			return nil, err
		}
		dialFn := mp.cfg.TestDialContext
		if dialFn == nil {
			dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
			dialFn = dialer.DialContext
		}
		rt = &http.Transport{
			Proxy: func(req *http.Request) (*url.URL, error) {
				if mp.proxyFunc == nil {
					return nil, nil
				}
				return mp.proxyFunc(req.URL)
			},
			DialContext:           dialFn,
			TLSClientConfig:       tlsCfg,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			DisableCompression:    true,
		}
	}
	cli := &http.Client{
		Transport:     rt,
		CheckRedirect: stripAuthOnCrossHostRedirect,
	}
	mp.mirrorClients[mirrorHost] = cli
	return cli, nil
}

func (mp *MirrorProxy) isInsecureRegistry(hostPort string) bool {
	return isHostInsecureRegistry(hostPort, mp.cfg.InsecureRegistries)
}

func isHostInsecureRegistry(hostPort string, insecureRegistries []string) bool {
	if len(insecureRegistries) == 0 {
		return false
	}
	target := normalizeInsecureHost(hostPort)
	if target == "" {
		return false
	}
	targetNo443 := stripPort443(target)
	targetNo80 := hostWithoutDefaultPort(target, "80")
	targetCanon := canonicalizeRegistryHost(target)

	hostOnly := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		hostOnly = h
	}
	hostOnly = strings.Trim(hostOnly, "[]")
	targetIP, hasIP := netip.ParseAddr(hostOnly)
	if hasIP == nil {
		targetIP = targetIP.Unmap()
	}

	for _, raw := range insecureRegistries {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(trimmed); err == nil {
			if hasIP == nil && pfx.Contains(targetIP) {
				return true
			}
			continue
		}
		nh := normalizeInsecureHost(trimmed)
		if nh == "" {
			continue
		}
		if nh == target || stripPort443(nh) == targetNo443 || hostWithoutDefaultPort(nh, "80") == targetNo80 {
			return true
		}
		if canonicalizeRegistryHost(nh) == canonicalDockerHubHost && targetCanon == canonicalDockerHubHost {
			return true
		}
	}
	return false
}

func (mp *MirrorProxy) buildRegistryTLSConfig(hostPort string) (*tls.Config, error) {
	var ignoreCA *x509.Certificate
	if mp.signer != nil {
		ignoreCA = mp.signer.caCert
	}
	var roots []string
	if mp.customCertsDir != "" {
		roots = append(roots, mp.customCertsDir)
	}
	if mp.certsDir != "" && filepath.Clean(mp.certsDir) != filepath.Clean(mp.customCertsDir) {
		roots = append(roots, mp.certsDir)
	}
	return buildRegistryTLSConfigFromDirs(roots, hostPort, mp.isInsecureRegistry(hostPort), ignoreCA)
}

func buildMirrorTLSConfig(certsDir, mirrorHost string) (*tls.Config, error) {
	var roots []string
	if strings.TrimSpace(certsDir) != "" {
		roots = []string{certsDir}
	}
	return buildRegistryTLSConfigFromDirs(roots, mirrorHost, false, nil)
}

func buildRegistryTLSConfigFromDirs(certsRoots []string, hostPort string, insecure bool, ignoreCA *x509.Certificate) (*tls.Config, error) {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		RootCAs:            pool,
		InsecureSkipVerify: insecure, //nolint:gosec // explicitly configured via daemon.insecureRegistries
	}
	if len(certsRoots) == 0 {
		return tlsCfg, nil
	}

	var candHosts []string
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h != "" && !slices.Contains(candHosts, h) {
			candHosts = append(candHosts, h)
		}
	}
	addHost(hostPort)
	addHost(hostWithoutDefaultPort(hostPort, "443"))
	if canonicalizeRegistryHost(hostPort) == canonicalDockerHubHost {
		addHost(canonicalDockerHubHost)
	}

	seenClientLeaf := map[string]struct{}{}
	for _, root := range certsRoots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		for _, ch := range candHosts {
			dir := filepath.Join(root, ch)
			entries, rErr := os.ReadDir(dir)
			if rErr != nil {
				continue
			}
			var certFiles, keyFiles, pemFiles []string
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				name := e.Name()
				ext := strings.ToLower(filepath.Ext(name))
				full := filepath.Join(dir, name)
				switch ext {
				case ".crt":
					if pemBytes, err := readLimitedFile(full, 4<<20); err == nil {
						appendCertsIgnoringCA(pool, pemBytes, ignoreCA)
					}
				case ".pem":
					pemFiles = append(pemFiles, full)
				case ".cert":
					certFiles = append(certFiles, full)
				case ".key":
					keyFiles = append(keyFiles, full)
				}
			}
			for _, pf := range pemFiles {
				base := strings.TrimSuffix(pf, filepath.Ext(pf))
				if slices.Contains(keyFiles, base+".key") {
					certFiles = append(certFiles, pf)
					continue
				}
				if pemBytes, err := readLimitedFile(pf, 4<<20); err == nil {
					appendCertsIgnoringCA(pool, pemBytes, ignoreCA)
				}
			}
			for _, cf := range certFiles {
				base := strings.TrimSuffix(cf, filepath.Ext(cf))
				kf := base + ".key"
				if slices.Contains(keyFiles, kf) {
					if pair, err := tls.LoadX509KeyPair(cf, kf); err == nil && len(pair.Certificate) > 0 {
						leafKey := string(pair.Certificate[0])
						if _, dup := seenClientLeaf[leafKey]; !dup {
							seenClientLeaf[leafKey] = struct{}{}
							tlsCfg.Certificates = append(tlsCfg.Certificates, pair)
						}
					}
				}
			}
		}
	}
	return tlsCfg, nil
}

func appendCertsIgnoringCA(pool *x509.CertPool, pemBytes []byte, ignoreCA *x509.Certificate) {
	rest := pemBytes
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if ignoreCA != nil && bytes.Equal(block.Bytes, ignoreCA.Raw) {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		if ignoreCA != nil && bytes.Equal(cert.Raw, ignoreCA.Raw) {
			continue
		}
		pool.AddCert(cert)
	}
}

func (mp *MirrorProxy) dialUpstreamTCP(ctx context.Context, targetAddr string) (net.Conn, error) {
	dialFn := mp.cfg.TestDialContext
	if dialFn == nil {
		dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = dialer.DialContext
	}
	if mp.proxyFunc != nil {
		if proxyURL, err := mp.proxyFunc(&url.URL{Scheme: "https", Host: targetAddr}); err == nil && proxyURL != nil && proxyURL.Host != "" {
			return dialViaHTTPProxy(ctx, dialFn, proxyURL, targetAddr)
		}
	}
	return dialFn(ctx, "tcp", targetAddr)
}

func dialViaHTTPProxy(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	proxyURL *url.URL,
	targetAddr string,
) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		if strings.EqualFold(proxyURL.Scheme, "https") {
			proxyAddr = net.JoinHostPort(proxyAddr, "443")
		} else {
			proxyAddr = net.JoinHostPort(proxyAddr, "80")
		}
	}
	conn, err := dialFn(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream proxy %s: %w", proxyAddr, err)
	}
	if strings.EqualFold(proxyURL.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: proxyURL.Hostname(),
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("handshake upstream proxy %s: %w", proxyAddr, err)
		}
		conn = tlsConn
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if proxyURL.User != nil {
		pass, _ := proxyURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + pass))
		req.Header.Set("Proxy-Authorization", "Basic "+cred)
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write CONNECT to upstream proxy: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT response from upstream proxy: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream proxy CONNECT %s rejected with status %d", targetAddr, resp.StatusCode)
	}
	if br.Buffered() > 0 {
		return &prefixedConn{Conn: conn, r: io.MultiReader(br, conn)}, nil
	}
	return conn, nil
}

func (mp *MirrorProxy) validateRealmURL(u *url.URL, allowHTTP bool) error {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && (!allowHTTP || scheme != "http") {
		return fmt.Errorf("disallowed token realm scheme %q", u.Scheme)
	}
	if mp.cfg.TestAllowLoopback {
		return nil
	}
	host := strings.ToLower(strings.TrimRight(u.Hostname(), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return fmt.Errorf("disallowed loopback token realm host %q", u.Host)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("disallowed token realm IP %q", u.Host)
		}
		if ip == netip.MustParseAddr("100.100.100.200") || ip == netip.MustParseAddr("fd00:ec2::254") {
			return fmt.Errorf("disallowed metadata token realm IP %q", u.Host)
		}
	}
	return nil
}

type mirrorTokenPayload struct {
	Host string `json:"h"`
	Exp  int64  `json:"e"`
}

func (mp *MirrorProxy) mintMirrorToken(logicalHost string, ttl time.Duration) (string, error) {
	p := mirrorTokenPayload{
		Host: logicalHost,
		Exp:  time.Now().Add(ttl).Unix(),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, mp.hmacKey)
	_, _ = mac.Write([]byte(enc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return "m." + enc + "." + sig, nil
}

func (mp *MirrorProxy) verifyMirrorToken(tok, wantLogicalHost string) bool {
	rest, ok := strings.CutPrefix(tok, "m.")
	if !ok {
		return false
	}
	enc, sig, ok := strings.Cut(rest, ".")
	if !ok || enc == "" || sig == "" {
		return false
	}
	mac := hmac.New(sha256.New, mp.hmacKey)
	_, _ = mac.Write([]byte(enc))
	wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if len(sig) != len(wantSig) || subtle.ConstantTimeCompare([]byte(sig), []byte(wantSig)) != 1 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return false
	}
	var p mirrorTokenPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return false
	}
	return p.Host == wantLogicalHost && time.Now().Unix() <= p.Exp
}

func (mp *MirrorProxy) storeUpstreamToken(authHeader string, ttl time.Duration) (string, error) {
	randHex, err := GenerateRandomHexToken(16)
	if err != nil {
		return "", err
	}
	handle := "u." + randHex
	mp.putCachedToken(mp.upstreamTokens, handle, authHeader, ttl)
	return handle, nil
}

func (mp *MirrorProxy) lookupUpstreamToken(handle string) (string, bool) {
	now := time.Now()
	mp.cacheMu.Lock()
	defer mp.cacheMu.Unlock()
	v, ok := mp.upstreamTokens[handle]
	if !ok {
		return "", false
	}
	if now.After(v.expiresAt) {
		delete(mp.upstreamTokens, handle)
		return "", false
	}
	return v.authHeader, true
}

func (mp *MirrorProxy) getCachedToken(cache map[string]cachedAuthValue, key string) string {
	now := time.Now()
	mp.cacheMu.Lock()
	defer mp.cacheMu.Unlock()
	v, ok := cache[key]
	if !ok {
		return ""
	}
	if now.After(v.expiresAt) {
		delete(cache, key)
		return ""
	}
	return v.authHeader
}

func (mp *MirrorProxy) putCachedToken(cache map[string]cachedAuthValue, key, val string, ttl time.Duration) {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	if ttl > 10*time.Minute {
		ttl = 10 * time.Minute
	}
	now := time.Now()
	mp.cacheMu.Lock()
	defer mp.cacheMu.Unlock()
	if len(cache) >= maxMirrorCacheEntries {
		for k, v := range cache {
			if now.After(v.expiresAt) {
				delete(cache, k)
			}
		}
		if len(cache) >= maxMirrorCacheEntries {
			clear(cache)
		}
	}
	cache[key] = cachedAuthValue{
		authHeader: val,
		expiresAt:  now.Add(ttl),
	}
}

func (mp *MirrorProxy) deleteCachedToken(cache map[string]cachedAuthValue, key string) {
	mp.cacheMu.Lock()
	delete(cache, key)
	mp.cacheMu.Unlock()
}

func buildUpstreamProxyFunc(proxyEnv []string) func(*url.URL) (*url.URL, error) {
	if len(proxyEnv) == 0 {
		return nil
	}
	var cfg httpproxy.Config
	for _, kv := range proxyEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "HTTP_PROXY":
			cfg.HTTPProxy = v
		case "http_proxy":
			if cfg.HTTPProxy == "" {
				cfg.HTTPProxy = v
			}
		case "HTTPS_PROXY":
			cfg.HTTPSProxy = v
		case "https_proxy":
			if cfg.HTTPSProxy == "" {
				cfg.HTTPSProxy = v
			}
		case "NO_PROXY":
			cfg.NoProxy = v
		case "no_proxy":
			if cfg.NoProxy == "" {
				cfg.NoProxy = v
			}
		}
	}
	if cfg.HTTPProxy == "" && cfg.HTTPSProxy == "" {
		return nil
	}
	return cfg.ProxyFunc()
}

func stripAuthOnCrossHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) > 0 && !sameRegistryHost(req.URL.Host, via[0].URL.Host) {
		req.Header.Del("Authorization")
	}
	return nil
}

func sameRegistryHost(a, b string) bool {
	na := strings.ToLower(hostWithoutDefaultPort(strings.TrimRight(a, "."), "443"))
	nb := strings.ToLower(hostWithoutDefaultPort(strings.TrimRight(b, "."), "443"))
	return na != "" && na == nb
}

func splitConnectHostPort(hostPort string) (host, port string) {
	if h, p, err := net.SplitHostPort(hostPort); err == nil {
		return strings.Trim(h, "[]"), p
	}
	return strings.Trim(hostPort, "[]"), "443"
}

func stripPort443(hostPort string) string {
	return strings.ToLower(hostWithoutDefaultPort(hostPort, "443"))
}

func isPurePullScopes(scopes []string) bool {
	if len(scopes) == 0 {
		return false
	}
	for _, raw := range scopes {
		for item := range strings.FieldsSeq(raw) {
			parts := strings.Split(item, ":")
			if len(parts) < 3 || parts[0] != "repository" {
				return false
			}
			actions := parts[len(parts)-1]
			repo := strings.Join(parts[1:len(parts)-1], ":")
			if repo == "" || actions != "pull" {
				return false
			}
		}
	}
	return true
}

func extractReposFromScopes(scopes []string) []string {
	var repos []string
	for _, raw := range scopes {
		for item := range strings.FieldsSeq(raw) {
			parts := strings.Split(item, ":")
			if len(parts) >= 3 && parts[0] == "repository" {
				repo := strings.Join(parts[1:len(parts)-1], ":")
				if repo != "" {
					repos = append(repos, repo)
				}
			}
		}
	}
	return repos
}

func parseBearerChallenge(header string) (realm, service, scope string, ok bool) {
	trimmed := strings.TrimSpace(header)
	rest, isBearer := cutPrefixFold(trimmed, "Bearer ")
	if !isBearer {
		return "", "", "", false
	}
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, " \t,")
		if rest == "" {
			break
		}
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(rest[:eq]))
		rest = strings.TrimLeft(rest[eq+1:], " \t")
		var val string
		if strings.HasPrefix(rest, `"`) {
			rest = rest[1:]
			var sb strings.Builder
			escaped := false
			closed := false
			for i := 0; i < len(rest); i++ {
				c := rest[i]
				if escaped {
					sb.WriteByte(c)
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == '"' {
					rest = rest[i+1:]
					closed = true
					break
				}
				sb.WriteByte(c)
			}
			if !closed {
				rest = ""
			}
			val = sb.String()
		} else {
			if comma := strings.IndexByte(rest, ','); comma >= 0 {
				val = strings.TrimSpace(rest[:comma])
				rest = rest[comma+1:]
			} else {
				val = strings.TrimSpace(rest)
				rest = ""
			}
		}
		switch key {
		case "realm":
			realm = val
		case "service":
			service = val
		case "scope":
			scope = val
		}
	}
	return realm, service, scope, realm != ""
}

func parseTokenResponse(body []byte) (string, time.Duration, error) {
	var resp struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", 0, err
	}
	tok := strings.TrimSpace(resp.Token)
	if tok == "" {
		tok = strings.TrimSpace(resp.AccessToken)
	}
	if tok == "" {
		return "", 0, errors.New("empty token in registry auth response")
	}
	ttl := 60 * time.Second
	if resp.ExpiresIn > 30 {
		ttl = time.Duration(resp.ExpiresIn-15) * time.Second
	} else if resp.ExpiresIn > 0 {
		ttl = time.Duration(resp.ExpiresIn) * time.Second
	}
	return tok, ttl, nil
}

func writeTokenJSON(w http.ResponseWriter, tok string, expiresIn int) {
	if expiresIn <= 0 {
		expiresIn = 300
	}
	payload := struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		IssuedAt    string `json:"issued_at"`
	}{
		Token:       tok,
		AccessToken: tok,
		ExpiresIn:   expiresIn,
		IssuedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeOCIError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]string{{"code": code, "message": msg}},
	})
}

func copyPullRequestHeaders(dst, src http.Header) {
	for _, key := range []string{"Accept", "Range", "If-None-Match", "If-Modified-Since", "User-Agent"} {
		for _, v := range src.Values(key) {
			dst.Add(key, v)
		}
	}
}

func copyDirectRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyOCIResponseHeaders(dst, src http.Header) {
	for _, key := range []string{
		"Content-Type",
		"Content-Length",
		"Docker-Content-Digest",
		"Docker-Distribution-Api-Version",
		"Etag",
		"Accept-Ranges",
		"Content-Range",
		"Cache-Control",
		"Last-Modified",
	} {
		for _, v := range src.Values(key) {
			dst.Add(key, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func streamBody(w io.Writer, r io.Reader) {
	buf := proxyBufferPool.Get()
	defer proxyBufferPool.Put(buf)
	_, _ = io.CopyBuffer(w, r, buf)
}

type prefixedConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

type singleConnListener struct {
	connCh chan net.Conn
	doneCh chan struct{}
	once   sync.Once
	addr   net.Addr
}

func newSingleConnListener(conn net.Conn) *singleConnListener {
	ln := &singleConnListener{
		connCh: make(chan net.Conn, 1),
		doneCh: make(chan struct{}),
		addr:   conn.LocalAddr(),
	}
	ln.connCh <- &closeNotifyConn{
		Conn: conn,
		onClose: func() {
			_ = ln.Close()
		},
	}
	return ln
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.connCh:
		return c, nil
	case <-l.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *singleConnListener) Close() error {
	l.once.Do(func() { close(l.doneCh) })
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.addr
}

type closeNotifyConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *closeNotifyConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// overrideDockerdProxyEnv replaces any proxy environment variables in env so
// dockerd routes all registry traffic through its local per-Pod --mirror-proxy
// (which in turn chains the original Pod/cluster ProxyEnv), and optionally sets
// SSL_CERT_FILE to dockerd's private Name-Constrained mirror CA bundle.
func overrideDockerdProxyEnv(env []string, proxyURL, sslCertFile string) []string {
	out := make([]string, 0, len(env)+7)
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy":
			continue
		case "SSL_CERT_FILE":
			if sslCertFile != "" {
				continue
			}
			out = append(out, kv)
		default:
			out = append(out, kv)
		}
	}
	noProxy := "localhost,127.0.0.1,::1"
	out = append(out,
		"HTTP_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"https_proxy="+proxyURL,
		"NO_PROXY="+noProxy,
		"no_proxy="+noProxy,
	)
	if sslCertFile != "" {
		out = append(out, "SSL_CERT_FILE="+sslCertFile)
	}
	return out
}

// ParseMirrorProxyPort parses a "<port>\n" handshake line emitted by --mirror-proxy.
func ParseMirrorProxyPort(raw string) (int, error) {
	port, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid mirror proxy port %q", raw)
	}
	return port, nil
}
