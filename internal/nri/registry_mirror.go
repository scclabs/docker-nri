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
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const (
	canonicalDockerHubHost = "docker.io"
	dockerHubRegistryHost  = "registry-1.docker.io"
	dockerHubIndexHost     = "index.docker.io"
)

// MirrorTarget is a validated, normalized pull-through registry mirror target
// (for example, Scheme="https", Host="cr.example.com:7443", PathPrefix="proxy/nvcr.io").
type MirrorTarget struct {
	Scheme     string `json:"scheme"`
	Host       string `json:"host"`
	PathPrefix string `json:"pathPrefix,omitempty"`
}

// Prefix returns "host" or "host/pathPrefix" without scheme or trailing slash.
func (t MirrorTarget) Prefix() string {
	if t.PathPrefix == "" {
		return t.Host
	}
	return t.Host + "/" + t.PathPrefix
}

// RegistryMirrorsConfig represents daemon.registryMirrors in RuntimeConfig and
// supports both:
//   - Map form (aligned with devbox defaults.registryMirrors):
//     {"docker.io": "cr.example.com/proxy/docker.io", "nvcr.io": "cr.example.com/proxy/nvcr.io"}
//   - Legacy v0.4 slice form (Docker Hub mirror URLs written directly to daemon.json):
//     ["https://mirror-a.local", "https://mirror-b.local"]
type RegistryMirrorsConfig struct {
	LegacyURLs []string
	ByHost     map[string]string
}

// UnmarshalJSON decodes either a JSON array of mirror URLs (legacy v0.4 format)
// or a JSON object mapping upstream registry hostnames to pull-through mirror prefixes.
func (c *RegistryMirrorsConfig) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*c = RegistryMirrorsConfig{}
		return nil
	}
	switch trimmed[0] {
	case '[':
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return fmt.Errorf("docker-nri: parse daemon.registryMirrors array: %w", err)
		}
		*c = RegistryMirrorsConfig{LegacyURLs: list}
		return nil
	case '{':
		var m map[string]string
		if err := json.Unmarshal(trimmed, &m); err != nil {
			return fmt.Errorf("docker-nri: parse daemon.registryMirrors map: %w", err)
		}
		*c = RegistryMirrorsConfig{ByHost: m}
		return nil
	default:
		return fmt.Errorf("docker-nri: invalid daemon.registryMirrors: expected JSON array of URLs or object mapping <host> to <mirror>")
	}
}

// MarshalJSON encodes ByHost as a JSON object when present, otherwise encodes
// LegacyURLs as a JSON array (preserving v0.4 policy.json compatibility).
func (c RegistryMirrorsConfig) MarshalJSON() ([]byte, error) {
	if len(c.ByHost) > 0 {
		return json.Marshal(c.ByHost)
	}
	if len(c.LegacyURLs) > 0 {
		return json.Marshal(c.LegacyURLs)
	}
	return []byte("[]"), nil
}

// HasHostMirrors reports whether per-upstream host mirror mappings are configured.
func (c RegistryMirrorsConfig) HasHostMirrors() bool {
	for k, v := range c.ByHost {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// HasDockerHubMirror reports whether ByHost explicitly maps Docker Hub.
func (c RegistryMirrorsConfig) HasDockerHubMirror() bool {
	for rawHost, rawMirror := range c.ByHost {
		if strings.TrimSpace(rawHost) == "" || strings.TrimSpace(rawMirror) == "" {
			continue
		}
		if norm, err := NormalizeMirrorSourceHost(rawHost); err == nil && norm == canonicalDockerHubHost {
			return true
		}
	}
	return false
}

// NormalizeAndValidate validates either LegacyURLs or ByHost and returns the
// canonical upstream-host -> MirrorTarget map when ByHost is populated.
func (c *RegistryMirrorsConfig) NormalizeAndValidate(insecureRegistries []string) (map[string]MirrorTarget, error) {
	if c == nil {
		return nil, nil
	}
	if len(c.LegacyURLs) > 0 && len(c.ByHost) > 0 {
		return nil, fmt.Errorf("docker-nri: daemon.registryMirrors cannot combine array and map forms")
	}
	for _, raw := range c.LegacyURLs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		u, err := url.Parse(trimmed)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("docker-nri: invalid daemon.registryMirrors URL %q", raw)
		}
	}
	if len(c.ByHost) == 0 {
		return nil, nil
	}

	insecureSet := make(map[string]struct{}, len(insecureRegistries))
	for _, raw := range insecureRegistries {
		if h := normalizeInsecureHost(raw); h != "" {
			insecureSet[h] = struct{}{}
		}
	}

	keys := make([]string, 0, len(c.ByHost))
	for k := range c.ByHost {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	targets := make(map[string]MirrorTarget, len(c.ByHost))
	normalizedRaw := make(map[string]string, len(c.ByHost))
	for _, rawHost := range keys {
		rawMirror := c.ByHost[rawHost]
		if strings.TrimSpace(rawHost) == "" && strings.TrimSpace(rawMirror) == "" {
			continue
		}
		normHost, err := NormalizeMirrorSourceHost(rawHost)
		if err != nil {
			return nil, fmt.Errorf("docker-nri: daemon.registryMirrors: %w", err)
		}
		target, err := NormalizeMirrorTarget(normHost, rawMirror, insecureSet)
		if err != nil {
			return nil, fmt.Errorf("docker-nri: daemon.registryMirrors: %w", err)
		}
		if prev, dup := targets[normHost]; dup && prev != target {
			return nil, fmt.Errorf("docker-nri: daemon.registryMirrors has conflicting targets for %q (%q vs %q)",
				normHost, prev.Prefix(), target.Prefix())
		}
		targets[normHost] = target
		if target.Scheme == "http" {
			normalizedRaw[normHost] = "http://" + target.Prefix()
		} else {
			normalizedRaw[normHost] = target.Prefix()
		}
	}

	// Reject chained mirrors where one entry's target host is another entry's
	// intercepted upstream host (would cause TLS CA overlap or redirect loops).
	for srcHost, target := range targets {
		targetCanon := canonicalizeRegistryHost(target.Host)
		if _, chained := targets[targetCanon]; chained {
			return nil, fmt.Errorf("docker-nri: daemon.registryMirrors target host %q for %q cannot also be a mirrored upstream host",
				target.Host, srcHost)
		}
	}

	if len(targets) == 0 {
		return nil, nil
	}
	c.ByHost = normalizedRaw
	return targets, nil
}

// NormalizeMirrorSourceHost validates and normalizes an upstream registry host
// key to match devbox's defaults.registryMirrors semantics.
func NormalizeMirrorSourceHost(rawHost string) (string, error) {
	h := strings.TrimSpace(rawHost)
	if h == "" || strings.Contains(h, "://") || strings.Contains(h, "/") ||
		strings.Contains(h, "*") || hasWhitespaceOrControl(h) {
		return "", fmt.Errorf("invalid registry mirror source host %q", rawHost)
	}
	norm := canonicalizeRegistryHost(h)
	if norm == "" {
		return "", fmt.Errorf("invalid registry mirror source host %q", rawHost)
	}
	if err := validateRegistryHostPort(norm); err != nil {
		return "", fmt.Errorf("invalid registry mirror source host %q: %w", rawHost, err)
	}
	return norm, nil
}

// NormalizeMirrorTarget validates and normalizes a pull-through mirror target
// (for example "cr.example.com:7443/proxy/nvcr.io" or "https://cr.example.com/proxy/docker.io/").
func NormalizeMirrorTarget(normSourceHost, rawMirror string, insecureSet map[string]struct{}) (MirrorTarget, error) {
	m := strings.TrimSpace(rawMirror)
	if m == "" || hasWhitespaceOrControl(m) {
		return MirrorTarget{}, fmt.Errorf("invalid registry mirror target %q for %q", rawMirror, normSourceHost)
	}

	scheme := "https"
	if rest, ok := cutPrefixFold(m, "http://"); ok {
		scheme = "http"
		m = rest
	} else if rest, ok := cutPrefixFold(m, "https://"); ok {
		m = rest
	}

	m = strings.TrimRight(m, "/")
	if m == "" || strings.Contains(m, "://") || strings.Contains(m, "..") ||
		strings.ContainsAny(m, "?#@*\\") || hasWhitespaceOrControl(m) {
		return MirrorTarget{}, fmt.Errorf("invalid registry mirror target %q for %q", rawMirror, normSourceHost)
	}

	rawMirrorHost, rawPrefix, _ := strings.Cut(m, "/")
	mirrorHost := strings.ToLower(strings.TrimRight(strings.TrimSpace(rawMirrorHost), "."))
	if h, p, err := net.SplitHostPort(mirrorHost); err == nil {
		mirrorHost = net.JoinHostPort(strings.TrimRight(h, "."), p)
	}
	if err := validateRegistryHostPort(mirrorHost); err != nil {
		return MirrorTarget{}, fmt.Errorf("invalid registry mirror target %q for %q: %w", rawMirror, normSourceHost, err)
	}
	if isLoopbackOrUnspecifiedHost(mirrorHost) {
		return MirrorTarget{}, fmt.Errorf("invalid registry mirror target %q for %q: loopback/unspecified mirror host is not allowed", rawMirror, normSourceHost)
	}
	if canonicalizeRegistryHost(mirrorHost) == normSourceHost {
		return MirrorTarget{}, fmt.Errorf("invalid registry mirror target %q for %q: mirror host cannot equal source host", rawMirror, normSourceHost)
	}

	if scheme == "http" {
		if _, ok := insecureSet[mirrorHost]; !ok {
			if _, okBare := insecureSet[hostWithoutDefaultPort(mirrorHost, "80")]; !okBare {
				return MirrorTarget{}, fmt.Errorf("invalid registry mirror target %q for %q: plain http:// mirrors require %q in daemon.insecureRegistries",
					rawMirror, normSourceHost, mirrorHost)
			}
		}
	}

	var cleanPrefix string
	if rawPrefix != "" {
		segs := strings.Split(rawPrefix, "/")
		for _, seg := range segs {
			if !isValidMirrorPathSegment(seg) {
				return MirrorTarget{}, fmt.Errorf("invalid registry mirror target %q for %q: invalid path segment %q", rawMirror, normSourceHost, seg)
			}
		}
		cleanPrefix = strings.Join(segs, "/")
	}

	return MirrorTarget{
		Scheme:     scheme,
		Host:       mirrorHost,
		PathPrefix: cleanPrefix,
	}, nil
}

// InterceptHosts expands canonical upstream mirror targets to the wire-level
// TLS hostnames dockerd and BuildKit actually connect to.
func InterceptHosts(targets map[string]MirrorTarget) map[string]MirrorTarget {
	if len(targets) == 0 {
		return nil
	}
	out := make(map[string]MirrorTarget, len(targets)+1)
	for host, target := range targets {
		out[host] = target
		if host == canonicalDockerHubHost {
			out[dockerHubRegistryHost] = target
		}
	}
	return out
}

// CertHostsForMirrors returns the sorted list of /etc/docker/certs.d/<host>
// directories that must receive the ephemeral mirror CA certificate.
func CertHostsForMirrors(targets map[string]MirrorTarget) []string {
	if len(targets) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(targets)+2)
	add := func(h string) {
		if h != "" {
			seen[h] = struct{}{}
		}
	}
	for host := range targets {
		add(host)
		if host == canonicalDockerHubHost {
			add(dockerHubRegistryHost)
			add(dockerHubIndexHost)
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	slices.Sort(out)
	return out
}

// LogicalHostForIntercept maps a wire-level intercepted hostname back to its
// canonical registry name used for allow/block policy matching and normalization.
func LogicalHostForIntercept(host string) string {
	return canonicalizeRegistryHost(host)
}

// ParseOCIV2PullPath parses an OCI Distribution v2 pull path of the form
// "/v2/<repo>/manifests/<ref>" or "/v2/<repo>/blobs/<digest>".
func ParseOCIV2PullPath(rawPath string) (repo, kind, ref string, ok bool) {
	rest, hasPrefix := strings.CutPrefix(rawPath, "/v2/")
	if !hasPrefix || rest == "" || strings.ContainsAny(rest, "?#\r\n\x00\\") {
		return "", "", "", false
	}
	lastSlash := strings.LastIndexByte(rest, '/')
	if lastSlash <= 0 || lastSlash == len(rest)-1 {
		return "", "", "", false
	}
	ref = rest[lastSlash+1:]
	beforeRef := rest[:lastSlash]
	kindSlash := strings.LastIndexByte(beforeRef, '/')
	if kindSlash <= 0 {
		return "", "", "", false
	}
	kind = beforeRef[kindSlash+1:]
	if kind != "manifests" && kind != "blobs" {
		return "", "", "", false
	}
	repo = beforeRef[:kindSlash]
	if repo == "" || ref == "" || ref == "." || ref == ".." || strings.Contains(ref, "/") {
		return "", "", "", false
	}
	for seg := range strings.SplitSeq(repo, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", "", false
		}
	}
	return repo, kind, ref, true
}

// BuildMirrorOCIV2Path rewrites a parsed OCI v2 pull path to the target mirror's
// prefixed repository path (normalizing single-segment Docker Hub names under library/).
func BuildMirrorOCIV2Path(target MirrorTarget, logicalHost, repo, kind, ref string) string {
	normRepo := strings.Trim(repo, "/")
	if logicalHost == canonicalDockerHubHost && !strings.Contains(normRepo, "/") {
		normRepo = "library/" + normRepo
	}
	if target.PathPrefix != "" {
		return "/v2/" + target.PathPrefix + "/" + normRepo + "/" + kind + "/" + ref
	}
	return "/v2/" + normRepo + "/" + kind + "/" + ref
}

func canonicalizeRegistryHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(h); err == nil {
		host = strings.TrimRight(host, ".")
		if port == "443" {
			h = host
		} else {
			h = net.JoinHostPort(host, port)
		}
	} else {
		h = strings.TrimRight(h, ".")
	}
	switch h {
	case canonicalDockerHubHost, dockerHubIndexHost, dockerHubRegistryHost:
		return canonicalDockerHubHost
	default:
		return h
	}
}

func normalizeInsecureHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if rest, ok := cutPrefixFold(s, "http://"); ok {
		s = rest
	} else if rest, ok := cutPrefixFold(s, "https://"); ok {
		s = rest
	}
	s = strings.TrimRight(s, "/")
	if host, _, ok := strings.Cut(s, "/"); ok {
		s = host
	}
	s = strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "."))
	if h, p, err := net.SplitHostPort(s); err == nil {
		return net.JoinHostPort(strings.TrimRight(h, "."), p)
	}
	return s
}

func hostWithoutDefaultPort(hostPort, defaultPort string) string {
	if h, p, err := net.SplitHostPort(hostPort); err == nil && p == defaultPort {
		return h
	}
	return hostPort
}

func validateRegistryHostPort(hostPort string) error {
	if hostPort == "" || hasWhitespaceOrControl(hostPort) {
		return fmt.Errorf("empty host")
	}
	host := hostPort
	if strings.Contains(hostPort, ":") {
		h, p, err := net.SplitHostPort(hostPort)
		if err != nil {
			// Allow bare IPv6 literal only if bracketed? Registries must specify valid host or host:port.
			return fmt.Errorf("invalid host:port %q", hostPort)
		}
		portNum, pErr := strconv.Atoi(p)
		if pErr != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("invalid port %q", p)
		}
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return fmt.Errorf("missing hostname")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if len(host) > 253 {
		return fmt.Errorf("hostname too long")
	}
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname label %q", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("invalid hostname character %q", c)
			}
		}
	}
	return nil
}

func isLoopbackOrUnspecifiedHost(hostPort string) bool {
	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimRight(strings.Trim(host, "[]"), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	return false
}

func isValidMirrorPathSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." || len(seg) > 128 {
		return false
	}
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return s, false
}

func hasWhitespaceOrControl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}
