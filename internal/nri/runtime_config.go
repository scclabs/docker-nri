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
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBuildKitGCEphemeralMinBytes int64 = 512 << 20 // 512 MiB
	defaultBuildKitGCEphemeralMaxBytes int64 = 10 << 30  // 10 GiB
	defaultBuildKitGCPersistentBytes   int64 = 20 << 30  // 20 GiB
)

// RuntimeConfig holds cluster-wide daemon, policy, lifecycle, logging, and
// metrics configuration loaded from the Helm ConfigMap config.json.
type RuntimeConfig struct {
	Logging   RuntimeLoggingConfig   `json:"logging"`
	Audit     RuntimeAuditConfig     `json:"audit"`
	Metrics   RuntimeMetricsConfig   `json:"metrics"`
	Storage   RuntimeStorageConfig   `json:"storage"`
	Lifecycle RuntimeLifecycleConfig `json:"lifecycle"`
	Policy    RuntimePolicyConfig    `json:"policy"`
	Daemon    RuntimeDaemonConfig    `json:"daemon"`
}

// RuntimeLoggingConfig configures daemon structured logging and dockerd.log rotation.
type RuntimeLoggingConfig struct {
	Level               string `json:"level"`
	Format              string `json:"format"`
	DockerdLogMaxBytes  int64  `json:"dockerdLogMaxBytes"`
	DockerdLogTailBytes int64  `json:"dockerdLogTailBytes"`
}

// RuntimeAuditConfig toggles structured security/lifecycle audit log events.
type RuntimeAuditConfig struct {
	Enabled bool `json:"enabled"`
}

// RuntimeMetricsConfig configures the Prometheus /metrics listener and the
// always-on /healthz + /readyz health listener.
type RuntimeMetricsConfig struct {
	// Addr serves /metrics, /healthz, and /readyz when non-empty (e.g. ":9090").
	Addr string `json:"addr"`
	// HealthAddr serves only /healthz and /readyz (kubelet httpGet probes). It is
	// always enabled; when equal to Addr a single listener serves both.
	HealthAddr string `json:"healthAddr"`
}

// DefaultHealthAddr is the health-only listener used when metrics.healthAddr is unset.
const DefaultHealthAddr = ":9091"

// EffectiveHealthAddr returns the address for the always-on health listener.
func (c *RuntimeConfig) EffectiveHealthAddr() string {
	if c != nil {
		if a := strings.TrimSpace(c.Metrics.HealthAddr); a != "" {
			return a
		}
	}
	return DefaultHealthAddr
}

// RuntimeStorageConfig configures storage quotas and BuildKit GC defaults.
type RuntimeStorageConfig struct {
	DefaultLimit          string `json:"defaultLimit"`
	MaxLimit              string `json:"maxLimit"`
	BuildKitGCEnabled     *bool  `json:"buildkitGCEnabled"`
	BuildKitGCKeepStorage string `json:"buildkitGCKeepStorage"`

	// defaultLimitExplicit records whether config.json set defaultLimit itself
	// (an explicit defaultLimit above maxLimit is a validation error, while the
	// built-in 50Gi default is silently clamped to maxLimit).
	defaultLimitExplicit bool
}

// UnmarshalJSON decodes RuntimeStorageConfig and records explicit defaultLimit.
func (s *RuntimeStorageConfig) UnmarshalJSON(data []byte) error {
	type plain RuntimeStorageConfig
	if err := json.Unmarshal(data, (*plain)(s)); err != nil {
		return err
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(data, &keys) == nil {
		if v, ok := keys["defaultLimit"]; ok && string(v) != "null" && string(v) != `""` {
			s.defaultLimitExplicit = true
		}
	}
	return nil
}

// RuntimeLifecycleConfig configures lazy-start, idle-stop, maintenance, and watchdog bounds.
type RuntimeLifecycleConfig struct {
	DefaultLazyStart    bool   `json:"defaultLazyStart"`
	DefaultIdleTimeout  string `json:"defaultIdleTimeout"`
	MaintenanceInterval string `json:"maintenanceInterval"`
	WatchdogMaxRestarts int    `json:"watchdogMaxRestarts"`
	WatchdogWindow      string `json:"watchdogWindow"`
}

// RuntimePolicyConfig configures cluster-wide security and admission controls.
type RuntimePolicyConfig struct {
	AllowedNamespaces        []string `json:"allowedNamespaces"`
	DeniedNamespaces         []string `json:"deniedNamespaces"`
	AllowedRegistries        []string `json:"allowedRegistries"`
	BlockedRegistries        []string `json:"blockedRegistries"`
	MaxContainersPerPod      int      `json:"maxContainersPerPod"`
	AllowHostNetwork         *bool    `json:"allowHostNetwork"`
	AllowHostPID             *bool    `json:"allowHostPID"`
	DefaultInnerPidsLimit    int64    `json:"defaultInnerPidsLimit"`
	DefaultMaxNofile         uint64   `json:"defaultMaxNofile"`
	ExtraAllowedCapabilities []string `json:"extraAllowedCapabilities"`
	AllowedHostDevices       []string `json:"allowedHostDevices"`
	// ForbiddenBindPrefixes lists additional absolute container paths that inner
	// containers may never bind-mount (platform-specific protected directories).
	ForbiddenBindPrefixes []string `json:"forbiddenBindPrefixes"`
}

// RuntimeDaemonConfig configures cluster defaults for per-Pod dockerd daemon.json.
type RuntimeDaemonConfig struct {
	BIP                    string                `json:"bip"`
	DefaultAddressPools    []DaemonAddressPool   `json:"defaultAddressPools"`
	IPv6                   bool                  `json:"ipv6"`
	FixedCIDRV6            string                `json:"fixedCidrV6"`
	DNS                    []string              `json:"dns"`
	DNSSearch              []string              `json:"dnsSearch"`
	DefaultShmSize         string                `json:"defaultShmSize"`
	RegistryMirrors        RegistryMirrorsConfig `json:"registryMirrors"`
	RegistryMirrorFallback *bool                 `json:"registryMirrorFallback,omitempty"`
	RegistryMirrorAuthFile string                `json:"registryMirrorAuthFile,omitempty"`
	InsecureRegistries     []string              `json:"insecureRegistries"`
	RegistryCertsDir       string                `json:"registryCertsDir"`
	HTTPProxy              string                `json:"httpProxy"`
	HTTPSProxy             string                `json:"httpsProxy"`
	NoProxy                string                `json:"noProxy"`
	InheritPodProxy        *bool                 `json:"inheritPodProxy"`
	LogMaxSize             string                `json:"logMaxSize"`
	LogMaxFile             string                `json:"logMaxFile"`
	ShutdownTimeout        int                   `json:"shutdownTimeout"`
	MaxConcurrentDownloads int                   `json:"maxConcurrentDownloads"`
	MaxConcurrentUploads   int                   `json:"maxConcurrentUploads"`
}

func boolPtr(v bool) *bool { return &v }

// DefaultRuntimeConfig returns a RuntimeConfig populated with safe production defaults.
func DefaultRuntimeConfig() *RuntimeConfig {
	return &RuntimeConfig{
		Logging: RuntimeLoggingConfig{
			Level:               "info",
			Format:              "text",
			DockerdLogMaxBytes:  10 << 20,
			DockerdLogTailBytes: 256 << 10,
		},
		Audit:   RuntimeAuditConfig{Enabled: false},
		Metrics: RuntimeMetricsConfig{Addr: ""},
		Storage: RuntimeStorageConfig{
			DefaultLimit:      "50Gi",
			BuildKitGCEnabled: boolPtr(true),
		},
		Lifecycle: RuntimeLifecycleConfig{
			DefaultLazyStart:    true,
			DefaultIdleTimeout:  "15m",
			MaintenanceInterval: "15s",
			WatchdogMaxRestarts: 5,
			WatchdogWindow:      "5m",
		},
		Policy: RuntimePolicyConfig{
			AllowHostNetwork:      boolPtr(true),
			AllowHostPID:          boolPtr(true),
			DefaultInnerPidsLimit: DefaultInnerPidsLimit,
			DefaultMaxNofile:      DefaultMaxNofile,
		},
		Daemon: RuntimeDaemonConfig{
			BIP: "198.18.0.1/24",
			DefaultAddressPools: []DaemonAddressPool{
				{Base: "198.19.0.0/16", Size: 24},
			},
			RegistryMirrorFallback: boolPtr(true),
			InheritPodProxy:        boolPtr(true),
			LogMaxSize:             "50m",
			LogMaxFile:             "3",
			ShutdownTimeout:        5,

			MaxConcurrentDownloads: DefaultMaxConcurrentDownloads,
			MaxConcurrentUploads:   DefaultMaxConcurrentUploads,
		},
	}
}

// LoadRuntimeConfig loads and validates config.json from path. When path == "",
// it returns DefaultRuntimeConfig() without error.
func LoadRuntimeConfig(filePath string) (*RuntimeConfig, error) {
	cfg := DefaultRuntimeConfig()
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return cfg, nil
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, fmt.Errorf("docker-nri: read runtime config %s: %w", trimmed, err)
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, fmt.Errorf("docker-nri: parse runtime config %s: %w", trimmed, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks quantities, durations, CIDRs, logging options, proxy fields,
// and device patterns on RuntimeConfig.
func (c *RuntimeConfig) Validate() error {
	if c == nil {
		return nil
	}
	if lvl := strings.ToLower(strings.TrimSpace(c.Logging.Level)); lvl != "" {
		switch lvl {
		case "debug", "info", "warn", "warning", "error":
		default:
			return fmt.Errorf("docker-nri: invalid logging.level %q", c.Logging.Level)
		}
	}
	if fmtStr := strings.ToLower(strings.TrimSpace(c.Logging.Format)); fmtStr != "" {
		switch fmtStr {
		case "text", "json":
		default:
			return fmt.Errorf("docker-nri: invalid logging.format %q", c.Logging.Format)
		}
	}
	if c.Logging.DockerdLogMaxBytes < 0 {
		return fmt.Errorf("docker-nri: logging.dockerdLogMaxBytes must be non-negative")
	}
	if c.Logging.DockerdLogTailBytes < 0 {
		return fmt.Errorf("docker-nri: logging.dockerdLogTailBytes must be non-negative")
	}

	for _, kv := range [2][2]string{{"metrics.addr", c.Metrics.Addr}, {"metrics.healthAddr", c.Metrics.HealthAddr}} {
		addr := strings.TrimSpace(kv[1])
		if addr == "" {
			continue
		}
		_, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return fmt.Errorf("docker-nri: invalid %s %q: %w", kv[0], kv[1], err)
		}
		port, pErr := strconv.Atoi(portStr)
		if pErr != nil || port < 0 || port > 65535 {
			return fmt.Errorf("docker-nri: invalid %s port in %q", kv[0], kv[1])
		}
	}

	if s := strings.TrimSpace(c.Storage.DefaultLimit); s != "" {
		if _, err := ParseByteQuantity(s); err != nil {
			return fmt.Errorf("docker-nri: invalid storage.defaultLimit %q: %w", c.Storage.DefaultLimit, err)
		}
	}
	if s := strings.TrimSpace(c.Storage.MaxLimit); s != "" {
		maxB, err := ParseByteQuantity(s)
		if err != nil {
			return fmt.Errorf("docker-nri: invalid storage.maxLimit %q: %w", c.Storage.MaxLimit, err)
		}
		if d := strings.TrimSpace(c.Storage.DefaultLimit); d != "" && c.Storage.defaultLimitExplicit {
			if defB, dErr := ParseByteQuantity(d); dErr == nil && maxB > 0 && defB > maxB {
				return fmt.Errorf("docker-nri: storage.defaultLimit %q exceeds storage.maxLimit %q", c.Storage.DefaultLimit, c.Storage.MaxLimit)
			}
		}
	}
	for _, pfx := range c.Policy.ForbiddenBindPrefixes {
		t := strings.TrimSpace(pfx)
		if !strings.HasPrefix(t, "/") || path.Clean(t) == "/" {
			return fmt.Errorf("docker-nri: invalid policy.forbiddenBindPrefixes entry %q (absolute non-root path required)", pfx)
		}
	}
	if s := strings.TrimSpace(c.Storage.BuildKitGCKeepStorage); s != "" {
		if _, err := parseDockerByteQuantity(s); err != nil {
			return fmt.Errorf("docker-nri: invalid storage.buildkitGCKeepStorage %q: %w", c.Storage.BuildKitGCKeepStorage, err)
		}
	}

	if s := strings.TrimSpace(c.Lifecycle.DefaultIdleTimeout); s != "" && s != "0" && !strings.EqualFold(s, "off") {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			return fmt.Errorf("docker-nri: invalid lifecycle.defaultIdleTimeout %q", c.Lifecycle.DefaultIdleTimeout)
		}
	}
	if s := strings.TrimSpace(c.Lifecycle.MaintenanceInterval); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return fmt.Errorf("docker-nri: invalid lifecycle.maintenanceInterval %q", c.Lifecycle.MaintenanceInterval)
		}
	}
	if c.Lifecycle.WatchdogMaxRestarts < 0 {
		return fmt.Errorf("docker-nri: lifecycle.watchdogMaxRestarts must be non-negative")
	}
	if s := strings.TrimSpace(c.Lifecycle.WatchdogWindow); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return fmt.Errorf("docker-nri: invalid lifecycle.watchdogWindow %q", c.Lifecycle.WatchdogWindow)
		}
	}

	if c.Policy.MaxContainersPerPod < 0 {
		return fmt.Errorf("docker-nri: policy.maxContainersPerPod must be non-negative")
	}
	if c.Policy.DefaultInnerPidsLimit < 0 {
		return fmt.Errorf("docker-nri: policy.defaultInnerPidsLimit must be non-negative")
	}
	for _, capName := range c.Policy.ExtraAllowedCapabilities {
		trimmed := strings.TrimSpace(capName)
		if trimmed == "" || !isAllASCII(trimmed) || strings.ContainsAny(trimmed, " \t\r\n") {
			return fmt.Errorf("docker-nri: invalid policy.extraAllowedCapabilities entry %q", capName)
		}
	}
	for _, devPat := range c.Policy.AllowedHostDevices {
		trimmed := strings.TrimSpace(devPat)
		if !strings.HasPrefix(trimmed, "/dev/") || hasDotDotSegment(trimmed) || !isCleanProxyValue(trimmed) || strings.ContainsAny(trimmed, " \t") {
			return fmt.Errorf("docker-nri: invalid policy.allowedHostDevices pattern %q", devPat)
		}
		if _, err := path.Match(trimmed, "/dev/test"); err != nil {
			return fmt.Errorf("docker-nri: invalid policy.allowedHostDevices glob %q: %w", devPat, err)
		}
	}

	if bip := strings.TrimSpace(c.Daemon.BIP); bip != "" {
		ip, _, err := net.ParseCIDR(bip)
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("docker-nri: invalid daemon.bip %q (expected IPv4 CIDR)", c.Daemon.BIP)
		}
	}
	for _, pool := range c.Daemon.DefaultAddressPools {
		ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(pool.Base))
		if err != nil {
			return fmt.Errorf("docker-nri: invalid daemon.defaultAddressPools base %q: %w", pool.Base, err)
		}
		ones, bits := ipNet.Mask.Size()
		if pool.Size <= 0 || pool.Size > bits || pool.Size < ones || (ip.To4() == nil && bits != 128) {
			return fmt.Errorf("docker-nri: invalid daemon.defaultAddressPools size %d for base %q", pool.Size, pool.Base)
		}
	}
	if v6 := strings.TrimSpace(c.Daemon.FixedCIDRV6); v6 != "" {
		ip, _, err := net.ParseCIDR(v6)
		if err != nil || ip.To4() != nil || ip.To16() == nil {
			return fmt.Errorf("docker-nri: invalid daemon.fixedCidrV6 %q (expected IPv6 CIDR)", c.Daemon.FixedCIDRV6)
		}
	}
	for _, dns := range c.Daemon.DNS {
		if net.ParseIP(strings.TrimSpace(dns)) == nil {
			return fmt.Errorf("docker-nri: invalid daemon.dns IP %q", dns)
		}
	}
	for _, search := range c.Daemon.DNSSearch {
		trimmed := strings.TrimSpace(search)
		if trimmed == "" || !isCleanProxyValue(trimmed) || strings.ContainsAny(trimmed, " \t") {
			return fmt.Errorf("docker-nri: invalid daemon.dnsSearch entry %q", search)
		}
	}
	if shm := strings.TrimSpace(c.Daemon.DefaultShmSize); shm != "" {
		if _, err := parseDockerByteQuantity(shm); err != nil {
			return fmt.Errorf("docker-nri: invalid daemon.defaultShmSize %q: %w", c.Daemon.DefaultShmSize, err)
		}
	}
	if _, err := c.Daemon.RegistryMirrors.NormalizeAndValidate(c.Daemon.InsecureRegistries); err != nil {
		return err
	}
	if authFile := strings.TrimSpace(c.Daemon.RegistryMirrorAuthFile); authFile != "" {
		if !isCleanProxyValue(authFile) || !strings.HasPrefix(authFile, "/") || hasDotDotSegment(authFile) {
			return fmt.Errorf("docker-nri: invalid daemon.registryMirrorAuthFile %q (normalized absolute path required)", c.Daemon.RegistryMirrorAuthFile)
		}
	}
	if err := validateProxyURLConfig("daemon.httpProxy", c.Daemon.HTTPProxy); err != nil {
		return err
	}
	if err := validateProxyURLConfig("daemon.httpsProxy", c.Daemon.HTTPSProxy); err != nil {
		return err
	}
	if !isCleanProxyValue(c.Daemon.NoProxy) {
		return fmt.Errorf("docker-nri: daemon.noProxy contains invalid control characters")
	}
	if lmSize := strings.TrimSpace(c.Daemon.LogMaxSize); lmSize != "" {
		if _, err := parseDockerByteQuantity(lmSize); err != nil {
			return fmt.Errorf("docker-nri: invalid daemon.logMaxSize %q: %w", c.Daemon.LogMaxSize, err)
		}
	}
	if lmFile := strings.TrimSpace(c.Daemon.LogMaxFile); lmFile != "" {
		n, err := strconv.Atoi(lmFile)
		if err != nil || n <= 0 {
			return fmt.Errorf("docker-nri: invalid daemon.logMaxFile %q", c.Daemon.LogMaxFile)
		}
	}
	if c.Daemon.ShutdownTimeout < 0 {
		return fmt.Errorf("docker-nri: daemon.shutdownTimeout must be non-negative")
	}
	if c.Daemon.MaxConcurrentDownloads < 0 {
		return fmt.Errorf("docker-nri: daemon.maxConcurrentDownloads must be non-negative")
	}
	if c.Daemon.MaxConcurrentUploads < 0 {
		return fmt.Errorf("docker-nri: daemon.maxConcurrentUploads must be non-negative")
	}
	return nil
}

func validateProxyURLConfig(field, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if !isCleanProxyValue(trimmed) {
		return fmt.Errorf("docker-nri: %s contains invalid control characters", field)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") {
		return fmt.Errorf("docker-nri: invalid %s URL %q", field, raw)
	}
	return nil
}

// EffectiveDefaultStorageLimit returns the parsed default storage limit in bytes,
// clamped to EffectiveMaxStorageLimit when a ceiling is configured.
func (c *RuntimeConfig) EffectiveDefaultStorageLimit() int64 {
	def := DefaultStorageLimitBytes
	if c != nil {
		if s := strings.TrimSpace(c.Storage.DefaultLimit); s != "" {
			if parsed, err := ParseByteQuantity(s); err == nil && parsed > 0 {
				def = parsed
			}
		}
		if maxLim := c.EffectiveMaxStorageLimit(); maxLim > 0 && def > maxLim {
			return maxLim
		}
	}
	return def
}

// EffectiveMaxStorageLimit returns the maximum allowed ephemeral storage limit
// in bytes, or 0 if unlimited.
func (c *RuntimeConfig) EffectiveMaxStorageLimit() int64 {
	if c == nil {
		return 0
	}
	s := strings.TrimSpace(c.Storage.MaxLimit)
	if s == "" {
		return 0
	}
	parsed, err := ParseByteQuantity(s)
	if err != nil || parsed <= 0 {
		return 0
	}
	return parsed
}

// EffectiveBuildKitGCEnabled reports whether BuildKit GC should be enabled in daemon.json.
func (c *RuntimeConfig) EffectiveBuildKitGCEnabled() bool {
	if c == nil || c.Storage.BuildKitGCEnabled == nil {
		return true
	}
	return *c.Storage.BuildKitGCEnabled
}

// EffectiveBuildKitGCKeepBytes returns the BuildKit GC defaultKeepStorage in bytes.
func (c *RuntimeConfig) EffectiveBuildKitGCKeepBytes(quotaBytes int64, persistent bool) int64 {
	var configured string
	if c != nil {
		configured = c.Storage.BuildKitGCKeepStorage
	}
	return ComputeBuildKitGCKeepBytes(configured, quotaBytes, persistent)
}

// ComputeBuildKitGCKeepBytes resolves BuildKit GC keep storage in bytes from an
// explicit quantity string or defaults (20 GiB persistent; 25% of quotaBytes
// clamped to [512 MiB, 10 GiB] in ephemeral mode).
func ComputeBuildKitGCKeepBytes(keepStorage string, quotaBytes int64, persistent bool) int64 {
	if s := strings.TrimSpace(keepStorage); s != "" {
		if parsed, err := parseDockerByteQuantity(s); err == nil && parsed > 0 {
			return parsed
		}
	}
	if persistent {
		return defaultBuildKitGCPersistentBytes
	}
	keep := quotaBytes / 4
	if keep < defaultBuildKitGCEphemeralMinBytes {
		keep = defaultBuildKitGCEphemeralMinBytes
	}
	if keep > defaultBuildKitGCEphemeralMaxBytes {
		keep = defaultBuildKitGCEphemeralMaxBytes
	}
	return keep
}

// EffectiveDefaultIdleTimeout returns the cluster default daemon idle-stop timeout (0 if disabled).
func (c *RuntimeConfig) EffectiveDefaultIdleTimeout() time.Duration {
	if c == nil {
		return 0
	}
	s := strings.TrimSpace(c.Lifecycle.DefaultIdleTimeout)
	if s == "" || s == "0" || strings.EqualFold(s, "off") {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0
	}
	return d
}

// EffectiveMaintenanceInterval returns the background maintenance sweep interval (default 15s).
func (c *RuntimeConfig) EffectiveMaintenanceInterval() time.Duration {
	const def = 15 * time.Second
	if c == nil {
		return def
	}
	s := strings.TrimSpace(c.Lifecycle.MaintenanceInterval)
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// EffectiveWatchdogWindow returns the sliding window for dockerd crash-restart throttling (default 5m).
func (c *RuntimeConfig) EffectiveWatchdogWindow() time.Duration {
	const def = 5 * time.Minute
	if c == nil {
		return def
	}
	s := strings.TrimSpace(c.Lifecycle.WatchdogWindow)
	if s == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

// EffectiveWatchdogMaxRestarts returns the max dockerd restarts allowed per watchdog window (default 5).
func (c *RuntimeConfig) EffectiveWatchdogMaxRestarts() int {
	if c == nil || c.Lifecycle.WatchdogMaxRestarts <= 0 {
		return 5
	}
	return c.Lifecycle.WatchdogMaxRestarts
}

// EffectiveAllowHostNetwork reports whether inner containers may request --network=host.
func (c *RuntimeConfig) EffectiveAllowHostNetwork() bool {
	if c == nil || c.Policy.AllowHostNetwork == nil {
		return true
	}
	return *c.Policy.AllowHostNetwork
}

// EffectiveAllowHostPID reports whether inner containers may request --pid=host.
func (c *RuntimeConfig) EffectiveAllowHostPID() bool {
	if c == nil || c.Policy.AllowHostPID == nil {
		return true
	}
	return *c.Policy.AllowHostPID
}

// EffectiveInheritPodProxy reports whether Pod HTTP/HTTPS/NO proxy env vars are inherited.
func (c *RuntimeConfig) EffectiveInheritPodProxy() bool {
	if c == nil || c.Daemon.InheritPodProxy == nil {
		return true
	}
	return *c.Daemon.InheritPodProxy
}

// EffectiveRegistryMirrorFallback reports whether anonymous pulls through
// daemon.registryMirrors fall back to direct upstream on mirror failure.
func (c *RuntimeConfig) EffectiveRegistryMirrorFallback() bool {
	if c == nil || c.Daemon.RegistryMirrorFallback == nil {
		return true
	}
	return *c.Daemon.RegistryMirrorFallback
}

// IsNamespaceAllowed evaluates namespace allow/deny policy (denied wins over allowed;
// empty allowed list permits all non-denied namespaces).
func (c *RuntimeConfig) IsNamespaceAllowed(ns string) bool {
	if c == nil {
		return true
	}
	ns = strings.TrimSpace(ns)
	for _, pat := range c.Policy.DeniedNamespaces {
		if matchNamespacePattern(pat, ns) {
			return false
		}
	}
	if len(c.Policy.AllowedNamespaces) == 0 {
		return true
	}
	for _, pat := range c.Policy.AllowedNamespaces {
		if matchNamespacePattern(pat, ns) {
			return true
		}
	}
	return false
}

func matchNamespacePattern(pat, ns string) bool {
	p := strings.TrimSpace(pat)
	if p == "" {
		return false
	}
	if p == "*" || p == ns {
		return true
	}
	if strings.ContainsAny(p, "*?[") {
		ok, err := path.Match(p, ns)
		return err == nil && ok
	}
	return false
}

// MatchRegistry checks imageRef against RuntimeConfig's allowed/blocked registry rules.
func (c *RuntimeConfig) MatchRegistry(imageRef string) error {
	if c == nil {
		return nil
	}
	return CheckRegistryAllowed(c.Policy.AllowedRegistries, c.Policy.BlockedRegistries, imageRef)
}

// CheckRegistryAllowed validates imageRef against blocked and allowed registry/repo
// patterns. Short Docker Hub references are normalized (alpine -> docker.io/library/alpine,
// org/img -> docker.io/org/img). Blocked patterns take precedence over allowed patterns;
// an empty allowed slice permits any non-blocked image.
func CheckRegistryAllowed(allowed, blocked []string, imageRef string) error {
	hasAllowed := hasNonEmptyEntries(allowed)
	hasBlocked := hasNonEmptyEntries(blocked)
	if !hasAllowed && !hasBlocked {
		return nil
	}
	withTag, stripped := normalizeImageRef(imageRef)
	if stripped == "" {
		return fmt.Errorf("docker-nri: empty image reference denied by registry policy")
	}
	for _, pat := range blocked {
		if matchRegistryPattern(pat, withTag, stripped) {
			return fmt.Errorf("docker-nri: image %q is blocked by registry policy (matched %q)", imageRef, strings.TrimSpace(pat))
		}
	}
	if !hasAllowed {
		return nil
	}
	for _, pat := range allowed {
		if matchRegistryPattern(pat, withTag, stripped) {
			return nil
		}
	}
	return fmt.Errorf("docker-nri: image %q is not permitted by allowedRegistries policy", imageRef)
}

func hasNonEmptyEntries(list []string) bool {
	for _, s := range list {
		if strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

func normalizeImageRef(raw string) (withTag, stripped string) {
	ref := strings.TrimSpace(raw)
	if ref == "" {
		return "", ""
	}
	if idx := strings.IndexByte(ref, '@'); idx >= 0 {
		ref = ref[:idx]
	}
	if ref == "" {
		return "", ""
	}
	if !strings.Contains(ref, "/") {
		if strings.HasPrefix(strings.ToLower(ref), "sha256:") {
			return ref, ref
		}
		ref = "docker.io/library/" + ref
	} else {
		first, rest, _ := strings.Cut(ref, "/")
		if !strings.ContainsAny(first, ".:") && first != "localhost" {
			ref = "docker.io/" + ref
		} else if strings.EqualFold(first, "docker.io") {
			if !strings.Contains(rest, "/") {
				ref = "docker.io/library/" + rest
			} else {
				ref = "docker.io/" + rest
			}
		} else {
			ref = strings.ToLower(first) + "/" + rest
		}
	}
	return ref, stripImageTag(ref)
}

func stripImageTag(ref string) string {
	lastSlash := strings.LastIndexByte(ref, '/')
	lastColon := strings.LastIndexByte(ref, ':')
	if lastColon > lastSlash {
		return ref[:lastColon]
	}
	return ref
}

func hasImageTag(pat string) bool {
	lastSlash := strings.LastIndexByte(pat, '/')
	lastColon := strings.LastIndexByte(pat, ':')
	return lastColon > lastSlash
}

func matchRegistryPattern(rawPat, withTag, stripped string) bool {
	pat := strings.TrimSpace(rawPat)
	if pat == "" {
		return false
	}
	if pat == "*" {
		return true
	}

	target := stripped
	if hasImageTag(pat) {
		target = withTag
	}

	pat = strings.TrimSuffix(pat, "/")
	if pat == "" {
		return false
	}

	// Registry-host-only pattern (no slash), e.g. "docker.io", "localhost:5000", "*.gcr.io".
	if !strings.Contains(pat, "/") {
		host, _, _ := strings.Cut(target, "/")
		return matchGlobToken(strings.ToLower(pat), strings.ToLower(host))
	}

	// Normalize pattern host segment lowercase so host matching is case-insensitive.
	patHost, patRest, _ := strings.Cut(pat, "/")
	pat = strings.ToLower(patHost) + "/" + patRest

	if ok, err := path.Match(pat, target); err == nil && ok {
		return true
	}

	// Prefix / subtree glob ending in "/*", e.g. "ghcr.io/*" or "*.corp.io/team/*".
	if base, hasWildcardSuffix := strings.CutSuffix(pat, "/*"); hasWildcardSuffix {
		baseSegs := strings.Split(base, "/")
		targetSegs := strings.Split(target, "/")
		if len(targetSegs) > len(baseSegs) && matchSegments(baseSegs, targetSegs[:len(baseSegs)]) {
			return true
		}
	}

	// Directory/repo prefix without wildcard in trailing segment, e.g. "ghcr.io/scclabs".
	patSegs := strings.Split(pat, "/")
	targetSegs := strings.Split(target, "/")
	lastSeg := patSegs[len(patSegs)-1]
	if !strings.ContainsAny(lastSeg, "*?[") && len(targetSegs) >= len(patSegs) {
		if matchSegments(patSegs, targetSegs[:len(patSegs)]) {
			return true
		}
	}

	return false
}

func matchSegments(patSegs, targetSegs []string) bool {
	for i := range patSegs {
		if !matchGlobToken(patSegs[i], targetSegs[i]) {
			return false
		}
	}
	return true
}

func matchGlobToken(pat, val string) bool {
	if pat == val {
		return true
	}
	ok, err := path.Match(pat, val)
	return err == nil && ok
}

func parseDockerByteQuantity(raw string) (int64, error) {
	if v, err := ParseByteQuantity(raw); err == nil {
		return v, nil
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return 0, errors.New("empty quantity")
	}
	units := []struct {
		suf  string
		mult int64
	}{
		{"tib", 1 << 40},
		{"gib", 1 << 30},
		{"mib", 1 << 20},
		{"kib", 1 << 10},
		{"ti", 1 << 40},
		{"gi", 1 << 30},
		{"mi", 1 << 20},
		{"ki", 1 << 10},
		{"tb", 1 << 40},
		{"gb", 1 << 30},
		{"mb", 1 << 20},
		{"kb", 1 << 10},
		{"t", 1 << 40},
		{"g", 1 << 30},
		{"m", 1 << 20},
		{"k", 1 << 10},
		{"b", 1},
	}
	mult := int64(1)
	numPart := s
	for _, u := range units {
		if strings.HasSuffix(s, u.suf) {
			mult = u.mult
			numPart = strings.TrimSpace(strings.TrimSuffix(s, u.suf))
			break
		}
	}
	val, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || val <= 0 {
		return 0, fmt.Errorf("invalid positive byte quantity %q", raw)
	}
	if val > (1<<62)/mult {
		return 0, fmt.Errorf("byte quantity %q overflows int64", raw)
	}
	return val * mult, nil
}
