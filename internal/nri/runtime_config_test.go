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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadRuntimeConfigDefaultsAndPartialOverride(t *testing.T) {
	t.Parallel()

	def, err := LoadRuntimeConfig("")
	if err != nil {
		t.Fatalf("LoadRuntimeConfig(\"\") error = %v", err)
	}
	if def.Logging.Level != "info" || def.Logging.Format != "text" ||
		def.Logging.DockerdLogMaxBytes != 10<<20 || def.Logging.DockerdLogTailBytes != 256<<10 {
		t.Fatalf("unexpected default Logging: %+v", def.Logging)
	}
	if def.EffectiveDefaultStorageLimit() != 50<<30 || def.EffectiveMaxStorageLimit() != 0 || !def.EffectiveBuildKitGCEnabled() {
		t.Fatalf("unexpected default Storage settings: %+v", def.Storage)
	}
	if def.EffectiveMaintenanceInterval() != 15*time.Second ||
		def.EffectiveWatchdogWindow() != 5*time.Minute ||
		def.EffectiveWatchdogMaxRestarts() != 5 ||
		def.EffectiveDefaultIdleTimeout() != 15*time.Minute || !def.Lifecycle.DefaultLazyStart {
		t.Fatalf("unexpected default Lifecycle settings: %+v", def.Lifecycle)
	}
	if !def.EffectiveAllowHostNetwork() || !def.EffectiveAllowHostPID() ||
		def.Policy.DefaultInnerPidsLimit != DefaultInnerPidsLimit ||
		def.Policy.DefaultMaxNofile != DefaultMaxNofile {
		t.Fatalf("unexpected default Policy settings: %+v", def.Policy)
	}
	if def.Daemon.BIP != "198.18.0.1/24" ||
		len(def.Daemon.DefaultAddressPools) != 1 ||
		def.Daemon.DefaultAddressPools[0].Base != "198.19.0.0/16" ||
		def.Daemon.DefaultAddressPools[0].Size != 24 ||
		!def.EffectiveInheritPodProxy() ||
		def.Daemon.LogMaxSize != "50m" ||
		def.Daemon.LogMaxFile != "3" ||
		def.Daemon.ShutdownTimeout != 5 {
		t.Fatalf("unexpected default Daemon settings: %+v", def.Daemon)
	}

	if _, err := LoadRuntimeConfig(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected missing config file to return error")
	}

	partialPath := filepath.Join(t.TempDir(), "config.json")
	partialJSON := `{
		"logging": {"level": "debug", "format": "json"},
		"audit": {"enabled": true},
		"metrics": {"addr": ":9090"},
		"storage": {"maxLimit": "20Gi", "buildkitGCEnabled": false},
		"lifecycle": {"defaultLazyStart": true, "defaultIdleTimeout": "15m"},
		"policy": {"allowHostNetwork": false, "allowHostPID": false, "allowedNamespaces": ["dev-*"], "deniedNamespaces": ["dev-blocked"]},
		"daemon": {"ipv6": true, "fixedCidrV6": "fd00:10::/64", "inheritPodProxy": false, "dns": ["1.1.1.1"]}
	}`
	if err := os.WriteFile(partialPath, []byte(partialJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadRuntimeConfig(partialPath)
	if err != nil {
		t.Fatalf("LoadRuntimeConfig(partial) error = %v", err)
	}
	if cfg.Logging.Level != "debug" || cfg.Logging.Format != "json" || cfg.Logging.DockerdLogMaxBytes != 10<<20 {
		t.Fatalf("partial Logging did not preserve defaults: %+v", cfg.Logging)
	}
	if !cfg.Audit.Enabled || cfg.Metrics.Addr != ":9090" {
		t.Fatalf("unexpected audit/metrics: %+v %+v", cfg.Audit, cfg.Metrics)
	}
	if cfg.EffectiveMaxStorageLimit() != 20<<30 || cfg.EffectiveDefaultStorageLimit() != 20<<30 || cfg.EffectiveBuildKitGCEnabled() {
		t.Fatalf("unexpected effective storage limits: def=%d max=%d gc=%t",
			cfg.EffectiveDefaultStorageLimit(), cfg.EffectiveMaxStorageLimit(), cfg.EffectiveBuildKitGCEnabled())
	}
	if !cfg.Lifecycle.DefaultLazyStart || cfg.EffectiveDefaultIdleTimeout() != 15*time.Minute || cfg.EffectiveWatchdogMaxRestarts() != 5 {
		t.Fatalf("unexpected lifecycle: %+v", cfg.Lifecycle)
	}
	if cfg.EffectiveAllowHostNetwork() || cfg.EffectiveAllowHostPID() || cfg.EffectiveInheritPodProxy() {
		t.Fatal("expected *bool overrides to be false")
	}
	if !cfg.IsNamespaceAllowed("dev-team") || cfg.IsNamespaceAllowed("dev-blocked") || cfg.IsNamespaceAllowed("prod") {
		t.Fatal("unexpected IsNamespaceAllowed evaluation")
	}
}

func TestRuntimeConfigValidationErrors(t *testing.T) {
	t.Parallel()

	invalidCases := []struct {
		name   string
		mutate func(*RuntimeConfig)
	}{
		{"bad log level", func(c *RuntimeConfig) { c.Logging.Level = "verbose" }},
		{"bad log format", func(c *RuntimeConfig) { c.Logging.Format = "yaml" }},
		{"negative log max bytes", func(c *RuntimeConfig) { c.Logging.DockerdLogMaxBytes = -1 }},
		{"bad metrics addr", func(c *RuntimeConfig) { c.Metrics.Addr = "not-an-addr" }},
		{"bad defaultLimit", func(c *RuntimeConfig) { c.Storage.DefaultLimit = "50bogus" }},
		{"bad maxLimit", func(c *RuntimeConfig) { c.Storage.MaxLimit = "-10Gi" }},
		{"bad keepStorage", func(c *RuntimeConfig) { c.Storage.BuildKitGCKeepStorage = "0" }},
		{"bad idleTimeout", func(c *RuntimeConfig) { c.Lifecycle.DefaultIdleTimeout = "forever" }},
		{"zero maintenanceInterval", func(c *RuntimeConfig) { c.Lifecycle.MaintenanceInterval = "0s" }},
		{"negative watchdog restarts", func(c *RuntimeConfig) { c.Lifecycle.WatchdogMaxRestarts = -2 }},
		{"bad watchdogWindow", func(c *RuntimeConfig) { c.Lifecycle.WatchdogWindow = "bad" }},
		{"bad device path", func(c *RuntimeConfig) { c.Policy.AllowedHostDevices = []string{"/etc/passwd"} }},
		{"traversal device path", func(c *RuntimeConfig) { c.Policy.AllowedHostDevices = []string{"/dev/../etc/shadow"} }},
		{"bad ipv4 bip", func(c *RuntimeConfig) { c.Daemon.BIP = "fd00::1/64" }},
		{"bad pool size", func(c *RuntimeConfig) {
			c.Daemon.DefaultAddressPools = []DaemonAddressPool{{Base: "198.19.0.0/16", Size: 8}}
		}},
		{"bad ipv6 cidr", func(c *RuntimeConfig) { c.Daemon.FixedCIDRV6 = "10.0.0.0/8" }},
		{"bad dns ip", func(c *RuntimeConfig) { c.Daemon.DNS = []string{"not-ip"} }},
		{"bad mirror url", func(c *RuntimeConfig) {
			c.Daemon.RegistryMirrors = RegistryMirrorsConfig{LegacyURLs: []string{"ftp://mirror"}}
		}},
		{"crlf in httpProxy", func(c *RuntimeConfig) { c.Daemon.HTTPProxy = "http://proxy:8080\r\nEvil=1" }},
		{"bad logMaxFile", func(c *RuntimeConfig) { c.Daemon.LogMaxFile = "0" }},
	}
	for _, tc := range invalidCases {
		c := DefaultRuntimeConfig()
		tc.mutate(c)
		if err := c.Validate(); err == nil {
			t.Fatalf("%s: expected Validate() to fail", tc.name)
		}
	}
}

func TestEffectiveBuildKitGCKeepBytesAndRegistryMatching(t *testing.T) {
	t.Parallel()

	cfg := DefaultRuntimeConfig()
	if got := cfg.EffectiveBuildKitGCKeepBytes(50<<30, false); got != 10<<30 {
		t.Fatalf("50Gi ephemeral keep = %d, want 10GiB", got)
	}
	if got := cfg.EffectiveBuildKitGCKeepBytes(4<<30, false); got != 1<<30 {
		t.Fatalf("4Gi ephemeral keep = %d, want 1GiB", got)
	}
	if got := cfg.EffectiveBuildKitGCKeepBytes(1<<30, false); got != 512<<20 {
		t.Fatalf("1Gi ephemeral keep = %d, want 512MiB clamp", got)
	}
	if got := cfg.EffectiveBuildKitGCKeepBytes(4<<30, true); got != 20<<30 {
		t.Fatalf("persistent keep = %d, want 20GiB", got)
	}
	cfg.Storage.BuildKitGCKeepStorage = "3Gi"
	if got := cfg.EffectiveBuildKitGCKeepBytes(50<<30, false); got != 3<<30 {
		t.Fatalf("explicit keep = %d, want 3GiB", got)
	}

	// Registry allow/block matching.
	if err := CheckRegistryAllowed(nil, nil, "alpine:3.20"); err != nil {
		t.Fatalf("unrestricted registry check failed: %v", err)
	}
	if err := CheckRegistryAllowed([]string{"docker.io"}, nil, "alpine:3.20"); err != nil {
		t.Fatalf("short dockerhub image should normalize to docker.io: %v", err)
	}
	if err := CheckRegistryAllowed([]string{"docker.io/library/*"}, nil, "alpine@sha256:abcdef"); err != nil {
		t.Fatalf("library wildcard should match normalized alpine@sha256: %v", err)
	}
	if err := CheckRegistryAllowed([]string{"docker.io"}, nil, "docker.io.evil.com/library/alpine:3.20"); err == nil {
		t.Fatal("domain prefix bypass docker.io.evil.com must be rejected")
	}
	if err := CheckRegistryAllowed([]string{"ghcr.io/scclabs/*"}, nil, "ghcr.io/scclabs/tools/cli:v1.0"); err != nil {
		t.Fatalf("multi-segment ghcr.io/scclabs/* match failed: %v", err)
	}
	if err := CheckRegistryAllowed([]string{"ghcr.io/scclabs"}, nil, "ghcr.io/scclabs-evil/cli:v1"); err == nil {
		t.Fatal("prefix boundary bypass ghcr.io/scclabs-evil must be rejected")
	}
	if err := CheckRegistryAllowed([]string{"localhost:5000/*"}, nil, "localhost:5000/myapp:v2"); err != nil {
		t.Fatalf("host:port registry match failed: %v", err)
	}
	if err := CheckRegistryAllowed([]string{"*.corp.internal:8443/ml/*"}, nil, "reg.corp.internal:8443/ml/train:latest"); err != nil {
		t.Fatalf("wildcard host:port match failed: %v", err)
	}
	if err := CheckRegistryAllowed([]string{"*"}, []string{"docker.io/library/alpine"}, "alpine:3.20"); err == nil {
		t.Fatal("blocked must win over allowed")
	}
	if err := CheckRegistryAllowed([]string{"docker.io"}, []string{"docker.io/library/alpine:latest"}, "alpine:3.20"); err != nil {
		t.Fatalf("tag-specific block should not block 3.20: %v", err)
	}
	if err := CheckRegistryAllowed([]string{"docker.io"}, []string{"docker.io/library/alpine:latest"}, "alpine:latest"); err == nil {
		t.Fatal("tag-specific block should block alpine:latest")
	}

	cfg.Policy.AllowedRegistries = []string{"docker.io/myorg/*"}
	if err := cfg.MatchRegistry("myorg/app:1.0"); err != nil {
		t.Fatalf("org/img short ref should normalize to docker.io/myorg/app: %v", err)
	}
}

func TestBuildDockerDaemonConfigAndHelpers(t *testing.T) {
	t.Parallel()

	rc := DefaultRuntimeConfig()
	rc.Daemon.BIP = "10.200.0.1/24"
	rc.Daemon.DefaultAddressPools = []DaemonAddressPool{{Base: "10.201.0.0/16", Size: 24}}
	rc.Daemon.IPv6 = true
	rc.Daemon.FixedCIDRV6 = "fd00:200::/64"
	rc.Daemon.DNS = []string{"10.96.0.10"}
	rc.Daemon.DNSSearch = []string{"svc.cluster.local"}
	rc.Daemon.DefaultShmSize = "256m"
	rc.Daemon.RegistryMirrors = RegistryMirrorsConfig{LegacyURLs: []string{"https://mirror-a.local", "https://mirror-b.local"}}
	rc.Daemon.InsecureRegistries = []string{"insecure-a.local:5000"}
	rc.Daemon.MaxConcurrentDownloads = 8
	rc.Daemon.MaxConcurrentUploads = 4

	pol := Policy{
		PodKey:            "pod-test",
		PodCgroup:         "/kubepods.slice/pod-test.slice",
		PrivateDir:        "/run/docker-nri/pod-test/private",
		DataDir:           "/var/lib/docker-nri/pod-test",
		StorageLimitBytes: 40 << 30,
		Daemon:            &rc.Daemon,
	}
	dc := BuildDockerDaemonConfig(pol, "/opt/docker-nri", "/run/containerd/containerd.sock", "/run/docker-nri/pod-test/private/daemon.sock", "/run/docker-nri/pod-test/private/exec", 1450,
		[]string{"https://mirror-b.local", "http://10.0.0.5:5000"}, []string{"10.0.0.5:5000"})

	if dc.BIP != "10.200.0.1/24" || !dc.IPv6 || dc.FixedCIDRV6 != "fd00:200::/64" || dc.DefaultShmSize != "256m" {
		t.Fatalf("unexpected DaemonConfig network/shm: %+v", dc)
	}
	if len(dc.RegistryMirrors) != 3 || len(dc.InsecureRegistries) != 2 {
		t.Fatalf("unexpected merged mirrors/insecure: mirrors=%v insecure=%v", dc.RegistryMirrors, dc.InsecureRegistries)
	}
	if dc.Builder == nil || dc.Builder.GC == nil || !dc.Builder.GC.Enabled || dc.Builder.GC.DefaultKeepStorage != "10737418240" {
		t.Fatalf("unexpected builder.gc config: %+v", dc.Builder)
	}
	if _, err := json.Marshal(dc); err != nil {
		t.Fatalf("marshal DaemonConfig error = %v", err)
	}

	// Persistent mode with BuildKit GC disabled.
	disabled := false
	pol.PersistentData = true
	_ = disabled
	pol.BuildKitGCDisabled = true
	dcPersist := BuildDockerDaemonConfig(pol, "/opt/docker-nri", "/run/containerd/containerd.sock", "/d.sock", "/exec", 1500, nil, nil)
	if dcPersist.StorageDriver != "overlay2" || dcPersist.Features["containerd-snapshotter"] || dcPersist.Builder != nil {
		t.Fatalf("unexpected persistent DaemonConfig: %+v", dcPersist)
	}
}

func TestParsePodExtraHostsAndSanitizeProxyEnv(t *testing.T) {
	t.Parallel()

	hosts := []byte(`
# Kubernetes-managed hosts file.
127.0.0.1	localhost
::1	localhost ip6-localhost ip6-loopback
fe00::0	ip6-localnet
ff00::0	ip6-mcastprefix
ff02::1	ip6-allnodes
ff02::2	ip6-allrouters
10.244.1.10	my-devbox # pod self
10.96.1.20	db.internal db # host alias
2001:db8::42	v6host.internal
`)
	gotHosts := ParsePodExtraHosts(hosts, "my-devbox")
	wantHosts := []string{"db.internal:10.96.1.20", "db:10.96.1.20", "v6host.internal:2001:db8::42"}
	if !slices.Equal(gotHosts, wantHosts) {
		t.Fatalf("ParsePodExtraHosts() = %v, want %v", gotHosts, wantHosts)
	}

	// Proxy sanitization & inheritance.
	if got := SanitizeProxyEnv("", "", "", nil, true); len(got) != 0 {
		t.Fatalf("empty proxy env should be nil, got %v", got)
	}
	gotProxy := SanitizeProxyEnv(
		"http://cluster-proxy:3128",
		"",
		"10.0.0.0/8",
		[]string{
			"HTTP_PROXY=http://pod-proxy:8080",
			"HTTPS_PROXY=http://evil\nLD_PRELOAD=/bad.so",
			"https_proxy=https://pod-https:8443",
			"NO_PROXY=.svc.cluster.local",
		},
		true,
	)
	joined := strings.Join(gotProxy, "\n")
	if !strings.Contains(joined, "HTTP_PROXY=http://cluster-proxy:3128") ||
		!strings.Contains(joined, "HTTPS_PROXY=https://pod-https:8443") ||
		strings.Contains(joined, "LD_PRELOAD") ||
		!strings.Contains(joined, "NO_PROXY=10.0.0.0/8,.svc.cluster.local,localhost,127.0.0.1") {
		t.Fatalf("unexpected SanitizeProxyEnv output: %v", gotProxy)
	}
	noInherit := SanitizeProxyEnv("", "", "", []string{"HTTP_PROXY=http://pod-proxy:8080"}, false)
	if len(noInherit) != 0 {
		t.Fatalf("inheritPod=false should ignore pod proxy, got %v", noInherit)
	}
}

func TestStageRegistryCertsAndSecurityChecks(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "certs-src")
	etcUpper := filepath.Join(tmp, "etc-upper")

	// Missing directory should be skipped gracefully.
	if err := StageRegistryCerts([]string{filepath.Join(tmp, "does-not-exist")}, etcUpper); err != nil {
		t.Fatalf("missing srcDir should not fail: %v", err)
	}

	// K8s ConfigMap-style atomic_writer layout + hosts.toml CA staging.
	dataDir := filepath.Join(srcDir, "..2026_12_08_00_00", "harbor.local:8443")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "ca.crt"), []byte("HARBOR-CA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "client.key"), []byte("SECRET-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..2026_12_08_00_00", filepath.Join(srcDir, "..data")); err != nil {
		t.Fatal(err)
	}
	harborDir := filepath.Join(srcDir, "harbor.local:8443")
	if err := os.MkdirAll(harborDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..data", "harbor.local:8443", "ca.crt"), filepath.Join(harborDir, "ca.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..data", "harbor.local:8443", "client.key"), filepath.Join(harborDir, "client.key")); err != nil {
		t.Fatal(err)
	}

	// Containerd hosts.toml referencing a relative CA file.
	ctrRegDir := filepath.Join(srcDir, "mirror.corp.io")
	if err := os.MkdirAll(ctrRegDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrRegDir, "corp-root.pem"), []byte("CORP-ROOT-CA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrRegDir, "hosts.toml"), []byte("server = \"https://mirror.corp.io\"\nca = \"corp-root.pem\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := StageRegistryCerts([]string{srcDir}, etcUpper); err != nil {
		t.Fatalf("StageRegistryCerts() error = %v", err)
	}
	gotCA, err := os.ReadFile(filepath.Join(etcUpper, "docker", "certs.d", "harbor.local:8443", "ca.crt"))
	if err != nil || string(gotCA) != "HARBOR-CA" {
		t.Fatalf("staged ca.crt = (%q, %v)", string(gotCA), err)
	}
	keyInfo, err := os.Stat(filepath.Join(etcUpper, "docker", "certs.d", "harbor.local:8443", "client.key"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("staged client.key mode = (%v, %v), want 0600", keyInfo, err)
	}
	gotTomlCA, err := os.ReadFile(filepath.Join(etcUpper, "docker", "certs.d", "mirror.corp.io", "ca.crt"))
	if err != nil || string(gotTomlCA) != "CORP-ROOT-CA\n" {
		t.Fatalf("staged hosts.toml ca.crt = (%q, %v)", string(gotTomlCA), err)
	}

	// Symlink escaping srcDir must be rejected.
	outsideFile := filepath.Join(tmp, "outside.crt")
	_ = os.WriteFile(outsideFile, []byte("OUTSIDE"), 0o644)
	escapeDir := filepath.Join(tmp, "escape-src")
	_ = os.MkdirAll(filepath.Join(escapeDir, "evil.io"), 0o755)
	_ = os.Symlink(outsideFile, filepath.Join(escapeDir, "evil.io", "ca.crt"))
	if err := StageRegistryCerts([]string{escapeDir}, etcUpper); err == nil {
		t.Fatal("expected symlink escaping srcDir to be rejected")
	}

	// Path traversal in hosts.toml ca must be rejected.
	travDir := filepath.Join(tmp, "trav-src")
	_ = os.MkdirAll(filepath.Join(travDir, "evil.io"), 0o755)
	_ = os.WriteFile(filepath.Join(travDir, "evil.io", "hosts.toml"), []byte("ca = \"../../outside.crt\"\n"), 0o644)
	if err := StageRegistryCerts([]string{travDir}, etcUpper); err == nil {
		t.Fatal("expected .. traversal in hosts.toml ca to be rejected")
	}
}

func TestStageRegistryCertsBestEffortAndMultilineHostsToml(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "host-certs")
	etcUpper := filepath.Join(tmp, "etc-upper")

	// Valid registry with multiline ca = [ ... ] in hosts.toml (with comments and trailing comma).
	regDir := filepath.Join(srcDir, "reg.internal:5000")
	if err := os.MkdirAll(regDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(regDir, "ca1.pem"), []byte("CA-ONE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(regDir, "ca2.pem"), []byte("CA-TWO\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	hostsToml := `
server = "https://reg.internal:5000"
[host."https://mirror.internal:5000"]
  ca = [
    "ca1.pem", # primary root
    'ca2.pem', # secondary root
  ]
`
	if err := os.WriteFile(filepath.Join(regDir, "hosts.toml"), []byte(hostsToml), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dangling symlink and external symlink inside srcDir must be skipped with warnings instead of aborting.
	badDir := filepath.Join(srcDir, "broken.local")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tmp, "nonexistent.crt"), filepath.Join(badDir, "dangling.crt")); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(tmp, "outside.crt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(badDir, "external.crt")); err != nil {
		t.Fatal(err)
	}

	var warns []string
	err := StageRegistryCertsBestEffort(
		[]string{filepath.Join(tmp, "missing-dir"), srcDir},
		etcUpper,
		func(format string, args ...any) {
			warns = append(warns, fmt.Sprintf(format, args...))
		},
	)
	if err != nil {
		t.Fatalf("StageRegistryCertsBestEffort() error = %v", err)
	}
	if len(warns) < 2 {
		t.Fatalf("expected warnings for dangling and external symlinks, got %v", warns)
	}
	gotCA, err := os.ReadFile(filepath.Join(etcUpper, "docker", "certs.d", "reg.internal:5000", "ca.crt"))
	if err != nil || string(gotCA) != "CA-ONE\nCA-TWO\n" {
		t.Fatalf("staged multiline hosts.toml ca.crt = (%q, %v), want %q", string(gotCA), err, "CA-ONE\\nCA-TWO\\n")
	}

	// Path traversal in hosts.toml ca must STILL be rejected even in best-effort mode.
	travDir := filepath.Join(tmp, "trav-best-effort")
	_ = os.MkdirAll(filepath.Join(travDir, "evil.io"), 0o755)
	_ = os.WriteFile(filepath.Join(travDir, "evil.io", "hosts.toml"), []byte("ca = [\n  \"../../outside.crt\"\n]\n"), 0o644)
	if err := StageRegistryCertsBestEffort([]string{travDir}, etcUpper, nil); err == nil {
		t.Fatal("expected .. traversal in hosts.toml ca to be rejected in best-effort mode")
	}

	// Verify procRootPrefix & exact containerd namespace matching.
	if got := extractProcRootPrefix("/proc/1/root/etc/containerd/certs.d"); got != "/proc/1/root" {
		t.Fatalf("extractProcRootPrefix() = %q, want /proc/1/root", got)
	}
	if got := extractProcRootPrefix("/etc/containerd/certs.d"); got != "" {
		t.Fatalf("extractProcRootPrefix(/etc/...) = %q, want empty", got)
	}
	base := ContainerdNamespace("pod-a")
	if !matchesPodContainerdNamespace(base, base) ||
		!matchesPodContainerdNamespace(base+"-p", base) ||
		!matchesPodContainerdNamespace(base+"_history", base) {
		t.Fatal("expected exact base, -p, and _history namespaces to match")
	}
	if matchesPodContainerdNamespace(ContainerdNamespace("pod-a-2"), base) ||
		matchesPodContainerdNamespace(ContainerdNamespace("pod-a_extra"), base) {
		t.Fatal("prefix-colliding pod namespace must not match")
	}
}

func TestParseContainerConfigWithOptions(t *testing.T) {
	t.Parallel()

	opts := ParseConfigOptions{
		DefaultStorageLimitBytes: 30 << 30,
		MaxStorageLimitBytes:     40 << 30,
		DefaultLazyStart:         true,
		DefaultIdleTimeout:       20 * time.Minute,
	}

	cfg, err := ParseContainerConfigWithOptions(map[string]string{
		AnnotationMountPrefix + "devbox":       "/run/devbox-docker",
		AnnotationSocketUIDPrefix + "devbox":   "1000",
		AnnotationSocketGIDPrefix + "devbox":   "1000",
		AnnotationSocketModePrefix + "devbox":  "0600",
		AnnotationIdleTimeoutPrefix + "devbox": "off",
		AnnotationLazyStartPrefix + "devbox":   "false",
	}, "devbox", opts)
	if err != nil {
		t.Fatalf("ParseContainerConfigWithOptions() error = %v", err)
	}
	if cfg.StorageLimitBytes != 30<<30 ||
		cfg.LazyStart || !cfg.LazyStartSet ||
		cfg.IdleTimeout != 0 || !cfg.IdleTimeoutSet ||
		cfg.SocketUID == nil || *cfg.SocketUID != 1000 ||
		cfg.SocketGID == nil || *cfg.SocketGID != 1000 ||
		cfg.SocketMode != 0o600 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	// Exceeding MaxStorageLimitBytes fails.
	if _, err := ParseContainerConfigWithOptions(map[string]string{
		AnnotationMountPrefix + "devbox":        "/run/devbox-docker",
		AnnotationStorageLimitPrefix + "devbox": "50Gi",
	}, "devbox", opts); err == nil {
		t.Fatal("expected storage-limit > MaxStorageLimitBytes to fail")
	}

	// Invalid socket-mode fails.
	for _, badMode := range []string{"0777", "0644", "abc"} {
		if _, err := ParseContainerConfigWithOptions(map[string]string{
			AnnotationMountPrefix + "devbox":      "/run/devbox-docker",
			AnnotationSocketModePrefix + "devbox": badMode,
		}, "devbox", opts); err == nil {
			t.Fatalf("expected socket-mode %q to fail", badMode)
		}
	}
}

func TestAuditLoggerAndLogRotation(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := NewLogger("debug", "json", &buf)
	audit := &AuditLogger{Logger: logger, Enabled: true}
	audit.Log("container.create", "deny", "registry_blocked", "pod", "ns/pod1", "image", "evil.io/x")

	var disabled *AuditLogger
	disabled.Log("noop", "allow", "nil_safe")

	var record map[string]any
	if err := json.Unmarshal(buf.Bytes(), &record); err != nil {
		t.Fatalf("audit JSON output invalid (%q): %v", buf.String(), err)
	}
	if record["audit"] != true || record["action"] != "container.create" || record["decision"] != "deny" || record["reason"] != "registry_blocked" {
		t.Fatalf("unexpected audit record: %+v", record)
	}

	// Log rotation + open O_APPEND FD safety + sanitized tail.
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dockerd.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	rotated, err := RotateLogIfOversize(logPath, 500, 128)
	if err != nil || rotated {
		t.Fatalf("small log should not rotate: rotated=%t err=%v", rotated, err)
	}

	line := "msg=/run/docker-nri/p1/private/daemon.sock data=/var/lib/docker-nri/p1 opt=/opt/docker-nri/bin/dockerd cg=/sys/fs/cgroup/kubepods\n"
	for range 12 {
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
	}
	rotated, err = RotateLogIfOversize(logPath, 500, 200)
	if err != nil || !rotated {
		t.Fatalf("oversize log should rotate: rotated=%t err=%v", rotated, err)
	}
	if _, err := f.WriteString("post-rotate-line\n"); err != nil {
		t.Fatalf("write after truncate failed: %v", err)
	}
	backupData, err := os.ReadFile(logPath + ".1")
	if err != nil || len(backupData) != 200 {
		t.Fatalf("backup log .1 size = (%d, %v), want 200", len(backupData), err)
	}
	curData, err := os.ReadFile(logPath)
	if err != nil || string(curData) != "post-rotate-line\n" {
		t.Fatalf("post-rotate log = (%q, %v)", string(curData), err)
	}

	tail := ReadSanitizedLogTail(logPath+".1", 150)
	if strings.Contains(tail, "/run/docker-nri/") ||
		strings.Contains(tail, "/var/lib/docker-nri/") ||
		strings.Contains(tail, "/opt/docker-nri/") ||
		strings.Contains(tail, "/sys/fs/cgroup/") {
		t.Fatalf("ReadSanitizedLogTail failed to redact host paths: %q", tail)
	}
	if !strings.HasPrefix(tail, "msg=[REDACTED]/") {
		t.Fatalf("ReadSanitizedLogTail should trim leading partial line when truncated mid-file: %q", tail)
	}
}
