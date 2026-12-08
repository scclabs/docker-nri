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
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// DaemonAddressPool configures an IPAM subnet pool in dockerd's daemon.json.
type DaemonAddressPool struct {
	Base string `json:"base"`
	Size int    `json:"size"`
}

// DaemonRuntime registers an OCI runtime binary in dockerd's daemon.json.
type DaemonRuntime struct {
	Path string `json:"path"`
}

// DaemonBuilderGC configures BuildKit embedded garbage collection in daemon.json.
type DaemonBuilderGC struct {
	Enabled            bool   `json:"enabled"`
	DefaultKeepStorage string `json:"defaultKeepStorage,omitempty"`
}

// DaemonBuilderConfig configures dockerd's BuildKit builder section in daemon.json.
type DaemonBuilderConfig struct {
	GC *DaemonBuilderGC `json:"gc,omitempty"`
}

// DaemonConfig is the cross-platform JSON model serialized to per-Pod daemon.json.
type DaemonConfig struct {
	Hosts                      []string                 `json:"hosts"`
	PIDFile                    string                   `json:"pidfile"`
	DataRoot                   string                   `json:"data-root"`
	ExecRoot                   string                   `json:"exec-root"`
	StorageDriver              string                   `json:"storage-driver,omitempty"`
	Containerd                 string                   `json:"containerd"`
	ContainerdNamespace        string                   `json:"containerd-namespace"`
	ContainerdPluginsNamespace string                   `json:"containerd-plugins-namespace"`
	Features                   map[string]bool          `json:"features"`
	ExecOpts                   []string                 `json:"exec-opts"`
	CgroupParent               string                   `json:"cgroup-parent"`
	DefaultCgroupnsMode        string                   `json:"default-cgroupns-mode"`
	DefaultRuntime             string                   `json:"default-runtime"`
	Runtimes                   map[string]DaemonRuntime `json:"runtimes"`
	InitPath                   string                   `json:"init-path"`
	UserlandProxyPath          string                   `json:"userland-proxy-path"`
	BIP                        string                   `json:"bip"`
	DefaultAddressPools        []DaemonAddressPool      `json:"default-address-pools"`
	MTU                        int                      `json:"mtu,omitempty"`
	IPv6                       bool                     `json:"ipv6,omitempty"`
	FixedCIDRV6                string                   `json:"fixed-cidr-v6,omitempty"`
	DNS                        []string                 `json:"dns,omitempty"`
	DNSSearch                  []string                 `json:"dns-search,omitempty"`
	DefaultShmSize             string                   `json:"default-shm-size,omitempty"`
	RegistryMirrors            []string                 `json:"registry-mirrors,omitempty"`
	InsecureRegistries         []string                 `json:"insecure-registries,omitempty"`
	LogDriver                  string                   `json:"log-driver"`
	LogOpts                    map[string]string        `json:"log-opts"`
	LiveRestore                bool                     `json:"live-restore"`
	ShutdownTimeout            int                      `json:"shutdown-timeout"`
	MaxConcurrentDownloads     int                      `json:"max-concurrent-downloads,omitempty"`
	MaxConcurrentUploads       int                      `json:"max-concurrent-uploads,omitempty"`
	Builder                    *DaemonBuilderConfig     `json:"builder,omitempty"`
}

// DaemonTemplatePolicy stores cluster-wide daemon.json defaults persisted inside Policy.
type DaemonTemplatePolicy struct {
	BIP                    string              `json:"bip,omitempty"`
	DefaultAddressPools    []DaemonAddressPool `json:"defaultAddressPools,omitempty"`
	IPv6                   bool                `json:"ipv6,omitempty"`
	FixedCIDRV6            string              `json:"fixedCidrV6,omitempty"`
	DNS                    []string            `json:"dns,omitempty"`
	DNSSearch              []string            `json:"dnsSearch,omitempty"`
	DefaultShmSize         string              `json:"defaultShmSize,omitempty"`
	RegistryMirrors        []string            `json:"registryMirrors,omitempty"`
	InsecureRegistries     []string            `json:"insecureRegistries,omitempty"`
	RegistryCertsDir       string              `json:"registryCertsDir,omitempty"`
	HTTPProxy              string              `json:"httpProxy,omitempty"`
	HTTPSProxy             string              `json:"httpsProxy,omitempty"`
	NoProxy                string              `json:"noProxy,omitempty"`
	InheritPodProxy        *bool               `json:"inheritPodProxy,omitempty"`
	LogMaxSize             string              `json:"logMaxSize,omitempty"`
	LogMaxFile             string              `json:"logMaxFile,omitempty"`
	ShutdownTimeout        int                 `json:"shutdownTimeout,omitempty"`
	MaxConcurrentDownloads int                 `json:"maxConcurrentDownloads,omitempty"`
	MaxConcurrentUploads   int                 `json:"maxConcurrentUploads,omitempty"`
	BuildKitGCEnabled      *bool               `json:"buildkitGCEnabled,omitempty"`
	BuildKitGCKeepStorage  string              `json:"buildkitGCKeepStorage,omitempty"`
}

// BuildDockerDaemonConfig constructs a complete per-Pod dockerd daemon.json
// configuration by merging cluster template settings in pol with discovered
// host registry mirrors and Pod storage settings.
func BuildDockerDaemonConfig(
	pol Policy,
	hostOptDir, containerdSock, daemonSock, execRoot string,
	mtu int,
	discoveredMirrors, discoveredInsecure []string,
) DaemonConfig {
	tmpl := pol.DaemonTemplate

	bip := "198.18.0.1/24"
	if tmpl != nil && strings.TrimSpace(tmpl.BIP) != "" {
		bip = strings.TrimSpace(tmpl.BIP)
	}

	pools := []DaemonAddressPool{{Base: "198.19.0.0/16", Size: 24}}
	if tmpl != nil && len(tmpl.DefaultAddressPools) > 0 {
		pools = slices.Clone(tmpl.DefaultAddressPools)
	}

	logMaxSize := "50m"
	if tmpl != nil && strings.TrimSpace(tmpl.LogMaxSize) != "" {
		logMaxSize = strings.TrimSpace(tmpl.LogMaxSize)
	}
	logMaxFile := "3"
	if tmpl != nil && strings.TrimSpace(tmpl.LogMaxFile) != "" {
		logMaxFile = strings.TrimSpace(tmpl.LogMaxFile)
	}
	shutdownTimeout := 5
	if tmpl != nil && tmpl.ShutdownTimeout > 0 {
		shutdownTimeout = tmpl.ShutdownTimeout
	}

	features := map[string]bool{"containerd-snapshotter": true}
	storageDriver := ""
	if pol.PersistentData {
		storageDriver = "overlay2"
		features = map[string]bool{"containerd-snapshotter": false}
	}

	var configuredMirrors, configuredInsecure []string
	if tmpl != nil {
		configuredMirrors = tmpl.RegistryMirrors
		configuredInsecure = tmpl.InsecureRegistries
	}
	mirrors := mergeUniqueStrings(configuredMirrors, discoveredMirrors)
	insecure := mergeUniqueStrings(configuredInsecure, discoveredInsecure)

	cfg := DaemonConfig{
		Hosts:                      []string{"unix://" + daemonSock},
		PIDFile:                    filepath.Join(pol.PrivateDir, "dockerd.pid"),
		DataRoot:                   pol.DataDir,
		ExecRoot:                   execRoot,
		StorageDriver:              storageDriver,
		Containerd:                 containerdSock,
		ContainerdNamespace:        ContainerdNamespace(pol.PodKey),
		ContainerdPluginsNamespace: ContainerdNamespace(pol.PodKey) + "-p",
		Features:                   features,
		ExecOpts:                   []string{"native.cgroupdriver=cgroupfs"},
		CgroupParent:               path.Join(pol.PodCgroup, "docker"),
		DefaultCgroupnsMode:        "private",
		DefaultRuntime:             "docker-nri-runc",
		Runtimes: map[string]DaemonRuntime{
			"docker-nri-runc": {Path: filepath.Join(hostOptDir, "bin", "docker-nri-runc")},
		},
		InitPath:            filepath.Join(hostOptDir, "bin", "docker-init"),
		UserlandProxyPath:   filepath.Join(hostOptDir, "bin", "docker-proxy"),
		BIP:                 bip,
		DefaultAddressPools: pools,
		MTU:                 mtu,
		RegistryMirrors:     mirrors,
		InsecureRegistries:  insecure,
		LogDriver:           "json-file",
		LogOpts: map[string]string{
			"max-size": logMaxSize,
			"max-file": logMaxFile,
		},
		LiveRestore:     false,
		ShutdownTimeout: shutdownTimeout,
	}

	if tmpl != nil {
		cfg.IPv6 = tmpl.IPv6
		cfg.FixedCIDRV6 = strings.TrimSpace(tmpl.FixedCIDRV6)
		if len(tmpl.DNS) > 0 {
			cfg.DNS = mergeUniqueStrings(tmpl.DNS, nil)
		}
		if len(tmpl.DNSSearch) > 0 {
			cfg.DNSSearch = mergeUniqueStrings(tmpl.DNSSearch, nil)
		}
		cfg.DefaultShmSize = strings.TrimSpace(tmpl.DefaultShmSize)
		if tmpl.MaxConcurrentDownloads > 0 {
			cfg.MaxConcurrentDownloads = tmpl.MaxConcurrentDownloads
		}
		if tmpl.MaxConcurrentUploads > 0 {
			cfg.MaxConcurrentUploads = tmpl.MaxConcurrentUploads
		}
	}

	gcEnabled := true
	if tmpl != nil && tmpl.BuildKitGCEnabled != nil {
		gcEnabled = *tmpl.BuildKitGCEnabled
	}
	if gcEnabled {
		keepBytes := pol.BuildKitGCKeepBytes
		if keepBytes <= 0 {
			var keepStr string
			if tmpl != nil {
				keepStr = tmpl.BuildKitGCKeepStorage
			}
			keepBytes = ComputeBuildKitGCKeepBytes(keepStr, pol.StorageLimitBytes, pol.PersistentData)
		}
		cfg.Builder = &DaemonBuilderConfig{
			GC: &DaemonBuilderGC{
				Enabled:            true,
				DefaultKeepStorage: strconv.FormatInt(keepBytes, 10),
			},
		}
	}
	return cfg
}

func mergeUniqueStrings(a, b []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, list := range [2][]string{a, b} {
		for _, item := range list {
			s := strings.TrimSpace(item)
			if s == "" {
				continue
			}
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// ParsePodExtraHosts extracts non-comment, non-localhost/loopback/IPv6-standard
// entries from a Pod's /etc/hosts file formatted as "hostname:ip" for HostConfig.ExtraHosts.
func ParsePodExtraHosts(hostsContent []byte, podHostname string) []string {
	if len(hostsContent) == 0 {
		return nil
	}
	podHost := strings.TrimSpace(podHostname)
	var out []string
	seen := make(map[string]struct{})

	for line := range strings.SplitSeq(string(hostsContent), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if ip == nil || isSkippedHostsIP(ip) {
			continue
		}
		ipStr := ip.String()
		for _, host := range fields[1:] {
			if isSkippedHostAlias(host, podHost) || !isValidExtraHostToken(host) {
				continue
			}
			entry := host + ":" + ipStr
			if _, dup := seen[entry]; dup {
				continue
			}
			seen[entry] = struct{}{}
			out = append(out, entry)
		}
	}
	return out
}

func isSkippedHostsIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip.To4() == nil && len(ip) == net.IPv6len {
		// Skip standard /etc/hosts IPv6 reserved entries (fe00::0, ff00::0, ff02::*).
		if ip[0] == 0xfe && ip[1] == 0x00 {
			return true
		}
		if ip[0] == 0xff {
			return true
		}
	}
	return false
}

func isSkippedHostAlias(host, podHost string) bool {
	if podHost != "" && strings.EqualFold(host, podHost) {
		return true
	}
	switch strings.ToLower(host) {
	case "localhost",
		"localhost.localdomain",
		"localhost4",
		"localhost4.localdomain4",
		"localhost6",
		"localhost6.localdomain6",
		"ip6-localhost",
		"ip6-loopback",
		"ip6-localnet",
		"ip6-mcastprefix",
		"ip6-allnodes",
		"ip6-allrouters":
		return true
	default:
		return false
	}
}

func isValidExtraHostToken(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f || c == ':' || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

// SanitizeProxyEnv validates proxy settings against CR/LF/NUL injection, applies
// cluster overrides over Pod environment proxy variables when inheritPod is true,
// and ensures localhost and 127.0.0.1 are included in NO_PROXY.
func SanitizeProxyEnv(clusterHTTP, clusterHTTPS, clusterNo string, podEnv []string, inheritPod bool) []string {
	var podHTTP, podHTTPUpper, podHTTPS, podHTTPSUpper string
	var podNoUpper, podNoLower string

	if inheritPod {
		for _, kv := range podEnv {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			if v == "" || !isCleanProxyValue(v) {
				continue
			}
			switch k {
			case "HTTP_PROXY":
				podHTTPUpper = v
			case "http_proxy":
				podHTTP = v
			case "HTTPS_PROXY":
				podHTTPSUpper = v
			case "https_proxy":
				podHTTPS = v
			case "NO_PROXY":
				podNoUpper = v
			case "no_proxy":
				podNoLower = v
			}
		}
	}

	httpVal := firstCleanProxy(clusterHTTP, podHTTPUpper, podHTTP)
	httpsVal := firstCleanProxy(clusterHTTPS, podHTTPSUpper, podHTTPS)

	var noItems []string
	noSeen := make(map[string]struct{})
	addNoProxyList := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || !isCleanProxyValue(raw) {
			return
		}
		for tok := range strings.SplitSeq(raw, ",") {
			t := strings.TrimSpace(tok)
			if t == "" {
				continue
			}
			if _, dup := noSeen[t]; dup {
				continue
			}
			noSeen[t] = struct{}{}
			noItems = append(noItems, t)
		}
	}

	addNoProxyList(clusterNo)
	if inheritPod {
		addNoProxyList(podNoUpper)
		addNoProxyList(podNoLower)
	}

	if httpVal == "" && httpsVal == "" && len(noItems) == 0 {
		return nil
	}

	for _, req := range [2]string{"localhost", "127.0.0.1"} {
		if _, exists := noSeen[req]; !exists {
			noSeen[req] = struct{}{}
			noItems = append(noItems, req)
		}
	}
	noVal := strings.Join(noItems, ",")

	var out []string
	if httpVal != "" {
		out = append(out, "HTTP_PROXY="+httpVal, "http_proxy="+httpVal)
	}
	if httpsVal != "" {
		out = append(out, "HTTPS_PROXY="+httpsVal, "https_proxy="+httpsVal)
	}
	if noVal != "" {
		out = append(out, "NO_PROXY="+noVal, "no_proxy="+noVal)
	}
	return out
}

func firstCleanProxy(candidates ...string) string {
	for _, c := range candidates {
		trimmed := strings.TrimSpace(c)
		if trimmed != "" && isCleanProxyValue(trimmed) {
			return trimmed
		}
	}
	return ""
}

func isCleanProxyValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// StageRegistryCerts walks configured certificate directories (skipping missing
// ones gracefully), copies *.crt, *.cert, *.key, *.pem preserving their
// <registry-host[:port]>/<file> structure into <etcUpper>/docker/certs.d/,
// rejects path traversal and symlinks escaping srcDir, and resolves ca = "..."
// entries in containerd hosts.toml files into <etcUpper>/docker/certs.d/<host>/ca.crt.
func StageRegistryCerts(srcDirs []string, etcUpper string) error {
	return stageRegistryCerts(srcDirs, etcUpper, false, nil)
}

// StageRegistryCertsBestEffort behaves like StageRegistryCerts for host system
// cert directories (/etc/docker/certs.d, /etc/containerd/certs.d): it still
// rejects path traversal ("..") in filenames and hosts.toml ca entries, but
// skips missing directories, broken symlinks, and external symlinks with warnf
// instead of aborting daemon startup.
func StageRegistryCertsBestEffort(srcDirs []string, etcUpper string, warnf func(string, ...any)) error {
	return stageRegistryCerts(srcDirs, etcUpper, true, warnf)
}

func emitCertWarning(warnf func(string, ...any), format string, args ...any) {
	if warnf != nil {
		warnf(format, args...)
	}
}

func stageRegistryCerts(srcDirs []string, etcUpper string, bestEffort bool, warnf func(string, ...any)) error {
	if len(srcDirs) == 0 {
		return nil
	}
	if strings.TrimSpace(etcUpper) == "" {
		return fmt.Errorf("docker-nri: etcUpper directory cannot be empty")
	}
	certsDstRoot := filepath.Join(etcUpper, "docker", "certs.d")

	for _, srcDir := range srcDirs {
		trimmed := strings.TrimSpace(srcDir)
		if trimmed == "" {
			continue
		}
		absSrc, err := filepath.Abs(filepath.Clean(trimmed))
		if err != nil {
			if bestEffort {
				emitCertWarning(warnf, "skipping cert dir %q: %v", trimmed, err)
				continue
			}
			return fmt.Errorf("docker-nri: resolve cert dir %q: %w", trimmed, err)
		}
		info, statErr := os.Stat(absSrc)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			}
			if bestEffort {
				emitCertWarning(warnf, "skipping cert dir %q: %v", trimmed, statErr)
				continue
			}
			return fmt.Errorf("docker-nri: stat cert dir %q: %w", trimmed, statErr)
		}
		if !info.IsDir() {
			continue
		}
		evalSrc, err := filepath.EvalSymlinks(absSrc)
		if err != nil {
			if bestEffort {
				emitCertWarning(warnf, "skipping cert dir %q: %v", trimmed, err)
				continue
			}
			return fmt.Errorf("docker-nri: eval cert dir %q: %w", trimmed, err)
		}
		visited := map[string]struct{}{evalSrc: {}}
		if err := walkRegistryCertTree(absSrc, evalSrc, absSrc, "", certsDstRoot, visited, bestEffort, warnf); err != nil {
			return err
		}
	}
	return nil
}

func walkRegistryCertTree(
	rootAbs, rootEval, curAbs, relDir, certsDstRoot string,
	visited map[string]struct{},
	bestEffort bool,
	warnf func(string, ...any),
) error {
	entries, err := os.ReadDir(curAbs)
	if err != nil {
		if bestEffort {
			emitCertWarning(warnf, "skipping unreadable cert dir %q: %v", curAbs, err)
			return nil
		}
		return fmt.Errorf("docker-nri: read cert dir %q: %w", curAbs, err)
	}
	for _, e := range entries {
		name := e.Name()
		if name == "" || name == "." || name == ".." {
			return fmt.Errorf("docker-nri: invalid path segment %q under %s", name, rootAbs)
		}
		// Skip Kubernetes ConfigMap/Secret atomic_writer metadata directories (..data, ..2026_*).
		if strings.HasPrefix(name, "..") {
			continue
		}
		fullPath := filepath.Join(curAbs, name)
		relPath := name
		if relDir != "" {
			relPath = filepath.Join(relDir, name)
		}
		if hasDotDotSegment(relPath) {
			return fmt.Errorf("docker-nri: path traversal rejected: %q", relPath)
		}

		if e.Type()&os.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(fullPath)
			if err != nil {
				if bestEffort {
					emitCertWarning(warnf, "skipping broken cert symlink %s: %v", fullPath, err)
					continue
				}
				return fmt.Errorf("docker-nri: resolve cert symlink %s: %w", fullPath, err)
			}
			if !isWithinDir(rootEval, resolved) {
				if bestEffort {
					emitCertWarning(warnf, "skipping external cert symlink %s -> %s (outside %s)", fullPath, resolved, rootAbs)
					continue
				}
				return fmt.Errorf("docker-nri: symlink %s escapes %s", fullPath, rootAbs)
			}
			st, statErr := os.Stat(resolved)
			if statErr != nil {
				if bestEffort {
					emitCertWarning(warnf, "skipping cert symlink target %s: %v", resolved, statErr)
					continue
				}
				return fmt.Errorf("docker-nri: stat symlink target %s: %w", resolved, statErr)
			}
			if st.IsDir() {
				if _, seen := visited[resolved]; seen {
					continue
				}
				visited[resolved] = struct{}{}
				if err := walkRegistryCertTree(rootAbs, rootEval, resolved, relPath, certsDstRoot, visited, bestEffort, warnf); err != nil {
					return err
				}
				continue
			}
			if st.Mode().IsRegular() {
				if err := stageCertOrHostsFile(rootAbs, rootEval, resolved, relPath, certsDstRoot, bestEffort, warnf); err != nil {
					return err
				}
			}
			continue
		}

		if e.IsDir() {
			if err := walkRegistryCertTree(rootAbs, rootEval, fullPath, relPath, certsDstRoot, visited, bestEffort, warnf); err != nil {
				return err
			}
			continue
		}

		if e.Type().IsRegular() {
			if err := stageCertOrHostsFile(rootAbs, rootEval, fullPath, relPath, certsDstRoot, bestEffort, warnf); err != nil {
				return err
			}
		}
	}
	return nil
}

func stageCertOrHostsFile(
	rootAbs, rootEval, srcFile, relPath, certsDstRoot string,
	bestEffort bool,
	warnf func(string, ...any),
) error {
	base := filepath.Base(relPath)
	if strings.EqualFold(base, "hosts.toml") {
		hostRel := filepath.Dir(relPath)
		if hostRel == "." || hostRel == "" || hasDotDotSegment(hostRel) {
			return nil
		}
		raw, err := readLimitedFile(srcFile, 1<<20)
		if err != nil {
			if bestEffort {
				emitCertWarning(warnf, "skipping unreadable hosts.toml %s: %v", srcFile, err)
				return nil
			}
			return fmt.Errorf("docker-nri: read %s: %w", srcFile, err)
		}
		caRefs := parseHostsTomlCA(raw)
		if len(caRefs) == 0 {
			return nil
		}
		procPrefix := extractProcRootPrefix(rootAbs)
		var caCombined []byte
		for _, caRef := range caRefs {
			if hasDotDotSegment(caRef) || strings.ContainsRune(caRef, '\x00') {
				return fmt.Errorf("docker-nri: invalid ca path %q in %s", caRef, srcFile)
			}
			cand := caRef
			isRel := !filepath.IsAbs(caRef)
			if isRel {
				cand = filepath.Join(filepath.Dir(srcFile), filepath.FromSlash(caRef))
			} else if procPrefix != "" && !isWithinDir(procPrefix, filepath.Clean(caRef)) {
				cand = filepath.Join(procPrefix, strings.TrimPrefix(filepath.FromSlash(caRef), string(filepath.Separator)))
			}
			resolved, rErr := filepath.EvalSymlinks(cand)
			if rErr != nil {
				if bestEffort {
					if _, lErr := os.Lstat(cand); lErr == nil {
						emitCertWarning(warnf, "skipping broken hosts.toml ca symlink %s: %v", cand, rErr)
					}
				}
				continue
			}
			if isRel || strings.HasPrefix(filepath.Clean(cand), rootAbs+string(filepath.Separator)) {
				if !isWithinDir(rootEval, resolved) {
					if bestEffort {
						emitCertWarning(warnf, "skipping external hosts.toml ca %q -> %s (outside %s)", caRef, resolved, rootAbs)
						continue
					}
					return fmt.Errorf("docker-nri: hosts.toml ca %q escapes %s", caRef, rootAbs)
				}
			}
			st, sErr := os.Stat(resolved)
			if sErr != nil || !st.Mode().IsRegular() {
				continue
			}
			b, rErr := readLimitedFile(resolved, 4<<20)
			if rErr != nil {
				if bestEffort {
					emitCertWarning(warnf, "skipping unreadable hosts.toml ca %s: %v", resolved, rErr)
					continue
				}
				return fmt.Errorf("docker-nri: read ca %s: %w", resolved, rErr)
			}
			if len(caCombined) > 0 && caCombined[len(caCombined)-1] != '\n' {
				caCombined = append(caCombined, '\n')
			}
			caCombined = append(caCombined, b...)
		}
		if len(caCombined) > 0 {
			dst := filepath.Join(certsDstRoot, hostRel, "ca.crt")
			if err := writeCertFileAtomic(dst, caCombined, 0o644); err != nil {
				return err
			}
		}
		return nil
	}

	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".crt", ".cert", ".key", ".pem":
		data, err := readLimitedFile(srcFile, 4<<20)
		if err != nil {
			if bestEffort {
				emitCertWarning(warnf, "skipping unreadable cert %s: %v", srcFile, err)
				return nil
			}
			return fmt.Errorf("docker-nri: read cert %s: %w", srcFile, err)
		}
		perm := os.FileMode(0o644)
		if ext == ".key" || ext == ".pem" {
			perm = 0o600
		}
		dst := filepath.Join(certsDstRoot, relPath)
		return writeCertFileAtomic(dst, data, perm)
	default:
		return nil
	}
}

func extractProcRootPrefix(rootAbs string) string {
	cleaned := filepath.Clean(rootAbs)
	after, ok := strings.CutPrefix(cleaned, "/proc/")
	if !ok {
		return ""
	}
	pidPart, rest, hasSlash := strings.Cut(after, "/")
	if !hasSlash || pidPart == "" {
		return ""
	}
	if pidPart != "self" {
		for i := 0; i < len(pidPart); i++ {
			if pidPart[i] < '0' || pidPart[i] > '9' {
				return ""
			}
		}
	}
	if rest == "root" || strings.HasPrefix(rest, "root/") {
		return "/proc/" + pidPart + "/root"
	}
	return ""
}

func parseHostsTomlCA(raw []byte) []string {
	var out []string
	inArray := false
	var arrayBuf strings.Builder

	parseArrayItems := func(inner string) {
		for _, item := range splitTomlArrayItems(inner) {
			if s, ok := unquoteTomlString(strings.TrimSpace(item)); ok && s != "" {
				out = append(out, s)
			}
		}
	}

	for line := range strings.SplitSeq(string(raw), "\n") {
		stripped := strings.TrimSpace(stripTomlComment(line))
		if stripped == "" {
			continue
		}
		if inArray {
			if endIdx := findClosingBracketOutsideQuotes(stripped); endIdx >= 0 {
				arrayBuf.WriteByte(' ')
				arrayBuf.WriteString(stripped[:endIdx])
				parseArrayItems(arrayBuf.String())
				arrayBuf.Reset()
				inArray = false
			} else {
				arrayBuf.WriteByte(' ')
				arrayBuf.WriteString(stripped)
			}
			continue
		}
		k, v, ok := strings.Cut(stripped, "=")
		if !ok || strings.TrimSpace(k) != "ca" {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if strings.HasPrefix(v, "[") {
			rest := v[1:]
			if endIdx := findClosingBracketOutsideQuotes(rest); endIdx >= 0 {
				parseArrayItems(rest[:endIdx])
			} else {
				inArray = true
				arrayBuf.Reset()
				arrayBuf.WriteString(rest)
			}
		} else if s, ok := unquoteTomlString(v); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func findClosingBracketOutsideQuotes(s string) int {
	var inDouble, inSingle, escaped bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case ']':
			return i
		}
	}
	return -1
}

func splitTomlArrayItems(s string) []string {
	var items []string
	var inDouble, inSingle, escaped bool
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case ',':
			items = append(items, s[start:i])
			start = i + 1
		}
	}
	if start <= len(s) {
		items = append(items, s[start:])
	}
	return items
}

func matchesPodContainerdNamespace(ns, base string) bool {
	return ns == base || ns == base+"-p" || ns == base+"_history"
}

func stripTomlComment(line string) string {
	var inDouble, inSingle, escaped bool
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return line[:i]
		}
	}
	return line
}

func unquoteTomlString(s string) (string, bool) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		u, err := strconv.Unquote(s)
		return u, err == nil
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1], true
	}
	return "", false
}

func hasDotDotSegment(p string) bool {
	s := strings.ReplaceAll(p, `\`, "/")
	for seg := range strings.SplitSeq(s, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isWithinDir(baseEval, targetEval string) bool {
	rel, err := filepath.Rel(baseEval, targetEval)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func readLimitedFile(p string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", p, maxBytes)
	}
	return data, nil
}

func writeCertFileAtomic(dst string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("docker-nri: mkdir %s: %w", filepath.Dir(dst), err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cert-*.tmp")
	if err != nil {
		return fmt.Errorf("docker-nri: create temp cert %s: %w", dst, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		cleanup()
		return err
	}
	return nil
}
