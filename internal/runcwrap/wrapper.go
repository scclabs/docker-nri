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

package runcwrap

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"github.com/scclabs/docker-nri/internal/nri"
)

// AllowedOCICapabilities lists the exact Linux capabilities permitted for inner
// containers (matching the PSA baseline: 9 capabilities, bitmask 0x404fb).
var AllowedOCICapabilities = []string{
	"CAP_CHOWN",
	"CAP_DAC_OVERRIDE",
	"CAP_FOWNER",
	"CAP_FSETID",
	"CAP_KILL",
	"CAP_NET_BIND_SERVICE",
	"CAP_SETGID",
	"CAP_SETUID",
	"CAP_SYS_CHROOT",
}

var capBitByName = map[string]uint{
	"CAP_CHOWN":              0,
	"CAP_DAC_OVERRIDE":       1,
	"CAP_DAC_READ_SEARCH":    2,
	"CAP_FOWNER":             3,
	"CAP_FSETID":             4,
	"CAP_KILL":               5,
	"CAP_SETGID":             6,
	"CAP_SETUID":             7,
	"CAP_SETPCAP":            8,
	"CAP_LINUX_IMMUTABLE":    9,
	"CAP_NET_BIND_SERVICE":   10,
	"CAP_NET_BROADCAST":      11,
	"CAP_NET_ADMIN":          12,
	"CAP_NET_RAW":            13,
	"CAP_IPC_LOCK":           14,
	"CAP_IPC_OWNER":          15,
	"CAP_SYS_MODULE":         16,
	"CAP_SYS_RAWIO":          17,
	"CAP_SYS_CHROOT":         18,
	"CAP_SYS_PTRACE":         19,
	"CAP_SYS_PACCT":          20,
	"CAP_SYS_ADMIN":          21,
	"CAP_SYS_BOOT":           22,
	"CAP_SYS_NICE":           23,
	"CAP_SYS_RESOURCE":       24,
	"CAP_SYS_TIME":           25,
	"CAP_SYS_TTY_CONFIG":     26,
	"CAP_MKNOD":              27,
	"CAP_LEASE":              28,
	"CAP_AUDIT_WRITE":        29,
	"CAP_AUDIT_CONTROL":      30,
	"CAP_SETFCAP":            31,
	"CAP_MAC_OVERRIDE":       32,
	"CAP_MAC_ADMIN":          33,
	"CAP_SYSLOG":             34,
	"CAP_WAKE_ALARM":         35,
	"CAP_BLOCK_SUSPEND":      36,
	"CAP_AUDIT_READ":         37,
	"CAP_PERFMON":            38,
	"CAP_BPF":                39,
	"CAP_CHECKPOINT_RESTORE": 40,
}

var defaultMaskedPaths = []string{
	"/proc/acpi",
	"/proc/asound",
	"/proc/kcore",
	"/proc/keys",
	"/proc/kmsg",
	"/proc/latency_stats",
	"/proc/timer_list",
	"/proc/timer_stats",
	"/proc/sched_debug",
	"/proc/scsi",
	"/sys/firmware",
	"/sys/devices/virtual/powercap",
	"/sys/kernel/debug",
	"/sys/kernel/tracing",
}

var defaultReadonlyPaths = []string{
	"/proc/bus",
	"/proc/fs",
	"/proc/irq",
	"/proc/sys",
	"/proc/sysrq-trigger",
}

var safeCharDevices = map[[2]int64]bool{
	{1, 3}: true, // /dev/null
	{1, 5}: true, // /dev/zero
	{1, 7}: true, // /dev/full
	{1, 8}: true, // /dev/random
	{1, 9}: true, // /dev/urandom
	{5, 0}: true, // /dev/tty
	{5, 1}: true, // /dev/console
	{5, 2}: true, // /dev/ptmx
}

var versionedSoRe = regexp.MustCompile(`^(lib[a-zA-Z0-9_-]+\.so)\.([0-9]+)(\.[0-9].*)$`)

// ParsedInvocation holds parsed global + subcommand flags for a runc call.
type ParsedInvocation struct {
	RootDir       string
	Subcommand    string
	BundleDir     string
	ProcessFile   string
	ResourcesFile string
	ContainerID   string
}

// ParseRuncArgs extracts the subcommand, --root, --bundle, --process, and
// container ID without altering unknown flags passed by containerd-shim or BuildKit.
func ParseRuncArgs(args []string) ParsedInvocation {
	inv := ParsedInvocation{BundleDir: "."}
	i := 0
	for i < len(args) {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			inv.Subcommand = a
			i++
			break
		}
		if a == "--debug" || a == "--systemd-cgroup" || a == "-v" || a == "--version" || a == "-h" || a == "--help" {
			i++
			continue
		}
		if val, ok := cutFlagValue(args, &i, "--root"); ok {
			inv.RootDir = val
			continue
		}
		for _, gf := range []string{"--log", "--log-format", "--criu", "--rootless"} {
			if _, ok := cutFlagValue(args, &i, gf); ok {
				goto nextGlobal
			}
		}
		i++
	nextGlobal:
	}

	var positionals []string
	for i < len(args) {
		a := args[i]
		if a == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if val, ok := cutFlagValue(args, &i, "--bundle", "-b"); ok {
			inv.BundleDir = val
			continue
		}
		if val, ok := cutFlagValue(args, &i, "--process", "-p"); ok {
			inv.ProcessFile = val
			continue
		}
		if val, ok := cutFlagValue(args, &i, "--resources", "-r"); ok {
			inv.ResourcesFile = val
			continue
		}
		for _, sf := range []string{"--pid-file", "--console-socket", "--preserve-fds", "--user", "-u", "--cwd", "--env", "-e", "--cap", "-c", "--apparmor", "--process-label"} {
			if _, ok := cutFlagValue(args, &i, sf); ok {
				goto nextSub
			}
		}
		if strings.HasPrefix(a, "-") {
			i++
			continue
		}
		positionals = append(positionals, a)
		i++
	nextSub:
	}
	if len(positionals) > 0 {
		inv.ContainerID = positionals[0]
	}
	return inv
}

func cutFlagValue(args []string, idx *int, names ...string) (string, bool) {
	cur := args[*idx]
	for _, n := range names {
		if cur == n {
			if *idx+1 < len(args) {
				val := args[*idx+1]
				*idx += 2
				return val, true
			}
			*idx++
			return "", true
		}
		if after, ok := strings.CutPrefix(cur, n+"="); ok {
			*idx++
			return after, true
		}
	}
	return "", false
}

// ResolvePolicyPath locates /run/docker-nri/<podKey>/private/policy.json from
// environment variables (DOCKER_NRI_POLICY_FILE, DOCKER_NRI_POD_KEY, CONTAINERD_NAMESPACE)
// or the --root CLI flag.
func ResolvePolicyPath(runtimeRoot string, env []string, inv ParsedInvocation) (string, error) {
	if runtimeRoot == "" {
		runtimeRoot = nri.DefaultRuntimeRoot
	}
	envMap := map[string]string{}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if rr := strings.TrimSpace(envMap["DOCKER_NRI_RUNTIME_ROOT"]); rr != "" && filepath.IsAbs(rr) {
		runtimeRoot = filepath.Clean(rr)
	}
	if pf := strings.TrimSpace(envMap["DOCKER_NRI_POLICY_FILE"]); pf != "" {
		cleanedPF := filepath.Clean(pf)
		if filepath.IsAbs(cleanedPF) && strings.HasSuffix(cleanedPF, string(filepath.Separator)+"private"+string(filepath.Separator)+"policy.json") && hasPathPrefix(cleanedPF, filepath.Clean(runtimeRoot)) {
			return cleanedPF, nil
		}
	}
	if uid := strings.TrimSpace(envMap["DOCKER_NRI_POD_KEY"]); uid != "" {
		if key, err := nri.SanitizePodKey(uid, ""); err == nil {
			return filepath.Join(runtimeRoot, key, "private", "policy.json"), nil
		}
	}
	if ns := strings.TrimSpace(envMap["CONTAINERD_NAMESPACE"]); ns != "" {
		if rawKey, ok := extractPodKeyFromNamespace(ns); ok {
			if key, err := nri.SanitizePodKey(rawKey, ""); err == nil {
				return filepath.Join(runtimeRoot, key, "private", "policy.json"), nil
			}
		}
	}
	// Fallback: inspect --root (e.g. /run/containerd/runc/docker-nri-<podKey>).
	if inv.RootDir != "" {
		base := filepath.Base(filepath.Clean(inv.RootDir))
		if rawKey, ok := extractPodKeyFromNamespace(base); ok {
			if key, err := nri.SanitizePodKey(rawKey, ""); err == nil {
				return filepath.Join(runtimeRoot, key, "private", "policy.json"), nil
			}
		}
	}
	return "", errors.New("docker-nri-runc: unable to determine Pod policy (missing DOCKER_NRI_POLICY_FILE / CONTAINERD_NAMESPACE)")
}

func extractPodKeyFromNamespace(ns string) (string, bool) {
	if after, ok := strings.CutPrefix(ns, "docker-nri-"); ok {
		return strings.TrimSuffix(after, "-p"), true
	}
	return "", false
}

const (
	envParentPIDNS = "DOCKER_NRI_PARENT_PIDNS"
	envReaperBin   = "DOCKER_NRI_REAPER_BIN"
	envEmptyDir    = "DOCKER_NRI_EMPTY_DIR"
)

// loadPolicyStrict resolves, reads, and parses policy.json and verifies the
// workload process identity (PID liveness + /proc/<pid>/stat starttime when
// recorded). Any failure is fatal: callers must fail closed.
func loadPolicyStrict(runtimeRoot, procRoot string, env []string, inv ParsedInvocation) (nri.Policy, error) {
	var pol nri.Policy
	policyPath, err := ResolvePolicyPath(runtimeRoot, env, inv)
	if err != nil {
		return pol, err
	}
	rawPol, err := os.ReadFile(policyPath)
	if err != nil {
		return pol, fmt.Errorf("docker-nri-runc: read policy %s: %w", policyPath, err)
	}
	if err := json.Unmarshal(rawPol, &pol); err != nil {
		return pol, fmt.Errorf("docker-nri-runc: parse policy %s: %w", policyPath, err)
	}
	if err := verifyWorkloadIdentity(procRoot, pol); err != nil {
		return pol, fmt.Errorf("docker-nri-runc: %w", err)
	}
	pol.RuntimePolicyPath = policyPath
	return pol, nil
}

// verifyWorkloadIdentity rejects a policy whose WorkloadPID is not running or
// was recycled (starttime mismatch), so /proc/<pid> is never consulted for a
// foreign process.
func verifyWorkloadIdentity(procRoot string, pol nri.Policy) error {
	if pol.WorkloadPID <= 1 {
		return fmt.Errorf("invalid WorkloadPID %d in policy", pol.WorkloadPID)
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	if !nri.ProcessMatches(procRoot, pol.WorkloadPID, pol.WorkloadStartTicks) {
		return fmt.Errorf("workload container process %d is not running or was recycled", pol.WorkloadPID)
	}
	return nil
}

// Run executes the docker-nri-runc wrapper and execs the real host runc binary.
func Run(args []string) int {
	runtimeRoot := nri.DefaultRuntimeRoot
	if rr := strings.TrimSpace(os.Getenv("DOCKER_NRI_RUNTIME_ROOT")); rr != "" && filepath.IsAbs(rr) {
		runtimeRoot = filepath.Clean(rr)
	}
	if len(args) > 0 && args[0] == "--resview-oci-hook" {
		if err := RunResViewOCIHook(os.Stdin, args[1:], runtimeRoot); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri-runc --resview-oci-hook: %v\n", err)
			return 1
		}
		return 0
	}

	inv := ParseRuncArgs(args)
	if !isAllowedRuncSubcommand(inv.Subcommand) {
		_, _ = fmt.Fprintf(os.Stderr, "docker-nri-runc: subcommand %q is forbidden by policy\n", inv.Subcommand)
		return 1
	}
	env := os.Environ()
	if needsNestedPIDNSStrip(env) {
		env = stripNestedPIDNSEnv(env)
	}

	optDir := nri.DefaultHostOptDir
	if od := strings.TrimSpace(os.Getenv("DOCKER_NRI_OPT_DIR")); od != "" && filepath.IsAbs(od) {
		optDir = filepath.Clean(od)
	}

	switch inv.Subcommand {
	case "create", "run":
		pol, err := loadPolicyStrict(runtimeRoot, "/proc", env, inv)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			return 1
		}
		pol.RuntimeHookBin = filepath.Join(optDir, "bin", "docker-nri-runc")
		useNestedPIDNS, err := SanitizeBundleWithNestedPIDNS(inv.BundleDir, pol, inv.ContainerID)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri-runc: %v\n", err)
			return 1
		}
		if useNestedPIDNS {
			env = appendNestedPIDNSEnv(env, pol, optDir, runtimeRoot)
		}
	case "exec":
		// S4: strictly fail closed — never fall back to baseline capabilities.
		var err error
		args, err = prepareExec(runtimeRoot, "/proc", env, inv, args)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			return 1
		}
	case "update":
		policyPath, err := ResolvePolicyPath(runtimeRoot, env, inv)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			return 1
		}
		rawPol, err := os.ReadFile(policyPath)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri-runc: read policy %s: %v\n", policyPath, err)
			return 1
		}
		var pol nri.Policy
		if err := json.Unmarshal(rawPol, &pol); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri-runc: parse policy %s: %v\n", policyPath, err)
			return 1
		}
		args, err = sanitizeUpdateInvocation(args, inv, pol)
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri-runc: %v\n", err)
			return 1
		}
	}

	realRunc, err := locateHostRunc()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "docker-nri-runc: %v\n", err)
		return 1
	}
	execArgs := append([]string{realRunc}, args...)
	if err := syscall.Exec(realRunc, execArgs, env); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "docker-nri-runc: exec %s: %v\n", realRunc, err)
		return 1
	}
	return 0
}

// prepareExec loads the policy strictly and sanitizes the runc exec argv and
// --process file against the workload's capability/OOM/rlimit boundary.
func prepareExec(runtimeRoot, procRoot string, env []string, inv ParsedInvocation, args []string) ([]string, error) {
	pol, err := loadPolicyStrict(runtimeRoot, procRoot, env, inv)
	if err != nil {
		return nil, err
	}
	allowedCaps := effectivePolicyCapabilities(procRoot, &pol)
	minOom := pol.BoundaryMinOomScoreAdj(procRoot)
	outerRlimits := pol.BoundaryRlimits(procRoot)
	args = sanitizeExecCLIArgsWithAllowed(args, allowedCaps)
	if inv.ProcessFile != "" {
		if err := sanitizeProcessFileFull(inv.ProcessFile, allowedCaps, minOom, outerRlimits, pol); err != nil {
			return nil, fmt.Errorf("docker-nri-runc: %w", err)
		}
	}
	return args, nil
}

// needsNestedPIDNSStrip reports whether env carries any internal nested-PIDNS
// variable, letting the hot path reuse os.Environ() without copying.
func needsNestedPIDNSStrip(env []string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, envParentPIDNS+"=") ||
			strings.HasPrefix(kv, envReaperBin+"=") ||
			strings.HasPrefix(kv, envEmptyDir+"=") {
			return true
		}
	}
	return false
}

func locateHostRunc() (string, error) {
	if override := strings.TrimSpace(os.Getenv("DOCKER_NRI_HOST_RUNC")); override != "" {
		if _, err := os.Stat(override); err == nil {
			return override, nil
		}
	}
	optDir := nri.DefaultHostOptDir
	if od := strings.TrimSpace(os.Getenv("DOCKER_NRI_OPT_DIR")); od != "" && filepath.IsAbs(od) {
		optDir = filepath.Clean(od)
	}
	// Fast path: the DaemonSet-installed runc-real is a distinct binary, so a
	// single access(2) avoids stat'ing /proc/self/exe and every candidate.
	if fast := filepath.Join(optDir, "bin", "runc-real"); unix.Access(fast, unix.X_OK) == nil {
		return fast, nil
	}
	selfInfo, _ := os.Stat("/proc/self/exe")
	candidates := []string{
		filepath.Join(optDir, "bin", "runc-real"),
		"/usr/bin/runc",
		"/usr/sbin/runc",
		"/usr/local/sbin/runc",
		"/usr/local/bin/runc",
		"/sbin/runc",
		"/bin/runc",
	}
	for _, c := range candidates {
		fi, err := os.Stat(c)
		if err != nil {
			continue
		}
		if selfInfo != nil && os.SameFile(selfInfo, fi) {
			continue
		}
		return c, nil
	}
	if p, err := exec.LookPath("runc"); err == nil {
		if fi, sErr := os.Stat(p); sErr == nil && (selfInfo == nil || !os.SameFile(selfInfo, fi)) {
			return p, nil
		}
	}
	return "", errors.New("host runc binary not found")
}

// SanitizeBundle reads <bundleDir>/config.json, enforces all namespace,
// capability, seccomp, cgroup, device, and mount invariants, creates missing
// GPU SONAME symlinks inside rootfs, and atomically writes config.json back.
func SanitizeBundle(bundleDir string, pol nri.Policy, containerID string) error {
	_, err := SanitizeBundleWithNestedPIDNS(bundleDir, pol, containerID)
	return err
}

// SanitizeBundleWithNestedPIDNS sanitizes <bundleDir>/config.json and reports
// whether runc-real should nest the container's new PID namespace under the
// workload container's PID namespace.
func SanitizeBundleWithNestedPIDNS(bundleDir string, pol nri.Policy, containerID string) (bool, error) {
	cfgPath := filepath.Join(bundleDir, "config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", cfgPath, err)
	}
	var spec specs.Spec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return false, fmt.Errorf("parse %s: %w", cfgPath, err)
	}
	if err := SanitizeOCISpec(&spec, pol, containerID, "/proc", "/sys/fs/cgroup"); err != nil {
		return false, err
	}
	if spec.Root != nil && spec.Root.Path != "" {
		rootfs := spec.Root.Path
		if !filepath.IsAbs(rootfs) {
			rootfs = filepath.Join(bundleDir, rootfs)
		}
		ensureDriverSonameSymlinks(rootfs, spec.Mounts)
	}
	out, err := json.Marshal(&spec)
	if err != nil {
		return false, fmt.Errorf("marshal sanitized config.json: %w", err)
	}
	tmp := cfgPath + ".nri.tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return false, fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, cfgPath); err != nil {
		return false, err
	}
	return ShouldUseNestedPIDNS(&spec, pol), nil
}

// ShouldUseNestedPIDNS reports whether an inner container spec should nest its
// fresh PID namespace beneath pol.WorkloadPID's PID namespace (one-way visibility).
func ShouldUseNestedPIDNS(spec *specs.Spec, pol nri.Policy) bool {
	if pol.IsolatePID || pol.WorkloadPID <= 1 || spec == nil || spec.Linux == nil {
		return false
	}
	for _, ns := range spec.Linux.Namespaces {
		if ns.Type == specs.PIDNamespace {
			return ns.Path == ""
		}
	}
	return false
}

func stripNestedPIDNSEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, envParentPIDNS+"=") ||
			strings.HasPrefix(kv, envReaperBin+"=") ||
			strings.HasPrefix(kv, envEmptyDir+"=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func appendNestedPIDNSEnv(env []string, pol nri.Policy, optDir, runtimeRoot string) []string {
	reaperBin := filepath.Join(optDir, "bin", "docker-nri-reaper")
	if _, err := os.Stat(reaperBin); err != nil {
		return env
	}
	emptyBase := runtimeRoot
	if strings.TrimSpace(pol.PrivateDir) != "" {
		emptyBase = pol.PrivateDir
	}
	emptyDir := filepath.Join(emptyBase, "empty")
	if fi, err := os.Stat(emptyDir); err != nil || !fi.IsDir() {
		if err := os.MkdirAll(emptyDir, 0o755); err != nil {
			return env
		}
		_ = os.Chmod(emptyDir, 0o555)
	}
	parentNS := filepath.Join("/proc", strconv.Itoa(pol.WorkloadPID), "ns", "pid")
	return append(env,
		envParentPIDNS+"="+parentNS,
		envReaperBin+"="+reaperBin,
		envEmptyDir+"="+emptyDir,
	)
}

// SanitizeProcessFile clamps capabilities and sets NoNewPrivileges on a runc
// exec --process JSON file so `docker exec --privileged` cannot escalate.
func SanitizeProcessFile(processPath string) error {
	return SanitizeProcessFileWithAllowed(processPath, AllowedOCICapabilities)
}

// SanitizeProcessFileWithAllowed clamps capabilities against allowedCaps and sets NoNewPrivileges.
func SanitizeProcessFileWithAllowed(processPath string, allowedCaps []string) error {
	return sanitizeProcessFileFull(processPath, allowedCaps, 0, nil, nri.Policy{})
}

func sanitizeProcessFileFull(processPath string, allowedCaps []string, minOom int, outerRlimits map[string]uint64, pol nri.Policy) error {
	raw, err := os.ReadFile(processPath)
	if err != nil {
		return fmt.Errorf("read process spec %s: %w", processPath, err)
	}
	var proc specs.Process
	if err := json.Unmarshal(raw, &proc); err != nil {
		return fmt.Errorf("parse process spec %s: %w", processPath, err)
	}
	sanitizeProcess(&proc, allowedCaps, minOom, outerRlimits, pol)
	out, err := json.Marshal(&proc)
	if err != nil {
		return err
	}
	return os.WriteFile(processPath, out, 0o600)
}

var forbiddenUpdateCLIFlags = []string{
	"--blkio-weight",
	"--cpu-period",
	"--cpu-quota",
	"--cpu-rt-period",
	"--cpu-rt-runtime",
	"--cpu-share",
	"--cpus",
	"--cpuset-cpus",
	"--cpuset-mems",
	"--kernel-memory",
	"--kernel-memory-tcp",
	"--l3-cache-schema",
	"--mem-bw-schema",
	"--memory",
	"--memory-reservation",
	"--memory-swap",
	"--pids-limit",
}

func sanitizeUpdateInvocation(args []string, inv ParsedInvocation, pol nri.Policy) ([]string, error) {
	cleanedArgs := stripUpdateCLIFlags(args)
	switch inv.ResourcesFile {
	case "":
		return cleanedArgs, nil
	case "-":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return nil, fmt.Errorf("read update resources from stdin: %w", err)
		}
		var res specs.LinuxResources
		if len(strings.TrimSpace(string(raw))) > 0 {
			if err := json.Unmarshal(raw, &res); err != nil {
				return nil, fmt.Errorf("parse update resources stdin JSON: %w", err)
			}
		}
		SanitizeUpdateResources(&res, pol)
		sanitizedBytes, err := json.Marshal(&res)
		if err != nil {
			return nil, err
		}
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			return nil, fmt.Errorf("pipe for sanitized update stdin: %w", err)
		}
		if _, err := wPipe.Write(sanitizedBytes); err != nil {
			_ = rPipe.Close()
			_ = wPipe.Close()
			return nil, err
		}
		_ = wPipe.Close()
		if err := unix.Dup2(int(rPipe.Fd()), int(os.Stdin.Fd())); err != nil {
			_ = rPipe.Close()
			return nil, fmt.Errorf("dup2 sanitized update stdin: %w", err)
		}
		_ = rPipe.Close()
		return cleanedArgs, nil
	default:
		raw, err := os.ReadFile(inv.ResourcesFile)
		if err != nil {
			return nil, fmt.Errorf("read update resources %s: %w", inv.ResourcesFile, err)
		}
		var res specs.LinuxResources
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, fmt.Errorf("parse update resources %s: %w", inv.ResourcesFile, err)
		}
		SanitizeUpdateResources(&res, pol)
		sanitizedBytes, err := json.Marshal(&res)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(inv.ResourcesFile, sanitizedBytes, 0o600); err != nil {
			return nil, fmt.Errorf("write sanitized update resources %s: %w", inv.ResourcesFile, err)
		}
		return cleanedArgs, nil
	}
}

func stripUpdateCLIFlags(args []string) []string {
	var out []string
	i := 0
	seenUpdate := false
	for i < len(args) {
		a := args[i]
		if !seenUpdate {
			out = append(out, a)
			if a == "update" {
				seenUpdate = true
			}
			i++
			continue
		}
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if _, stripped := cutFlagValue(args, &i, forbiddenUpdateCLIFlags...); stripped {
			continue
		}
		out = append(out, a)
		i++
	}
	return out
}

// SanitizeUpdateResources clamps a runc update LinuxResources payload so
// `docker update` (or direct shim calls) cannot raise Memory, CPU, or PidsLimit
// beyond the Pod's cgroup budget or modify device cgroup rules.
func SanitizeUpdateResources(res *specs.LinuxResources, pol nri.Policy) {
	if res == nil {
		return
	}
	res.Devices = nil
	res.BlockIO = nil
	res.Rdma = nil
	res.HugepageLimits = nil

	if res.Memory != nil {
		res.Memory.DisableOOMKiller = nil
		res.Memory.Kernel = nil    //nolint:staticcheck // strip deprecated OCI field defensively
		res.Memory.KernelTCP = nil //nolint:staticcheck // strip deprecated OCI field defensively
		if pol.MemoryLimitBytes > 0 {
			if res.Memory.Limit != nil && (*res.Memory.Limit <= 0 || *res.Memory.Limit > pol.MemoryLimitBytes) {
				res.Memory.Limit = int64Ptr(pol.MemoryLimitBytes)
			}
			if res.Memory.Swap != nil && (*res.Memory.Swap <= 0 || *res.Memory.Swap > pol.MemoryLimitBytes) {
				res.Memory.Swap = int64Ptr(pol.MemoryLimitBytes)
			}
			if res.Memory.Reservation != nil && *res.Memory.Reservation > pol.MemoryLimitBytes {
				res.Memory.Reservation = int64Ptr(pol.MemoryLimitBytes)
			}
		}
	}

	if res.CPU != nil {
		res.CPU.Cpus = ""
		res.CPU.Mems = ""
		res.CPU.RealtimeRuntime = nil
		res.CPU.RealtimePeriod = nil
		if pol.CPUQuota > 0 && pol.CPUPeriod > 0 && res.CPU.Quota != nil {
			userPer := uint64(100000)
			if res.CPU.Period != nil && *res.CPU.Period > 0 {
				userPer = *res.CPU.Period
			}
			if *res.CPU.Quota <= 0 || float64(*res.CPU.Quota)/float64(userPer) > float64(pol.CPUQuota)/float64(pol.CPUPeriod) {
				res.CPU.Quota = int64Ptr(pol.CPUQuota)
				res.CPU.Period = uint64Ptr(pol.CPUPeriod)
			}
		}
	}

	maxPids := effectiveDefaultInnerPidsLimit(pol)
	if res.Pids != nil && res.Pids.Limit != nil {
		if *res.Pids.Limit <= 0 || *res.Pids.Limit > maxPids {
			res.Pids.Limit = int64Ptr(maxPids)
		}
	}
}

func sanitizeExecCLIArgs(args []string) []string {
	return sanitizeExecCLIArgsWithAllowed(args, AllowedOCICapabilities)
}

func execFlagTakesValue(flag string) bool {
	switch flag {
	case "-c", "--cap", "--cwd", "-e", "--env", "-u", "--user",
		"-g", "--additional-gids", "-p", "--process", "--pid-file",
		"--console-socket", "--process-label", "--apparmor",
		"--cgroup", "--preserve-fds", "--subcgroup", "--pidfd-socket":
		return true
	}
	return false
}

func execBoolFlag(flag string) bool {
	switch flag {
	case "-d", "--detach", "-t", "--tty", "--no-new-privs",
		"--ignore-paused", "--no-subreaper", "-h", "--help":
		return true
	}
	return false
}

func sanitizeExecCLIArgsWithAllowed(args []string, allowedCaps []string) []string {
	out := make([]string, 0, len(args)+1)
	hasNNP := false
	inExec := false
	// If an unknown flag without "=" appears before <container-id>, we cannot tell
	// whether it consumes the following argument. Stay fail-closed and keep
	// filtering --cap/-c across remaining args until `--` instead of breaking early.
	uncertainFlag := false
	execIdx := -1
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !inExec {
			out = append(out, a)
			if a == "exec" {
				inExec = true
				execIdx = len(out) - 1
			}
			continue
		}
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			if !uncertainFlag {
				// Reached <container-id> and the container command; stop parsing runc exec flags.
				out = append(out, args[i:]...)
				break
			}
			out = append(out, a)
			continue
		}
		if a == "--no-new-privs" {
			hasNNP = true
			out = append(out, a)
			continue
		}
		if a == "--cap" || a == "-c" {
			if i+1 < len(args) {
				capVal := normalizeCapName(args[i+1])
				if slices.Contains(allowedCaps, capVal) {
					out = append(out, a, capVal)
				}
				i++
				continue
			}
		}
		if after, ok := strings.CutPrefix(a, "--cap="); ok {
			capVal := normalizeCapName(after)
			if slices.Contains(allowedCaps, capVal) {
				out = append(out, "--cap="+capVal)
			}
			continue
		}
		if after, ok := strings.CutPrefix(a, "-c="); ok {
			capVal := normalizeCapName(after)
			if slices.Contains(allowedCaps, capVal) {
				out = append(out, "--cap="+capVal)
			}
			continue
		}
		out = append(out, a)
		if execFlagTakesValue(a) && i+1 < len(args) {
			i++
			out = append(out, args[i])
		} else if !execBoolFlag(a) && !strings.Contains(a, "=") {
			uncertainFlag = true
		}
	}
	if !hasNNP && execIdx >= 0 {
		out = slices.Insert(out, execIdx+1, "--no-new-privs")
	}
	return out
}

// SanitizeOCISpec enforces the Pod sandbox TCB invariants on an OCI runtime spec.
func SanitizeOCISpec(spec *specs.Spec, pol nri.Policy, containerID, procRoot, cgroupRoot string) error {
	if pol.WorkloadPID <= 1 {
		return fmt.Errorf("invalid WorkloadPID %d in policy", pol.WorkloadPID)
	}
	if strings.TrimSpace(pol.PodCgroup) == "" || pol.PodCgroup == "/" {
		return fmt.Errorf("invalid PodCgroup %q in policy", pol.PodCgroup)
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	workloadProcDir := filepath.Join(procRoot, strconv.Itoa(pol.WorkloadPID))
	if _, err := os.Stat(workloadProcDir); err != nil {
		return fmt.Errorf("workload container process %d is not running: %w", pol.WorkloadPID, err)
	}
	if pol.WorkloadStartTicks != 0 && !nri.ProcessMatches(procRoot, pol.WorkloadPID, pol.WorkloadStartTicks) {
		return fmt.Errorf("workload container process %d was recycled (starttime mismatch)", pol.WorkloadPID)
	}

	allowedCaps := effectivePolicyCapabilities(procRoot, &pol)
	minOom := pol.BoundaryMinOomScoreAdj(procRoot)
	outerRlimits := pol.BoundaryRlimits(procRoot)
	if spec.Process == nil {
		spec.Process = &specs.Process{}
	}
	sanitizeProcess(spec.Process, allowedCaps, minOom, outerRlimits, pol)

	if spec.Linux == nil {
		spec.Linux = &specs.Linux{}
	}

	// 1. Namespaces: redirect omitted (--net=host / --pid=host / --ipc=host /
	// --uts=host) or non-Pod namespace paths to /proc/<workloadPid>/ns/*.
	sanitizeNamespaces(spec.Linux, pol, procRoot, cgroupRoot)

	// Enable unprivileged ping inside fresh network namespaces without CAP_NET_RAW,
	// and strip any non-netns sysctls (e.g. kernel.*, fs.*, vm.*) that runc would
	// otherwise apply as privileged host root.
	sanitizeSpecSysctls(spec.Linux, pol)

	// 2. Cgroup confinement: force into <podCgroup>/docker/<leaf> and clamp
	// leaf Memory, CPU, and PIDs limits against the Pod's budget.
	leaf := sanitizeCgroupLeaf(containerID)
	spec.Linux.CgroupsPath = path.Join(pol.PodCgroup, "docker", leaf)
	clampContainerResources(spec.Linux, pol)
	if pol.SingleProcessOOM {
		if spec.Linux.Resources.Unified == nil {
			spec.Linux.Resources.Unified = map[string]string{}
		}
		spec.Linux.Resources.Unified["memory.oom.group"] = "0"
	}

	// 3. Devices & Device cgroup rules: allow only safe pseudo-devices + Pod GPUs / allowed devices.
	hasGPU := sanitizeDevices(spec.Linux, pol)

	// 4. Filter untrusted OCI hooks (preserving dockerd's libnetwork-setkey
	// Prestart hook required for bridge veth/route setup), inject Pod NVIDIA
	// driver mounts and resview-nri / LXCFS virtualization views, then validate
	// all mounts.
	sanitizeHooks(spec, pol)
	if hasGPU {
		injectDriverMounts(spec, pol.DriverMounts)
		ensureDriverLibraryPath(spec.Process, pol.DriverMounts)
	}
	if len(pol.ResViewMounts) > 0 {
		injectResViewHook(spec, pol)
	} else if pol.LXCFSProcDir != "" {
		injectLXCFSMounts(spec, pol.LXCFSProcDir)
	}
	if err := sanitizeMounts(spec, pol, procRoot); err != nil {
		return err
	}

	// 5. Seccomp, MaskedPaths, and ReadonlyPaths.
	if spec.Linux.Seccomp == nil || (spec.Linux.Seccomp.DefaultAction == specs.ActAllow && len(spec.Linux.Seccomp.Syscalls) == 0) {
		spec.Linux.Seccomp = DefaultRuntimeSeccomp()
	}
	spec.Linux.MaskedPaths = mergeUniqueStrings(spec.Linux.MaskedPaths, defaultMaskedPaths)
	if !hasGPU {
		spec.Linux.MaskedPaths = mergeUniqueStrings(spec.Linux.MaskedPaths, []string{"/proc/driver/nvidia"})
	} else {
		spec.Linux.MaskedPaths = mergeUniqueStrings(spec.Linux.MaskedPaths, unallocatedNvidiaProcPaths(procRoot, pol.DriverMounts))
	}
	spec.Linux.ReadonlyPaths = mergeUniqueStrings(spec.Linux.ReadonlyPaths, defaultReadonlyPaths)

	return nil
}

// effectivePolicyCapabilities intersects baseline + extra capabilities with the
// outer workload's capability boundary: for non-root outer workloads
// (ContainerUID != 0), inner capabilities are bounded by OuterCapPrm (failing
// closed to empty when unavailable) so non-root workloads cannot escalate via
// CapBnd; for root outer workloads, OuterCapBnd is used.
func effectivePolicyCapabilities(procRoot string, pol *nri.Policy) []string {
	if pol.ContainerUID != 0 {
		mask, ok := pol.BoundaryCapPrm(procRoot)
		if !ok {
			return nil
		}
		return intersectCapabilities(pol.ExtraAllowedCapabilities, mask, true)
	}
	mask, ok := pol.BoundaryCapBnd(procRoot)
	return intersectCapabilities(pol.ExtraAllowedCapabilities, mask, ok)
}

func effectiveAllowedCapabilities(procRoot string, workloadPID int, extraCaps []string) []string {
	mask, ok := nri.ReadProcessCapBnd(procRoot, workloadPID)
	return intersectCapabilities(extraCaps, mask, ok)
}

func intersectCapabilities(extraCaps []string, mask uint64, ok bool) []string {
	candidates := slices.Clone(AllowedOCICapabilities)
	for _, raw := range extraCaps {
		norm := normalizeCapName(raw)
		if norm == "" {
			continue
		}
		if _, known := capBitByName[norm]; !known {
			continue
		}
		if !slices.Contains(candidates, norm) {
			candidates = append(candidates, norm)
		}
	}
	if !ok {
		return candidates
	}
	var out []string
	for _, capName := range candidates {
		if bit, known := capBitByName[capName]; known && (mask&(uint64(1)<<bit)) != 0 {
			out = append(out, capName)
		}
	}
	return out
}

func effectiveDefaultInnerPidsLimit(pol nri.Policy) int64 {
	maxPids := nri.DefaultInnerPidsLimit
	if pol.DefaultInnerPidsLimit > 0 {
		maxPids = pol.DefaultInnerPidsLimit
	}
	if pol.PidsLimit > 0 && pol.PidsLimit < maxPids {
		maxPids = pol.PidsLimit
	}
	return maxPids
}

func clampContainerResources(linuxSpec *specs.Linux, pol nri.Policy) {
	if linuxSpec.Resources == nil {
		linuxSpec.Resources = &specs.LinuxResources{}
	}
	res := linuxSpec.Resources
	if res.Memory != nil {
		res.Memory.DisableOOMKiller = nil
		res.Memory.Kernel = nil    //nolint:staticcheck // strip deprecated OCI field defensively
		res.Memory.KernelTCP = nil //nolint:staticcheck // strip deprecated OCI field defensively
	}

	if pol.MemoryLimitBytes > 0 {
		if res.Memory == nil {
			res.Memory = &specs.LinuxMemory{}
		}
		if res.Memory.Limit == nil || *res.Memory.Limit <= 0 || *res.Memory.Limit > pol.MemoryLimitBytes {
			res.Memory.Limit = int64Ptr(pol.MemoryLimitBytes)
		}
		if res.Memory.Swap != nil && (*res.Memory.Swap <= 0 || *res.Memory.Swap > pol.MemoryLimitBytes) {
			res.Memory.Swap = int64Ptr(pol.MemoryLimitBytes)
		}
	}

	if pol.CPUQuota > 0 && pol.CPUPeriod > 0 {
		if res.CPU == nil {
			res.CPU = &specs.LinuxCPU{}
		}
		if res.CPU.Quota == nil || *res.CPU.Quota <= 0 {
			res.CPU.Quota = int64Ptr(pol.CPUQuota)
			res.CPU.Period = uint64Ptr(pol.CPUPeriod)
		} else {
			userPer := uint64(100000)
			if res.CPU.Period != nil && *res.CPU.Period > 0 {
				userPer = *res.CPU.Period
			}
			if float64(*res.CPU.Quota)/float64(userPer) > float64(pol.CPUQuota)/float64(pol.CPUPeriod) {
				res.CPU.Quota = int64Ptr(pol.CPUQuota)
				res.CPU.Period = uint64Ptr(pol.CPUPeriod)
			}
		}
	}

	maxPids := effectiveDefaultInnerPidsLimit(pol)
	if res.Pids == nil {
		res.Pids = &specs.LinuxPids{Limit: int64Ptr(maxPids)}
	} else if res.Pids.Limit == nil || *res.Pids.Limit <= 0 || *res.Pids.Limit > maxPids {
		res.Pids.Limit = int64Ptr(maxPids)
	} else if !pol.IsolatePID && hasPrivatePIDNS(linuxSpec.Namespaces) && *res.Pids.Limit < maxPids {
		// Reserve 1 extra task slot for the 4 KiB jailed docker-nri-reaper stub
		// residing in the container cgroup when an explicit small --pids-limit is set.
		bumped := *res.Pids.Limit + 1
		if bumped < 2 {
			bumped = 2
		}
		if bumped > maxPids {
			bumped = maxPids
		}
		res.Pids.Limit = int64Ptr(bumped)
	}
}

func hasPrivatePIDNS(namespaces []specs.LinuxNamespace) bool {
	for _, ns := range namespaces {
		if ns.Type == specs.PIDNamespace {
			return ns.Path == ""
		}
	}
	return false
}

func sanitizeProcess(proc *specs.Process, allowedCaps []string, minOom int, outerRlimits map[string]uint64, pol nri.Policy) {
	proc.NoNewPrivileges = true
	if strings.EqualFold(proc.ApparmorProfile, "unconfined") {
		proc.ApparmorProfile = ""
	}
	if pol.OuterAppArmorProfile != "" && proc.ApparmorProfile == "" {
		proc.ApparmorProfile = pol.OuterAppArmorProfile
	}
	if pol.OuterSELinuxLabel != "" && proc.SelinuxLabel == "" {
		proc.SelinuxLabel = pol.OuterSELinuxLabel
	}
	if proc.OOMScoreAdj == nil || *proc.OOMScoreAdj < minOom {
		v := minOom
		proc.OOMScoreAdj = &v
	} else if *proc.OOMScoreAdj > 1000 {
		v := 1000
		proc.OOMScoreAdj = &v
	}
	if len(proc.Rlimits) > 0 && (len(outerRlimits) > 0 || pol.DefaultInnerPidsLimit > 0 || pol.DefaultMaxNofile > 0) {
		proc.Rlimits = sanitizeOCIRlimits(proc.Rlimits, outerRlimits, pol)
	}
	if proc.Capabilities == nil {
		base := slices.Clone(allowedCaps)
		proc.Capabilities = &specs.LinuxCapabilities{
			Bounding:  slices.Clone(base),
			Effective: slices.Clone(base),
			Permitted: slices.Clone(base),
		}
		return
	}
	proc.Capabilities.Bounding = filterAllowedCaps(proc.Capabilities.Bounding, allowedCaps)
	proc.Capabilities.Effective = filterAllowedCaps(proc.Capabilities.Effective, allowedCaps)
	proc.Capabilities.Permitted = filterAllowedCaps(proc.Capabilities.Permitted, allowedCaps)
	proc.Capabilities.Inheritable = filterAllowedCaps(proc.Capabilities.Inheritable, allowedCaps)
	proc.Capabilities.Ambient = filterAllowedCaps(proc.Capabilities.Ambient, allowedCaps)
}

func sanitizeOCIRlimits(in []specs.POSIXRlimit, outer map[string]uint64, pol nri.Policy) []specs.POSIXRlimit {
	pidsCeil := uint64(effectiveDefaultInnerPidsLimit(pol))
	out := make([]specs.POSIXRlimit, 0, len(in))
	for _, rl := range in {
		t := strings.ToUpper(strings.TrimSpace(rl.Type))
		ceil, hasCeil := outer[t]
		switch t {
		case "RLIMIT_NPROC":
			if !hasCeil || ceil == nri.RlimitUnlimited || ceil > pidsCeil {
				ceil = pidsCeil
				hasCeil = true
			}
		case "RLIMIT_NOFILE":
			if pol.DefaultMaxNofile > 0 {
				if !hasCeil || ceil == nri.RlimitUnlimited || ceil > pol.DefaultMaxNofile {
					ceil = pol.DefaultMaxNofile
					hasCeil = true
				}
			}
		}
		if hasCeil && ceil != nri.RlimitUnlimited {
			if rl.Hard > ceil {
				rl.Hard = ceil
			}
			if rl.Soft > rl.Hard {
				rl.Soft = rl.Hard
			}
		}
		out = append(out, rl)
	}
	return out
}

func filterAllowedCaps(in, allowedCaps []string) []string {
	var out []string
	for _, c := range in {
		norm := normalizeCapName(c)
		if slices.Contains(allowedCaps, norm) && !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out
}

func normalizeCapName(c string) string {
	c = strings.ToUpper(strings.TrimSpace(c))
	if c == "" {
		return ""
	}
	if !strings.HasPrefix(c, "CAP_") {
		return "CAP_" + c
	}
	return c
}

func sanitizeNamespaces(linuxSpec *specs.Linux, pol nri.Policy, procRoot, cgroupRoot string) {
	byType := map[specs.LinuxNamespaceType]specs.LinuxNamespace{}
	var order []specs.LinuxNamespaceType
	for _, ns := range linuxSpec.Namespaces {
		if ns.Type == specs.UserNamespace {
			// hostUsers: true — strip nested user namespaces.
			continue
		}
		if _, exists := byType[ns.Type]; !exists {
			order = append(order, ns.Type)
		}
		byType[ns.Type] = ns
	}

	// mount and cgroup namespaces must ALWAYS be newly created for the inner container.
	for _, mustFresh := range []specs.LinuxNamespaceType{specs.MountNamespace, specs.CgroupNamespace} {
		if _, ok := byType[mustFresh]; !ok {
			order = append(order, mustFresh)
		}
		byType[mustFresh] = specs.LinuxNamespace{Type: mustFresh, Path: ""}
	}

	disallowHostNet := pol.AllowHostNetwork != nil && !*pol.AllowHostNetwork
	disallowHostPID := pol.AllowHostPID != nil && !*pol.AllowHostPID

	// network, ipc, pid, uts: if omitted (--*=host) or pointing outside this Pod,
	// redirect to /proc/<workloadPid>/ns/<name>, unless AllowHostNetwork/AllowHostPID
	// disables host namespace sharing (in which case force a fresh private namespace).
	redirectTypes := []struct {
		nsType     specs.LinuxNamespaceType
		procName   string
		forceFresh bool
	}{
		{specs.NetworkNamespace, "net", disallowHostNet},
		{specs.IPCNamespace, "ipc", false},
		{specs.PIDNamespace, "pid", disallowHostPID},
		{specs.UTSNamespace, "uts", false},
	}
	for _, rt := range redirectTypes {
		fallbackPath := filepath.Join(procRoot, strconv.Itoa(pol.WorkloadPID), "ns", rt.procName)
		if rt.forceFresh {
			fallbackPath = ""
		}
		cur, exists := byType[rt.nsType]
		if !exists {
			order = append(order, rt.nsType)
			byType[rt.nsType] = specs.LinuxNamespace{Type: rt.nsType, Path: fallbackPath}
			continue
		}
		if cur.Path == "" {
			// Fresh isolated namespace requested (e.g. default pid/ipc/uts or --net=none).
			continue
		}
		if !isAllowedNamespacePath(cur.Path, rt.procName, pol, procRoot, cgroupRoot) {
			cur.Path = fallbackPath
			byType[rt.nsType] = cur
		}
	}

	rebuilt := make([]specs.LinuxNamespace, 0, len(order))
	for _, t := range order {
		rebuilt = append(rebuilt, byType[t])
	}
	linuxSpec.Namespaces = rebuilt
}

func isAllowedNamespacePath(nsPath, procName string, pol nri.Policy, procRoot, cgroupRoot string) bool {
	cleaned := filepath.Clean(nsPath)
	if procName == "net" && pol.PrivateDir != "" {
		execNetnsPrefix := filepath.Clean(filepath.Join(pol.PrivateDir, "exec", "netns"))
		if hasPathPrefix(cleaned, execNetnsPrefix) {
			return true
		}
	}
	disallowHostNet := pol.AllowHostNetwork != nil && !*pol.AllowHostNetwork
	if procName == "net" && disallowHostNet {
		return false
	}
	disallowHostPID := pol.AllowHostPID != nil && !*pol.AllowHostPID
	workloadNS := filepath.Clean(filepath.Join(procRoot, strconv.Itoa(pol.WorkloadPID), "ns", procName))
	if cleaned == workloadNS {
		return !(procName == "pid" && disallowHostPID)
	}
	// Allow --net=container:<sibling> / --pid=container:<sibling> ONLY when the
	// referenced PID belongs to the same PodCgroup (and when AllowHostPID=false,
	// only sibling inner containers under <PodCgroup>/docker/*, not outer Pod processes).
	procClean := filepath.Clean(procRoot)
	if rel, ok := strings.CutPrefix(cleaned, procClean+"/"); ok {
		parts := strings.Split(rel, "/")
		if len(parts) == 3 && parts[1] == "ns" && parts[2] == procName {
			if pid, err := strconv.Atoi(parts[0]); err == nil && pid > 1 {
				if pidCg, ctrCg, cgErr := nri.ResolvePodCgroupsWithProc(pid, procRoot, cgroupRoot); cgErr == nil {
					if procName == "pid" && disallowHostPID {
						return strings.HasPrefix(ctrCg, path.Join(pol.PodCgroup, "docker")+"/")
					}
					if hasPathPrefix(pidCg, pol.PodCgroup) {
						return true
					}
				}
			}
		}
	}
	return false
}

func sanitizeSpecSysctls(linuxSpec *specs.Linux, pol nri.Policy) {
	freshNet := hasFreshNetworkNS(linuxSpec.Namespaces, pol)
	if !freshNet {
		linuxSpec.Sysctl = nil
		return
	}
	if len(linuxSpec.Sysctl) > 0 {
		for k := range linuxSpec.Sysctl {
			lk := strings.ToLower(strings.TrimSpace(k))
			if !strings.HasPrefix(lk, "net.ipv4.") && !strings.HasPrefix(lk, "net.ipv6.") {
				delete(linuxSpec.Sysctl, k)
			}
		}
	}
	if linuxSpec.Sysctl == nil {
		linuxSpec.Sysctl = map[string]string{}
	}
	if _, exists := linuxSpec.Sysctl["net.ipv4.ping_group_range"]; !exists {
		linuxSpec.Sysctl["net.ipv4.ping_group_range"] = "0 2147483647"
	}
}

func hasFreshNetworkNS(namespaces []specs.LinuxNamespace, pol nri.Policy) bool {
	var execNetnsPrefix string
	if pol.PrivateDir != "" {
		execNetnsPrefix = filepath.Clean(filepath.Join(pol.PrivateDir, "exec", "netns"))
	}
	for _, ns := range namespaces {
		if ns.Type == specs.NetworkNamespace {
			return ns.Path == "" || (execNetnsPrefix != "" && hasPathPrefix(filepath.Clean(ns.Path), execNetnsPrefix))
		}
	}
	return false
}

func sanitizeDevices(linuxSpec *specs.Linux, pol nri.Policy) bool {
	var allowedGPU map[[2]int64]nri.GPUDevice
	if len(pol.GPUDevices) > 0 {
		allowedGPU = make(map[[2]int64]nri.GPUDevice, len(pol.GPUDevices))
		for _, g := range pol.GPUDevices {
			allowedGPU[[2]int64{g.Major, g.Minor}] = g
		}
	}
	var allowedExtra map[[2]int64]nri.AllowedDevice
	if len(pol.AllowedDevices) > 0 {
		allowedExtra = make(map[[2]int64]nri.AllowedDevice, len(pol.AllowedDevices))
		for _, ed := range pol.AllowedDevices {
			allowedExtra[[2]int64{ed.Major, ed.Minor}] = ed
		}
	}

	hasGPU := false
	var usedGPUs []nri.GPUDevice
	var usedExtra []nri.AllowedDevice
	keptDevs := make([]specs.LinuxDevice, 0, len(linuxSpec.Devices))
	for _, d := range linuxSpec.Devices {
		if d.Type != "c" {
			continue
		}
		key := [2]int64{d.Major, d.Minor}
		if safeCharDevices[key] {
			keptDevs = append(keptDevs, d)
			continue
		}
		if g, ok := allowedGPU[key]; ok {
			if g.Path != "" {
				d.Path = g.Path
			}
			keptDevs = append(keptDevs, d)
			usedGPUs = append(usedGPUs, g)
			hasGPU = true
		} else if ed, ok := allowedExtra[key]; ok {
			if ed.Path != "" {
				d.Path = ed.Path
			}
			keptDevs = append(keptDevs, d)
			usedExtra = append(usedExtra, ed)
		}
	}
	linuxSpec.Devices = keptDevs

	if linuxSpec.Resources == nil {
		linuxSpec.Resources = &specs.LinuxResources{}
	}
	rules := make([]specs.LinuxDeviceCgroup, 0, 10+len(usedGPUs)+len(usedExtra))
	rules = append(rules,
		specs.LinuxDeviceCgroup{Allow: false, Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(1), Minor: int64Ptr(3), Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(1), Minor: int64Ptr(5), Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(1), Minor: int64Ptr(7), Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(1), Minor: int64Ptr(8), Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(1), Minor: int64Ptr(9), Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(5), Minor: int64Ptr(0), Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(5), Minor: int64Ptr(1), Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(5), Minor: int64Ptr(2), Access: "rwm"},
		specs.LinuxDeviceCgroup{Allow: true, Type: "c", Major: int64Ptr(136), Access: "rwm"}, // /dev/pts/*
	)
	seenRules := make(map[[2]int64]bool, len(usedGPUs)+len(usedExtra))
	appendAllowCharRule := func(maj, minNum int64) {
		key := [2]int64{maj, minNum}
		if seenRules[key] {
			return
		}
		seenRules[key] = true
		rules = append(rules, specs.LinuxDeviceCgroup{
			Allow:  true,
			Type:   "c",
			Major:  int64Ptr(maj),
			Minor:  int64Ptr(minNum),
			Access: "rwm",
		})
	}
	for _, g := range usedGPUs {
		appendAllowCharRule(g.Major, g.Minor)
	}
	for _, ed := range usedExtra {
		appendAllowCharRule(ed.Major, ed.Minor)
	}
	linuxSpec.Resources.Devices = rules
	return hasGPU
}

func injectDriverMounts(spec *specs.Spec, driverMounts []nri.DriverMount) {
	if len(driverMounts) == 0 {
		return
	}
	existing := map[string]bool{}
	for _, m := range spec.Mounts {
		existing[path.Clean(m.Destination)] = true
	}
	for _, dm := range driverMounts {
		dst := path.Clean(dm.ContainerPath)
		// runc >= 1.2 checkProcSafety forbids spec.Mounts entries inside /proc/*;
		// /proc/driver/nvidia is already provided by procfs and unallocated PCI
		// BDF directories are masked via Linux.MaskedPaths instead.
		if dst == "/proc" || strings.HasPrefix(dst, "/proc/") {
			continue
		}
		if existing[dst] {
			continue
		}
		existing[dst] = true
		opts := []string{"rbind", "ro", "nosuid", "nodev"}
		spec.Mounts = append(spec.Mounts, specs.Mount{
			Destination: dst,
			Type:        "bind",
			Source:      dm.HostPath,
			Options:     opts,
		})
	}
}

// ensureDriverLibraryPath appends host NVIDIA driver library directories (such
// as Debian/Ubuntu /usr/lib/x86_64-linux-gnu) to LD_LIBRARY_PATH so RHEL/UBI/Alpine
// inner containers locate libcuda.so.1 without manual environment overrides.
func ensureDriverLibraryPath(proc *specs.Process, driverMounts []nri.DriverMount) {
	if proc == nil || len(driverMounts) == 0 {
		return
	}
	var libDirs []string
	for _, dm := range driverMounts {
		dst := path.Clean(dm.ContainerPath)
		if versionedSoRe.MatchString(path.Base(dst)) {
			dir := path.Dir(dst)
			if dir != "" && dir != "/" && !slices.Contains(libDirs, dir) {
				libDirs = append(libDirs, dir)
			}
		}
	}
	if len(libDirs) == 0 {
		return
	}
	ldIdx := -1
	var curVal string
	for i, kv := range proc.Env {
		if after, ok := strings.CutPrefix(kv, "LD_LIBRARY_PATH="); ok {
			ldIdx = i
			curVal = after
			break
		}
	}
	var parts []string
	for seg := range strings.SplitSeq(curVal, ":") {
		if seg != "" && !slices.Contains(parts, seg) {
			parts = append(parts, seg)
		}
	}
	for _, d := range libDirs {
		if !slices.Contains(parts, d) {
			parts = append(parts, d)
		}
	}
	merged := "LD_LIBRARY_PATH=" + strings.Join(parts, ":")
	if ldIdx >= 0 {
		proc.Env[ldIdx] = merged
	} else {
		proc.Env = append(proc.Env, merged)
	}
}

func unallocatedNvidiaProcPaths(procRoot string, driverMounts []nri.DriverMount) []string {
	allowedBDF := map[string]bool{}
	for _, dm := range driverMounts {
		dst := path.Clean(dm.ContainerPath)
		if bdf, ok := strings.CutPrefix(dst, "/proc/driver/nvidia/gpus/"); ok && bdf != "" && !strings.Contains(bdf, "/") {
			allowedBDF[bdf] = true
		}
	}
	if len(allowedBDF) == 0 {
		return nil
	}
	gpusDir := filepath.Join(procRoot, "driver", "nvidia", "gpus")
	entries, err := os.ReadDir(gpusDir)
	if err != nil {
		return nil
	}
	var masked []string
	for _, e := range entries {
		if !allowedBDF[e.Name()] {
			masked = append(masked, "/proc/driver/nvidia/gpus/"+e.Name())
		}
	}
	return masked
}

func sanitizeMounts(spec *specs.Spec, pol nri.Policy, procRoot string) error {
	var allowedDrivers map[string]struct{}
	if len(pol.DriverMounts) > 0 {
		allowedDrivers = make(map[string]struct{}, len(pol.DriverMounts))
		for _, dm := range pol.DriverMounts {
			allowedDrivers[filepath.Clean(dm.HostPath)] = struct{}{}
		}
	}

	cleanPrivDir := filepath.Clean(pol.PrivateDir)
	// Staged binds live in per-attachment subdirectories
	// <privateDir>/binds/<subdir>/<key> (or legacy <privateDir>/binds/<key>);
	// accept any depth beneath the Pod's binds root.
	cleanBindsDir := filepath.Clean(pol.BindsDir)
	if cleanPrivDir != "" && cleanPrivDir != "." {
		cleanBindsDir = filepath.Join(cleanPrivDir, "binds")
	}
	cleanDataDir := filepath.Clean(pol.DataDir)
	podShm := ""
	if pol.PrivateDir != "" {
		podShm = filepath.Join(cleanPrivDir, "shm")
	}

	for i := range spec.Mounts {
		m := &spec.Mounts[i]
		dst := path.Clean(m.Destination)
		isBind := m.Type == "bind" || slices.Contains(m.Options, "bind") || slices.Contains(m.Options, "rbind")
		if !isBind {
			switch m.Type {
			case "proc", "devpts", "mqueue", "overlay":
				continue
			case "tmpfs":
				if dst == "/proc" || strings.HasPrefix(dst, "/proc/") ||
					dst == "/sys" || strings.HasPrefix(dst, "/sys/") ||
					(pol.MountPath != "" && (dst == path.Clean(pol.MountPath) || strings.HasPrefix(dst, path.Clean(pol.MountPath)+"/"))) {
					return fmt.Errorf("forbidden tmpfs mount destination %q", m.Destination)
				}
				if dst == "/dev" {
					// /dev tmpfs holds container device nodes (/dev/null, /dev/zero, GPUs);
					// mounting /dev with nodev causes EACCES on /dev/null during runc init.
					// Enforce nosuid while relying on sanitizeDevices cgroup rules for device isolation.
					m.Options = ensureNoSuidOpts(m.Options)
				} else {
					m.Options = ensureNoSuidNodevOpts(m.Options)
				}
				continue
			case "sysfs", "cgroup", "cgroup2":
				m.Options = ensureReadOnlyMountOpts(m.Options)
				continue
			default:
				return fmt.Errorf("forbidden mount type %q at %q", m.Type, m.Destination)
			}
		}

		src := filepath.Clean(m.Source)
		if dst == "/dev/shm" && src == "/dev/shm" {
			// `--ipc=host` causes dockerd to emit a host /dev/shm bind mount; redirect
			// to the Pod's staged /dev/shm (or an isolated tmpfs fallback) so host
			// /dev/shm is never exposed while Pod-scoped POSIX/SysV IPC works seamlessly.
			if podShm != "" {
				if fi, err := os.Stat(podShm); err == nil && fi.IsDir() {
					m.Source = podShm
					m.Options = ensureNoSuidNodevOpts(m.Options)
					continue
				}
			}
			m.Type = "tmpfs"
			m.Source = "shm"
			m.Options = []string{"nosuid", "noexec", "nodev", "mode=1777", "size=65536k"}
			continue
		}
		switch {
		case pol.PrivateDir != "" && hasPathPrefix(src, cleanPrivDir):
			isAllowedStaged := (src != cleanBindsDir && hasPathPrefix(src, cleanBindsDir)) ||
				(dst == "/dev/shm" && src == podShm)
			if !isAllowedStaged {
				return fmt.Errorf("forbidden private runtime mount source %q", m.Source)
			}
			if sameHostRootInode(src) {
				return fmt.Errorf("forbidden host root inode at staged mount source %q", m.Source)
			}
			m.Options = ensureNoSuidNodevOpts(m.Options)
		case pol.DataDir != "" && hasPathPrefix(src, cleanDataDir):
			if err := validateDataDirMountSource(src, cleanDataDir, pol.PersistentData, procRoot); err != nil {
				return err
			}
			m.Options = ensureNoSuidNodevOpts(m.Options)
		case isAllowedContainerdSnapshotSource(src):
			// containerd / BuildKit snapshot mounts.
		case isAllowedDriverSource(src, allowedDrivers):
			m.Options = ensureReadOnlyMountOpts(m.Options)
		case isAllowedLXCFSMount(src, dst, pol.LXCFSProcDir):
			m.Options = ensureReadOnlyMountOpts(m.Options)
		default:
			return fmt.Errorf("forbidden host bind mount source %q for destination %q", m.Source, m.Destination)
		}
	}
	return nil
}

func isAllowedContainerdSnapshotSource(cleanedSrc string) bool {
	return strings.HasPrefix(cleanedSrc, "/var/lib/containerd/io.containerd.") ||
		strings.HasPrefix(cleanedSrc, "/run/containerd/io.containerd.")
}

func ensureNoSuidOpts(opts []string) []string {
	var out []string
	hasNosuid := false
	for _, o := range opts {
		switch strings.ToLower(o) {
		case "suid", "nodev":
			continue
		case "nosuid":
			hasNosuid = true
		}
		out = append(out, o)
	}
	if !hasNosuid {
		out = append(out, "nosuid")
	}
	return out
}

func ensureNoSuidNodevOpts(opts []string) []string {
	var out []string
	hasNosuid, hasNodev := false, false
	for _, o := range opts {
		switch strings.ToLower(o) {
		case "suid", "dev":
			continue
		case "nosuid":
			hasNosuid = true
		case "nodev":
			hasNodev = true
		}
		out = append(out, o)
	}
	if !hasNosuid {
		out = append(out, "nosuid")
	}
	if !hasNodev {
		out = append(out, "nodev")
	}
	return out
}

// isAllowedRuncSubcommand enforces an explicit allowlist of runc subcommands.
func isAllowedRuncSubcommand(sub string) bool {
	switch sub {
	case "", "create", "run", "start", "exec", "kill", "delete",
		"state", "list", "events", "ps", "pause", "resume",
		"update", "features", "spec":
		return true
	default:
		return false
	}
}

// sanitizeHooks strips untrusted OCI hooks while preserving dockerd's internal
// libnetwork-setkey Prestart hook that attaches bridge veth interfaces and routes.
func sanitizeHooks(spec *specs.Spec, pol nri.Policy) {
	if spec.Hooks == nil {
		return
	}
	optDir := resolveOptDirForPolicy(pol)
	var keptPrestart []specs.Hook
	for _, h := range spec.Hooks.Prestart {
		if len(h.Args) > 0 && h.Args[0] == "libnetwork-setkey" && isTrustedDockerdHookPath(h.Path, optDir) {
			keptPrestart = append(keptPrestart, h)
		}
	}
	if len(keptPrestart) == 0 {
		spec.Hooks = nil
		return
	}
	spec.Hooks = &specs.Hooks{
		Prestart: keptPrestart,
	}
}

func resolveOptDirForPolicy(pol nri.Policy) string {
	if pol.RuntimeHookBin != "" {
		// RuntimeHookBin is <optDir>/bin/docker-nri-runc
		dir := filepath.Dir(filepath.Dir(filepath.Clean(pol.RuntimeHookBin)))
		if dir != "" && dir != "." && dir != "/" {
			return dir
		}
	}
	if od := strings.TrimSpace(os.Getenv("DOCKER_NRI_OPT_DIR")); od != "" && filepath.IsAbs(od) {
		return filepath.Clean(od)
	}
	return nri.DefaultHostOptDir
}

// isTrustedDockerdHookPath verifies via os.SameFile that p resolves to the
// exact <optDir>/bin/dockerd binary installed by docker-nri. Any stat error or
// mismatch fails closed (returns false).
func isTrustedDockerdHookPath(p, optDir string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if cleaned == "" || cleaned == "." {
		return false
	}
	if optDir == "" {
		optDir = nri.DefaultHostOptDir
	}
	expectedFI, err := os.Stat(filepath.Join(optDir, "bin", "dockerd"))
	if err != nil {
		return false
	}
	actualFI, err := os.Stat(cleaned)
	if err != nil {
		return false
	}
	return os.SameFile(expectedFI, actualFI)
}

func injectResViewHook(spec *specs.Spec, pol nri.Policy) {
	hasProcOrSys := false
	for _, m := range spec.Mounts {
		dst := path.Clean(m.Destination)
		if dst == "/proc" || dst == "/sys" {
			hasProcOrSys = true
			break
		}
	}
	if !hasProcOrSys {
		return
	}
	hookBin := pol.RuntimeHookBin
	if hookBin == "" {
		hookBin = filepath.Join(nri.DefaultHostOptDir, "bin", "docker-nri-runc")
	}
	policyPath := pol.RuntimePolicyPath
	if policyPath == "" && pol.PrivateDir != "" {
		policyPath = filepath.Join(pol.PrivateDir, "policy.json")
	}
	if policyPath == "" {
		return
	}
	timeout := 10
	if spec.Hooks == nil {
		spec.Hooks = &specs.Hooks{}
	}
	spec.Hooks.CreateContainer = append(spec.Hooks.CreateContainer, specs.Hook{
		Path: hookBin,
		Args: []string{
			"docker-nri-runc",
			"--resview-oci-hook",
			"--policy-file=" + policyPath,
		},
		Timeout: &timeout,
	})
}

func injectLXCFSMounts(spec *specs.Spec, lxcfsProcDir string) {
	existing := make(map[string]bool, len(spec.Mounts))
	for _, m := range spec.Mounts {
		existing[path.Clean(m.Destination)] = true
	}
	if !existing["/proc"] {
		return
	}
	for _, name := range nri.AvailableLXCFSProcFiles(lxcfsProcDir, "") {
		dst := "/proc/" + name
		if existing[dst] {
			continue
		}
		existing[dst] = true
		spec.Mounts = append(spec.Mounts, specs.Mount{
			Destination: dst,
			Type:        "bind",
			Source:      filepath.Join(lxcfsProcDir, name),
			Options:     []string{"bind", "ro", "nosuid", "nodev", "noexec"},
		})
	}
}

func isAllowedLXCFSMount(cleanedSrc, cleanedDst, lxcfsProcDir string) bool {
	if lxcfsProcDir == "" {
		return false
	}
	name, ok := strings.CutPrefix(cleanedDst, "/proc/")
	if !ok || !slices.Contains(nri.LXCFSProcFiles, name) {
		return false
	}
	return cleanedSrc == filepath.Clean(filepath.Join(lxcfsProcDir, name))
}

func validateDataDirMountSource(src, cleanDataDir string, persistentData bool, procRoot string) error {
	if sameHostRootInode(src) {
		return fmt.Errorf("forbidden host root inode at data-root mount source %q", src)
	}
	if src == cleanDataDir ||
		src == filepath.Join(cleanDataDir, ".statfs") ||
		src == filepath.Join(cleanDataDir, nri.PersistedBindsFilename) {
		return fmt.Errorf("forbidden internal data-root path %q", src)
	}
	if realDataDir, dErr := filepath.EvalSymlinks(cleanDataDir); dErr == nil {
		if realSrc, sErr := filepath.EvalSymlinks(src); sErr == nil {
			if !hasPathPrefix(realSrc, realDataDir) {
				return fmt.Errorf("forbidden symlink escape %q -> %q outside data-root", src, realSrc)
			}
		}
	}
	if persistentData {
		dataInfo, dErr := os.Stat(cleanDataDir)
		srcInfo, sErr := os.Stat(src)
		if dErr == nil && sErr == nil {
			dSys, dOK := dataInfo.Sys().(*syscall.Stat_t)
			sSys, sOK := srcInfo.Sys().(*syscall.Stat_t)
			if dOK && sOK && dSys.Dev != sSys.Dev {
				return fmt.Errorf("forbidden cross-device mount source %q inside persistent data-root", src)
			}
		}
	}
	volumesDir := filepath.Join(cleanDataDir, "volumes")
	if hasPathPrefix(src, volumesDir) {
		rel, err := filepath.Rel(volumesDir, src)
		if err == nil && rel != "." && rel != "" {
			volName, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
			if volName != "" {
				optsFile := filepath.Join(volumesDir, volName, "opts.json")
				if raw, rErr := os.ReadFile(optsFile); rErr == nil && len(strings.TrimSpace(string(raw))) > 0 {
					return fmt.Errorf("forbidden volume driver options (opts.json) on %q", src)
				}
			}
		}
		if procRoot == "" {
			procRoot = "/proc"
		}
		for _, mi := range []string{filepath.Join(procRoot, "1", "mountinfo"), filepath.Join(procRoot, "self", "mountinfo")} {
			if mp := findMountPointUnderPrefix(mi, volumesDir); mp != "" {
				return fmt.Errorf("forbidden submount %q inside Docker volumes directory", mp)
			}
		}
	}
	return nil
}

func findMountPointUnderPrefix(mountInfoFile, prefix string) string {
	f, err := os.Open(mountInfoFile)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	cleanPrefix := filepath.Clean(prefix)
	prefixBytes := []byte(cleanPrefix)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		lineBytes := sc.Bytes()
		if !bytes.Contains(lineBytes, prefixBytes) {
			continue
		}
		_, mp, _, _, ok := nri.ParseMountInfoLine(string(lineBytes))
		if !ok {
			continue
		}
		cleanedMP := filepath.Clean(mp)
		if hasPathPrefix(cleanedMP, cleanPrefix) {
			return cleanedMP
		}
	}
	return ""
}

func sameHostRootInode(p string) bool {
	rootInfo, rErr := os.Stat("/")
	targetInfo, tErr := os.Stat(p)
	if rErr != nil || tErr != nil {
		return false
	}
	return sameFileInode(rootInfo, targetInfo)
}

func sameFileInode(a, b fs.FileInfo) bool {
	if os.SameFile(a, b) {
		return true
	}
	sa, oka := a.Sys().(*syscall.Stat_t)
	sb, okb := b.Sys().(*syscall.Stat_t)
	if oka && okb {
		return sa.Dev == sb.Dev && sa.Ino == sb.Ino
	}
	return false
}

func isAllowedDriverSource(cleanedSrc string, allowed map[string]struct{}) bool {
	_, ok := allowed[cleanedSrc]
	return ok
}

func ensureReadOnlyMountOpts(opts []string) []string {
	var out []string
	for _, o := range opts {
		if o == "rw" {
			continue
		}
		out = append(out, o)
	}
	if !slices.Contains(out, "ro") {
		out = append(out, "ro")
	}
	return out
}

func sanitizeCgroupLeaf(containerID string) string {
	var b strings.Builder
	for _, r := range containerID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "ctr"
	}
	return b.String()
}

func hasPathPrefix(target, prefix string) bool {
	if prefix == "" || prefix == "." || prefix == "/" {
		return false
	}
	return target == prefix || strings.HasPrefix(target, prefix+string(filepath.Separator))
}

func mergeUniqueStrings(existing, required []string) []string {
	out := slices.Clone(existing)
	for _, r := range required {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

func int64Ptr(v int64) *int64    { return &v }
func uint64Ptr(v uint64) *uint64 { return &v }

// ensureDriverSonameSymlinks creates standard SONAME symlinks (e.g.
// libcuda.so.1 -> libcuda.so.550.90.07 and libcuda.so -> libcuda.so.1) inside
// rootfs when versioned NVIDIA driver libraries are bind-mounted, confined via
// openat2(RESOLVE_IN_ROOT) so symlinks can never escape rootfs.
func ensureDriverSonameSymlinks(rootfs string, mounts []specs.Mount) {
	for _, m := range mounts {
		dst := path.Clean(m.Destination)
		base := path.Base(dst)
		matches := versionedSoRe.FindStringSubmatch(base)
		if len(matches) != 4 {
			continue
		}
		stem := matches[1] // e.g. "libcuda.so"
		soname := stem + ".1"
		parentRel := strings.TrimPrefix(path.Dir(dst), "/")
		createMissingSymlinksInRootfs(rootfs, parentRel, [][2]string{
			{soname, base},
			{stem, soname},
		})
	}
}
