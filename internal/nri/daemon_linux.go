//go:build linux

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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// SpawnPodDockerd forks the current binary in --spawn-daemon mode inside a new
// session, redirecting stdout/stderr to <privateDir>/dockerd.log.
func SpawnPodDockerd(selfBin, hostOptDir, containerdSock, policyFile, daemonSock string) (int, error) {
	return SpawnPodDockerdWithLogLimit(selfBin, hostOptDir, containerdSock, policyFile, daemonSock, 10<<20, 256<<10)
}

// SpawnPodDockerdWithLogLimit rotates <privateDir>/dockerd.log if it exceeds
// logMaxBytes (keeping logTailBytes in .1) and forks --spawn-daemon.
func SpawnPodDockerdWithLogLimit(selfBin, hostOptDir, containerdSock, policyFile, daemonSock string, logMaxBytes, logTailBytes int64) (int, error) {
	logPath := filepath.Join(filepath.Dir(policyFile), "dockerd.log")
	if logMaxBytes > 0 {
		_, _ = RotateLogIfOversize(logPath, logMaxBytes, logTailBytes)
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, fmt.Errorf("open dockerd log %s: %w", logPath, err)
	}
	defer func() { _ = logFile.Close() }()

	cmd := exec.Command(selfBin,
		"--spawn-daemon",
		"--opt-dir="+hostOptDir,
		"--containerd-sock="+containerdSock,
		"--policy-file="+policyFile,
		"--daemon-sock="+daemonSock,
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	if err := cmd.Start(); err != nil {
		return 0, fmt.Errorf("start --spawn-daemon: %w", err)
	}
	pid := cmd.Process.Pid
	// Release child so it runs independently across DaemonSet rolling restarts.
	_ = cmd.Process.Release()
	return pid, nil
}

// RunSpawnDaemon executes inside the short-lived child helper: enters the host
// root cgroup namespace, the workload Pod's network namespace, a private mount
// namespace branched from /proc/1/ns/mnt with Pod /etc/resolv.conf, /etc/hosts,
// and registry certs overlaid, moves itself into <podCgroup>/docker-daemon,
// writes daemon.json, and execs dockerd.
func RunSpawnDaemon(hostOptDir, containerdSock, policyFile, daemonSock string) error {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("unshare CLONE_FS: %w", err)
	}

	rawPolicy, err := os.ReadFile(policyFile)
	if err != nil {
		return fmt.Errorf("read policy %s: %w", policyFile, err)
	}
	var policy Policy
	if err := json.Unmarshal(rawPolicy, &policy); err != nil {
		return fmt.Errorf("parse policy %s: %w", policyFile, err)
	}
	if policy.WorkloadPID <= 1 {
		return fmt.Errorf("invalid workload PID %d in policy", policy.WorkloadPID)
	}

	// Snapshot the Pod's /etc/resolv.conf and /etc/hosts before switching namespaces.
	resolvBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/root/etc/resolv.conf", policy.WorkloadPID))
	if err != nil || len(bytes.TrimSpace(resolvBytes)) == 0 {
		resolvBytes = []byte("nameserver 8.8.8.8\n")
	}
	hostsBytes, _ := os.ReadFile(fmt.Sprintf("/proc/%d/root/etc/hosts", policy.WorkloadPID))
	mergedHosts := buildDaemonHostsFile(hostsBytes, policy.PodExtraHosts)

	etcOvlDir := filepath.Join(policy.PrivateDir, "etc-ovl")
	_ = os.RemoveAll(etcOvlDir)
	cleanupDeadEtcOvlDirs(policy.PrivateDir)

	etcUpper := filepath.Join(etcOvlDir, "upper")
	etcWork := filepath.Join(etcOvlDir, "work")
	if err := os.MkdirAll(etcUpper, 0o755); err != nil {
		return fmt.Errorf("mkdir etc overlay upper: %w", err)
	}
	if err := os.MkdirAll(etcWork, 0o755); err != nil {
		return fmt.Errorf("mkdir etc overlay work: %w", err)
	}
	if err := os.WriteFile(filepath.Join(etcUpper, "resolv.conf"), resolvBytes, 0o644); err != nil {
		return fmt.Errorf("stage resolv.conf: %w", err)
	}
	if err := os.WriteFile(filepath.Join(etcUpper, "hosts"), mergedHosts, 0o644); err != nil {
		return fmt.Errorf("stage hosts: %w", err)
	}

	// Stage explicit user RegistryCertsDir BEFORE setns("/proc/1/ns/mnt") so paths
	// inside the DaemonSet container (e.g. /etc/docker-nri/certs.d) resolve cleanly;
	// defer host-only paths (missing in container or prefixed with /proc/1/root) to
	// run after setns("/proc/1/ns/mnt") without /proc/1/root EvalSymlinks collapse.
	userCertsStage := filepath.Join(policy.PrivateDir, "user-certs-stage")
	_ = os.RemoveAll(userCertsStage)
	hasUserCertsStage := false
	var pendingHostCertDir string
	if policy.DaemonTemplate != nil && strings.TrimSpace(policy.DaemonTemplate.RegistryCertsDir) != "" {
		dir := strings.TrimSpace(policy.DaemonTemplate.RegistryCertsDir)
		if dir == "/proc/1/root" || strings.HasPrefix(dir, "/proc/1/root/") {
			trimmed := strings.TrimPrefix(dir, "/proc/1/root")
			if trimmed == "" {
				trimmed = "/"
			}
			pendingHostCertDir = trimmed
		} else if info, sErr := os.Stat(dir); sErr == nil {
			if !info.IsDir() {
				return fmt.Errorf("registryCertsDir %q is not a directory", dir)
			}
			if err := StageRegistryCerts([]string{dir}, userCertsStage); err != nil {
				_ = os.RemoveAll(userCertsStage)
				return fmt.Errorf("stage registry certs: %w", err)
			}
			hasUserCertsStage = true
		} else if os.IsNotExist(sErr) {
			pendingHostCertDir = dir
		} else {
			return fmt.Errorf("stat registryCertsDir %q: %w", dir, sErr)
		}
	}

	daemonCgDir, err := PreparePodCgroupsWithLimit("/sys/fs/cgroup", policy.PodCgroup, policy.ContainerCgroup, policy.DefaultInnerPidsLimit)
	if err != nil {
		_ = os.RemoveAll(userCertsStage)
		return err
	}
	if err := os.WriteFile(filepath.Join(daemonCgDir, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
		_ = os.RemoveAll(userCertsStage)
		return fmt.Errorf("join cgroup %s: %w", daemonCgDir, err)
	}

	if err := setnsByPath("/proc/1/ns/cgroup", unix.CLONE_NEWCGROUP); err != nil {
		_ = os.RemoveAll(userCertsStage)
		return fmt.Errorf("join host cgroupns: %w", err)
	}
	if err := setnsByPath(fmt.Sprintf("/proc/%d/ns/net", policy.WorkloadPID), unix.CLONE_NEWNET); err != nil {
		_ = os.RemoveAll(userCertsStage)
		return fmt.Errorf("join pod netns: %w", err)
	}
	_ = setnsByPath(fmt.Sprintf("/proc/%d/ns/uts", policy.WorkloadPID), unix.CLONE_NEWUTS)

	mtu := detectPrimaryMTU()

	if err := setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS); err != nil {
		_ = os.RemoveAll(userCertsStage)
		return fmt.Errorf("join host mntns: %w", err)
	}

	// Now "/" IS the host rootfs: discover host mirrors and best-effort stage
	// host /etc/docker/certs.d and /etc/containerd/certs.d without /proc/1/root collapse.
	mirrors := discoverHostDockerMirrors("/etc/containerd/certs.d/docker.io/hosts.toml")
	if err := StageRegistryCertsBestEffort(
		[]string{"/etc/docker/certs.d", "/etc/containerd/certs.d"},
		etcUpper,
		func(format string, args ...any) {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri --spawn-daemon warning: "+format+"\n", args...)
		},
	); err != nil {
		_ = os.RemoveAll(userCertsStage)
		return fmt.Errorf("stage host registry certs: %w", err)
	}
	if pendingHostCertDir != "" {
		if info, sErr := os.Stat(pendingHostCertDir); sErr == nil {
			if !info.IsDir() {
				_ = os.RemoveAll(userCertsStage)
				return fmt.Errorf("registryCertsDir %q is not a directory", pendingHostCertDir)
			}
			if err := StageRegistryCerts([]string{pendingHostCertDir}, etcUpper); err != nil {
				_ = os.RemoveAll(userCertsStage)
				return fmt.Errorf("stage registry certs: %w", err)
			}
		} else if !os.IsNotExist(sErr) {
			_ = os.RemoveAll(userCertsStage)
			return fmt.Errorf("stat registryCertsDir %q: %w", pendingHostCertDir, sErr)
		}
	}
	if hasUserCertsStage {
		stagedDockerDir := filepath.Join(userCertsStage, "docker")
		if _, sErr := os.Stat(stagedDockerDir); sErr == nil {
			if cpErr := copyDirTree(stagedDockerDir, filepath.Join(etcUpper, "docker")); cpErr != nil {
				_ = os.RemoveAll(userCertsStage)
				return fmt.Errorf("merge user registry certs: %w", cpErr)
			}
		}
		_ = os.RemoveAll(userCertsStage)
	}

	// Ensure both the runtime root (/run/docker-nri) and data root
	// (/var/lib/docker-nri) are genuine MS_SHARED mount points in host
	// /proc/1/ns/mnt before cloning our private MountNS, so dockerd's container
	// rootfs mounts (<dataRoot>/rootfs/overlayfs/<cid>) and netns mounts
	// (<runtimeRoot>/<pod>/private/exec/netns/<id>) propagate to host runc.
	hostRuntimeRoot := filepath.Dir(filepath.Dir(policy.PrivateDir))
	hostDataRoot := filepath.Dir(policy.DataDir)
	sharedDirs := []string{hostRuntimeRoot, hostDataRoot}
	if policy.PersistentData {
		sharedDirs = append(sharedDirs, policy.DataDir)
	}
	for _, sharedDir := range sharedDirs {
		if err := ensureHostDirShared(sharedDir); err != nil {
			return err
		}
	}
	if policy.PersistentData {
		var stfs unix.Statfs_t
		if err := unix.Statfs(policy.DataDir, &stfs); err != nil {
			return fmt.Errorf("statfs persistent dataDir %s: %w", policy.DataDir, err)
		}
		const (
			overlayfsMagic = 0x794c7630
			nfsSuperMagic  = 0x6969
		)
		if stfs.Type == overlayfsMagic || stfs.Type == nfsSuperMagic {
			return fmt.Errorf("persistent data-mount %s uses unsupported filesystem magic 0x%x (requires ext4/xfs block volume)", policy.DataDir, stfs.Type)
		}
	}
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("unshare private mntns: %w", err)
	}
	// Make root mount non-recursively slave so our /etc overlay never leaks to
	// the host while shared submounts (/run/docker-nri, /var/lib/docker-nri)
	// remain bidirectionally shared with host containerd and runc.
	if err := unix.Mount("", "/", "", unix.MS_SLAVE, ""); err != nil {
		return fmt.Errorf("make / slave: %w", err)
	}
	ovlOpts := fmt.Sprintf("lowerdir=/etc,upperdir=%s,workdir=%s", etcUpper, etcWork)
	if err := unix.Mount("overlay", "/etc", "overlay", 0, ovlOpts); err != nil {
		if !errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("overlay /etc for resolv.conf: %w", err)
		}
		altOvlDir := filepath.Join(policy.PrivateDir, fmt.Sprintf("etc-ovl-%d", os.Getpid()))
		_ = os.RemoveAll(altOvlDir)
		altUpper := filepath.Join(altOvlDir, "upper")
		altWork := filepath.Join(altOvlDir, "work")
		if cpErr := copyDirTree(etcUpper, altUpper); cpErr != nil {
			return fmt.Errorf("overlay /etc EBUSY fallback copy upper: %w", cpErr)
		}
		if mkErr := os.MkdirAll(altWork, 0o755); mkErr != nil {
			return fmt.Errorf("overlay /etc EBUSY fallback mkdir work: %w", mkErr)
		}
		altOpts := fmt.Sprintf("lowerdir=/etc,upperdir=%s,workdir=%s", altUpper, altWork)
		if err2 := unix.Mount("overlay", "/etc", "overlay", 0, altOpts); err2 != nil {
			return fmt.Errorf("overlay /etc for resolv.conf (retry %s): %w", altOvlDir, err2)
		}
	}

	execRoot := filepath.Join(policy.PrivateDir, "exec")
	for _, d := range []string{policy.DataDir, execRoot} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	_ = os.Remove(daemonSock)
	_ = os.Remove(filepath.Join(policy.PrivateDir, "dockerd.pid"))

	resolvedMirrors, insecureRegs := resolveReachableMirrors(mirrors)
	cfg := BuildDockerDaemonConfig(policy, hostOptDir, containerdSock, daemonSock, execRoot, mtu, resolvedMirrors, insecureRegs)
	cfgBytes, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(policy.PrivateDir, "daemon.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return fmt.Errorf("write daemon.json: %w", err)
	}

	dockerdBin := filepath.Join(hostOptDir, "bin", "dockerd")
	shimBinDir := filepath.Join(hostOptDir, "shim-bin")
	binDir := filepath.Join(hostOptDir, "bin")
	env := []string{
		"PATH=" + shimBinDir + ":" + binDir + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
		"DOCKER_NRI_POD_KEY=" + policy.PodKey,
		"DOCKER_NRI_POLICY_FILE=" + policyFile,
		"DOCKER_NRI_RUNTIME_ROOT=" + hostRuntimeRoot,
		"DOCKER_NRI_OPT_DIR=" + hostOptDir,
	}
	for _, kv := range policy.ProxyEnv {
		if k, _, ok := strings.Cut(kv, "="); ok {
			switch k {
			case "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy":
				env = append(env, kv)
			}
		}
	}
	return unix.Exec(dockerdBin, []string{"dockerd", "--config-file=" + cfgPath}, env)
}

func cleanupDeadEtcOvlDirs(privateDir string) {
	entries, err := os.ReadDir(privateDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), "etc-ovl-") {
			continue
		}
		pidStr := strings.TrimPrefix(e.Name(), "etc-ovl-")
		pid, pErr := strconv.Atoi(pidStr)
		if pErr == nil && !ProcessAlive(pid) {
			_ = os.RemoveAll(filepath.Join(privateDir, e.Name()))
		}
	}
}

func copyDirTree(srcDir, dstDir string) error {
	return filepath.WalkDir(srcDir, func(srcPath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, srcPath)
		if err != nil {
			return err
		}
		dstPath := dstDir
		if rel != "." {
			dstPath = filepath.Join(dstDir, rel)
		}
		info, iErr := d.Info()
		if iErr != nil {
			return iErr
		}
		if d.IsDir() {
			perm := info.Mode().Perm()
			if perm == 0 {
				perm = 0o755
			}
			return os.MkdirAll(dstPath, perm)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		return copyFileWithMode(srcPath, dstPath, info.Mode().Perm())
	})
}

func copyFileWithMode(srcPath, dstPath string, perm fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return err
	}
	return dst.Close()
}

func buildDaemonHostsFile(hostsBytes []byte, extraHosts []string) []byte {
	var b strings.Builder
	trimmed := strings.TrimSpace(string(hostsBytes))
	hasLocalhost := false
	seenPairs := make(map[string]struct{})
	if trimmed != "" {
		for line := range strings.SplitSeq(trimmed, "\n") {
			cleanLine := strings.TrimRight(line, "\r")
			b.WriteString(cleanLine)
			b.WriteByte('\n')
			content := cleanLine
			if idx := strings.IndexByte(content, '#'); idx >= 0 {
				content = content[:idx]
			}
			fields := strings.Fields(content)
			if len(fields) < 2 {
				continue
			}
			ip := net.ParseIP(fields[0])
			if ip == nil {
				continue
			}
			for _, h := range fields[1:] {
				if (fields[0] == "127.0.0.1" || fields[0] == "::1") && strings.EqualFold(h, "localhost") {
					hasLocalhost = true
				}
				seenPairs[strings.ToLower(h)+":"+ip.String()] = struct{}{}
			}
		}
	}
	if !hasLocalhost {
		b.WriteString("127.0.0.1\tlocalhost\n")
	}
	for _, entry := range extraHosts {
		host, ipStr, ok := strings.Cut(strings.TrimSpace(entry), ":")
		if !ok || !isValidExtraHostToken(host) {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if ip == nil {
			continue
		}
		key := strings.ToLower(host) + ":" + ip.String()
		if _, exists := seenPairs[key]; exists {
			continue
		}
		seenPairs[key] = struct{}{}
		b.WriteString(ip.String())
		b.WriteByte('\t')
		b.WriteString(host)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func setnsByPath(nsPath string, nsType int) error {
	fd, err := unix.Open(nsPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	return unix.Setns(fd, nsType)
}

func ensureHostDirShared(dir string) error {
	cleaned := filepath.Clean(dir)
	if cleaned == "" || cleaned == "/" || cleaned == "." {
		return nil
	}
	if err := os.MkdirAll(cleaned, 0o700); err != nil {
		return fmt.Errorf("mkdir host shared dir %s: %w", cleaned, err)
	}
	isMP, isShared := checkMountPointShared("/proc/1/mountinfo", cleaned)
	if !isMP {
		if err := unix.Mount(cleaned, cleaned, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("bind host shared dir %s: %w", cleaned, err)
		}
	}
	if !isShared {
		if err := unix.Mount("", cleaned, "", unix.MS_SHARED, ""); err != nil {
			return fmt.Errorf("make-shared host dir %s: %w", cleaned, err)
		}
	}
	return nil
}

func detectPrimaryMTU() int {
	if iface, err := net.InterfaceByName("eth0"); err == nil && iface.MTU > 0 {
		return iface.MTU
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return 1500
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		if iface.MTU > 0 {
			return iface.MTU
		}
	}
	return 1500
}

func discoverHostDockerMirrors(hostsTomlPath string) []string {
	raw, err := os.ReadFile(hostsTomlPath)
	if err != nil {
		return nil
	}
	var out []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		// Match containerd certs.d entries like: [host."https://mirror.example.com"]
		if after, ok := strings.CutPrefix(line, `[host."`); ok {
			if urlStr, ok2 := strings.CutSuffix(after, `"]`); ok2 {
				out = append(out, strings.TrimSpace(urlStr))
			}
		}
	}
	return out
}

func resolveReachableMirrors(rawMirrors []string) (mirrors []string, insecure []string) {
	addMirror := func(u string) {
		if !slices.Contains(mirrors, u) {
			mirrors = append(mirrors, u)
		}
		if hostPort, ok := strings.CutPrefix(u, "http://"); ok {
			hostPort = strings.TrimSuffix(hostPort, "/")
			if hostPort != "" && !slices.Contains(insecure, hostPort) {
				insecure = append(insecure, hostPort)
			}
		}
	}
	for _, m := range rawMirrors {
		if strings.Contains(m, "127.0.0.1:5000") || strings.Contains(m, "localhost:5000") {
			if addrs, err := net.LookupHost("spegel-registry.spegel.svc.cluster.local"); err == nil && len(addrs) > 0 {
				addMirror("http://" + net.JoinHostPort(addrs[0], "5000"))
			}
			continue
		}
		if strings.Contains(m, "127.0.0.1") || strings.Contains(m, "localhost") || strings.Contains(m, "registry-1.docker.io") {
			continue
		}
		if strings.HasPrefix(m, "https://") || strings.HasPrefix(m, "http://") {
			addMirror(m)
		}
	}
	return mirrors, insecure
}

// TerminateProcess gracefully sends SIGTERM to pid and escalates to SIGKILL after timeout.
func TerminateProcess(pid int, timeout time.Duration) {
	if pid <= 1 {
		return
	}
	if !ProcessAlive(pid) {
		return
	}
	_ = unix.Kill(pid, unix.SIGTERM)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !ProcessAlive(pid) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = unix.Kill(pid, unix.SIGKILL)
}

// ProcessAlive reports whether pid exists and is not a zombie.
func ProcessAlive(pid int) bool {
	if pid <= 1 {
		return false
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// Format: "<pid> (<comm>) <state> ..."
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+2 >= len(data) {
		return false
	}
	state := data[idx+2]
	return state != 'Z' && state != 'X'
}

// CleanupPodCgroups kills any lingering processes inside <podCgroup>/{docker,docker-daemon}
// and removes the empty cgroup directories.
func CleanupPodCgroups(cgroupRoot, podCgroup string) {
	if podCgroup == "" || podCgroup == "/" {
		return
	}
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	podDir := filepath.Join(cgroupRoot, strings.TrimPrefix(podCgroup, "/"))
	for _, sub := range []string{"docker", "docker-daemon"} {
		target := filepath.Join(podDir, sub)
		if _, err := os.Stat(target); err != nil {
			continue
		}
		var dirs []string
		_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			dirs = append(dirs, p)
			if killErr := os.WriteFile(filepath.Join(p, "cgroup.kill"), []byte("1"), 0o644); killErr != nil {
				if procs, rErr := os.ReadFile(filepath.Join(p, "cgroup.procs")); rErr == nil {
					for line := range strings.SplitSeq(string(procs), "\n") {
						if pid, pErr := strconv.Atoi(strings.TrimSpace(line)); pErr == nil && pid > 1 {
							_ = unix.Kill(pid, unix.SIGKILL)
						}
					}
				}
			}
			return nil
		})
		slices.SortFunc(dirs, func(a, b string) int {
			return len(b) - len(a)
		})
		for _, d := range dirs {
			_ = os.Remove(d)
		}
	}
}

// PurgeContainerdNamespace removes all tasks, containers, leases, images,
// snapshots, content references, and the namespace itself (including BuildKit's
// <ns>_history and <ns>-p plugin namespaces) via static ctr.
func PurgeContainerdNamespace(hostOptDir, containerdSock, ns string) {
	ctrBin := filepath.Join(hostOptDir, "bin", "ctr")
	if _, err := os.Stat(ctrBin); err != nil || ns == "" {
		return
	}
	targets := []string{ns, ns + "-p", ns + "_history"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	out, err := exec.CommandContext(ctx, ctrBin, "--address", containerdSock, "namespaces", "ls", "-q").Output()
	cancel()
	if err == nil {
		for cand := range strings.SplitSeq(string(out), "\n") {
			cand = strings.TrimSpace(cand)
			if matchesPodContainerdNamespace(cand, ns) {
				if !slices.Contains(targets, cand) {
					targets = append(targets, cand)
				}
			}
		}
	}
	for _, targetNS := range targets {
		purgeOneNamespace(ctrBin, containerdSock, targetNS)
	}
}

// SweepOrphanContainerdNamespaces purges any `docker-nri-*` containerd namespaces
// whose PodKey is not in liveKeys (e.g. leftover <ns>_history or crash orphans).
func SweepOrphanContainerdNamespaces(hostOptDir, containerdSock string, liveKeys map[string]struct{}) {
	_ = SweepOrphanContainerdNamespacesCount(hostOptDir, containerdSock, liveKeys)
}

// SweepOrphanContainerdNamespacesCount purges orphaned `docker-nri-*` containerd
// namespaces and returns the number of orphaned namespaces cleaned up.
func SweepOrphanContainerdNamespacesCount(hostOptDir, containerdSock string, liveKeys map[string]struct{}) int {
	ctrBin := filepath.Join(hostOptDir, "bin", "ctr")
	if _, err := os.Stat(ctrBin); err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	out, err := exec.CommandContext(ctx, ctrBin, "--address", containerdSock, "namespaces", "ls", "-q").Output()
	cancel()
	if err != nil {
		return 0
	}
	cleaned := 0
	for ns := range strings.SplitSeq(string(out), "\n") {
		ns = strings.TrimSpace(ns)
		if !strings.HasPrefix(ns, "docker-nri-") {
			continue
		}
		isLive := false
		for key := range liveKeys {
			base := ContainerdNamespace(key)
			if matchesPodContainerdNamespace(ns, base) {
				isLive = true
				break
			}
		}
		if !isLive {
			purgeOneNamespace(ctrBin, containerdSock, ns)
			cleaned++
		}
	}
	return cleaned
}

func purgeOneNamespace(ctrBin, sock, ns string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	runCtr := func(args ...string) string {
		full := append([]string{"--address", sock, "-n", ns}, args...)
		out, _ := exec.CommandContext(ctx, ctrBin, full...).Output()
		return string(out)
	}

	for id := range strings.SplitSeq(strings.TrimSpace(runCtr("tasks", "ls", "-q")), "\n") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		_ = exec.CommandContext(ctx, ctrBin, "--address", sock, "-n", ns, "tasks", "kill", "-a", "-s", "SIGKILL", id).Run()
		_ = exec.CommandContext(ctx, ctrBin, "--address", sock, "-n", ns, "tasks", "rm", "-f", id).Run()
	}
	for id := range strings.SplitSeq(strings.TrimSpace(runCtr("containers", "ls", "-q")), "\n") {
		if id = strings.TrimSpace(id); id != "" {
			_ = exec.CommandContext(ctx, ctrBin, "--address", sock, "-n", ns, "containers", "rm", id).Run()
		}
	}
	for id := range strings.SplitSeq(strings.TrimSpace(runCtr("leases", "ls", "-q")), "\n") {
		if id = strings.TrimSpace(id); id != "" {
			_ = exec.CommandContext(ctx, ctrBin, "--address", sock, "-n", ns, "leases", "rm", id).Run()
		}
	}
	if imgs := strings.Fields(runCtr("images", "ls", "-q")); len(imgs) > 0 {
		args := append([]string{"--address", sock, "-n", ns, "images", "rm", "--sync"}, imgs...)
		_ = exec.CommandContext(ctx, ctrBin, args...).Run()
	}
	// Clean remaining snapshots (loop up to 8 passes from children to parents).
	for range 8 {
		lines := strings.Split(strings.TrimSpace(runCtr("snapshots", "ls")), "\n")
		removed := 0
		for _, line := range lines {
			fields := strings.Fields(line)
			if len(fields) == 0 || fields[0] == "KEY" {
				continue
			}
			if exec.CommandContext(ctx, ctrBin, "--address", sock, "-n", ns, "snapshots", "rm", fields[0]).Run() == nil {
				removed++
			}
		}
		if removed == 0 {
			break
		}
	}
	if blobs := strings.Fields(runCtr("content", "ls", "-q")); len(blobs) > 0 {
		for start := 0; start < len(blobs); start += 64 {
			end := min(start+64, len(blobs))
			args := append([]string{"--address", sock, "-n", ns, "content", "rm"}, blobs[start:end]...)
			_ = exec.CommandContext(ctx, ctrBin, args...).Run()
		}
	}
	_ = exec.CommandContext(ctx, ctrBin, "--address", sock, "namespaces", "rm", ns).Run()
}

// StatfsVolumeBytes returns O(1) filesystem block usage (used, limit, avail)
// for a persistent block volume mounted at dataDir.
func StatfsVolumeBytes(dataDir string) (int64, int64, int64, bool) {
	if dataDir == "" {
		return 0, 0, 0, false
	}
	var stfs unix.Statfs_t
	if err := unix.Statfs(dataDir, &stfs); err != nil || stfs.Blocks == 0 || stfs.Bsize <= 0 {
		return 0, 0, 0, false
	}
	bsize := int64(stfs.Bsize)
	limit := int64(stfs.Blocks) * bsize
	free := int64(stfs.Bfree) * bsize
	avail := int64(stfs.Bavail) * bsize
	used := max(limit-free, 0)
	return used, limit, avail, true
}

// MeasurePodStorageBytes computes the combined allocated disk usage (deduplicating
// hardlinks and sparse holes via st.Blocks) of dataDir plus writable/unpacked
// snapshots in containerd namespace docker-nri-<podKey>.
func MeasurePodStorageBytes(hostOptDir, containerdSock, podKey, dataDir string) int64 {
	total := measureDirDiskBytes(dataDir)

	if hostOptDir != "" && containerdSock != "" && podKey != "" {
		ctrBin := filepath.Join(hostOptDir, "bin", "ctr")
		if _, err := os.Stat(ctrBin); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, ctrBin,
				"--address", containerdSock,
				"-n", ContainerdNamespace(podKey),
				"snapshots", "usage",
			).Output()
			if err == nil {
				for line := range strings.SplitSeq(string(out), "\n") {
					fields := strings.Fields(line)
					if len(fields) < 2 || fields[0] == "KEY" {
						continue
					}
					if b, pErr := parseCtrUsageField(fields[1], fields); pErr == nil {
						total += b
					}
				}
			}
		}
	}
	return total
}

func parseCtrUsageField(sizeTok string, fields []string) (int64, error) {
	// ctr snapshots usage prints human-readable sizes such as "12.4MiB" or "4.0KiB" or "0B".
	raw := sizeTok
	if len(fields) >= 3 && isNumericToken(fields[1]) && isUnitToken(fields[2]) {
		raw = fields[1] + fields[2]
	}
	raw = strings.TrimSuffix(raw, "B")
	raw = strings.TrimSpace(raw)
	if raw == "0" || raw == "" {
		return 0, nil
	}
	units := []struct {
		suf  string
		mult float64
	}{
		{"Ti", float64(int64(1) << 40)},
		{"Gi", float64(int64(1) << 30)},
		{"Mi", float64(int64(1) << 20)},
		{"Ki", float64(int64(1) << 10)},
		{"k", 1000},
		{"K", 1000},
		{"M", 1e6},
		{"G", 1e9},
		{"T", 1e12},
	}
	mult := 1.0
	numStr := raw
	for _, u := range units {
		if strings.HasSuffix(raw, u.suf) {
			mult = u.mult
			numStr = strings.TrimSpace(strings.TrimSuffix(raw, u.suf))
			break
		}
	}
	v, err := strconv.ParseFloat(numStr, 64)
	if err != nil || v < 0 {
		return 0, errors.New("unparseable size")
	}
	return int64(v * mult), nil
}

func isNumericToken(s string) bool {
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func isUnitToken(s string) bool {
	switch s {
	case "B", "KiB", "MiB", "GiB", "TiB", "kB", "MB", "GB", "TB":
		return true
	default:
		return false
	}
}
