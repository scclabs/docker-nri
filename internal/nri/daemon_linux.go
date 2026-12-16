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
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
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
	// Refuse to read /proc/<pid>/root or setns into a recycled PID.
	if !ProcessMatches("/proc", policy.WorkloadPID, policy.WorkloadStartTicks) {
		return fmt.Errorf("workload process %d is not running or was recycled (starttime mismatch)", policy.WorkloadPID)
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

	// Resolve per-host registry mirrors and read any DaemonSet-mounted mirror
	// auth Secret BEFORE setns("/proc/1/ns/mnt") so container-scoped secret
	// paths never need to exist on the host filesystem.
	var mirrorTargets map[string]MirrorTarget
	var mirrorAuthJSON []byte
	var mirrorCACertPEM, mirrorCAKeyPEM []byte
	if policy.Daemon != nil && policy.Daemon.RegistryMirrors.HasHostMirrors() {
		var mErr error
		mirrorTargets, mErr = policy.Daemon.RegistryMirrors.NormalizeAndValidate(policy.Daemon.InsecureRegistries)
		if mErr != nil {
			return fmt.Errorf("validate registry mirrors: %w", mErr)
		}
		if authPath := strings.TrimSpace(policy.Daemon.RegistryMirrorAuthFile); authPath != "" {
			rawAuth, aErr := readLimitedFile(authPath, 1<<20)
			if aErr != nil {
				return fmt.Errorf("read registryMirrorAuthFile %q: %w", authPath, aErr)
			}
			mirrorAuthJSON = rawAuth
		}
		mirrorCACertPEM, mirrorCAKeyPEM, mErr = GenerateEphemeralMirrorCA(mirrorTargets)
		if mErr != nil {
			clear(mirrorAuthJSON)
			return mErr
		}
		defer func() {
			clear(mirrorCAKeyPEM)
			clear(mirrorAuthJSON)
		}()
	}

	// Stage explicit user RegistryCertsDir BEFORE setns("/proc/1/ns/mnt") so paths
	// inside the DaemonSet container (e.g. /etc/docker-nri/certs.d) resolve cleanly;
	// defer host-only paths (missing in container or prefixed with /proc/1/root) to
	// run after setns("/proc/1/ns/mnt") without /proc/1/root EvalSymlinks collapse.
	userCertsStage := filepath.Join(policy.PrivateDir, "user-certs-stage")
	_ = os.RemoveAll(userCertsStage)
	hasUserCertsStage := false
	var pendingHostCertDir string
	if policy.Daemon != nil && strings.TrimSpace(policy.Daemon.RegistryCertsDir) != "" {
		dir := strings.TrimSpace(policy.Daemon.RegistryCertsDir)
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
	// Re-verify right before joining the Pod netns: the staging above widens
	// the PID-reuse window.
	if !ProcessMatches("/proc", policy.WorkloadPID, policy.WorkloadStartTicks) {
		_ = os.RemoveAll(userCertsStage)
		return fmt.Errorf("workload process %d exited or was recycled before setns", policy.WorkloadPID)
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
	var mirrors []string
	if policy.Daemon == nil || !policy.Daemon.RegistryMirrors.HasDockerHubMirror() {
		mirrors = discoverHostDockerMirrors("/etc/containerd/certs.d/docker.io/hosts.toml")
	}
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
	var mirrorCABundlePath string
	var mirrorCustomCertsDir string
	if len(mirrorTargets) > 0 && len(mirrorCACertPEM) > 0 {
		preMirrorCerts := filepath.Join(etcUpper, "docker", "certs.d")
		if fi, sErr := os.Stat(preMirrorCerts); sErr == nil && fi.IsDir() {
			if cpErr := copyDirTree(preMirrorCerts, filepath.Join(etcUpper, "docker-nri", "certs.d")); cpErr != nil {
				return fmt.Errorf("preserve custom registry certs for mirror proxy: %w", cpErr)
			}
			mirrorCustomCertsDir = "/etc/docker-nri/certs.d"
		} else if policy.Daemon != nil && strings.TrimSpace(policy.Daemon.RegistryCertsDir) != "" {
			mirrorCustomCertsDir = "/etc/docker-nri/certs.d"
		}
		if err := StageEphemeralMirrorCA(etcUpper, mirrorCACertPEM, mirrorTargets); err != nil {
			return fmt.Errorf("stage ephemeral mirror CA: %w", err)
		}
		var bErr error
		mirrorCABundlePath, bErr = StageDockerdMirrorCABundle(etcUpper, mirrorCACertPEM, "")
		if bErr != nil {
			return fmt.Errorf("stage dockerd mirror CA bundle: %w", bErr)
		}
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
	if fuseRoot := ResViewFuseRoot(policy.ResViewMounts); fuseRoot != "" {
		// Keep resview-nri's runtime directory one-way slave so host FUSE remounts
		// propagate into dockerd's mountns without ever propagating back to host.
		_ = unix.Mount("", filepath.Dir(fuseRoot), "", unix.MS_SLAVE|unix.MS_REC, "")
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
	emptyDir := filepath.Join(policy.PrivateDir, "empty")
	if err := os.MkdirAll(emptyDir, 0o555); err != nil {
		return fmt.Errorf("mkdir %s: %w", emptyDir, err)
	}
	_ = os.Chmod(emptyDir, 0o555)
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

	// Harden dockerd's private mount namespace: isolate /run/docker-nri and
	// /var/lib/docker-nri to this Pod's <podKey> subtree, mask sensitive host
	// directories, and remount host system trees and '/' read-only.
	if err := jailDockerdMountNS(hostOptDir, hostRuntimeRoot, hostDataRoot, policy); err != nil {
		return fmt.Errorf("jail dockerd mountns: %w", err)
	}

	dockerdBin := filepath.Join(hostOptDir, "bin", "dockerd")
	env := buildDockerdEnv(os.Environ(), policy, policyFile, hostRuntimeRoot, hostOptDir)
	if len(mirrorTargets) > 0 {
		proxyToken, tokErr := GenerateRandomHexToken(32)
		if tokErr != nil {
			return fmt.Errorf("generate mirror proxy token: %w", tokErr)
		}
		fallback := true
		if policy.Daemon != nil && policy.Daemon.RegistryMirrorFallback != nil {
			fallback = *policy.Daemon.RegistryMirrorFallback
		}
		selfPID := os.Getpid()
		selfTicks, _ := ReadProcessStartTicks("/proc", selfPID)
		mirrorBin := filepath.Join(hostOptDir, "bin", "docker-nri")
		mirrorPort, mpErr := SpawnMirrorProxy(mirrorBin, MirrorProxyConfig{
			CACertPEM:          mirrorCACertPEM,
			CAKeyPEM:           mirrorCAKeyPEM,
			ProxyToken:         proxyToken,
			Mirrors:            mirrorTargets,
			Fallback:           fallback,
			CertsDir:           "/etc/docker/certs.d",
			CustomCertsDir:     mirrorCustomCertsDir,
			InsecureRegistries: cfg.InsecureRegistries,
			MirrorAuthJSON:     mirrorAuthJSON,
			UpstreamProxyEnv:   policy.ProxyEnv,
			AllowedRegistries:  policy.AllowedRegistries,
			BlockedRegistries:  policy.BlockedRegistries,
			ParentPID:          selfPID,
			ParentStartTicks:   selfTicks,
		})
		clear(mirrorCAKeyPEM)
		clear(mirrorAuthJSON)
		if mpErr != nil {
			return fmt.Errorf("start per-Pod mirror proxy: %w", mpErr)
		}
		localProxyURL := fmt.Sprintf("http://%s:%s@127.0.0.1:%d", mirrorProxyUsername, proxyToken, mirrorPort)
		env = overrideDockerdProxyEnv(env, localProxyURL, mirrorCABundlePath)
	}
	// Never leak DaemonSet/helper descriptors beyond stdio into the long-lived
	// per-Pod dockerd.
	closeExtraFDsOnExec()
	return unix.Exec(dockerdBin, []string{"dockerd", "--config-file=" + cfgPath}, env)
}

// jailDockerdMountNS restricts the per-Pod dockerd's private mount namespace so
// it can only see its own <podKey> runtime/data directories, cannot read
// sensitive host paths, and cannot write to host system trees or '/'.
func jailDockerdMountNS(hostOptDir, hostRuntimeRoot, hostDataRoot string, policy Policy) error {
	// Ensure parent mounts of runtime/data/sensitive dirs are slave so our
	// private masking and isolation mounts never propagate back to the host.
	for _, parent := range []string{"/run", "/var", "/var/lib", "/opt"} {
		_ = unix.Mount("", parent, "", unix.MS_SLAVE, "")
	}

	// 1. Isolate /run/docker-nri to only this Pod's <podKey> directory.
	podRuntimeDir := filepath.Dir(policy.PrivateDir)
	if filepath.Clean(filepath.Dir(podRuntimeDir)) == filepath.Clean(hostRuntimeRoot) {
		if err := isolateParentDirToSubdir(hostRuntimeRoot, podRuntimeDir); err != nil {
			return fmt.Errorf("isolate runtime root %s: %w", hostRuntimeRoot, err)
		}
	}

	// 2. Isolate /var/lib/docker-nri to only this Pod's data directory.
	if filepath.Clean(filepath.Dir(policy.DataDir)) == filepath.Clean(hostDataRoot) {
		if err := isolateParentDirToSubdir(hostDataRoot, policy.DataDir); err != nil {
			return fmt.Errorf("isolate data root %s: %w", hostDataRoot, err)
		}
	}

	// 3. Mask sensitive host directories with an empty, mode-000 read-only tmpfs.
	for _, maskPath := range []string{
		"/var/lib/kubelet",
		"/root",
		"/etc/kubernetes",
		"/opt/overlay-nri",
	} {
		fi, err := os.Lstat(maskPath)
		if err != nil || !fi.IsDir() {
			continue
		}
		// Ensure maskPath itself is slave in case it is its own MS_SHARED
		// mountpoint on the host (e.g. /var/lib/kubelet), so the masking
		// tmpfs never propagates back to the host.
		_ = unix.Mount("", maskPath, "", unix.MS_SLAVE|unix.MS_REC, "")
		if err := unix.Mount("tmpfs", maskPath, "tmpfs",
			unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC|unix.MS_RDONLY,
			"size=4k,nr_inodes=1,mode=000"); err != nil {
			return fmt.Errorf("mask %s: %w", maskPath, err)
		}
	}

	// 4. Bind-remount host system directories and docker-nri optDir read-only.
	roTargets := []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32"}
	if hostOptDir != "" {
		roTargets = append(roTargets, filepath.Clean(hostOptDir))
	}
	for _, target := range roTargets {
		fi, err := os.Lstat(target)
		if err != nil || !fi.IsDir() {
			continue
		}
		_ = unix.Mount("", target, "", unix.MS_SLAVE|unix.MS_REC, "")
		if err := unix.Mount(target, target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("bind %s read-only: %w", target, err)
		}
		if err := unix.Mount("", target, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
			return fmt.Errorf("remount %s read-only: %w", target, err)
		}
	}

	// 4b. Mount a private writable tmpfs on /tmp so host /tmp is isolated and
	// dockerd/containerd can create temporary mountpoints (e.g. containerd-mount*)
	// after '/' is remounted read-only below.
	if fi, err := os.Lstat("/tmp"); err == nil && fi.IsDir() {
		_ = unix.Mount("", "/tmp", "", unix.MS_SLAVE|unix.MS_REC, "")
		if err := unix.Mount("tmpfs", "/tmp", "tmpfs",
			unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=64m,mode=1777"); err != nil {
			return fmt.Errorf("mount private /tmp: %w", err)
		}
	}

	// 4c. In ephemeral mode (containerd-snapshotter), dockerd mounts overlayfs
	// snapshots whose upperdir/workdir live under containerd's snapshotter root.
	// Bind-mount it as a separate writable vfsmount before remounting '/' RO so
	// overlayfs mount(2) does not fail with EINVAL on a read-only upperdir.
	if !policy.PersistentData {
		const snapDir = "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs"
		if fi, err := os.Lstat(snapDir); err == nil && fi.IsDir() {
			_ = unix.Mount("", snapDir, "", unix.MS_SLAVE|unix.MS_REC, "")
			if err := unix.Mount(snapDir, snapDir, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
				return fmt.Errorf("bind %s writable: %w", snapDir, err)
			}
		}
	}

	// 5. Remount the '/' vfsmount read-only in dockerd's private mountns only
	// (MS_BIND|MS_REMOUNT|MS_RDONLY sets the per-mount RO flag without altering
	// the host superblock).
	if err := unix.Mount("", "/", "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		return fmt.Errorf("remount / read-only: %w", err)
	}
	return nil
}

// isolateParentDirToSubdir replaces parentDir in the current mount namespace
// with a minimal read-only tmpfs containing only subdir, preserving subdir's
// existing MS_SHARED mount propagation peer group via open_tree + move_mount.
func isolateParentDirToSubdir(parentDir, subdir string) error {
	cleanParent := filepath.Clean(parentDir)
	cleanSub := filepath.Clean(subdir)
	if cleanParent == "" || cleanParent == "/" || cleanSub == "" || cleanSub == "/" || cleanSub == cleanParent {
		return nil
	}
	treeFD, err := unix.OpenTree(unix.AT_FDCWD, cleanSub,
		uint(unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_RECURSIVE))
	if err != nil {
		return fmt.Errorf("open_tree %s: %w", cleanSub, err)
	}
	defer func() { _ = unix.Close(treeFD) }()

	// Detach cleanParent from the host MS_SHARED peer group BEFORE mounting
	// the isolating tmpfs on top of it, otherwise the tmpfs mount and its
	// subsequent MS_RDONLY remount would propagate back to the host!
	// treeFD was already cloned above while cleanSub was MS_SHARED, so moving
	// treeFD back onto cleanSub preserves bidirectional propagation for this
	// Pod's subtree alone.
	if err := unix.Mount("", cleanParent, "", unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make %s private before isolating: %w", cleanParent, err)
	}

	if err := unix.Mount("tmpfs", cleanParent, "tmpfs",
		unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=64k,nr_inodes=32,mode=0755"); err != nil {
		return fmt.Errorf("mount isolating tmpfs on %s: %w", cleanParent, err)
	}
	if err := os.MkdirAll(cleanSub, 0o700); err != nil {
		return fmt.Errorf("mkdir %s in isolated tmpfs: %w", cleanSub, err)
	}
	if err := unix.MoveMount(treeFD, "", unix.AT_FDCWD, cleanSub, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		return fmt.Errorf("move_mount %s: %w", cleanSub, err)
	}
	// Lock the parent tmpfs read-only so dockerd cannot create sibling entries.
	_ = unix.Mount("", cleanParent, "", unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "")
	return nil
}

// dockerdGoMemLimitPercent is the share of the Pod memory limit handed to
// dockerd's Go runtime as a soft GOMEMLIMIT.
const dockerdGoMemLimitPercent = 80

// buildDockerdEnv constructs dockerd's environment from an explicit whitelist:
// a fixed PATH/HOME, locale/timezone passthrough from parent, the docker-nri
// identity variables, Pod proxy settings from policy.ProxyEnv, and Go runtime
// tuning (GOGC=100, GOMEMLIMIT at ~80% of the Pod memory limit).
func buildDockerdEnv(parent []string, policy Policy, policyFile, hostRuntimeRoot, hostOptDir string) []string {
	shimBinDir := filepath.Join(hostOptDir, "shim-bin")
	binDir := filepath.Join(hostOptDir, "bin")
	env := []string{
		"PATH=" + shimBinDir + ":" + binDir + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=/root",
		"DOCKER_NRI_POD_KEY=" + policy.PodKey,
		"DOCKER_NRI_POLICY_FILE=" + policyFile,
		"DOCKER_NRI_RUNTIME_ROOT=" + hostRuntimeRoot,
		"DOCKER_NRI_OPT_DIR=" + hostOptDir,
		"GOGC=100",
	}
	if policy.MemoryLimitBytes > 0 {
		if limit := policy.MemoryLimitBytes / 100 * dockerdGoMemLimitPercent; limit > 0 {
			env = append(env, "GOMEMLIMIT="+strconv.FormatInt(limit, 10))
		}
	}
	seen := make(map[string]struct{}, len(env)+8)
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		seen[k] = struct{}{}
	}
	add := func(kv string) {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			return
		}
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		env = append(env, kv)
	}
	for _, kv := range parent {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if k == "TZ" || k == "LANG" || k == "LANGUAGE" || strings.HasPrefix(k, "LC_") {
			add(kv)
		}
	}
	for _, kv := range policy.ProxyEnv {
		if k, _, ok := strings.Cut(kv, "="); ok {
			switch k {
			case "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy":
				add(kv)
			}
		}
	}
	return env
}

// closeExtraFDsOnExec marks every descriptor >= 3 close-on-exec, using
// close_range(2) with CLOSE_RANGE_CLOEXEC and falling back to /proc/self/fd.
func closeExtraFDsOnExec() {
	if err := unix.CloseRange(3, uint(^uint32(0)), unix.CLOSE_RANGE_CLOEXEC); err == nil {
		return
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, e := range entries {
		fd, aErr := strconv.Atoi(e.Name())
		if aErr != nil || fd < 3 {
			continue
		}
		unix.CloseOnExec(fd)
	}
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
		if !strings.HasPrefix(m, "https://") && !strings.HasPrefix(m, "http://") {
			continue
		}
		// Host-loopback mirrors (e.g. a node-local mirror proxy) are unreachable
		// from the Pod netns dockerd runs in; skip them instead of resolving.
		if isLoopbackMirror(m) || strings.Contains(m, "registry-1.docker.io") {
			continue
		}
		// Docker's native daemon.json registry-mirrors cannot consume path-prefixed
		// containerd hosts.toml endpoints (e.g. Harbor override_path=/v2/proxy/...);
		// skip non-root paths to avoid generating broken /v2/.../v2/... requests.
		if u, err := url.Parse(m); err != nil || (u.Path != "" && u.Path != "/") {
			continue
		}
		addMirror(m)
	}
	return mirrors, insecure
}

// isLoopbackMirror reports whether a mirror URL targets localhost or a
// loopback/unspecified IP literal (unparseable URLs are treated as loopback).
func isLoopbackMirror(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

// TerminateProcess gracefully sends SIGTERM to pid and escalates to SIGKILL
// after timeout. It signals through a pidfd so a recycled PID is never hit,
// falling back to kill(2) polling when pidfd is unsupported (ENOSYS).
func TerminateProcess(pid int, timeout time.Duration) {
	if pid <= 1 {
		return
	}
	if !ProcessAlive(pid) {
		return
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	switch {
	case err == nil:
		handled := terminateViaPidfd(pidfd, timeout)
		_ = unix.Close(pidfd)
		if handled {
			return
		}
	case errors.Is(err, unix.ESRCH):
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

// terminateViaPidfd signals through pidfd and waits for it to become readable
// (process exited). It returns false only when pidfd signalling is
// unsupported, asking the caller to fall back to kill(2).
func terminateViaPidfd(pidfd int, timeout time.Duration) bool {
	if err := unix.PidfdSendSignal(pidfd, unix.SIGTERM, nil, 0); err != nil {
		if errors.Is(err, unix.ENOSYS) {
			return false
		}
		if errors.Is(err, unix.ESRCH) {
			return true
		}
	}
	if pollPidfdExit(pidfd, timeout) {
		return true
	}
	_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
	return true
}

// pollPidfdExit waits up to timeout for pidfd to report process exit.
func pollPidfdExit(pidfd int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		ms := max(int(remaining/time.Millisecond), 1)
		fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, ms)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return false
		}
		if n > 0 {
			return true
		}
	}
}

// WatchProcessExit opens a pidfd for pid, verifies the process /proc starttime
// against startTicks (0 skips the check, matching ProcessMatches), and calls
// onExit exactly once from a background goroutine when the process exits.
//
// stop() wakes and terminates the watcher, which then releases the pidfd. If
// stop runs before the exit has been observed, onExit is never invoked; if the
// exit was observed first, onExit runs (possibly concurrently with stop). stop
// is idempotent, non-blocking, and safe to call from onExit itself.
func WatchProcessExit(pid int, startTicks uint64, onExit func()) (stop func(), err error) {
	if pid <= 1 {
		return nil, fmt.Errorf("watch process: invalid pid %d", pid)
	}
	if onExit == nil {
		return nil, errors.New("watch process: nil onExit")
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, fmt.Errorf("pidfd_open %d: %w", pid, err)
	}
	// The pidfd now pins the process identity: if the PID had been recycled
	// before PidfdOpen, the starttime no longer matches.
	if !ProcessMatches("/proc", pid, startTicks) {
		_ = unix.Close(pidfd)
		return nil, fmt.Errorf("watch process %d: not running or starttime mismatch", pid)
	}
	stopFD, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		_ = unix.Close(pidfd)
		return nil, fmt.Errorf("eventfd: %w", err)
	}
	var (
		mu       sync.Mutex
		finished bool // set once; after this neither fd may be touched by stop
	)
	go func() {
		fds := []unix.PollFd{
			{Fd: int32(pidfd), Events: unix.POLLIN},
			{Fd: int32(stopFD), Events: unix.POLLIN},
		}
		exited := false
		for {
			fds[0].Revents, fds[1].Revents = 0, 0
			if _, pErr := unix.Poll(fds, -1); pErr != nil {
				if errors.Is(pErr, unix.EINTR) {
					continue
				}
				break
			}
			if fds[1].Revents != 0 {
				break
			}
			if fds[0].Revents != 0 {
				exited = true
				break
			}
		}
		mu.Lock()
		fire := exited && !finished
		finished = true
		mu.Unlock()
		_ = unix.Close(stopFD)
		_ = unix.Close(pidfd)
		if fire {
			onExit()
		}
	}()
	stop = func() {
		mu.Lock()
		defer mu.Unlock()
		if finished {
			return
		}
		finished = true
		// Still under mu: the goroutine cannot have closed stopFD yet.
		var one [8]byte
		binary.NativeEndian.PutUint64(one[:], 1)
		_, _ = unix.Write(stopFD, one[:])
	}
	return stop, nil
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
