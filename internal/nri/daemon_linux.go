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
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// ResolvePodCgroups finds the ground-truth host cgroup v2 paths for devboxPID
// under cgroupRoot (default /sys/fs/cgroup), returning (podCgroup, containerCgroup)
// as leading-slash paths relative to cgroupRoot.
func ResolvePodCgroups(devboxPID int, cgroupRoot string) (string, string, error) {
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	target := strconv.Itoa(devboxPID)
	searchRoots := []string{
		filepath.Join(cgroupRoot, "kubepods.slice"),
		filepath.Join(cgroupRoot, "kubepods"),
		cgroupRoot,
	}
	visited := map[string]struct{}{}
	for _, sr := range searchRoots {
		if _, err := os.Stat(sr); err != nil {
			continue
		}
		var found string
		_ = filepath.WalkDir(sr, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			if _, seen := visited[p]; seen {
				return nil
			}
			visited[p] = struct{}{}
			procsFile := filepath.Join(p, "cgroup.procs")
			data, readErr := os.ReadFile(procsFile)
			if readErr != nil || len(data) == 0 {
				return nil
			}
			for line := range strings.SplitSeq(string(data), "\n") {
				if strings.TrimSpace(line) == target {
					found = p
					return fs.SkipAll
				}
			}
			return nil
		})
		if found != "" {
			rel, relErr := filepath.Rel(cgroupRoot, found)
			if relErr != nil {
				return "", "", relErr
			}
			ctrCg := "/" + filepath.ToSlash(rel)
			podCg := path.Dir(ctrCg)
			if podCg == "." || podCg == "" {
				podCg = "/"
			}
			return podCg, ctrCg, nil
		}
	}
	return "", "", fmt.Errorf("could not locate PID %d under %s", devboxPID, cgroupRoot)
}

// PreparePodCgroups creates the sibling <podCgroup>/docker-daemon leaf cgroup
// and <podCgroup>/docker parent cgroup, enables subtree controllers, and mirrors
// container memory/cpu/pids limits onto <podCgroup>/docker when the Pod slice
// itself is unbounded (Burstable Pods).
func PreparePodCgroups(cgroupRoot, podCgroup, containerCgroup string) (string, error) {
	if cgroupRoot == "" {
		cgroupRoot = "/sys/fs/cgroup"
	}
	podDir := filepath.Join(cgroupRoot, strings.TrimPrefix(podCgroup, "/"))
	ctrDir := filepath.Join(cgroupRoot, strings.TrimPrefix(containerCgroup, "/"))
	daemonDir := filepath.Join(podDir, "docker-daemon")
	dockerDir := filepath.Join(podDir, "docker")

	for _, dir := range []string{daemonDir, dockerDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", fmt.Errorf("mkdir cgroup %s: %w", dir, err)
		}
	}
	enableSubtreeControllers(podDir)
	enableSubtreeControllers(dockerDir)

	// When a Burstable Pod slice has "max" on the slice level, write the main
	// DevBox container's limits onto BOTH <podCgroup> (so DevBox + dockerd + all
	// inner containers share a single 1x Pod budget rather than 2x) and
	// <podCgroup>/docker as fallback.
	for _, limitFile := range []string{"memory.max", "cpu.max", "pids.max"} {
		podVal, _ := os.ReadFile(filepath.Join(podDir, limitFile))
		trimmedPod := strings.TrimSpace(string(podVal))
		if trimmedPod == "" || trimmedPod == "max" || strings.HasPrefix(trimmedPod, "max ") {
			if ctrVal, err := os.ReadFile(filepath.Join(ctrDir, limitFile)); err == nil {
				trimmedCtr := strings.TrimSpace(string(ctrVal))
				if trimmedCtr != "" && trimmedCtr != "max" && !strings.HasPrefix(trimmedCtr, "max ") {
					_ = os.WriteFile(filepath.Join(podDir, limitFile), []byte(trimmedCtr+"\n"), 0o644)
					_ = os.WriteFile(filepath.Join(dockerDir, limitFile), []byte(trimmedCtr+"\n"), 0o644)
				}
			}
		}
	}
	// Ensure <podCgroup>/docker always enforces a finite pids.max ceiling even if
	// kubelet left pids unlimited on the container scope.
	const maxDockerSubtreePids = DefaultInnerPidsLimit * 4
	if curPids := readPositiveInt64File(filepath.Join(dockerDir, "pids.max")); curPids <= 0 || curPids > maxDockerSubtreePids {
		_ = os.WriteFile(filepath.Join(dockerDir, "pids.max"), []byte(strconv.FormatInt(maxDockerSubtreePids, 10)+"\n"), 0o644)
	}
	return daemonDir, nil
}

func enableSubtreeControllers(cgDir string) {
	raw, err := os.ReadFile(filepath.Join(cgDir, "cgroup.controllers"))
	if err != nil {
		return
	}
	available := strings.Fields(string(raw))
	wanted := []string{"cpu", "cpuset", "io", "memory", "pids"}
	var tokens []string
	for _, w := range wanted {
		if slices.Contains(available, w) {
			tokens = append(tokens, "+"+w)
		}
	}
	if len(tokens) > 0 {
		_ = os.WriteFile(filepath.Join(cgDir, "cgroup.subtree_control"), []byte(strings.Join(tokens, " ")+"\n"), 0o644)
	}
}

type daemonAddressPool struct {
	Base string `json:"base"`
	Size int    `json:"size"`
}

type daemonRuntime struct {
	Path string `json:"path"`
}

type dockerDaemonConfig struct {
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
	Runtimes                   map[string]daemonRuntime `json:"runtimes"`
	InitPath                   string                   `json:"init-path"`
	UserlandProxyPath          string                   `json:"userland-proxy-path"`
	BIP                        string                   `json:"bip"`
	DefaultAddressPools        []daemonAddressPool      `json:"default-address-pools"`
	MTU                        int                      `json:"mtu,omitempty"`
	RegistryMirrors            []string                 `json:"registry-mirrors,omitempty"`
	InsecureRegistries         []string                 `json:"insecure-registries,omitempty"`
	LogDriver                  string                   `json:"log-driver"`
	LogOpts                    map[string]string        `json:"log-opts"`
	LiveRestore                bool                     `json:"live-restore"`
	ShutdownTimeout            int                      `json:"shutdown-timeout"`
}

// SpawnPodDockerd forks the current binary in --spawn-daemon mode inside a new
// session, redirecting stdout/stderr to <privateDir>/dockerd.log.
func SpawnPodDockerd(selfBin, hostOptDir, containerdSock, policyFile, daemonSock string) (int, error) {
	logPath := filepath.Join(filepath.Dir(policyFile), "dockerd.log")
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
// root cgroup namespace, the DevBox Pod's network namespace, a private mount
// namespace branched from /proc/1/ns/mnt with Pod /etc/resolv.conf overlaid,
// moves itself into <podCgroup>/docker-daemon, writes daemon.json, and execs dockerd.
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
	if policy.DevboxPID <= 1 {
		return fmt.Errorf("invalid devbox PID %d in policy", policy.DevboxPID)
	}

	// Snapshot the Pod's /etc/resolv.conf and host Docker Hub mirrors before switching namespaces.
	resolvBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/root/etc/resolv.conf", policy.DevboxPID))
	if err != nil || len(bytes.TrimSpace(resolvBytes)) == 0 {
		resolvBytes = []byte("nameserver 8.8.8.8\n")
	}
	mirrors := discoverHostDockerMirrors("/proc/1/root/etc/containerd/certs.d/docker.io/hosts.toml")
	etcOvlDir := filepath.Join(policy.PrivateDir, "etc-ovl")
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

	daemonCgDir, err := PreparePodCgroups("/sys/fs/cgroup", policy.PodCgroup, policy.ContainerCgroup)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(daemonCgDir, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
		return fmt.Errorf("join cgroup %s: %w", daemonCgDir, err)
	}

	if err := setnsByPath("/proc/1/ns/cgroup", unix.CLONE_NEWCGROUP); err != nil {
		return fmt.Errorf("join host cgroupns: %w", err)
	}
	if err := setnsByPath(fmt.Sprintf("/proc/%d/ns/net", policy.DevboxPID), unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("join pod netns: %w", err)
	}
	_ = setnsByPath(fmt.Sprintf("/proc/%d/ns/uts", policy.DevboxPID), unix.CLONE_NEWUTS)

	mtu := detectPrimaryMTU()

	if err := setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("join host mntns: %w", err)
	}
	// Ensure both the runtime root (/run/devbox-docker) and data root
	// (/var/lib/devbox-docker) are genuine MS_SHARED mount points in host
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
	// the host while shared submounts (/run/devbox-docker, /var/lib/devbox-docker)
	// remain bidirectionally shared with host containerd and runc.
	if err := unix.Mount("", "/", "", unix.MS_SLAVE, ""); err != nil {
		return fmt.Errorf("make / slave: %w", err)
	}
	ovlOpts := fmt.Sprintf("lowerdir=/etc,upperdir=%s,workdir=%s", etcUpper, etcWork)
	if err := unix.Mount("overlay", "/etc", "overlay", 0, ovlOpts); err != nil {
		return fmt.Errorf("overlay /etc for resolv.conf: %w", err)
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
	runcWrapperPath := filepath.Join(hostOptDir, "bin", "docker-nri-runc")
	features := map[string]bool{"containerd-snapshotter": true}
	storageDriver := ""
	if policy.PersistentData {
		storageDriver = "overlay2"
		features = map[string]bool{"containerd-snapshotter": false}
	}
	cfg := dockerDaemonConfig{
		Hosts:                      []string{"unix://" + daemonSock},
		PIDFile:                    filepath.Join(policy.PrivateDir, "dockerd.pid"),
		DataRoot:                   policy.DataDir,
		ExecRoot:                   execRoot,
		StorageDriver:              storageDriver,
		Containerd:                 containerdSock,
		ContainerdNamespace:        ContainerdNamespace(policy.PodKey),
		ContainerdPluginsNamespace: ContainerdNamespace(policy.PodKey) + "-p",
		Features:                   features,
		ExecOpts:                   []string{"native.cgroupdriver=cgroupfs"},
		CgroupParent:               path.Join(policy.PodCgroup, "docker"),
		DefaultCgroupnsMode:        "private",
		DefaultRuntime:             "docker-nri-runc",
		Runtimes: map[string]daemonRuntime{
			"docker-nri-runc": {Path: runcWrapperPath},
			"devbox-runc":     {Path: runcWrapperPath},
		},
		InitPath:          filepath.Join(hostOptDir, "bin", "docker-init"),
		UserlandProxyPath: filepath.Join(hostOptDir, "bin", "docker-proxy"),
		BIP:               "198.18.0.1/24",
		DefaultAddressPools: []daemonAddressPool{
			{Base: "198.19.0.0/16", Size: 24},
		},
		MTU:                mtu,
		RegistryMirrors:    resolvedMirrors,
		InsecureRegistries: insecureRegs,
		LogDriver:          "json-file",
		LogOpts: map[string]string{
			"max-size": "50m",
			"max-file": "3",
		},
		LiveRestore:     false,
		ShutdownTimeout: 5,
	}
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
		"DEVBOX_POD_UID=" + policy.PodKey,
		"DEVBOX_POLICY_FILE=" + policyFile,
	}
	return unix.Exec(dockerdBin, []string{"dockerd", "--config-file=" + cfgPath}, env)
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
			if cand == ns || strings.HasPrefix(cand, ns+"-") || strings.HasPrefix(cand, ns+"_") {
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

// SweepOrphanContainerdNamespaces purges any `devbox-*` containerd namespaces
// whose PodKey is not in liveKeys (e.g. leftover <ns>_history or crash orphans).
func SweepOrphanContainerdNamespaces(hostOptDir, containerdSock string, liveKeys map[string]struct{}) {
	ctrBin := filepath.Join(hostOptDir, "bin", "ctr")
	if _, err := os.Stat(ctrBin); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	out, err := exec.CommandContext(ctx, ctrBin, "--address", containerdSock, "namespaces", "ls", "-q").Output()
	cancel()
	if err != nil {
		return
	}
	for ns := range strings.SplitSeq(string(out), "\n") {
		ns = strings.TrimSpace(ns)
		if !strings.HasPrefix(ns, "docker-nri-") && !strings.HasPrefix(ns, "devbox-") {
			continue
		}
		isLive := false
		for key := range liveKeys {
			base := ContainerdNamespace(key)
			if ns == base || strings.HasPrefix(ns, base+"-") || strings.HasPrefix(ns, base+"_") {
				isLive = true
				break
			}
		}
		if !isLive {
			purgeOneNamespace(ctrBin, containerdSock, ns)
		}
	}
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

// MeasurePodStorageBytes computes the combined disk usage of dataDir plus
// writable/unpacked snapshots in containerd namespace devbox-<podKey>.
func MeasurePodStorageBytes(hostOptDir, containerdSock, podKey, dataDir string) int64 {
	var total int64
	_ = filepath.WalkDir(dataDir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})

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
