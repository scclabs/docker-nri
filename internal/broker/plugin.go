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

package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/containerd/nri/pkg/api"
)

type podEntry struct {
	mu       sync.Mutex
	state    PodState
	proxy    *PodProxy
	spawning bool
	started  bool
}

// Plugin implements the containerd NRI lifecycle callbacks and manages one
// isolated dockerd + HTTP ReverseProxy per opted-in Pod.
type Plugin struct {
	HostOptDir     string
	RuntimeRoot    string
	DataRoot       string
	ContainerdSock string
	CgroupRoot     string
	SelfBin        string
	Logf           func(format string, args ...any)

	// Optional test hooks.
	PrepareGuestFn func(hostOptDir, guestDir string) error
	SpawnDaemonFn  func(selfBin, hostOptDir, containerdSock, policyFile, daemonSock string) (int, error)

	mu            sync.Mutex
	podsByKey     map[string]*podEntry
	keyBySandbox  map[string]string
	tearingDown   map[string]struct{}
}

func (p *Plugin) initMapsLocked() {
	if p.podsByKey == nil {
		p.podsByKey = map[string]*podEntry{}
	}
	if p.keyBySandbox == nil {
		p.keyBySandbox = map[string]string{}
	}
	if p.tearingDown == nil {
		p.tearingDown = map[string]struct{}{}
	}
}

func (p *Plugin) hostOptDir() string {
	if p.HostOptDir != "" {
		return p.HostOptDir
	}
	return DefaultHostOptDir
}

func (p *Plugin) runtimeRoot() string {
	if p.RuntimeRoot != "" {
		return p.RuntimeRoot
	}
	return DefaultRuntimeRoot
}

func (p *Plugin) dataRoot() string {
	if p.DataRoot != "" {
		return p.DataRoot
	}
	return DefaultDataRoot
}

func (p *Plugin) containerdSock() string {
	if p.ContainerdSock != "" {
		return p.ContainerdSock
	}
	return DefaultContainerdSock
}

func (p *Plugin) cgroupRoot() string {
	if p.CgroupRoot != "" {
		return p.CgroupRoot
	}
	return "/sys/fs/cgroup"
}

func (p *Plugin) selfBin() string {
	if p.SelfBin != "" {
		return p.SelfBin
	}
	return filepath.Join(p.hostOptDir(), "bin", "docker-broker")
}

func (p *Plugin) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// Configure subscribes to container creation/start and pod stop/remove events.
func (p *Plugin) Configure(_ context.Context, _, runtimeName, runtimeVersion string) (api.EventMask, error) {
	p.logf("Configured docker-broker NRI plugin runtime=%s version=%s", runtimeName, runtimeVersion)
	return api.ParseEventMask("CreateContainer,PostCreateContainer,StartContainer,PostStartContainer,StopPodSandbox,RemovePodSandbox")
}

// Synchronize reconciles live Pods reported by containerd on NRI connection or
// DaemonSet restart, re-attaching proxies for running DevBoxes and garbage-collecting
// any orphaned state whose Pod disappeared while docker-broker was offline.
func (p *Plugin) Synchronize(_ context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	podByID := make(map[string]*api.PodSandbox, len(pods))
	liveKeys := make(map[string]struct{}, len(pods))
	for _, pod := range pods {
		podByID[pod.GetId()] = pod
		if key, err := SanitizePodKey(pod.GetUid(), pod.GetId()); err == nil {
			liveKeys[key] = struct{}{}
		}
	}

	// Recover persisted pod states from /run/devbox-docker/*/private/state.json
	// and sweep any orphaned devbox-* containerd namespaces (including _history).
	p.recoverFromDisk(liveKeys)
	SweepOrphanContainerdNamespaces(p.hostOptDir(), p.containerdSock(), liveKeys)

	// Ensure any opted-in running container reported by NRI is started.
	for _, ctr := range containers {
		pod := podByID[ctr.GetPodSandboxId()]
		if pod == nil {
			continue
		}
		cfg, err := ParseContainerConfig(pod.GetAnnotations(), ctr.GetName())
		if err != nil || cfg == nil {
			continue
		}
		state := ctr.GetState()
		if state == api.ContainerState_CONTAINER_RUNNING || state == api.ContainerState_CONTAINER_CREATED {
			_ = p.ensureDaemonStarted(pod, ctr, cfg)
		}
	}
	return nil, nil
}

func (p *Plugin) recoverFromDisk(liveKeys map[string]struct{}) {
	entries, err := os.ReadDir(p.runtimeRoot())
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		podKey := e.Name()
		stateFile := filepath.Join(p.runtimeRoot(), podKey, "private", "state.json")
		raw, err := os.ReadFile(stateFile)
		if err != nil {
			continue
		}
		var st PodState
		if json.Unmarshal(raw, &st) != nil || st.Policy.PodKey == "" {
			continue
		}
		_, podStillInCRI := liveKeys[st.Policy.PodKey]
		if !podStillInCRI && (st.Policy.DevboxPID <= 1 || !ProcessAlive(st.Policy.DevboxPID)) {
			p.logf("Garbage-collecting orphaned Pod state pod=%s/%s key=%s",
				st.Policy.PodNamespace, st.Policy.PodName, st.Policy.PodKey)
			p.teardownByState(st)
			continue
		}
		p.mu.Lock()
		p.initMapsLocked()
		_, alreadyLoaded := p.podsByKey[st.Policy.PodKey]
		p.mu.Unlock()
		if alreadyLoaded {
			continue
		}

		proxy := p.newConfiguredProxy(st.Policy, st.GuestSock, st.DaemonSock)
		if err := proxy.ListenAndServeGuestSocket(); err != nil {
			p.logf("Failed to rebind guest socket for pod=%s: %v", st.Policy.PodKey, err)
			continue
		}
		entry := &podEntry{
			state:   st,
			proxy:   proxy,
			started: st.DockerdPID > 1 && ProcessAlive(st.DockerdPID),
		}
		p.mu.Lock()
		p.initMapsLocked()
		p.podsByKey[st.Policy.PodKey] = entry
		if st.Policy.SandboxID != "" {
			p.keyBySandbox[st.Policy.SandboxID] = st.Policy.PodKey
		}
		p.mu.Unlock()

		if entry.started {
			if st.Policy.DevboxPID > 1 && ProcessAlive(st.Policy.DevboxPID) {
				_ = StagePodShm(st.Policy.DevboxPID, st.Policy.PrivateDir)
			}
			go proxy.WaitUntilDaemonReady()
			p.logf("Recovered live Pod Docker proxy pod=%s/%s key=%s dockerdPid=%d",
				st.Policy.PodNamespace, st.Policy.PodName, st.Policy.PodKey, st.DockerdPID)
		} else if st.Policy.DevboxPID > 1 && ProcessAlive(st.Policy.DevboxPID) {
			go p.spawnForEntry(entry)
		}
	}
}

// CreateContainer prepares the per-Pod guest directory and listening docker.sock,
// mounts /run/devbox-docker into the container, and injects PATH + DOCKER_HOST.
func (p *Plugin) CreateContainer(
	_ context.Context, pod *api.PodSandbox, ctr *api.Container,
) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	if pod == nil || ctr == nil {
		return nil, nil, nil
	}
	cfg, err := ParseContainerConfig(pod.GetAnnotations(), ctr.GetName())
	if err != nil {
		return nil, nil, err
	}
	if cfg == nil {
		return nil, nil, nil
	}
	podKey, err := SanitizePodKey(pod.GetUid(), pod.GetId())
	if err != nil {
		return nil, nil, err
	}

	podDir := filepath.Join(p.runtimeRoot(), podKey)
	guestDir := filepath.Join(podDir, "guest")
	privateDir := filepath.Join(podDir, "private")
	bindsDir := filepath.Join(privateDir, "binds")
	dataDir := filepath.Join(p.dataRoot(), podKey)

	for _, dir := range []string{guestDir, privateDir, bindsDir, dataDir} {
		mode := fs.FileMode(0o700)
		if dir == podDir || dir == guestDir {
			mode = 0o755
		}
		if mkErr := os.MkdirAll(dir, mode); mkErr != nil {
			return nil, nil, fmt.Errorf("docker-broker: mkdir %s: %w", dir, mkErr)
		}
	}

	prepGuest := p.PrepareGuestFn
	if prepGuest == nil {
		prepGuest = PrepareGuestClientMounts
	}
	if err := prepGuest(p.hostOptDir(), guestDir); err != nil {
		return nil, nil, fmt.Errorf("docker-broker: prepare guest client mounts: %w", err)
	}

	guestSock := filepath.Join(guestDir, "docker.sock")
	daemonSock := filepath.Join(privateDir, "daemon.sock")

	pol := Policy{
		PodKey:            podKey,
		PodNamespace:      pod.GetNamespace(),
		PodName:           pod.GetName(),
		SandboxID:         pod.GetId(),
		ContainerID:       ctr.GetId(),
		ContainerName:     ctr.GetName(),
		MountPath:         cfg.MountPath,
		StorageLimitBytes: cfg.StorageLimitBytes,
		PrivateDir:        privateDir,
		BindsDir:          bindsDir,
		DataDir:           dataDir,
	}

	// Shut down any stale proxy from a recreated container in the same sandbox.
	p.mu.Lock()
	p.initMapsLocked()
	if prev := p.podsByKey[podKey]; prev != nil && prev.proxy != nil {
		prev.proxy.CloseListener()
	}
	p.mu.Unlock()

	proxy := p.newConfiguredProxy(pol, guestSock, daemonSock)
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		return nil, nil, fmt.Errorf("docker-broker: listen guest socket: %w", err)
	}

	st := PodState{
		Policy:     pol,
		DaemonSock: daemonSock,
		GuestSock:  guestSock,
	}
	if err := writeStateFiles(privateDir, st); err != nil {
		proxy.CloseListener()
		return nil, nil, fmt.Errorf("docker-broker: persist state: %w", err)
	}

	entry := &podEntry{state: st, proxy: proxy}
	p.mu.Lock()
	p.podsByKey[podKey] = entry
	if pod.GetId() != "" {
		p.keyBySandbox[pod.GetId()] = podKey
	}
	p.mu.Unlock()

	adjust := &api.ContainerAdjustment{}
	adjust.AddMount(&api.Mount{
		Destination: cfg.MountPath,
		Type:        "bind",
		Source:      guestDir,
		Options:     []string{"rbind", "rw", "nosuid", "nodev"},
	})

	binPath := path.Join(cfg.MountPath, "bin")
	mergedPath := prependPathEnv(ctr.GetEnv(), binPath)
	adjust.RemoveEnv("PATH")
	adjust.AddEnv("PATH", mergedPath)

	sockInsideCtr := path.Join(cfg.MountPath, "docker.sock")
	adjust.RemoveEnv("DOCKER_HOST")
	adjust.AddEnv("DOCKER_HOST", "unix://"+sockInsideCtr)

	p.logf("Prepared Docker guest mount pod=%s/%s container=%s key=%s mount=%s limitBytes=%d",
		pod.GetNamespace(), pod.GetName(), ctr.GetName(), podKey, cfg.MountPath, cfg.StorageLimitBytes)
	return adjust, nil, nil
}

// PostCreateContainer triggers asynchronous daemon startup as soon as runc create
// assigns the container init PID (before devbox-init even begins executing).
func (p *Plugin) PostCreateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	return p.maybeStartForContainer(pod, ctr)
}

// StartContainer ensures per-Pod dockerd startup is initiated before container start.
func (p *Plugin) StartContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	return p.maybeStartForContainer(pod, ctr)
}

// PostStartContainer is an idempotent fallback in case container PID became
// visible only after StartContainer.
func (p *Plugin) PostStartContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) error {
	return p.maybeStartForContainer(pod, ctr)
}

func (p *Plugin) maybeStartForContainer(pod *api.PodSandbox, ctr *api.Container) error {
	if pod == nil || ctr == nil {
		return nil
	}
	cfg, err := ParseContainerConfig(pod.GetAnnotations(), ctr.GetName())
	if err != nil || cfg == nil {
		return nil
	}
	return p.ensureDaemonStarted(pod, ctr, cfg)
}

func (p *Plugin) ensureDaemonStarted(pod *api.PodSandbox, ctr *api.Container, cfg *ContainerConfig) error {
	podKey, err := SanitizePodKey(pod.GetUid(), pod.GetId())
	if err != nil {
		return nil
	}
	pid := p.resolveContainerPID(ctr)
	if pid <= 1 {
		return nil
	}

	p.mu.Lock()
	p.initMapsLocked()
	entry := p.podsByKey[podKey]
	if entry == nil {
		// Reconstruct if CreateContainer occurred before a broker restart.
		podDir := filepath.Join(p.runtimeRoot(), podKey)
		guestDir := filepath.Join(podDir, "guest")
		privateDir := filepath.Join(podDir, "private")
		bindsDir := filepath.Join(privateDir, "binds")
		dataDir := filepath.Join(p.dataRoot(), podKey)
		for _, d := range []string{guestDir, privateDir, bindsDir, dataDir} {
			_ = os.MkdirAll(d, 0o700)
		}
		guestSock := filepath.Join(guestDir, "docker.sock")
		daemonSock := filepath.Join(privateDir, "daemon.sock")
		pol := Policy{
			PodKey:            podKey,
			PodNamespace:      pod.GetNamespace(),
			PodName:           pod.GetName(),
			SandboxID:         pod.GetId(),
			ContainerID:       ctr.GetId(),
			ContainerName:     ctr.GetName(),
			MountPath:         cfg.MountPath,
			StorageLimitBytes: cfg.StorageLimitBytes,
			PrivateDir:        privateDir,
			BindsDir:          bindsDir,
			DataDir:           dataDir,
		}
		proxy := p.newConfiguredProxy(pol, guestSock, daemonSock)
		if lErr := proxy.ListenAndServeGuestSocket(); lErr == nil {
			entry = &podEntry{
				state: PodState{Policy: pol, DaemonSock: daemonSock, GuestSock: guestSock},
				proxy: proxy,
			}
			p.podsByKey[podKey] = entry
			if pod.GetId() != "" {
				p.keyBySandbox[pod.GetId()] = podKey
			}
		}
	}
	p.mu.Unlock()
	if entry == nil {
		return nil
	}

	entry.mu.Lock()
	if entry.spawning || (entry.started && entry.state.DockerdPID > 1 && ProcessAlive(entry.state.DockerdPID)) {
		entry.mu.Unlock()
		return nil
	}
	entry.state.Policy.DevboxPID = pid
	entry.state.Policy.ContainerID = ctr.GetId()
	entry.spawning = true
	entry.mu.Unlock()

	// Spawn asynchronously so NRI callbacks always return well within <50ms.
	go p.spawnForEntry(entry)
	return nil
}

func (p *Plugin) spawnForEntry(entry *podEntry) {
	defer func() {
		entry.mu.Lock()
		entry.spawning = false
		entry.mu.Unlock()
	}()
	entry.mu.Lock()
	pol := entry.state.Policy
	daemonSock := entry.state.DaemonSock
	proxy := entry.proxy
	entry.mu.Unlock()

	podCg, ctrCg, err := ResolvePodCgroups(pol.DevboxPID, p.cgroupRoot())
	if err != nil {
		p.logf("Failed to resolve cgroups for pod=%s/%s pid=%d: %v",
			pol.PodNamespace, pol.PodName, pol.DevboxPID, err)
		entry.mu.Lock()
		entry.started = false
		entry.mu.Unlock()
		return
	}
	gpus, driverMounts := DiscoverPodGPU("/proc", "/proc/1/root", pol.DevboxPID)
	_ = StagePodShm(pol.DevboxPID, pol.PrivateDir)

	pol.PodCgroup = podCg
	pol.ContainerCgroup = ctrCg
	pol.GPUDevices = gpus
	pol.DriverMounts = driverMounts

	if proxy != nil {
		proxy.UpdatePolicy(pol)
	}

	entry.mu.Lock()
	entry.state.Policy = pol
	if err := writeStateFiles(pol.PrivateDir, entry.state); err != nil {
		entry.started = false
		entry.mu.Unlock()
		p.logf("Failed to write policy for pod=%s: %v", pol.PodKey, err)
		return
	}
	entry.mu.Unlock()

	spawnFn := p.SpawnDaemonFn
	if spawnFn == nil {
		spawnFn = SpawnPodDockerd
	}
	policyFile := filepath.Join(pol.PrivateDir, "policy.json")
	dockerdPID, err := spawnFn(p.selfBin(), p.hostOptDir(), p.containerdSock(), policyFile, daemonSock)
	if err != nil {
		p.logf("Failed to spawn per-Pod dockerd pod=%s/%s: %v", pol.PodNamespace, pol.PodName, err)
		entry.mu.Lock()
		entry.started = false
		entry.mu.Unlock()
		return
	}

	entry.mu.Lock()
	entry.state.DockerdPID = dockerdPID
	entry.started = true
	_ = writeStateFiles(pol.PrivateDir, entry.state)
	entry.mu.Unlock()

	p.logf("Spawned per-Pod dockerd pod=%s/%s key=%s devboxPid=%d dockerdPid=%d podCgroup=%s gpus=%d",
		pol.PodNamespace, pol.PodName, pol.PodKey, pol.DevboxPID, dockerdPID, pol.PodCgroup, countPrimaryGPUs(gpus))

	if proxy != nil {
		proxy.WaitUntilDaemonReady()
	}
}

// StopPodSandbox stops per-Pod dockerd and cleans up all resources when a Pod stops.
func (p *Plugin) StopPodSandbox(_ context.Context, pod *api.PodSandbox) error {
	p.teardownPodAsync(pod)
	return nil
}

// RemovePodSandbox ensures any remaining Pod Docker state is cleaned up.
func (p *Plugin) RemovePodSandbox(_ context.Context, pod *api.PodSandbox) error {
	p.teardownPodAsync(pod)
	return nil
}

// CloseListenersGracefully stops HTTP listeners on DaemonSet shutdown WITHOUT
// killing running per-Pod dockerd processes or unlinking sockets.
func (p *Plugin) CloseListenersGracefully() {
	p.mu.Lock()
	entries := make([]*podEntry, 0, len(p.podsByKey))
	for _, e := range p.podsByKey {
		entries = append(entries, e)
	}
	p.mu.Unlock()
	for _, e := range entries {
		if e.proxy != nil {
			e.proxy.CloseListener()
		}
	}
}

func (p *Plugin) teardownPodAsync(pod *api.PodSandbox) {
	if pod == nil {
		return
	}
	var podKey string
	p.mu.Lock()
	p.initMapsLocked()
	if k, ok := p.keyBySandbox[pod.GetId()]; ok {
		podKey = k
		delete(p.keyBySandbox, pod.GetId())
	}
	if podKey == "" {
		if k, err := SanitizePodKey(pod.GetUid(), pod.GetId()); err == nil {
			podKey = k
		}
	}
	if podKey == "" {
		p.mu.Unlock()
		return
	}
	if _, busy := p.tearingDown[podKey]; busy {
		p.mu.Unlock()
		return
	}
	entry := p.podsByKey[podKey]
	delete(p.podsByKey, podKey)
	if entry == nil {
		// Check disk in case Pod was created before restart.
		stateFile := filepath.Join(p.runtimeRoot(), podKey, "private", "state.json")
		raw, err := os.ReadFile(stateFile)
		if err != nil {
			p.mu.Unlock()
			return
		}
		var st PodState
		if json.Unmarshal(raw, &st) != nil {
			p.mu.Unlock()
			return
		}
		entry = &podEntry{state: st}
	}
	p.tearingDown[podKey] = struct{}{}
	p.mu.Unlock()

	if entry.proxy != nil {
		entry.proxy.CloseListener()
	}

	// Run full teardown asynchronously so NRI StopPodSandbox/RemovePodSandbox
	// never exceeds containerd's 2s plugin_request_timeout while dockerd drains.
	go func() {
		defer func() {
			p.mu.Lock()
			delete(p.tearingDown, podKey)
			p.mu.Unlock()
		}()
		entry.mu.Lock()
		st := entry.state
		entry.mu.Unlock()
		p.teardownByState(st)
	}()
}

func (p *Plugin) teardownByState(st PodState) {
	podKey := st.Policy.PodKey
	if podKey == "" {
		return
	}
	dockerdPID := st.DockerdPID
	if pidBytes, err := os.ReadFile(filepath.Join(st.Policy.PrivateDir, "dockerd.pid")); err == nil {
		if parsed, pErr := strconv.Atoi(strings.TrimSpace(string(pidBytes))); pErr == nil && parsed > 1 {
			dockerdPID = parsed
		}
	}
	TerminateProcess(dockerdPID, 12*time.Second)
	CleanupPodCgroups(p.cgroupRoot(), st.Policy.PodCgroup)
	PurgeContainerdNamespace(p.hostOptDir(), p.containerdSock(), ContainerdNamespace(podKey))

	podRuntimeDir := filepath.Join(p.runtimeRoot(), podKey)
	UnmountSubtree(podRuntimeDir)
	_ = os.RemoveAll(podRuntimeDir)
	if st.Policy.DataDir != "" {
		UnmountSubtree(st.Policy.DataDir)
		_ = os.RemoveAll(st.Policy.DataDir)
	}
	p.logf("Cleaned up Pod Docker sandbox pod=%s/%s key=%s", st.Policy.PodNamespace, st.Policy.PodName, podKey)
}

func (p *Plugin) newConfiguredProxy(pol Policy, guestSock, daemonSock string) *PodProxy {
	proxy := NewPodProxy(pol, guestSock, daemonSock)
	proxy.Logf = p.Logf
	proxy.MeasureFn = func(cur Policy) int64 {
		return MeasurePodStorageBytes(p.hostOptDir(), p.containerdSock(), cur.PodKey, cur.DataDir)
	}
	return proxy
}

func (p *Plugin) resolveContainerPID(ctr *api.Container) int {
	if pid := int(ctr.GetPid()); pid > 1 {
		return pid
	}
	cid := strings.TrimSpace(ctr.GetId())
	if cid == "" {
		return 0
	}
	// Search /sys/fs/cgroup for *<cid>*/cgroup.procs.
	var found int
	_ = filepath.WalkDir(p.cgroupRoot(), func(pathStr string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if !strings.Contains(d.Name(), cid) {
			return nil
		}
		data, rErr := os.ReadFile(filepath.Join(pathStr, "cgroup.procs"))
		if rErr != nil {
			return nil
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			if parsed, pErr := strconv.Atoi(strings.TrimSpace(line)); pErr == nil && parsed > 1 {
				found = parsed
				return fs.SkipAll
			}
		}
		return nil
	})
	if found > 1 {
		return found
	}

	ctrBin := filepath.Join(p.hostOptDir(), "bin", "ctr")
	if _, err := os.Stat(ctrBin); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(ctx, ctrBin, "--address", p.containerdSock(), "-n", "k8s.io", "tasks", "ls").Output()
		if err == nil {
			for line := range strings.SplitSeq(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[0] == cid {
					if parsed, pErr := strconv.Atoi(fields[1]); pErr == nil && parsed > 1 {
						return parsed
					}
				}
			}
		}
	}
	return 0
}

func prependPathEnv(rawEnv []string, binDir string) string {
	const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	orig := ""
	for _, kv := range rawEnv {
		if after, ok := strings.CutPrefix(kv, "PATH="); ok {
			orig = after
			break
		}
	}
	if orig == "" {
		return binDir + ":" + defaultPath
	}
	for seg := range strings.SplitSeq(orig, ":") {
		if seg == binDir {
			return orig
		}
	}
	return binDir + ":" + orig
}

func writeStateFiles(privateDir string, st PodState) error {
	polBytes, err := json.MarshalIndent(st.Policy, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(privateDir, "policy.json"), polBytes, 0o600); err != nil {
		return err
	}
	stBytes, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(privateDir, "state.json"), stBytes, 0o600)
}

func writeFileAtomic(dst string, data []byte, perm fs.FileMode) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
