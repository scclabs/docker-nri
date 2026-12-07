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
	ProcRoot       string
	HostRoot       string
	HostMountInfo  string
	LXCFSRoot      string
	SelfBin        string
	Logf           func(format string, args ...any)

	// Optional test hooks.
	PrepareGuestFn  func(hostOptDir, guestDir string) error
	BindDataDiskFn  func(kubeletHostSource, dataDir string) error
	SpawnDaemonFn   func(selfBin, hostOptDir, containerdSock, policyFile, daemonSock string) (int, error)
	TeardownWaitMax time.Duration

	mu           sync.Mutex
	podsByKey    map[string]*podEntry
	keyBySandbox map[string]string
	tearingDown  map[string]chan struct{}

	lxcfsCacheMu    sync.Mutex
	lxcfsCachedAt   time.Time
	lxcfsCachedKey  string
	lxcfsCachedProc string
	lxcfsCachedFile []string
}

func (p *Plugin) initMapsLocked() {
	if p.podsByKey == nil {
		p.podsByKey = map[string]*podEntry{}
	}
	if p.keyBySandbox == nil {
		p.keyBySandbox = map[string]string{}
	}
	if p.tearingDown == nil {
		p.tearingDown = map[string]chan struct{}{}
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

func (p *Plugin) procRoot() string {
	if p.ProcRoot != "" {
		return p.ProcRoot
	}
	return "/proc"
}

func (p *Plugin) hostRoot() string {
	if p.HostRoot != "" {
		return p.HostRoot
	}
	return "/proc/1/root"
}

func (p *Plugin) activeLXCFSProc() (string, []string) {
	root := strings.TrimSpace(p.LXCFSRoot)
	if root == "" || root == "-" || strings.EqualFold(root, "disabled") {
		return "", nil
	}
	mountInfo := p.HostMountInfo
	hostRoot := p.HostRoot
	if root == DefaultLXCFSRoot && mountInfo == "" && hostRoot == "" {
		mountInfo = "/proc/1/mountinfo"
		hostRoot = "/proc/1/root"
	}
	cacheKey := root + "|" + mountInfo + "|" + hostRoot
	p.lxcfsCacheMu.Lock()
	if p.lxcfsCachedKey == cacheKey && time.Since(p.lxcfsCachedAt) < 5*time.Second {
		procDir, files := p.lxcfsCachedProc, p.lxcfsCachedFile
		p.lxcfsCacheMu.Unlock()
		return procDir, files
	}
	p.lxcfsCacheMu.Unlock()

	procDir := ResolveActiveLXCFSProcDir(root, mountInfo, hostRoot)
	var files []string
	if procDir != "" {
		files = AvailableLXCFSProcFiles(procDir, p.lxcfsHostRoot())
	}
	p.lxcfsCacheMu.Lock()
	p.lxcfsCachedKey = cacheKey
	p.lxcfsCachedProc = procDir
	p.lxcfsCachedFile = files
	p.lxcfsCachedAt = time.Now()
	p.lxcfsCacheMu.Unlock()
	return procDir, files
}

func (p *Plugin) activeLXCFSProcDir() string {
	dir, _ := p.activeLXCFSProc()
	return dir
}

func (p *Plugin) lxcfsHostRoot() string {
	if p.HostRoot != "" {
		return p.HostRoot
	}
	if strings.TrimSpace(p.LXCFSRoot) == DefaultLXCFSRoot {
		return "/proc/1/root"
	}
	return ""
}

func (p *Plugin) selfBin() string {
	if p.SelfBin != "" {
		return p.SelfBin
	}
	return filepath.Join(p.hostOptDir(), "bin", "docker-nri")
}

func (p *Plugin) teardownWaitMax() time.Duration {
	if p.TeardownWaitMax > 0 {
		return p.TeardownWaitMax
	}
	return 1500 * time.Millisecond
}

func (p *Plugin) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

func resolvePodKey(pod *api.PodSandbox, cfg *ContainerConfig) (string, error) {
	if cfg != nil && cfg.DataMountPath != "" {
		return DeterministicPodKey(pod.GetNamespace(), pod.GetName())
	}
	return SanitizePodKey(pod.GetUid(), pod.GetId())
}

// Configure subscribes to container creation/start/stop and pod stop/remove events.
func (p *Plugin) Configure(_ context.Context, _, runtimeName, runtimeVersion string) (api.EventMask, error) {
	p.logf("Configured docker-nri plugin runtime=%s version=%s", runtimeName, runtimeVersion)
	return api.ParseEventMask("CreateContainer,PostCreateContainer,StartContainer,PostStartContainer,StopContainer,StopPodSandbox,RemovePodSandbox")
}

// Synchronize reconciles live Pods reported by containerd on NRI connection or
// DaemonSet restart, re-attaching proxies for running Pods and garbage-collecting
// any orphaned state whose Pod disappeared while docker-nri was offline.
func (p *Plugin) Synchronize(_ context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	podByID := make(map[string]*api.PodSandbox, len(pods))
	liveKeys := make(map[string]struct{}, len(pods)*2)
	for _, pod := range pods {
		podByID[pod.GetId()] = pod
		if key, err := SanitizePodKey(pod.GetUid(), pod.GetId()); err == nil {
			liveKeys[key] = struct{}{}
		}
		if dKey, err := DeterministicPodKey(pod.GetNamespace(), pod.GetName()); err == nil {
			liveKeys[dKey] = struct{}{}
		}
	}

	// Recover persisted pod states from /run/docker-nri/*/private/state.json
	// and sweep any orphaned docker-nri-* containerd namespaces.
	p.recoverFromDisk(liveKeys)
	SweepOrphanContainerdNamespaces(p.hostOptDir(), p.containerdSock(), liveKeys)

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

		if st.Policy.GuestDir == "" && st.GuestSock != "" {
			st.Policy.GuestDir = filepath.Dir(st.GuestSock)
		}
		if st.Policy.DevboxPID > 1 && ProcessAlive(st.Policy.DevboxPID) {
			if st.Policy.PodCgroup != "" {
				_, _ = PreparePodCgroups(p.cgroupRoot(), st.Policy.PodCgroup, st.Policy.ContainerCgroup)
				memB, cpuQ, cpuPer, pidsM := ReadEffectivePodLimits(p.cgroupRoot(), st.Policy.PodCgroup, st.Policy.ContainerCgroup)
				st.Policy.MemoryLimitBytes = memB
				st.Policy.CPUQuota = cpuQ
				st.Policy.CPUPeriod = cpuPer
				st.Policy.PidsLimit = pidsM
			}
			EnforceGuestReadOnlyInContainerNS(st.Policy.DevboxPID, st.Policy.MountPath)
			_ = writeStateFiles(st.Policy.PrivateDir, st)
		}

		proxy := p.newConfiguredProxy(st.Policy, st.GuestSock, st.DaemonSock)
		if err := proxy.ListenAndServeGuestSocket(); err != nil {
			p.logf("Failed to rebind guest socket for pod=%s: %v", st.Policy.PodKey, err)
			continue
		}
		proxy.RefreshQuotaSync()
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
				if st.Policy.PersistentData {
					proxy.RestagePersistedBinds(st.Policy)
				}
			}
			go proxy.WaitUntilDaemonReady()
			p.logf("Recovered live Pod Docker proxy pod=%s/%s key=%s dockerdPid=%d persistent=%t",
				st.Policy.PodNamespace, st.Policy.PodName, st.Policy.PodKey, st.DockerdPID, st.Policy.PersistentData)
		} else if st.Policy.DevboxPID > 1 && ProcessAlive(st.Policy.DevboxPID) {
			entry.mu.Lock()
			entry.spawning = true
			entry.mu.Unlock()
			go p.spawnForEntry(entry)
		}
	}
}

// CreateContainer prepares the per-Pod guest directory and listening docker.sock,
// optionally adopts and strips a persistent data-mount PVC, mounts the guest dir
// into the container, and injects PATH + DOCKER_HOST.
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
	podKey, err := resolvePodKey(pod, cfg)
	if err != nil {
		return nil, nil, err
	}

	// Wait if an earlier teardown for the same deterministic podKey is finishing.
	p.mu.Lock()
	p.initMapsLocked()
	prevWait := p.tearingDown[podKey]
	p.mu.Unlock()
	if prevWait != nil {
		waitBounded(prevWait, p.teardownWaitMax())
	}

	podDir := filepath.Join(p.runtimeRoot(), podKey)
	guestDir := filepath.Join(podDir, "guest")
	privateDir := filepath.Join(podDir, "private")
	bindsDir := filepath.Join(privateDir, "binds")
	dataDir := filepath.Join(p.dataRoot(), podKey)

	if err := ensurePodDirs(guestDir, privateDir, bindsDir, dataDir); err != nil {
		return nil, nil, err
	}

	persistentData := false
	if cfg.DataMountPath != "" {
		var kubeletSrc string
		for _, m := range ctr.GetMounts() {
			if path.Clean(m.GetDestination()) == cfg.DataMountPath {
				kubeletSrc = strings.TrimSpace(m.GetSource())
				break
			}
		}
		if kubeletSrc == "" {
			return nil, nil, fmt.Errorf("docker-nri: container %s specifies data-mount %q, but no volume is mounted there", ctr.GetName(), cfg.DataMountPath)
		}
		bindDisk := p.BindDataDiskFn
		if bindDisk == nil {
			bindDisk = BindMountDataDisk
		}
		if err := bindDisk(kubeletSrc, dataDir); err != nil {
			return nil, nil, fmt.Errorf("docker-nri: adopt persistent data-mount %s: %w", cfg.DataMountPath, err)
		}
		persistentData = true
	}

	prepGuest := p.PrepareGuestFn
	if prepGuest == nil {
		prepGuest = PrepareGuestClientMounts
	}
	if err := prepGuest(p.hostOptDir(), guestDir); err != nil {
		return nil, nil, fmt.Errorf("docker-nri: prepare guest client mounts: %w", err)
	}

	var earlyPodCgroup string
	if sbPID := int(pod.GetPid()); sbPID > 1 {
		if pcg, _, cgErr := ResolvePodCgroupsWithProc(sbPID, p.procRoot(), p.cgroupRoot()); cgErr == nil {
			earlyPodCgroup = pcg
		}
	}
	var hostPodCgroupDir string
	if earlyPodCgroup != "" && earlyPodCgroup != "/" {
		cand := filepath.Join(p.cgroupRoot(), strings.TrimPrefix(earlyPodCgroup, "/"))
		if fi, sErr := os.Stat(cand); sErr == nil && fi.IsDir() {
			hostPodCgroupDir = cand
			_ = os.MkdirAll(filepath.Join(guestDir, "cgroup"), 0o555)
		}
	}
	var statfsDir string
	if persistentData {
		statfsDir = filepath.Join(dataDir, ".statfs")
		if mkErr := os.MkdirAll(statfsDir, 0o555); mkErr != nil {
			return nil, nil, fmt.Errorf("docker-nri: mkdir %s: %w", statfsDir, mkErr)
		}
		_ = os.Chmod(statfsDir, 0o555)
		_ = os.MkdirAll(filepath.Join(guestDir, "storage"), 0o555)
	}

	lxcfsProcDir, lxcfsFiles := p.activeLXCFSProc()
	guestSock := filepath.Join(guestDir, "docker.sock")
	daemonSock := filepath.Join(privateDir, "daemon.sock")

	pol := Policy{
		PodKey:            podKey,
		PodNamespace:      pod.GetNamespace(),
		PodName:           pod.GetName(),
		SandboxID:         pod.GetId(),
		ContainerID:       ctr.GetId(),
		ContainerName:     ctr.GetName(),
		PodCgroup:         earlyPodCgroup,
		MountPath:         cfg.MountPath,
		DataMountPath:     cfg.DataMountPath,
		PersistentData:    persistentData,
		IsolatePID:        cfg.IsolatePID,
		StorageLimitBytes: cfg.StorageLimitBytes,
		GuestDir:          guestDir,
		PrivateDir:        privateDir,
		BindsDir:          bindsDir,
		DataDir:           dataDir,
		LXCFSProcDir:      lxcfsProcDir,
	}

	// Shut down any stale proxy from a recreated container or previous sandbox with the same podKey.
	var prevProxy *PodProxy
	p.mu.Lock()
	p.initMapsLocked()
	if prev := p.podsByKey[podKey]; prev != nil {
		prevProxy = prev.proxy
		if prevSB := prev.state.Policy.SandboxID; prevSB != "" && prevSB != pod.GetId() {
			delete(p.keyBySandbox, prevSB)
		}
	}
	p.mu.Unlock()
	if prevProxy != nil {
		prevProxy.CloseListener()
	}

	proxy := p.newConfiguredProxy(pol, guestSock, daemonSock)
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		return nil, nil, fmt.Errorf("docker-nri: listen guest socket: %w", err)
	}
	proxy.RefreshQuotaSync()

	st := PodState{
		Policy:     pol,
		DaemonSock: daemonSock,
		GuestSock:  guestSock,
	}
	if err := writeStateFiles(privateDir, st); err != nil {
		proxy.CloseListener()
		return nil, nil, fmt.Errorf("docker-nri: persist state: %w", err)
	}

	entry := &podEntry{state: st, proxy: proxy}
	p.mu.Lock()
	p.podsByKey[podKey] = entry
	if pod.GetId() != "" {
		p.keyBySandbox[pod.GetId()] = podKey
	}
	p.mu.Unlock()

	adjust := &api.ContainerAdjustment{}
	if persistentData {
		adjust.RemoveMount(cfg.DataMountPath)
	}
	adjust.AddMount(&api.Mount{
		Destination: cfg.MountPath,
		Type:        "bind",
		Source:      guestDir,
		Options:     []string{"bind", "rw", "nosuid", "nodev", "noexec"},
	})
	adjust.AddMount(&api.Mount{
		Destination: path.Join(cfg.MountPath, "bin"),
		Type:        "bind",
		Source:      filepath.Join(p.hostOptDir(), "client", "bin"),
		Options:     []string{"bind", "ro", "nosuid", "nodev"},
	})
	adjust.AddMount(&api.Mount{
		Destination: path.Join(cfg.MountPath, "cli-plugins"),
		Type:        "bind",
		Source:      filepath.Join(p.hostOptDir(), "client", "cli-plugins"),
		Options:     []string{"bind", "ro", "nosuid", "nodev"},
	})
	if hostPodCgroupDir != "" {
		adjust.AddMount(&api.Mount{
			Destination: path.Join(cfg.MountPath, "cgroup"),
			Type:        "bind",
			Source:      hostPodCgroupDir,
			Options:     []string{"bind", "ro", "nosuid", "nodev", "noexec"},
		})
	}
	if statfsDir != "" {
		adjust.AddMount(&api.Mount{
			Destination: path.Join(cfg.MountPath, "storage"),
			Type:        "bind",
			Source:      statfsDir,
			Options:     []string{"bind", "ro", "nosuid", "nodev", "noexec"},
		})
	}
	if lxcfsProcDir != "" && len(lxcfsFiles) > 0 {
		existingMounts := make(map[string]bool, len(ctr.GetMounts()))
		for _, m := range ctr.GetMounts() {
			existingMounts[path.Clean(m.GetDestination())] = true
		}
		for _, name := range lxcfsFiles {
			dst := "/proc/" + name
			if existingMounts[dst] {
				continue
			}
			adjust.AddMount(&api.Mount{
				Destination: dst,
				Type:        "bind",
				Source:      path.Join(lxcfsProcDir, name),
				Options:     []string{"bind", "ro", "nosuid", "nodev", "noexec"},
			})
		}
	}

	binPath := path.Join(cfg.MountPath, "bin")
	mergedPath := prependPathEnv(ctr.GetEnv(), binPath)
	adjust.RemoveEnv("PATH")
	adjust.AddEnv("PATH", mergedPath)

	sockInsideCtr := path.Join(cfg.MountPath, "docker.sock")
	adjust.RemoveEnv("DOCKER_HOST")
	adjust.AddEnv("DOCKER_HOST", "unix://"+sockInsideCtr)

	p.logf("Prepared Docker guest mount pod=%s/%s container=%s key=%s mount=%s persistent=%t limitBytes=%d",
		pod.GetNamespace(), pod.GetName(), ctr.GetName(), podKey, cfg.MountPath, persistentData, cfg.StorageLimitBytes)
	return adjust, nil, nil
}

// PostCreateContainer triggers asynchronous daemon startup as soon as runc create
// assigns the container init PID.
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

// StopContainer begins graceful dockerd shutdown and PVC unmount as soon as the
// workload container exits (inside terminationGracePeriodSeconds, well before
// kubelet invokes CSI NodeUnpublishVolume), waiting up to 1.5s synchronously.
func (p *Plugin) StopContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) ([]*api.ContainerUpdate, error) {
	if pod == nil || ctr == nil {
		return nil, nil
	}
	cfg, err := ParseContainerConfig(pod.GetAnnotations(), ctr.GetName())
	if err != nil || cfg == nil {
		return nil, nil
	}
	p.teardownPodBounded(pod, cfg)
	return nil, nil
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
	podKey, err := resolvePodKey(pod, cfg)
	if err != nil {
		return nil
	}
	pid := p.resolveContainerPID(pod, ctr)
	if pid <= 1 {
		return nil
	}

	p.mu.Lock()
	p.initMapsLocked()
	entry := p.podsByKey[podKey]
	if entry == nil {
		podDir := filepath.Join(p.runtimeRoot(), podKey)
		guestDir := filepath.Join(podDir, "guest")
		privateDir := filepath.Join(podDir, "private")
		bindsDir := filepath.Join(privateDir, "binds")
		dataDir := filepath.Join(p.dataRoot(), podKey)
		_ = ensurePodDirs(guestDir, privateDir, bindsDir, dataDir)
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
			DataMountPath:     cfg.DataMountPath,
			PersistentData:    cfg.DataMountPath != "",
			IsolatePID:        cfg.IsolatePID,
			StorageLimitBytes: cfg.StorageLimitBytes,
			GuestDir:          guestDir,
			PrivateDir:        privateDir,
			BindsDir:          bindsDir,
			DataDir:           dataDir,
			LXCFSProcDir:      p.activeLXCFSProcDir(),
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

	podCg, ctrCg, err := ResolvePodCgroupsWithProc(pol.DevboxPID, p.procRoot(), p.cgroupRoot())
	if err != nil {
		p.logf("Failed to resolve cgroups for pod=%s/%s pid=%d: %v",
			pol.PodNamespace, pol.PodName, pol.DevboxPID, err)
		entry.mu.Lock()
		entry.started = false
		entry.mu.Unlock()
		return
	}
	gpus, driverMounts := DiscoverPodGPU(p.procRoot(), p.hostRoot(), pol.DevboxPID)
	_ = StagePodShm(pol.DevboxPID, pol.PrivateDir)

	pol.PodCgroup = podCg
	pol.ContainerCgroup = ctrCg
	memB, cpuQ, cpuPer, pidsM := ReadEffectivePodLimits(p.cgroupRoot(), podCg, ctrCg)
	pol.MemoryLimitBytes = memB
	pol.CPUQuota = cpuQ
	pol.CPUPeriod = cpuPer
	pol.PidsLimit = pidsM
	pol.GPUDevices = gpus
	pol.DriverMounts = driverMounts
	if pol.LXCFSProcDir == "" {
		pol.LXCFSProcDir = p.activeLXCFSProcDir()
	}

	if proxy != nil {
		proxy.UpdatePolicy(pol)
		proxy.RefreshQuotaSync()
		if pol.PersistentData {
			proxy.RestagePersistedBinds(pol)
		}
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

	p.logf("Spawned per-Pod dockerd pod=%s/%s key=%s devboxPid=%d dockerdPid=%d podCgroup=%s gpus=%d persistent=%t",
		pol.PodNamespace, pol.PodName, pol.PodKey, pol.DevboxPID, dockerdPID, pol.PodCgroup, countPrimaryGPUs(gpus), pol.PersistentData)

	if proxy != nil {
		proxy.WaitUntilDaemonReady()
	}
}

// StopPodSandbox stops per-Pod dockerd and cleans up resources when a Pod stops.
func (p *Plugin) StopPodSandbox(_ context.Context, pod *api.PodSandbox) error {
	p.teardownPodBounded(pod, nil)
	return nil
}

// RemovePodSandbox ensures any remaining Pod Docker state is cleaned up before CSI unmount.
func (p *Plugin) RemovePodSandbox(_ context.Context, pod *api.PodSandbox) error {
	p.teardownPodBounded(pod, nil)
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

func (p *Plugin) teardownPodBounded(pod *api.PodSandbox, cfg *ContainerConfig) {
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
		if cfg != nil && cfg.DataMountPath != "" {
			podKey, _ = DeterministicPodKey(pod.GetNamespace(), pod.GetName())
		} else {
			// Check whether deterministic key or UID key exists in memory/disk.
			if dKey, err := DeterministicPodKey(pod.GetNamespace(), pod.GetName()); err == nil {
				if _, ok := p.podsByKey[dKey]; ok {
					podKey = dKey
				} else if _, ok := p.tearingDown[dKey]; ok {
					podKey = dKey
				} else if _, sErr := os.Stat(filepath.Join(p.runtimeRoot(), dKey, "private", "state.json")); sErr == nil {
					podKey = dKey
				}
			}
			if podKey == "" {
				podKey, _ = SanitizePodKey(pod.GetUid(), pod.GetId())
			}
		}
	}
	if podKey == "" {
		p.mu.Unlock()
		return
	}
	if waitCh, busy := p.tearingDown[podKey]; busy {
		p.mu.Unlock()
		waitBounded(waitCh, p.teardownWaitMax())
		return
	}

	entry := p.podsByKey[podKey]
	if entry == nil {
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
	// Never allow a delayed Stop/Remove event for a superseded SandboxID to
	// tear down a newer live sandbox sharing the same deterministic podKey.
	if podID := pod.GetId(); podID != "" {
		entry.mu.Lock()
		ownerSB := entry.state.Policy.SandboxID
		entry.mu.Unlock()
		if ownerSB != "" && ownerSB != podID {
			p.mu.Unlock()
			return
		}
	}
	delete(p.podsByKey, podKey)
	doneCh := make(chan struct{})
	p.tearingDown[podKey] = doneCh
	p.mu.Unlock()

	if entry.proxy != nil {
		entry.proxy.CloseListener()
	}

	go func() {
		defer func() {
			p.mu.Lock()
			delete(p.tearingDown, podKey)
			p.mu.Unlock()
			close(doneCh)
		}()
		entry.mu.Lock()
		st := entry.state
		entry.mu.Unlock()
		p.teardownByState(st)
	}()

	waitBounded(doneCh, p.teardownWaitMax())
}

func waitBounded(ch <-chan struct{}, d time.Duration) {
	select {
	case <-ch:
		return
	default:
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	}
}

func (p *Plugin) teardownByState(st PodState) {
	podKey := st.Policy.PodKey
	if podKey == "" || !validPodKeyRe.MatchString(podKey) {
		return
	}
	if st.Policy.SandboxID != "" {
		p.mu.Lock()
		if p.keyBySandbox != nil && p.keyBySandbox[st.Policy.SandboxID] == podKey {
			delete(p.keyBySandbox, st.Policy.SandboxID)
		}
		p.mu.Unlock()
	}
	dockerdPID := st.DockerdPID
	if pidBytes, err := os.ReadFile(filepath.Join(st.Policy.PrivateDir, "dockerd.pid")); err == nil {
		if parsed, pErr := strconv.Atoi(strings.TrimSpace(string(pidBytes))); pErr == nil && parsed > 1 {
			dockerdPID = parsed
		}
	}
	TerminateProcess(dockerdPID, 8*time.Second)
	CleanupPodCgroups(p.cgroupRoot(), st.Policy.PodCgroup)
	PurgeContainerdNamespace(p.hostOptDir(), p.containerdSock(), ContainerdNamespace(podKey))

	podRuntimeDir := filepath.Join(p.runtimeRoot(), podKey)
	UnmountSubtree(podRuntimeDir)
	_ = os.RemoveAll(podRuntimeDir)
	if st.Policy.DataDir != "" {
		UnmountSubtree(st.Policy.DataDir)
		if st.Policy.PersistentData {
			// NEVER os.RemoveAll a persistent PVC mountpoint — rmdir only removes
			// the empty host mountpoint directory after UnmountSubtree detaches it.
			_ = os.Remove(st.Policy.DataDir)
		} else {
			_ = os.RemoveAll(st.Policy.DataDir)
		}
	}
	p.logf("Cleaned up Pod Docker sandbox pod=%s/%s key=%s persistent=%t",
		st.Policy.PodNamespace, st.Policy.PodName, podKey, st.Policy.PersistentData)
}

func (p *Plugin) newConfiguredProxy(pol Policy, guestSock, daemonSock string) *PodProxy {
	proxy := NewPodProxy(pol, guestSock, daemonSock)
	proxy.Logf = p.Logf
	proxy.MeasureFn = func(cur Policy) int64 {
		return MeasurePodStorageBytes(p.hostOptDir(), p.containerdSock(), cur.PodKey, cur.DataDir)
	}
	return proxy
}

func ensurePodDirs(guestDir, privateDir, bindsDir, dataDir string) error {
	if err := os.MkdirAll(guestDir, 0o755); err != nil {
		return fmt.Errorf("docker-nri: mkdir %s: %w", guestDir, err)
	}
	for _, dir := range [3]string{privateDir, bindsDir, dataDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("docker-nri: mkdir %s: %w", dir, err)
		}
	}
	return nil
}

func (p *Plugin) resolveContainerPID(pod *api.PodSandbox, ctr *api.Container) int {
	if pid := int(ctr.GetPid()); pid > 1 {
		return pid
	}
	cid := strings.TrimSpace(ctr.GetId())
	if cid == "" {
		return 0
	}
	walkRoot := p.cgroupRoot()
	if pod != nil && int(pod.GetPid()) > 1 {
		if podCg, _, err := ResolvePodCgroupsWithProc(int(pod.GetPid()), p.procRoot(), p.cgroupRoot()); err == nil && podCg != "" && podCg != "/" {
			cand := filepath.Join(p.cgroupRoot(), strings.TrimPrefix(podCg, "/"))
			if fi, sErr := os.Stat(cand); sErr == nil && fi.IsDir() {
				walkRoot = cand
			}
		}
	}
	var found int
	_ = filepath.WalkDir(walkRoot, func(pathStr string, d fs.DirEntry, err error) error {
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
	polBytes, err := json.Marshal(st.Policy)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(privateDir, "policy.json"), polBytes, 0o600); err != nil {
		return err
	}
	stBytes, err := json.Marshal(st)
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
