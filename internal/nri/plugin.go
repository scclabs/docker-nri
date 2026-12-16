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
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containerd/nri/pkg/api"
)

var defaultPluginRuntimeConfig = DefaultRuntimeConfig()

type containerAttachment struct {
	state          ContainerAttachmentState
	proxy          *PodProxy
	idleTimeout    time.Duration
	idleTimeoutSet bool
}

type podEntry struct {
	mu           sync.Mutex
	state        PodState
	attachments  map[string]*containerAttachment
	spawning     bool
	stopping     bool
	started      bool
	idleStopped  bool
	tornDown     bool
	restartTimes []time.Time
	lastError    string

	// createSlots is the Pod-wide maxContainersPerPod reservation counter (B5).
	createSlots atomic.Int32
	// quotaState is the Pod-wide storage usage cache shared across attachments.
	quotaState SharedQuotaState
	// stopWatch cancels the pidfd exit watcher of the current dockerd.
	stopWatch func()
}

func (entry *podEntry) updateAllProxyPoliciesLocked(basePol Policy) {
	for _, att := range entry.attachments {
		if att != nil && att.proxy != nil {
			att.proxy.UpdatePolicy(attachmentPolicy(basePol, att.state))
		}
	}
}

func (entry *podEntry) guestDirsSnapshot() []string {
	entry.mu.Lock()
	defer entry.mu.Unlock()
	dirs := make([]string, 0, len(entry.attachments)+1)
	if entry.state.Policy.GuestDir != "" {
		dirs = append(dirs, entry.state.Policy.GuestDir)
	}
	for _, att := range entry.attachments {
		if att != nil && att.state.GuestDir != "" {
			dirs = append(dirs, att.state.GuestDir)
		}
	}
	return dirs
}

// Plugin implements the containerd NRI lifecycle callbacks and manages one
// isolated dockerd + per-container HTTP ReverseProxies per opted-in Pod.
type Plugin struct {
	HostOptDir          string
	RuntimeRoot         string
	DataRoot            string
	ContainerdSock      string
	CgroupRoot          string
	ProcRoot            string
	HostRoot            string
	HostMountInfo       string
	LXCFSRoot           string
	SelfBin             string
	Logf                func(format string, args ...any)
	Config              *RuntimeConfig
	Metrics             *Metrics
	Audit               *AuditLogger
	Logger              *slog.Logger
	MaintenanceInterval time.Duration

	// Optional test hooks.
	PrepareGuestFn         func(hostOptDir, guestDir string) error
	BindDataDiskFn         func(kubeletHostSource, dataDir string) error
	SpawnDaemonFn          func(selfBin, hostOptDir, containerdSock, policyFile, daemonSock string) (int, error)
	HasRunningContainersFn func(daemonSock string) (bool, error)
	ProcessAliveFn         func(pid int) bool
	TerminateFn            func(pid int, timeout time.Duration)
	StageBindFn            StageBindFunc
	UnmountBindFn          func(stagePath string) error
	ProxyReadyTimeout      time.Duration
	TeardownWaitMax        time.Duration

	mu           sync.Mutex
	podsByKey    map[string]*podEntry
	keyBySandbox map[string]string
	tearingDown  map[string]chan struct{}
	creating     map[string]chan struct{}
	// activeEntries is the sparse index of Pods with a running, starting, or
	// stopping dockerd; maintenance never iterates dormant (idle) sandboxes.
	activeEntries map[*podEntry]struct{}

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
	if p.creating == nil {
		p.creating = map[string]chan struct{}{}
	}
	if p.activeEntries == nil {
		p.activeEntries = map[*podEntry]struct{}{}
	}
}

func (p *Plugin) runtimeConfig() *RuntimeConfig {
	if p != nil && p.Config != nil {
		return p.Config
	}
	return defaultPluginRuntimeConfig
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

func (p *Plugin) createTeardownWaitMax() time.Duration {
	if p.TeardownWaitMax > 0 {
		return p.TeardownWaitMax
	}
	return 5 * time.Second
}

func (p *Plugin) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
		return
	}
	if p.Logger != nil {
		p.Logger.Info(fmt.Sprintf(format, args...))
	}
}

func (p *Plugin) isProcessAlive(pid int) bool {
	if p != nil && p.ProcessAliveFn != nil {
		return p.ProcessAliveFn(pid)
	}
	return ProcessAlive(pid)
}

func (p *Plugin) terminateProcess(pid int, timeout time.Duration) {
	if p != nil && p.TerminateFn != nil {
		p.TerminateFn(pid, timeout)
		return
	}
	TerminateProcess(pid, timeout)
}

func (p *Plugin) hasRunningContainersWithProxy(daemonSock string, px *PodProxy) (bool, error) {
	if p != nil && p.HasRunningContainersFn != nil {
		return p.HasRunningContainersFn(daemonSock)
	}
	if px != nil {
		return px.HasRunningContainers(context.Background())
	}
	return defaultHasRunningContainers(daemonSock)
}

func defaultHasRunningContainers(daemonSock string) (bool, error) {
	if strings.TrimSpace(daemonSock) == "" {
		return false, errors.New("empty daemon socket")
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", daemonSock)
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	resp, err := client.Get("http://docker/containers/json?limit=1")
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("docker /containers/json status %d", resp.StatusCode)
	}
	var list []json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&list); err != nil {
		return false, err
	}
	return len(list) > 0, nil
}

func resolvePodKey(pod *api.PodSandbox, cfg *ContainerConfig) (string, error) {
	if cfg != nil && cfg.DataMountPath != "" {
		return DeterministicPodKey(pod.GetNamespace(), pod.GetName())
	}
	return SanitizePodKey(pod.GetUid(), pod.GetId())
}

func (p *Plugin) resolvePodKeyForCreate(pod *api.PodSandbox, cfg *ContainerConfig) (string, error) {
	if podID := pod.GetId(); podID != "" {
		p.mu.Lock()
		p.initMapsLocked()
		existingKey := p.keyBySandbox[podID]
		p.mu.Unlock()
		if existingKey != "" {
			return existingKey, nil
		}
	}
	return resolvePodKey(pod, cfg)
}

func (p *Plugin) lookupPodKeyLocked(pod *api.PodSandbox, cfg *ContainerConfig) string {
	if pod == nil {
		return ""
	}
	if podID := pod.GetId(); podID != "" {
		if k, ok := p.keyBySandbox[podID]; ok {
			return k
		}
	}
	if cfg != nil && cfg.DataMountPath != "" {
		podKey, _ := DeterministicPodKey(pod.GetNamespace(), pod.GetName())
		return podKey
	}
	if dKey, err := DeterministicPodKey(pod.GetNamespace(), pod.GetName()); err == nil {
		if _, ok := p.podsByKey[dKey]; ok {
			return dKey
		}
		if _, ok := p.tearingDown[dKey]; ok {
			return dKey
		}
		if _, sErr := os.Stat(filepath.Join(p.runtimeRoot(), dKey, "private", "state.json")); sErr == nil {
			return dKey
		}
	}
	podKey, _ := SanitizePodKey(pod.GetUid(), pod.GetId())
	return podKey
}

func (p *Plugin) parseContainerConfigForAdmission(pod *api.PodSandbox, ctr *api.Container, recordMetrics bool) (*ContainerConfig, error) {
	if pod == nil || ctr == nil {
		return nil, nil
	}
	anns := pod.GetAnnotations()
	ctrName := ctr.GetName()
	if len(anns) == 0 || ctrName == "" {
		return nil, nil
	}
	if rawMount, ok := anns[AnnotationMountPrefix+ctrName]; !ok || strings.TrimSpace(rawMount) == "" {
		return nil, nil
	}

	rc := p.runtimeConfig()
	if !rc.IsNamespaceAllowed(pod.GetNamespace()) {
		if recordMetrics {
			p.Metrics.IncPolicyDenial("namespace_denied")
			p.Audit.Log("pod_admission", "deny", "namespace_denied",
				"namespace", pod.GetNamespace(), "pod", pod.GetName(), "container", ctrName)
		}
		return nil, fmt.Errorf("docker-nri: namespace %q is not allowed by policy", pod.GetNamespace())
	}

	opts := ParseConfigOptions{
		DefaultStorageLimitBytes: rc.EffectiveDefaultStorageLimit(),
		MaxStorageLimitBytes:     rc.EffectiveMaxStorageLimit(),
		DefaultLazyStart:         rc.Lifecycle.DefaultLazyStart,
		DefaultIdleTimeout:       rc.EffectiveDefaultIdleTimeout(),
	}
	cfg, err := ParseContainerConfigWithOptions(anns, ctrName, opts)
	if err != nil {
		if recordMetrics {
			reason := "invalid_annotation"
			if strings.Contains(err.Error(), "exceeds maximum allowed limit") {
				reason = "storage_limit"
			}
			p.Metrics.IncPolicyDenial(reason)
			p.Audit.Log("pod_admission", "deny", reason,
				"namespace", pod.GetNamespace(), "pod", pod.GetName(), "container", ctrName, "error", err.Error())
		}
		return nil, err
	}
	if cfg == nil {
		return nil, nil
	}
	// C3: socket-uid and socket-gid fall back independently to the container's
	// non-root CRI user so a non-root workload can always reach its socket.
	if u := ctr.GetUser(); u != nil {
		if cfg.SocketUID == nil && u.GetUid() > 0 {
			uid := int(u.GetUid())
			cfg.SocketUID = &uid
		}
		if cfg.SocketGID == nil && u.GetGid() > 0 {
			gid := int(u.GetGid())
			cfg.SocketGID = &gid
		}
	}
	return cfg, nil
}

// Configure subscribes to container create/start/update/stop and pod stop/remove events.
func (p *Plugin) Configure(_ context.Context, _, runtimeName, runtimeVersion string) (api.EventMask, error) {
	p.logf("Configured docker-nri plugin runtime=%s version=%s", runtimeName, runtimeVersion)
	return api.ParseEventMask("CreateContainer,PostCreateContainer,StartContainer,PostStartContainer,UpdateContainer,PostUpdateContainer,StopContainer,StopPodSandbox,RemovePodSandbox")
}

// Synchronize reconciles live Pods reported by containerd on NRI connection or
// DaemonSet restart, re-attaching proxies for running Pods and garbage-collecting
// any orphaned state whose Pod disappeared while docker-nri was offline.
func (p *Plugin) Synchronize(_ context.Context, pods []*api.PodSandbox, containers []*api.Container) (_ []*api.ContainerUpdate, retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("Synchronize", time.Since(start), retErr)
	}()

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
	if cleanedNS := SweepOrphanContainerdNamespacesCount(p.containerdSock(), liveKeys); cleanedNS > 0 {
		for range cleanedNS {
			p.Metrics.IncOrphanCleanup()
		}
	}

	for _, ctr := range containers {
		pod := podByID[ctr.GetPodSandboxId()]
		if pod == nil {
			continue
		}
		cfg, err := p.parseContainerConfigForAdmission(pod, ctr, false)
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
	rc := p.runtimeConfig()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		podKey := e.Name()
		st, ok := readPodState(filepath.Join(p.runtimeRoot(), podKey, "private"))
		if !ok {
			continue
		}

		_, podStillInCRI := liveKeys[st.Policy.PodKey]
		anyAlive := p.workloadAlive(st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks)
		if !anyAlive {
			for _, att := range st.Attachments {
				if p.workloadAlive(att.PID, att.StartTicks) {
					anyAlive = true
					break
				}
			}
		}
		if !podStillInCRI && !anyAlive {
			p.logf("Garbage-collecting orphaned Pod state pod=%s/%s key=%s",
				st.Policy.PodNamespace, st.Policy.PodName, st.Policy.PodKey)
			p.teardownByState(st)
			p.Metrics.IncOrphanCleanup()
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
		if len(st.Attachments) == 0 {
			ctrName := st.Policy.ContainerName
			if ctrName == "" {
				ctrName = "default"
			}
			guestDir := st.Policy.GuestDir
			if guestDir == "" && st.GuestSock != "" {
				guestDir = filepath.Dir(st.GuestSock)
			}
			guestSock := st.GuestSock
			if guestSock == "" && guestDir != "" {
				guestSock = filepath.Join(guestDir, "docker.sock")
			}
			st.Attachments = map[string]ContainerAttachmentState{
				ctrName: {
					ContainerID:       st.Policy.ContainerID,
					ContainerName:     ctrName,
					MountPath:         st.Policy.MountPath,
					DataMountPath:     st.Policy.DataMountPath,
					StorageLimitBytes: st.Policy.StorageLimitBytes,
					IsolatePID:        st.Policy.IsolatePID,
					PID:               st.Policy.WorkloadPID,
					SocketUID:         cloneIntPtr(st.Policy.SocketUID),
					SocketGID:         cloneIntPtr(st.Policy.SocketGID),
					SocketMode:        st.Policy.SocketMode,
					GuestDir:          guestDir,
					GuestSock:         guestSock,
					StartTicks:        st.Policy.WorkloadStartTicks,
				},
			}
		}

		if !p.workloadAlive(st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks) && anyAlive {
			p.promoteRemainingAttachmentOnState(&st)
		}

		if p.workloadAlive(st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks) {
			if st.Policy.PodCgroup != "" {
				_, _ = PreparePodCgroupsWithLimit(p.cgroupRoot(), st.Policy.PodCgroup, st.Policy.ContainerCgroup, rc.Policy.DefaultInnerPidsLimit)
				memB, cpuQ, cpuPer, pidsM := ReadEffectivePodLimits(p.cgroupRoot(), st.Policy.PodCgroup, st.Policy.ContainerCgroup)
				st.Policy.MemoryLimitBytes = memB
				st.Policy.CPUQuota = cpuQ
				st.Policy.CPUPeriod = cpuPer
				st.Policy.PidsLimit = pidsM
			}
			if resViewMounts, singleOOM := DiscoverPodResView(p.procRoot(), p.hostRoot(), p.cgroupRoot(), st.Policy.ContainerCgroup, st.Policy.WorkloadPID); len(resViewMounts) > 0 || singleOOM {
				st.Policy.ResViewMounts = resViewMounts
				st.Policy.SingleProcessOOM = singleOOM
			}
			for _, att := range st.Attachments {
				pid, ticks := att.PID, att.StartTicks
				if pid <= 1 {
					pid, ticks = st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks
				}
				mp := att.MountPath
				if mp == "" {
					mp = st.Policy.MountPath
				}
				EnforceGuestReadOnlyInContainerNS(pid, ticks, mp)
			}
			_ = writeStateFiles(st.Policy.PrivateDir, st)
		}

		entry := &podEntry{
			state:       st,
			attachments: make(map[string]*containerAttachment, len(st.Attachments)),
			started:     p.dockerdAlive(&st),
		}
		if !entry.started && st.Policy.LazyStart {
			entry.idleStopped = true
		}

		primaryGuestDir := filepath.Join(p.runtimeRoot(), podKey, "guest")
		attNames := make([]string, 0, len(st.Attachments))
		for name := range st.Attachments {
			attNames = append(attNames, name)
		}
		slices.Sort(attNames)

		for _, name := range attNames {
			att := st.Attachments[name]
			if att.ContainerName == "" {
				att.ContainerName = name
			}
			if att.GuestDir == "" && att.GuestSock != "" {
				att.GuestDir = filepath.Dir(att.GuestSock)
			}
			if att.GuestDir == "" {
				att.GuestDir = primaryGuestDir
			}
			guestSock := att.GuestSock
			if guestSock == "" {
				guestSock = filepath.Join(att.GuestDir, "docker.sock")
			}
			att.GuestSock = guestSock
			if !att.IdleTimeoutSet && att.IdleTimeoutSeconds == 0 && st.Policy.IdleTimeoutSeconds > 0 {
				// v0.3 state: only the pod-level effective timeout was persisted.
				att.IdleTimeoutSeconds = st.Policy.IdleTimeoutSeconds
				att.IdleTimeoutSet = true
			}
			st.Attachments[name] = att
		}
		syncPodForbiddenPrefixes(&st, rc)
		entry.state = st
		for _, name := range attNames {
			att := st.Attachments[name]
			proxy := p.newAttachmentProxy(entry, st.Policy, att, st.DaemonSock)
			if lErr := proxy.ListenAndServeGuestSocket(); lErr != nil {
				p.logf("Failed to rebind guest socket for pod=%s container=%s: %v", st.Policy.PodKey, name, lErr)
				continue
			}
			entry.mu.Lock()
			entry.attachments[name] = &containerAttachment{
				state:          att,
				proxy:          proxy,
				idleTimeout:    time.Duration(att.IdleTimeoutSeconds) * time.Second,
				idleTimeoutSet: att.IdleTimeoutSet,
			}
			entry.mu.Unlock()
		}

		entry.mu.Lock()
		attCount := len(entry.attachments)
		var firstRecoveredProxy *PodProxy
		for _, att := range entry.attachments {
			if att != nil && att.proxy != nil {
				firstRecoveredProxy = att.proxy
				break
			}
		}
		entry.mu.Unlock()
		if attCount == 0 {
			continue
		}
		if firstRecoveredProxy != nil {
			firstRecoveredProxy.RefreshQuotaAsync()
		}

		p.mu.Lock()
		p.initMapsLocked()
		p.podsByKey[st.Policy.PodKey] = entry
		if st.Policy.SandboxID != "" {
			p.keyBySandbox[st.Policy.SandboxID] = st.Policy.PodKey
		}
		p.mu.Unlock()

		p.writePodStatusFiles(entry)
		if !entry.started {
			p.writeStoppedPodActivityFiles(entry, time.Now())
		}

		if entry.started {
			p.setActive(entry, true)
			p.watchDockerd(entry, st.DockerdPID, st.DockerdStartTicks)
			if !p.workloadAlive(st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks) && anyAlive {
			p.promoteRemainingAttachmentOnState(&st)
		}

		if p.workloadAlive(st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks) {
				_ = StagePodShm(st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks, st.Policy.PrivateDir)
			}
			proxies := make([]*PodProxy, 0, len(entry.attachments))
			for _, att := range entry.attachments {
				if st.Policy.PersistentData {
					att.proxy.RestagePersistedBinds(att.proxy.PolicySnapshot())
				}
				proxies = append(proxies, att.proxy)
			}
			go p.waitReadyForEntry(entry, proxies, time.Time{})
			p.logf("Recovered live Pod Docker proxy pod=%s/%s key=%s dockerdPid=%d attachments=%d persistent=%t",
				st.Policy.PodNamespace, st.Policy.PodName, st.Policy.PodKey, st.DockerdPID, len(entry.attachments), st.Policy.PersistentData)
		} else if !st.Policy.LazyStart && p.workloadAlive(st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks) {
			entry.mu.Lock()
			entry.spawning = true
			entry.mu.Unlock()
			go p.spawnForEntryWithTrigger(entry, "nri")
		}
	}
}

// CreateContainer prepares the per-container guest directory and listening docker.sock,
// optionally adopts and strips a persistent data-mount PVC, mounts the guest dir
// into the container, and injects PATH + DOCKER_HOST + DOCKER_NRI_CLI_PLUGINS_DIR.
func (p *Plugin) CreateContainer(
	_ context.Context, pod *api.PodSandbox, ctr *api.Container,
) (_ *api.ContainerAdjustment, _ []*api.ContainerUpdate, retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("CreateContainer", time.Since(start), retErr)
	}()

	if pod == nil || ctr == nil {
		return nil, nil, nil
	}
	cfg, err := p.parseContainerConfigForAdmission(pod, ctr, true)
	if err != nil {
		return nil, nil, err
	}
	if cfg == nil {
		return nil, nil, nil
	}
	podKey, err := p.resolvePodKeyForCreate(pod, cfg)
	if err != nil {
		return nil, nil, err
	}

	// Serialize CreateContainer per podKey and wait for any in-flight teardown
	// so concurrent multi-container creation never races on existingEntry == nil.
	var createDoneCh chan struct{}
	for {
		p.mu.Lock()
		p.initMapsLocked()
		if prevWait := p.tearingDown[podKey]; prevWait != nil {
			p.mu.Unlock()
			waitBounded(prevWait, p.createTeardownWaitMax())
			continue
		}
		if prevCreate := p.creating[podKey]; prevCreate != nil {
			p.mu.Unlock()
			<-prevCreate
			continue
		}
		createDoneCh = make(chan struct{})
		p.creating[podKey] = createDoneCh
		p.mu.Unlock()
		break
	}
	defer func() {
		p.mu.Lock()
		if p.creating != nil && p.creating[podKey] == createDoneCh {
			delete(p.creating, podKey)
		}
		p.mu.Unlock()
		close(createDoneCh)
	}()

	podDir := filepath.Join(p.runtimeRoot(), podKey)
	privateDir := filepath.Join(podDir, "private")
	bindsDir := filepath.Join(privateDir, "binds")
	dataDir := filepath.Join(p.dataRoot(), podKey)

	// Inspect existing entry to determine whether this is a same-Pod multi-container
	// attachment or a superseding PodSandbox.
	var staleProxies []*PodProxy
	var staleStopWatch func()
	var staleDockerdPID int
	var replacedOldAttProxy *PodProxy
	var existingEntry *podEntry

	p.mu.Lock()
	p.initMapsLocked()
	if prev := p.podsByKey[podKey]; prev != nil {
		prev.mu.Lock()
		prevSB := prev.state.Policy.SandboxID
		sameSandbox := pod.GetId() == "" || prevSB == "" || prevSB == pod.GetId()
		if !sameSandbox {
			prev.tornDown = true
			staleStopWatch = prev.stopWatch
			prev.stopWatch = nil
			if prev.started && prev.state.DockerdPID > 1 && p.dockerdAlive(&prev.state) {
				staleDockerdPID = prev.state.DockerdPID
			}
			for _, att := range prev.attachments {
				if att.proxy != nil {
					staleProxies = append(staleProxies, att.proxy)
				}
			}
			prev.mu.Unlock()
			delete(p.activeEntries, prev)
			if prevSB != "" {
				delete(p.keyBySandbox, prevSB)
			}
			delete(p.podsByKey, podKey)
		} else {
			prev.mu.Unlock()
			existingEntry = prev
		}
	}
	p.mu.Unlock()

	if staleStopWatch != nil {
		staleStopWatch()
	}
	for _, sp := range staleProxies {
		sp.CloseListener()
	}
	if staleDockerdPID > 1 {
		p.terminateProcess(staleDockerdPID, 5*time.Second)
	}

	guestDir := filepath.Join(podDir, "guest")
	isPrimary := true
	var bindsSubdir string
	isNewSiblingGuestDir := false
	if existingEntry != nil {
		existingEntry.mu.Lock()
		if prevAtt, exists := existingEntry.attachments[ctr.GetName()]; exists {
			if prevAtt.state.GuestDir != "" {
				guestDir = prevAtt.state.GuestDir
			}
			bindsSubdir = prevAtt.state.BindsSubdir
			replacedOldAttProxy = prevAtt.proxy
		} else if len(existingEntry.attachments) > 0 {
			guestDir = uniqueSubGuestDir(podDir, ctr.GetName(), existingEntry.attachments)
			isNewSiblingGuestDir = true
		}
		if bindsSubdir == "" && replacedOldAttProxy == nil {
			bindsSubdir = uniqueBindsSubdir(ctr.GetName(), existingEntry.attachments)
		}
		isPrimary = existingEntry.state.Policy.ContainerName == "" || existingEntry.state.Policy.ContainerName == ctr.GetName()
		existingEntry.mu.Unlock()
	} else {
		bindsSubdir = uniqueBindsSubdir(ctr.GetName(), nil)
	}
	if replacedOldAttProxy != nil {
		replacedOldAttProxy.CloseListener()
	}

	var (
		succeeded      bool
		createdPodDirs bool
		boundDataDisk  bool
		persistentData bool
	)
	if existingEntry != nil {
		existingEntry.mu.Lock()
		persistentData = existingEntry.state.Policy.PersistentData
		existingEntry.mu.Unlock()
	}
	defer func() {
		if succeeded {
			return
		}
		if boundDataDisk {
			UnmountSubtree(dataDir)
			_ = os.Remove(dataDir)
		}
		if existingEntry == nil && createdPodDirs {
			UnmountSubtree(podDir)
			_ = os.RemoveAll(podDir)
			if !persistentData {
				UnmountSubtree(dataDir)
				_ = os.RemoveAll(dataDir)
			}
		} else if isNewSiblingGuestDir && guestDir != "" {
			UnmountSubtree(guestDir)
			_ = os.RemoveAll(guestDir)
		}
	}()

	if err := ensurePodDirs(guestDir, privateDir, bindsDir, dataDir); err != nil {
		return nil, nil, err
	}
	createdPodDirs = true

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
		if !persistentData {
			bindDisk := p.BindDataDiskFn
			if bindDisk == nil {
				bindDisk = BindMountDataDisk
			}
			if err := bindDisk(kubeletSrc, dataDir); err != nil {
				return nil, nil, fmt.Errorf("docker-nri: adopt persistent data-mount %s: %w", cfg.DataMountPath, err)
			}
			boundDataDisk = true
			persistentData = true
		}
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

	ctrPID := 0
	if pid := int(ctr.GetPid()); pid > 1 {
		ctrPID = pid
	}
	ctrTicks, ctrUID, ctrGID := p.processIdentity(ctrPID, ctr)

	attState := ContainerAttachmentState{
		ContainerID:        ctr.GetId(),
		ContainerName:      ctr.GetName(),
		MountPath:          cfg.MountPath,
		DataMountPath:      cfg.DataMountPath,
		StorageLimitBytes:  cfg.StorageLimitBytes,
		IsolatePID:         cfg.IsolatePID,
		PID:                ctrPID,
		SocketUID:          cloneIntPtr(cfg.SocketUID),
		SocketGID:          cloneIntPtr(cfg.SocketGID),
		SocketMode:         cfg.SocketMode,
		GuestDir:           guestDir,
		GuestSock:          guestSock,
		AttachedAt:         time.Now().UTC().Format(time.RFC3339),
		StartTicks:         ctrTicks,
		UID:                ctrUID,
		GID:                ctrGID,
		BindsSubdir:        bindsSubdir,
		IdleTimeoutSeconds: int64(cfg.IdleTimeout.Seconds()),
		IdleTimeoutSet:     cfg.IdleTimeoutSet,
	}

	var entry *podEntry
	var basePol Policy
	var (
		savedExistingState PodState
		hasSavedState      bool
	)
	if existingEntry == nil {
		basePol = p.buildPolicy(pod, ctr, cfg, podKey, guestDir, privateDir, bindsDir, dataDir, persistentData, earlyPodCgroup, lxcfsProcDir)
		if ctrPID > 1 {
			basePol.WorkloadPID = ctrPID
			basePol.WorkloadStartTicks = ctrTicks
			basePol.ContainerUID, basePol.ContainerGID = ctrUID, ctrGID
		}
		entry = &podEntry{
			state: PodState{
				NeverSpawned: true,
				Policy:       basePol,
				DaemonSock:   daemonSock,
				GuestSock:    guestSock,
				Attachments:  map[string]ContainerAttachmentState{ctr.GetName(): attState},
			},
			attachments: map[string]*containerAttachment{},
			idleStopped: cfg.LazyStart,
		}
	} else {
		entry = existingEntry
		entry.mu.Lock()
		savedExistingState = entry.state
		if entry.state.Attachments != nil {
			savedExistingState.Attachments = make(map[string]ContainerAttachmentState, len(entry.state.Attachments))
			for k, v := range entry.state.Attachments {
				savedExistingState.Attachments[k] = v
			}
		}
		savedExistingState.Policy.ForbiddenBindPrefixes = slices.Clone(entry.state.Policy.ForbiddenBindPrefixes)
		hasSavedState = true
		if entry.state.Attachments == nil {
			entry.state.Attachments = map[string]ContainerAttachmentState{}
		}
		if persistentData && !entry.state.Policy.PersistentData {
			rc := p.runtimeConfig()
			entry.state.Policy.PersistentData = true
			entry.state.Policy.DataMountPath = cfg.DataMountPath
			entry.state.Policy.BuildKitGCKeepBytes = rc.EffectiveBuildKitGCKeepBytes(entry.state.Policy.StorageLimitBytes, true)
		}
		if entry.state.Policy.PodCgroup == "" && earlyPodCgroup != "" {
			entry.state.Policy.PodCgroup = earlyPodCgroup
		}
		if entry.state.Policy.LXCFSProcDir == "" && lxcfsProcDir != "" {
			entry.state.Policy.LXCFSProcDir = lxcfsProcDir
		}
		if entry.state.Policy.WorkloadPID <= 1 && ctrPID > 1 {
			entry.state.Policy.WorkloadPID = ctrPID
			entry.state.Policy.WorkloadStartTicks = ctrTicks
			entry.state.Policy.ContainerUID, entry.state.Policy.ContainerGID = ctrUID, ctrGID
		}
		if isPrimary {
			entry.state.GuestSock = guestSock
			entry.state.Policy.GuestDir = guestDir
			entry.state.Policy.MountPath = cfg.MountPath
			entry.state.Policy.ContainerID = ctr.GetId()
			entry.state.Policy.ContainerName = ctr.GetName()
			entry.state.Policy.SocketUID = cloneIntPtr(cfg.SocketUID)
			entry.state.Policy.SocketGID = cloneIntPtr(cfg.SocketGID)
			entry.state.Policy.SocketMode = cfg.SocketMode
		}
		entry.state.Attachments[ctr.GetName()] = attState
		entry.mu.Unlock()
	}

	rollbackExistingState := func() {
		if !hasSavedState || existingEntry == nil {
			return
		}
		existingEntry.mu.Lock()
		existingEntry.state = savedExistingState
		restoredPol := existingEntry.state.Policy
		restoreUpdates := make([]proxyPolicyUpdate, 0, len(existingEntry.attachments))
		for name, a := range existingEntry.attachments {
			if name != ctr.GetName() && a.proxy != nil {
				restoreUpdates = append(restoreUpdates, proxyPolicyUpdate{a.proxy, attachmentPolicy(restoredPol, a.state)})
			}
		}
		existingEntry.mu.Unlock()
		applyProxyPolicyUpdates(restoreUpdates)
	}

	entry.mu.Lock()
	syncPodForbiddenPrefixes(&entry.state, p.runtimeConfig())
	basePol = entry.state.Policy
	siblingUpdates := make([]proxyPolicyUpdate, 0, len(entry.attachments))
	for name, a := range entry.attachments {
		if name != ctr.GetName() && a.proxy != nil {
			siblingUpdates = append(siblingUpdates, proxyPolicyUpdate{a.proxy, attachmentPolicy(basePol, a.state)})
		}
	}
	entry.mu.Unlock()
	applyProxyPolicyUpdates(siblingUpdates)

	proxy := p.newAttachmentProxy(entry, basePol, attState, daemonSock)
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		rollbackExistingState()
		return nil, nil, fmt.Errorf("docker-nri: listen guest socket: %w", err)
	}

	entry.mu.Lock()
	entry.attachments[ctr.GetName()] = &containerAttachment{
		state:          attState,
		proxy:          proxy,
		idleTimeout:    cfg.IdleTimeout,
		idleTimeoutSet: cfg.IdleTimeoutSet,
	}
	podIdle := effectivePodIdleTimeoutLocked(entry)
	entry.state.Policy.IdleTimeoutSeconds = int64(podIdle.Seconds())
	if !cfg.LazyStart && entry.idleStopped && !entry.started {
		entry.idleStopped = false
	}
	if err := writeStateFiles(privateDir, entry.state); err != nil {
		delete(entry.attachments, ctr.GetName())
		delete(entry.state.Attachments, ctr.GetName())
		entry.mu.Unlock()
		rollbackExistingState()
		proxy.CloseListener()
		return nil, nil, fmt.Errorf("docker-nri: persist state: %w", err)
	}
	startedAlive := entry.started && p.dockerdAlive(&entry.state)
	entry.mu.Unlock()
	succeeded = true
	proxy.RefreshQuotaAsync()

	if existingEntry == nil {
		p.mu.Lock()
		p.initMapsLocked()
		p.podsByKey[podKey] = entry
		if pod.GetId() != "" {
			p.keyBySandbox[pod.GetId()] = podKey
		}
		p.mu.Unlock()
	} else if pod.GetId() != "" {
		p.mu.Lock()
		p.initMapsLocked()
		p.keyBySandbox[pod.GetId()] = podKey
		p.mu.Unlock()
	}

	p.writePodStatusFiles(entry)
	if startedAlive {
		go p.waitReadyForEntry(entry, []*PodProxy{proxy}, time.Time{})
	}

	adjust := &api.ContainerAdjustment{}
	if cfg.DataMountPath != "" {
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
	if lxcfsProcDir != "" && len(lxcfsFiles) > 0 && !HasResViewOCIHook(ctr.GetHooks()) {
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

	pluginsDir := path.Join(cfg.MountPath, "cli-plugins")
	adjust.RemoveEnv("DOCKER_NRI_CLI_PLUGINS_DIR")
	adjust.AddEnv("DOCKER_NRI_CLI_PLUGINS_DIR", pluginsDir)

	p.Audit.Log("pod_admission", "allow", "",
		"namespace", pod.GetNamespace(), "pod", pod.GetName(), "container", ctr.GetName(),
		"pod_key", podKey, "lazy_start", cfg.LazyStart, "persistent", persistentData)

	p.logf("Prepared Docker guest mount pod=%s/%s container=%s key=%s mount=%s persistent=%t limitBytes=%d lazy=%t",
		pod.GetNamespace(), pod.GetName(), ctr.GetName(), podKey, cfg.MountPath, persistentData, cfg.StorageLimitBytes, cfg.LazyStart)
	return adjust, nil, nil
}

func (p *Plugin) buildPolicy(
	pod *api.PodSandbox,
	ctr *api.Container,
	cfg *ContainerConfig,
	podKey, guestDir, privateDir, bindsDir, dataDir string,
	persistentData bool,
	earlyPodCgroup, lxcfsProcDir string,
) Policy {
	rc := p.runtimeConfig()
	allowHostNet := rc.EffectiveAllowHostNetwork()
	allowHostPID := rc.EffectiveAllowHostPID()
	proxyEnv := SanitizeProxyEnv(rc.Daemon.HTTPProxy, rc.Daemon.HTTPSProxy, rc.Daemon.NoProxy, ctr.GetEnv(), rc.EffectiveInheritPodProxy())
	return Policy{
		PodKey:                   podKey,
		PodNamespace:             pod.GetNamespace(),
		PodName:                  pod.GetName(),
		SandboxID:                pod.GetId(),
		ContainerID:              ctr.GetId(),
		ContainerName:            ctr.GetName(),
		PodCgroup:                earlyPodCgroup,
		MountPath:                cfg.MountPath,
		DataMountPath:            cfg.DataMountPath,
		PersistentData:           persistentData,
		IsolatePID:               cfg.IsolatePID,
		StorageLimitBytes:        cfg.StorageLimitBytes,
		GuestDir:                 guestDir,
		PrivateDir:               privateDir,
		BindsDir:                 bindsDir,
		DataDir:                  dataDir,
		LXCFSProcDir:             lxcfsProcDir,
		LazyStart:                cfg.LazyStart,
		IdleTimeoutSeconds:       int64(cfg.IdleTimeout.Seconds()),
		SocketUID:                cloneIntPtr(cfg.SocketUID),
		SocketGID:                cloneIntPtr(cfg.SocketGID),
		SocketMode:               cfg.SocketMode,
		AllowedRegistries:        rc.Policy.AllowedRegistries,
		BlockedRegistries:        rc.Policy.BlockedRegistries,
		MaxContainersPerPod:      rc.Policy.MaxContainersPerPod,
		AllowHostNetwork:         &allowHostNet,
		AllowHostPID:             &allowHostPID,
		DefaultInnerPidsLimit:    rc.Policy.DefaultInnerPidsLimit,
		DefaultMaxNofile:         rc.Policy.DefaultMaxNofile,
		ExtraAllowedCapabilities: rc.Policy.ExtraAllowedCapabilities,
		BuildKitGCKeepBytes:      rc.EffectiveBuildKitGCKeepBytes(cfg.StorageLimitBytes, persistentData),
		BuildKitGCDisabled:       !rc.EffectiveBuildKitGCEnabled(),
		Daemon:                   &rc.Daemon,
		ProxyEnv:                 proxyEnv,
	}
}

func attachmentPolicy(podPol Policy, att ContainerAttachmentState) Policy {
	pol := podPol
	if att.GuestDir != "" {
		pol.GuestDir = att.GuestDir
	}
	if att.MountPath != "" {
		pol.MountPath = att.MountPath
	}
	if att.DataMountPath != "" {
		pol.DataMountPath = att.DataMountPath
	}
	pol.IsolatePID = att.IsolatePID
	if att.BindsSubdir != "" && podPol.BindsDir != "" {
		pol.BindsDir = filepath.Join(podPol.BindsDir, att.BindsSubdir)
	}
	// Never borrow a sibling container's PID: an attachment whose process has
	// not started yet stages nothing until StartContainer records its own PID.
	if att.PID > 1 || podPol.ContainerName != att.ContainerName {
		if att.PID != podPol.WorkloadPID {
			// The boundary snapshot belongs to the pod's primary process.
			pol.OuterCapBnd, pol.OuterCapPrm, pol.MinInnerOomScoreAdj, pol.OuterRlimits = nil, nil, nil, nil
			pol.ContainerGroups = nil
		}
		pol.WorkloadPID = att.PID
		pol.WorkloadStartTicks = att.StartTicks
		pol.ContainerUID, pol.ContainerGID = att.UID, att.GID
	}
	pol.SocketUID = cloneIntPtr(att.SocketUID)
	pol.SocketGID = cloneIntPtr(att.SocketGID)
	pol.SocketMode = att.SocketMode
	return pol
}

func effectivePodIdleTimeoutLocked(entry *podEntry) time.Duration {
	var maxDur time.Duration
	for _, att := range entry.attachments {
		if att.idleTimeoutSet && att.idleTimeout <= 0 {
			return 0
		}
		if att.idleTimeout > maxDur {
			maxDur = att.idleTimeout
		}
	}
	if maxDur > 0 {
		return maxDur
	}
	if entry.state.Policy.IdleTimeoutSeconds > 0 {
		return time.Duration(entry.state.Policy.IdleTimeoutSeconds) * time.Second
	}
	return 0
}

func uniqueSubGuestDir(podDir, ctrName string, existing map[string]*containerAttachment) string {
	tok := sanitizeContainerDirToken(ctrName)
	used := make(map[string]struct{}, len(existing)+1)
	used[filepath.Clean(filepath.Join(podDir, "guest"))] = struct{}{}
	for _, att := range existing {
		if att.state.GuestDir != "" {
			used[filepath.Clean(att.state.GuestDir)] = struct{}{}
		}
	}
	cand := filepath.Join(podDir, "guest-"+tok)
	if _, clash := used[filepath.Clean(cand)]; !clash {
		return cand
	}
	for i := 2; ; i++ {
		next := filepath.Join(podDir, fmt.Sprintf("guest-%s-%d", tok, i))
		if _, clash := used[filepath.Clean(next)]; !clash {
			return next
		}
	}
}

func sanitizeContainerDirToken(name string) string {
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	tok := strings.Trim(b.String(), "-_")
	if tok == "" {
		tok = "ctr"
	}
	if len(tok) > 40 {
		tok = tok[:40]
	}
	return tok
}

func cloneIntPtr(v *int) *int {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

// PostCreateContainer triggers asynchronous daemon startup (or lazy environment
// preparation) as soon as runc create assigns the container init PID.
func (p *Plugin) PostCreateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("PostCreateContainer", time.Since(start), retErr)
	}()
	return p.maybeStartForContainer(pod, ctr)
}

// StartContainer ensures per-Pod dockerd startup is initiated before container start.
func (p *Plugin) StartContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("StartContainer", time.Since(start), retErr)
	}()
	return p.maybeStartForContainer(pod, ctr)
}

// PostStartContainer is an idempotent fallback in case container PID became
// visible only after StartContainer.
func (p *Plugin) PostStartContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("PostStartContainer", time.Since(start), retErr)
	}()
	return p.maybeStartForContainer(pod, ctr)
}

// UpdateContainer propagates In-Place Pod Resize resource changes to <podCgroup>
// and <podCgroup>/docker BEFORE containerd/runc updates the workload container
// cgroup so scale-up is never blocked by a stale Pod parent ceiling.
func (p *Plugin) UpdateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container, res *api.LinuxResources) (_ []*api.ContainerUpdate, retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("UpdateContainer", time.Since(start), retErr)
	}()
	if pod == nil || ctr == nil {
		return nil, nil
	}

	p.mu.Lock()
	p.initMapsLocked()
	podKey := p.lookupPodKeyLocked(pod, nil)
	entry := p.podsByKey[podKey]
	p.mu.Unlock()
	if entry == nil {
		return nil, nil
	}

	entry.mu.Lock()
	if pod.GetId() != "" && entry.state.Policy.SandboxID != "" && entry.state.Policy.SandboxID != pod.GetId() {
		entry.mu.Unlock()
		return nil, nil
	}
	att := entry.attachments[ctr.GetName()]
	isAttached := att != nil || entry.state.Policy.ContainerName == ctr.GetName() || (ctr.GetId() != "" && entry.state.Policy.ContainerID == ctr.GetId())
	if !isAttached {
		entry.mu.Unlock()
		return nil, nil
	}
	podCg := entry.state.Policy.PodCgroup
	ctrCg := entry.state.Policy.ContainerCgroup
	targetPID := entry.state.Policy.WorkloadPID
	if att != nil && att.state.PID > 1 {
		targetPID = att.state.PID
	}
	managedPIDs := attachmentPIDsLocked(entry)
	entry.mu.Unlock()

	if targetPID > 1 {
		if rPodCg, rCtrCg, err := ResolvePodCgroupsWithProc(targetPID, p.procRoot(), p.cgroupRoot()); err == nil {
			if podCg == "" {
				podCg = rPodCg
			}
			if rCtrCg != "" {
				ctrCg = rCtrCg
			}
		}
	}
	if podCg != "" {
		_ = SyncPodCgroupLimitsManaged(p.cgroupRoot(), podCg, ctrCg, p.managedContainerCgroups(managedPIDs), res, p.runtimeConfig().Policy.DefaultInnerPidsLimit)
	}
	return nil, nil
}

// attachmentPIDsLocked returns the workload PIDs of all attached containers
// (B4: the Pod dockerd's cgroup budget is the sum of their limits).
// entry.mu must be held.
func attachmentPIDsLocked(entry *podEntry) []int {
	pids := make([]int, 0, len(entry.attachments)+1)
	for _, a := range entry.attachments {
		if a != nil && a.state.PID > 1 {
			pids = append(pids, a.state.PID)
		}
	}
	if len(pids) == 0 && entry.state.Policy.WorkloadPID > 1 {
		pids = append(pids, entry.state.Policy.WorkloadPID)
	}
	return pids
}

// managedContainerCgroups resolves each attached workload PID to its container
// cgroup; unresolvable (exited) PIDs are skipped.
func (p *Plugin) managedContainerCgroups(pids []int) []string {
	if len(pids) < 2 {
		return nil
	}
	out := make([]string, 0, len(pids))
	for _, pid := range pids {
		if _, ctrCg, err := ResolvePodCgroupsWithProc(pid, p.procRoot(), p.cgroupRoot()); err == nil && ctrCg != "" {
			out = append(out, ctrCg)
		}
	}
	return out
}

// PostUpdateContainer re-converges cgroup limits after containerd finishes
// applying an in-place container resize and refreshes Policy + proxy limits.
func (p *Plugin) PostUpdateContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("PostUpdateContainer", time.Since(start), retErr)
	}()
	if pod == nil || ctr == nil {
		return nil
	}

	p.mu.Lock()
	p.initMapsLocked()
	podKey := p.lookupPodKeyLocked(pod, nil)
	entry := p.podsByKey[podKey]
	p.mu.Unlock()
	if entry == nil {
		return nil
	}

	entry.mu.Lock()
	if pod.GetId() != "" && entry.state.Policy.SandboxID != "" && entry.state.Policy.SandboxID != pod.GetId() {
		entry.mu.Unlock()
		return nil
	}
	att := entry.attachments[ctr.GetName()]
	isAttached := att != nil || entry.state.Policy.ContainerName == ctr.GetName() || (ctr.GetId() != "" && entry.state.Policy.ContainerID == ctr.GetId())
	if !isAttached {
		entry.mu.Unlock()
		return nil
	}
	podCg := entry.state.Policy.PodCgroup
	ctrCg := entry.state.Policy.ContainerCgroup
	targetPID := entry.state.Policy.WorkloadPID
	if att != nil && att.state.PID > 1 {
		targetPID = att.state.PID
	}
	managedPIDs := attachmentPIDsLocked(entry)
	entry.mu.Unlock()

	if targetPID > 1 {
		if rPodCg, rCtrCg, err := ResolvePodCgroupsWithProc(targetPID, p.procRoot(), p.cgroupRoot()); err == nil {
			if podCg == "" {
				podCg = rPodCg
			}
			if rCtrCg != "" {
				ctrCg = rCtrCg
			}
		}
	}
	if podCg == "" {
		return nil
	}

	_ = SyncPodCgroupLimitsManaged(p.cgroupRoot(), podCg, ctrCg, p.managedContainerCgroups(managedPIDs), nil, p.runtimeConfig().Policy.DefaultInnerPidsLimit)
	memB, cpuQ, cpuPer, pidsM := ReadEffectivePodLimits(p.cgroupRoot(), podCg, ctrCg)

	type proxyUpdate struct {
		proxy *PodProxy
		pol   Policy
	}
	var updates []proxyUpdate

	entry.mu.Lock()
	entry.state.Policy.PodCgroup = podCg
	if ctrCg != "" {
		entry.state.Policy.ContainerCgroup = ctrCg
	}
	entry.state.Policy.MemoryLimitBytes = memB
	entry.state.Policy.CPUQuota = cpuQ
	entry.state.Policy.CPUPeriod = cpuPer
	entry.state.Policy.PidsLimit = pidsM
	_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
	for _, a := range entry.attachments {
		if a.proxy != nil {
			updates = append(updates, proxyUpdate{
				proxy: a.proxy,
				pol:   attachmentPolicy(entry.state.Policy, a.state),
			})
		}
	}
	entry.mu.Unlock()

	for _, u := range updates {
		u.proxy.UpdatePolicy(u.pol)
	}
	p.Audit.Log("pod_resize", "allow", "cgroup_synced",
		"pod", pod.GetNamespace()+"/"+pod.GetName(), "container", ctr.GetName(),
		"memory_bytes", memB, "cpu_quota", cpuQ, "cpu_period", cpuPer, "pids_limit", pidsM)
	return nil
}

// StopContainer removes the exiting container's attachment and only tears down
// the Pod sandbox once the last opted-in container exits.
func (p *Plugin) StopContainer(_ context.Context, pod *api.PodSandbox, ctr *api.Container) (_ []*api.ContainerUpdate, retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("StopContainer", time.Since(start), retErr)
	}()
	if pod == nil || ctr == nil {
		return nil, nil
	}
	cfg, err := ParseContainerConfigWithOptions(pod.GetAnnotations(), ctr.GetName(), ParseConfigOptions{})
	if err != nil || cfg == nil {
		return nil, nil
	}

	p.mu.Lock()
	p.initMapsLocked()
	podKey := p.lookupPodKeyLocked(pod, cfg)
	entry := p.podsByKey[podKey]
	p.mu.Unlock()

	if entry == nil {
		// Check disk state for multi-container attachments if not loaded in memory.
		if st, ok := readPodState(filepath.Join(p.runtimeRoot(), podKey, "private")); ok {
			if len(st.Attachments) > 1 {
				if pod.GetId() != "" && st.Policy.SandboxID != "" && st.Policy.SandboxID != pod.GetId() {
					return nil, nil
				}
				if att, ok := st.Attachments[ctr.GetName()]; ok {
					if att.ContainerID != "" && ctr.GetId() != "" && att.ContainerID != ctr.GetId() {
						return nil, nil
					}
					delete(st.Attachments, ctr.GetName())
					if st.Policy.ContainerName == ctr.GetName() ||
						(ctr.GetId() != "" && st.Policy.ContainerID == ctr.GetId()) {
						p.promoteRemainingAttachmentOnState(&st)
					}
					privDir := st.Policy.PrivateDir
					if privDir == "" {
						privDir = filepath.Join(p.runtimeRoot(), podKey, "private")
					}
					_ = writeStateFiles(privDir, st)
					return nil, nil
				}
			}
		}
		p.teardownPodBounded(pod, cfg)
		return nil, nil
	}

	var stoppedProxy *PodProxy
	var remainingUpdates []struct {
		proxy *PodProxy
		pol   Policy
	}
	shouldTeardown := false

	entry.mu.Lock()
	if pod.GetId() != "" && entry.state.Policy.SandboxID != "" && entry.state.Policy.SandboxID != pod.GetId() {
		entry.mu.Unlock()
		return nil, nil
	}
	if att, ok := entry.attachments[ctr.GetName()]; ok {
		if att.state.ContainerID != "" && ctr.GetId() != "" && att.state.ContainerID != ctr.GetId() {
			entry.mu.Unlock()
			return nil, nil
		}
		stoppedProxy = att.proxy
		delete(entry.attachments, ctr.GetName())
	}
	delete(entry.state.Attachments, ctr.GetName())

	if len(entry.attachments) == 0 {
		shouldTeardown = true
	} else {
		if entry.state.Policy.ContainerName == ctr.GetName() ||
			(ctr.GetId() != "" && entry.state.Policy.ContainerID == ctr.GetId()) {
			p.promoteRemainingAttachmentLocked(entry)
		} else {
			syncPodForbiddenPrefixes(&entry.state, p.runtimeConfig())
		}
		podIdle := effectivePodIdleTimeoutLocked(entry)
		entry.state.Policy.IdleTimeoutSeconds = int64(podIdle.Seconds())
		entry.updateAllProxyPoliciesLocked(entry.state.Policy)
		_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
		for _, rem := range entry.attachments {
			if rem.proxy != nil {
				remainingUpdates = append(remainingUpdates, struct {
					proxy *PodProxy
					pol   Policy
				}{
					proxy: rem.proxy,
					pol:   attachmentPolicy(entry.state.Policy, rem.state),
				})
			}
		}
	}
	entry.mu.Unlock()

	if stoppedProxy != nil {
		stoppedProxy.CloseListener()
	}
	for _, u := range remainingUpdates {
		u.proxy.UpdatePolicy(u.pol)
	}
	if shouldTeardown {
		p.teardownPodBounded(pod, cfg)
	}
	return nil, nil
}

func (p *Plugin) promoteRemainingAttachmentLocked(entry *podEntry) {
	if len(entry.attachments) == 0 {
		p.promoteRemainingAttachmentOnState(&entry.state)
		return
	}
	if entry.state.Attachments == nil {
		entry.state.Attachments = make(map[string]ContainerAttachmentState, len(entry.attachments))
	}
	for name, att := range entry.attachments {
		if _, exists := entry.state.Attachments[name]; !exists {
			entry.state.Attachments[name] = att.state
		}
	}
	p.promoteRemainingAttachmentOnState(&entry.state)
	entry.updateAllProxyPoliciesLocked(entry.state.Policy)
}

func (p *Plugin) promoteRemainingAttachmentOnState(st *PodState) {
	if st == nil || len(st.Attachments) == 0 {
		return
	}
	names := make([]string, 0, len(st.Attachments))
	for name := range st.Attachments {
		names = append(names, name)
	}
	slices.Sort(names)

	var chosen ContainerAttachmentState
	foundAlive := false
	for _, name := range names {
		att := st.Attachments[name]
		if att.PID > 1 && p.workloadAlive(att.PID, att.StartTicks) {
			chosen = att
			foundAlive = true
			break
		}
	}
	if !foundAlive {
		chosen = st.Attachments[names[0]]
	}
	if chosen.ContainerName == "" {
		chosen.ContainerName = names[0]
	}
	p.applyPromotedAttachment(&st.Policy, chosen)
	if chosen.GuestSock != "" {
		st.GuestSock = chosen.GuestSock
	}
	syncPodForbiddenPrefixes(st, p.runtimeConfig())
}

func (p *Plugin) applyPromotedAttachment(pol *Policy, chosen ContainerAttachmentState) {
	if pol == nil {
		return
	}
	if chosen.ContainerID != "" {
		pol.ContainerID = chosen.ContainerID
	}
	if chosen.ContainerName != "" {
		pol.ContainerName = chosen.ContainerName
	}
	if chosen.GuestDir != "" {
		pol.GuestDir = chosen.GuestDir
	}
	if chosen.MountPath != "" {
		pol.MountPath = chosen.MountPath
	}
	pol.IsolatePID = chosen.IsolatePID
	pol.SocketUID = cloneIntPtr(chosen.SocketUID)
	pol.SocketGID = cloneIntPtr(chosen.SocketGID)
	pol.SocketMode = chosen.SocketMode
	pol.WorkloadStartTicks = chosen.StartTicks
	pol.ContainerUID = chosen.UID
	pol.ContainerGID = chosen.GID
	pol.ContainerGroups = nil

	if chosen.PID > 1 {
		pol.WorkloadPID = chosen.PID
		if ticks, u, g := p.processIdentity(chosen.PID, nil); ticks != 0 || u != 0 || g != 0 {
			if pol.WorkloadStartTicks == 0 && ticks != 0 {
				pol.WorkloadStartTicks = ticks
			}
			if pol.ContainerUID == 0 && u != 0 {
				pol.ContainerUID = u
			}
			if pol.ContainerGID == 0 && g != 0 {
				pol.ContainerGID = g
			}
		}
		pol.SnapshotProcessBoundary(p.procRoot())
		if podCg, ctrCg, err := ResolvePodCgroupsWithProc(chosen.PID, p.procRoot(), p.cgroupRoot()); err == nil {
			if podCg != "" {
				pol.PodCgroup = podCg
			}
			if ctrCg != "" {
				pol.ContainerCgroup = ctrCg
			}
			memB, cpuQ, cpuPer, pidsM := ReadEffectivePodLimits(p.cgroupRoot(), pol.PodCgroup, pol.ContainerCgroup)
			pol.MemoryLimitBytes = memB
			pol.CPUQuota = cpuQ
			pol.CPUPeriod = cpuPer
			pol.PidsLimit = pidsM
			if resViewMounts, singleOOM := DiscoverPodResView(p.procRoot(), p.hostRoot(), p.cgroupRoot(), pol.ContainerCgroup, chosen.PID); len(resViewMounts) > 0 || singleOOM {
				pol.ResViewMounts = resViewMounts
				pol.SingleProcessOOM = singleOOM
			} else {
				pol.SingleProcessOOM = isCgroupSingleProcessOOM(p.cgroupRoot(), pol.ContainerCgroup)
			}
		}
	} else {
		pol.OuterCapBnd, pol.OuterCapPrm, pol.MinInnerOomScoreAdj, pol.OuterRlimits = nil, nil, nil, nil
		pol.OuterAppArmorProfile, pol.OuterSELinuxLabel = "", ""
	}
}

func (p *Plugin) maybeStartForContainer(pod *api.PodSandbox, ctr *api.Container) error {
	if pod == nil || ctr == nil {
		return nil
	}
	cfg, err := p.parseContainerConfigForAdmission(pod, ctr, false)
	if err != nil || cfg == nil {
		return nil
	}
	return p.ensureDaemonStarted(pod, ctr, cfg)
}

func (p *Plugin) ensureDaemonStarted(pod *api.PodSandbox, ctr *api.Container, cfg *ContainerConfig) error {
	podKey, err := p.resolvePodKeyForCreate(pod, cfg)
	if err != nil {
		return nil
	}
	pid := p.resolveContainerPID(pod, ctr)
	if pid <= 1 {
		return nil
	}
	pidTicks, pidUID, pidGID := p.processIdentity(pid, ctr)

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
		pol := p.buildPolicy(pod, ctr, cfg, podKey, guestDir, privateDir, bindsDir, dataDir, cfg.DataMountPath != "", "", p.activeLXCFSProcDir())
		pol.WorkloadPID = pid
		pol.WorkloadStartTicks = pidTicks
		pol.ContainerUID, pol.ContainerGID = pidUID, pidGID
		attState := ContainerAttachmentState{
			ContainerID:        ctr.GetId(),
			ContainerName:      ctr.GetName(),
			MountPath:          cfg.MountPath,
			DataMountPath:      cfg.DataMountPath,
			StorageLimitBytes:  cfg.StorageLimitBytes,
			IsolatePID:         cfg.IsolatePID,
			PID:                pid,
			SocketUID:          cloneIntPtr(cfg.SocketUID),
			SocketGID:          cloneIntPtr(cfg.SocketGID),
			SocketMode:         cfg.SocketMode,
			GuestDir:           guestDir,
			GuestSock:          guestSock,
			AttachedAt:         time.Now().UTC().Format(time.RFC3339),
			StartTicks:         pidTicks,
			UID:                pidUID,
			GID:                pidGID,
			BindsSubdir:        uniqueBindsSubdir(ctr.GetName(), nil),
			IdleTimeoutSeconds: int64(cfg.IdleTimeout.Seconds()),
			IdleTimeoutSet:     cfg.IdleTimeoutSet,
		}
		newEntry := &podEntry{
			state: PodState{
				NeverSpawned: true,
				Policy:       pol,
				DaemonSock:   daemonSock,
				GuestSock:    guestSock,
				Attachments:  map[string]ContainerAttachmentState{ctr.GetName(): attState},
			},
			attachments: map[string]*containerAttachment{},
		}
		syncPodForbiddenPrefixes(&newEntry.state, p.runtimeConfig())
		proxy := p.newAttachmentProxy(newEntry, newEntry.state.Policy, attState, daemonSock)
		if lErr := proxy.ListenAndServeGuestSocket(); lErr == nil {
			newEntry.attachments[ctr.GetName()] = &containerAttachment{
				state:          attState,
				proxy:          proxy,
				idleTimeout:    cfg.IdleTimeout,
				idleTimeoutSet: cfg.IdleTimeoutSet,
			}
			entry = newEntry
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

	var attProxy *PodProxy
	var attPol Policy

	stopWaitDeadline := time.Now().Add(5 * time.Second)
	for {
		entry.mu.Lock()
		if !entry.stopping || !time.Now().Before(stopWaitDeadline) {
			break
		}
		entry.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	att := entry.attachments[ctr.GetName()]
	if att != nil {
		att.state.PID = pid
		att.state.StartTicks = pidTicks
		att.state.UID, att.state.GID = pidUID, pidGID
		att.state.ContainerID = ctr.GetId()
		entry.state.Attachments[ctr.GetName()] = att.state
		attProxy = att.proxy
	}
	if !p.workloadAlive(entry.state.Policy.WorkloadPID, entry.state.Policy.WorkloadStartTicks) || entry.state.Policy.ContainerName == ctr.GetName() {
		entry.state.Policy.WorkloadPID = pid
		entry.state.Policy.WorkloadStartTicks = pidTicks
		entry.state.Policy.ContainerUID, entry.state.Policy.ContainerGID = pidUID, pidGID
		entry.state.Policy.ContainerID = ctr.GetId()
		entry.state.Policy.ContainerName = ctr.GetName()
	}
	if att != nil {
		attPol = attachmentPolicy(entry.state.Policy, att.state)
	}
	alreadyRunning := entry.started && p.dockerdAlive(&entry.state)
	alreadySpawning := entry.spawning || entry.stopping
	if alreadyRunning || alreadySpawning {
		_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
		entry.mu.Unlock()
		if attProxy != nil {
			attProxy.UpdatePolicy(attPol)
			if alreadyRunning && !attProxy.IsReady() {
				go p.waitReadyForEntry(entry, []*PodProxy{attProxy}, time.Time{})
			}
		}
		return nil
	}
	if cfg.LazyStart && !entry.started {
		entry.idleStopped = true
		_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
		entry.mu.Unlock()
		if attProxy != nil {
			attProxy.UpdatePolicy(attPol)
		}
		_, _ = p.preparePodEnvironment(entry, pod.GetName())
		p.writePodStatusFiles(entry)
		return nil
	}
	entry.idleStopped = false
	entry.spawning = true
	entry.lastError = ""
	entry.mu.Unlock()

	if attProxy != nil {
		attProxy.UpdatePolicy(attPol)
	}
	go p.spawnForEntryWithTrigger(entry, "nri")
	return nil
}

func (p *Plugin) makeOnDemandSpawnFn(entry *podEntry) func() error {
	return func() error {
		return p.wakePodDaemon(entry, "lazy")
	}
}

func (p *Plugin) wakePodDaemon(entry *podEntry, defaultTrigger string) error {
	if entry == nil {
		return errors.New("missing pod entry")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		entry.mu.Lock()
		if !entry.stopping {
			break
		}
		entry.mu.Unlock()
		if !time.Now().Before(deadline) {
			return errors.New("per-Pod dockerd is still stopping")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if entry.tornDown {
		entry.mu.Unlock()
		return errors.New("pod sandbox is being torn down")
	}

	if entry.started && p.dockerdAlive(&entry.state) {
		proxies := make([]*PodProxy, 0, len(entry.attachments))
		for _, att := range entry.attachments {
			if att.proxy != nil && !att.proxy.IsReady() {
				proxies = append(proxies, att.proxy)
			}
		}
		entry.mu.Unlock()
		if len(proxies) > 0 {
			go p.waitReadyForEntry(entry, proxies, time.Now())
		}
		return nil
	}
	if entry.spawning {
		entry.mu.Unlock()
		return nil
	}

	if !p.workloadAlive(entry.state.Policy.WorkloadPID, entry.state.Policy.WorkloadStartTicks) {
		promoted := false
		for _, att := range entry.attachments {
			if p.workloadAlive(att.state.PID, att.state.StartTicks) {
				p.applyPromotedAttachment(&entry.state.Policy, att.state)
				if att.state.GuestSock != "" {
					entry.state.GuestSock = att.state.GuestSock
				}
				entry.updateAllProxyPoliciesLocked(entry.state.Policy)
				if entry.state.Policy.PrivateDir != "" {
					_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
				}
				promoted = true
				break
			}
		}
		if !promoted && entry.state.Policy.WorkloadPID <= 1 {
			entry.mu.Unlock()
			return errors.New("workload container process has not started yet")
		}
	}

	trigger := defaultTrigger
	if trigger == "" {
		trigger = "lazy"
	}
	now := time.Now()
	rc := p.runtimeConfig()
	watchdogWindow := rc.EffectiveWatchdogWindow()
	maxRestarts := rc.EffectiveWatchdogMaxRestarts()
	if defaultTrigger != "nri" {
		kept := entry.restartTimes[:0]
		for _, ts := range entry.restartTimes {
			if now.Sub(ts) <= watchdogWindow {
				kept = append(kept, ts)
			}
		}
		entry.restartTimes = kept
		if !entry.idleStopped && len(entry.restartTimes) >= maxRestarts {
			entry.started = false
			if entry.lastError == "" {
				entry.lastError = fmt.Sprintf("dockerd crash-looping: exceeded %d restarts in %s", maxRestarts, watchdogWindow)
			}
			if entry.state.Policy.PrivateDir != "" {
				_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
			}
			entry.mu.Unlock()
			p.writePodStatusFiles(entry)
			p.writeStoppedPodActivityFiles(entry, now)
			return fmt.Errorf("dockerd crash-looping: exceeded %d restarts in %s", maxRestarts, watchdogWindow)
		}
	}

	isWatchdogRestart := false
	if entry.started && !entry.idleStopped {
		trigger = "watchdog"
		isWatchdogRestart = true
		entry.restartTimes = append(entry.restartTimes, now)
	}
	entry.idleStopped = false
	entry.spawning = true
	entry.lastError = ""
	entry.mu.Unlock()

	if isWatchdogRestart {
		p.Metrics.IncDaemonRestart()
	}
	go p.spawnForEntryWithTrigger(entry, trigger)
	return nil
}

func (p *Plugin) preparePodEnvironment(entry *podEntry, podName string) (Policy, error) {
	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		entry.mu.Lock()
		if entry.tornDown {
			entry.mu.Unlock()
			return Policy{}, errors.New("pod sandbox is being torn down")
		}
		pol := entry.state.Policy
		entry.mu.Unlock()

		if pol.WorkloadPID <= 1 {
			return pol, fmt.Errorf("invalid workload PID %d", pol.WorkloadPID)
		}

		rc := p.runtimeConfig()
		var (
			podCg, ctrCg      string
			memB, cpuQ, pidsM int64
			cpuPer            uint64
		)
		podCg, ctrCg, cgErr := ResolvePodCgroupsWithProc(pol.WorkloadPID, p.procRoot(), p.cgroupRoot())
		if cgErr == nil {
			_, _ = PreparePodCgroupsWithLimit(p.cgroupRoot(), podCg, ctrCg, rc.Policy.DefaultInnerPidsLimit)
			memB, cpuQ, cpuPer, pidsM = ReadEffectivePodLimits(p.cgroupRoot(), podCg, ctrCg)
		}

		gpus, driverMounts, extraDevs := p.discoverPodDevices(entry, pol, rc.Policy.AllowedHostDevices)
		resViewMounts, singleProcessOOM := DiscoverPodResView(p.procRoot(), p.hostRoot(), p.cgroupRoot(), ctrCg, pol.WorkloadPID)
		_ = StagePodShm(pol.WorkloadPID, pol.WorkloadStartTicks, pol.PrivateDir)
		hostsBytes, _ := os.ReadFile(filepath.Join(p.procRoot(), strconv.Itoa(pol.WorkloadPID), "root", "etc", "hosts"))
		extraHosts := ParsePodExtraHosts(hostsBytes, podName)

		var lxcfsProcDir string
		if pol.LXCFSProcDir == "" {
			lxcfsProcDir = p.activeLXCFSProcDir()
		}

		type proxyUpdate struct {
			proxy *PodProxy
			pol   Policy
		}
		var updates []proxyUpdate

		entry.mu.Lock()
		if entry.tornDown {
			entry.mu.Unlock()
			return Policy{}, errors.New("pod sandbox is being torn down")
		}
		if entry.state.Policy.WorkloadPID != pol.WorkloadPID || entry.state.Policy.ContainerName != pol.ContainerName {
			// Primary container was promoted concurrently while preparing the old
			// primary's environment; discard stale measurements so we never clobber
			// the newly promoted primary's cgroup/limits/boundary, and retry.
			latestPol := entry.state.Policy
			entry.mu.Unlock()
			if attempt+1 < maxAttempts {
				continue
			}
			return latestPol, nil
		}
		if cgErr == nil {
			entry.state.Policy.PodCgroup = podCg
			entry.state.Policy.ContainerCgroup = ctrCg
			entry.state.Policy.MemoryLimitBytes = memB
			entry.state.Policy.CPUQuota = cpuQ
			entry.state.Policy.CPUPeriod = cpuPer
			entry.state.Policy.PidsLimit = pidsM
		}
		entry.state.Policy.SnapshotProcessBoundary(p.procRoot())
		entry.state.Policy.GPUDevices = gpus
		entry.state.Policy.DriverMounts = driverMounts
		entry.state.Policy.AllowedDevices = extraDevs
		entry.state.Policy.PodExtraHosts = extraHosts
		entry.state.Policy.ResViewMounts = resViewMounts
		entry.state.Policy.SingleProcessOOM = singleProcessOOM
		if entry.state.Policy.LXCFSProcDir == "" && lxcfsProcDir != "" {
			entry.state.Policy.LXCFSProcDir = lxcfsProcDir
		}
		latestPol := entry.state.Policy
		writeErr := writeStateFiles(latestPol.PrivateDir, entry.state)
		for _, att := range entry.attachments {
			if att.proxy != nil {
				updates = append(updates, proxyUpdate{
					proxy: att.proxy,
					pol:   attachmentPolicy(latestPol, att.state),
				})
			}
		}
		entry.mu.Unlock()

		for _, u := range updates {
			u.proxy.UpdatePolicy(u.pol)
			u.proxy.RefreshQuotaAsync()
			if latestPol.PersistentData {
				u.proxy.RestagePersistedBinds(u.pol)
			}
		}
		if writeErr != nil {
			return latestPol, writeErr
		}
		return latestPol, cgErr
	}
	return Policy{}, errors.New("pod primary changed repeatedly during environment preparation")
}

func (p *Plugin) spawnForEntryWithTrigger(entry *podEntry, trigger string) {
	p.mu.Lock()
	p.initMapsLocked()
	entry.mu.Lock()
	if entry.tornDown {
		entry.spawning = false
		entry.mu.Unlock()
		p.mu.Unlock()
		return
	}
	p.activeEntries[entry] = struct{}{}
	podName := entry.state.Policy.PodName
	daemonSock := entry.state.DaemonSock
	entry.mu.Unlock()
	p.mu.Unlock()

	defer func() {
		entry.mu.Lock()
		entry.spawning = false
		entry.mu.Unlock()
	}()

	pol, prepErr := p.preparePodEnvironment(entry, podName)
	if prepErr != nil {
		if p.SpawnDaemonFn == nil || pol.PrivateDir == "" {
			p.logf("Failed to prepare environment for pod=%s/%s pid=%d: %v",
				pol.PodNamespace, pol.PodName, pol.WorkloadPID, prepErr)
			p.Metrics.IncDaemonSpawn(trigger, "error")
			p.Audit.Log("daemon_spawn", "error", prepErr.Error(),
				"pod", pol.PodNamespace+"/"+pol.PodName, "trigger", trigger)
			entry.mu.Lock()
			tornDown := entry.tornDown
			entry.spawning = false
			entry.started = false
			entry.lastError = prepErr.Error()
			if !tornDown {
				_ = writeStateFiles(pol.PrivateDir, entry.state)
			}
			entry.mu.Unlock()
			if !tornDown {
				p.writePodStatusFiles(entry)
				p.writeStoppedPodActivityFiles(entry, time.Now())
			}
			return
		}
		p.logf("Warning: cgroup resolution incomplete for pod=%s/%s pid=%d: %v",
			pol.PodNamespace, pol.PodName, pol.WorkloadPID, prepErr)
	}

	entry.mu.Lock()
	if entry.tornDown {
		entry.spawning = false
		entry.mu.Unlock()
		return
	}
	entry.mu.Unlock()

	p.writePodStatusFiles(entry)

	rc := p.runtimeConfig()
	policyFile := filepath.Join(pol.PrivateDir, "policy.json")
	spawnAt := time.Now()
	var dockerdPID int
	var err error
	if p.SpawnDaemonFn != nil {
		dockerdPID, err = p.SpawnDaemonFn(p.selfBin(), p.hostOptDir(), p.containerdSock(), policyFile, daemonSock)
	} else {
		dockerdPID, err = SpawnPodDockerdWithLogLimit(p.selfBin(), p.hostOptDir(), p.containerdSock(), policyFile, daemonSock,
			rc.Logging.DockerdLogMaxBytes, rc.Logging.DockerdLogTailBytes)
	}
	if err == nil && dockerdPID <= 1 {
		err = fmt.Errorf("spawn returned invalid dockerd PID %d", dockerdPID)
	}
	if err != nil {
		p.logf("Failed to spawn per-Pod dockerd pod=%s/%s trigger=%s: %v", pol.PodNamespace, pol.PodName, trigger, err)
		p.Metrics.IncDaemonSpawn(trigger, "error")
		p.Audit.Log("daemon_spawn", "error", err.Error(),
			"pod", pol.PodNamespace+"/"+pol.PodName, "trigger", trigger)
		entry.mu.Lock()
		tornDown := entry.tornDown
		entry.spawning = false
		entry.started = false
		entry.lastError = err.Error()
		if !tornDown {
			_ = writeStateFiles(pol.PrivateDir, entry.state)
		}
		entry.mu.Unlock()
		if !tornDown {
			p.writePodStatusFiles(entry)
			p.writeStoppedPodActivityFiles(entry, time.Now())
		}
		return
	}

	p.Metrics.IncDaemonSpawn(trigger, "ok")
	p.Audit.Log("daemon_spawn", "allow", trigger,
		"pod", pol.PodNamespace+"/"+pol.PodName, "dockerd_pid", dockerdPID, "trigger", trigger)

	var proxies []*PodProxy
	dockerdTicks, _ := ReadProcessStartTicks(p.procRoot(), dockerdPID)
	entry.mu.Lock()
	if entry.tornDown {
		entry.spawning = false
		entry.started = false
		entry.mu.Unlock()
		p.setActive(entry, false)
		p.terminateProcess(dockerdPID, 5*time.Second)
		PurgeContainerdNamespace(p.containerdSock(), ContainerdNamespace(pol.PodKey))
		return
	}
	entry.state.DockerdPID = dockerdPID
	entry.state.DockerdStartTicks = dockerdTicks
	entry.state.NeverSpawned = false
	entry.state.Epoch++
	entry.spawning = false
	entry.started = true
	entry.idleStopped = false
	entry.lastError = ""
	_ = writeStateFiles(pol.PrivateDir, entry.state)
	for _, att := range entry.attachments {
		if att.proxy != nil {
			proxies = append(proxies, att.proxy)
		}
	}
	entry.mu.Unlock()

	p.watchDockerd(entry, dockerdPID, dockerdTicks)
	p.writePodStatusFiles(entry)
	p.logf("Spawned per-Pod dockerd pod=%s/%s key=%s trigger=%s workloadPid=%d dockerdPid=%d podCgroup=%s gpus=%d extraDevs=%d persistent=%t",
		pol.PodNamespace, pol.PodName, pol.PodKey, trigger, pol.WorkloadPID, dockerdPID, pol.PodCgroup, countPrimaryGPUs(pol.GPUDevices), len(pol.AllowedDevices), pol.PersistentData)

	if len(proxies) > 0 {
		go p.waitReadyForEntry(entry, proxies, spawnAt)
	}
}

func (p *Plugin) waitReadyForEntry(entry *podEntry, proxies []*PodProxy, spawnAt time.Time) {
	if len(proxies) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, px := range proxies {
		if px == nil {
			continue
		}
		wg.Add(1)
		go func(proxy *PodProxy) {
			defer wg.Done()
			proxy.WaitUntilDaemonReady()
		}(px)
	}
	wg.Wait()

	anyReady := false
	for _, px := range proxies {
		if px != nil && px.IsReady() {
			anyReady = true
			break
		}
	}
	if anyReady {
		if !spawnAt.IsZero() {
			p.Metrics.ObserveDaemonReady(time.Since(spawnAt))
		}
		if entry != nil {
			p.writePodStatusFiles(entry)
		}
	}
}

func (p *Plugin) writePodStatusFiles(entry *podEntry) {
	if entry == nil {
		return
	}
	entry.mu.Lock()
	if entry.tornDown {
		entry.mu.Unlock()
		return
	}
	pol := entry.state.Policy
	mode := "ephemeral"
	if pol.PersistentData {
		mode = "persistent"
	}
	alive := entry.started && p.dockerdAlive(&entry.state)
	stateStr := podLifecycleStateLocked(entry, alive)
	st := DaemonStatus{
		State:        stateStr,
		Mode:         mode,
		LazyStart:    pol.LazyStart,
		DockerdAlive: alive,
		DockerdPID:   entry.state.DockerdPID,
		Restarts:     len(entry.restartTimes),
		LastError:    entry.lastError,
		LastLogTail:  ReadSanitizedLogTail(filepath.Join(pol.PrivateDir, "dockerd.log"), 0),
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	guestDirs := make([]string, 0, len(entry.attachments)+1)
	seen := make(map[string]struct{}, len(entry.attachments)+1)
	addDir := func(d string) {
		if d == "" {
			return
		}
		cleaned := filepath.Clean(d)
		if _, ok := seen[cleaned]; ok {
			return
		}
		seen[cleaned] = struct{}{}
		guestDirs = append(guestDirs, cleaned)
	}
	for _, att := range entry.attachments {
		addDir(att.state.GuestDir)
	}
	addDir(pol.GuestDir)
	entry.mu.Unlock()

	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	payload := append(raw, '\n')
	for _, dir := range guestDirs {
		_ = writeFileAtomic(filepath.Join(dir, StatusFilename), payload, 0o644)
	}
}

func (p *Plugin) writePodActivityFiles(entry *podEntry, now time.Time) {
	p.writePodActivityFilesInternal(entry, now, false)
}

func (p *Plugin) writeStoppedPodActivityFiles(entry *podEntry, now time.Time) {
	p.writePodActivityFilesInternal(entry, now, true)
}

func (p *Plugin) writePodActivityFilesInternal(entry *podEntry, now time.Time, forceZeroActive bool) {
	if entry == nil {
		return
	}
	entry.mu.Lock()
	if entry.tornDown {
		entry.mu.Unlock()
		return
	}
	pol := entry.state.Policy
	var activeReqs int64
	if !forceZeroActive {
		activeReqs = totalActiveRequestsLocked(entry)
	}
	lastAPI := maxAttachmentActivityLocked(entry)
	guestDirs := make([]string, 0, len(entry.attachments)+1)
	seen := make(map[string]struct{}, len(entry.attachments)+1)
	addDir := func(d string) {
		if d == "" {
			return
		}
		cleaned := filepath.Clean(d)
		if _, ok := seen[cleaned]; ok {
			return
		}
		seen[cleaned] = struct{}{}
		guestDirs = append(guestDirs, cleaned)
	}
	for _, att := range entry.attachments {
		addDir(att.state.GuestDir)
	}
	addDir(pol.GuestDir)
	entry.mu.Unlock()

	if len(guestDirs) == 0 {
		return
	}
	cpuUsec, ioBytes := ReadDockerCgroupActivity(p.cgroupRoot(), pol.PodCgroup)
	act := DockerActivity{
		CPUUsec:        cpuUsec,
		IOBytes:        ioBytes,
		ActiveRequests: activeReqs,
		UpdatedAt:      now.UTC().Format(time.RFC3339Nano),
	}
	if !lastAPI.IsZero() {
		act.LastAPIAt = lastAPI.UTC().Format(time.RFC3339Nano)
	}
	raw, err := json.Marshal(act)
	if err != nil {
		return
	}
	payload := append(raw, '\n')
	for _, dir := range guestDirs {
		_ = writeFileAtomic(filepath.Join(dir, ActivityFilename), payload, 0o644)
	}
}

func podLifecycleStateLocked(entry *podEntry, alive bool) string {
	switch {
	case entry.idleStopped:
		return "idle"
	case entry.stopping:
		return "stopping"
	case entry.lastError != "" && !entry.started:
		return "failed"
	case entry.spawning:
		return "starting"
	case entry.started && alive:
		return "ready"
	case entry.started:
		return "degraded"
	default:
		return "starting"
	}
}

// RunMaintenanceLoop runs periodic log rotation, crash watchdog, and idle
// auto-stop checks until ctx is cancelled.
func (p *Plugin) RunMaintenanceLoop(ctx context.Context) {
	interval := p.MaintenanceInterval
	if interval <= 0 {
		interval = p.runtimeConfig().EffectiveMaintenanceInterval()
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			p.RunMaintenanceOnce(now)
		}
	}
}

// RunMaintenanceOnce executes one deterministic pass of log rotation, watchdog
// restarts, and idle auto-stop across all tracked Pods.
func (p *Plugin) RunMaintenanceOnce(now time.Time) {
	p.mu.Lock()
	if len(p.activeEntries) == 0 {
		p.mu.Unlock()
		return
	}
	entries := make([]*podEntry, 0, len(p.activeEntries))
	for e := range p.activeEntries {
		entries = append(entries, e)
	}
	p.mu.Unlock()

	rc := p.runtimeConfig()
	watchdogWindow := rc.EffectiveWatchdogWindow()
	maxRestarts := rc.EffectiveWatchdogMaxRestarts()

	for _, entry := range entries {
		p.maintainOnePod(entry, now, rc, watchdogWindow, maxRestarts)
		p.mu.Lock()
		entry.mu.Lock()
		dormant := entry.tornDown || (!entry.started && !entry.spawning && !entry.stopping)
		entry.mu.Unlock()
		if dormant {
			delete(p.activeEntries, entry)
		}
		p.mu.Unlock()
	}
}

// setActive adds or removes entry from the sparse maintenance index.
func (p *Plugin) setActive(entry *podEntry, active bool) {
	if entry == nil {
		return
	}
	p.mu.Lock()
	p.initMapsLocked()
	if active {
		p.activeEntries[entry] = struct{}{}
	} else {
		delete(p.activeEntries, entry)
	}
	p.mu.Unlock()
}

func (p *Plugin) maintainOnePod(entry *podEntry, now time.Time, rc *RuntimeConfig, watchdogWindow time.Duration, maxRestarts int) {
	if entry == nil {
		return
	}

	entry.mu.Lock()
	if entry.tornDown {
		entry.mu.Unlock()
		return
	}
	privDir := entry.state.Policy.PrivateDir
	entry.mu.Unlock()

	if privDir != "" && rc.Logging.DockerdLogMaxBytes > 0 {
		_, _ = RotateLogIfOversize(filepath.Join(privDir, "dockerd.log"), rc.Logging.DockerdLogMaxBytes, rc.Logging.DockerdLogTailBytes)
	}

	// Watchdog check for unexpectedly dead dockerd while Pod container is alive.
	entry.mu.Lock()
	if entry.started && !entry.spawning && !entry.stopping && !entry.idleStopped && entry.state.DockerdPID > 1 && !p.dockerdAlive(&entry.state) {
		hasAliveContainer := p.workloadAlive(entry.state.Policy.WorkloadPID, entry.state.Policy.WorkloadStartTicks)
		if !hasAliveContainer {
			for _, att := range entry.attachments {
				if p.workloadAlive(att.state.PID, att.state.StartTicks) {
					p.applyPromotedAttachment(&entry.state.Policy, att.state)
					if att.state.GuestSock != "" {
						entry.state.GuestSock = att.state.GuestSock
					}
					entry.updateAllProxyPoliciesLocked(entry.state.Policy)
					if entry.state.Policy.PrivateDir != "" {
						_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
					}
					hasAliveContainer = true
					break
				}
			}
		}
		if !hasAliveContainer {
			entry.mu.Unlock()
			return
		}

		// Prune restart timestamps outside watchdogWindow.
		kept := entry.restartTimes[:0]
		for _, ts := range entry.restartTimes {
			if now.Sub(ts) <= watchdogWindow {
				kept = append(kept, ts)
			}
		}
		entry.restartTimes = kept

		podLabel := entry.state.Policy.PodNamespace + "/" + entry.state.Policy.PodName
		oldPID := entry.state.DockerdPID

		if len(entry.restartTimes) < maxRestarts {
			entry.restartTimes = append(entry.restartTimes, now)
			restartCount := len(entry.restartTimes)
			for _, att := range entry.attachments {
				if att.proxy != nil {
					att.proxy.ResetReady()
				}
			}
			entry.spawning = true
			entry.lastError = ""
			entry.mu.Unlock()

			p.Metrics.IncDaemonRestart()
			p.Audit.Log("daemon_watchdog", "restart", "dockerd_exited",
				"pod", podLabel, "old_pid", oldPID, "restarts_in_window", restartCount)
			go p.spawnForEntryWithTrigger(entry, "watchdog")
			return
		}

		for _, att := range entry.attachments {
			if att.proxy != nil {
				att.proxy.ResetReady()
			}
		}
		entry.started = false
		entry.lastError = fmt.Sprintf("dockerd crash-looping: exceeded %d restarts in %s", maxRestarts, watchdogWindow)
		_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
		entry.mu.Unlock()

		p.Audit.Log("daemon_watchdog", "deny", "max_restarts_exceeded",
			"pod", podLabel, "old_pid", oldPID, "max_restarts", maxRestarts)
		p.writePodStatusFiles(entry)
		p.writeStoppedPodActivityFiles(entry, now)
		return
	}

	// Publish live sibling docker/docker-daemon cgroup CPU & IO counters and
	// active API request state to <guestDir>/activity.json so workload-side idle
	// monitors (e.g. devbox-init) observe activity inside inner containers.
	if entry.started && !entry.spawning && !entry.stopping && !entry.idleStopped {
		entry.mu.Unlock()
		p.writePodActivityFiles(entry, now)
		entry.mu.Lock()
	}

	// Idle Auto-Stop check.
	idleTimeout := effectivePodIdleTimeoutLocked(entry)
	if entry.started && !entry.spawning && !entry.stopping && !entry.idleStopped && idleTimeout > 0 {
		lastAct := maxAttachmentActivityLocked(entry)
		if !hasActiveRequestsLocked(entry) && !lastAct.IsZero() && now.Sub(lastAct) >= idleTimeout {
			daemonSock := entry.state.DaemonSock
			dockerdPID := entry.state.DockerdPID
			podLabel := entry.state.Policy.PodNamespace + "/" + entry.state.Policy.PodName
			var activeProxy *PodProxy
			for _, att := range entry.attachments {
				if att.proxy != nil {
					activeProxy = att.proxy
					break
				}
			}
			entry.mu.Unlock()

			hasRunning, err := p.hasRunningContainersWithProxy(daemonSock, activeProxy)
			if err != nil || hasRunning {
				return
			}

			entry.mu.Lock()
			if !entry.started || entry.spawning || entry.stopping || entry.idleStopped || entry.state.DockerdPID != dockerdPID {
				entry.mu.Unlock()
				return
			}
			if hasActiveRequestsLocked(entry) {
				entry.mu.Unlock()
				return
			}
			latestAct := maxAttachmentActivityLocked(entry)
			if !latestAct.IsZero() && now.Sub(latestAct) < idleTimeout {
				entry.mu.Unlock()
				return
			}
			// Reset readiness on all proxies BEFORE terminating dockerd so concurrent
			// incoming requests trigger OnDemandSpawn instead of hitting a closing socket.
			for _, att := range entry.attachments {
				if att.proxy != nil {
					att.proxy.ResetReady()
				}
			}
			// Only signal dockerdPID while it is still the same process (PID-reuse guard).
			stillOurs := p.dockerdAlive(&entry.state)
			idleStopWatch := entry.stopWatch
			entry.stopWatch = nil
			entry.stopping = true
			entry.started = false
			entry.state.DockerdPID = 0
			entry.state.DockerdStartTicks = 0
			_ = writeStateFiles(entry.state.Policy.PrivateDir, entry.state)
			entry.mu.Unlock()

			if idleStopWatch != nil {
				idleStopWatch()
			}
			if stillOurs {
				p.terminateProcess(dockerdPID, 5*time.Second)
			}
			if daemonSock != "" {
				_ = os.Remove(daemonSock)
			}

			entry.mu.Lock()
			entry.stopping = false
			entry.idleStopped = true
			idleProxies := make([]*PodProxy, 0, len(entry.attachments))
			for _, att := range entry.attachments {
				if att.proxy != nil {
					idleProxies = append(idleProxies, att.proxy)
				}
			}
			entry.mu.Unlock()
			for _, px := range idleProxies {
				px.ReleaseIdleConnections()
			}

			p.writePodStatusFiles(entry)
			p.writeStoppedPodActivityFiles(entry, now)
			p.Metrics.IncDaemonIdleStop()
			p.Audit.Log("daemon_idle", "stop", "idle_timeout",
				"pod", podLabel, "idle_seconds", int64(idleTimeout.Seconds()))
			return
		}
	}
	entry.mu.Unlock()
}

func hasActiveRequestsLocked(entry *podEntry) bool {
	return totalActiveRequestsLocked(entry) > 0
}

func totalActiveRequestsLocked(entry *podEntry) int64 {
	var total int64
	for _, att := range entry.attachments {
		if att.proxy != nil {
			total += att.proxy.ActiveRequests()
		}
	}
	return total
}

func maxAttachmentActivityLocked(entry *podEntry) time.Time {
	var latest time.Time
	for _, att := range entry.attachments {
		if att.proxy == nil {
			continue
		}
		if t := att.proxy.LastActivity(); t.After(latest) {
			latest = t
		}
	}
	return latest
}

// MetricsSnapshot returns a point-in-time view of all managed Pods for Prometheus.
func (p *Plugin) MetricsSnapshot() MetricsSnapshot {
	p.mu.Lock()
	entries := make([]*podEntry, 0, len(p.podsByKey))
	for _, e := range p.podsByKey {
		entries = append(entries, e)
	}
	p.mu.Unlock()

	pods := make([]PodMetricsSnapshot, 0, len(entries))
	for _, entry := range entries {
		entry.mu.Lock()
		pol := entry.state.Policy
		mode := "ephemeral"
		if pol.PersistentData {
			mode = "persistent"
		}
		alive := entry.started && p.dockerdAlive(&entry.state)
		state := podLifecycleStateLocked(entry, alive)
		primarySock := entry.state.GuestSock
		var primaryProxy *PodProxy
		proxies := make([]*PodProxy, 0, len(entry.attachments))
		for _, att := range entry.attachments {
			if att.proxy == nil {
				continue
			}
			proxies = append(proxies, att.proxy)
			if att.state.GuestSock == primarySock {
				primaryProxy = att.proxy
			}
		}
		if primaryProxy == nil && len(proxies) > 0 {
			primaryProxy = proxies[0]
		}
		entry.mu.Unlock()

		stagedBinds := 0
		for _, px := range proxies {
			stagedBinds += px.StagedBindCount()
		}
		var usedBytes, limitBytes int64
		if primaryProxy != nil {
			usedBytes, limitBytes = primaryProxy.QuotaSnapshot()
		} else {
			limitBytes = pol.StorageLimitBytes
		}
		pods = append(pods, PodMetricsSnapshot{
			Namespace:         pol.PodNamespace,
			Pod:               pol.PodName,
			Mode:              mode,
			State:             state,
			DockerdAlive:      alive,
			StagedBinds:       stagedBinds,
			StorageUsedBytes:  usedBytes,
			StorageLimitBytes: limitBytes,
		})
	}
	return MetricsSnapshot{Pods: pods}
}

// StopPodSandbox stops per-Pod dockerd and cleans up resources when a Pod stops.
func (p *Plugin) StopPodSandbox(_ context.Context, pod *api.PodSandbox) (retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("StopPodSandbox", time.Since(start), retErr)
	}()
	p.teardownPodBounded(pod, nil)
	return nil
}

// RemovePodSandbox ensures any remaining Pod Docker state is cleaned up before CSI unmount.
func (p *Plugin) RemovePodSandbox(_ context.Context, pod *api.PodSandbox) (retErr error) {
	start := time.Now()
	defer func() {
		p.Metrics.ObserveNRICallback("RemovePodSandbox", time.Since(start), retErr)
	}()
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

	var proxies []*PodProxy
	var stopWatches []func()
	for _, e := range entries {
		e.mu.Lock()
		if e.stopWatch != nil {
			stopWatches = append(stopWatches, e.stopWatch)
			e.stopWatch = nil
		}
		for _, att := range e.attachments {
			if att.proxy != nil {
				proxies = append(proxies, att.proxy)
			}
		}
		e.mu.Unlock()
	}
	for _, sw := range stopWatches {
		sw()
	}
	var wg sync.WaitGroup
	for _, px := range proxies {
		wg.Add(1)
		go func(proxy *PodProxy) {
			defer wg.Done()
			proxy.CloseListener()
		}(px)
	}
	wg.Wait()
}

func (p *Plugin) teardownPodBounded(pod *api.PodSandbox, cfg *ContainerConfig) {
	if pod == nil {
		return
	}
	p.mu.Lock()
	p.initMapsLocked()
	podKey := p.lookupPodKeyLocked(pod, cfg)
	if pod.GetId() != "" {
		if k, ok := p.keyBySandbox[pod.GetId()]; ok && k == podKey {
			delete(p.keyBySandbox, pod.GetId())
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
		st, ok := readPodState(filepath.Join(p.runtimeRoot(), podKey, "private"))
		if !ok {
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
	delete(p.activeEntries, entry)
	doneCh := make(chan struct{})
	p.tearingDown[podKey] = doneCh
	p.mu.Unlock()

	var proxies []*PodProxy
	entry.mu.Lock()
	entry.tornDown = true
	for _, att := range entry.attachments {
		if att.proxy != nil {
			proxies = append(proxies, att.proxy)
		}
	}
	st := entry.state
	stopWatch := entry.stopWatch
	entry.stopWatch = nil
	entry.mu.Unlock()
	if stopWatch != nil {
		stopWatch()
	}

	for _, px := range proxies {
		px.CloseListener()
	}

	go func() {
		defer func() {
			p.mu.Lock()
			delete(p.tearingDown, podKey)
			p.mu.Unlock()
			close(doneCh)
		}()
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
	if st.DockerdPID > 1 && p.dockerdAlive(&st) {
		p.terminateProcess(st.DockerdPID, 8*time.Second)
	}
	if pidBytes, err := os.ReadFile(filepath.Join(st.Policy.PrivateDir, "dockerd.pid")); err == nil {
		if filePID, pErr := strconv.Atoi(strings.TrimSpace(string(pidBytes))); pErr == nil && filePID > 1 && filePID != st.DockerdPID {
			if p.ProcessAliveFn != nil || pidInPodDockerDaemonCgroup(p.procRoot(), filePID, st.Policy.PodCgroup) {
				p.terminateProcess(filePID, 8*time.Second)
			}
		}
	}
	CleanupPodCgroups(p.cgroupRoot(), st.Policy.PodCgroup)
	if !st.NeverSpawned {
		// A dormant sandbox that never ran dockerd owns no containerd state.
		PurgeContainerdNamespace(p.containerdSock(), ContainerdNamespace(podKey))
	}

	podRuntimeDir := filepath.Join(p.runtimeRoot(), podKey)
	UnmountSubtree(podRuntimeDir)
	for attempt := range 5 {
		if err := os.RemoveAll(podRuntimeDir); err == nil || os.IsNotExist(err) {
			break
		}
		if attempt < 4 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	forgetPolicyHash(st.Policy.PrivateDir)
	ForgetRotateLock(filepath.Join(st.Policy.PrivateDir, "dockerd.log"))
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
	if p.Logf != nil || p.Logger != nil {
		proxy.Logf = p.logf
	}
	proxy.Metrics = p.Metrics
	proxy.Audit = p.Audit
	proxy.MeasureErrFn = func(cur Policy) (int64, error) {
		return MeasurePodStorageBytes(p.containerdSock(), cur.PodKey, cur.DataDir)
	}
	if p.StageBindFn != nil {
		proxy.StageBindFn = p.StageBindFn
	}
	if p.UnmountBindFn != nil {
		proxy.UnmountBindFn = p.UnmountBindFn
	}
	if p.ProxyReadyTimeout > 0 {
		proxy.readyTimeout = p.ProxyReadyTimeout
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
	emptyDir := filepath.Join(privateDir, "empty")
	if err := os.MkdirAll(emptyDir, 0o555); err != nil {
		return fmt.Errorf("docker-nri: mkdir %s: %w", emptyDir, err)
	}
	_ = os.Chmod(emptyDir, 0o555)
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

	return ContainerdTaskPID(p.containerdSock(), K8sContainerdNamespace, cid)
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

// policyHashes caches the SHA-256 of the last policy.json written per
// privateDir so hot-path state transitions only rewrite the small state.json.
var policyHashes sync.Map // privateDir -> [32]byte

func forgetPolicyHash(privateDir string) {
	if privateDir != "" {
		policyHashes.Delete(privateDir)
	}
}

// readPodState loads state.json plus its sibling policy.json (or the embedded
// v0.3 policy) from privateDir.
func readPodState(privateDir string) (PodState, bool) {
	var st PodState
	raw, err := os.ReadFile(filepath.Join(privateDir, "state.json"))
	if err != nil || json.Unmarshal(raw, &st) != nil {
		return PodState{}, false
	}
	if st.LegacyPolicy != nil {
		st.Policy = *st.LegacyPolicy
		st.LegacyPolicy = nil
	} else {
		polRaw, pErr := os.ReadFile(filepath.Join(privateDir, "policy.json"))
		if pErr != nil || json.Unmarshal(polRaw, &st.Policy) != nil {
			return PodState{}, false
		}
	}
	if st.Policy.PodKey == "" {
		st.Policy.PodKey = st.PodKey
	}
	return st, st.Policy.PodKey != ""
}

func writeStateFiles(privateDir string, st PodState) error {
	polBytes, err := json.Marshal(st.Policy)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(polBytes)
	if prev, ok := policyHashes.Load(privateDir); !ok || prev.([32]byte) != sum {
		if err := writeFileAtomic(filepath.Join(privateDir, "policy.json"), polBytes, 0o600); err != nil {
			policyHashes.Delete(privateDir)
			return err
		}
		policyHashes.Store(privateDir, sum)
	}
	st.PodKey = st.Policy.PodKey
	st.SandboxID = st.Policy.SandboxID
	st.LegacyPolicy = nil
	stBytes, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(privateDir, "state.json"), stBytes, 0o600)
}

// writeFileAtomic writes data to a unique temporary file beside dst and renames
// it into place, so concurrent writers never interleave on a shared ".tmp".
func writeFileAtomic(dst string, data []byte, perm fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// Process identity, attachment proxies, and derived pod policy helpers
// ---------------------------------------------------------------------------

// workloadAlive reports whether pid is alive and (when known) still the same
// process instance identified by its /proc/<pid>/stat starttime.
func (p *Plugin) workloadAlive(pid int, ticks uint64) bool {
	if pid <= 1 || !p.isProcessAlive(pid) {
		return false
	}
	return ticks == 0 || p.ProcessAliveFn != nil || ProcessMatches(p.procRoot(), pid, ticks)
}

func (p *Plugin) dockerdAlive(st *PodState) bool {
	return p.workloadAlive(st.DockerdPID, st.DockerdStartTicks)
}

// processIdentity captures the PID-reuse guard and host-mapped credentials of
// a workload process (falling back to the CRI user spec for credentials).
func (p *Plugin) processIdentity(pid int, ctr *api.Container) (ticks uint64, uid, gid uint32) {
	if pid > 1 {
		ticks, _ = ReadProcessStartTicks(p.procRoot(), pid)
		if u, g, ok := ReadProcessUIDGID(p.procRoot(), pid); ok {
			return ticks, u, g
		}
	}
	if ctr != nil {
		if u := ctr.GetUser(); u != nil {
			return ticks, u.GetUid(), u.GetGid()
		}
	}
	return ticks, 0, 0
}

// syncPodForbiddenPrefixes recomputes the Pod-wide forbidden bind prefixes:
// operator-configured prefixes plus every attachment's docker-nri mount path
// and adopted data-mount path, so no sibling can bind another's socket dir.
func syncPodForbiddenPrefixes(st *PodState, rc *RuntimeConfig) {
	out := make([]string, 0, len(rc.Policy.ForbiddenBindPrefixes)+2*len(st.Attachments)+2)
	add := func(v string) {
		if v == "" || v[0] != '/' {
			return
		}
		v = path.Clean(v)
		if v != "/" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	for _, v := range rc.Policy.ForbiddenBindPrefixes {
		add(v)
	}
	add(st.Policy.MountPath)
	add(st.Policy.DataMountPath)
	for _, att := range st.Attachments {
		add(att.MountPath)
		add(att.DataMountPath)
	}
	slices.Sort(out)
	st.Policy.ForbiddenBindPrefixes = out
}

type proxyPolicyUpdate struct {
	proxy *PodProxy
	pol   Policy
}

func applyProxyPolicyUpdates(updates []proxyPolicyUpdate) {
	for _, u := range updates {
		u.proxy.UpdatePolicy(u.pol)
	}
}

// newAttachmentProxy builds the guest-socket proxy for one attachment.
func (p *Plugin) newAttachmentProxy(entry *podEntry, podPol Policy, att ContainerAttachmentState, daemonSock string) *PodProxy {
	proxy := p.newConfiguredProxy(attachmentPolicy(podPol, att), att.GuestSock, daemonSock)
	proxy.BindsSubdir = att.BindsSubdir
	proxy.ShareCreateSlots(&entry.createSlots)
	proxy.ShareQuotaState(&entry.quotaState)
	proxy.QuotaGuestDirsFn = entry.guestDirsSnapshot
	proxy.OnDemandSpawn = p.makeOnDemandSpawnFn(entry)
	return proxy
}

// uniqueBindsSubdir returns a deterministic per-attachment staging directory
// name (stable across restarts so persisted bind host paths never change).
func uniqueBindsSubdir(ctrName string, existing map[string]*containerAttachment) string {
	tok := sanitizeContainerDirToken(ctrName)
	used := make(map[string]struct{}, len(existing))
	for name, att := range existing {
		if name != ctrName && att.state.BindsSubdir != "" {
			used[att.state.BindsSubdir] = struct{}{}
		}
	}
	if _, clash := used[tok]; !clash {
		return tok
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", tok, i)
		if _, clash := used[cand]; !clash {
			return cand
		}
	}
}

// discoverPodDevices unions GPU, driver-mount, and allowed-device discovery
// across every live attachment so a GPU visible only to a sibling container is
// never lost, and never borrows a dead container's PID.
func (p *Plugin) discoverPodDevices(entry *podEntry, pol Policy, allowed []string) ([]GPUDevice, []DriverMount, []AllowedDevice) {
	pids := []int{pol.WorkloadPID}
	entry.mu.Lock()
	for _, att := range entry.attachments {
		if att.state.PID > 1 && att.state.PID != pol.WorkloadPID && p.workloadAlive(att.state.PID, att.state.StartTicks) {
			pids = append(pids, att.state.PID)
		}
	}
	entry.mu.Unlock()
	slices.Sort(pids[1:])

	var (
		gpus    []GPUDevice
		mounts  []DriverMount
		devs    []AllowedDevice
		seenGPU = map[string]struct{}{}
		seenMnt = map[string]struct{}{}
		seenDev = map[string]struct{}{}
	)
	for _, pid := range pids {
		g, m := DiscoverPodGPU(p.procRoot(), p.hostRoot(), pid)
		for _, d := range g {
			if _, ok := seenGPU[d.HostPath]; !ok {
				seenGPU[d.HostPath] = struct{}{}
				gpus = append(gpus, d)
			}
		}
		for _, d := range m {
			if _, ok := seenMnt[d.ContainerPath]; !ok {
				seenMnt[d.ContainerPath] = struct{}{}
				mounts = append(mounts, d)
			}
		}
		for _, d := range DiscoverPodExtraDevices(p.procRoot(), p.hostRoot(), pid, allowed) {
			if _, ok := seenDev[d.HostPath]; !ok {
				seenDev[d.HostPath] = struct{}{}
				devs = append(devs, d)
			}
		}
	}
	return gpus, mounts, devs
}

// pidInPodDockerDaemonCgroup reports whether pid's /proc/<pid>/cgroup
// places it inside this Pod's docker-daemon subtree, verifying identity before
// signalling an auxiliary PID read from dockerd.pid.
func pidInPodDockerDaemonCgroup(procRoot string, pid int, podCgroup string) bool {
	if pid <= 1 || strings.TrimSpace(podCgroup) == "" || podCgroup == "/" {
		return false
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	raw, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cgroup"))
	if err != nil {
		return false
	}
	want := path.Join(podCgroup, "docker-daemon")
	for line := range strings.SplitSeq(string(raw), "\n") {
		idx := strings.LastIndexByte(line, ':')
		if idx < 0 {
			continue
		}
		cg := path.Clean(strings.TrimSpace(line[idx+1:]))
		if cg == want || strings.HasPrefix(cg, want+"/") {
			return true
		}
	}
	return false
}

// watchDockerd arms an event-driven exit watcher on dockerd so crashes are
// handled immediately instead of on the next maintenance tick.
func (p *Plugin) watchDockerd(entry *podEntry, pid int, ticks uint64) {
	if pid <= 1 || p.ProcessAliveFn != nil {
		return
	}
	stop, err := WatchProcessExit(pid, ticks, func() {
		rc := p.runtimeConfig()
		p.maintainOnePod(entry, time.Now(), rc, rc.EffectiveWatchdogWindow(), rc.EffectiveWatchdogMaxRestarts())
	})
	if err != nil {
		return
	}
	entry.mu.Lock()
	stillCurrent := entry.started && entry.state.DockerdPID == pid && entry.state.DockerdStartTicks == ticks
	if !stillCurrent {
		entry.mu.Unlock()
		stop()
		return
	}
	prev := entry.stopWatch
	entry.stopWatch = stop
	entry.mu.Unlock()
	if prev != nil {
		prev()
	}
}
