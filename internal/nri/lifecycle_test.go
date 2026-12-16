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
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
)

func newShortTempDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type daemonServerTracker struct {
	mu    sync.Mutex
	stops []func()
}

func newDaemonServerTracker(t *testing.T) *daemonServerTracker {
	t.Helper()
	tr := &daemonServerTracker{}
	t.Cleanup(tr.CloseAll)
	return tr
}

func (tr *daemonServerTracker) Start(daemonSock string) (func(), error) {
	_ = os.Remove(daemonSock)
	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		return nil, fmt.Errorf("listen mock daemon %s: %w", daemonSock, err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_ping" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/containers/json") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
			return
		}
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	stopFn := func() { _ = srv.Close() }
	tr.mu.Lock()
	tr.stops = append(tr.stops, stopFn)
	tr.mu.Unlock()
	return stopFn, nil
}

func (tr *daemonServerTracker) CloseAll() {
	tr.mu.Lock()
	stops := append([]func(){}, tr.stops...)
	tr.stops = nil
	tr.mu.Unlock()
	for _, fn := range stops {
		fn()
	}
}

func getAttachmentProxy(entry *podEntry, name string) *PodProxy {
	entry.mu.Lock()
	defer entry.mu.Unlock()
	if att := entry.attachments[name]; att != nil {
		return att.proxy
	}
	return nil
}

func setTestContainerUser(ctr *api.Container, uid, gid uint32) {
	rv := reflect.ValueOf(ctr).Elem()
	uf := rv.FieldByName("User")
	if !uf.IsValid() || uf.Kind() != reflect.Ptr || !uf.CanSet() {
		return
	}
	uVal := reflect.New(uf.Type().Elem())
	elem := uVal.Elem()
	if f := elem.FieldByName("Uid"); f.IsValid() && f.CanSet() {
		switch f.Kind() {
		case reflect.Uint32, reflect.Uint64, reflect.Uint:
			f.SetUint(uint64(uid))
		case reflect.Int32, reflect.Int64, reflect.Int:
			f.SetInt(int64(uid))
		}
	}
	if f := elem.FieldByName("Gid"); f.IsValid() && f.CanSet() {
		switch f.Kind() {
		case reflect.Uint32, reflect.Uint64, reflect.Uint:
			f.SetUint(uint64(gid))
		case reflect.Int32, reflect.Int64, reflect.Int:
			f.SetInt(int64(gid))
		}
	}
	uf.Set(uVal)
}

func newTestLinuxResources(memLimit, cpuQuota int64, cpuPeriod uint64, pidsLimit int64) *api.LinuxResources {
	res := &api.LinuxResources{}
	if memLimit != 0 {
		res.Memory = &api.LinuxMemory{Limit: &api.OptionalInt64{Value: memLimit}}
	}
	if cpuQuota != 0 || cpuPeriod != 0 {
		cpu := &api.LinuxCPU{}
		if cpuQuota != 0 {
			cpu.Quota = &api.OptionalInt64{Value: cpuQuota}
		}
		if cpuPeriod != 0 {
			cpu.Period = &api.OptionalUInt64{Value: cpuPeriod}
		}
		res.Cpu = cpu
	}
	if pidsLimit != 0 {
		rv := reflect.ValueOf(res).Elem()
		if pf := rv.FieldByName("Pids"); pf.IsValid() && pf.Kind() == reflect.Ptr && pf.CanSet() {
			pVal := reflect.New(pf.Type().Elem())
			elem := pVal.Elem()
			if vf := elem.FieldByName("Value"); vf.IsValid() && vf.Kind() == reflect.Int64 && vf.CanSet() {
				vf.SetInt(pidsLimit)
			} else if lf := elem.FieldByName("Limit"); lf.IsValid() && lf.CanSet() {
				if lf.Kind() == reflect.Int64 {
					lf.SetInt(pidsLimit)
				} else if lf.Kind() == reflect.Ptr {
					opt := reflect.ValueOf(&api.OptionalInt64{Value: pidsLimit})
					if opt.Type().AssignableTo(lf.Type()) {
						lf.Set(opt)
					}
				}
			}
			pf.Set(pVal)
		}
	}
	return res
}

func setupSyntheticProcAndCgroup(t *testing.T, root string, pid int, podRel, ctrRel string, memBytes, cpuQuota int64, cpuPeriod uint64, pidsMax int64) (procRoot, cgRoot string) {
	t.Helper()
	procRoot = filepath.Join(root, "proc")
	cgRoot = filepath.Join(root, "cgroup")

	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(pidDir, "root", "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctrDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrRel, "/"))
	if err := os.MkdirAll(ctrDir, 0o755); err != nil {
		t.Fatal(err)
	}
	podDir := filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"))
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::"+ctrRel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(podDir, "memory.max"), []byte("max\n"), 0o644)
	_ = os.WriteFile(filepath.Join(podDir, "cpu.max"), []byte("max 100000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(podDir, "pids.max"), []byte("max\n"), 0o644)

	if memBytes > 0 {
		_ = os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte(strconv.FormatInt(memBytes, 10)+"\n"), 0o644)
	}
	if cpuQuota > 0 && cpuPeriod > 0 {
		_ = os.WriteFile(filepath.Join(ctrDir, "cpu.max"), []byte(strconv.FormatInt(cpuQuota, 10)+" "+strconv.FormatUint(cpuPeriod, 10)+"\n"), 0o644)
	}
	if pidsMax > 0 {
		_ = os.WriteFile(filepath.Join(ctrDir, "pids.max"), []byte(strconv.FormatInt(pidsMax, 10)+"\n"), 0o644)
	}
	return procRoot, cgRoot
}

func readDaemonStatusFile(t *testing.T, guestDir string) (DaemonStatus, bool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(guestDir, StatusFilename))
	if err != nil {
		return DaemonStatus{}, false
	}
	var st DaemonStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return DaemonStatus{}, false
	}
	return st, true
}

func TestLifecycleLazyStartSpawnsOnFirstRequestAndUpdatesStatus(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-lazy-")
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 4001,
		"/kubepods.slice/pod-lazy.slice", "/kubepods.slice/pod-lazy.slice/devbox.scope",
		4<<30, 400000, 100000, 8192)

	tracker := newDaemonServerTracker(t)
	var mu sync.Mutex
	alivePIDs := map[int]bool{4001: true}
	var spawnCount atomic.Int32

	metrics := NewMetrics("0.3.0")
	var auditBuf syncBuffer
	p := &Plugin{
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		HostRoot:       filepath.Join(dir, "host"),
		LXCFSRoot:      "-",
		Metrics:        metrics,
		Audit:          &AuditLogger{Logger: NewLogger("info", "json", &auditBuf), Enabled: true},
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			spawnCount.Add(1)
			if _, err := tracker.Start(daemonSock); err != nil {
				return 0, err
			}
			mu.Lock()
			alivePIDs[10001] = true
			mu.Unlock()
			return 10001, nil
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-lazy",
		Uid:       "uid-lazy-1",
		Namespace: "default",
		Name:      "lazy-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":     "/run/devbox-docker",
			AnnotationLazyStartPrefix + "devbox": "true",
		},
	}
	ctr := &api.Container{Id: "ctr-lazy", Name: "devbox", Pid: 4001}

	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil {
		t.Fatalf("CreateContainer() error = %v", err)
	}
	guestDir := adj.Mounts[0].Source
	guestSock := filepath.Join(guestDir, "docker.sock")

	if err := p.PostCreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatalf("PostCreateContainer() error = %v", err)
	}
	if err := p.StartContainer(context.Background(), pod, ctr); err != nil {
		t.Fatalf("StartContainer() error = %v", err)
	}
	if err := p.PostStartContainer(context.Background(), pod, ctr); err != nil {
		t.Fatalf("PostStartContainer() error = %v", err)
	}

	time.Sleep(40 * time.Millisecond)
	if spawnCount.Load() != 0 {
		t.Fatalf("expected 0 spawns under lazy-start, got %d", spawnCount.Load())
	}

	st, ok := readDaemonStatusFile(t, guestDir)
	if !ok || st.State != "idle" || !st.LazyStart || st.DockerdAlive {
		t.Fatalf("unexpected lazy status.json before request: (%+v, ok=%t)", st, ok)
	}

	// First request on guest docker.sock triggers OnDemandSpawn and succeeds.
	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)
	resp, err := client.Get("http://docker/_ping")
	if err != nil {
		t.Fatalf("GET /_ping error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lazy /_ping status = %d, want 200", resp.StatusCode)
	}
	if spawnCount.Load() != 1 {
		t.Fatalf("spawnCount = %d, want 1", spawnCount.Load())
	}

	waitUntil(t, 2*time.Second, func() bool {
		cur, ok := readDaemonStatusFile(t, guestDir)
		return ok && cur.State == "ready" && cur.DockerdAlive && cur.DockerdPID == 10001
	}, "status.json did not transition to ready after lazy spawn")

	mw := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	mBody := mw.Body.String()
	if !strings.Contains(mBody, `docker_nri_daemon_spawns_total{trigger="lazy",result="ok"} 1`) ||
		!strings.Contains(mBody, `docker_nri_daemon_ready_duration_seconds_count 1`) {
		t.Fatalf("missing lazy spawn metrics:\n%s", mBody)
	}

	// DefaultLazyStart=true with annotation lazy-start.<c>=false spawns eagerly.
	rc := DefaultRuntimeConfig()
	rc.Lifecycle.DefaultLazyStart = true
	var eagerSpawns atomic.Int32
	pEager := &Plugin{
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run-eager"),
		DataRoot:       filepath.Join(dir, "data-eager"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		Config:         rc,
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool { return pid == 4001 || pid == 10002 },
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			eagerSpawns.Add(1)
			if _, err := tracker.Start(daemonSock); err != nil {
				return 0, err
			}
			return 10002, nil
		},
	}
	t.Cleanup(pEager.CloseListenersGracefully)
	podEager := &api.PodSandbox{
		Id:        "sbx-eager",
		Uid:       "uid-eager-1",
		Namespace: "default",
		Name:      "eager-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":     "/run/devbox-docker",
			AnnotationLazyStartPrefix + "devbox": "false",
		},
	}
	if _, _, err := pEager.CreateContainer(context.Background(), podEager, ctr); err != nil {
		t.Fatalf("CreateContainer(eager override) error = %v", err)
	}
	if err := pEager.PostCreateContainer(context.Background(), podEager, ctr); err != nil {
		t.Fatalf("PostCreateContainer(eager override) error = %v", err)
	}
	waitUntil(t, 2*time.Second, func() bool {
		return eagerSpawns.Load() == 1
	}, "expected lazy-start=false to override DefaultLazyStart=true")
}

func TestLifecycleIdleAutoStopAndTransparentReWake(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-idle-")
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 4101,
		"/kubepods.slice/pod-idle.slice", "/kubepods.slice/pod-idle.slice/devbox.scope",
		4<<30, 400000, 100000, 8192)

	tracker := newDaemonServerTracker(t)
	var mu sync.Mutex
	alivePIDs := map[int]bool{4101: true}
	var terminated []int
	var stopDaemonSrv func()
	var hasRunning atomic.Bool
	var spawnCount atomic.Int32
	nextPID := 11000

	metrics := NewMetrics("0.3.0")
	var auditBuf syncBuffer
	p := &Plugin{
		Config:         eagerTestRuntimeConfig(),
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		Metrics:        metrics,
		Audit:          &AuditLogger{Logger: NewLogger("info", "json", &auditBuf), Enabled: true},
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		TerminateFn: func(pid int, _ time.Duration) {
			mu.Lock()
			delete(alivePIDs, pid)
			terminated = append(terminated, pid)
			fn := stopDaemonSrv
			mu.Unlock()
			if fn != nil {
				fn()
			}
		},
		HasRunningContainersFn: func(string) (bool, error) {
			return hasRunning.Load(), nil
		},
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			spawnCount.Add(1)
			fn, err := tracker.Start(daemonSock)
			if err != nil {
				return 0, err
			}
			mu.Lock()
			nextPID++
			pid := nextPID
			alivePIDs[pid] = true
			stopDaemonSrv = fn
			mu.Unlock()
			return pid, nil
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-idle",
		Uid:       "uid-idle-1",
		Namespace: "default",
		Name:      "idle-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":       "/run/devbox-docker",
			AnnotationIdleTimeoutPrefix + "devbox": "25ms",
		},
	}
	ctr := &api.Container{Id: "ctr-idle", Name: "devbox", Pid: 4101}
	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil {
		t.Fatal(err)
	}
	guestDir := adj.Mounts[0].Source
	guestSock := filepath.Join(guestDir, "docker.sock")

	if err := p.PostCreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatal(err)
	}

	p.mu.Lock()
	entry := p.podsByKey["uid-idle-1"]
	p.mu.Unlock()
	waitUntil(t, 2*time.Second, func() bool {
		px := getAttachmentProxy(entry, "devbox")
		return px != nil && px.IsReady()
	}, "eager dockerd proxy did not become ready")

	// 1. When running containers exist, idle auto-stop MUST NOT stop dockerd.
	hasRunning.Store(true)
	p.RunMaintenanceOnce(time.Now().Add(time.Minute))
	mu.Lock()
	gotTermWhileRunning := append([]int(nil), terminated...)
	mu.Unlock()
	if len(gotTermWhileRunning) != 0 || !getAttachmentProxy(entry, "devbox").IsReady() {
		t.Fatalf("daemon stopped despite running containers: terminated=%v", gotTermWhileRunning)
	}

	// 2. When 0 running containers exist and idle timeout elapsed, stop dockerd and reset readiness.
	hasRunning.Store(false)
	p.RunMaintenanceOnce(time.Now().Add(2 * time.Minute))

	mu.Lock()
	gotTerm := append([]int(nil), terminated...)
	mu.Unlock()
	if len(gotTerm) != 1 || gotTerm[0] != 11001 {
		t.Fatalf("terminated PIDs = %v, want [11001]", gotTerm)
	}
	if getAttachmentProxy(entry, "devbox").IsReady() {
		t.Fatal("proxy should not be ready after idle auto-stop")
	}
	st, ok := readDaemonStatusFile(t, guestDir)
	if !ok || st.State != "idle" || st.DockerdAlive {
		t.Fatalf("unexpected status.json after idle stop: (%+v, ok=%t)", st, ok)
	}

	mw := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(mw.Body.String(), "docker_nri_daemon_idle_stops_total 1\n") {
		t.Fatalf("missing idle_stops metric:\n%s", mw.Body.String())
	}
	if !strings.Contains(auditBuf.String(), `"action":"daemon_idle"`) {
		t.Fatalf("missing daemon_idle audit log: %s", auditBuf.String())
	}

	// 3. Subsequent request transparently wakes dockerd again.
	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)
	resp, err := client.Get("http://docker/_ping")
	if err != nil {
		t.Fatalf("wake GET /_ping error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || spawnCount.Load() != 2 || !getAttachmentProxy(entry, "devbox").IsReady() {
		t.Fatalf("transparent wake failed: status=%d spawnCount=%d ready=%t",
			resp.StatusCode, spawnCount.Load(), getAttachmentProxy(entry, "devbox").IsReady())
	}
}

func TestLifecycleWatchdogRestartsAndThrottlesAtMaxRestarts(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-wd-")
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 4201,
		"/kubepods.slice/pod-wd.slice", "/kubepods.slice/pod-wd.slice/devbox.scope",
		4<<30, 400000, 100000, 8192)

	rc := DefaultRuntimeConfig()
	rc.Lifecycle.WatchdogMaxRestarts = 2
	rc.Lifecycle.DefaultLazyStart = false
	rc.Lifecycle.WatchdogWindow = "5m"

	tracker := newDaemonServerTracker(t)
	var mu sync.Mutex
	alivePIDs := map[int]bool{4201: true}
	var spawnCount atomic.Int32
	nextPID := 20000

	metrics := NewMetrics("0.3.0")
	var auditBuf syncBuffer
	p := &Plugin{
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		Config:         rc,
		Metrics:        metrics,
		Audit:          &AuditLogger{Logger: NewLogger("info", "json", &auditBuf), Enabled: true},
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			spawnCount.Add(1)
			if _, err := tracker.Start(daemonSock); err != nil {
				return 0, err
			}
			mu.Lock()
			nextPID++
			pid := nextPID
			alivePIDs[pid] = true
			mu.Unlock()
			return pid, nil
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-wd",
		Uid:       "uid-wd-1",
		Namespace: "default",
		Name:      "wd-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox": "/run/devbox-docker",
		},
	}
	ctr := &api.Container{Id: "ctr-wd", Name: "devbox", Pid: 4201}
	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil {
		t.Fatal(err)
	}
	guestDir := adj.Mounts[0].Source
	if err := p.PostCreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatal(err)
	}

	p.mu.Lock()
	entry := p.podsByKey["uid-wd-1"]
	p.mu.Unlock()
	waitUntil(t, 2*time.Second, func() bool {
		entry.mu.Lock()
		defer entry.mu.Unlock()
		return entry.started && !entry.spawning && entry.state.DockerdPID == 20001
	}, "initial dockerd did not start")

	t0 := time.Now()
	// Crash #1 -> watchdog restarts to 20002.
	mu.Lock()
	delete(alivePIDs, 20001)
	mu.Unlock()
	p.RunMaintenanceOnce(t0)
	waitUntil(t, 2*time.Second, func() bool {
		entry.mu.Lock()
		defer entry.mu.Unlock()
		return spawnCount.Load() == 2 && !entry.spawning && entry.state.DockerdPID == 20002
	}, "watchdog restart #1 did not complete")

	// Crash #2 -> watchdog restarts to 20003.
	mu.Lock()
	delete(alivePIDs, 20002)
	mu.Unlock()
	p.RunMaintenanceOnce(t0.Add(time.Second))
	waitUntil(t, 2*time.Second, func() bool {
		entry.mu.Lock()
		defer entry.mu.Unlock()
		return spawnCount.Load() == 3 && !entry.spawning && entry.state.DockerdPID == 20003
	}, "watchdog restart #2 did not complete")

	// Crash #3 within window -> throttled at WatchdogMaxRestarts=2, marked failed!
	mu.Lock()
	delete(alivePIDs, 20003)
	mu.Unlock()
	p.RunMaintenanceOnce(t0.Add(2 * time.Second))
	time.Sleep(30 * time.Millisecond)
	if spawnCount.Load() != 3 {
		t.Fatalf("watchdog exceeded WatchdogMaxRestarts: spawnCount=%d, want 3", spawnCount.Load())
	}

	st, ok := readDaemonStatusFile(t, guestDir)
	if !ok || st.State != "failed" || st.LastError == "" {
		t.Fatalf("expected failed status.json after watchdog exhaustion, got (%+v, ok=%t)", st, ok)
	}

	mw := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(mw.Body.String(), "docker_nri_daemon_restarts_total 2\n") {
		t.Fatalf("expected 2 daemon restarts in metrics:\n%s", mw.Body.String())
	}
	if !strings.Contains(auditBuf.String(), `"reason":"max_restarts_exceeded"`) {
		t.Fatalf("expected max_restarts_exceeded in audit log: %s", auditBuf.String())
	}
}

func TestLifecycleMultiContainerSamePodSharingAndRecovery(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-mc-")
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 5001,
		"/kubepods.slice/pod-mc.slice", "/kubepods.slice/pod-mc.slice/devbox.scope",
		8<<30, 800000, 100000, 8192)
	if err := os.MkdirAll(filepath.Join(procRoot, "5002", "root", "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(procRoot, "5002", "cgroup"), []byte("0::/kubepods.slice/pod-mc.slice/devbox.scope\n"), 0o644)

	tracker := newDaemonServerTracker(t)
	var mu sync.Mutex
	alivePIDs := map[int]bool{5001: true, 5002: true}
	var terminated []int
	var spawnCount atomic.Int32

	metrics := NewMetrics("0.3.0")
	p := &Plugin{
		Config:         eagerTestRuntimeConfig(),
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		Metrics:        metrics,
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		TerminateFn: func(pid int, _ time.Duration) {
			mu.Lock()
			delete(alivePIDs, pid)
			terminated = append(terminated, pid)
			mu.Unlock()
		},
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			spawnCount.Add(1)
			if _, err := tracker.Start(daemonSock); err != nil {
				return 0, err
			}
			mu.Lock()
			alivePIDs[30001] = true
			mu.Unlock()
			return 30001, nil
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-mc",
		Uid:       "uid-mc-1",
		Namespace: "team-mc",
		Name:      "mc-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":  "/run/devbox-docker",
			AnnotationMountPrefix + "sidecar": "/run/sidecar-docker",
		},
	}
	ctr1 := &api.Container{Id: "cid-1", Name: "devbox", Pid: 5001}
	ctr2 := &api.Container{Id: "cid-2", Name: "sidecar", Pid: 5002}

	adj1, _, err := p.CreateContainer(context.Background(), pod, ctr1)
	if err != nil {
		t.Fatalf("CreateContainer(ctr1) error = %v", err)
	}
	adj2, _, err := p.CreateContainer(context.Background(), pod, ctr2)
	if err != nil {
		t.Fatalf("CreateContainer(ctr2) error = %v", err)
	}
	guestDir1 := adj1.Mounts[0].Source
	guestDir2 := adj2.Mounts[0].Source
	if guestDir1 == guestDir2 || !strings.HasSuffix(guestDir1, "/guest") || !strings.HasSuffix(guestDir2, "/guest-sidecar") {
		t.Fatalf("unexpected multi-container guestDirs: %q vs %q", guestDir1, guestDir2)
	}

	envMap := func(adj *api.ContainerAdjustment) map[string]string {
		out := map[string]string{}
		for _, kv := range adj.Env {
			out[kv.Key] = kv.Value
		}
		return out
	}
	e1 := envMap(adj1)
	e2 := envMap(adj2)
	if e1["DOCKER_NRI_CLI_PLUGINS_DIR"] != "/run/devbox-docker/cli-plugins" ||
		e2["DOCKER_NRI_CLI_PLUGINS_DIR"] != "/run/sidecar-docker/cli-plugins" ||
		e2["DOCKER_HOST"] != "unix:///run/sidecar-docker/docker.sock" {
		t.Fatalf("unexpected multi-container env injection: e1=%v e2=%v", e1, e2)
	}

	_ = p.PostCreateContainer(context.Background(), pod, ctr1)
	_ = p.PostCreateContainer(context.Background(), pod, ctr2)

	p.mu.Lock()
	entry := p.podsByKey["uid-mc-1"]
	p.mu.Unlock()
	waitUntil(t, 2*time.Second, func() bool {
		px1 := getAttachmentProxy(entry, "devbox")
		px2 := getAttachmentProxy(entry, "sidecar")
		return px1 != nil && px2 != nil && px1.IsReady() && px2.IsReady()
	}, "both attachment proxies did not become ready")

	if spawnCount.Load() != 1 {
		t.Fatalf("expected 1 shared dockerd spawn, got %d", spawnCount.Load())
	}
	if getAttachmentProxy(entry, "devbox").BindsSubdir != "devbox" ||
		getAttachmentProxy(entry, "sidecar").BindsSubdir != "sidecar" {
		t.Fatalf("unexpected BindsSubdirs: devbox=%q sidecar=%q",
			getAttachmentProxy(entry, "devbox").BindsSubdir,
			getAttachmentProxy(entry, "sidecar").BindsSubdir)
	}
	if bd := getAttachmentProxy(entry, "sidecar").PolicySnapshot().BindsDir; filepath.Base(bd) != "sidecar" {
		t.Fatalf("sidecar BindsDir = %q, want per-attachment subdir", bd)
	}

	// Both guest sockets reach the shared daemon.
	for _, sock := range []string{filepath.Join(guestDir1, "docker.sock"), filepath.Join(guestDir2, "docker.sock")} {
		c, closeIdle := newUnixHTTPClient(sock)
		resp, gErr := c.Get("http://docker/_ping")
		closeIdle()
		if gErr != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /_ping on %s failed: (%v, %v)", sock, resp, gErr)
		}
		_ = resp.Body.Close()
	}

	// Stop ctr1: promotes ctr2 into Policy and keeps shared dockerd alive!
	mu.Lock()
	delete(alivePIDs, 5001)
	mu.Unlock()
	if _, err := p.StopContainer(context.Background(), pod, ctr1); err != nil {
		t.Fatalf("StopContainer(ctr1) error = %v", err)
	}
	mu.Lock()
	termAfterCtr1 := len(terminated)
	mu.Unlock()
	if termAfterCtr1 != 0 {
		t.Fatalf("shared dockerd terminated prematurely after ctr1 exit: %v", terminated)
	}
	entry.mu.Lock()
	promotedPol := entry.state.Policy
	remainingAttCount := len(entry.attachments)
	entry.mu.Unlock()
	if remainingAttCount != 1 || promotedPol.ContainerName != "sidecar" || promotedPol.ContainerID != "cid-2" || promotedPol.WorkloadPID != 5002 {
		t.Fatalf("promotion failed after ctr1 stop: count=%d pol=%+v", remainingAttCount, promotedPol)
	}

	// Simulate DaemonSet restart: recoverFromDisk recovers remaining sidecar attachment.
	p.CloseListenersGracefully()
	p2 := &Plugin{
		HostOptDir:  filepath.Join(dir, "opt"),
		RuntimeRoot: filepath.Join(dir, "run"),
		DataRoot:    filepath.Join(dir, "data"),
		ProcRoot:    procRoot,
		CgroupRoot:  cgRoot,
		LXCFSRoot:   "-",
		Metrics:     NewMetrics("0.3.0"),
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		TerminateFn: func(pid int, _ time.Duration) {
			mu.Lock()
			delete(alivePIDs, pid)
			terminated = append(terminated, pid)
			mu.Unlock()
		},
	}
	t.Cleanup(p2.CloseListenersGracefully)
	if _, err := p2.Synchronize(context.Background(), []*api.PodSandbox{pod}, []*api.Container{ctr2}); err != nil {
		t.Fatalf("Synchronize(recovery) error = %v", err)
	}
	p2.mu.Lock()
	recEntry := p2.podsByKey["uid-mc-1"]
	p2.mu.Unlock()
	if recEntry == nil || getAttachmentProxy(recEntry, "sidecar") == nil {
		t.Fatalf("recoverFromDisk did not recover sidecar attachment: %+v", recEntry)
	}
	waitUntil(t, 2*time.Second, func() bool {
		px := getAttachmentProxy(recEntry, "sidecar")
		return px != nil && px.IsReady()
	}, "recovered sidecar proxy did not become ready")

	c2, closeIdle2 := newUnixHTTPClient(filepath.Join(guestDir2, "docker.sock"))
	t.Cleanup(closeIdle2)
	resp2, err := c2.Get("http://docker/_ping")
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("recovered guest-sidecar socket failed: (%v, %v)", resp2, err)
	}
	_ = resp2.Body.Close()

	// Stop ctr2 (last container): tears down the Pod sandbox and terminates dockerd.
	mu.Lock()
	delete(alivePIDs, 5002)
	mu.Unlock()
	if _, err := p2.StopContainer(context.Background(), pod, ctr2); err != nil {
		t.Fatalf("StopContainer(ctr2) error = %v", err)
	}
	mu.Lock()
	gotTerm := append([]int(nil), terminated...)
	mu.Unlock()
	if len(gotTerm) != 1 || gotTerm[0] != 30001 {
		t.Fatalf("expected dockerd 30001 terminated on last container stop, got %v", gotTerm)
	}
}

func TestLifecycleNonRootUserGovernanceEnvAndPolicyFiles(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-gov-")
	procRoot := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(procRoot, "6001", "root", "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(procRoot, "6001", "root", "etc", "hosts"),
		[]byte("127.0.0.1 localhost\n10.96.2.10 redis.internal\n"), 0o644)

	rc := DefaultRuntimeConfig()
	rc.Storage.MaxLimit = "20Gi"
	rc.Policy.AllowedNamespaces = []string{"dev-*"}
	rc.Policy.DeniedNamespaces = []string{"dev-blocked"}
	rc.Daemon.HTTPProxy = "http://cluster-proxy:3128"

	metrics := NewMetrics("0.3.0")
	var auditBuf syncBuffer
	p := &Plugin{
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		LXCFSRoot:      "-",
		Config:         rc,
		Metrics:        metrics,
		Audit:          &AuditLogger{Logger: NewLogger("info", "json", &auditBuf), Enabled: true},
		PrepareGuestFn: func(_, _ string) error { return nil },
	}
	t.Cleanup(p.CloseListenersGracefully)

	// 1. Denied namespace rejects opted-in container, allows non-opted-in container.
	deniedPod := &api.PodSandbox{
		Id:        "sbx-den",
		Uid:       "uid-den",
		Namespace: "dev-blocked",
		Name:      "bad-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox": "/run/devbox-docker",
		},
	}
	if _, _, err := p.CreateContainer(context.Background(), deniedPod, &api.Container{Id: "c1", Name: "devbox"}); err == nil {
		t.Fatal("expected denied namespace to reject opted-in container")
	}
	nonOptedPod := &api.PodSandbox{
		Id:        "sbx-nonopt",
		Uid:       "uid-nonopt",
		Namespace: "dev-blocked",
		Name:      "coredns",
	}
	if adj, _, err := p.CreateContainer(context.Background(), nonOptedPod, &api.Container{Id: "c2", Name: "coredns"}); err != nil || adj != nil {
		t.Fatalf("non-opted-in container in denied namespace should pass through, got (%v, %v)", adj, err)
	}

	// 2. Storage limit exceeding MaxLimit rejected with policy denial metric.
	overCapPod := &api.PodSandbox{
		Id:        "sbx-cap",
		Uid:       "uid-cap",
		Namespace: "dev-team",
		Name:      "cap-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":        "/run/devbox-docker",
			AnnotationStorageLimitPrefix + "devbox": "30Gi",
		},
	}
	if _, _, err := p.CreateContainer(context.Background(), overCapPod, &api.Container{Id: "c3", Name: "devbox"}); err == nil {
		t.Fatal("expected over-max storage limit to be rejected")
	}

	// 3. Non-root ctr.GetUser() auto-populates SocketUID/GID, CLI plugins env, ProxyEnv, and PodExtraHosts.
	okPod := &api.PodSandbox{
		Id:        "sbx-ok",
		Uid:       "uid-nonroot",
		Namespace: "dev-team",
		Name:      "nonroot-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":     "/run/devbox-docker",
			AnnotationLazyStartPrefix + "devbox": "true",
		},
	}
	okCtr := &api.Container{
		Id:   "ctr-nr",
		Name: "devbox",
		Pid:  6001,
		Env:  []string{"HTTPS_PROXY=http://pod-https:8443", "NO_PROXY=.svc.cluster.local"},
	}
	setTestContainerUser(okCtr, 1000, 2000)

	adj, _, err := p.CreateContainer(context.Background(), okPod, okCtr)
	if err != nil {
		t.Fatalf("CreateContainer(nonroot) error = %v", err)
	}
	hasPluginEnv := false
	for _, kv := range adj.Env {
		if kv.Key == "DOCKER_NRI_CLI_PLUGINS_DIR" && kv.Value == "/run/devbox-docker/cli-plugins" {
			hasPluginEnv = true
		}
	}
	if !hasPluginEnv {
		t.Fatalf("missing DOCKER_NRI_CLI_PLUGINS_DIR in %+v", adj.Env)
	}

	if err := p.PostCreateContainer(context.Background(), okPod, okCtr); err != nil {
		t.Fatal(err)
	}
	polBytes, err := os.ReadFile(filepath.Join(dir, "run", "uid-nonroot", "private", "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pol Policy
	if err := json.Unmarshal(polBytes, &pol); err != nil {
		t.Fatal(err)
	}
	if pol.SocketUID == nil || *pol.SocketUID != 1000 || pol.SocketGID == nil || *pol.SocketGID != 2000 {
		t.Fatalf("expected SocketUID=1000 SocketGID=2000 from ctr.GetUser(), got (%v, %v)", pol.SocketUID, pol.SocketGID)
	}
	joinedProxy := strings.Join(pol.ProxyEnv, "\n")
	if !strings.Contains(joinedProxy, "HTTP_PROXY=http://cluster-proxy:3128") ||
		!strings.Contains(joinedProxy, "HTTPS_PROXY=http://pod-https:8443") ||
		!strings.Contains(joinedProxy, "localhost,127.0.0.1") {
		t.Fatalf("unexpected persisted ProxyEnv: %v", pol.ProxyEnv)
	}
	if len(pol.PodExtraHosts) != 1 || pol.PodExtraHosts[0] != "redis.internal:10.96.2.10" {
		t.Fatalf("unexpected PodExtraHosts: %v", pol.PodExtraHosts)
	}

	// Explicit socket-uid annotation takes precedence over ctr.GetUser().
	overridePod := &api.PodSandbox{
		Id:        "sbx-ovr",
		Uid:       "uid-ovr",
		Namespace: "dev-team",
		Name:      "ovr-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":     "/run/devbox-docker",
			AnnotationSocketUIDPrefix + "devbox": "3000",
			AnnotationLazyStartPrefix + "devbox": "true",
		},
	}
	if _, _, err := p.CreateContainer(context.Background(), overridePod, okCtr); err != nil {
		t.Fatalf("CreateContainer(override socket-uid) error = %v", err)
	}
	p.mu.Lock()
	ovrEntry := p.podsByKey["uid-ovr"]
	p.mu.Unlock()
	ovrPol := getAttachmentProxy(ovrEntry, "devbox").PolicySnapshot()
	// C3: socket-uid and socket-gid fall back independently, so the explicit
	// uid wins while the gid still follows the container's CRI user.
	if ovrPol.SocketUID == nil || *ovrPol.SocketUID != 3000 || ovrPol.SocketGID == nil || *ovrPol.SocketGID != int(okCtr.GetUser().GetGid()) {
		t.Fatalf("explicit socket-uid should override ctr.GetUser(): uid=%v gid=%v", ovrPol.SocketUID, ovrPol.SocketGID)
	}

	mw := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	mBody := mw.Body.String()
	if !strings.Contains(mBody, `docker_nri_policy_denials_total{reason="namespace_denied"} 1`) ||
		!strings.Contains(mBody, `docker_nri_policy_denials_total{reason="storage_limit"} 1`) {
		t.Fatalf("unexpected policy denial metrics:\n%s", mBody)
	}
}

func TestLifecycleInPlacePodResizeAndSyncPodCgroupLimits(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 7001,
		"/kubepods.slice/pod-resize.slice", "/kubepods.slice/pod-resize.slice/devbox.scope",
		4<<30, 400000, 100000, 16384)
	podRel := "/kubepods.slice/pod-resize.slice"
	ctrRel := "/kubepods.slice/pod-resize.slice/devbox.scope"
	podDir := filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"))
	ctrDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrRel, "/"))
	dockerDir := filepath.Join(podDir, "docker")

	// Initial convergence via PreparePodCgroups.
	if _, err := PreparePodCgroups(cgRoot, podRel, ctrRel); err != nil {
		t.Fatal(err)
	}

	// 1. Scale UP via SyncPodCgroupLimits(res) before containerd writes ctrDir.
	upRes := newTestLinuxResources(8<<30, 800000, 100000, 50000)
	if err := SyncPodCgroupLimits(cgRoot, podRel, ctrRel, upRes); err != nil {
		t.Fatalf("SyncPodCgroupLimits(up) error = %v", err)
	}
	if got := readPositiveInt64File(filepath.Join(podDir, "memory.max")); got != 8<<30 {
		t.Fatalf("pod memory.max after scale-up = %d, want 8Gi", got)
	}
	if got := readPositiveInt64File(filepath.Join(dockerDir, "memory.max")); got != 8<<30 {
		t.Fatalf("docker memory.max after scale-up = %d, want 8Gi", got)
	}
	if q, per := readCPUMaxFile(filepath.Join(podDir, "cpu.max")); q != 800000 || per != 100000 {
		t.Fatalf("pod cpu.max after scale-up = (%d, %d), want (800000, 100000)", q, per)
	}
	if gotPids := readPositiveInt64File(filepath.Join(dockerDir, "pids.max")); gotPids != DefaultInnerPidsLimit*4 {
		t.Fatalf("docker pids.max cap = %d, want %d", gotPids, DefaultInnerPidsLimit*4)
	}

	// 2. Higher DefaultInnerPidsLimit raises maxDockerSubtreePids cap.
	if err := SyncPodCgroupLimitsWithCap(cgRoot, podRel, ctrRel, upRes, 16384); err != nil {
		t.Fatal(err)
	}
	if gotPids := readPositiveInt64File(filepath.Join(dockerDir, "pids.max")); gotPids != 50000 {
		t.Fatalf("docker pids.max with higher DefaultInnerPidsLimit = %d, want 50000", gotPids)
	}

	// 3. Scale DOWN single main container via res == nil (converging from ctrDir files).
	_ = os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte(strconv.FormatInt(2<<30, 10)+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "cpu.max"), []byte("200000 100000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "pids.max"), []byte("4096\n"), 0o644)
	if err := SyncPodCgroupLimits(cgRoot, podRel, ctrRel, nil); err != nil {
		t.Fatalf("SyncPodCgroupLimits(down, nil) error = %v", err)
	}
	if got := readPositiveInt64File(filepath.Join(podDir, "memory.max")); got != 2<<30 {
		t.Fatalf("pod memory.max after single-ctr scale-down = %d, want 2Gi", got)
	}
	if got := readPositiveInt64File(filepath.Join(dockerDir, "memory.max")); got != 2<<30 {
		t.Fatalf("docker memory.max after scale-down = %d, want 2Gi", got)
	}
	if q, _ := readCPUMaxFile(filepath.Join(dockerDir, "cpu.max")); q != 200000 {
		t.Fatalf("docker cpu.max after scale-down = %d, want 200000", q)
	}

	// 4. Multi-container sibling with positive limits protects podDir from scale-down.
	sibDir := filepath.Join(podDir, "sidecar.scope")
	if err := os.MkdirAll(sibDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(sibDir, "memory.max"), []byte(strconv.FormatInt(1<<30, 10)+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(podDir, "memory.max"), []byte(strconv.FormatInt(6<<30, 10)+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte(strconv.FormatInt(3<<30, 10)+"\n"), 0o644)
	if err := SyncPodCgroupLimits(cgRoot, podRel, ctrRel, nil); err != nil {
		t.Fatal(err)
	}
	if got := readPositiveInt64File(filepath.Join(podDir, "memory.max")); got != 6<<30 {
		t.Fatalf("multi-container pod memory.max must not scale down: got %d, want 6Gi", got)
	}
	if got := readPositiveInt64File(filepath.Join(dockerDir, "memory.max")); got != 3<<30 {
		t.Fatalf("multi-container docker memory.max = %d, want 3Gi", got)
	}
	_ = os.RemoveAll(sibDir)

	// 5. Full Plugin UpdateContainer + PostUpdateContainer integration (scale-up + scale-down).
	shortDir := newShortTempDir(t, "dnri-lc-upd-")
	var auditBuf syncBuffer
	p := &Plugin{
		HostOptDir:     filepath.Join(shortDir, "opt"),
		RuntimeRoot:    filepath.Join(shortDir, "run"),
		DataRoot:       filepath.Join(shortDir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		Audit:          &AuditLogger{Logger: NewLogger("info", "json", &auditBuf), Enabled: true},
		PrepareGuestFn: func(_, _ string) error { return nil },
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-rsz",
		Uid:       "uid-rsz-1",
		Namespace: "default",
		Name:      "rsz-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":     "/run/devbox-docker",
			AnnotationLazyStartPrefix + "devbox": "true",
		},
	}
	ctr := &api.Container{Id: "ctr-rsz", Name: "devbox", Pid: 7001}
	if _, _, err := p.CreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatal(err)
	}
	if err := p.PostCreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatal(err)
	}

	// Scale UP to 12Gi / 6 cores via UpdateContainer + PostUpdateContainer.
	_ = os.WriteFile(filepath.Join(podDir, "memory.max"), []byte(strconv.FormatInt(3<<30, 10)+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(podDir, "cpu.max"), []byte("200000 100000\n"), 0o644)
	if _, err := p.UpdateContainer(context.Background(), pod, ctr, newTestLinuxResources(12<<30, 600000, 100000, 0)); err != nil {
		t.Fatalf("UpdateContainer(up) error = %v", err)
	}
	if got := readPositiveInt64File(filepath.Join(podDir, "memory.max")); got != 12<<30 {
		t.Fatalf("UpdateContainer did not raise pod memory.max to 12Gi: got %d", got)
	}
	_ = os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte(strconv.FormatInt(12<<30, 10)+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "cpu.max"), []byte("600000 100000\n"), 0o644)
	if err := p.PostUpdateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatalf("PostUpdateContainer(up) error = %v", err)
	}

	p.mu.Lock()
	entry := p.podsByKey["uid-rsz-1"]
	p.mu.Unlock()
	pxPol := getAttachmentProxy(entry, "devbox").PolicySnapshot()
	if pxPol.MemoryLimitBytes != 12<<30 || pxPol.CPUQuota != 600000 {
		t.Fatalf("proxy policy not updated after PostUpdateContainer(up): mem=%d quota=%d", pxPol.MemoryLimitBytes, pxPol.CPUQuota)
	}

	// Scale DOWN to 2Gi / 1 core via UpdateContainer + PostUpdateContainer.
	if _, err := p.UpdateContainer(context.Background(), pod, ctr, newTestLinuxResources(2<<30, 100000, 100000, 0)); err != nil {
		t.Fatalf("UpdateContainer(down) error = %v", err)
	}
	_ = os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte(strconv.FormatInt(2<<30, 10)+"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "cpu.max"), []byte("100000 100000\n"), 0o644)
	if err := p.PostUpdateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatalf("PostUpdateContainer(down) error = %v", err)
	}
	pxPolDown := getAttachmentProxy(entry, "devbox").PolicySnapshot()
	if pxPolDown.MemoryLimitBytes != 2<<30 || pxPolDown.CPUQuota != 100000 {
		t.Fatalf("proxy policy not updated after PostUpdateContainer(down): mem=%d quota=%d", pxPolDown.MemoryLimitBytes, pxPolDown.CPUQuota)
	}

	// Verify policy.json on disk also reflects resized limits.
	rawPol, err := os.ReadFile(filepath.Join(shortDir, "run", "uid-rsz-1", "private", "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var diskPol Policy
	if err := json.Unmarshal(rawPol, &diskPol); err != nil {
		t.Fatal(err)
	}
	if diskPol.MemoryLimitBytes != 2<<30 || diskPol.CPUQuota != 100000 {
		t.Fatalf("policy.json not updated after resize: mem=%d quota=%d", diskPol.MemoryLimitBytes, diskPol.CPUQuota)
	}
	if !strings.Contains(auditBuf.String(), `"action":"pod_resize"`) {
		t.Fatalf("missing pod_resize audit log: %s", auditBuf.String())
	}
}

func TestLifecycleMaintenanceLogRotationOrphanCleanupAndMetricsSnapshot(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-maint-")
	rc := DefaultRuntimeConfig()
	rc.Logging.DockerdLogMaxBytes = 200
	rc.Logging.DockerdLogTailBytes = 64

	metrics := NewMetrics("0.3.0")
	p := &Plugin{
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		LXCFSRoot:      "-",
		Config:         rc,
		Metrics:        metrics,
		PrepareGuestFn: func(_, _ string) error { return nil },
	}
	t.Cleanup(p.CloseListenersGracefully)

	// 1. Seed an orphaned pod state directory on disk that is not in liveKeys.
	orphanKey := "orphan-pod-1"
	orphanPriv := filepath.Join(dir, "run", orphanKey, "private")
	if err := os.MkdirAll(orphanPriv, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = writeStateFiles(orphanPriv, PodState{
		Policy: Policy{
			PodKey:       orphanKey,
			PodNamespace: "default",
			PodName:      "dead-pod",
			WorkloadPID:  999999,
			PrivateDir:   orphanPriv,
		},
	})

	// Synchronize cleans up the orphan and increments docker_nri_orphan_cleanups_total.
	if _, err := p.Synchronize(context.Background(), nil, nil); err != nil {
		t.Fatalf("Synchronize() error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", orphanKey)); !os.IsNotExist(err) {
		t.Fatalf("expected orphan pod dir removed, stat err = %v", err)
	}

	// 2. Create an active Pod with 2 attachments + staged binds + oversized dockerd.log.
	pod := &api.PodSandbox{
		Id:        "sbx-snap",
		Uid:       "uid-snap-1",
		Namespace: "obs",
		Name:      "snap-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "c1":        "/run/c1-docker",
			AnnotationMountPrefix + "c2":        "/run/c2-docker",
			AnnotationStorageLimitPrefix + "c1": "10Gi",
			AnnotationLazyStartPrefix + "c1":    "true",
			AnnotationLazyStartPrefix + "c2":    "true",
		},
	}
	if _, _, err := p.CreateContainer(context.Background(), pod, &api.Container{Id: "c1", Name: "c1"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.CreateContainer(context.Background(), pod, &api.Container{Id: "c2", Name: "c2"}); err != nil {
		t.Fatal(err)
	}

	p.mu.Lock()
	entry := p.podsByKey["uid-snap-1"]
	p.mu.Unlock()
	entry.mu.Lock()
	privDir := entry.state.Policy.PrivateDir
	entry.mu.Unlock()

	px1 := getAttachmentProxy(entry, "c1")
	px2 := getAttachmentProxy(entry, "c2")
	px1.mu.Lock()
	if px1.stagedPaths == nil {
		px1.stagedPaths = map[string]string{}
	}
	px1.stagedPaths["k1"] = "/tmp/s1"
	px1.usageBytes.Store(12345)
	px1.mu.Unlock()
	px2.mu.Lock()
	if px2.stagedPaths == nil {
		px2.stagedPaths = map[string]string{}
	}
	px2.stagedPaths["c2\x00k1"] = "/tmp/s2"
	px2.stagedPaths["c2\x00k2"] = "/tmp/s3"
	px2.mu.Unlock()

	logPath := filepath.Join(privDir, "dockerd.log")
	if err := os.WriteFile(logPath, bytes.Repeat([]byte("X"), 300), 0o600); err != nil {
		t.Fatal(err)
	}

	// Maintenance only visits the sparse active index (dormant pods are skipped).
	p.setActive(entry, true)
	p.RunMaintenanceOnce(time.Now())

	backupInfo, err := os.Stat(logPath + ".1")
	if err != nil || backupInfo.Size() != 64 {
		t.Fatalf("expected rotated dockerd.log.1 size 64, got (%v, %v)", backupInfo, err)
	}

	snap := p.MetricsSnapshot()
	if len(snap.Pods) != 1 {
		t.Fatalf("MetricsSnapshot() pods = %+v, want 1", snap.Pods)
	}
	gotSnap := snap.Pods[0]
	if gotSnap.Namespace != "obs" || gotSnap.Pod != "snap-pod" ||
		gotSnap.Mode != "ephemeral" || gotSnap.State != "idle" ||
		gotSnap.DockerdAlive || gotSnap.StagedBinds != 3 ||
		gotSnap.StorageUsedBytes != 12345 || gotSnap.StorageLimitBytes != 10<<30 {
		t.Fatalf("unexpected MetricsSnapshot pod entry: %+v", gotSnap)
	}

	mw := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(mw.Body.String(), "docker_nri_orphan_cleanups_total 1\n") {
		t.Fatalf("missing orphan_cleanups metric:\n%s", mw.Body.String())
	}
}

func TestLifecycleActiveRequestsPreventsIdleAutoStop(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-act-")
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 4301,
		"/kubepods.slice/pod-act.slice", "/kubepods.slice/pod-act.slice/devbox.scope",
		4<<30, 400000, 100000, 8192)

	var mu sync.Mutex
	alivePIDs := map[int]bool{4301: true}
	var terminated []int

	streamEntered := make(chan struct{})
	var enteredOnce sync.Once
	releaseStream := make(chan struct{})
	var releaseOnce sync.Once
	closeRelease := func() {
		releaseOnce.Do(func() { close(releaseStream) })
	}
	t.Cleanup(closeRelease)

	p := &Plugin{
		Config:         eagerTestRuntimeConfig(),
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		TerminateFn: func(pid int, _ time.Duration) {
			mu.Lock()
			delete(alivePIDs, pid)
			terminated = append(terminated, pid)
			mu.Unlock()
		},
		HasRunningContainersFn: func(string) (bool, error) {
			return false, nil
		},
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			_ = os.Remove(daemonSock)
			ln, err := net.Listen("unix", daemonSock)
			if err != nil {
				return 0, err
			}
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/_ping" {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("OK"))
					return
				}
				if strings.HasSuffix(r.URL.Path, "/build") {
					enteredOnce.Do(func() { close(streamEntered) })
					<-releaseStream
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`{"stream":"done"}`))
					return
				}
				w.WriteHeader(http.StatusOK)
			})}
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() {
				closeRelease()
				_ = srv.Close()
			})
			mu.Lock()
			alivePIDs[12001] = true
			mu.Unlock()
			return 12001, nil
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-act",
		Uid:       "uid-act-1",
		Namespace: "default",
		Name:      "act-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":       "/run/devbox-docker",
			AnnotationIdleTimeoutPrefix + "devbox": "25ms",
		},
	}
	ctr := &api.Container{Id: "ctr-act", Name: "devbox", Pid: 4301}
	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil {
		t.Fatal(err)
	}
	guestSock := filepath.Join(adj.Mounts[0].Source, "docker.sock")
	if err := p.PostCreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatal(err)
	}

	p.mu.Lock()
	entry := p.podsByKey["uid-act-1"]
	p.mu.Unlock()
	waitUntil(t, 2*time.Second, func() bool {
		px := getAttachmentProxy(entry, "devbox")
		return px != nil && px.IsReady()
	}, "proxy did not become ready")
	px := getAttachmentProxy(entry, "devbox")

	// Start a long-lived streaming request; Idle Auto-Stop must skip while ActiveRequests() > 0.
	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)
	reqDone := make(chan error, 1)
	go func() {
		resp, postErr := client.Post("http://docker/v1.47/build", "application/json", strings.NewReader(`{}`))
		if postErr != nil {
			reqDone <- postErr
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			reqDone <- fmt.Errorf("unexpected status %d", resp.StatusCode)
			return
		}
		reqDone <- nil
	}()

	select {
	case <-streamEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("streaming request never reached upstream daemon")
	}
	waitUntil(t, 2*time.Second, func() bool {
		return px.ActiveRequests() == 1
	}, "ActiveRequests() did not become 1 during in-flight request")

	p.RunMaintenanceOnce(time.Now().Add(2 * time.Minute))
	mu.Lock()
	gotTermDuring := append([]int(nil), terminated...)
	mu.Unlock()
	if len(gotTermDuring) != 0 || !px.IsReady() {
		t.Fatalf("Idle Auto-Stop terminated daemon mid-stream: terminated=%v ready=%t", gotTermDuring, px.IsReady())
	}

	// Release streaming request; once ActiveRequests drops to 0 and idle timeout elapses, daemon stops.
	closeRelease()
	select {
	case err := <-reqDone:
		if err != nil {
			t.Fatalf("streaming request failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("streaming request did not complete")
	}
	waitUntil(t, 2*time.Second, func() bool {
		return px.ActiveRequests() == 0
	}, "ActiveRequests() did not return to 0 after request completed")

	p.RunMaintenanceOnce(time.Now().Add(4 * time.Minute))
	mu.Lock()
	gotTerm := append([]int(nil), terminated...)
	mu.Unlock()
	if len(gotTerm) != 1 || gotTerm[0] != 12001 || px.IsReady() {
		t.Fatalf("expected daemon 12001 idle-stopped after stream finished, terminated=%v ready=%t", gotTerm, px.IsReady())
	}
}

func TestLifecycleWatchdogEnforcedOnClientWakeRetry(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-wdwake-")
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 4401,
		"/kubepods.slice/pod-wdw.slice", "/kubepods.slice/pod-wdw.slice/devbox.scope",
		4<<30, 400000, 100000, 8192)

	rc := DefaultRuntimeConfig()
	rc.Lifecycle.WatchdogMaxRestarts = 1
	rc.Lifecycle.DefaultLazyStart = false
	rc.Lifecycle.WatchdogWindow = "5m"

	tracker := newDaemonServerTracker(t)
	var mu sync.Mutex
	alivePIDs := map[int]bool{4401: true}
	var spawnCount atomic.Int32
	nextPID := 21000

	p := &Plugin{
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		Config:         rc,
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			spawnCount.Add(1)
			if _, err := tracker.Start(daemonSock); err != nil {
				return 0, err
			}
			mu.Lock()
			nextPID++
			pid := nextPID
			alivePIDs[pid] = true
			mu.Unlock()
			return pid, nil
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-wdw",
		Uid:       "uid-wdw-1",
		Namespace: "default",
		Name:      "wdw-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox": "/run/devbox-docker",
		},
	}
	ctr := &api.Container{Id: "ctr-wdw", Name: "devbox", Pid: 4401}
	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil {
		t.Fatal(err)
	}
	guestDir := adj.Mounts[0].Source
	guestSock := filepath.Join(guestDir, "docker.sock")
	if err := p.PostCreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatal(err)
	}

	p.mu.Lock()
	entry := p.podsByKey["uid-wdw-1"]
	p.mu.Unlock()
	waitUntil(t, 2*time.Second, func() bool {
		entry.mu.Lock()
		defer entry.mu.Unlock()
		return entry.started && !entry.spawning && entry.state.DockerdPID == 21001
	}, "initial dockerd did not start")

	t0 := time.Now()
	// Crash #1 -> watchdog restarts to 21002.
	mu.Lock()
	delete(alivePIDs, 21001)
	mu.Unlock()
	p.RunMaintenanceOnce(t0)
	waitUntil(t, 2*time.Second, func() bool {
		entry.mu.Lock()
		defer entry.mu.Unlock()
		return spawnCount.Load() == 2 && !entry.spawning && entry.state.DockerdPID == 21002
	}, "watchdog restart #1 did not complete")

	// Crash #2 -> throttled at WatchdogMaxRestarts=1.
	mu.Lock()
	delete(alivePIDs, 21002)
	mu.Unlock()
	p.RunMaintenanceOnce(t0.Add(time.Second))

	// Client retry on guest socket MUST fail with 503 and NOT bypass crash-loop backoff or clear lastError.
	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)
	resp, err := client.Get("http://docker/_ping")
	if err != nil {
		t.Fatalf("client GET /_ping error = %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("crash-loop client retry status = %d, want 503", resp.StatusCode)
	}
	if spawnCount.Load() != 2 {
		t.Fatalf("client retry bypassed WatchdogMaxRestarts: spawnCount=%d, want 2", spawnCount.Load())
	}
	st, ok := readDaemonStatusFile(t, guestDir)
	if !ok || st.State != "failed" || st.LastError == "" {
		t.Fatalf("status.json cleared or not failed after client wake retry: (%+v, ok=%t)", st, ok)
	}
}

func TestLifecycleStopContainerDiskFallbackAndConcurrentCreate(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-conc-")
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 5101,
		"/kubepods.slice/pod-conc.slice", "/kubepods.slice/pod-conc.slice/devbox.scope",
		8<<30, 800000, 100000, 8192)
	if err := os.MkdirAll(filepath.Join(procRoot, "5102", "root", "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(procRoot, "5102", "cgroup"), []byte("0::/kubepods.slice/pod-conc.slice/devbox.scope\n"), 0o644)

	alivePIDs := map[int]bool{5101: true, 5102: true}
	p1 := &Plugin{
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool { return alivePIDs[pid] },
	}
	t.Cleanup(p1.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-conc",
		Uid:       "uid-conc-1",
		Namespace: "default",
		Name:      "conc-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":      "/run/devbox-docker",
			AnnotationLazyStartPrefix + "devbox":  "true",
			AnnotationMountPrefix + "sidecar":     "/run/sidecar-docker",
			AnnotationLazyStartPrefix + "sidecar": "true",
		},
	}
	ctr1 := &api.Container{Id: "cid-conc-1", Name: "devbox", Pid: 5101}
	ctr2 := &api.Container{Id: "cid-conc-2", Name: "sidecar", Pid: 5102}

	var wg sync.WaitGroup
	var err1, err2 error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, err1 = p1.CreateContainer(context.Background(), pod, ctr1)
	}()
	go func() {
		defer wg.Done()
		_, _, err2 = p1.CreateContainer(context.Background(), pod, ctr2)
	}()
	wg.Wait()
	if err1 != nil || err2 != nil {
		t.Fatalf("concurrent CreateContainer failed: err1=%v err2=%v", err1, err2)
	}

	p1.mu.Lock()
	entry := p1.podsByKey["uid-conc-1"]
	p1.mu.Unlock()
	if entry == nil {
		t.Fatal("missing pod entry after concurrent CreateContainer")
	}

	entry.mu.Lock()
	attCount := len(entry.attachments)
	primaryName := entry.state.Policy.ContainerName
	entry.mu.Unlock()
	if attCount != 2 {
		t.Fatalf("attachment count = %d, want 2 (concurrent CreateContainer raced)", attCount)
	}

	primaryCtr, secondaryCtr := ctr1, ctr2
	if primaryName == "sidecar" {
		primaryCtr, secondaryCtr = ctr2, ctr1
	}

	// Simulate fresh Plugin without in-memory entry calling StopContainer disk-fallback on primary.
	p1.CloseListenersGracefully()
	delete(alivePIDs, int(primaryCtr.GetPid()))
	p2 := &Plugin{
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		ProcessAliveFn: func(pid int) bool { return alivePIDs[pid] },
	}
	t.Cleanup(p2.CloseListenersGracefully)

	if _, err := p2.StopContainer(context.Background(), pod, primaryCtr); err != nil {
		t.Fatalf("StopContainer(disk fallback) error = %v", err)
	}

	st, ok := readPodState(filepath.Join(dir, "run", "uid-conc-1", "private"))
	if !ok {
		t.Fatal("readPodState() failed")
	}
	if len(st.Attachments) != 1 || st.Policy.ContainerName != secondaryCtr.GetName() ||
		st.Policy.WorkloadPID != int(secondaryCtr.GetPid()) {
		t.Fatalf("disk fallback StopContainer did not promote remaining container %q: %+v",
			secondaryCtr.GetName(), st)
	}

	// Recover via Synchronize: promoted secondary container must retain its BindsSubdir.
	if _, err := p2.Synchronize(context.Background(), []*api.PodSandbox{pod}, []*api.Container{secondaryCtr}); err != nil {
		t.Fatalf("Synchronize() error = %v", err)
	}
	p2.mu.Lock()
	recEntry := p2.podsByKey["uid-conc-1"]
	p2.mu.Unlock()
	if recEntry == nil {
		t.Fatal("recoverFromDisk did not restore remaining attachment")
	}
	recProxy := getAttachmentProxy(recEntry, secondaryCtr.GetName())
	if recProxy == nil || recProxy.BindsSubdir != sanitizeContainerDirToken(secondaryCtr.GetName()) {
		t.Fatalf("recovered promoted secondary BindsSubdir = %v, want %q",
			recProxy, sanitizeContainerDirToken(secondaryCtr.GetName()))
	}
}

// eagerTestRuntimeConfig returns defaults with eager (non-lazy) dockerd start
// for lifecycle tests that exercise the spawn path directly.
func eagerTestRuntimeConfig() *RuntimeConfig {
	rc := DefaultRuntimeConfig()
	rc.Lifecycle.DefaultLazyStart = false
	return rc
}

func writeSyntheticProcIdentity(t *testing.T, procRoot string, pid int, startTicks uint64, uid, gid uint32, capBndHex, capPrmHex string, oomAdj int, nofileHard uint64) {
	t.Helper()
	pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(pidDir, "root", "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	// /proc/<pid>/stat: pid (comm) S + 19 integer fields where field 22 (1-based) = index 19 after ') ' is starttime.
	fields := make([]string, 30)
	fields[0] = "S"
	for i := 1; i < len(fields); i++ {
		fields[i] = "0"
	}
	fields[19] = strconv.FormatUint(startTicks, 10)
	statLine := fmt.Sprintf("%d (app) %s\n", pid, strings.Join(fields, " "))
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(statLine), 0o644); err != nil {
		t.Fatal(err)
	}
	status := fmt.Sprintf("Name:\tapp\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%d\nCapPrm:\t%s\nCapBnd:\t%s\n",
		uid, uid, uid, uid, gid, gid, gid, gid, gid, capPrmHex, capBndHex)
	if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "oom_score_adj"), []byte(fmt.Sprintf("%d\n", oomAdj)), 0o644); err != nil {
		t.Fatal(err)
	}
	limits := fmt.Sprintf("Limit                     Soft Limit           Hard Limit           Units\nMax open files            1024                 %-20d files\n", nofileHard)
	if err := os.WriteFile(filepath.Join(pidDir, "limits"), []byte(limits), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMultiContainerPromotionRefreshesBoundaryAndPrecreatesPrivateEmptyDir(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-prom-")
	podRel := "/kubepods.slice/pod-prom.slice"
	c1Rel := podRel + "/c1.scope"
	c2Rel := podRel + "/c2.scope"
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 6101, podRel, c1Rel, 2<<30, 200000, 100000, 2048)
	_, _ = setupSyntheticProcAndCgroup(t, dir, 6202, podRel, c2Rel, 6<<30, 600000, 100000, 4096)

	writeSyntheticProcIdentity(t, procRoot, 6101, 11111, 0, 0, "00000000a80425fb", "00000000a80425fb", 100, 65536)
	writeSyntheticProcIdentity(t, procRoot, 6202, 22222, 1000, 1000, "00000000000000c0", "0000000000000000", 550, 4096)

	var mu sync.Mutex
	alivePIDs := map[int]bool{6101: true, 6202: true}
	tracker := newDaemonServerTracker(t)

	p := &Plugin{
		Config:         eagerTestRuntimeConfig(),
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		PrepareGuestFn: func(_, _ string) error { return nil },
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			if _, err := tracker.Start(daemonSock); err != nil {
				return 0, err
			}
			mu.Lock()
			alivePIDs[19001] = true
			mu.Unlock()
			return 19001, nil
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-prom",
		Uid:       "uid-prom-1",
		Namespace: "default",
		Name:      "prom-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "c1":     "/run/c1-docker",
			AnnotationMountPrefix + "c2":     "/run/c2-docker",
			AnnotationSocketUIDPrefix + "c2": "1000",
			AnnotationSocketGIDPrefix + "c2": "1000",
		},
	}
	ctr1 := &api.Container{Id: "id-c1", Name: "c1", Pid: 6101}
	ctr2 := &api.Container{Id: "id-c2", Name: "c2", Pid: 6202}
	setTestContainerUser(ctr2, 1000, 1000)

	if _, _, err := p.CreateContainer(context.Background(), pod, ctr1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.CreateContainer(context.Background(), pod, ctr2); err != nil {
		t.Fatal(err)
	}
	if err := p.PostCreateContainer(context.Background(), pod, ctr1); err != nil {
		t.Fatal(err)
	}
	if err := p.PostCreateContainer(context.Background(), pod, ctr2); err != nil {
		t.Fatal(err)
	}

	p.mu.Lock()
	entry := p.podsByKey["uid-prom-1"]
	p.mu.Unlock()
	if entry == nil {
		t.Fatal("missing pod entry")
	}

	// Verify <PrivateDir>/empty was pre-created with mode 0555 for jailed nested-PIDNS BuildKit runs.
	entry.mu.Lock()
	privDir := entry.state.Policy.PrivateDir
	entry.mu.Unlock()
	emptyInfo, err := os.Stat(filepath.Join(privDir, "empty"))
	if err != nil || !emptyInfo.IsDir() {
		t.Fatalf("stat <PrivateDir>/empty = (%v, %v), want directory", emptyInfo, err)
	}
	if perm := emptyInfo.Mode().Perm(); perm != 0o555 {
		t.Fatalf("<PrivateDir>/empty perm = %#o, want 0555", perm)
	}

	// Stop primary container c1 -> remaining attachment c2 must be promoted with refreshed /proc/6202 boundary & proxy policy!
	mu.Lock()
	delete(alivePIDs, 6101)
	mu.Unlock()
	if _, err := p.StopContainer(context.Background(), pod, ctr1); err != nil {
		t.Fatalf("StopContainer(c1) error = %v", err)
	}

	st, ok := readPodState(privDir)
	if !ok {
		t.Fatal("readPodState failed after promotion")
	}
	if st.Policy.ContainerName != "c2" || st.Policy.WorkloadPID != 6202 || st.Policy.WorkloadStartTicks != 22222 {
		t.Fatalf("promoted policy identity = (name=%q pid=%d ticks=%d), want (c2, 6202, 22222)",
			st.Policy.ContainerName, st.Policy.WorkloadPID, st.Policy.WorkloadStartTicks)
	}
	if st.Policy.ContainerUID != 1000 || st.Policy.ContainerGID != 1000 {
		t.Fatalf("promoted ContainerUID/GID = (%d, %d), want (1000, 1000)", st.Policy.ContainerUID, st.Policy.ContainerGID)
	}
	if st.Policy.OuterCapBnd == nil || *st.Policy.OuterCapBnd != 0xc0 || st.Policy.OuterCapPrm == nil || *st.Policy.OuterCapPrm != 0 {
		t.Fatalf("promoted OuterCapBnd/OuterCapPrm = (%v, %v), want (0xc0, 0x0)", st.Policy.OuterCapBnd, st.Policy.OuterCapPrm)
	}
	if st.Policy.MinInnerOomScoreAdj == nil || *st.Policy.MinInnerOomScoreAdj != 550 {
		t.Fatalf("promoted MinInnerOomScoreAdj = %v, want 550", st.Policy.MinInnerOomScoreAdj)
	}
	if st.Policy.MemoryLimitBytes != 6<<30 {
		t.Fatalf("promoted MemoryLimitBytes = %d, want %d", st.Policy.MemoryLimitBytes, int64(6<<30))
	}

	px2 := getAttachmentProxy(entry, "c2")
	if px2 == nil {
		t.Fatal("missing remaining proxy for c2")
	}
	livePol := px2.PolicySnapshot()
	if livePol.WorkloadPID != 6202 || livePol.WorkloadStartTicks != 22222 || livePol.EffectiveClientUID() != 1000 {
		t.Fatalf("live proxy policy not refreshed on promotion: %+v", livePol)
	}
}

func readActivityFile(t *testing.T, guestDir string) DockerActivity {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(guestDir, ActivityFilename))
	if err != nil {
		t.Fatalf("read %s: %v", filepath.Join(guestDir, ActivityFilename), err)
	}
	var act DockerActivity
	if err := json.Unmarshal(raw, &act); err != nil {
		t.Fatalf("unmarshal %s: %v", ActivityFilename, err)
	}
	return act
}

func writeActivityFile(t *testing.T, guestDir string, act DockerActivity) {
	t.Helper()
	raw, err := json.Marshal(act)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(filepath.Join(guestDir, ActivityFilename), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestActivityResetOnIdleStopWatchdogFailureAndRecoverFromDisk(t *testing.T) {
	dir := newShortTempDir(t, "dnri-lc-actrst-")
	podRel := "/kubepods.slice/pod-actrst.slice"
	ctrRel := podRel + "/devbox.scope"
	procRoot, cgRoot := setupSyntheticProcAndCgroup(t, dir, 7101, podRel, ctrRel, 4<<30, 400000, 100000, 4096)

	dockerCgDir := filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"), "docker")
	if err := os.MkdirAll(dockerCgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dockerCgDir, "cpu.stat"), []byte("usage_usec 99000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dockerCgDir, "io.stat"), []byte("8:0 rbytes=1024 wbytes=2048\n"), 0o644)

	var mu sync.Mutex
	alivePIDs := map[int]bool{7101: true}
	var failSpawns atomic.Bool
	tracker := newDaemonServerTracker(t)

	rc := eagerTestRuntimeConfig()
	rc.Lifecycle.WatchdogMaxRestarts = 1

	p := &Plugin{
		Config:                 rc,
		HostOptDir:             filepath.Join(dir, "opt"),
		RuntimeRoot:            filepath.Join(dir, "run"),
		DataRoot:               filepath.Join(dir, "data"),
		ProcRoot:               procRoot,
		CgroupRoot:             cgRoot,
		LXCFSRoot:              "-",
		PrepareGuestFn:         func(_, _ string) error { return nil },
		HasRunningContainersFn: func(string) (bool, error) { return false, nil },
		ProcessAliveFn: func(pid int) bool {
			mu.Lock()
			defer mu.Unlock()
			return alivePIDs[pid]
		},
		TerminateFn: func(pid int, _ time.Duration) {
			mu.Lock()
			delete(alivePIDs, pid)
			mu.Unlock()
		},
		SpawnDaemonFn: func(_, _, _, _, daemonSock string) (int, error) {
			if failSpawns.Load() {
				return 0, fmt.Errorf("simulated spawn crash")
			}
			if _, err := tracker.Start(daemonSock); err != nil {
				return 0, err
			}
			mu.Lock()
			alivePIDs[21001] = true
			mu.Unlock()
			return 21001, nil
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-actrst",
		Uid:       "uid-actrst-1",
		Namespace: "default",
		Name:      "actrst-pod",
		Annotations: map[string]string{
			AnnotationMountPrefix + "devbox":       "/run/devbox-docker",
			AnnotationIdleTimeoutPrefix + "devbox": "1s",
		},
	}
	ctr := &api.Container{Id: "id-actrst", Name: "devbox", Pid: 7101}
	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil {
		t.Fatal(err)
	}
	guestDir := adj.Mounts[0].Source
	if err := p.PostCreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatal(err)
	}

	p.mu.Lock()
	entry := p.podsByKey["uid-actrst-1"]
	p.mu.Unlock()
	waitUntil(t, 2*time.Second, func() bool {
		px := getAttachmentProxy(entry, "devbox")
		return px != nil && px.IsReady()
	}, "proxy did not become ready")

	// Seed a stale non-zero ActiveRequests in activity.json before idle auto-stop.
	writeActivityFile(t, guestDir, DockerActivity{
		CPUUsec:        99000,
		IOBytes:        3072,
		ActiveRequests: 5,
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	})

	// 1. Idle auto-stop must overwrite activity.json with ActiveRequests=0 while retaining cgroup totals.
	p.RunMaintenanceOnce(time.Now().Add(10 * time.Second))
	actIdle := readActivityFile(t, guestDir)
	if actIdle.ActiveRequests != 0 || actIdle.CPUUsec != 99000 || actIdle.IOBytes != 3072 {
		t.Fatalf("activity.json after idle stop = %+v, want ActiveRequests=0 CPUUsec=99000 IOBytes=3072", actIdle)
	}

	// 2. Wake daemon, simulate crash + watchdog failure -> activity.json must reset ActiveRequests=0.
	px := getAttachmentProxy(entry, "devbox")
	reqWake := httptest.NewRequest(http.MethodGet, "/_ping", nil)
	recWake := httptest.NewRecorder()
	px.ServeHTTP(recWake, reqWake)
	if recWake.Code != http.StatusOK {
		t.Fatalf("wake /_ping got %d, want 200", recWake.Code)
	}
	writeActivityFile(t, guestDir, DockerActivity{
		ActiveRequests: 7,
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	})
	failSpawns.Store(true)
	mu.Lock()
	delete(alivePIDs, 21001)
	mu.Unlock()
	p.RunMaintenanceOnce(time.Now())
	waitUntil(t, 2*time.Second, func() bool {
		return readActivityFile(t, guestDir).ActiveRequests == 0
	}, "activity.json ActiveRequests did not reset to 0 after watchdog spawn failure")

	// 3. DaemonSet restart (recoverFromDisk) with stopped dockerd must also scrub stale ActiveRequests in activity.json!
	writeActivityFile(t, guestDir, DockerActivity{
		ActiveRequests: 9,
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	})
	p.CloseListenersGracefully()

	pRec := &Plugin{
		Config:         DefaultRuntimeConfig(),
		HostOptDir:     filepath.Join(dir, "opt"),
		RuntimeRoot:    filepath.Join(dir, "run"),
		DataRoot:       filepath.Join(dir, "data"),
		ProcRoot:       procRoot,
		CgroupRoot:     cgRoot,
		LXCFSRoot:      "-",
		ProcessAliveFn: func(pid int) bool { return pid == 7101 },
	}
	t.Cleanup(pRec.CloseListenersGracefully)
	if _, err := pRec.Synchronize(context.Background(), []*api.PodSandbox{pod}, []*api.Container{ctr}); err != nil {
		t.Fatalf("Synchronize(recover) error = %v", err)
	}
	actRec := readActivityFile(t, guestDir)
	if actRec.ActiveRequests != 0 {
		t.Fatalf("activity.json after recoverFromDisk(stopped) = %+v, want ActiveRequests=0", actRec)
	}
}
