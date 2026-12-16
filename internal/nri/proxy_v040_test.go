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
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// startFakeDockerd serves handler on a unix socket under a short /tmp dir.
func startFakeDockerd(t testing.TB, handler http.HandlerFunc) (dir, daemonSock, guestSock string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "dnri-v4-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	daemonSock = filepath.Join(dir, "d.sock")
	guestSock = filepath.Join(dir, "g.sock")
	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_ping" {
			_, _ = w.Write([]byte("OK"))
			return
		}
		handler(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return dir, daemonSock, guestSock
}

// B1: a readiness probe captured before ResetReady must not mark the next
// dockerd generation ready.
func TestProxyReadyEpochGuard(t *testing.T) {
	dir := t.TempDir()
	p := NewPodProxy(Policy{PodKey: "pod-epoch"}, filepath.Join(dir, "g.sock"), filepath.Join(dir, "d.sock"))
	stale := p.ReadyEpoch()
	p.ResetReady()
	if p.MarkReadyEpoch(stale) {
		t.Fatal("MarkReadyEpoch accepted a stale epoch")
	}
	if p.IsReady() {
		t.Fatal("proxy became ready from a stale probe")
	}
	if !p.MarkReadyEpoch(p.ReadyEpoch()) || !p.IsReady() {
		t.Fatal("MarkReadyEpoch with the current epoch must mark ready")
	}
	p.ResetReady()
	if p.IsReady() {
		t.Fatal("ResetReady must clear readiness")
	}
}

// B5: concurrent creates must never overshoot maxContainersPerPod, including
// across proxies sharing the Pod-wide slot counter.
func TestProxyMaxContainersConcurrentCreates(t *testing.T) {
	var created atomic.Int32
	_, daemonSock, guestSock := startFakeDockerd(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			n := int(created.Load())
			out := make([]map[string]string, 0, n)
			for i := range n {
				out = append(out, map[string]string{"Id": "c" + strconv.Itoa(i)})
			}
			_ = json.NewEncoder(w).Encode(out)
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			time.Sleep(50 * time.Millisecond)
			created.Add(1)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"new"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})
	pol := Policy{PodKey: "pod-b5", WorkloadPID: os.Getpid(), MountPath: "/run/devbox-docker", MaxContainersPerPod: 2, SocketMode: 0o600}
	primary := NewPodProxy(pol, guestSock, daemonSock)
	secondSock := guestSock + "2"
	secondary := NewPodProxy(pol, secondSock, daemonSock)
	var shared atomic.Int32
	primary.ShareCreateSlots(&shared)
	secondary.ShareCreateSlots(&shared)
	for _, px := range []*PodProxy{primary, secondary} {
		if err := px.ListenAndServeGuestSocket(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(px.CloseListener)
		px.WaitUntilDaemonReady()
	}
	c1, close1 := newUnixHTTPClient(guestSock)
	t.Cleanup(close1)
	c2, close2 := newUnixHTTPClient(secondSock)
	t.Cleanup(close2)

	var ok, denied atomic.Int32
	var wg sync.WaitGroup
	for i := range 50 {
		client := c1
		if i%2 == 1 {
			client = c2
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(`{"Image":"alpine"}`))
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusCreated:
				ok.Add(1)
			case http.StatusTooManyRequests:
				denied.Add(1)
			default:
				t.Errorf("unexpected status %d", resp.StatusCode)
			}
		}()
	}
	wg.Wait()
	if n := created.Load(); n > 2 || n < 1 {
		t.Fatalf("dockerd created %d containers, want 1..2 (limit 2)", n)
	}
	if ok.Load()+denied.Load() != 50 {
		t.Fatalf("ok=%d denied=%d, want total 50", ok.Load(), denied.Load())
	}
	// The handler releases its slot after the response is flushed.
	waitUntil(t, time.Second, func() bool { return shared.Load() == 0 }, "slot counter leaked")
}

// Exec instances can never request Privileged=true.
func TestProxyExecCreateDropsPrivileged(t *testing.T) {
	var mu sync.Mutex
	var seen map[string]any
	_, daemonSock, guestSock := startFakeDockerd(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/exec") {
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&seen)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"exec1"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	var auditBuf syncBuffer
	p := NewPodProxy(Policy{PodKey: "pod-exec", SocketMode: 0o600}, guestSock, daemonSock)
	p.Audit = &AuditLogger{Logger: NewLogger("info", "json", &auditBuf), Enabled: true}
	if err := p.ListenAndServeGuestSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.CloseListener)
	p.WaitUntilDaemonReady()
	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)

	resp, err := client.Post("http://docker/v1.47/containers/abc/exec", "application/json",
		strings.NewReader(`{"Cmd":["sh"],"privileged":true,"User":"root"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("exec create status = %d, want 201", resp.StatusCode)
	}
	mu.Lock()
	defer mu.Unlock()
	if v, present := seen["Privileged"]; !present || v != false {
		t.Fatalf("upstream exec payload Privileged = %v (present=%v), want false", v, present)
	}
	if _, present := seen["privileged"]; present {
		t.Fatal("lower-case privileged key must be removed")
	}
	if seen["User"] != "root" {
		t.Fatalf("unrelated fields must be preserved, got %v", seen)
	}
	if !strings.Contains(auditBuf.String(), "privileged_exec_dropped") {
		t.Fatal("audit log missing privileged_exec_dropped")
	}

	bad, err := client.Post("http://docker/v1.47/containers/abc/exec", "application/json", strings.NewReader(`{"Cmd":`))
	if err != nil {
		t.Fatal(err)
	}
	_ = bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed exec status = %d, want 400", bad.StatusCode)
	}
}

func TestIsContainerExecCreateEndpoint(t *testing.T) {
	for path, want := range map[string]bool{
		"/containers/abc/exec":     true,
		"/containers//exec":        false,
		"/containers/a/b/exec":     false,
		"/containers/abc/execx":    false,
		"/exec/abc/start":          false,
		"/containers/abc/exec/foo": false,
	} {
		if got := isContainerExecCreateEndpoint(http.MethodPost, path); got != want {
			t.Errorf("isContainerExecCreateEndpoint(%q) = %v, want %v", path, got, want)
		}
	}
	if isContainerExecCreateEndpoint(http.MethodGet, "/containers/abc/exec") {
		t.Error("GET must not match")
	}
}

func TestCheckImageBuildQuery(t *testing.T) {
	no := false
	cases := []struct {
		name    string
		pol     Policy
		query   string
		wantErr string
	}{
		{"plain", Policy{}, "t=img", ""},
		{"host-net-allowed-by-default", Policy{}, "networkmode=host", ""},
		{"host-net-denied", Policy{AllowHostNetwork: &no}, "networkmode=HOST", "host_network"},
		{"bridge-ok", Policy{AllowHostNetwork: &no}, "networkmode=bridge", ""},
		{"remote-no-registry-policy", Policy{}, "remote=https://x/y.git", ""},
		{"remote-with-allowlist", Policy{AllowedRegistries: []string{"ghcr.io/*"}}, "remote=https://x/y.git", "build_remote"},
		{"remote-with-blocklist", Policy{BlockedRegistries: []string{"docker.io"}}, "remote=https://x/y.git", "build_remote"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, _ := url.ParseQuery(tc.query)
			err := checkImageBuildQuery(tc.pol, q)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error %v", err)
				}
				return
			}
			if err == nil || extractPolicyReason(err, "") != tc.wantErr {
				t.Fatalf("err = %v, want reason %s", err, tc.wantErr)
			}
		})
	}
}

// Quota checks never block on measurement: a slow MeasureFn only delays the
// asynchronous refresh, never the request path.
func TestProxyQuotaCheckNeverBlocks(t *testing.T) {
	dir := t.TempDir()
	release := make(chan struct{})
	p := NewPodProxy(Policy{PodKey: "pod-q", StorageLimitBytes: 100}, filepath.Join(dir, "g.sock"), filepath.Join(dir, "d.sock"))
	t.Cleanup(p.CloseListener)
	var calls atomic.Int32
	p.MeasureFn = func(Policy) int64 {
		calls.Add(1)
		<-release
		return 500
	}
	start := time.Now()
	for range 1000 {
		if exceeded, _, _ := p.checkQuotaExceeded(); exceeded {
			t.Fatal("unknown usage must not be reported as exceeded")
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("checkQuotaExceeded blocked for %v", d)
	}
	close(release)
	waitUntil(t, 2*time.Second, func() bool {
		exceeded, _, _ := p.checkQuotaExceeded()
		return exceeded
	}, "async refresh never published usage")
	if c := calls.Load(); c > 3 {
		t.Fatalf("refreshes not coalesced: %d MeasureFn calls", c)
	}
}

func BenchmarkQuotaCheckHotPath(b *testing.B) {
	dir := b.TempDir()
	p := NewPodProxy(Policy{PodKey: "pod-qb", StorageLimitBytes: 1 << 40}, filepath.Join(dir, "g.sock"), filepath.Join(dir, "d.sock"))
	b.Cleanup(p.CloseListener)
	p.MeasureFn = func(Policy) int64 { return 1 << 30 }
	p.RefreshQuotaSync()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_, _, _ = p.checkQuotaExceeded()
		}
	})
}

func BenchmarkAcquireStagedBindCached(b *testing.B) {
	dir := b.TempDir()
	pol := Policy{PodKey: "pod-sb", WorkloadPID: os.Getpid(), PrivateDir: filepath.Join(dir, "priv"), BindsDir: filepath.Join(dir, "priv", "binds")}
	p := NewPodProxy(pol, filepath.Join(dir, "g.sock"), filepath.Join(dir, "d.sock"))
	b.Cleanup(p.CloseListener)
	p.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		cleaned, err := ValidateBindSourcePath(req.RawSrc, req.Forbidden)
		if err != nil {
			return "", "", false, err
		}
		key := CanonicalBindKey(cleaned)
		return key, filepath.Join(req.BindsDir, key), true, nil
	}
	p.UnmountBindFn = func(string) error { return nil }
	if _, _, err := p.acquireStagedBind(pol, "/workspace/src", false); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key, _, err := p.acquireStagedBind(pol, "/workspace/src", false)
		if err != nil {
			b.Fatal(err)
		}
		p.releasePendingBinds([]string{key}, "")
	}
}

// BenchmarkScale100kDormantSandboxes measures a maintenance pass on a node
// tracking 100k dormant (never-spawned / idle-stopped) sandboxes and 10
// running ones: cost must scale with the active set only.
func BenchmarkScale100kDormantSandboxes(b *testing.B) {
	p := &Plugin{Config: eagerTestRuntimeConfig()}
	p.mu.Lock()
	p.initMapsLocked()
	for i := range 100_000 {
		key := "ns/pod-" + strconv.Itoa(i)
		p.podsByKey[key] = &podEntry{state: PodState{NeverSpawned: true}}
	}
	p.mu.Unlock()
	for range 10 {
		e := &podEntry{started: true}
		p.setActive(e, true)
	}
	now := time.Now()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p.RunMaintenanceOnce(now)
	}
}

// TestScaleDormantSandboxMemoryBudget verifies that a dormant (lazy-start /
// idle-stopped) sandbox holds < 3.5 KiB of Go heap on average (>15,000x below a
// resident ~60 MiB dockerd process).
func TestScaleDormantSandboxMemoryBudget(t *testing.T) {
	const count = 10_000
	rc := DefaultRuntimeConfig()
	runtime.GC()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	entries := make([]*podEntry, count)
	for i := range count {
		key := "pod-" + strconv.Itoa(i)
		basePol := Policy{
			PodKey:                   key,
			AllowedRegistries:        rc.Policy.AllowedRegistries,
			BlockedRegistries:        rc.Policy.BlockedRegistries,
			ExtraAllowedCapabilities: rc.Policy.ExtraAllowedCapabilities,
			Daemon:                   &rc.Daemon,
		}
		px := NewPodProxy(basePol, "/run/docker-nri/"+key+"/guest/docker.sock", "/run/docker-nri/"+key+"/private/daemon.sock")
		entries[i] = &podEntry{
			state: PodState{
				NeverSpawned: true,
				Policy:       basePol,
			},
			attachments: map[string]*containerAttachment{
				"main": {proxy: px},
			},
			idleStopped: true,
		}
	}

	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(entries)

	delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	perSandbox := delta / count
	t.Logf("dormant sandbox heap: %d bytes/sandbox (%d MiB for %d)", perSandbox, delta>>20, count)
	if perSandbox >= 3584 {
		t.Fatalf("dormant sandbox heap = %d B/sandbox, want < 3584 B (3.5 KiB)", perSandbox)
	}
}

// TestTeardownByStateRecycledPIDGuard verifies that teardownByState never kills
// a recycled st.DockerdPID whose starttime changed or an unverified PID from
// dockerd.pid outside <podCgroup>/docker-daemon, while still killing a verified
// PID inside <podCgroup>/docker-daemon.
func TestTeardownByStateRecycledPIDGuard(t *testing.T) {
	t.Parallel()
	const podCg = "/kubepods.slice/pod-recycled.slice"
	procRoot := t.TempDir()

	// Create synthetic proc entries:
	// - current PID with mismatched starttime (on Linux ProcessAlive is true, ProcessMatches is false)
	// - foreign PID 23456 in another cgroup
	// - genuine PID 34567 in podCg/docker-daemon
	curPID := os.Getpid()
	for pid, spec := range map[int]struct{ ticks, cg string }{
		curPID: {ticks: "9999", cg: "0::" + podCg + "/docker-daemon\n"},
		23456:  {ticks: "5555", cg: "0::/kubepods.slice/pod-foreign.slice/docker-daemon\n"},
		34567:  {ticks: "7777", cg: "0::" + podCg + "/docker-daemon\n"},
	} {
		dir := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		statLine := strconv.Itoa(pid) + " (dockerd) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 " + spec.ticks + " 0 0\n"
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(statLine), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(spec.cg), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if pidInPodDockerDaemonCgroup(procRoot, 23456, podCg) {
		t.Fatal("pidInPodDockerDaemonCgroup accepted foreign pod PID")
	}
	if !pidInPodDockerDaemonCgroup(procRoot, 34567, podCg) {
		t.Fatal("pidInPodDockerDaemonCgroup rejected matching docker-daemon PID")
	}

	// Case A: recycled st.DockerdPID + foreign dockerd.pid -> zero terminations.
	rtRoot := t.TempDir()
	privA := filepath.Join(rtRoot, "pod-a", "private")
	if err := os.MkdirAll(privA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(privA, "dockerd.pid"), []byte("23456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var killed []int
	p := &Plugin{
		RuntimeRoot: rtRoot,
		ProcRoot:    procRoot,
		CgroupRoot:  t.TempDir(),
		TerminateFn: func(pid int, _ time.Duration) { killed = append(killed, pid) },
	}
	p.teardownByState(PodState{
		NeverSpawned:      true,
		DockerdPID:        curPID,
		DockerdStartTicks: 1111, // mismatch with 9999 in procRoot
		Policy: Policy{
			PodKey:     "pod-a",
			PodCgroup:  podCg,
			PrivateDir: privA,
		},
	})
	if len(killed) != 0 {
		t.Fatalf("Case A terminated PIDs %v, want none (recycled/foreign PIDs)", killed)
	}

	// Case B: verified dockerd.pid inside <podCgroup>/docker-daemon IS terminated.
	privB := filepath.Join(rtRoot, "pod-b", "private")
	if err := os.MkdirAll(privB, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(privB, "dockerd.pid"), []byte("34567\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	killed = nil
	p.teardownByState(PodState{
		NeverSpawned:      true,
		DockerdPID:        curPID,
		DockerdStartTicks: 1111,
		Policy: Policy{
			PodKey:     "pod-b",
			PodCgroup:  podCg,
			PrivateDir: privB,
		},
	})
	if len(killed) != 1 || killed[0] != 34567 {
		t.Fatalf("Case B terminated PIDs %v, want [34567]", killed)
	}
}

func FuzzNormalizeMapKeysAndRewriteCreate(f *testing.F) {
	f.Add(`{"Image":"alpine","HostConfig":{"Privileged":true,"Binds":["/workspace:/w"]}}`)
	f.Add(`{"image":"x","hostconfig":{"privileged":true,"PRIVILEGED":false}}`)
	f.Add(`{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/etc","Target":"/x"}],"CapAdd":["ALL"]}}`)
	f.Add(`{"HostConfig":{"NetworkMode":"host","PidMode":"host","Devices":[{"PathOnHost":"/dev/kmsg"}]}}`)
	dir := f.TempDir()
	no := false
	pol := Policy{
		PodKey:           "pod-fuzz",
		WorkloadPID:      os.Getpid(),
		MountPath:        "/run/devbox-docker",
		PrivateDir:       filepath.Join(dir, "priv"),
		BindsDir:         filepath.Join(dir, "priv", "binds"),
		AllowHostNetwork: &no,
		AllowHostPID:     &no,
	}
	p := NewPodProxy(pol, filepath.Join(dir, "g.sock"), filepath.Join(dir, "d.sock"))
	p.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		cleaned, err := ValidateBindSourcePath(req.RawSrc, req.Forbidden)
		if err != nil {
			return "", "", false, err
		}
		key := CanonicalBindKey(cleaned)
		return key, filepath.Join(req.BindsDir, key), true, nil
	}
	p.UnmountBindFn = func(string) error { return nil }
	f.Fuzz(func(t *testing.T, raw string) {
		var payload map[string]any
		if json.Unmarshal([]byte(raw), &payload) != nil || payload == nil {
			return
		}
		out, keys, _, err := p.rewriteContainerCreate(pol, payload)
		p.releasePendingBinds(keys, "")
		if err != nil {
			return
		}
		hc, _ := out["HostConfig"].(map[string]any)
		if hc == nil {
			return
		}
		if v, _ := hc["Privileged"].(bool); v {
			t.Fatalf("rewrite kept Privileged=true: %s", raw)
		}
		if nm, _ := hc["NetworkMode"].(string); strings.EqualFold(nm, "host") {
			t.Fatalf("rewrite kept host network: %s", raw)
		}
		if pm, _ := hc["PidMode"].(string); strings.EqualFold(pm, "host") {
			t.Fatalf("rewrite kept host pid: %s", raw)
		}
	})
}

func FuzzValidateBindAndMountPaths(f *testing.F) {
	for _, s := range []string{"/workspace", "/proc/1/root", "/run/devbox-docker/../../etc", "relative", "//var//lib/docker-nri", "/"} {
		f.Add(s)
	}
	forbidden := []string{"/run/devbox-docker", "/var/lib/docker-nri"}
	f.Fuzz(func(t *testing.T, raw string) {
		cleaned, err := ValidateBindSourcePath(raw, forbidden)
		if err != nil {
			return
		}
		if !strings.HasPrefix(cleaned, "/") {
			t.Fatalf("accepted non-absolute %q -> %q", raw, cleaned)
		}
		for _, pfx := range append(append([]string{}, forbidden...), builtinForbiddenBindPrefixes...) {
			if pathHasPrefix(cleaned, pfx) {
				t.Fatalf("accepted forbidden %q -> %q (prefix %q)", raw, cleaned, pfx)
			}
		}
		key := CanonicalBindKey(cleaned)
		if key == "" || strings.Contains(key, "/") || key == "." || key == ".." {
			t.Fatalf("CanonicalBindKey(%q) = %q is not a safe single path element", cleaned, key)
		}
		if _, err := validateAnnotationMountPath(raw, "fuzz"); err == nil && !strings.HasPrefix(raw, "/") {
			t.Fatalf("validateAnnotationMountPath accepted relative %q", raw)
		}
	})
}

func FuzzParseHostsTomlCA(f *testing.F) {
	f.Add("ca = \"/etc/certs/ca.crt\"\n")
	f.Add("[host.\"https://r\"]\n  ca = [\"/a.crt\", \"/b.crt\"]\n")
	f.Add("ca = [\n \"/a\",\n \"/b\"\n]\n")
	f.Add("ca = [\"unterminated")
	f.Fuzz(func(t *testing.T, raw string) {
		for _, ca := range parseHostsTomlCA([]byte(raw)) {
			if ca == "" {
				t.Fatalf("empty CA path from %q", raw)
			}
		}
	})
}
