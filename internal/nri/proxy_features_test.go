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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newUnixHTTPClient(sock string) (*http.Client, func()) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}, tr.CloseIdleConnections
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !cond() {
		t.Fatal(msg)
	}
}

func TestProxyBuildKitQuotaAndCleanupRefresh(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-bk-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "d.sock")
	guestSock := filepath.Join(shortDir, "g.sock")

	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/grpc"), strings.HasSuffix(r.URL.Path, "/session"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case strings.Contains(r.URL.Path, "/images/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		case strings.Contains(r.URL.Path, "/volumes/") && r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/build/prune"),
			strings.HasSuffix(r.URL.Path, "/system/prune"),
			strings.HasSuffix(r.URL.Path, "/images/prune"),
			strings.HasSuffix(r.URL.Path, "/volumes/prune"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"SpaceReclaimed":4096}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var usage atomic.Int64
	var measureCalls atomic.Int32
	usage.Store(120 << 20)

	var auditBuf syncBuffer
	metrics := NewMetrics("0.3.0")
	proxy := NewPodProxy(Policy{
		PodKey:            "pod-bk",
		StorageLimitBytes: 100 << 20,
	}, guestSock, daemonSock)
	proxy.Metrics = metrics
	proxy.Audit = &AuditLogger{Logger: NewLogger("info", "json", &auditBuf), Enabled: true}
	proxy.MeasureFn = func(Policy) int64 {
		measureCalls.Add(1)
		return usage.Load()
	}

	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.CloseListener)
	proxy.WaitUntilDaemonReady()

	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)

	// Quota checks never block on measurement; prime the cache first.
	proxy.RefreshQuotaSync()

	// Over quota: POST /grpc and POST /session must return 507 Insufficient Storage.
	for _, ep := range []string{"/v1.47/grpc", "/v1.47/session"} {
		resp, err := client.Post("http://docker"+ep, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("POST %s error = %v", ep, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusInsufficientStorage {
			t.Fatalf("POST %s over-quota status = %d, want 507", ep, resp.StatusCode)
		}
	}

	// Verify quota rejections metric & audit records.
	mw := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(mw.Body.String(), "docker_nri_quota_rejections_total 2\n") {
		t.Fatalf("expected 2 quota rejections in metrics, got:\n%s", mw.Body.String())
	}
	if !strings.Contains(auditBuf.String(), `"action":"storage_write"`) || !strings.Contains(auditBuf.String(), `"reason":"quota_exceeded"`) {
		t.Fatalf("expected storage_write quota_exceeded audit entry, got:\n%s", auditBuf.String())
	}

	// Simulate reclaiming space via cleanup endpoints: each triggers async quota refresh.
	usage.Store(10 << 20)
	cleanupReqs := []struct {
		method string
		path   string
	}{
		{http.MethodDelete, "/v1.47/images/alpine:latest"},
		{http.MethodDelete, "/v1.47/volumes/vol-1"},
		{http.MethodPost, "/v1.47/images/prune"},
		{http.MethodPost, "/v1.47/volumes/prune"},
		{http.MethodPost, "/v1.47/build/prune"},
		{http.MethodPost, "/v1.47/system/prune"},
	}
	for _, tc := range cleanupReqs {
		before := measureCalls.Load()
		req, _ := http.NewRequest(tc.method, "http://docker"+tc.path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s error = %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		waitUntil(t, 2*time.Second, func() bool {
			return measureCalls.Load() > before
		}, tc.method+" "+tc.path+" did not trigger async quota refresh")
	}

	// Quota snapshot should converge to 10 MiB and allow /grpc and /session.
	waitUntil(t, 2*time.Second, func() bool {
		used, limit := proxy.QuotaSnapshot()
		return used == 10<<20 && limit == 100<<20
	}, "QuotaSnapshot() did not converge to (10MiB, 100MiB)")
	for _, ep := range []string{"/v1.47/grpc", "/v1.47/session"} {
		resp, err := client.Post("http://docker"+ep, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("POST %s under-quota error = %v", ep, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s under-quota status = %d, want 200", ep, resp.StatusCode)
		}
	}
}

func TestProxyOnDemandSpawnAndResetReadyLifecycle(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-lazy-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "d.sock")
	guestSock := filepath.Join(shortDir, "g.sock")

	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	proxy := NewPodProxy(Policy{PodKey: "pod-lazy"}, guestSock, daemonSock)
	if proxy.IsReady() {
		t.Fatal("new proxy should start unready")
	}

	var spawnCount atomic.Int32
	var spawnFail atomic.Bool
	proxy.OnDemandSpawn = func() error {
		spawnCount.Add(1)
		if spawnFail.Load() {
			return errors.New("spawn exploded")
		}
		go proxy.WaitUntilDaemonReady()
		return nil
	}

	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.CloseListener)

	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)

	// First request triggers OnDemandSpawn, waits until /_ping marks ready, and succeeds.
	beforeActivity := proxy.LastActivity()
	time.Sleep(15 * time.Millisecond)
	resp, err := client.Get("http://docker/_ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lazy /_ping status = %d, want 200", resp.StatusCode)
	}
	if spawnCount.Load() != 1 || !proxy.IsReady() {
		t.Fatalf("spawnCount=%d IsReady=%t, want (1, true)", spawnCount.Load(), proxy.IsReady())
	}
	if !proxy.LastActivity().After(beforeActivity) {
		t.Fatalf("LastActivity did not advance: before=%v after=%v", beforeActivity, proxy.LastActivity())
	}

	// Second request while already ready must NOT invoke OnDemandSpawn again.
	resp2, err := client.Get("http://docker/_ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if spawnCount.Load() != 1 {
		t.Fatalf("spawnCount = %d, want 1 when already ready", spawnCount.Load())
	}

	// ResetReady simulates idle-stop/watchdog restart; failing spawn returns 503.
	proxy.ResetReady()
	if proxy.IsReady() {
		t.Fatal("proxy should be unready after ResetReady()")
	}
	spawnFail.Store(true)
	respFail, err := client.Get("http://docker/_ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = respFail.Body.Close()
	if respFail.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("failed OnDemandSpawn status = %d, want 503", respFail.StatusCode)
	}

	// Recovering spawn re-marks ready and serves 200 OK again.
	spawnFail.Store(false)
	resp3, err := client.Get("http://docker/_ping")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || !proxy.IsReady() {
		t.Fatalf("recovered /_ping = (%d, ready=%t), want (200, true)", resp3.StatusCode, proxy.IsReady())
	}

	// Idempotent MarkReady / ResetReady transitions must never panic.
	proxy.MarkReady()
	proxy.MarkReady()
	if !proxy.IsReady() {
		t.Fatal("proxy should remain ready after duplicate MarkReady()")
	}
	proxy.ResetReady()
	proxy.ResetReady()
	if proxy.IsReady() {
		t.Fatal("proxy should remain unready after duplicate ResetReady()")
	}
}

func TestProxyGovernanceRegistryMaxContainersHostNSAndAuditMetrics(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-gov-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "d.sock")
	guestSock := filepath.Join(shortDir, "g.sock")

	var mu sync.Mutex
	containerCount := 0
	var pulledImages []string

	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/images/create"):
			mu.Lock()
			pulledImages = append(pulledImages, r.URL.RawQuery)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"Pull complete"}`))
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			mu.Lock()
			n := containerCount
			mu.Unlock()
			out := make([]map[string]string, 0, n)
			for i := range n {
				out = append(out, map[string]string{"Id": "cid-" + string(rune('a'+i))})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			mu.Lock()
			containerCount++
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"cid-new"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	allowFalse := false
	pol := Policy{
		PodKey:              "pod-gov",
		WorkloadPID:         os.Getpid(),
		MountPath:           "/run/devbox-docker",
		AllowedRegistries:   []string{"ghcr.io/scclabs/*"},
		BlockedRegistries:   []string{"ghcr.io/scclabs/evil"},
		MaxContainersPerPod: 2,
		AllowHostNetwork:    &allowFalse,
		AllowHostPID:        &allowFalse,
		SocketMode:          0o600,
	}

	var auditBuf syncBuffer
	metrics := NewMetrics("0.3.0")
	proxy := NewPodProxy(pol, guestSock, daemonSock)
	proxy.Metrics = metrics
	proxy.Audit = &AuditLogger{Logger: NewLogger("info", "json", &auditBuf), Enabled: true}

	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.CloseListener)
	proxy.WaitUntilDaemonReady()

	sockInfo, err := os.Stat(guestSock)
	if err != nil {
		t.Fatal(err)
	}
	if sockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("guest socket mode = %#o, want 0600", sockInfo.Mode().Perm())
	}

	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)

	// 1. Registry allowlist/denylist on POST /images/create (including short names like alpine).
	for _, imgQuery := range []string{
		"fromImage=alpine",
		"fromImage=ghcr.io/scclabs/evil:latest",
		"fromImage=docker.io/library/ubuntu&tag=24.04",
	} {
		resp, err := client.Post("http://docker/v1.47/images/create?"+imgQuery, "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /images/create?%s status = %d, want 403", imgQuery, resp.StatusCode)
		}
	}

	// Allowed registry pull succeeds and docker import (fromSrc without fromImage) skips registry check.
	for _, imgQuery := range []string{
		"fromImage=ghcr.io/scclabs/tools/cli&tag=v1.0",
		"fromSrc=-&repo=localimg&tag=v1",
	} {
		resp, err := client.Post("http://docker/v1.47/images/create?"+imgQuery, "application/x-tar", strings.NewReader("tar"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST /images/create?%s status = %d, want 200", imgQuery, resp.StatusCode)
		}
	}
	mu.Lock()
	gotPullCount := len(pulledImages)
	mu.Unlock()
	if gotPullCount != 2 {
		t.Fatalf("expected only 2 allowed /images/create requests upstream, got %d", gotPullCount)
	}

	// 2. Registry allowlist/denylist on POST /containers/create (including lowercase "image" and short "alpine").
	for _, body := range []string{
		`{"Image":"alpine"}`,
		`{"image":"alpine:3.20"}`,
		`{"Image":"ghcr.io/scclabs/evil:v1"}`,
	} {
		resp, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /containers/create (%s) status = %d, want 403", body, resp.StatusCode)
		}
	}

	// 3. AllowHostNetwork=false and AllowHostPID=false return 403.
	for _, body := range []string{
		`{"Image":"ghcr.io/scclabs/app:v1","HostConfig":{"NetworkMode":"host"}}`,
		`{"Image":"ghcr.io/scclabs/app:v1","HostConfig":{"PidMode":"host"}}`,
		`{"Image":"ghcr.io/scclabs/app:v1","Labels":{"docker.nri.scclabs.dev/pid-mode":"pod"}}`,
	} {
		resp, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST /containers/create host NS (%s) status = %d, want 403", body, resp.StatusCode)
		}
	}

	// 4. MaxContainersPerPod: create 2 allowed containers, 3rd returns 429 Too Many Requests.
	for i := range 2 {
		resp, err := client.Post("http://docker/v1.47/containers/create", "application/json",
			strings.NewReader(`{"image":"ghcr.io/scclabs/app:v1"}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create #%d status = %d, want 201", i+1, resp.StatusCode)
		}
	}
	resp429, err := client.Post("http://docker/v1.47/containers/create", "application/json",
		strings.NewReader(`{"Image":"ghcr.io/scclabs/app:v1"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp429.Body.Close()
	if resp429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("3rd create status = %d, want 429", resp429.StatusCode)
	}

	// 5. Verify blocked endpoint, volume driver, and container update rejections record metrics & audit.
	respSwarm, err := client.Post("http://docker/v1.47/swarm/init", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respSwarm.Body.Close()
	if respSwarm.StatusCode != http.StatusForbidden {
		t.Fatalf("/swarm/init status = %d, want 403", respSwarm.StatusCode)
	}
	respVol, err := client.Post("http://docker/v1.47/volumes/create", "application/json", strings.NewReader(`{"Name":"badvol","Driver":"nfs"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respVol.Body.Close()
	if respVol.StatusCode != http.StatusBadRequest {
		t.Fatalf("/volumes/create bad driver status = %d, want 400", respVol.StatusCode)
	}
	respUpd, err := client.Post("http://docker/v1.47/containers/cid-1/update", "application/json", strings.NewReader(`{"Devices":[{"PathOnHost":"/dev/kmsg"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respUpd.Body.Close()
	if respUpd.StatusCode != http.StatusBadRequest {
		t.Fatalf("/containers/cid-1/update Devices status = %d, want 400", respUpd.StatusCode)
	}

	// 6. Verify Metrics & AuditLogger captured denials and allows.
	waitUntil(t, time.Second, func() bool {
		mw := httptest.NewRecorder()
		metrics.Handler().ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		body := mw.Body.String()
		return strings.Contains(body, `docker_nri_policy_denials_total{reason="registry"} 6`) &&
			strings.Contains(body, `docker_nri_policy_denials_total{reason="host_network"} 1`) &&
			strings.Contains(body, `docker_nri_policy_denials_total{reason="host_pid"} 2`) &&
			strings.Contains(body, `docker_nri_policy_denials_total{reason="max_containers"} 1`) &&
			strings.Contains(body, `docker_nri_policy_denials_total{reason="blocked_endpoint"} 1`) &&
			strings.Contains(body, `docker_nri_policy_denials_total{reason="volume_driver"} 1`) &&
			strings.Contains(body, `docker_nri_policy_denials_total{reason="device"} 1`) &&
			strings.Contains(body, `docker_nri_proxy_requests_total{method="POST",status_class="2xx"}`) &&
			strings.Contains(body, `docker_nri_proxy_requests_total{method="POST",status_class="4xx"}`)
	}, "metrics did not record expected policy denials and proxy requests")

	waitUntil(t, time.Second, func() bool {
		logs := auditBuf.String()
		return strings.Contains(logs, `"action":"image_pull"`) &&
			strings.Contains(logs, `"action":"container_create"`) &&
			strings.Contains(logs, `"action":"volume_create"`) &&
			strings.Contains(logs, `"action":"container_update"`) &&
			strings.Contains(logs, `"action":"api_request"`) &&
			strings.Contains(logs, `"decision":"allow"`) &&
			strings.Contains(logs, `"decision":"deny"`)
	}, "audit log missing expected allow/deny entries")
}

func TestProxyAllowedDevicesCDIGPUsAndPodExtraHosts(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-dev-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "d.sock")
	guestSock := filepath.Join(shortDir, "g.sock")

	var mu sync.Mutex
	var lastCreate map[string]any

	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			raw, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			mu.Lock()
			lastCreate = m
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"cid-dev"}`))
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	pol := Policy{
		PodKey:      "pod-dev",
		WorkloadPID: os.Getpid(),
		GPUDevices: []GPUDevice{
			{
				HostPath:      "/dev/nvidia2",
				Path:          "/dev/nvidia0",
				Major:         195,
				Minor:         2,
				IsPrimaryCard: true,
				UUID:          "GPU-11111111-aaaa-bbbb-cccc-000000000001",
			},
			{
				HostPath:      "/dev/nvidia5",
				Path:          "/dev/nvidia1",
				Major:         195,
				Minor:         5,
				IsPrimaryCard: true,
				UUID:          "GPU-22222222-aaaa-bbbb-cccc-000000000002",
			},
			{
				HostPath: "/dev/nvidiactl",
				Path:     "/dev/nvidiactl",
				Major:    195,
				Minor:    255,
			},
		},
		AllowedDevices: []AllowedDevice{
			{HostPath: "/dev/net/tun", Path: "/dev/net/tun", Major: 10, Minor: 200},
			{HostPath: "/dev/infiniband/uverbs2", Path: "/dev/infiniband/uverbs0", Major: 231, Minor: 192},
		},
		PodExtraHosts: []string{
			"db.internal:10.96.1.20",
			"cache.internal:10.96.1.21",
		},
	}

	metrics := NewMetrics("0.3.0")
	proxy := NewPodProxy(pol, guestSock, daemonSock)
	proxy.Metrics = metrics
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.CloseListener)
	proxy.WaitUntilDaemonReady()

	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)

	// 1. Disallowed device /dev/kmsg must be rejected with 403 Forbidden.
	badDevBody := `{"Image":"alpine","HostConfig":{"Devices":[{"PathOnHost":"/dev/kmsg","PathInContainer":"/dev/kmsg"}]}}`
	respBad, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(badDevBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("/dev/kmsg status = %d, want 403", respBad.StatusCode)
	}

	// Spoofed PathOnHost=/dev/kmsg paired with PathInContainer=/dev/net/tun must also be rejected.
	spoofBody := `{"Image":"alpine","HostConfig":{"Devices":[{"PathOnHost":"/dev/kmsg","PathInContainer":"/dev/net/tun"}]}}`
	respSpoof, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(spoofBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = respSpoof.Body.Close()
	if respSpoof.StatusCode != http.StatusForbidden {
		t.Fatalf("spoofed device status = %d, want 403", respSpoof.StatusCode)
	}

	// 2. AllowedDevices (/dev/net/tun + /dev/infiniband/uverbs0) combined with CDI GPU request + ExtraHosts.
	comboBody := map[string]any{
		"Image": "nvidia/cuda:12.4.1-base-ubuntu22.04",
		"HostConfig": map[string]any{
			"devices": []map[string]any{
				{"pathonhost": "/dev/net/tun", "pathincontainer": "/dev/net/tun", "cgrouppermissions": "r"},
				{"PathOnHost": "/dev/infiniband/uverbs0", "PathInContainer": "/dev/infiniband/uverbs0"},
			},
			"DeviceRequests": []map[string]any{
				{
					"Driver":    "cdi",
					"DeviceIDs": []string{"nvidia.com/gpu=GPU-22222222-AAAA-BBBB-CCCC-000000000002"},
				},
			},
			"extrahosts": []string{"db.internal:10.0.0.99", "custom.local:10.0.0.1"},
		},
	}
	rawCombo, _ := json.Marshal(comboBody)
	respOK, err := client.Post("http://docker/v1.47/containers/create", "application/json", bytes.NewReader(rawCombo))
	if err != nil {
		t.Fatal(err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusCreated {
		t.Fatalf("combo create status = %d, want 201", respOK.StatusCode)
	}

	mu.Lock()
	hc, _ := lastCreate["HostConfig"].(map[string]any)
	envList, _ := lastCreate["Env"].([]any)
	mu.Unlock()

	// Verify both AllowedDevices (with rewritten HostPath) and CDI-selected GPU devices are preserved.
	devs, _ := hc["Devices"].([]any)
	if len(devs) != 4 {
		t.Fatalf("combined Devices = %+v, want 4 (tun, uverbs0->uverbs2, nvidia1->nvidia5, nvidiactl)", devs)
	}
	gotByCtr := map[string]string{}
	gotPerms := map[string]any{}
	for _, item := range devs {
		m, _ := item.(map[string]any)
		ctrPath := m["PathInContainer"].(string)
		gotByCtr[ctrPath] = m["PathOnHost"].(string)
		gotPerms[ctrPath] = m["CgroupPermissions"]
	}
	if gotPerms["/dev/net/tun"] != "r" ||
		gotPerms["/dev/infiniband/uverbs0"] != "rwm" ||
		gotPerms["/dev/nvidia1"] != "rwm" ||
		gotPerms["/dev/nvidiactl"] != "rwm" {
		t.Fatalf("unexpected device CgroupPermissions: %+v", gotPerms)
	}
	if gotByCtr["/dev/net/tun"] != "/dev/net/tun" ||
		gotByCtr["/dev/infiniband/uverbs0"] != "/dev/infiniband/uverbs2" ||
		gotByCtr["/dev/nvidia1"] != "/dev/nvidia5" ||
		gotByCtr["/dev/nvidiactl"] != "/dev/nvidiactl" {
		t.Fatalf("unexpected rewritten devices map: %+v", gotByCtr)
	}
	if _, hasSelectedGPU0 := gotByCtr["/dev/nvidia0"]; hasSelectedGPU0 {
		t.Fatalf("CDI UUID selected GPU0 unexpectedly: %+v", gotByCtr)
	}

	hasVoidEnv := false
	for _, e := range envList {
		if s, _ := e.(string); s == "NVIDIA_VISIBLE_DEVICES=void" {
			hasVoidEnv = true
		}
	}
	if !hasVoidEnv {
		t.Fatalf("expected NVIDIA_VISIBLE_DEVICES=void in Env, got %v", envList)
	}

	// Verify ExtraHosts preserved user override for db.internal and merged cache.internal without duplicating db.internal.
	extraHostsRaw, _ := hc["ExtraHosts"].([]any)
	var extraHosts []string
	for _, h := range extraHostsRaw {
		extraHosts = append(extraHosts, h.(string))
	}
	wantEH := []string{"db.internal:10.0.0.99", "custom.local:10.0.0.1", "cache.internal:10.96.1.21"}
	if len(extraHosts) != len(wantEH) {
		t.Fatalf("ExtraHosts = %v, want %v", extraHosts, wantEH)
	}
	for i := range wantEH {
		if extraHosts[i] != wantEH[i] {
			t.Fatalf("ExtraHosts[%d] = %q, want %q (full=%v)", i, extraHosts[i], wantEH[i], extraHosts)
		}
	}

	// Also verify DeviceIDs without Driver="cdi" (bare UUID / MIG ID) resolves properly.
	uuidReq := map[string]any{
		"Image": "ubuntu",
		"HostConfig": map[string]any{
			"DeviceRequests": []map[string]any{
				{"DeviceIDs": []string{"GPU-11111111-aaaa-bbbb-cccc-000000000001"}},
			},
		},
	}
	rawUUID, _ := json.Marshal(uuidReq)
	respUUID, err := client.Post("http://docker/v1.47/containers/create", "application/json", bytes.NewReader(rawUUID))
	if err != nil {
		t.Fatal(err)
	}
	_ = respUUID.Body.Close()
	if respUUID.StatusCode != http.StatusCreated {
		t.Fatalf("bare UUID DeviceRequest status = %d, want 201", respUUID.StatusCode)
	}
	mu.Lock()
	hcUUID, _ := lastCreate["HostConfig"].(map[string]any)
	mu.Unlock()
	devsUUID, _ := hcUUID["Devices"].([]any)
	if len(devsUUID) != 2 {
		t.Fatalf("bare UUID Devices = %+v, want 2 (nvidia0 + nvidiactl)", devsUUID)
	}

	mw := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(mw.Body.String(), `docker_nri_policy_denials_total{reason="device"} 2`) {
		t.Fatalf("expected 2 device policy denials in metrics, got:\n%s", mw.Body.String())
	}
}

func TestProxyBindsSubdirIsolationAndMultiContainerPersistence(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	pol1 := Policy{
		PodKey:         "pod-mc",
		WorkloadPID:    1111,
		MountPath:      "/run/c1-docker",
		PersistentData: true,
		BindsDir:       filepath.Join(tmp, "binds-c1"),
		DataDir:        filepath.Join(tmp, "data"),
	}
	pol2 := Policy{
		PodKey:         "pod-mc",
		WorkloadPID:    2222,
		MountPath:      "/run/c2-docker",
		PersistentData: true,
		BindsDir:       filepath.Join(tmp, "binds-c2"),
		DataDir:        filepath.Join(tmp, "data"),
	}
	if err := os.MkdirAll(pol1.DataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	p1 := NewPodProxy(pol1, filepath.Join(tmp, "g1.sock"), filepath.Join(tmp, "d.sock"))
	p1.BindsSubdir = "c1"
	p2 := NewPodProxy(pol2, filepath.Join(tmp, "g2.sock"), filepath.Join(tmp, "d.sock"))
	p2.BindsSubdir = "c2"

	stageFn := func(req BindStageRequest) (string, string, bool, error) {
		bindsDir, rawSrc := req.BindsDir, req.RawSrc
		k := CanonicalBindKey(rawSrc)
		return k, filepath.Join(bindsDir, k), true, nil
	}
	p1.StageBindFn = stageFn
	p2.StageBindFn = stageFn
	p1.UnmountBindFn = func(string) error { return nil }
	p2.UnmountBindFn = func(string) error { return nil }

	_, keys1, _, err := p1.rewriteContainerCreate(pol1, map[string]any{
		"Image":      "alpine",
		"HostConfig": map[string]any{"Binds": []any{"/workspace:/w"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, keys2, _, err := p2.rewriteContainerCreate(pol2, map[string]any{
		"Image":      "alpine",
		"HostConfig": map[string]any{"Binds": []any{"/workspace:/w"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(keys1) != 1 || len(keys2) != 1 {
		t.Fatalf("expected one bind key each, got keys1=%v keys2=%v", keys1, keys2)
	}
	if p1.StagedBindCount() != 1 || p2.StagedBindCount() != 1 {
		t.Fatalf("unexpected StagedBindCount: p1=%d p2=%d", p1.StagedBindCount(), p2.StagedBindCount())
	}

	p1.releasePendingBinds(keys1, "cid-1")
	p2.releasePendingBinds(keys2, "cid-2")

	// Verify .docker-nri-binds.json preserves both containers' prefixed keys.
	rawManifest, err := os.ReadFile(filepath.Join(pol1.DataDir, PersistedBindsFilename))
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]string
	if err := json.Unmarshal(rawManifest, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["c1/"+keys1[0]] != "/workspace" || saved["c2/"+keys2[0]] != "/workspace" || len(saved) != 2 {
		t.Fatalf("unexpected persisted binds manifest: %+v", saved)
	}

	// RestagePersistedBinds for c1 proxy only restages c1's entries.
	p1Restage := NewPodProxy(pol1, filepath.Join(tmp, "g1b.sock"), filepath.Join(tmp, "d.sock"))
	p1Restage.BindsSubdir = "c1"
	p1Restage.StageBindFn = stageFn
	p1Restage.RestagePersistedBinds(pol1)
	if p1Restage.StagedBindCount() != 1 {
		t.Fatalf("RestagePersistedBinds count = %d, want 1", p1Restage.StagedBindCount())
	}
}

func TestProxyPrimaryAndSecondaryPersistedBindIsolation(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	polPrimary := Policy{
		PodKey:         "pod-mc-prim",
		WorkloadPID:    1111,
		MountPath:      "/run/devbox-docker",
		PersistentData: true,
		BindsDir:       filepath.Join(tmp, "binds"),
		DataDir:        dataDir,
	}
	polSidecar := Policy{
		PodKey:         "pod-mc-prim",
		WorkloadPID:    2222,
		MountPath:      "/run/sidecar-docker",
		PersistentData: true,
		BindsDir:       filepath.Join(tmp, "binds"),
		DataDir:        dataDir,
	}

	pPrimary := NewPodProxy(polPrimary, filepath.Join(tmp, "g1.sock"), filepath.Join(tmp, "d.sock"))
	// Primary proxy models a legacy attachment using the shared binds dir ("").
	pSidecar := NewPodProxy(polSidecar, filepath.Join(tmp, "g2.sock"), filepath.Join(tmp, "d.sock"))
	pSidecar.BindsSubdir = "sidecar"

	stageFn := func(req BindStageRequest) (string, string, bool, error) {
		bindsDir, rawSrc := req.BindsDir, req.RawSrc
		k := CanonicalBindKey(rawSrc)
		return k, filepath.Join(bindsDir, k), true, nil
	}
	pPrimary.StageBindFn = stageFn
	pSidecar.StageBindFn = stageFn
	pPrimary.UnmountBindFn = func(string) error { return nil }
	pSidecar.UnmountBindFn = func(string) error { return nil }

	_, keysP1, _, err := pPrimary.rewriteContainerCreate(polPrimary, map[string]any{
		"Image":      "alpine",
		"HostConfig": map[string]any{"Binds": []any{"/workspace/primary:/w"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, keysS1, _, err := pSidecar.rewriteContainerCreate(polSidecar, map[string]any{
		"Image":      "alpine",
		"HostConfig": map[string]any{"Binds": []any{"/workspace/sidecar:/w"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Saving again from primary (BindsSubdir == "") MUST NOT clobber sidecar's entry!
	_, keysP2, _, err := pPrimary.rewriteContainerCreate(polPrimary, map[string]any{
		"Image":      "alpine",
		"HostConfig": map[string]any{"Binds": []any{"/workspace/primary2:/w2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pPrimary.releasePendingBinds(keysP1, "cid-p1")
	pPrimary.releasePendingBinds(keysP2, "cid-p2")
	pSidecar.releasePendingBinds(keysS1, "cid-s1")

	rawManifest, err := os.ReadFile(filepath.Join(dataDir, PersistedBindsFilename))
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]string
	if err := json.Unmarshal(rawManifest, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved) != 3 || saved[keysP1[0]] != "/workspace/primary" || saved[keysP2[0]] != "/workspace/primary2" || saved["sidecar/"+keysS1[0]] != "/workspace/sidecar" {
		t.Fatalf("manifest lost entries across primary/secondary saves: %+v", saved)
	}

	// Restage on primary restages ONLY primary's 2 paths.
	var primaryRestaged []string
	pPrimRestage := NewPodProxy(polPrimary, filepath.Join(tmp, "g1b.sock"), filepath.Join(tmp, "d.sock"))
	pPrimRestage.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		bindsDir, rawSrc := req.BindsDir, req.RawSrc
		primaryRestaged = append(primaryRestaged, rawSrc)
		k := CanonicalBindKey(rawSrc)
		return k, filepath.Join(bindsDir, k), true, nil
	}
	pPrimRestage.RestagePersistedBinds(polPrimary)
	slices.Sort(primaryRestaged)
	if !slices.Equal(primaryRestaged, []string{"/workspace/primary", "/workspace/primary2"}) {
		t.Fatalf("primary RestagePersistedBinds = %v, want [/workspace/primary /workspace/primary2]", primaryRestaged)
	}

	// Restage on sidecar restages ONLY sidecar's 1 path.
	var sidecarRestaged []string
	pSideRestage := NewPodProxy(polSidecar, filepath.Join(tmp, "g2b.sock"), filepath.Join(tmp, "d.sock"))
	pSideRestage.BindsSubdir = "sidecar"
	pSideRestage.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		bindsDir, rawSrc := req.BindsDir, req.RawSrc
		sidecarRestaged = append(sidecarRestaged, rawSrc)
		k := CanonicalBindKey(rawSrc)
		return k, filepath.Join(bindsDir, k), true, nil
	}
	pSideRestage.RestagePersistedBinds(polSidecar)
	if !slices.Equal(sidecarRestaged, []string{"/workspace/sidecar"}) {
		t.Fatalf("sidecar RestagePersistedBinds = %v, want [/workspace/sidecar]", sidecarRestaged)
	}
}

func TestProxyExtraAllowedCapabilitiesTmpfsOptionsAndFailClosedMaxContainers(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-cap-tmpfs-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "d.sock")
	guestSock := filepath.Join(shortDir, "g.sock")

	var mu sync.Mutex
	var lastCreate map[string]any
	var failContainerCount atomic.Bool

	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/containers/json"):
			if failContainerCount.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("[]"))
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			raw, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(raw, &m)
			mu.Lock()
			lastCreate = m
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"cid-1"}`))
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	pol := Policy{
		PodKey:                   "pod-cap-tmpfs",
		WorkloadPID:              os.Getpid(),
		MemoryLimitBytes:         1 << 30, // 1 GiB
		ExtraAllowedCapabilities: []string{"CAP_NET_RAW", "ipc_lock"},
		MaxContainersPerPod:      5,
		AllowedDevices: []AllowedDevice{
			{HostPath: "/dev/net/tun", Path: "/dev/net/tun", Major: 10, Minor: 200},
		},
	}
	proxy := NewPodProxy(pol, guestSock, daemonSock)
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.CloseListener)
	proxy.WaitUntilDaemonReady()

	client, closeIdle := newUnixHTTPClient(guestSock)
	t.Cleanup(closeIdle)

	// 1. ExtraAllowedCapabilities preserved (without CAP_ prefix) & TmpfsOptions.Options sanitized.
	reqBody := map[string]any{
		"Image": "alpine",
		"HostConfig": map[string]any{
			"CapAdd": []string{"net_raw", "CAP_IPC_LOCK", "CAP_SYS_ADMIN", "CHOWN"},
			"Mounts": []map[string]any{
				{
					"Type":   "tmpfs",
					"Target": "/scratch",
					"TmpfsOptions": map[string]any{
						"SizeBytes": 8 << 30,
						"Options":   []string{"rw", "suid", "dev", "size=4Gi"},
					},
				},
			},
		},
	}
	rawBody, _ := json.Marshal(reqBody)
	resp, err := client.Post("http://docker/v1.47/containers/create", "application/json", bytes.NewReader(rawBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /containers/create status = %d, want 201", resp.StatusCode)
	}

	mu.Lock()
	hc, _ := lastCreate["HostConfig"].(map[string]any)
	mu.Unlock()

	rawCaps, _ := hc["CapAdd"].([]any)
	var gotCaps []string
	for _, c := range rawCaps {
		gotCaps = append(gotCaps, c.(string))
	}
	if !slices.Equal(gotCaps, []string{"NET_RAW", "IPC_LOCK", "CHOWN"}) {
		t.Fatalf("CapAdd = %v, want [NET_RAW IPC_LOCK CHOWN]", gotCaps)
	}

	mounts, _ := hc["Mounts"].([]any)
	m0, _ := mounts[0].(map[string]any)
	tOpts, _ := m0["TmpfsOptions"].(map[string]any)
	if sz, ok := toInt64(tOpts["SizeBytes"]); !ok || sz != 1<<30 {
		t.Fatalf("TmpfsOptions.SizeBytes = %v, want 1GiB (%d)", tOpts["SizeBytes"], int64(1<<30))
	}
	rawTmpfsOpts, _ := tOpts["Options"].([]any)
	var gotTmpfsOpts []string
	for _, o := range rawTmpfsOpts {
		gotTmpfsOpts = append(gotTmpfsOpts, o.(string))
	}
	if slices.Contains(gotTmpfsOpts, "suid") || slices.Contains(gotTmpfsOpts, "dev") ||
		!slices.Contains(gotTmpfsOpts, "nosuid") || !slices.Contains(gotTmpfsOpts, "nodev") ||
		!slices.Contains(gotTmpfsOpts, "size=1073741824") {
		t.Fatalf("TmpfsOptions.Options = %v, want nosuid,nodev and clamped size=1073741824 without suid/dev", gotTmpfsOpts)
	}

	// 2. Invalid device CgroupPermissions rejected with 400.
	badPermBody := `{"Image":"alpine","HostConfig":{"Devices":[{"PathOnHost":"/dev/net/tun","PathInContainer":"/dev/net/tun","CgroupPermissions":"rwmx"}]}}`
	respPerm, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(badPermBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = respPerm.Body.Close()
	if respPerm.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid CgroupPermissions status = %d, want 400", respPerm.StatusCode)
	}

	// 3. MaxContainersPerPod fails closed with 503 when container count query fails.
	failContainerCount.Store(true)
	resp503, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(`{"Image":"alpine"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp503.Body.Close()
	if resp503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("countPodContainers failure with MaxContainersPerPod>0 status = %d, want 503", resp503.StatusCode)
	}
}
