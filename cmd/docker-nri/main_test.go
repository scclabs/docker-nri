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

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestBundleInstallStampAndRuncSymlink(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-main-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	if code := run("docker-nri", []string{"--version"}); code != 0 {
		t.Fatalf("run(--version) = %d, want 0", code)
	}

	srcBundle := filepath.Join(shortDir, "bundle")
	dockerSrc := filepath.Join(srcBundle, "client", "bin", "docker")
	if err := os.MkdirAll(filepath.Dir(dockerSrc), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dockerSrc, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	optDir := filepath.Join(shortDir, "opt")
	// Simulate a v0.3 install that shipped ctr.
	if err := os.MkdirAll(filepath.Join(optDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(optDir, "bin", "ctr"), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	skipped, err := installHostBundle(srcBundle, optDir)
	if err != nil {
		t.Fatalf("installHostBundle() error = %v", err)
	}
	if skipped {
		t.Fatal("first installHostBundle() reported skipped")
	}
	for _, rel := range []string{
		"bin/docker-nri",
		"bin/docker-nri-runc",
		"shim-bin/runc",
		"shim-bin/buildkit-runc",
		"client/bin/docker",
		bundleStampName,
	} {
		if _, err := os.Stat(filepath.Join(optDir, rel)); err != nil {
			t.Fatalf("missing installed path %s: %v", rel, err)
		}
	}
	if target, err := os.Readlink(filepath.Join(optDir, "bin", "docker-nri-runc")); err != nil || target != "docker-nri" {
		t.Fatalf("bin/docker-nri-runc readlink = %q, %v; want symlink to docker-nri", target, err)
	}
	if _, err := os.Lstat(filepath.Join(optDir, "bin", "ctr")); !os.IsNotExist(err) {
		t.Fatalf("legacy bin/ctr not removed: %v", err)
	}
	stamp, err := os.ReadFile(filepath.Join(optDir, bundleStampName))
	if err != nil || !strings.Contains(string(stamp), "sha256 ") || !strings.Contains(string(stamp), "version "+version) {
		t.Fatalf("unexpected stamp %q: %v", stamp, err)
	}

	// Restart with identical content: O(1) skip.
	skipped, err = installHostBundle(srcBundle, optDir)
	if err != nil || !skipped {
		t.Fatalf("second installHostBundle() = %v, %v; want skipped", skipped, err)
	}

	// A missing installed file forces reinstall even when the stamp matches.
	if err := os.Remove(filepath.Join(optDir, "client", "bin", "docker")); err != nil {
		t.Fatal(err)
	}
	skipped, err = installHostBundle(srcBundle, optDir)
	if err != nil || skipped {
		t.Fatalf("installHostBundle() after removal = %v, %v; want reinstall", skipped, err)
	}
	if _, err := os.Stat(filepath.Join(optDir, "client", "bin", "docker")); err != nil {
		t.Fatalf("client/bin/docker not restored: %v", err)
	}

	// Changed bundle content invalidates the stamp.
	if err := os.WriteFile(dockerSrc, []byte("fake-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Hour)
	_ = os.Chtimes(dockerSrc, future, future)
	skipped, err = installHostBundle(srcBundle, optDir)
	if err != nil || skipped {
		t.Fatalf("installHostBundle() after bundle change = %v, %v; want reinstall", skipped, err)
	}
	if got, _ := os.ReadFile(filepath.Join(optDir, "client", "bin", "docker")); string(got) != "fake-v2" {
		t.Fatalf("client/bin/docker = %q, want fake-v2", got)
	}
}

func TestConfigFileLoadingAndRemovedFlags(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := `{
		"logging": {"level": "warn", "format": "text"},
		"audit": {"enabled": false},
		"metrics": {"addr": ":9090", "healthAddr": ":9191"},
		"storage": {"defaultLimit": "40Gi", "maxLimit": "80Gi"},
		"daemon": {"registryCertsDir": "/etc/docker-nri/certs.d"}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	opts, err := parseCLIOptions([]string{"--config-file=" + cfgPath})
	if err != nil {
		t.Fatalf("parseCLIOptions() error = %v", err)
	}
	rc, err := loadRuntimeConfig(opts.configFile)
	if err != nil {
		t.Fatalf("loadRuntimeConfig() error = %v", err)
	}
	if rc.Logging.Level != "warn" || rc.Logging.Format != "text" ||
		rc.Audit.Enabled || rc.Metrics.Addr != ":9090" || rc.EffectiveHealthAddr() != ":9191" ||
		rc.Storage.DefaultLimit != "40Gi" || rc.Storage.MaxLimit != "80Gi" ||
		rc.Daemon.RegistryCertsDir != "/etc/docker-nri/certs.d" {
		t.Fatalf("unexpected loaded config: %+v", rc)
	}

	// Defaults: metrics disabled, health always on.
	rcDef, err := loadRuntimeConfig("")
	if err != nil {
		t.Fatalf("loadRuntimeConfig(\"\") error = %v", err)
	}
	if rcDef.Metrics.Addr != "" || rcDef.EffectiveHealthAddr() != nri.DefaultHealthAddr {
		t.Fatalf("unexpected defaults: metrics=%q health=%q", rcDef.Metrics.Addr, rcDef.EffectiveHealthAddr())
	}

	// Policy-bearing CLI flags were removed: the config file is the single source.
	for _, removed := range []string{
		"--metrics-addr=:9191",
		"--log-level=debug",
		"--log-format=json",
		"--audit-log",
		"--default-storage-limit=25Gi",
		"--max-storage-limit=60Gi",
		"--registry-certs-dir=/custom/certs.d",
		"--health-check",
		"--ready-file=/tmp/x",
	} {
		if code := run("docker-nri", []string{removed}); code != 2 {
			t.Fatalf("run(%s) = %d, want 2 (unknown flag)", removed, code)
		}
	}

	// Missing or invalid config file fails run() cleanly.
	if code := run("docker-nri", []string{"--config-file=" + filepath.Join(tmp, "missing.json")}); code != 1 {
		t.Fatalf("run(missing config-file) = %d, want 1", code)
	}
	badPath := filepath.Join(tmp, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"logging":{"level":"invalid-level"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run("docker-nri", []string{"--config-file=" + badPath}); code != 1 {
		t.Fatalf("run(invalid log level) = %d, want 1", code)
	}
}

func TestMetricsServerStartupProbesSnapshotAndStructuredJSONLogging(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-srv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	var nriReady atomic.Bool
	var logBuf bytes.Buffer
	logger := nri.NewLogger("info", "json", &logBuf)

	metrics := nri.NewMetrics("0.3.0-test")
	metrics.ReadyFn = nriReady.Load

	p := &nri.Plugin{
		HostOptDir:     filepath.Join(shortDir, "opt"),
		RuntimeRoot:    filepath.Join(shortDir, "run"),
		DataRoot:       filepath.Join(shortDir, "data"),
		LXCFSRoot:      "-",
		Metrics:        metrics,
		Logger:         logger,
		Logf:           func(format string, args ...any) { logger.Info(strings.TrimSpace(format), "args", args) },
		PrepareGuestFn: func(_, _ string) error { return nil },
	}
	t.Cleanup(p.CloseListenersGracefully)
	metrics.SnapshotFn = p.MetricsSnapshot

	// Create one lazy-start Pod so MetricsSnapshot reports live Pod state.
	pod := &api.PodSandbox{
		Id:        "sbx-metrics",
		Uid:       "uid-metrics-1",
		Namespace: "team-obs",
		Name:      "obs-pod",
		Annotations: map[string]string{
			nri.AnnotationMountPrefix + "devbox":        "/run/devbox-docker",
			nri.AnnotationLazyStartPrefix + "devbox":    "true",
			nri.AnnotationStorageLimitPrefix + "devbox": "20Gi",
		},
	}
	ctr := &api.Container{Id: "ctr-obs", Name: "devbox"}
	if _, _, err := p.CreateContainer(context.Background(), pod, ctr); err != nil {
		t.Fatalf("CreateContainer() error = %v", err)
	}

	srv, ln, err := startMetricsServer("127.0.0.1:0", metrics, logger)
	if err != nil {
		t.Fatalf("startMetricsServer() error = %v", err)
	}
	defer shutdownServer(srv)
	if srv.ReadHeaderTimeout == 0 {
		t.Fatal("metrics server must set ReadHeaderTimeout")
	}

	baseURL := "http://" + ln.Addr().String()
	httpClient := &http.Client{Timeout: 3 * time.Second}

	// /healthz -> 200 ok
	respH, err := httpClient.Get(baseURL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz error = %v", err)
	}
	_ = respH.Body.Close()
	if respH.StatusCode != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", respH.StatusCode)
	}

	// /readyz -> 503 before Synchronize, 200 after
	respR1, err := httpClient.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz (before) error = %v", err)
	}
	_ = respR1.Body.Close()
	if respR1.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before Synchronize status = %d, want 503", respR1.StatusCode)
	}
	handler := &syncReadyPlugin{Plugin: p}
	onSync := func() { nriReady.Store(true) }
	handler.onSynchronized.Store(&onSync)
	if _, err := handler.Synchronize(context.Background(), nil, nil); err != nil {
		t.Fatalf("Synchronize() error = %v", err)
	}
	respR2, err := httpClient.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz (after) error = %v", err)
	}
	_ = respR2.Body.Close()
	if respR2.StatusCode != http.StatusOK {
		t.Fatalf("/readyz after Synchronize status = %d, want 200", respR2.StatusCode)
	}

	// /metrics -> contains build_info, callback metric, and active Pod snapshot
	respM, err := httpClient.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics error = %v", err)
	}
	bodyBytes, _ := io.ReadAll(respM.Body)
	_ = respM.Body.Close()
	if respM.StatusCode != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", respM.StatusCode)
	}
	body := string(bodyBytes)
	for _, want := range []string{
		`docker_nri_build_info{version="0.3.0-test"} 1`,
		`docker_nri_active_pods{mode="ephemeral",state="idle"} 1`,
		`docker_nri_pod_storage_limit_bytes{namespace="team-obs",pod="obs-pod",mode="ephemeral"} 21474836480`,
		`docker_nri_nri_callback_total{callback="CreateContainer",result="ok"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics missing %q\n---\n%s", want, body)
		}
	}

	// Dedicated always-on health server mirrors the same readiness signal.
	hsrv, hln, err := startHealthServer("127.0.0.1:0", nriReady.Load, logger)
	if err != nil {
		t.Fatalf("startHealthServer() error = %v", err)
	}
	defer shutdownServer(hsrv)
	if hsrv.ReadHeaderTimeout == 0 {
		t.Fatal("health server must set ReadHeaderTimeout")
	}
	healthURL := "http://" + hln.Addr().String()
	for _, path := range []string{"/healthz", "/readyz"} {
		resp, err := httpClient.Get(healthURL + path)
		if err != nil {
			t.Fatalf("GET health %s error = %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("health %s status = %d, want 200", path, resp.StatusCode)
		}
	}
	respMH, err := httpClient.Get(healthURL + "/metrics")
	if err != nil {
		t.Fatalf("GET health /metrics error = %v", err)
	}
	_ = respMH.Body.Close()
	if respMH.StatusCode == http.StatusOK {
		t.Fatal("health server must not expose /metrics")
	}
	nriReady.Store(false) // simulated NRI disconnect
	respD, err := httpClient.Get(healthURL + "/readyz")
	if err != nil {
		t.Fatalf("GET health /readyz after disconnect error = %v", err)
	}
	_ = respD.Body.Close()
	if respD.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("health /readyz after disconnect = %d, want 503", respD.StatusCode)
	}

	// Verify structured JSON logging produced valid JSON record.
	firstLine, _, _ := strings.Cut(strings.TrimSpace(logBuf.String()), "\n")
	var logObj map[string]any
	if err := json.Unmarshal([]byte(firstLine), &logObj); err != nil {
		t.Fatalf("expected valid JSON log line, got %q: %v", firstLine, err)
	}
}
