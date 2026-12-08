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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestHealthCheckAndBundleInstall(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-main-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	if code := run("docker-nri", []string{"--version"}); code != 0 {
		t.Fatalf("run(--version) = %d, want 0", code)
	}

	sockPath := filepath.Join(shortDir, "nri.sock")
	readyFile := filepath.Join(shortDir, "ready")
	if code := run("docker-nri", []string{"--health-check", "--socket-path=" + sockPath, "--ready-file=" + readyFile}); code != 1 {
		t.Fatalf("health-check before ready = %d, want 1", code)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.WriteFile(readyFile, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run("docker-nri", []string{"--health-check", "--socket-path=" + sockPath, "--ready-file=" + readyFile}); code != 0 {
		t.Fatalf("health-check when ready = %d, want 0", code)
	}

	srcBundle := filepath.Join(shortDir, "bundle")
	if err := os.MkdirAll(filepath.Join(srcBundle, "client", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcBundle, "client", "bin", "docker"), []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	optDir := filepath.Join(shortDir, "opt")
	if err := installHostBundle(srcBundle, optDir); err != nil {
		t.Fatalf("installHostBundle() error = %v", err)
	}
	for _, rel := range []string{
		"bin/docker-nri",
		"bin/docker-nri-runc",
		"shim-bin/runc",
		"shim-bin/buildkit-runc",
		"client/bin/docker",
	} {
		if _, err := os.Stat(filepath.Join(optDir, rel)); err != nil {
			t.Fatalf("missing installed path %s: %v", rel, err)
		}
	}
}

func TestConfigFileLoadingAndCLIFlagOverrides(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := `{
		"logging": {"level": "warn", "format": "text"},
		"audit": {"enabled": false},
		"metrics": {"addr": ":9090"},
		"storage": {"defaultLimit": "40Gi", "maxLimit": "80Gi"},
		"daemon": {"registryCertsDir": "/etc/docker-nri/certs.d"}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Config values preserved when CLI flags are omitted.
	opts1, visited1, err := parseCLIOptions([]string{"--config-file=" + cfgPath})
	if err != nil {
		t.Fatalf("parseCLIOptions() error = %v", err)
	}
	rc1, err := resolveRuntimeConfig(opts1, visited1)
	if err != nil {
		t.Fatalf("resolveRuntimeConfig() error = %v", err)
	}
	if rc1.Logging.Level != "warn" || rc1.Logging.Format != "text" ||
		rc1.Audit.Enabled || rc1.Metrics.Addr != ":9090" ||
		rc1.Storage.DefaultLimit != "40Gi" || rc1.Storage.MaxLimit != "80Gi" ||
		rc1.Daemon.RegistryCertsDir != "/etc/docker-nri/certs.d" {
		t.Fatalf("unexpected resolved config without CLI overrides: %+v", rc1)
	}

	// 2. Explicit CLI flags override config.json values.
	opts2, visited2, err := parseCLIOptions([]string{
		"--config-file=" + cfgPath,
		"--metrics-addr=:9191",
		"--log-level=debug",
		"--log-format=json",
		"--audit-log",
		"--default-storage-limit=25Gi",
		"--max-storage-limit=60Gi",
		"--registry-certs-dir=/custom/certs.d",
	})
	if err != nil {
		t.Fatalf("parseCLIOptions(overrides) error = %v", err)
	}
	rc2, err := resolveRuntimeConfig(opts2, visited2)
	if err != nil {
		t.Fatalf("resolveRuntimeConfig(overrides) error = %v", err)
	}
	if rc2.Logging.Level != "debug" || rc2.Logging.Format != "json" ||
		!rc2.Audit.Enabled || rc2.Metrics.Addr != ":9191" ||
		rc2.Storage.DefaultLimit != "25Gi" || rc2.Storage.MaxLimit != "60Gi" ||
		rc2.Daemon.RegistryCertsDir != "/custom/certs.d" {
		t.Fatalf("unexpected resolved config with CLI overrides: %+v", rc2)
	}

	// 3. Explicit --metrics-addr="" disables metrics even when config.json sets :9090.
	opts3, visited3, err := parseCLIOptions([]string{
		"--config-file=" + cfgPath,
		"--metrics-addr=",
	})
	if err != nil {
		t.Fatalf("parseCLIOptions(empty metrics-addr) error = %v", err)
	}
	rc3, err := resolveRuntimeConfig(opts3, visited3)
	if err != nil {
		t.Fatalf("resolveRuntimeConfig(empty metrics-addr) error = %v", err)
	}
	if rc3.Metrics.Addr != "" {
		t.Fatalf("expected empty metrics.addr override, got %q", rc3.Metrics.Addr)
	}

	// 4. Invalid CLI override or missing config file fails run() cleanly.
	if code := run("docker-nri", []string{"--config-file=" + filepath.Join(tmp, "missing.json")}); code != 1 {
		t.Fatalf("run(missing config-file) = %d, want 1", code)
	}
	if code := run("docker-nri", []string{"--log-level=invalid-level"}); code != 1 {
		t.Fatalf("run(invalid log-level) = %d, want 1", code)
	}
}

func TestMetricsServerStartupProbesSnapshotAndStructuredJSONLogging(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-srv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	readyFile := filepath.Join(shortDir, "ready")
	var logBuf bytes.Buffer
	logger := nri.NewLogger("info", "json", &logBuf)

	metrics := nri.NewMetrics("0.3.0-test")
	metrics.ReadyFn = func() bool {
		_, statErr := os.Stat(readyFile)
		return statErr == nil
	}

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
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
	}()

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

	// /readyz -> 503 before readyFile exists, 200 after readyFile exists
	respR1, err := httpClient.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz (before) error = %v", err)
	}
	_ = respR1.Body.Close()
	if respR1.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before readyFile status = %d, want 503", respR1.StatusCode)
	}
	if err := os.WriteFile(readyFile, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	respR2, err := httpClient.Get(baseURL + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz (after) error = %v", err)
	}
	_ = respR2.Body.Close()
	if respR2.StatusCode != http.StatusOK {
		t.Fatalf("/readyz after readyFile status = %d, want 200", respR2.StatusCode)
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

	// Verify structured JSON logging produced valid JSON record.
	firstLine, _, _ := strings.Cut(strings.TrimSpace(logBuf.String()), "\n")
	var logObj map[string]any
	if err := json.Unmarshal([]byte(firstLine), &logObj); err != nil {
		t.Fatalf("expected valid JSON log line, got %q: %v", firstLine, err)
	}
}
