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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMetricsExpositionHealthzReadyzAndEscaping(t *testing.T) {
	t.Parallel()

	// Nil receiver safety.
	var nilMetrics *Metrics
	nilMetrics.IncQuotaRejection()
	nilMetrics.IncPolicyDenial("x")
	nilMetrics.IncDaemonSpawn("nri", "ok")
	nilMetrics.IncDaemonRestart()
	nilMetrics.IncDaemonIdleStop()
	nilMetrics.ObserveDaemonReady(time.Second)
	nilMetrics.ObserveNRICallback("CreateContainer", time.Millisecond, nil)
	nilMetrics.IncProxyRequest("GET", 200)
	nilMetrics.IncOrphanCleanup()

	var ready atomic.Bool
	ready.Store(false)

	m := NewMetrics("0.3.0-dev\"\\test\nline")
	m.ReadyFn = ready.Load
	m.SnapshotFn = func() MetricsSnapshot {
		return MetricsSnapshot{
			Pods: []PodMetricsSnapshot{
				{
					Namespace:         "team-a",
					Pod:               "devbox-1",
					Mode:              "ephemeral",
					State:             "ready",
					DockerdAlive:      true,
					StagedBinds:       3,
					StorageUsedBytes:  1024,
					StorageLimitBytes: 50 << 30,
				},
				{
					Namespace:         "team-b",
					Pod:               "devbox-2",
					Mode:              "persistent",
					State:             "idle-stopped",
					DockerdAlive:      false,
					StagedBinds:       1,
					StorageUsedBytes:  2048,
					StorageLimitBytes: 100 << 30,
				},
			},
		}
	}

	m.IncQuotaRejection()
	m.IncPolicyDenial(`blocked"registry\test`)
	m.IncDaemonSpawn("lazy", "ok")
	m.IncDaemonRestart()
	m.IncDaemonIdleStop()
	m.IncOrphanCleanup()
	m.ObserveDaemonReady(200 * time.Millisecond)
	m.ObserveDaemonReady(2 * time.Second)
	m.ObserveNRICallback("CreateContainer", 15*time.Millisecond, nil)
	m.ObserveNRICallback("CreateContainer", 20*time.Millisecond, http.ErrBodyReadAfterClose)
	m.IncProxyRequest("post", 201)
	m.IncProxyRequest("POST", 403)
	m.IncProxyRequest("get", 502)

	h := m.Handler()

	// /healthz -> 200
	hw := httptest.NewRecorder()
	h.ServeHTTP(hw, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hw.Code != http.StatusOK || strings.TrimSpace(hw.Body.String()) != "ok" {
		t.Fatalf("/healthz = (%d, %q), want (200, ok)", hw.Code, hw.Body.String())
	}

	// /readyz -> 503 when not ready, 200 when ready
	rw1 := httptest.NewRecorder()
	h.ServeHTTP(rw1, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rw1.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz (not ready) = %d, want 503", rw1.Code)
	}
	ready.Store(true)
	rw2 := httptest.NewRecorder()
	h.ServeHTTP(rw2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rw2.Code != http.StatusOK {
		t.Fatalf("/readyz (ready) = %d, want 200", rw2.Code)
	}

	// /metrics -> Prometheus text exposition v0.0.4
	mw := httptest.NewRecorder()
	h.ServeHTTP(mw, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mw.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d, want 200", mw.Code)
	}
	ct := mw.Header().Get("Content-Type")
	if !strings.Contains(ct, "text/plain") || !strings.Contains(ct, "0.0.4") {
		t.Fatalf("unexpected /metrics Content-Type: %q", ct)
	}
	body := mw.Body.String()

	expectedSubstrings := []string{
		`docker_nri_build_info{version="0.3.0-dev\"\\test\nline"} 1`,
		`docker_nri_quota_rejections_total 1`,
		`docker_nri_policy_denials_total{reason="blocked\"registry\\test"} 1`,
		`docker_nri_daemon_spawns_total{trigger="lazy",result="ok"} 1`,
		`docker_nri_daemon_restarts_total 1`,
		`docker_nri_daemon_idle_stops_total 1`,
		`docker_nri_orphan_cleanups_total 1`,
		`docker_nri_nri_callback_total{callback="CreateContainer",result="ok"} 1`,
		`docker_nri_nri_callback_total{callback="CreateContainer",result="error"} 1`,
		`docker_nri_proxy_requests_total{method="POST",status_class="2xx"} 1`,
		`docker_nri_proxy_requests_total{method="POST",status_class="4xx"} 1`,
		`docker_nri_proxy_requests_total{method="GET",status_class="5xx"} 1`,
		`docker_nri_daemon_ready_duration_seconds_bucket{le="0.25"} 1`,
		`docker_nri_daemon_ready_duration_seconds_bucket{le="2.5"} 2`,
		`docker_nri_daemon_ready_duration_seconds_bucket{le="+Inf"} 2`,
		`docker_nri_daemon_ready_duration_seconds_count 2`,
		`docker_nri_nri_callback_duration_seconds_count{callback="CreateContainer"} 2`,
		`docker_nri_active_pods{mode="ephemeral",state="ready"} 1`,
		`docker_nri_active_pods{mode="persistent",state="idle-stopped"} 1`,
		`docker_nri_active_daemons 1`,
		`docker_nri_staged_binds 4`,
		`docker_nri_pod_storage_used_bytes{namespace="team-a",pod="devbox-1",mode="ephemeral"} 1024`,
		`docker_nri_pod_storage_limit_bytes{namespace="team-b",pod="devbox-2",mode="persistent"} 107374182400`,
	}
	for _, want := range expectedSubstrings {
		if !strings.Contains(body, want) {
			t.Fatalf("/metrics output missing %q\n---\n%s", want, body)
		}
	}
}

func TestMetricsConcurrentUpdatesAndScrapes(t *testing.T) {
	t.Parallel()

	m := NewMetrics("0.3.0")
	m.SnapshotFn = func() MetricsSnapshot {
		return MetricsSnapshot{
			Pods: []PodMetricsSnapshot{{Namespace: "ns", Pod: "p", Mode: "ephemeral", State: "ready", DockerdAlive: true}},
		}
	}
	h := m.Handler()

	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				m.IncQuotaRejection()
				m.IncPolicyDenial("ns_denied")
				m.IncDaemonSpawn("nri", "ok")
				m.IncDaemonRestart()
				m.IncDaemonIdleStop()
				m.ObserveDaemonReady(time.Duration(i) * time.Millisecond)
				m.ObserveNRICallback("StartContainer", time.Millisecond, nil)
				m.IncProxyRequest("GET", 200+(id%4)*100)
				m.IncOrphanCleanup()
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent /metrics scrape returned %d", rec.Code)
				}
			}
		}(g)
	}
	wg.Wait()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "docker_nri_quota_rejections_total 400\n") {
		t.Fatalf("expected 400 quota rejections, got:\n%s", rec.Body.String())
	}
}
