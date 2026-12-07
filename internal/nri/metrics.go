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
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PodMetricsSnapshot describes one managed Pod's live state for Prometheus scraping.
type PodMetricsSnapshot struct {
	Namespace         string
	Pod               string
	Mode              string
	State             string
	DockerdAlive      bool
	StagedBinds       int
	StorageUsedBytes  int64
	StorageLimitBytes int64
}

// MetricsSnapshot holds the point-in-time view of all managed Pods.
type MetricsSnapshot struct {
	Pods []PodMetricsSnapshot
}

type daemonSpawnKey struct {
	trigger string
	result  string
}

type nriCallbackKey struct {
	callback string
	result   string
}

type proxyRequestKey struct {
	method      string
	statusClass string
}

type histogramData struct {
	bounds []float64
	counts []uint64
	total  uint64
	sum    float64
}

func newHistogramData(bounds []float64) *histogramData {
	return &histogramData{
		bounds: bounds,
		counts: make([]uint64, len(bounds)),
	}
}

func (h *histogramData) observe(secs float64) {
	if secs < 0 {
		secs = 0
	}
	h.total++
	h.sum += secs
	for i, b := range h.bounds {
		if secs <= b {
			h.counts[i]++
		}
	}
}

func (h *histogramData) clone() *histogramData {
	return &histogramData{
		bounds: h.bounds,
		counts: slices.Clone(h.counts),
		total:  h.total,
		sum:    h.sum,
	}
}

var (
	daemonReadyBuckets = []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}
	nriCallbackBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	promLabelReplacer  = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", "")
)

// Metrics collects thread-safe Prometheus counters, histograms, and live Pod gauges
// and serves /metrics, /healthz, and /readyz over HTTP.
type Metrics struct {
	SnapshotFn func() MetricsSnapshot
	ReadyFn    func() bool

	version         string
	quotaRejections atomic.Uint64
	daemonRestarts  atomic.Uint64
	daemonIdleStops atomic.Uint64
	orphanCleanups  atomic.Uint64

	mu               sync.Mutex
	policyDenials    map[string]uint64
	daemonSpawns     map[daemonSpawnKey]uint64
	nriCallbacks     map[nriCallbackKey]uint64
	proxyRequests    map[proxyRequestKey]uint64
	daemonReadyHist  *histogramData
	nriCallbackHists map[string]*histogramData
}

// NewMetrics creates a Metrics collector tagged with version for docker_nri_build_info.
func NewMetrics(version string) *Metrics {
	return &Metrics{
		version:          version,
		policyDenials:    make(map[string]uint64),
		daemonSpawns:     make(map[daemonSpawnKey]uint64),
		nriCallbacks:     make(map[nriCallbackKey]uint64),
		proxyRequests:    make(map[proxyRequestKey]uint64),
		daemonReadyHist:  newHistogramData(daemonReadyBuckets),
		nriCallbackHists: make(map[string]*histogramData),
	}
}

// IncQuotaRejection increments docker_nri_quota_rejections_total.
func (m *Metrics) IncQuotaRejection() {
	if m == nil {
		return
	}
	m.quotaRejections.Add(1)
}

// IncPolicyDenial increments docker_nri_policy_denials_total{reason}.
func (m *Metrics) IncPolicyDenial(reason string) {
	if m == nil {
		return
	}
	if reason == "" {
		reason = "unknown"
	}
	m.mu.Lock()
	m.policyDenials[reason]++
	m.mu.Unlock()
}

// IncDaemonSpawn increments docker_nri_daemon_spawns_total{trigger,result}.
func (m *Metrics) IncDaemonSpawn(trigger, result string) {
	if m == nil {
		return
	}
	if trigger == "" {
		trigger = "unknown"
	}
	if result == "" {
		result = "unknown"
	}
	k := daemonSpawnKey{trigger: trigger, result: result}
	m.mu.Lock()
	m.daemonSpawns[k]++
	m.mu.Unlock()
}

// IncDaemonRestart increments docker_nri_daemon_restarts_total.
func (m *Metrics) IncDaemonRestart() {
	if m == nil {
		return
	}
	m.daemonRestarts.Add(1)
}

// IncDaemonIdleStop increments docker_nri_daemon_idle_stops_total.
func (m *Metrics) IncDaemonIdleStop() {
	if m == nil {
		return
	}
	m.daemonIdleStops.Add(1)
}

// ObserveDaemonReady records daemon startup latency in docker_nri_daemon_ready_duration_seconds.
func (m *Metrics) ObserveDaemonReady(d time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.daemonReadyHist.observe(d.Seconds())
	m.mu.Unlock()
}

// ObserveNRICallback records NRI callback count and latency.
func (m *Metrics) ObserveNRICallback(callback string, d time.Duration, err error) {
	if m == nil {
		return
	}
	if callback == "" {
		callback = "unknown"
	}
	res := "ok"
	if err != nil {
		res = "error"
	}
	m.mu.Lock()
	m.nriCallbacks[nriCallbackKey{callback: callback, result: res}]++
	h := m.nriCallbackHists[callback]
	if h == nil {
		h = newHistogramData(nriCallbackBuckets)
		m.nriCallbackHists[callback] = h
	}
	h.observe(d.Seconds())
	m.mu.Unlock()
}

// IncProxyRequest increments docker_nri_proxy_requests_total{method,status_class}.
func (m *Metrics) IncProxyRequest(method string, status int) {
	if m == nil {
		return
	}
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	if normMethod == "" {
		normMethod = "UNKNOWN"
	}
	k := proxyRequestKey{
		method:      normMethod,
		statusClass: statusClass(status),
	}
	m.mu.Lock()
	m.proxyRequests[k]++
	m.mu.Unlock()
}

// IncOrphanCleanup increments docker_nri_orphan_cleanups_total.
func (m *Metrics) IncOrphanCleanup() {
	if m == nil {
		return
	}
	m.orphanCleanups.Add(1)
}

func statusClass(status int) string {
	switch {
	case status >= 100 && status < 200:
		return "1xx"
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "unknown"
	}
}

// Handler returns an http.Handler serving /metrics, /healthz, and /readyz.
func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", m.serveMetrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		var readyFn func() bool
		if m != nil {
			readyFn = m.ReadyFn
		}
		if readyFn == nil || readyFn() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	})
	return mux
}

func (m *Metrics) serveMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if m == nil {
		w.WriteHeader(http.StatusOK)
		return
	}

	var snap MetricsSnapshot
	if m.SnapshotFn != nil {
		snap = m.SnapshotFn()
	}

	m.mu.Lock()
	denials := make(map[string]uint64, len(m.policyDenials))
	for k, v := range m.policyDenials {
		denials[k] = v
	}
	spawns := make(map[daemonSpawnKey]uint64, len(m.daemonSpawns))
	for k, v := range m.daemonSpawns {
		spawns[k] = v
	}
	callbacks := make(map[nriCallbackKey]uint64, len(m.nriCallbacks))
	for k, v := range m.nriCallbacks {
		callbacks[k] = v
	}
	reqs := make(map[proxyRequestKey]uint64, len(m.proxyRequests))
	for k, v := range m.proxyRequests {
		reqs[k] = v
	}
	readyHist := m.daemonReadyHist.clone()
	cbHists := make(map[string]*histogramData, len(m.nriCallbackHists))
	for k, h := range m.nriCallbackHists {
		cbHists[k] = h.clone()
	}
	m.mu.Unlock()

	var b strings.Builder
	b.Grow(4096)

	// Build info gauge.
	b.WriteString("# HELP docker_nri_build_info Build version metadata for docker-nri.\n")
	b.WriteString("# TYPE docker_nri_build_info gauge\n")
	fmt.Fprintf(&b, "docker_nri_build_info{version=\"%s\"} 1\n", escapePromLabel(m.version))

	// Scalar counters.
	b.WriteString("# HELP docker_nri_quota_rejections_total Total storage quota rejections enforced by the proxy.\n")
	b.WriteString("# TYPE docker_nri_quota_rejections_total counter\n")
	fmt.Fprintf(&b, "docker_nri_quota_rejections_total %d\n", m.quotaRejections.Load())

	b.WriteString("# HELP docker_nri_daemon_restarts_total Total per-Pod dockerd restarts triggered by the watchdog.\n")
	b.WriteString("# TYPE docker_nri_daemon_restarts_total counter\n")
	fmt.Fprintf(&b, "docker_nri_daemon_restarts_total %d\n", m.daemonRestarts.Load())

	b.WriteString("# HELP docker_nri_daemon_idle_stops_total Total per-Pod dockerd instances stopped after idle timeout.\n")
	b.WriteString("# TYPE docker_nri_daemon_idle_stops_total counter\n")
	fmt.Fprintf(&b, "docker_nri_daemon_idle_stops_total %d\n", m.daemonIdleStops.Load())

	b.WriteString("# HELP docker_nri_orphan_cleanups_total Total orphaned Pod sandboxes or namespaces garbage-collected.\n")
	b.WriteString("# TYPE docker_nri_orphan_cleanups_total counter\n")
	fmt.Fprintf(&b, "docker_nri_orphan_cleanups_total %d\n", m.orphanCleanups.Load())

	// Labeled counters.
	b.WriteString("# HELP docker_nri_policy_denials_total Total policy denials by reason.\n")
	b.WriteString("# TYPE docker_nri_policy_denials_total counter\n")
	denialKeys := make([]string, 0, len(denials))
	for k := range denials {
		denialKeys = append(denialKeys, k)
	}
	slices.Sort(denialKeys)
	for _, k := range denialKeys {
		fmt.Fprintf(&b, "docker_nri_policy_denials_total{reason=\"%s\"} %d\n", escapePromLabel(k), denials[k])
	}

	b.WriteString("# HELP docker_nri_daemon_spawns_total Total per-Pod dockerd spawn attempts by trigger and result.\n")
	b.WriteString("# TYPE docker_nri_daemon_spawns_total counter\n")
	spawnKeys := make([]daemonSpawnKey, 0, len(spawns))
	for k := range spawns {
		spawnKeys = append(spawnKeys, k)
	}
	slices.SortFunc(spawnKeys, func(a, b daemonSpawnKey) int {
		if c := strings.Compare(a.trigger, b.trigger); c != 0 {
			return c
		}
		return strings.Compare(a.result, b.result)
	})
	for _, k := range spawnKeys {
		fmt.Fprintf(&b, "docker_nri_daemon_spawns_total{trigger=\"%s\",result=\"%s\"} %d\n",
			escapePromLabel(k.trigger), escapePromLabel(k.result), spawns[k])
	}

	b.WriteString("# HELP docker_nri_nri_callback_total Total NRI callback invocations by callback name and result.\n")
	b.WriteString("# TYPE docker_nri_nri_callback_total counter\n")
	cbKeys := make([]nriCallbackKey, 0, len(callbacks))
	for k := range callbacks {
		cbKeys = append(cbKeys, k)
	}
	slices.SortFunc(cbKeys, func(a, b nriCallbackKey) int {
		if c := strings.Compare(a.callback, b.callback); c != 0 {
			return c
		}
		return strings.Compare(a.result, b.result)
	})
	for _, k := range cbKeys {
		fmt.Fprintf(&b, "docker_nri_nri_callback_total{callback=\"%s\",result=\"%s\"} %d\n",
			escapePromLabel(k.callback), escapePromLabel(k.result), callbacks[k])
	}

	b.WriteString("# HELP docker_nri_proxy_requests_total Total Docker API requests served by the Pod proxy.\n")
	b.WriteString("# TYPE docker_nri_proxy_requests_total counter\n")
	reqKeys := make([]proxyRequestKey, 0, len(reqs))
	for k := range reqs {
		reqKeys = append(reqKeys, k)
	}
	slices.SortFunc(reqKeys, func(a, b proxyRequestKey) int {
		if c := strings.Compare(a.method, b.method); c != 0 {
			return c
		}
		return strings.Compare(a.statusClass, b.statusClass)
	})
	for _, k := range reqKeys {
		fmt.Fprintf(&b, "docker_nri_proxy_requests_total{method=\"%s\",status_class=\"%s\"} %d\n",
			escapePromLabel(k.method), escapePromLabel(k.statusClass), reqs[k])
	}

	// Histograms.
	b.WriteString("# HELP docker_nri_daemon_ready_duration_seconds Latency until per-Pod dockerd answers /_ping.\n")
	b.WriteString("# TYPE docker_nri_daemon_ready_duration_seconds histogram\n")
	writeHistogram(&b, "docker_nri_daemon_ready_duration_seconds", "", readyHist)

	b.WriteString("# HELP docker_nri_nri_callback_duration_seconds Duration of NRI plugin callbacks.\n")
	b.WriteString("# TYPE docker_nri_nri_callback_duration_seconds histogram\n")
	cbHistKeys := make([]string, 0, len(cbHists))
	for k := range cbHists {
		cbHistKeys = append(cbHistKeys, k)
	}
	slices.Sort(cbHistKeys)
	for _, k := range cbHistKeys {
		lbl := `callback="` + escapePromLabel(k) + `"`
		writeHistogram(&b, "docker_nri_nri_callback_duration_seconds", lbl, cbHists[k])
	}

	// Live Pod gauges from SnapshotFn.
	type modeStateKey struct {
		mode  string
		state string
	}
	podCounts := make(map[modeStateKey]int)
	activeDaemons := 0
	totalStagedBinds := 0
	for _, p := range snap.Pods {
		podCounts[modeStateKey{mode: p.Mode, state: p.State}]++
		if p.DockerdAlive {
			activeDaemons++
		}
		totalStagedBinds += p.StagedBinds
	}

	b.WriteString("# HELP docker_nri_active_pods Active managed Pods grouped by storage mode and lifecycle state.\n")
	b.WriteString("# TYPE docker_nri_active_pods gauge\n")
	msKeys := make([]modeStateKey, 0, len(podCounts))
	for k := range podCounts {
		msKeys = append(msKeys, k)
	}
	slices.SortFunc(msKeys, func(a, b modeStateKey) int {
		if c := strings.Compare(a.mode, b.mode); c != 0 {
			return c
		}
		return strings.Compare(a.state, b.state)
	})
	for _, k := range msKeys {
		fmt.Fprintf(&b, "docker_nri_active_pods{mode=\"%s\",state=\"%s\"} %d\n",
			escapePromLabel(k.mode), escapePromLabel(k.state), podCounts[k])
	}

	b.WriteString("# HELP docker_nri_active_daemons Total live per-Pod dockerd processes.\n")
	b.WriteString("# TYPE docker_nri_active_daemons gauge\n")
	fmt.Fprintf(&b, "docker_nri_active_daemons %d\n", activeDaemons)

	b.WriteString("# HELP docker_nri_staged_binds Total active openat2-staged bind mounts across all Pods.\n")
	b.WriteString("# TYPE docker_nri_staged_binds gauge\n")
	fmt.Fprintf(&b, "docker_nri_staged_binds %d\n", totalStagedBinds)

	sortedPods := slices.Clone(snap.Pods)
	slices.SortFunc(sortedPods, func(a, b PodMetricsSnapshot) int {
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		if c := strings.Compare(a.Pod, b.Pod); c != 0 {
			return c
		}
		return strings.Compare(a.Mode, b.Mode)
	})

	b.WriteString("# HELP docker_nri_pod_storage_used_bytes Current Docker storage usage in bytes per Pod.\n")
	b.WriteString("# TYPE docker_nri_pod_storage_used_bytes gauge\n")
	for _, p := range sortedPods {
		fmt.Fprintf(&b, "docker_nri_pod_storage_used_bytes{namespace=\"%s\",pod=\"%s\",mode=\"%s\"} %d\n",
			escapePromLabel(p.Namespace), escapePromLabel(p.Pod), escapePromLabel(p.Mode), p.StorageUsedBytes)
	}

	b.WriteString("# HELP docker_nri_pod_storage_limit_bytes Configured Docker storage quota limit in bytes per Pod.\n")
	b.WriteString("# TYPE docker_nri_pod_storage_limit_bytes gauge\n")
	for _, p := range sortedPods {
		fmt.Fprintf(&b, "docker_nri_pod_storage_limit_bytes{namespace=\"%s\",pod=\"%s\",mode=\"%s\"} %d\n",
			escapePromLabel(p.Namespace), escapePromLabel(p.Pod), escapePromLabel(p.Mode), p.StorageLimitBytes)
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func writeHistogram(b *strings.Builder, name, baseLabels string, h *histogramData) {
	prefix := ""
	if baseLabels != "" {
		prefix = baseLabels + ","
	}
	for i, bound := range h.bounds {
		le := strconv.FormatFloat(bound, 'g', -1, 64)
		fmt.Fprintf(b, "%s_bucket{%sle=\"%s\"} %d\n", name, prefix, le, h.counts[i])
	}
	fmt.Fprintf(b, "%s_bucket{%sle=\"+Inf\"} %d\n", name, prefix, h.total)
	if baseLabels != "" {
		fmt.Fprintf(b, "%s_sum{%s} %s\n", name, baseLabels, strconv.FormatFloat(h.sum, 'g', -1, 64))
		fmt.Fprintf(b, "%s_count{%s} %d\n", name, baseLabels, h.total)
	} else {
		fmt.Fprintf(b, "%s_sum %s\n", name, strconv.FormatFloat(h.sum, 'g', -1, 64))
		fmt.Fprintf(b, "%s_count %d\n", name, h.total)
	}
}

func escapePromLabel(s string) string {
	return promLabelReplacer.Replace(s)
}
