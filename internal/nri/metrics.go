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
	"math"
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

// Fixed label vocabularies. Hot-path increments for known labels resolve to a
// fixed atomic slot (one LOCK XADD, zero allocations, zero mutexes); unknown labels
// fall back to a lock-free sync.Map of *atomic.Uint64 created on first use.
var (
	nriCallbackNames = []string{
		"Synchronize", "RunPodSandbox", "CreateContainer", "PostCreateContainer",
		"StartContainer", "PostStartContainer", "UpdateContainer", "PostUpdateContainer",
		"StopContainer", "RemoveContainer", "StopPodSandbox", "RemovePodSandbox",
	}
	daemonSpawnTriggers = []string{"nri", "lazy", "watchdog", "unknown"}
	policyDenialReasons = []string{
		"namespace_denied", "invalid_annotation", "storage_limit", "blocked_endpoint",
		"invalid_payload", "max_containers", "registry", "volume_driver", "volume_name",
		"cap_add", "device", "forbidden_bind", "host_network", "host_pid", "log_driver",
		"sysctl", "tmpfs", "ulimit", "exec_privileged", "build_network", "build_remote",
		"unknown",
	}
	resultNames = [2]string{"ok", "error"}

	nriCallbackIndex   = indexOf(nriCallbackNames)
	daemonTriggerIndex = indexOf(daemonSpawnTriggers)
	policyReasonIndex  = indexOf(policyDenialReasons)
)

// indexOf builds a read-only label -> slot map (safe for concurrent lookups).
func indexOf(names []string) map[string]int {
	m := make(map[string]int, len(names))
	for i, n := range names {
		m[n] = i
	}
	return m
}

// HTTP method and status class enumerations for proxy request counters.
const (
	numProxyMethods       = 8
	numProxyStatusClass   = 6
	proxyMethodOther      = numProxyMethods - 1
	proxyStatusClassOther = numProxyStatusClass - 1
	maxHistogramBuckets   = 16
)

var (
	proxyMethodNames      = [numProxyMethods]string{"GET", "POST", "DELETE", "PUT", "HEAD", "OPTIONS", "PATCH", "OTHER"}
	proxyStatusClassNames = [numProxyStatusClass]string{"1xx", "2xx", "3xx", "4xx", "5xx", "unknown"}
)

// proxyMethodIndex classifies an HTTP method without allocating.
func proxyMethodIndex(method string) int {
	switch method {
	case "GET":
		return 0
	case "POST":
		return 1
	case "DELETE":
		return 2
	case "PUT":
		return 3
	case "HEAD":
		return 4
	case "OPTIONS":
		return 5
	case "PATCH":
		return 6
	}
	method = strings.TrimSpace(method)
	for i := range proxyMethodOther {
		if strings.EqualFold(method, proxyMethodNames[i]) {
			return i
		}
	}
	return proxyMethodOther
}

func statusClassIndex(status int) int {
	if status >= 100 && status < 600 {
		return status/100 - 1
	}
	return proxyStatusClassOther
}

func statusClass(status int) string {
	return proxyStatusClassNames[statusClassIndex(status)]
}

// atomicHistogram is a lock-free fixed-bucket histogram. Buckets are stored
// non-cumulatively (one atomic add per observation) and accumulated at scrape time;
// the sum is kept as integer nanoseconds to avoid non-atomic float accumulation.
type atomicHistogram struct {
	bounds   []float64
	boundNs  []int64
	buckets  [maxHistogramBuckets + 1]atomic.Uint64
	sumNanos atomic.Uint64
}

func (h *atomicHistogram) init(bounds []float64) {
	if len(bounds) > maxHistogramBuckets {
		panic("docker-nri: too many histogram buckets")
	}
	h.bounds = bounds
	h.boundNs = make([]int64, len(bounds))
	for i, b := range bounds {
		h.boundNs[i] = int64(math.Round(b * 1e9))
	}
}

func newAtomicHistogram(bounds []float64) *atomicHistogram {
	h := &atomicHistogram{}
	h.init(bounds)
	return h
}

func (h *atomicHistogram) observe(d time.Duration) {
	ns := max(int64(d), 0)
	i := len(h.boundNs)
	for j, b := range h.boundNs {
		if ns <= b {
			i = j
			break
		}
	}
	h.buckets[i].Add(1)
	h.sumNanos.Add(uint64(ns))
}

// histogramSnapshot is a cumulative point-in-time view rendered on scrape.
type histogramSnapshot struct {
	bounds []float64
	counts []uint64 // cumulative per bound
	total  uint64
	sum    float64
}

func (h *atomicHistogram) snapshot() histogramSnapshot {
	s := histogramSnapshot{bounds: h.bounds, counts: make([]uint64, len(h.bounds))}
	var cum uint64
	for i := range h.bounds {
		cum += h.buckets[i].Load()
		s.counts[i] = cum
	}
	cum += h.buckets[len(h.bounds)].Load()
	s.total = cum
	s.sum = float64(h.sumNanos.Load()) / 1e9
	return s
}

// counterVec is a single-label lock-free counter family.
type counterVec struct {
	index map[string]int
	names []string
	fixed []atomic.Uint64
	dyn   sync.Map // string -> *atomic.Uint64
}

func newCounterVec(names []string, index map[string]int) *counterVec {
	return &counterVec{index: index, names: names, fixed: make([]atomic.Uint64, len(names))}
}

func (c *counterVec) inc(label string) {
	if i, ok := c.index[label]; ok {
		c.fixed[i].Add(1)
		return
	}
	v, ok := c.dyn.Load(label)
	if !ok {
		v, _ = c.dyn.LoadOrStore(label, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(1)
}

// collect returns all non-zero label values.
func (c *counterVec) collect() map[string]uint64 {
	out := make(map[string]uint64)
	for i := range c.fixed {
		if v := c.fixed[i].Load(); v > 0 {
			out[c.names[i]] += v
		}
	}
	c.dyn.Range(func(k, v any) bool {
		if n := v.(*atomic.Uint64).Load(); n > 0 {
			out[k.(string)] += n
		}
		return true
	})
	return out
}

type labelPair struct {
	a, b string
}

type labeledValue struct {
	labelPair
	v uint64
}

// pairVec is a two-label lock-free counter family whose second label is
// usually "ok"/"error".
type pairVec struct {
	index map[string]int
	names []string
	fixed []atomic.Uint64 // len(names) * len(resultNames)
	dyn   sync.Map        // labelPair -> *atomic.Uint64
}

func newPairVec(names []string, index map[string]int) *pairVec {
	return &pairVec{index: index, names: names, fixed: make([]atomic.Uint64, len(names)*len(resultNames))}
}

func resultIndex(result string) int {
	switch result {
	case "ok":
		return 0
	case "error":
		return 1
	}
	return -1
}

func (p *pairVec) inc(a, b string) {
	if i, ok := p.index[a]; ok {
		if j := resultIndex(b); j >= 0 {
			p.fixed[i*len(resultNames)+j].Add(1)
			return
		}
	}
	k := labelPair{a: a, b: b}
	v, ok := p.dyn.Load(k)
	if !ok {
		v, _ = p.dyn.LoadOrStore(k, new(atomic.Uint64))
	}
	v.(*atomic.Uint64).Add(1)
}

// collect returns all non-zero label pairs sorted by (a, b).
func (p *pairVec) collect() []labeledValue {
	agg := make(map[labelPair]uint64)
	for i := range p.fixed {
		if v := p.fixed[i].Load(); v > 0 {
			agg[labelPair{a: p.names[i/len(resultNames)], b: resultNames[i%len(resultNames)]}] += v
		}
	}
	p.dyn.Range(func(k, v any) bool {
		if n := v.(*atomic.Uint64).Load(); n > 0 {
			agg[k.(labelPair)] += n
		}
		return true
	})
	out := make([]labeledValue, 0, len(agg))
	for k, v := range agg {
		out = append(out, labeledValue{labelPair: k, v: v})
	}
	slices.SortFunc(out, func(x, y labeledValue) int {
		if c := strings.Compare(x.a, y.a); c != 0 {
			return c
		}
		return strings.Compare(x.b, y.b)
	})
	return out
}

var (
	daemonReadyBuckets  = []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}
	nriCallbackBuckets  = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	proxyRequestBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 5, 30, 120}
	promLabelReplacer   = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", "")
)

// paddedMethodCounters keeps each HTTP method row on its own 64-byte cache line
// so concurrent GET/POST/DELETE traffic never false-shares cache lines.
type paddedMethodCounters struct {
	counts [numProxyStatusClass]atomic.Uint64
	_      [16]byte
}

// Metrics collects lock-free Prometheus counters, histograms, and live Pod gauges
// and serves /metrics, /healthz, and /readyz over HTTP. Every hot-path update is a
// single atomic add on a fixed slot: no mutexes, no string formatting, no allocations.
type Metrics struct {
	SnapshotFn func() MetricsSnapshot
	ReadyFn    func() bool

	version         string
	quotaRejections atomic.Uint64
	daemonRestarts  atomic.Uint64
	daemonIdleStops atomic.Uint64
	orphanCleanups  atomic.Uint64

	policyDenials *counterVec
	daemonSpawns  *pairVec
	nriCallbacks  *pairVec

	proxyRequests     [numProxyMethods]paddedMethodCounters
	proxyDurationHist [numProxyMethods]atomicHistogram

	daemonReadyHist     atomicHistogram
	nriCallbackHists    []atomicHistogram // indexed by nriCallbackIndex
	nriCallbackDynHists sync.Map          // string -> *atomicHistogram
}

// NewMetrics creates a Metrics collector tagged with version for docker_nri_build_info.
func NewMetrics(version string) *Metrics {
	m := &Metrics{
		version:          version,
		policyDenials:    newCounterVec(policyDenialReasons, policyReasonIndex),
		daemonSpawns:     newPairVec(daemonSpawnTriggers, daemonTriggerIndex),
		nriCallbacks:     newPairVec(nriCallbackNames, nriCallbackIndex),
		nriCallbackHists: make([]atomicHistogram, len(nriCallbackNames)),
	}
	m.daemonReadyHist.init(daemonReadyBuckets)
	for i := range m.nriCallbackHists {
		m.nriCallbackHists[i].init(nriCallbackBuckets)
	}
	for i := range m.proxyDurationHist {
		m.proxyDurationHist[i].init(proxyRequestBuckets)
	}
	return m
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
	m.policyDenials.inc(reason)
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
	m.daemonSpawns.inc(trigger, result)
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
	m.daemonReadyHist.observe(d)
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
	m.nriCallbacks.inc(callback, res)
	if i, ok := nriCallbackIndex[callback]; ok {
		m.nriCallbackHists[i].observe(d)
		return
	}
	h, ok := m.nriCallbackDynHists.Load(callback)
	if !ok {
		h, _ = m.nriCallbackDynHists.LoadOrStore(callback, newAtomicHistogram(nriCallbackBuckets))
	}
	h.(*atomicHistogram).observe(d)
}

// IncProxyRequest increments docker_nri_proxy_requests_total{method,status_class}.
func (m *Metrics) IncProxyRequest(method string, status int) {
	if m == nil {
		return
	}
	m.proxyRequests[proxyMethodIndex(method)].counts[statusClassIndex(status)].Add(1)
}

// ObserveProxyRequest increments docker_nri_proxy_requests_total{method,status_class}
// and records docker_nri_proxy_request_duration_seconds{method}.
func (m *Metrics) ObserveProxyRequest(method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	mi := proxyMethodIndex(method)
	m.proxyRequests[mi].counts[statusClassIndex(status)].Add(1)
	m.proxyDurationHist[mi].observe(d)
}

// IncOrphanCleanup increments docker_nri_orphan_cleanups_total.
func (m *Metrics) IncOrphanCleanup() {
	if m == nil {
		return
	}
	m.orphanCleanups.Add(1)
}

func writeHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func readyzHandler(readyFn func() func() bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fn := readyFn()
		if fn == nil || fn() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ready\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	}
}

// NewHealthHandler returns an http.Handler serving only /healthz and /readyz,
// used for kubelet httpGet probes when the Prometheus endpoint is disabled.
func NewHealthHandler(ready func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", writeHealthz)
	mux.HandleFunc("/readyz", readyzHandler(func() func() bool { return ready }))
	return mux
}

// Handler returns an http.Handler serving /metrics, /healthz, and /readyz.
func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", m.serveMetrics)
	mux.HandleFunc("/healthz", writeHealthz)
	mux.HandleFunc("/readyz", readyzHandler(func() func() bool {
		if m == nil {
			return nil
		}
		return m.ReadyFn
	}))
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

	denials := m.policyDenials.collect()
	spawns := m.daemonSpawns.collect()
	callbacks := m.nriCallbacks.collect()
	type proxyReq struct {
		method, class string
		v             uint64
	}
	var reqs []proxyReq
	for mi := range m.proxyRequests {
		for ci := range m.proxyRequests[mi].counts {
			if v := m.proxyRequests[mi].counts[ci].Load(); v > 0 {
				reqs = append(reqs, proxyReq{method: proxyMethodNames[mi], class: proxyStatusClassNames[ci], v: v})
			}
		}
	}
	slices.SortFunc(reqs, func(a, b proxyReq) int {
		if c := strings.Compare(a.method, b.method); c != 0 {
			return c
		}
		return strings.Compare(a.class, b.class)
	})
	readyHist := m.daemonReadyHist.snapshot()
	cbHists := make(map[string]histogramSnapshot)
	for i := range m.nriCallbackHists {
		if hs := m.nriCallbackHists[i].snapshot(); hs.total > 0 {
			cbHists[nriCallbackNames[i]] = hs
		}
	}
	m.nriCallbackDynHists.Range(func(k, v any) bool {
		if hs := v.(*atomicHistogram).snapshot(); hs.total > 0 {
			cbHists[k.(string)] = hs
		}
		return true
	})

	var b strings.Builder
	b.Grow(4096)

	// Build info gauge.
	b.WriteString("# HELP docker_nri_build_info Build version metadata for docker-nri.\n")
	b.WriteString("# TYPE docker_nri_build_info gauge\n")
	fmt.Fprintf(&b, "docker_nri_build_info{version=\"%s\"} 1\n", escapePromLabel(m.version))

	// Scalar counters.
	b.WriteString("# HELP docker_nri_quota_rejections_total Docker API storage write requests (/images/create, /images/load, /build, /containers/create, /commit, /volumes/create, /grpc, /session) rejected for exceeding the storage quota.\n")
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
	for _, k := range spawns {
		fmt.Fprintf(&b, "docker_nri_daemon_spawns_total{trigger=\"%s\",result=\"%s\"} %d\n",
			escapePromLabel(k.a), escapePromLabel(k.b), k.v)
	}

	b.WriteString("# HELP docker_nri_nri_callback_total Total NRI callback invocations by callback name and result.\n")
	b.WriteString("# TYPE docker_nri_nri_callback_total counter\n")
	for _, k := range callbacks {
		fmt.Fprintf(&b, "docker_nri_nri_callback_total{callback=\"%s\",result=\"%s\"} %d\n",
			escapePromLabel(k.a), escapePromLabel(k.b), k.v)
	}

	b.WriteString("# HELP docker_nri_proxy_requests_total Total Docker API requests served by the Pod proxy.\n")
	b.WriteString("# TYPE docker_nri_proxy_requests_total counter\n")
	for _, k := range reqs {
		fmt.Fprintf(&b, "docker_nri_proxy_requests_total{method=\"%s\",status_class=\"%s\"} %d\n",
			k.method, k.class, k.v)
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

	b.WriteString("# HELP docker_nri_proxy_request_duration_seconds Latency of Docker API requests served by the Pod proxy.\n")
	b.WriteString("# TYPE docker_nri_proxy_request_duration_seconds histogram\n")
	for mi := range m.proxyDurationHist {
		if hs := m.proxyDurationHist[mi].snapshot(); hs.total > 0 {
			writeHistogram(&b, "docker_nri_proxy_request_duration_seconds", `method="`+proxyMethodNames[mi]+`"`, hs)
		}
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

func writeHistogram(b *strings.Builder, name, baseLabels string, h histogramSnapshot) {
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
