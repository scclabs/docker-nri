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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	dockerTargetURL, _ = url.Parse("http://docker")
	persistedBindsMu   sync.Mutex
	proxyBufferPool    = &byteSlicePool{
		pool: sync.Pool{
			New: func() any { return new([32 * 1024]byte) },
		},
	}
)

type byteSlicePool struct {
	pool sync.Pool
}

func (p *byteSlicePool) Get() []byte {
	return p.pool.Get().(*[32 * 1024]byte)[:]
}

func (p *byteSlicePool) Put(b []byte) {
	if len(b) == 32*1024 {
		p.pool.Put((*[32 * 1024]byte)(b))
	}
}

// BaselineAllowedCapNames lists the Linux capabilities allowed inside inner
// containers (matching the PSA baseline without CAP_SYS_ADMIN, CAP_NET_ADMIN,
// CAP_MKNOD, CAP_SETFCAP, CAP_SETPCAP, or CAP_AUDIT_WRITE).
var BaselineAllowedCapNames = []string{
	"CHOWN",
	"DAC_OVERRIDE",
	"FOWNER",
	"FSETID",
	"KILL",
	"NET_BIND_SERVICE",
	"SETGID",
	"SETUID",
	"SYS_CHROOT",
}

// StageBindFunc stages a container-relative bind source path onto the host.
type StageBindFunc func(req BindStageRequest) (bindKey, stagedHostPath string, newlyMounted bool, err error)

// PodProxy serves the guest docker.sock for a single workload Pod, holding early
// connections until per-Pod dockerd is ready, enforcing storage quotas and API
// blocklists, rewriting POST /containers/create, and refcounting staged binds.
type PodProxy struct {
	mu     sync.Mutex
	policy Policy

	daemonSock       string
	guestSock        string
	listener         *net.UnixListener
	guestSockAnchor  *guestSocketAnchor
	server           *http.Server
	transport        *http.Transport
	reverseProxy     *httputil.ReverseProxy
	daemonClient     *http.Client
	readyMu          sync.Mutex
	ready            bool
	readyEpoch       uint64 // incremented by ResetReady; guards stale MarkReady (B1)
	readyCh          chan struct{}
	closedCh         chan struct{}
	closeCtx         context.Context
	closeCancel      context.CancelFunc
	closeOnce        sync.Once
	readyTimeout     time.Duration
	Logf             func(format string, args ...any)
	StageBindFn      StageBindFunc
	UnmountBindFn    func(stagePath string) error
	MeasureFn        func(policy Policy) int64
	MeasureErrFn     func(policy Policy) (int64, error)
	StatfsFn         func(dataDir string) (used, limit, avail int64, ok bool)
	QuotaGuestDirsFn func() []string
	Metrics          *Metrics
	Audit            *AuditLogger
	OnDemandSpawn    func() error
	// BindsSubdir is this attachment's directory beneath <privateDir>/binds
	// ("" for legacy attachments recovered from the shared v0.3 layout).
	BindsSubdir string

	lastActivity   atomic.Int64
	activeRequests atomic.Int64
	// createSlots counts in-flight POST /containers/create requests that hold
	// a maxContainersPerPod reservation (B5).
	createSlots *atomic.Int32

	// Cached storage usage: lock-free reads on the request hot path; unknown
	// usage is treated as 0 while an asynchronous refresh is in flight.
	// Shared across sibling attachments of the same Pod via ShareQuotaState.
	storageLimitBytes atomic.Int64
	*SharedQuotaState

	// Coalesced staged-bind reconciliation state.
	reconcileRunning bool
	reconcilePending bool

	// Staged bind reference tracking (lazily allocated on first bind).
	stagedPaths      map[string]string           // bindKey -> stagedHostPath
	stagedRW         map[string]bool             // bindKey -> verified for read-write
	stagedByRaw      map[string]cachedStagedBind // rawSrc -> cached {key, stagePath, verifiedRW}
	pendingCounts    map[string]int              // bindKey -> in-flight create requests
	containerBinds   map[string][]string         // containerID -> []bindKey
	createGen        uint64                      // monotonic generation bumped on container bind commit
	containerBindGen map[string]uint64           // containerID -> createGen at commit time
	persistedSources map[string]string           // bindKey -> normalized container path (persistent mode)
}

// SharedQuotaState holds the atomic storage quota cache shared across all
// attachment proxies of a single Pod.
type SharedQuotaState struct {
	usageKnown      atomic.Bool
	usageRefreshing atomic.Bool
	usageCachedAt   atomic.Int64 // UnixNano
	usageBytes      atomic.Int64
	quotaSeq        atomic.Uint64
	quotaCommitMu   sync.Mutex
	quotaAppliedSeq uint64
}

type cachedStagedBind struct {
	key        string
	stagePath  string
	verifiedRW bool
}

// ShareCreateSlots makes this proxy share the Pod-wide in-flight create
// reservation counter with sibling attachment proxies (call before serving).
func (p *PodProxy) ShareCreateSlots(c *atomic.Int32) {
	if c != nil {
		p.createSlots = c
	}
}

// ShareQuotaState makes this proxy share the Pod-wide storage usage cache and
// refresh coalescing lock with sibling attachment proxies (call before serving).
func (p *PodProxy) ShareQuotaState(q *SharedQuotaState) {
	if q != nil {
		p.SharedQuotaState = q
	}
}

// NewPodProxy initializes a per-Pod ReverseProxy targeting daemonSock.
// Upstream HTTP transport and staged-bind maps are allocated lazily on first
// use so dormant (lazy-start / idle-stopped) sandboxes occupy minimal heap.
func NewPodProxy(policy Policy, guestSock, daemonSock string) *PodProxy {
	closeCtx, closeCancel := context.WithCancel(context.Background())
	p := &PodProxy{
		policy:           policy,
		daemonSock:       daemonSock,
		guestSock:        guestSock,
		readyCh:          make(chan struct{}),
		closedCh:         make(chan struct{}),
		closeCtx:         closeCtx,
		closeCancel:      closeCancel,
		readyTimeout:     35 * time.Second,
		StageBindFn:      StageContainerBind,
		UnmountBindFn:    UnmountStagedBind,
		StatfsFn:         StatfsVolumeBytes,
		createSlots:      new(atomic.Int32),
		SharedQuotaState: new(SharedQuotaState),
	}
	p.storageLimitBytes.Store(policy.StorageLimitBytes)
	p.lastActivity.Store(time.Now().UnixNano())
	return p
}

// ensureUpstream lazily initializes and returns the pooled upstream
// ReverseProxy and Client targeting daemonSock.
func (p *PodProxy) ensureUpstream() (*httputil.ReverseProxy, *http.Client) {
	p.mu.Lock()
	rp, cli := p.reverseProxy, p.daemonClient
	if rp == nil || cli == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		daemonSock := p.daemonSock
		tr := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", daemonSock)
			},
			MaxIdleConns:        8,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
			DisableCompression:  true,
		}
		rp = httputil.NewSingleHostReverseProxy(dockerTargetURL)
		rp.Transport = tr
		rp.BufferPool = proxyBufferPool
		rp.FlushInterval = -1
		rp.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
			writeDockerError(w, http.StatusBadGateway, fmt.Sprintf("docker-nri upstream error: %v", err))
		}
		cli = &http.Client{Transport: tr, Timeout: 5 * time.Second}
		p.transport = tr
		p.reverseProxy = rp
		p.daemonClient = cli
	}
	p.mu.Unlock()
	return rp, cli
}

// HasRunningContainers queries dockerd over the proxy's pooled upstream
// transport for at least one running container (`?limit=1`).
func (p *PodProxy) HasRunningContainers(ctx context.Context) (bool, error) {
	_, cli := p.ensureUpstream()
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://docker/containers/json?limit=1", nil)
	if err != nil {
		return false, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("docker /containers/json status %d", resp.StatusCode)
	}
	var list []json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&list); err != nil {
		return false, err
	}
	return len(list) > 0, nil
}

// ListenAndServeGuestSocket binds guestSock (without unlink-on-close so rolling
// DaemonSet updates never delete a replacement pod's newly bound socket) and
// starts serving HTTP requests immediately.
func (p *PodProxy) ListenAndServeGuestSocket() error {
	_ = os.Remove(p.guestSock)
	ln, err := net.Listen("unix", p.guestSock)
	if err != nil {
		return fmt.Errorf("listen %s: %w", p.guestSock, err)
	}
	uln, ok := ln.(*net.UnixListener)
	if !ok {
		_ = ln.Close()
		return fmt.Errorf("listen %s: unexpected listener type %T", p.guestSock, ln)
	}
	uln.SetUnlinkOnClose(false)
	// Anchor the socket that was just bound before anything else can touch the
	// path: guestDir is writable by the workload, which may rename the live
	// socket away and plant a symlink at this path, so every later permission
	// update must target the anchored inode instead of resolving the path.
	anchor, err := anchorGuestSocket(p.guestSock)
	if err != nil {
		_ = uln.Close()
		return fmt.Errorf("anchor guest socket %s: %w", p.guestSock, err)
	}
	pol := p.PolicySnapshot()
	if err := p.applyGuestSocketPermissions(pol, anchor); err != nil {
		anchor.close()
		_ = uln.Close()
		return err
	}
	p.mu.Lock()
	p.listener = uln
	p.guestSockAnchor = anchor
	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 30 * time.Second,
	}
	srv := p.server
	p.mu.Unlock()

	go func() {
		if serveErr := srv.Serve(uln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			p.logf("Guest socket server exited pod=%s err=%v", pol.PodKey, serveErr)
		}
	}()
	return nil
}

// UpdatePolicy updates the runtime policy (e.g. once StartContainer resolves
// WorkloadPID, PodCgroup, and GPU whitelist).
func (p *PodProxy) UpdatePolicy(pol Policy) {
	p.mu.Lock()
	p.policy = pol
	p.storageLimitBytes.Store(pol.StorageLimitBytes)
	p.stagedByRaw = nil
	p.stagedRW = nil
	anchor := p.guestSockAnchor
	ln := p.listener
	p.mu.Unlock()
	if ln != nil && anchor != nil {
		_ = p.applyGuestSocketPermissions(pol, anchor)
	}
}

// PolicySnapshot returns a copy of the current Pod policy.
func (p *PodProxy) PolicySnapshot() Policy {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.policy
}

// MarkReady signals that per-Pod dockerd is listening on daemon.sock.
func (p *PodProxy) MarkReady() {
	p.readyMu.Lock()
	p.markReadyLocked()
	p.readyMu.Unlock()
}

// MarkReadyEpoch marks ready only if no ResetReady happened since epoch was
// captured, so a /_ping answered by a dying dockerd can never mark a newer
// (still starting) daemon generation ready.
func (p *PodProxy) MarkReadyEpoch(epoch uint64) bool {
	p.readyMu.Lock()
	defer p.readyMu.Unlock()
	if p.readyEpoch != epoch {
		return false
	}
	p.markReadyLocked()
	return true
}

// ReadyEpoch returns the current readiness generation.
func (p *PodProxy) ReadyEpoch() uint64 {
	p.readyMu.Lock()
	defer p.readyMu.Unlock()
	return p.readyEpoch
}

func (p *PodProxy) markReadyLocked() {
	if p.readyCh == nil {
		p.readyCh = make(chan struct{})
	}
	if !p.ready {
		p.ready = true
		close(p.readyCh)
	}
}

// ResetReady marks per-Pod dockerd as unready with a fresh channel so callers
// hold until dockerd restarts and passes /_ping again.
func (p *PodProxy) ResetReady() {
	p.readyMu.Lock()
	if p.ready || p.readyCh == nil {
		p.readyCh = make(chan struct{})
	} else {
		select {
		case <-p.readyCh:
			p.readyCh = make(chan struct{})
		default:
		}
	}
	p.ready = false
	p.readyEpoch++
	p.readyMu.Unlock()
}

// IsReady reports whether per-Pod dockerd is currently marked ready.
func (p *PodProxy) IsReady() bool {
	p.readyMu.Lock()
	r := p.ready
	p.readyMu.Unlock()
	return r
}

func (p *PodProxy) readySnapshot() (bool, chan struct{}) {
	p.readyMu.Lock()
	if p.readyCh == nil {
		p.readyCh = make(chan struct{})
	}
	r := p.ready
	ch := p.readyCh
	p.readyMu.Unlock()
	return r, ch
}

func (p *PodProxy) isClosed() bool {
	select {
	case <-p.closedCh:
		return true
	default:
		return false
	}
}

func (p *PodProxy) currentReadyCh() chan struct{} {
	p.readyMu.Lock()
	if p.readyCh == nil {
		p.readyCh = make(chan struct{})
	}
	ch := p.readyCh
	p.readyMu.Unlock()
	return ch
}

func (p *PodProxy) touchActivity() {
	p.lastActivity.Store(time.Now().UnixNano())
}

// ActiveRequests returns the number of HTTP requests currently in flight through this proxy.
func (p *PodProxy) ActiveRequests() int64 {
	if p == nil {
		return 0
	}
	return p.activeRequests.Load()
}

// LastActivity returns the timestamp of the most recent proxy activity.
func (p *PodProxy) LastActivity() time.Time {
	ns := p.lastActivity.Load()
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// StagedBindCount returns the number of currently active staged bind mounts.
func (p *PodProxy) StagedBindCount() int {
	p.mu.Lock()
	n := len(p.stagedPaths)
	p.mu.Unlock()
	return n
}

// QuotaSnapshot returns the cached storage usage and configured storage limit in bytes.
func (p *PodProxy) QuotaSnapshot() (used, limit int64) {
	return p.usageBytes.Load(), p.storageLimitBytes.Load()
}

// WaitUntilDaemonReady polls GET /_ping on daemon.sock until 200 OK or close,
// using bounded exponential backoff so stalled daemons never churn CPU or heap.
func (p *PodProxy) WaitUntilDaemonReady() {
	backoff := 25 * time.Millisecond
	const maxBackoff = 500 * time.Millisecond
	timer := time.NewTimer(backoff)
	defer timer.Stop()

	req, err := http.NewRequestWithContext(p.closeCtx, http.MethodGet, "http://docker/_ping", nil)
	if err != nil {
		return
	}
	epoch := p.ReadyEpoch()
	maxWait := 35 * time.Second
	if p.readyTimeout > 0 {
		maxWait = p.readyTimeout + 500*time.Millisecond
	}
	deadline := time.Now().Add(maxWait)
	for {
		if p.ReadyEpoch() != epoch || time.Now().After(deadline) {
			return
		}
		readyCh := p.currentReadyCh()
		select {
		case <-p.closedCh:
			return
		case <-readyCh:
			return
		case <-timer.C:
			if p.ReadyEpoch() != epoch || time.Now().After(deadline) {
				return
			}
			_, cli := p.ensureUpstream()
			resp, doErr := cli.Do(req)
			if doErr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					if !p.MarkReadyEpoch(epoch) {
						// A reset superseded this generation; let the new waiter handle it.
						return
					}
					return
				}
			}
			if backoff < maxBackoff {
				backoff = min(backoff*2, maxBackoff)
			}
			timer.Reset(backoff)
		}
	}
}

// CloseListener stops accepting requests without unlinking guestSock (used on
// DaemonSet graceful shutdown so live workloads seamlessly reconnect to the new pod).
func (p *PodProxy) CloseListener() {
	p.closeOnce.Do(func() {
		p.closeCancel()
		close(p.closedCh)
	})
	// Barrier: wait for any in-flight quota.json write to finish before teardown
	// removes guestDir (prevents ENOTEMPTY leaving orphan runtime directories).
	p.quotaCommitMu.Lock()
	p.quotaCommitMu.Unlock()
	p.mu.Lock()
	srv := p.server
	ln := p.listener
	anchor := p.guestSockAnchor
	p.guestSockAnchor = nil
	tr := p.transport
	p.transport = nil
	p.reverseProxy = nil
	p.daemonClient = nil
	p.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	} else if ln != nil {
		_ = ln.Close()
	}
	anchor.close()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

// ReleaseIdleConnections drops pooled upstream connections and tears down the
// upstream Transport once dockerd is stopped, so idle sandboxes hold no
// transport or reverse-proxy state.
func (p *PodProxy) ReleaseIdleConnections() {
	p.mu.Lock()
	tr := p.transport
	p.transport = nil
	p.reverseProxy = nil
	p.daemonClient = nil
	p.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (p *PodProxy) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

// ServeHTTP enforces endpoint restrictions, storage quotas, and container
// creation rewrites before streaming to per-Pod dockerd.
func (p *PodProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	p.activeRequests.Add(1)
	p.lastActivity.Store(start.UnixNano())
	sw := &proxyStatusWriter{ResponseWriter: w}
	defer func() {
		p.touchActivity()
		p.activeRequests.Add(-1)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		p.Metrics.ObserveProxyRequest(r.Method, status, time.Since(start))
	}()

	normPath := stripAPIVersion(r.URL.Path)

	if isBlockedEndpoint(normPath) {
		p.Metrics.IncPolicyDenial("blocked_endpoint")
		p.Audit.Log("api_request", "deny", "blocked_endpoint", "method", r.Method, "path", normPath)
		writeDockerError(sw, http.StatusForbidden,
			fmt.Sprintf("docker-nri: endpoint %q is disabled in Pod sandbox mode", normPath))
		return
	}

	for attempt := range 2 {
		ready, readyCh := p.readySnapshot()
		if !ready && p.OnDemandSpawn != nil {
			if err := p.OnDemandSpawn(); err != nil {
				writeDockerError(sw, http.StatusServiceUnavailable,
					fmt.Sprintf("docker-nri: failed to start per-Pod dockerd: %v", err))
				return
			}
			ready, readyCh = p.readySnapshot()
		}
		if !ready && !p.waitReadyCh(r.Context(), readyCh) {
			if attempt == 0 && r.Context().Err() == nil && !p.isClosed() && p.OnDemandSpawn != nil && p.currentReadyCh() != readyCh {
				continue
			}
			writeDockerError(sw, http.StatusServiceUnavailable,
				"docker-nri: per-Pod dockerd is still starting or unavailable")
			return
		}
		if !p.IsReady() && p.OnDemandSpawn != nil && attempt == 0 && r.Context().Err() == nil && !p.isClosed() {
			continue
		}
		break
	}

	if isStorageWriteEndpoint(r.Method, normPath) {
		exceeded, used, limit := p.checkQuotaExceeded()
		if exceeded {
			p.Metrics.IncQuotaRejection()
			p.Audit.Log("storage_write", "deny", "quota_exceeded", "path", normPath, "used", used, "limit", limit)
			writeDockerError(sw, http.StatusInsufficientStorage, fmt.Sprintf(
				"docker-nri: Docker storage quota exceeded (%d MiB / %d MiB); run 'docker system prune -af' to reclaim space",
				used/(1<<20), limit/(1<<20)))
			return
		}
		if limit > 0 && !p.PolicySnapshot().PersistentData && r.Body != nil {
			rem := limit - used
			if rem < 0 {
				rem = 0
			}
			r.Body = http.MaxBytesReader(sw, r.Body, rem)
		}
		defer p.triggerAsyncQuotaRefresh()
	}

	if r.Method == http.MethodGet && normPath == "/info" {
		p.handleSystemInfo(sw, r)
		return
	}

	if r.Method == http.MethodPost && normPath == "/images/create" {
		p.handleImageCreate(sw, r)
		return
	}

	if r.Method == http.MethodPost && normPath == "/volumes/create" {
		p.handleVolumeCreate(sw, r)
		return
	}

	if r.Method == http.MethodPost && normPath == "/containers/create" {
		p.handleContainerCreate(sw, r)
		return
	}

	if isContainerUpdateEndpoint(r.Method, normPath) {
		p.handleContainerUpdate(sw, r)
		return
	}

	if isContainerExecCreateEndpoint(r.Method, normPath) {
		p.handleContainerExecCreate(sw, r)
		return
	}

	if cid, ok := isContainerArchiveEndpoint(r.Method, normPath); ok {
		p.handleContainerArchive(sw, r, cid)
		return
	}

	if r.Method == http.MethodPost && normPath == "/grpc" {
		pol := p.PolicySnapshot()
		if len(pol.AllowedRegistries) > 0 || len(pol.BlockedRegistries) > 0 {
			p.Metrics.IncPolicyDenial("grpc_registry_policy")
			p.Audit.Log("buildkit_grpc", "deny", "grpc_registry_policy", "path", normPath)
			writeDockerError(sw, http.StatusForbidden,
				"docker-nri: BuildKit /grpc is disabled while registry allowlist/blocklist policy is active")
			return
		}
	}

	if r.Method == http.MethodPost && normPath == "/build" {
		pol := p.PolicySnapshot()
		if err := checkImageBuildQuery(pol, r.URL.Query()); err != nil {
			reason := extractPolicyReason(err, "build_denied")
			p.Metrics.IncPolicyDenial(reason)
			p.Audit.Log("image_build", "deny", reason, "error", err.Error())
			writeDockerError(sw, extractPolicyStatus(err, http.StatusForbidden), err.Error())
			return
		}
		if err := inspectBuildContextRegistryPolicy(pol, r); err != nil {
			reason := extractPolicyReason(err, "build_denied")
			p.Metrics.IncPolicyDenial(reason)
			p.Audit.Log("image_build", "deny", reason, "error", err.Error())
			writeDockerError(sw, extractPolicyStatus(err, http.StatusForbidden), err.Error())
			return
		}
	}

	rp, _ := p.ensureUpstream()
	rp.ServeHTTP(sw, r)

	if isStorageCleanupEndpoint(r.Method, normPath) {
		p.triggerAsyncQuotaRefresh()
		if isContainerRemovalEndpoint(r.Method, normPath) {
			p.triggerReconcileStagedBinds()
		}
	}
}

func (p *PodProxy) waitReady(ctx context.Context) bool {
	return p.waitReadyCh(ctx, p.currentReadyCh())
}

func (p *PodProxy) waitReadyCh(ctx context.Context, readyCh chan struct{}) bool {
	select {
	case <-readyCh:
		return true
	default:
	}
	timer := time.NewTimer(p.readyTimeout)
	defer timer.Stop()
	select {
	case <-readyCh:
		return true
	case <-p.closedCh:
		return false
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func stripAPIVersion(rawPath string) string {
	cleaned := rawPath
	if rawPath == "" || rawPath[0] != '/' || strings.Contains(rawPath, "//") || strings.Contains(rawPath, "/.") || (len(rawPath) > 1 && rawPath[len(rawPath)-1] == '/') {
		cleaned = path.Clean("/" + strings.TrimPrefix(rawPath, "/"))
	}
	// Match ^/v[0-9]+\.[0-9]+(/|$) without regex overhead.
	if len(cleaned) >= 5 && cleaned[0] == '/' && cleaned[1] == 'v' {
		i := 2
		for i < len(cleaned) && cleaned[i] >= '0' && cleaned[i] <= '9' {
			i++
		}
		if i > 2 && i < len(cleaned) && cleaned[i] == '.' {
			j := i + 1
			for j < len(cleaned) && cleaned[j] >= '0' && cleaned[j] <= '9' {
				j++
			}
			if j > i+1 {
				if j == len(cleaned) {
					return "/"
				}
				if cleaned[j] == '/' {
					return cleaned[j:]
				}
			}
		}
	}
	return cleaned
}

func isBlockedEndpoint(normPath string) bool {
	for _, blocked := range [6]string{"/plugins", "/swarm", "/nodes", "/services", "/secrets", "/configs"} {
		if normPath == blocked || strings.HasPrefix(normPath, blocked+"/") {
			return true
		}
	}
	return false
}

func isStorageWriteEndpoint(method, normPath string) bool {
	if method == http.MethodPut {
		_, ok := isContainerArchiveEndpoint(method, normPath)
		return ok
	}
	if method != http.MethodPost {
		return false
	}
	switch normPath {
	case "/images/create", "/images/load", "/build", "/containers/create", "/commit", "/volumes/create", "/grpc", "/session":
		return true
	default:
		return false
	}
}

func isStorageCleanupEndpoint(method, normPath string) bool {
	if isContainerRemovalEndpoint(method, normPath) {
		return true
	}
	switch method {
	case http.MethodDelete:
		return strings.HasPrefix(normPath, "/images/") || strings.HasPrefix(normPath, "/volumes/")
	case http.MethodPost:
		switch normPath {
		case "/images/prune", "/volumes/prune", "/build/prune", "/system/prune":
			return true
		}
	}
	return false
}

func isContainerRemovalEndpoint(method, normPath string) bool {
	if method == http.MethodDelete && strings.HasPrefix(normPath, "/containers/") {
		return true
	}
	if method == http.MethodPost && normPath == "/containers/prune" {
		return true
	}
	return false
}

// isContainerExecCreateEndpoint matches POST /containers/{id}/exec.
func isContainerExecCreateEndpoint(method, normPath string) bool {
	if method != http.MethodPost {
		return false
	}
	mid, ok := strings.CutPrefix(normPath, "/containers/")
	if !ok {
		return false
	}
	mid, ok = strings.CutSuffix(mid, "/exec")
	return ok && mid != "" && !strings.Contains(mid, "/")
}

// checkImageBuildQuery applies network and registry policy to POST /build
// query parameters: host networking honours allowHostNetwork and a remote
// build context is refused whenever registry policy is configured (the remote
// Dockerfile's base images could otherwise bypass allowed/blocked registries).
func checkImageBuildQuery(pol Policy, q url.Values) error {
	if nm := strings.TrimSpace(q.Get("networkmode")); strings.EqualFold(nm, "host") {
		if pol.AllowHostNetwork != nil && !*pol.AllowHostNetwork {
			return newPolicyError(http.StatusForbidden, "host_network",
				errors.New("docker-nri: docker build --network=host is forbidden by policy"))
		}
	}
	if remote := strings.TrimSpace(q.Get("remote")); remote != "" && (len(pol.AllowedRegistries) > 0 || len(pol.BlockedRegistries) > 0) {
		return newPolicyError(http.StatusForbidden, "build_remote",
			errors.New("docker-nri: remote build contexts are forbidden while registry policy is enforced"))
	}
	return nil
}

// handleContainerExecCreate forces Privileged=false on exec instances so an
// exec can never gain more privileges than its container (defence in depth
// for docker-nri-runc's fail-closed exec sanitization).
func (p *PodProxy) handleContainerExecCreate(w http.ResponseWriter, r *http.Request) {
	const maxExecBody = 1 << 20
	bodyBytes, err := readBodyLimited(r, maxExecBody)
	if err != nil {
		p.Metrics.IncPolicyDenial("invalid_payload")
		p.Audit.Log("container_exec", "deny", "invalid_payload", "error", err.Error())
		writeDockerError(w, http.StatusBadRequest, fmt.Sprintf("read exec payload: %v", err))
		return
	}
	var payload map[string]any
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &payload); err != nil {
			p.Metrics.IncPolicyDenial("invalid_payload")
			p.Audit.Log("container_exec", "deny", "invalid_payload", "error", err.Error())
			writeDockerError(w, http.StatusBadRequest, fmt.Sprintf("invalid exec JSON: %v", err))
			return
		}
	}
	if payload == nil {
		payload = map[string]any{}
	}
	privileged := false
	for k, v := range payload {
		if strings.EqualFold(k, "Privileged") {
			if b, ok := v.(bool); ok && b {
				privileged = true
			}
			delete(payload, k)
		}
	}
	payload["Privileged"] = false
	if privileged {
		p.Audit.Log("container_exec", "rewrite", "privileged_exec_dropped", "path", r.URL.Path)
	}
	newBody, err := json.Marshal(payload)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, fmt.Sprintf("marshal exec payload: %v", err))
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(newBody))
	r.ContentLength = int64(len(newBody))
	r.Header.Set("Content-Length", strconv.Itoa(len(newBody)))
	rp, _ := p.ensureUpstream()
	rp.ServeHTTP(w, r)
}

func isContainerUpdateEndpoint(method, normPath string) bool {
	if method != http.MethodPost {
		return false
	}
	if !strings.HasPrefix(normPath, "/containers/") || !strings.HasSuffix(normPath, "/update") {
		return false
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(normPath, "/containers/"), "/update")
	return mid != "" && !strings.Contains(mid, "/")
}

func (p *PodProxy) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://docker"+r.URL.RequestURI(), nil)
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, fmt.Sprintf("docker-nri info request: %v", err))
		return
	}
	for k, vals := range r.Header {
		for _, v := range vals {
			upReq.Header.Add(k, v)
		}
	}
	_, cli := p.ensureUpstream()
	resp, err := cli.Do(upReq)
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, fmt.Sprintf("docker-nri upstream error: %v", err))
		return
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	var info map[string]any
	if json.Unmarshal(body, &info) != nil || info == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	}

	pol := p.PolicySnapshot()
	if pol.MemoryLimitBytes > 0 {
		info["MemTotal"] = pol.MemoryLimitBytes
	}
	if pol.CPUQuota > 0 && pol.CPUPeriod > 0 {
		ncpu := max(1, int((pol.CPUQuota+int64(pol.CPUPeriod)-1)/int64(pol.CPUPeriod)))
		info["NCPU"] = ncpu
	}
	if pol.PodName != "" {
		info["Name"] = pol.PodName
	}
	info["DockerRootDir"] = "/var/lib/docker"
	if warns, ok := info["Warnings"].([]any); ok {
		var cleanWarns []any
		for _, item := range warns {
			s, _ := item.(string)
			if strings.Contains(s, "docker-nri") || strings.Contains(s, "kubepods") {
				continue
			}
			cleanWarns = append(cleanWarns, item)
		}
		info["Warnings"] = cleanWarns
	}

	qs := p.RefreshQuotaSync()
	var driverStatus []any
	if existing, ok := info["DriverStatus"].([]any); ok {
		driverStatus = existing
	}
	driverStatus = append(driverStatus,
		[]string{"Quota Mode", qs.Mode},
		[]string{"Quota Used", formatBytesIEC(qs.UsedBytes)},
	)
	if qs.LimitBytes > 0 {
		driverStatus = append(driverStatus,
			[]string{"Quota Limit", formatBytesIEC(qs.LimitBytes)},
			[]string{"Quota Available", formatBytesIEC(qs.AvailableBytes)},
		)
	}
	info["DriverStatus"] = driverStatus

	out, err := json.Marshal(info)
	if err != nil {
		out = body
	}
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func readBodyLimited(r *http.Request, maxBytes int64) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()
	lr := io.LimitReader(r.Body, maxBytes+1)
	if r.ContentLength > 0 && r.ContentLength <= maxBytes {
		buf := make([]byte, 0, r.ContentLength)
		b := bytes.NewBuffer(buf)
		if _, err := b.ReadFrom(lr); err != nil {
			return nil, err
		}
		if int64(b.Len()) > maxBytes {
			return nil, fmt.Errorf("request body exceeds %d bytes", maxBytes)
		}
		return b.Bytes(), nil
	}
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("request body exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func (p *PodProxy) handleContainerUpdate(w http.ResponseWriter, r *http.Request) {
	const maxUpdateBody = 1 << 20 // 1 MiB
	bodyBytes, err := readBodyLimited(r, maxUpdateBody)
	if err != nil {
		p.Metrics.IncPolicyDenial("invalid_payload")
		p.Audit.Log("container_update", "deny", "invalid_payload", "error", err.Error())
		writeDockerError(w, http.StatusBadRequest, fmt.Sprintf("read container update payload: %v", err))
		return
	}

	var payload map[string]any
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &payload); err != nil {
			p.Metrics.IncPolicyDenial("invalid_payload")
			p.Audit.Log("container_update", "deny", "invalid_payload", "error", err.Error())
			writeDockerError(w, http.StatusBadRequest, fmt.Sprintf("invalid container update JSON: %v", err))
			return
		}
	}
	if payload == nil {
		payload = map[string]any{}
	}

	pol := p.PolicySnapshot()
	if err := sanitizeContainerUpdate(pol, payload); err != nil {
		reason := extractPolicyReason(err, "invalid_payload")
		p.Metrics.IncPolicyDenial(reason)
		p.Audit.Log("container_update", "deny", reason, "error", err.Error())
		writeDockerError(w, http.StatusBadRequest, err.Error())
		return
	}

	newBody, err := json.Marshal(payload)
	if err != nil {
		writeDockerError(w, http.StatusInternalServerError, fmt.Sprintf("marshal container update: %v", err))
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(newBody))
	r.ContentLength = int64(len(newBody))
	r.Header.Set("Content-Length", strconv.Itoa(len(newBody)))
	rp, _ := p.ensureUpstream()
	rp.ServeHTTP(w, r)
}

var canonicalUpdateKeys = map[string]string{
	"devices":           "Devices",
	"devicecgrouprules": "DeviceCgroupRules",
	"kernelmemory":      "KernelMemory",
	"kernelmemorytcp":   "KernelMemoryTCP",
	"oomkilldisable":    "OomKillDisable",
	"cpusetcpus":        "CpusetCpus",
	"cpusetmems":        "CpusetMems",
	"blkioweight":       "BlkioWeight",
	"memory":            "Memory",
	"memoryswap":        "MemorySwap",
	"memoryreservation": "MemoryReservation",
	"nanocpus":          "NanoCpus",
	"cpuquota":          "CpuQuota",
	"cpuperiod":         "CpuPeriod",
	"pidslimit":         "PidsLimit",
}

func sanitizeContainerUpdate(pol Policy, payload map[string]any) error {
	if err := normalizeMapKeys(payload, canonicalUpdateKeys); err != nil {
		return newPolicyError(http.StatusBadRequest, "invalid_payload", err)
	}

	if rawDevs, ok := payload["Devices"]; ok && rawDevs != nil {
		if s, isSlice := rawDevs.([]any); !isSlice || len(s) > 0 {
			return newPolicyError(http.StatusBadRequest, "device", errors.New("docker-nri: updating container Devices is forbidden"))
		}
	}
	if rawRules, ok := payload["DeviceCgroupRules"]; ok && rawRules != nil {
		if s, isSlice := rawRules.([]any); !isSlice || len(s) > 0 {
			return newPolicyError(http.StatusBadRequest, "device", errors.New("docker-nri: custom DeviceCgroupRules are forbidden"))
		}
	}
	for _, k := range []string{"Devices", "DeviceCgroupRules", "KernelMemory", "KernelMemoryTCP", "OomKillDisable", "CpusetCpus", "CpusetMems", "BlkioWeight"} {
		delete(payload, k)
	}

	if pol.MemoryLimitBytes > 0 {
		for _, k := range [3]string{"Memory", "MemorySwap", "MemoryReservation"} {
			if raw, exists := payload[k]; exists && raw != nil {
				if v, ok := toInt64(raw); ok {
					if v < 0 || (v > 0 && v > pol.MemoryLimitBytes) {
						payload[k] = pol.MemoryLimitBytes
					}
				}
			}
		}
	}

	if pol.CPUQuota > 0 && pol.CPUPeriod > 0 {
		maxNano := int64(float64(pol.CPUQuota) / float64(pol.CPUPeriod) * 1e9)
		if raw, exists := payload["NanoCpus"]; exists && raw != nil {
			if v, ok := toInt64(raw); ok && (v < 0 || (v > 0 && v > maxNano)) {
				payload["NanoCpus"] = maxNano
			}
		}
		if rawQ, exists := payload["CpuQuota"]; exists && rawQ != nil {
			if q, ok := toInt64(rawQ); ok {
				per := int64(100000)
				if rawP, pExists := payload["CpuPeriod"]; pExists && rawP != nil {
					if pVal, pOK := toInt64(rawP); pOK && pVal > 0 {
						per = pVal
					}
				}
				if q < 0 || (q > 0 && float64(q)/float64(per) > float64(pol.CPUQuota)/float64(pol.CPUPeriod)) {
					payload["CpuQuota"] = pol.CPUQuota
					payload["CpuPeriod"] = pol.CPUPeriod
				}
			}
		}
	}

	maxPids := DefaultInnerPidsLimit
	if pol.DefaultInnerPidsLimit > 0 {
		maxPids = pol.DefaultInnerPidsLimit
	}
	if pol.PidsLimit > 0 && pol.PidsLimit < maxPids {
		maxPids = pol.PidsLimit
	}
	if rawPids, exists := payload["PidsLimit"]; exists && rawPids != nil {
		if p, ok := toInt64(rawPids); ok && (p <= 0 || p > maxPids) {
			payload["PidsLimit"] = maxPids
		}
	}
	return nil
}

// quotaRefreshInterval bounds staleness of the cached usage sample.
const quotaRefreshInterval = 2 * time.Second

// checkQuotaExceeded never blocks on measurement: it reads the atomic cache and
// schedules an asynchronous refresh when the sample is missing or stale.
func (p *PodProxy) checkQuotaExceeded() (bool, int64, int64) {
	limit := p.storageLimitBytes.Load()
	if limit <= 0 {
		return false, 0, limit
	}
	used := p.usageBytes.Load()
	if !p.usageKnown.Load() || time.Now().UnixNano()-p.usageCachedAt.Load() > int64(quotaRefreshInterval) {
		p.triggerAsyncQuotaRefresh()
	}
	return used >= limit, used, limit
}

func (p *PodProxy) invalidateUsageCache() {
	p.usageKnown.Store(false)
	p.usageCachedAt.Store(0)
}

// RefreshQuotaSync computes current Pod storage quota metrics synchronously and
// atomically writes <GuestDir>/quota.json when GuestDir is configured. If an
// ephemeral containerd measurement fails or times out, the previously cached
// usageBytes is preserved instead of overwriting it with a partial sum.
func (p *PodProxy) RefreshQuotaSync() QuotaStatus {
	p.mu.Lock()
	pol := p.policy
	measureFn := p.MeasureFn
	measureErrFn := p.MeasureErrFn
	statfsFn := p.StatfsFn
	guestDirsFn := p.QuotaGuestDirsFn
	p.mu.Unlock()

	seq := p.quotaSeq.Add(1)
	qs, measureErr := computeQuotaStatus(pol, measureFn, measureErrFn, statfsFn)
	if measureErr != nil {
		p.logf("Warning: measure Pod storage failed pod=%s: %v", pol.PodKey, measureErr)
		p.quotaCommitMu.Lock()
		if !p.isClosed() && seq >= p.quotaAppliedSeq {
			p.usageCachedAt.Store(time.Now().UnixNano())
			if p.usageKnown.Load() {
				kept := p.usageBytes.Load()
				qs.UsedBytes = kept
				if pol.StorageLimitBytes > 0 {
					qs.AvailableBytes = max(pol.StorageLimitBytes-kept, 0)
				}
				p.writeQuotaFiles(pol.GuestDir, guestDirsFn, qs)
			}
		}
		p.quotaCommitMu.Unlock()
		return qs
	}

	p.quotaCommitMu.Lock()
	if !p.isClosed() && seq >= p.quotaAppliedSeq {
		p.quotaAppliedSeq = seq
		p.usageBytes.Store(qs.UsedBytes)
		p.usageCachedAt.Store(time.Now().UnixNano())
		p.usageKnown.Store(true)
		p.writeQuotaFiles(pol.GuestDir, guestDirsFn, qs)
	}
	p.quotaCommitMu.Unlock()
	return qs
}

func (p *PodProxy) writeQuotaFiles(primaryGuestDir string, guestDirsFn func() []string, qs QuotaStatus) {
	if guestDirsFn != nil {
		seen := map[string]struct{}{}
		for _, d := range guestDirsFn() {
			if d == "" {
				continue
			}
			cd := filepath.Clean(d)
			if _, dup := seen[cd]; dup {
				continue
			}
			seen[cd] = struct{}{}
			writeQuotaFile(cd, qs)
		}
		if primaryGuestDir != "" {
			if cd := filepath.Clean(primaryGuestDir); cd != "" {
				if _, dup := seen[cd]; !dup {
					writeQuotaFile(cd, qs)
				}
			}
		}
		return
	}
	writeQuotaFile(primaryGuestDir, qs)
}

// RefreshQuotaAsync schedules a background quota refresh (coalesced).
func (p *PodProxy) RefreshQuotaAsync() { p.triggerAsyncQuotaRefresh() }

func (p *PodProxy) triggerAsyncQuotaRefresh() {
	if p.isClosed() {
		return
	}
	p.mu.Lock()
	hasFn := p.MeasureFn != nil || p.MeasureErrFn != nil
	p.mu.Unlock()
	if !hasFn || !p.usageRefreshing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer p.usageRefreshing.Store(false)
		p.RefreshQuotaSync()
	}()
}

func computeQuotaStatus(
	pol Policy,
	measureFn func(Policy) int64,
	measureErrFn func(Policy) (int64, error),
	statfsFn func(string) (int64, int64, int64, bool),
) (QuotaStatus, error) {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	if pol.PersistentData {
		qs := QuotaStatus{Mode: "persistent", UpdatedAt: nowStr}
		if statfsFn != nil {
			if used, limit, avail, ok := statfsFn(pol.DataDir); ok {
				qs.UsedBytes = used
				qs.LimitBytes = limit
				qs.AvailableBytes = avail
			}
		}
		return qs, nil
	}
	var (
		used int64
		mErr error
	)
	if measureErrFn != nil {
		var rawUsed int64
		rawUsed, mErr = measureErrFn(pol)
		used = max(rawUsed, 0)
	} else if measureFn != nil {
		used = max(measureFn(pol), 0)
	}
	var avail int64
	if pol.StorageLimitBytes > 0 {
		avail = max(pol.StorageLimitBytes-used, 0)
	}
	return QuotaStatus{
		Mode:           "ephemeral",
		UsedBytes:      used,
		LimitBytes:     pol.StorageLimitBytes,
		AvailableBytes: avail,
		UpdatedAt:      nowStr,
	}, mErr
}

func writeQuotaFile(guestDir string, qs QuotaStatus) {
	if guestDir == "" {
		return
	}
	raw, err := json.MarshalIndent(qs, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(filepath.Join(guestDir, QuotaFilename), append(raw, '\n'), 0o644)
}

func formatBytesIEC(b int64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case b >= tib:
		return fmt.Sprintf("%.2f TiB", float64(b)/float64(tib))
	case b >= gib:
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.2f MiB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.2f KiB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func (p *PodProxy) handleImageCreate(w http.ResponseWriter, r *http.Request) {
	pol := p.PolicySnapshot()
	q := r.URL.Query()
	fromImage := strings.TrimSpace(q.Get("fromImage"))
	fromSrc := strings.TrimSpace(q.Get("fromSrc"))
	tag := strings.TrimSpace(q.Get("tag"))

	if fromSrc != "" && fromImage == "" {
		// docker import uses local tarball/stream rather than a remote registry image.
		rp, _ := p.ensureUpstream()
		rp.ServeHTTP(w, r)
		return
	}

	imageRef := fromImage
	if imageRef != "" && tag != "" && !hasImageTag(imageRef) && !strings.Contains(imageRef, "@") {
		if strings.HasPrefix(tag, "sha256:") {
			imageRef = imageRef + "@" + tag
		} else {
			imageRef = imageRef + ":" + tag
		}
	}

	if err := CheckRegistryAllowed(pol.AllowedRegistries, pol.BlockedRegistries, imageRef); err != nil {
		p.Metrics.IncPolicyDenial("registry")
		p.Audit.Log("image_pull", "deny", err.Error(), "image", imageRef)
		writeDockerError(w, http.StatusForbidden, err.Error())
		return
	}

	p.Audit.Log("image_pull", "allow", "", "image", imageRef)
	rp, _ := p.ensureUpstream()
	rp.ServeHTTP(w, r)
}

var canonicalVolumeCreateKeys = map[string]string{
	"name":       "Name",
	"driver":     "Driver",
	"driveropts": "DriverOpts",
	"opts":       "Opts",
}

func (p *PodProxy) handleVolumeCreate(w http.ResponseWriter, r *http.Request) {
	const maxVolumeBody = 1 << 20 // 1 MiB
	bodyBytes, err := readBodyLimited(r, maxVolumeBody)
	if err != nil {
		p.Metrics.IncPolicyDenial("invalid_payload")
		p.Audit.Log("volume_create", "deny", "invalid_payload", "error", err.Error())
		writeDockerError(w, http.StatusBadRequest, fmt.Sprintf("read volume create payload: %v", err))
		return
	}

	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		var payload map[string]any
		if err := json.Unmarshal(bodyBytes, &payload); err != nil {
			p.Metrics.IncPolicyDenial("invalid_payload")
			p.Audit.Log("volume_create", "deny", "invalid_payload", "error", err.Error())
			writeDockerError(w, http.StatusBadRequest, fmt.Sprintf("invalid volume create JSON: %v", err))
			return
		}
		if payload == nil {
			payload = map[string]any{}
		}
		if err := normalizeMapKeys(payload, canonicalVolumeCreateKeys); err != nil {
			p.Metrics.IncPolicyDenial("invalid_payload")
			p.Audit.Log("volume_create", "deny", "invalid_payload", "error", err.Error())
			writeDockerError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := validateVolumeCreatePayload(payload); err != nil {
			reason := extractPolicyReason(err, "volume_driver")
			p.Metrics.IncPolicyDenial(reason)
			p.Audit.Log("volume_create", "deny", reason, "error", err.Error())
			writeDockerError(w, http.StatusBadRequest, err.Error())
			return
		}
		rewritten, mErr := json.Marshal(payload)
		if mErr != nil {
			writeDockerError(w, http.StatusInternalServerError, fmt.Sprintf("marshal volume create payload: %v", mErr))
			return
		}
		bodyBytes = rewritten
	}

	r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	r.ContentLength = int64(len(bodyBytes))
	r.Header.Set("Content-Length", strconv.Itoa(len(bodyBytes)))
	rp, _ := p.ensureUpstream()
	rp.ServeHTTP(w, r)
}

func validateVolumeCreatePayload(payload map[string]any) error {
	if rawName, ok := payload["Name"]; ok && rawName != nil {
		s, isStr := rawName.(string)
		if !isStr {
			return newPolicyError(http.StatusBadRequest, "volume_name", errors.New("docker-nri: invalid volume Name"))
		}
		if err := validateVolumeName(s); err != nil {
			return newPolicyError(http.StatusBadRequest, "volume_name", err)
		}
	}
	if rawDrv, ok := payload["Driver"]; ok && rawDrv != nil {
		s, isStr := rawDrv.(string)
		if !isStr {
			return newPolicyError(http.StatusBadRequest, "volume_driver", errors.New("docker-nri: invalid volume Driver"))
		}
		drv := strings.TrimSpace(s)
		if drv != "" && !strings.EqualFold(drv, "local") {
			return newPolicyError(http.StatusBadRequest, "volume_driver", fmt.Errorf("docker-nri: custom volume driver %q is forbidden", drv))
		}
	}
	for _, optKey := range [2]string{"DriverOpts", "Opts"} {
		if v, exists := payload[optKey]; exists && v != nil {
			optsMap, ok := v.(map[string]any)
			if !ok || len(optsMap) > 0 {
				return newPolicyError(http.StatusBadRequest, "volume_driver", errors.New("docker-nri: volume driver options (o=bind, device, type) are forbidden"))
			}
		}
	}
	return nil
}

func (p *PodProxy) countPodContainers(ctx context.Context) (int, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json?all=1", nil)
	if err != nil {
		return 0, false
	}
	_, cli := p.ensureUpstream()
	resp, err := cli.Do(req)
	if err != nil {
		return 0, false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return 0, false
	}
	var list []json.RawMessage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&list); err != nil {
		return 0, false
	}
	return len(list), true
}

func (p *PodProxy) handleContainerCreate(w http.ResponseWriter, r *http.Request) {
	const maxCreateBody = 16 << 20 // 16 MiB
	bodyBytes, err := readBodyLimited(r, maxCreateBody)
	if err != nil {
		p.Metrics.IncPolicyDenial("invalid_payload")
		p.Audit.Log("container_create", "deny", "invalid_payload", "error", err.Error())
		writeDockerError(w, http.StatusBadRequest, fmt.Sprintf("read create payload: %v", err))
		return
	}

	var payload map[string]any
	if err := json.Unmarshal(bodyBytes, &payload); err != nil {
		p.Metrics.IncPolicyDenial("invalid_payload")
		p.Audit.Log("container_create", "deny", "invalid_payload", "error", err.Error())
		writeDockerError(w, http.StatusBadRequest, fmt.Sprintf("invalid container create JSON: %v", err))
		return
	}

	pol := p.PolicySnapshot()
	if pol.MaxContainersPerPod > 0 {
		// B5: reserve a slot before counting so concurrent creates can never all
		// observe count < limit; the reservation is held until dockerd answers.
		slots := p.createSlots
		inFlight := slots.Add(1)
		defer slots.Add(-1)
		count, ok := p.countPodContainers(r.Context())
		if !ok {
			p.Metrics.IncPolicyDenial("max_containers")
			p.Audit.Log("container_create", "deny", "max_containers_unavailable", "limit", pol.MaxContainersPerPod)
			writeDockerError(w, http.StatusServiceUnavailable,
				"docker-nri: unable to verify Pod container count against maxContainersPerPod")
			return
		}
		if total := count + int(inFlight) - 1; total >= pol.MaxContainersPerPod {
			p.Metrics.IncPolicyDenial("max_containers")
			p.Audit.Log("container_create", "deny", "max_containers_exceeded", "count", count, "in_flight", inFlight-1, "limit", pol.MaxContainersPerPod)
			writeDockerError(w, http.StatusTooManyRequests, fmt.Sprintf(
				"docker-nri: container limit exceeded (%d/%d containers in Pod, including stopped ones); "+
					"remove unused containers with 'docker container prune -f'",
				total, pol.MaxContainersPerPod))
			return
		}
	}

	rewritten, stagedKeys, statusCode, err := p.rewriteContainerCreate(pol, payload)
	if err != nil {
		p.releasePendingBinds(stagedKeys, "")
		reason := extractPolicyReason(err, "invalid_payload")
		p.Metrics.IncPolicyDenial(reason)
		p.Audit.Log("container_create", "deny", reason, "error", err.Error())
		writeDockerError(w, statusCode, err.Error())
		return
	}

	newBody, err := json.Marshal(rewritten)
	if err != nil {
		p.releasePendingBinds(stagedKeys, "")
		writeDockerError(w, http.StatusInternalServerError, fmt.Sprintf("marshal rewritten payload: %v", err))
		return
	}

	r.Body = io.NopCloser(bytes.NewReader(newBody))
	r.ContentLength = int64(len(newBody))
	r.Header.Set("Content-Length", strconv.Itoa(len(newBody)))

	rec := newBufferedResponseWriter()
	rp, _ := p.ensureUpstream()
	rp.ServeHTTP(rec, r)

	var createdID string
	if rec.status >= 200 && rec.status < 300 {
		var respObj struct {
			ID string `json:"Id"`
		}
		if json.Unmarshal(rec.buf.Bytes(), &respObj) == nil {
			createdID = strings.TrimSpace(respObj.ID)
		}
		imgStr, _ := rewritten["Image"].(string)
		p.Audit.Log("container_create", "allow", "", "container_id", createdID, "image", imgStr)
	}
	p.releasePendingBinds(stagedKeys, createdID)
	rec.writeTo(w)
}

var canonicalTopLevelKeys = map[string]string{
	"hostconfig": "HostConfig",
	"env":        "Env",
	"labels":     "Labels",
	"image":      "Image",
}

var canonicalHostConfigKeys = map[string]string{
	"binds":             "Binds",
	"mounts":            "Mounts",
	"devicerequests":    "DeviceRequests",
	"devices":           "Devices",
	"devicecgrouprules": "DeviceCgroupRules",
	"pidmode":           "PidMode",
	"networkmode":       "NetworkMode",
	"ipcmode":           "IpcMode",
	"utsmode":           "UTSMode",
	"usernsmode":        "UsernsMode",
	"cgroup":            "Cgroup",
	"cgroupnsmode":      "CgroupnsMode",
	"cgroupparent":      "CgroupParent",
	"privileged":        "Privileged",
	"securityopt":       "SecurityOpt",
	"runtime":           "Runtime",
	"volumedriver":      "VolumeDriver",
	"capadd":            "CapAdd",
	"logconfig":         "LogConfig",
	"oomkilldisable":    "OomKillDisable",
	"oomscoreadj":       "OomScoreAdj",
	"shmsize":           "ShmSize",
	"ulimits":           "Ulimits",
	"kernelmemory":      "KernelMemory",
	"kernelmemorytcp":   "KernelMemoryTCP",
	"sysctls":           "Sysctls",
	"tmpfs":             "Tmpfs",
	"maskedpaths":       "MaskedPaths",
	"readonlypaths":     "ReadonlyPaths",
	"extrahosts":        "ExtraHosts",
}

var canonicalMountKeys = map[string]string{
	"type":          "Type",
	"source":        "Source",
	"target":        "Target",
	"readonly":      "ReadOnly",
	"bindoptions":   "BindOptions",
	"volumeoptions": "VolumeOptions",
	"tmpfsoptions":  "TmpfsOptions",
}

var canonicalDeviceReqKeys = map[string]string{
	"driver":       "Driver",
	"count":        "Count",
	"deviceids":    "DeviceIDs",
	"capabilities": "Capabilities",
	"options":      "Options",
}

var canonicalDeviceMappingKeys = map[string]string{
	"pathonhost":        "PathOnHost",
	"pathincontainer":   "PathInContainer",
	"cgrouppermissions": "CgroupPermissions",
}

var canonicalLogConfigKeys = map[string]string{
	"type":   "Type",
	"config": "Config",
}

var canonicalUlimitKeys = map[string]string{
	"name": "Name",
	"soft": "Soft",
	"hard": "Hard",
}

func (p *PodProxy) rewriteContainerCreate(pol Policy, payload map[string]any) (map[string]any, []string, int, error) {
	if payload == nil {
		return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "invalid_payload", errors.New("docker-nri: empty container create payload"))
	}
	if err := normalizeMapKeys(payload, canonicalTopLevelKeys); err != nil {
		return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "invalid_payload", err)
	}

	if len(pol.AllowedRegistries) > 0 || len(pol.BlockedRegistries) > 0 {
		if rawImg, exists := payload["Image"]; exists && rawImg != nil {
			imgStr, ok := rawImg.(string)
			if !ok {
				return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "registry", errors.New("docker-nri: invalid Image field"))
			}
			imgStr = strings.TrimSpace(imgStr)
			if imgStr != "" {
				if err := CheckRegistryAllowed(pol.AllowedRegistries, pol.BlockedRegistries, imgStr); err != nil {
					return nil, nil, http.StatusForbidden, newPolicyError(http.StatusForbidden, "registry", err)
				}
			}
		}
	}

	var hc map[string]any
	if rawHC, exists := payload["HostConfig"]; exists && rawHC != nil {
		var ok bool
		hc, ok = rawHC.(map[string]any)
		if !ok {
			return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "invalid_payload", errors.New("docker-nri: invalid HostConfig"))
		}
		if err := normalizeMapKeys(hc, canonicalHostConfigKeys); err != nil {
			return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "invalid_payload", err)
		}
	} else {
		hc = map[string]any{}
	}
	payload["HostConfig"] = hc

	// 1. Strip privileged / host-escape knobs at the API boundary (docker-nri-runc
	// enforces the identical invariants again on OCI config.json).
	if rawVD, ok := hc["VolumeDriver"]; ok && rawVD != nil {
		s, isStr := rawVD.(string)
		if !isStr {
			return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "volume_driver", errors.New("docker-nri: invalid HostConfig.VolumeDriver"))
		}
		vd := strings.TrimSpace(s)
		if vd != "" && !strings.EqualFold(vd, "local") {
			return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "volume_driver", fmt.Errorf("docker-nri: custom VolumeDriver %q is forbidden", vd))
		}
	}
	if err := sanitizeHostConfigSecurityKnobs(pol, hc); err != nil {
		return nil, nil, http.StatusBadRequest, err
	}
	for _, k := range [11]string{
		"VolumeDriver", "SecurityOpt", "CgroupParent", "UsernsMode",
		"DeviceCgroupRules", "OomKillDisable", "KernelMemory",
		"KernelMemoryTCP", "Cgroup", "MaskedPaths", "ReadonlyPaths",
	} {
		delete(hc, k)
	}
	hc["Privileged"] = false
	hc["CgroupnsMode"] = "private"
	hc["Runtime"] = "docker-nri-runc"
	if err := sanitizeCapAdd(pol, hc); err != nil {
		return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "cap_add", err)
	}
	if err := sanitizeSysctls(hc); err != nil {
		return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "sysctl", err)
	}
	if err := sanitizeTmpfsMap(pol, hc); err != nil {
		return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "tmpfs", err)
	}

	if rawNM, exists := hc["NetworkMode"]; exists && rawNM != nil {
		netMode, ok := rawNM.(string)
		if !ok {
			return nil, nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "invalid_payload", errors.New("docker-nri: invalid HostConfig.NetworkMode"))
		}
		if strings.EqualFold(strings.TrimSpace(netMode), "host") && pol.AllowHostNetwork != nil && !*pol.AllowHostNetwork {
			return nil, nil, http.StatusForbidden, newPolicyError(http.StatusForbidden, "host_network",
				errors.New("docker-nri: host network mode (--network=host) is forbidden by policy"))
		}
	}

	if err := rewritePIDMode(pol, payload, hc); err != nil {
		return nil, nil, extractPolicyStatus(err, http.StatusBadRequest), err
	}

	var allowedDevices []map[string]any
	if rawDevsVal, hasDevs := hc["Devices"]; hasDevs && rawDevsVal != nil {
		var devStatus int
		var devErr error
		allowedDevices, devStatus, devErr = sanitizeAllowedDevices(pol.AllowedDevices, rawDevsVal)
		if devErr != nil {
			return nil, nil, devStatus, devErr
		}
	}
	delete(hc, "Devices")

	var stagedKeys []string
	stageOne := func(rawSrc string, readOnly bool) (string, error) {
		key, hostPath, err := p.acquireStagedBind(pol, rawSrc, readOnly)
		if err != nil {
			return "", err
		}
		if !slices.Contains(stagedKeys, key) {
			stagedKeys = append(stagedKeys, key)
		}
		return hostPath, nil
	}

	// 2. Rewrite HostConfig.Binds.
	var rewrittenBinds []string
	if rawBindsVal, hasBinds := hc["Binds"]; hasBinds && rawBindsVal != nil {
		rawBinds, ok := rawBindsVal.([]any)
		if !ok {
			return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "forbidden_bind", errors.New("docker-nri: HostConfig.Binds must be an array"))
		}
		rewrittenBinds = make([]string, 0, len(rawBinds))
		for _, item := range rawBinds {
			specStr, ok := item.(string)
			if !ok {
				return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "forbidden_bind", errors.New("docker-nri: HostConfig.Binds entry must be string"))
			}
			rawSrc, rest, hasColon := strings.Cut(specStr, ":")
			if hasColon && strings.HasPrefix(rawSrc, "/") {
				_, rawOpts, _ := strings.Cut(rest, ":")
				if err := isNonRootForbiddenRWBind(pol, rawSrc, bindOptsHasRO(rawOpts)); err != nil {
					return nil, stagedKeys, extractPolicyStatus(err, http.StatusForbidden), err
				}
			}
			newSpec, _, bErr := rewriteBindSpec(specStr, stageOne)
			if bErr != nil {
				status := extractPolicyStatus(bErr, http.StatusBadRequest)
				return nil, stagedKeys, status, newPolicyError(status, extractPolicyReason(bErr, "forbidden_bind"), bErr)
			}
			rewrittenBinds = append(rewrittenBinds, newSpec)
		}
	}

	// 3. Rewrite HostConfig.Mounts.
	if rawMountsVal, hasMounts := hc["Mounts"]; hasMounts && rawMountsVal != nil {
		rawMounts, ok := rawMountsVal.([]any)
		if !ok {
			return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "forbidden_bind", errors.New("docker-nri: HostConfig.Mounts must be an array"))
		}
		for _, item := range rawMounts {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "forbidden_bind", errors.New("docker-nri: HostConfig.Mounts entry must be object"))
			}
			if err := normalizeMapKeys(m, canonicalMountKeys); err != nil {
				return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "invalid_payload", err)
			}
			mType, _ := m["Type"].(string)
			mType = strings.ToLower(strings.TrimSpace(mType))
			if mType == "" {
				mType = "bind"
			}
			src, _ := m["Source"].(string)
			target, _ := m["Target"].(string)
			switch mType {
			case "volume":
				if err := validateVolumeName(src); err != nil {
					return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "volume_driver", err)
				}
				if err := validateMountVolumeOptions(m); err != nil {
					return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "volume_driver", err)
				}
			case "tmpfs":
				if err := validateTmpfsDestination(pol, target); err != nil {
					return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "tmpfs", err)
				}
				if rawOpts, hasOpts := m["TmpfsOptions"]; hasOpts && rawOpts != nil {
					tOpts, ok := rawOpts.(map[string]any)
					if !ok {
						return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "tmpfs", errors.New("docker-nri: invalid Mounts.TmpfsOptions"))
					}
					if err := normalizeMapKeys(tOpts, nil); err != nil {
						return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "tmpfs", err)
					}
					if err := sanitizeTmpfsOptions(pol, tOpts); err != nil {
						return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "tmpfs", err)
					}
				}
			case "bind":
				if !strings.HasPrefix(src, "/") {
					return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "forbidden_bind",
						fmt.Errorf("docker-nri: bind mount source %q must be an absolute path", src))
				}
				ro, _ := m["ReadOnly"].(bool)
				if err := isNonRootForbiddenRWBind(pol, src, ro); err != nil {
					return nil, stagedKeys, extractPolicyStatus(err, http.StatusForbidden), err
				}
				stagedPath, sErr := stageOne(src, ro)
				if sErr != nil {
					status := extractPolicyStatus(sErr, http.StatusBadRequest)
					return nil, stagedKeys, status, newPolicyError(status, extractPolicyReason(sErr, "forbidden_bind"), sErr)
				}
				m["Source"] = stagedPath
				if bindOpts, ok := m["BindOptions"].(map[string]any); ok {
					if err := normalizeMapKeys(bindOpts, nil); err != nil {
						return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "forbidden_bind", err)
					}
					for bk := range bindOpts {
						if strings.EqualFold(strings.TrimSpace(bk), "propagation") {
							delete(bindOpts, bk)
						}
					}
				}
			default:
				return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "forbidden_bind",
					fmt.Errorf("docker-nri: unsupported mount type %q", mType))
			}
		}
	}

	// 4. Expand HostConfig.DeviceRequests (--gpus / CDI) and merge with validated AllowedDevices.
	combinedDevices := allowedDevices
	if rawReqsVal, hasReqs := hc["DeviceRequests"]; hasReqs && rawReqsVal != nil {
		rawReqs, ok := rawReqsVal.([]any)
		if !ok {
			return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "device", errors.New("docker-nri: HostConfig.DeviceRequests must be an array"))
		}
		if len(rawReqs) > 0 {
			for _, item := range rawReqs {
				if req, isMap := item.(map[string]any); isMap {
					if err := normalizeMapKeys(req, canonicalDeviceReqKeys); err != nil {
						return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "device", err)
					}
				}
			}
			gpuDevs, needGPU, gErr := resolveDeviceRequests(pol.GPUDevices, rawReqs)
			if gErr != nil {
				return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "device", gErr)
			}
			if needGPU {
				for _, d := range gpuDevs {
					hostDev := d.HostPath
					if hostDev == "" {
						hostDev = d.Path
					}
					combinedDevices = appendDeviceUnique(combinedDevices, map[string]any{
						"PathOnHost":        hostDev,
						"PathInContainer":   d.Path,
						"CgroupPermissions": "rwm",
					})
				}
				injectVoidNvidiaEnv(payload)
			}
		}
		delete(hc, "DeviceRequests")
	}
	if len(combinedDevices) > 0 {
		hc["Devices"] = combinedDevices
	}

	if err := mergePodExtraHosts(pol.PodExtraHosts, hc); err != nil {
		return nil, stagedKeys, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "invalid_payload", err)
	}

	if len(rewrittenBinds) > 0 {
		hc["Binds"] = rewrittenBinds
	} else {
		delete(hc, "Binds")
	}
	return payload, stagedKeys, http.StatusOK, nil
}

func sanitizeAllowedDevices(allowed []AllowedDevice, rawDevsVal any) ([]map[string]any, int, error) {
	var items []any
	switch v := rawDevsVal.(type) {
	case []any:
		items = v
	case []map[string]any:
		items = make([]any, len(v))
		for i := range v {
			items[i] = v[i]
		}
	default:
		return nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "device", errors.New("docker-nri: HostConfig.Devices must be an array"))
	}
	if len(items) == 0 {
		return nil, http.StatusOK, nil
	}

	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		devMap, ok := item.(map[string]any)
		if !ok || devMap == nil {
			return nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "device", errors.New("docker-nri: HostConfig.Devices entry must be object"))
		}
		if err := normalizeMapKeys(devMap, canonicalDeviceMappingKeys); err != nil {
			return nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "device", err)
		}
		rawHost, _ := devMap["PathOnHost"].(string)
		rawCtr, _ := devMap["PathInContainer"].(string)
		matched, found := matchAllowedDevice(allowed, rawHost, rawCtr)
		if !found {
			desc := strings.TrimSpace(rawHost)
			if desc == "" {
				desc = strings.TrimSpace(rawCtr)
			}
			return nil, http.StatusForbidden, newPolicyError(http.StatusForbidden, "device",
				fmt.Errorf("docker-nri: device %q is not permitted in Pod sandbox mode", desc))
		}
		hostPath := matched.HostPath
		if hostPath == "" {
			hostPath = matched.Path
		}
		perms, pErr := sanitizeDeviceCgroupPerms(devMap["CgroupPermissions"])
		if pErr != nil {
			return nil, http.StatusBadRequest, newPolicyError(http.StatusBadRequest, "device", pErr)
		}
		out = appendDeviceUnique(out, map[string]any{
			"PathOnHost":        hostPath,
			"PathInContainer":   matched.Path,
			"CgroupPermissions": perms,
		})
	}
	return out, http.StatusOK, nil
}

func sanitizeDeviceCgroupPerms(raw any) (string, error) {
	if raw == nil {
		return "rwm", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", errors.New("docker-nri: HostConfig.Devices CgroupPermissions must be a string")
	}
	trimmed := strings.ToLower(strings.TrimSpace(s))
	if trimmed == "" {
		return "rwm", nil
	}
	var hasR, hasW, hasM bool
	for i := 0; i < len(trimmed); i++ {
		switch trimmed[i] {
		case 'r':
			hasR = true
		case 'w':
			hasW = true
		case 'm':
			hasM = true
		default:
			return "", fmt.Errorf("docker-nri: invalid HostConfig.Devices CgroupPermissions %q", s)
		}
	}
	var b strings.Builder
	if hasR {
		b.WriteByte('r')
	}
	if hasW {
		b.WriteByte('w')
	}
	if hasM {
		b.WriteByte('m')
	}
	return b.String(), nil
}

func matchAllowedDevice(allowed []AllowedDevice, rawHost, rawCtr string) (AllowedDevice, bool) {
	hostReq := strings.TrimSpace(rawHost)
	if hostReq != "" {
		hostReq = path.Clean(hostReq)
	}
	ctrReq := strings.TrimSpace(rawCtr)
	if ctrReq != "" {
		ctrReq = path.Clean(ctrReq)
	}
	if hostReq == "" && ctrReq == "" {
		return AllowedDevice{}, false
	}
	for _, d := range allowed {
		dPath := path.Clean(d.Path)
		if dPath == "" || dPath == "." {
			continue
		}
		if hostReq != "" {
			if hostReq == dPath {
				return d, true
			}
			continue
		}
		if ctrReq == dPath {
			return d, true
		}
	}
	return AllowedDevice{}, false
}

func appendDeviceUnique(list []map[string]any, entry map[string]any) []map[string]any {
	ctrPath, _ := entry["PathInContainer"].(string)
	hostPath, _ := entry["PathOnHost"].(string)
	for _, existing := range list {
		if existing["PathInContainer"] == ctrPath && existing["PathOnHost"] == hostPath {
			return list
		}
	}
	return append(list, entry)
}

func mergePodExtraHosts(podExtraHosts []string, hc map[string]any) error {
	var existing []string
	seenHosts := map[string]struct{}{}

	if rawEH, exists := hc["ExtraHosts"]; exists && rawEH != nil {
		switch v := rawEH.(type) {
		case []any:
			existing = make([]string, 0, len(v)+len(podExtraHosts))
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return errors.New("docker-nri: HostConfig.ExtraHosts entry must be string")
				}
				existing = append(existing, s)
				if host, _, hasColon := strings.Cut(strings.TrimSpace(s), ":"); hasColon && host != "" {
					seenHosts[strings.ToLower(host)] = struct{}{}
				}
			}
		case []string:
			existing = make([]string, 0, len(v)+len(podExtraHosts))
			for _, s := range v {
				existing = append(existing, s)
				if host, _, hasColon := strings.Cut(strings.TrimSpace(s), ":"); hasColon && host != "" {
					seenHosts[strings.ToLower(host)] = struct{}{}
				}
			}
		default:
			return errors.New("docker-nri: HostConfig.ExtraHosts must be an array")
		}
	}

	if len(podExtraHosts) == 0 {
		return nil
	}

	merged := existing
	for _, raw := range podExtraHosts {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		host, _, hasColon := strings.Cut(trimmed, ":")
		if !hasColon || host == "" {
			continue
		}
		lh := strings.ToLower(host)
		if _, dup := seenHosts[lh]; dup {
			continue
		}
		seenHosts[lh] = struct{}{}
		merged = append(merged, trimmed)
	}
	if len(merged) > 0 {
		hc["ExtraHosts"] = merged
	}
	return nil
}

func sanitizeSysctls(hc map[string]any) error {
	raw, exists := hc["Sysctls"]
	if !exists || raw == nil {
		return nil
	}
	sysctls, ok := raw.(map[string]any)
	if !ok {
		return errors.New("docker-nri: invalid HostConfig.Sysctls")
	}
	if len(sysctls) == 0 {
		return nil
	}
	netMode, _ := hc["NetworkMode"].(string)
	nm := strings.ToLower(strings.TrimSpace(netMode))
	if nm == "host" || strings.HasPrefix(nm, "container:") {
		return errors.New("docker-nri: sysctls are forbidden when sharing Pod or sibling network namespace")
	}
	for k := range sysctls {
		if !isAllASCII(k) {
			return fmt.Errorf("docker-nri: non-ASCII sysctl key %q is forbidden", k)
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if !strings.HasPrefix(lk, "net.ipv4.") && !strings.HasPrefix(lk, "net.ipv6.") {
			return fmt.Errorf("docker-nri: sysctl %q is forbidden in Pod sandbox mode (only net.ipv4.*/net.ipv6.* allowed)", k)
		}
	}
	return nil
}

func validateTmpfsDestination(pol Policy, dst string) error {
	trimmed := strings.TrimSpace(dst)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") {
		return fmt.Errorf("docker-nri: tmpfs destination %q must be an absolute path", dst)
	}
	cleaned := path.Clean(trimmed)
	for _, pfx := range []string{"/proc", "/sys", "/dev"} {
		if cleaned == pfx || strings.HasPrefix(cleaned, pfx+"/") {
			return fmt.Errorf("docker-nri: tmpfs destination %q is forbidden", dst)
		}
	}
	for _, p := range []string{pol.MountPath, pol.DataMountPath} {
		if p != "" {
			cp := path.Clean(p)
			if cleaned == cp || strings.HasPrefix(cleaned, cp+"/") {
				return fmt.Errorf("docker-nri: tmpfs destination %q is forbidden", dst)
			}
		}
	}
	return nil
}

func sanitizeTmpfsOptions(pol Policy, opts map[string]any) error {
	for k, v := range opts {
		trimmedKey := strings.TrimSpace(k)
		switch {
		case strings.EqualFold(trimmedKey, "sizebytes") && v != nil:
			sz, ok := toInt64(v)
			if !ok || sz < 0 {
				return errors.New("docker-nri: invalid TmpfsOptions.SizeBytes")
			}
			if pol.MemoryLimitBytes > 0 && sz > pol.MemoryLimitBytes {
				opts[k] = pol.MemoryLimitBytes
			}
		case strings.EqualFold(trimmedKey, "options") && v != nil:
			sanitized, err := sanitizeTmpfsOptionsField(pol, v)
			if err != nil {
				return err
			}
			opts[k] = sanitized
		}
	}
	return nil
}

func sanitizeTmpfsOptionsField(pol Policy, raw any) (any, error) {
	switch v := raw.(type) {
	case []string:
		cleaned := sanitizeTmpfsMountOpts(pol, strings.Join(v, ","))
		return strings.Split(cleaned, ","), nil
	case [][]string:
		return sanitizeNestedTmpfsOptions(pol, v)
	case []any:
		if len(v) == 0 {
			cleaned := sanitizeTmpfsMountOpts(pol, "")
			return strings.Split(cleaned, ","), nil
		}
		switch v[0].(type) {
		case string:
			parts := make([]string, 0, len(v))
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return nil, errors.New("docker-nri: invalid TmpfsOptions.Options entry")
				}
				parts = append(parts, s)
			}
			cleaned := sanitizeTmpfsMountOpts(pol, strings.Join(parts, ","))
			return strings.Split(cleaned, ","), nil
		case []any, []string:
			nested := make([][]string, 0, len(v))
			for _, item := range v {
				switch pair := item.(type) {
				case []string:
					nested = append(nested, pair)
				case []any:
					strs := make([]string, 0, len(pair))
					for _, sub := range pair {
						s, ok := sub.(string)
						if !ok {
							return nil, errors.New("docker-nri: invalid TmpfsOptions.Options nested entry")
						}
						strs = append(strs, s)
					}
					nested = append(nested, strs)
				default:
					return nil, errors.New("docker-nri: invalid TmpfsOptions.Options entry")
				}
			}
			return sanitizeNestedTmpfsOptions(pol, nested)
		default:
			return nil, errors.New("docker-nri: invalid TmpfsOptions.Options entry")
		}
	default:
		return nil, errors.New("docker-nri: TmpfsOptions.Options must be an array")
	}
}

func sanitizeNestedTmpfsOptions(pol Policy, nested [][]string) ([][]string, error) {
	parts := make([]string, 0, len(nested))
	for _, pair := range nested {
		switch len(pair) {
		case 0:
			continue
		case 1:
			parts = append(parts, pair[0])
		case 2:
			parts = append(parts, pair[0]+"="+pair[1])
		default:
			return nil, errors.New("docker-nri: invalid TmpfsOptions.Options tuple")
		}
	}
	cleaned := sanitizeTmpfsMountOpts(pol, strings.Join(parts, ","))
	toks := strings.Split(cleaned, ",")
	out := make([][]string, 0, len(toks))
	for _, tok := range toks {
		if k, val, ok := strings.Cut(tok, "="); ok {
			out = append(out, []string{k, val})
		} else {
			out = append(out, []string{tok})
		}
	}
	return out, nil
}

func sanitizeTmpfsMap(pol Policy, hc map[string]any) error {
	raw, exists := hc["Tmpfs"]
	if !exists || raw == nil {
		return nil
	}
	tmpfsMap, ok := raw.(map[string]any)
	if !ok {
		return errors.New("docker-nri: invalid HostConfig.Tmpfs")
	}
	for dst, optVal := range tmpfsMap {
		if !isAllASCII(dst) {
			return fmt.Errorf("docker-nri: non-ASCII tmpfs destination %q is forbidden", dst)
		}
		if err := validateTmpfsDestination(pol, dst); err != nil {
			return err
		}
		optStr, _ := optVal.(string)
		tmpfsMap[dst] = sanitizeTmpfsMountOpts(pol, optStr)
	}
	return nil
}

func sanitizeTmpfsMountOpts(pol Policy, rawOpts string) string {
	var out []string
	hasNosuid, hasNodev := false, false
	for tok := range strings.SplitSeq(rawOpts, ",") {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		lt := strings.ToLower(t)
		switch lt {
		case "suid", "dev":
			continue
		case "nosuid":
			hasNosuid = true
		case "nodev":
			hasNodev = true
		}
		if after, ok := strings.CutPrefix(lt, "size="); ok && pol.MemoryLimitBytes > 0 {
			if sz, okSz := parseTmpfsSizeBytes(after); !okSz || sz > pol.MemoryLimitBytes {
				t = "size=" + strconv.FormatInt(pol.MemoryLimitBytes, 10)
			}
		}
		out = append(out, t)
	}
	if !hasNosuid {
		out = append(out, "nosuid")
	}
	if !hasNodev {
		out = append(out, "nodev")
	}
	return strings.Join(out, ",")
}

func parseTmpfsSizeBytes(lowerVal string) (int64, bool) {
	s := strings.TrimSpace(lowerVal)
	if s == "" || strings.HasSuffix(s, "%") {
		return 0, false
	}
	mult := int64(1)
	numPart := s
	for _, item := range []struct {
		suf  string
		mult int64
	}{
		{"ti", 1 << 40},
		{"gi", 1 << 30},
		{"mi", 1 << 20},
		{"ki", 1 << 10},
		{"t", 1 << 40},
		{"g", 1 << 30},
		{"m", 1 << 20},
		{"k", 1 << 10},
	} {
		if strings.HasSuffix(s, item.suf) {
			mult = item.mult
			numPart = strings.TrimSpace(strings.TrimSuffix(s, item.suf))
			break
		}
	}
	v, err := strconv.ParseInt(numPart, 10, 64)
	if err != nil || v <= 0 || v > (1<<62)/mult {
		return 0, false
	}
	return v * mult, true
}

func rewritePIDMode(pol Policy, payload, hc map[string]any) error {
	rawMode, _ := hc["PidMode"].(string)
	mode := strings.TrimSpace(rawMode)
	switch {
	case mode == "" || strings.EqualFold(mode, "private") || strings.EqualFold(mode, "isolated") || strings.EqualFold(mode, "nested"):
		// Default mode leaves PidMode empty so dockerd requests a fresh CLONE_NEWPID
		// namespace; docker-nri-runc nests it beneath workload_pid_ns (unless Pod
		// annotation pid-mode=isolated is set) for one-way visibility with native PID 1.
		delete(hc, "PidMode")
		return nil
	case strings.EqualFold(mode, "host"):
		if pol.EffectiveClientUID() != 0 {
			return newPolicyError(http.StatusForbidden, "nonroot_host_pid",
				errors.New("docker-nri: host PID namespace (--pid=host) is forbidden for non-root workloads"))
		}
		if pol.AllowHostPID != nil && !*pol.AllowHostPID {
			return newPolicyError(http.StatusForbidden, "host_pid",
				errors.New("docker-nri: host PID namespace (--pid=host) is forbidden by policy"))
		}
		// Explicit --pid=host joins the Pod's workload PIDNS (never the node root PIDNS).
		hc["PidMode"] = "host"
		injectDefaultEnvIfUnset(payload, "TINI_SUBREAPER", "true")
		return nil
	case strings.HasPrefix(mode, "container:"):
		target := strings.TrimSpace(strings.TrimPrefix(mode, "container:"))
		if target == "" {
			return newPolicyError(http.StatusBadRequest, "invalid_payload", errors.New("docker-nri: empty container reference in PidMode"))
		}
		hc["PidMode"] = "container:" + target
		return nil
	default:
		return newPolicyError(http.StatusBadRequest, "invalid_payload", fmt.Errorf("docker-nri: unsupported PidMode %q", rawMode))
	}
}

func injectDefaultEnvIfUnset(payload map[string]any, key, val string) {
	prefix := key + "="
	var envList []any
	if existing, ok := payload["Env"].([]any); ok {
		envList = existing
	} else if existingStr, ok := payload["Env"].([]string); ok {
		for _, s := range existingStr {
			envList = append(envList, s)
		}
	}
	for _, item := range envList {
		if s, ok := item.(string); ok && strings.HasPrefix(s, prefix) {
			return
		}
	}
	envList = append(envList, prefix+val)
	payload["Env"] = envList
}

func sanitizeCapAdd(pol Policy, hc map[string]any) error {
	rawVal, ok := hc["CapAdd"]
	if !ok || rawVal == nil {
		delete(hc, "CapAdd")
		return nil
	}
	var rawCaps []string
	switch v := rawVal.(type) {
	case []any:
		rawCaps = make([]string, 0, len(v))
		for _, item := range v {
			if c, ok := item.(string); ok {
				rawCaps = append(rawCaps, c)
			}
		}
	case []string:
		rawCaps = v
	default:
		return errors.New("docker-nri: HostConfig.CapAdd must be an array")
	}
	if len(rawCaps) == 0 {
		delete(hc, "CapAdd")
		return nil
	}
	var kept []string
	for _, c := range rawCaps {
		norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
		if isCapAllowedByPolicy(pol, norm) && !slices.Contains(kept, norm) {
			kept = append(kept, norm)
		}
	}
	delete(hc, "CapAdd")
	if len(kept) > 0 {
		hc["CapAdd"] = kept
	}
	return nil
}

func isCapAllowedByPolicy(pol Policy, normCap string) bool {
	if normCap == "" {
		return false
	}
	if slices.Contains(BaselineAllowedCapNames, normCap) {
		return true
	}
	for _, extra := range pol.ExtraAllowedCapabilities {
		extraNorm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(extra)), "CAP_")
		if extraNorm != "" && extraNorm == normCap {
			return true
		}
	}
	return false
}

var allowedLogConfigKeys = map[string]bool{
	"max-size":        true,
	"max-file":        true,
	"compress":        true,
	"labels":          true,
	"labels-regex":    true,
	"env":             true,
	"env-regex":       true,
	"tag":             true,
	"mode":            true,
	"max-buffer-size": true,
}

var dockerUlimitToOCI = map[string]string{
	"cpu":        "RLIMIT_CPU",
	"fsize":      "RLIMIT_FSIZE",
	"data":       "RLIMIT_DATA",
	"stack":      "RLIMIT_STACK",
	"core":       "RLIMIT_CORE",
	"rss":        "RLIMIT_RSS",
	"nproc":      "RLIMIT_NPROC",
	"nofile":     "RLIMIT_NOFILE",
	"memlock":    "RLIMIT_MEMLOCK",
	"as":         "RLIMIT_AS",
	"locks":      "RLIMIT_LOCKS",
	"sigpending": "RLIMIT_SIGPENDING",
	"msgqueue":   "RLIMIT_MSGQUEUE",
	"nice":       "RLIMIT_NICE",
	"rtprio":     "RLIMIT_RTPRIO",
	"rttime":     "RLIMIT_RTTIME",
}

func sanitizeHostConfigSecurityKnobs(pol Policy, hc map[string]any) error {
	// N-4a: Reject custom DeviceCgroupRules.
	if rawRules, exists := hc["DeviceCgroupRules"]; exists && rawRules != nil {
		if list, ok := rawRules.([]any); !ok || len(list) > 0 {
			return newPolicyError(http.StatusBadRequest, "device", errors.New("docker-nri: custom DeviceCgroupRules are forbidden"))
		}
	}

	// N-2: Restrict LogConfig to local/json-file/none so dockerd never dials host Unix sockets.
	if rawLog, exists := hc["LogConfig"]; exists && rawLog != nil {
		logCfg, ok := rawLog.(map[string]any)
		if !ok {
			return newPolicyError(http.StatusBadRequest, "log_driver", errors.New("docker-nri: invalid HostConfig.LogConfig"))
		}
		if err := normalizeMapKeys(logCfg, canonicalLogConfigKeys); err != nil {
			return newPolicyError(http.StatusBadRequest, "log_driver", err)
		}
		if rawType, tExists := logCfg["Type"]; tExists && rawType != nil {
			logType, _ := rawType.(string)
			lt := strings.ToLower(strings.TrimSpace(logType))
			switch lt {
			case "", "json-file", "local", "none":
			default:
				return newPolicyError(http.StatusBadRequest, "log_driver", fmt.Errorf("docker-nri: log driver %q is forbidden in Pod sandbox mode (allowed: json-file, local, none)", logType))
			}
		}
		if rawCfgMap, cExists := logCfg["Config"]; cExists && rawCfgMap != nil {
			cfgMap, ok := rawCfgMap.(map[string]any)
			if !ok {
				return newPolicyError(http.StatusBadRequest, "log_driver", errors.New("docker-nri: invalid HostConfig.LogConfig.Config"))
			}
			if err := normalizeMapKeys(cfgMap, nil); err != nil {
				return newPolicyError(http.StatusBadRequest, "log_driver", err)
			}
			for k, v := range cfgMap {
				lk := strings.ToLower(strings.TrimSpace(k))
				if !allowedLogConfigKeys[lk] {
					return newPolicyError(http.StatusBadRequest, "log_driver", fmt.Errorf("docker-nri: log-opt %q is forbidden in Pod sandbox mode", k))
				}
				if lk == "max-size" {
					if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
						const maxLogFileBytes = 100 << 20 // 100 MiB
						sz, pErr := parseDockerByteQuantity(s)
						if pErr != nil || sz > maxLogFileBytes {
							return newPolicyError(http.StatusBadRequest, "log_driver", fmt.Errorf("docker-nri: log-opt max-size %q exceeds 100Mi limit", s))
						}
					}
				}
			}
		}
	}

	// N-3: Clamp OomScoreAdj >= MinInnerOomScoreAdj(pol.WorkloadPID) so inner containers
	// never outrank the outer workload init or Guaranteed Pods on the node.
	minOom := pol.BoundaryMinOomScoreAdj("/proc")
	if rawOom, exists := hc["OomScoreAdj"]; exists && rawOom != nil {
		if oomVal, ok := toInt64(rawOom); ok {
			clamped := min(max(int(oomVal), minOom), 1000)
			hc["OomScoreAdj"] = clamped
		} else {
			hc["OomScoreAdj"] = minOom
		}
	} else {
		hc["OomScoreAdj"] = minOom
	}

	// N-4b: Clamp ShmSize <= Pod MemoryLimitBytes.
	if rawShm, exists := hc["ShmSize"]; exists && rawShm != nil {
		shmVal, ok := toInt64(rawShm)
		if !ok || shmVal < 0 {
			return newPolicyError(http.StatusBadRequest, "invalid_payload", errors.New("docker-nri: invalid HostConfig.ShmSize"))
		}
		if pol.MemoryLimitBytes > 0 && shmVal > pol.MemoryLimitBytes {
			hc["ShmSize"] = pol.MemoryLimitBytes
		}
	}

	// N-4c: Clamp Ulimits against outer workload hard rlimits.
	if rawUlimits, exists := hc["Ulimits"]; exists && rawUlimits != nil {
		uList, ok := rawUlimits.([]any)
		if !ok {
			return newPolicyError(http.StatusBadRequest, "ulimit", errors.New("docker-nri: invalid HostConfig.Ulimits"))
		}
		if len(uList) == 0 {
			delete(hc, "Ulimits")
			return nil
		}
		outerLimits := pol.BoundaryRlimits("/proc")
		sanitized := make([]map[string]any, 0, len(uList))
		for _, item := range uList {
			uMap, ok := item.(map[string]any)
			if !ok {
				return newPolicyError(http.StatusBadRequest, "ulimit", errors.New("docker-nri: Ulimits entry must be object"))
			}
			if err := normalizeMapKeys(uMap, canonicalUlimitKeys); err != nil {
				return newPolicyError(http.StatusBadRequest, "ulimit", err)
			}
			nameStr, _ := uMap["Name"].(string)
			normName := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(nameStr), "rlimit_"))
			ociKey, known := dockerUlimitToOCI[normName]
			if !known {
				return newPolicyError(http.StatusBadRequest, "ulimit", fmt.Errorf("docker-nri: unsupported ulimit %q", nameStr))
			}
			softVal, sOK := toInt64(uMap["Soft"])
			hardVal, hOK := toInt64(uMap["Hard"])
			if !sOK || !hOK {
				return newPolicyError(http.StatusBadRequest, "ulimit", fmt.Errorf("docker-nri: ulimit %q requires integer Soft and Hard", nameStr))
			}
			ceil, hasCeil := outerLimits[ociKey]
			if ociKey == "RLIMIT_NPROC" {
				pidsCeil := uint64(DefaultInnerPidsLimit)
				if pol.DefaultInnerPidsLimit > 0 {
					pidsCeil = uint64(pol.DefaultInnerPidsLimit)
				}
				if !hasCeil || ceil > pidsCeil {
					ceil = pidsCeil
					hasCeil = true
				}
			} else if ociKey == "RLIMIT_NOFILE" && pol.DefaultMaxNofile > 0 {
				if !hasCeil || ceil == RlimitUnlimited || ceil > pol.DefaultMaxNofile {
					ceil = pol.DefaultMaxNofile
					hasCeil = true
				}
			}
			clampedHard := clampRlimitValue(hardVal, ceil, hasCeil)
			clampedSoft := clampRlimitValue(softVal, ceil, hasCeil)
			if clampedHard >= 0 && (clampedSoft < 0 || clampedSoft > clampedHard) {
				clampedSoft = clampedHard
			}
			sanitized = append(sanitized, map[string]any{
				"Name": normName,
				"Soft": clampedSoft,
				"Hard": clampedHard,
			})
		}
		if len(sanitized) > 0 {
			hc["Ulimits"] = sanitized
		} else {
			delete(hc, "Ulimits")
		}
	}
	return nil
}

func clampRlimitValue(requested int64, ceil uint64, hasCeil bool) int64 {
	if !hasCeil || ceil == RlimitUnlimited {
		return requested
	}
	maxInt := int64(min(ceil, uint64(1<<62)))
	if requested < 0 || requested > maxInt {
		return maxInt
	}
	return requested
}

// normalizeMapKeys rejects non-ASCII keys (preventing Unicode case-folding
// bypasses such as 'ſ' U+017F -> 's' in encoding/json) and duplicate
// case-folded keys, and renames known keys to canonical PascalCase in place.
func normalizeMapKeys(m map[string]any, canonical map[string]string) error {
	if len(m) == 0 {
		return nil
	}
	var renames [][2]string
	var stackSeen [32]string
	var heapSeen map[string]struct{}
	seenCount := 0
	for k := range m {
		trimmed := strings.TrimSpace(k)
		if !isAllASCII(trimmed) {
			return fmt.Errorf("docker-nri: non-ASCII JSON key %q is forbidden", k)
		}
		if seenCount < len(stackSeen) {
			for i := range seenCount {
				if strings.EqualFold(stackSeen[i], trimmed) {
					return fmt.Errorf("docker-nri: duplicate case-variant JSON key %q", k)
				}
			}
			stackSeen[seenCount] = trimmed
			seenCount++
		} else {
			if heapSeen == nil {
				heapSeen = make(map[string]struct{}, len(m))
				for i := range seenCount {
					heapSeen[lowerASCII(stackSeen[i])] = struct{}{}
				}
			}
			lk := lowerASCII(trimmed)
			if _, dup := heapSeen[lk]; dup {
				return fmt.Errorf("docker-nri: duplicate case-variant JSON key %q", k)
			}
			heapSeen[lk] = struct{}{}
		}
		if len(trimmed) <= 64 {
			var buf [64]byte
			for i := 0; i < len(trimmed); i++ {
				c := trimmed[i]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				buf[i] = c
			}
			if canonK, ok := canonical[string(buf[:len(trimmed)])]; ok && k != canonK {
				renames = append(renames, [2]string{k, canonK})
			}
		} else {
			if canonK, ok := canonical[lowerASCII(trimmed)]; ok && k != canonK {
				renames = append(renames, [2]string{k, canonK})
			}
		}
	}
	for _, pair := range renames {
		v := m[pair[0]]
		delete(m, pair[0])
		m[pair[1]] = v
	}
	return nil
}

func lowerASCII(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

func isAllASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		parsed, err := n.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

func rewriteBindSpec(specStr string, stageOne func(string, bool) (string, error)) (string, string, error) {
	src, rest, hasColon := strings.Cut(specStr, ":")
	if !hasColon {
		// Anonymous target path (e.g. "/data").
		return specStr, specStr, nil
	}
	dst, opts, hasOpts := strings.Cut(rest, ":")
	if !strings.HasPrefix(dst, "/") {
		return "", "", fmt.Errorf("docker-nri: bind destination %q must be an absolute path", dst)
	}
	if !strings.HasPrefix(src, "/") {
		if err := validateVolumeName(src); err != nil {
			return "", "", err
		}
		return specStr, dst, nil
	}
	stagedSrc, err := stageOne(src, hasOpts && bindOptsHasRO(opts))
	if err != nil {
		return "", "", err
	}
	if !hasOpts {
		return stagedSrc + ":" + dst, dst, nil
	}
	cleanOpts := sanitizeBindOpts(opts)
	if cleanOpts == "" {
		return stagedSrc + ":" + dst, dst, nil
	}
	return stagedSrc + ":" + dst + ":" + cleanOpts, dst, nil
}

func validateVolumeName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	if name == "." || name == ".." || strings.Contains(name, "/") || strings.Contains(name, `\`) {
		return fmt.Errorf("docker-nri: invalid volume name %q", name)
	}
	return nil
}

var (
	canonicalVolumeOptionsKeys = map[string]string{
		"driverconfig": "DriverConfig",
	}
	canonicalDriverConfigKeys = map[string]string{
		"name":    "Name",
		"options": "Options",
	}
)

func validateMountVolumeOptions(m map[string]any) error {
	volOpts, ok := m["VolumeOptions"].(map[string]any)
	if !ok || volOpts == nil {
		return nil
	}
	if err := normalizeMapKeys(volOpts, canonicalVolumeOptionsKeys); err != nil {
		return err
	}
	rawDrvCfg, exists := volOpts["DriverConfig"]
	if !exists || rawDrvCfg == nil {
		return nil
	}
	drvCfg, ok := rawDrvCfg.(map[string]any)
	if !ok {
		return errors.New("docker-nri: invalid VolumeOptions.DriverConfig")
	}
	if err := normalizeMapKeys(drvCfg, canonicalDriverConfigKeys); err != nil {
		return err
	}
	if rawName, hasName := drvCfg["Name"]; hasName && rawName != nil {
		s, isStr := rawName.(string)
		if !isStr {
			return errors.New("docker-nri: invalid VolumeOptions.DriverConfig.Name")
		}
		name := strings.TrimSpace(s)
		if name != "" && !strings.EqualFold(name, "local") {
			return fmt.Errorf("docker-nri: custom volume driver %q is forbidden", name)
		}
	}
	if rawOpts, hasOpts := drvCfg["Options"]; hasOpts && rawOpts != nil {
		optsMap, ok := rawOpts.(map[string]any)
		if !ok || len(optsMap) > 0 {
			return errors.New("docker-nri: volume DriverConfig options are forbidden")
		}
	}
	return nil
}

func sanitizeBindOpts(opts string) string {
	var kept []string
	for tok := range strings.SplitSeq(opts, ",") {
		tok = strings.TrimSpace(tok)
		switch tok {
		case "ro", "rw", "z", "Z", "nocopy", "delegated", "cached", "consistent", "rprivate", "private":
			kept = append(kept, tok)
		case "shared", "rshared", "slave", "rslave":
			// Strip host propagation modes.
		}
	}
	return strings.Join(kept, ",")
}

func resolveDeviceRequests(podGPUs []GPUDevice, rawReqs []any) ([]GPUDevice, bool, error) {
	var merged []GPUDevice
	seenPaths := map[string]struct{}{}
	needGPU := false
	for _, item := range rawReqs {
		req, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if !isGPUDeviceRequest(req) {
			continue
		}
		needGPU = true
		count := 0
		if c, ok := toInt64(req["Count"]); ok {
			count = int(c)
		}
		var devIDs []string
		switch rawIDs := req["DeviceIDs"].(type) {
		case []any:
			for _, idItem := range rawIDs {
				if s, ok := idItem.(string); ok && strings.TrimSpace(s) != "" {
					devIDs = append(devIDs, s)
				}
			}
		case []string:
			for _, s := range rawIDs {
				if strings.TrimSpace(s) != "" {
					devIDs = append(devIDs, s)
				}
			}
		}
		selected, err := SelectGPUDevices(podGPUs, count, devIDs)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false, errors.New("docker-nri: no NVIDIA GPUs are allocated to this Pod")
			}
			return nil, false, fmt.Errorf("docker-nri: requested GPU count/device exceeds Pod allocation (%d primary GPUs available)", countPrimaryGPUs(podGPUs))
		}
		for _, d := range selected {
			if _, dup := seenPaths[d.Path]; !dup {
				seenPaths[d.Path] = struct{}{}
				merged = append(merged, d)
			}
		}
	}
	return merged, needGPU, nil
}

func countPrimaryGPUs(devs []GPUDevice) int {
	n := 0
	for _, d := range devs {
		if d.IsPrimaryCard {
			n++
		}
	}
	return n
}

func isGPUDeviceRequest(req map[string]any) bool {
	if drv, _ := req["Driver"].(string); strings.EqualFold(strings.TrimSpace(drv), "nvidia") ||
		strings.EqualFold(strings.TrimSpace(drv), "cdi") {
		return true
	}
	switch rawIDs := req["DeviceIDs"].(type) {
	case []any:
		for _, item := range rawIDs {
			if s, ok := item.(string); ok && isGPUDenotingDeviceID(s) {
				return true
			}
		}
	case []string:
		for _, s := range rawIDs {
			if isGPUDenotingDeviceID(s) {
				return true
			}
		}
	}
	switch capsOuter := req["Capabilities"].(type) {
	case []any:
		for _, group := range capsOuter {
			switch groupSlice := group.(type) {
			case []any:
				for _, capItem := range groupSlice {
					s, _ := capItem.(string)
					if isGPUCapabilityToken(s) {
						return true
					}
				}
			case []string:
				for _, s := range groupSlice {
					if isGPUCapabilityToken(s) {
						return true
					}
				}
			}
		}
	case [][]string:
		for _, groupSlice := range capsOuter {
			for _, s := range groupSlice {
				if isGPUCapabilityToken(s) {
					return true
				}
			}
		}
	}
	return false
}

func isGPUDenotingDeviceID(raw string) bool {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	return strings.HasPrefix(upper, "NVIDIA.COM/GPU=") ||
		strings.Contains(upper, "GPU-") ||
		strings.Contains(upper, "MIG-")
}

func isGPUCapabilityToken(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "gpu", "nvidia", "compute", "utility":
		return true
	default:
		return false
	}
}

func injectVoidNvidiaEnv(payload map[string]any) {
	var envList []any
	if existing, ok := payload["Env"].([]any); ok {
		envList = existing
	} else if existingStr, ok := payload["Env"].([]string); ok {
		for _, s := range existingStr {
			envList = append(envList, s)
		}
	}
	filtered := make([]any, 0, len(envList)+1)
	for _, item := range envList {
		s, ok := item.(string)
		if ok && strings.HasPrefix(s, "NVIDIA_VISIBLE_DEVICES=") {
			continue
		}
		filtered = append(filtered, item)
	}
	filtered = append(filtered, "NVIDIA_VISIBLE_DEVICES=void")
	payload["Env"] = filtered
}

// buildBindStageRequest builds the staging request for rawSrc from pol, forbidding
// every docker-nri managed container path plus operator-configured prefixes and
// enforcing EffectiveClientUID/EffectiveClientGID for DAC and directory creation.
func buildBindStageRequest(pol Policy, rawSrc, stageName string, readOnly bool) BindStageRequest {
	forbidden := pol.ForbiddenBindPrefixes
	if pol.MountPath != "" && !slices.Contains(forbidden, pol.MountPath) {
		forbidden = append(slices.Clip(forbidden), pol.MountPath)
	}
	hostForbidden := []string{DefaultHostOptDir, DefaultDataRoot}
	if pol.PrivateDir != "" {
		hostForbidden = append(hostForbidden, filepath.Dir(filepath.Dir(pol.PrivateDir)))
	}
	effUID := pol.EffectiveClientUID()
	effGID := pol.EffectiveClientGID()
	var groups []uint32
	if effUID == pol.ContainerUID {
		groups = pol.ContainerGroups
	}
	return BindStageRequest{
		WorkloadPID:        pol.WorkloadPID,
		WorkloadStartTicks: pol.WorkloadStartTicks,
		BindsDir:           pol.BindsDir,
		RawSrc:             rawSrc,
		StageName:          stageName,
		Forbidden:          forbidden,
		HostForbidden:      hostForbidden,
		UID:                effUID,
		GID:                effGID,
		Groups:             groups,
		ReadOnly:           readOnly,
	}
}

// acquireStagedBind stages rawSrc (or reuses an already staged mount for the
// same canonical path) and takes a pending reference on it.
func (p *PodProxy) acquireStagedBind(pol Policy, rawSrc string, readOnly bool) (string, string, error) {
	needRWCheck := pol.EffectiveClientUID() != 0 && !readOnly
	p.mu.Lock()
	if ce, ok := p.stagedByRaw[rawSrc]; ok &&
		(!needRWCheck || ce.verifiedRW) &&
		pol.MountPath == p.policy.MountPath &&
		len(pol.ForbiddenBindPrefixes) == len(p.policy.ForbiddenBindPrefixes) {
		if p.pendingCounts == nil {
			p.pendingCounts = map[string]int{}
		}
		p.pendingCounts[ce.key]++
		p.mu.Unlock()
		return ce.key, ce.stagePath, nil
	}
	p.mu.Unlock()

	cleaned, err := ValidateBindSourcePath(rawSrc, pol.ForbiddenBindPrefixes)
	if err != nil {
		return "", "", fmt.Errorf("docker-nri: %w", err)
	}
	if pol.MountPath != "" {
		if cm := path.Clean(pol.MountPath); cm != "/" && pathHasPrefix(cleaned, cm) {
			return "", "", fmt.Errorf("docker-nri: bind-mounting %q is forbidden", rawSrc)
		}
	}
	key := CanonicalBindKey(cleaned)
	p.mu.Lock()
	if stagePath, ok := p.stagedPaths[key]; ok && (!needRWCheck || p.stagedRW[key]) {
		// Cached fast path: the canonical path is already staged (and RW-verified when required).
		if p.stagedByRaw == nil {
			p.stagedByRaw = map[string]cachedStagedBind{}
		}
		p.stagedByRaw[rawSrc] = cachedStagedBind{key: key, stagePath: stagePath, verifiedRW: p.stagedRW[key]}
		if p.pendingCounts == nil {
			p.pendingCounts = map[string]int{}
		}
		p.pendingCounts[key]++
		p.mu.Unlock()
		return key, stagePath, nil
	}
	stageFn := p.StageBindFn
	p.mu.Unlock()

	rawKey, stagePath, _, err := stageFn(buildBindStageRequest(pol, cleaned, "", readOnly))
	if err != nil {
		var ppe *proxyPolicyError
		if errors.As(err, &ppe) {
			return "", "", err
		}
		return "", "", fmt.Errorf("docker-nri: %w", err)
	}
	verifiedRW := !readOnly || pol.EffectiveClientUID() == 0
	p.mu.Lock()
	if p.stagedPaths == nil {
		p.stagedPaths = map[string]string{}
	}
	if p.stagedRW == nil {
		p.stagedRW = map[string]bool{}
	}
	p.stagedPaths[rawKey] = stagePath
	if verifiedRW {
		p.stagedRW[rawKey] = true
	}
	if p.stagedByRaw == nil {
		p.stagedByRaw = map[string]cachedStagedBind{}
	}
	ce := cachedStagedBind{key: rawKey, stagePath: stagePath, verifiedRW: p.stagedRW[rawKey]}
	p.stagedByRaw[rawSrc] = ce
	p.stagedByRaw[cleaned] = ce
	if p.pendingCounts == nil {
		p.pendingCounts = map[string]int{}
	}
	p.pendingCounts[rawKey]++
	if pol.PersistentData && pol.DataDir != "" {
		if p.persistedSources == nil {
			p.persistedSources = map[string]string{}
		}
		if _, had := p.persistedSources[rawKey]; !had {
			p.persistedSources[rawKey] = cleaned
			p.savePersistedBindsLocked(pol.DataDir)
		}
	}
	p.mu.Unlock()
	return rawKey, stagePath, nil
}

func (p *PodProxy) deleteStagedKeyLocked(key string) {
	delete(p.stagedPaths, key)
	delete(p.stagedRW, key)
	for raw, ce := range p.stagedByRaw {
		if ce.key == key {
			delete(p.stagedByRaw, raw)
		}
	}
}

// manifestKey maps an attachment-local stage name to its persisted manifest key
// (the stage path relative to <privateDir>/binds).
func (p *PodProxy) manifestKey(stageName string) string {
	if p.BindsSubdir == "" {
		return stageName
	}
	return p.BindsSubdir + "/" + stageName
}

// ownedManifestStageName reports whether manifest key k belongs to this
// attachment and returns its stage name. Legacy v0.3 keys ("N\x00key") are
// adopted by legacy attachments that use the shared binds directory.
func (p *PodProxy) ownedManifestStageName(k string) (string, bool) {
	if i := strings.IndexByte(k, 0); i >= 0 {
		if p.BindsSubdir != "" {
			return "", false
		}
		k = k[i+1:]
	}
	dir, name := "", k
	if i := strings.LastIndexByte(k, '/'); i >= 0 {
		dir, name = k[:i], k[i+1:]
	}
	if dir != p.BindsSubdir || name == "" {
		return "", false
	}
	return name, true
}

// RestagePersistedBinds reads <DataDir>/.docker-nri-binds.json and re-stages
// every recorded container bind path owned by this attachment at its recorded
// location before dockerd starts so stopped or restart=unless-stopped
// containers resume cleanly with unchanged host paths.
func (p *PodProxy) RestagePersistedBinds(pol Policy) {
	if !pol.PersistentData || pol.DataDir == "" || pol.WorkloadPID <= 1 {
		return
	}
	manifestPath := filepath.Join(pol.DataDir, PersistedBindsFilename)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return
	}
	var saved map[string]string
	if json.Unmarshal(raw, &saved) != nil || len(saved) == 0 {
		return
	}

	p.mu.Lock()
	stageFn := p.StageBindFn
	p.mu.Unlock()

	staged := make(map[string][2]string, len(saved))
	for savedKey, ctrPath := range saved {
		name, ok := p.ownedManifestStageName(savedKey)
		if !ok {
			continue
		}
		ctrPath = strings.TrimSpace(ctrPath)
		if ctrPath == "" {
			continue
		}
		rawKey, stagePath, _, sErr := stageFn(buildBindStageRequest(pol, ctrPath, name, true))
		if sErr != nil {
			p.logf("Warning: could not restage persistent bind %q for pod=%s: %v", ctrPath, pol.PodKey, sErr)
			continue
		}
		staged[rawKey] = [2]string{stagePath, path.Clean(ctrPath)}
	}
	if len(staged) == 0 {
		return
	}
	p.mu.Lock()
	if p.stagedPaths == nil {
		p.stagedPaths = map[string]string{}
	}
	if p.persistedSources == nil {
		p.persistedSources = map[string]string{}
	}
	p.stagedByRaw = nil
	p.stagedRW = nil
	for key, pair := range staged {
		p.stagedPaths[key] = pair[0]
		p.persistedSources[key] = pair[1]
	}
	p.mu.Unlock()
}

func (p *PodProxy) savePersistedBindsLocked(dataDir string) {
	if dataDir == "" {
		return
	}
	dst := filepath.Join(dataDir, PersistedBindsFilename)
	persistedBindsMu.Lock()
	defer persistedBindsMu.Unlock()

	toSave := make(map[string]string, len(p.persistedSources))
	if raw, err := os.ReadFile(dst); err == nil {
		var existing map[string]string
		if json.Unmarshal(raw, &existing) == nil {
			for k, v := range existing {
				if _, owned := p.ownedManifestStageName(k); !owned {
					toSave[k] = v
				}
			}
		}
	}
	for k, v := range p.persistedSources {
		toSave[p.manifestKey(k)] = v
	}

	if len(toSave) == 0 {
		_ = os.Remove(dst)
		return
	}
	raw, err := json.Marshal(toSave)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dataDir, ".docker-nri-binds-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
	}
}

func (p *PodProxy) releasePendingBinds(keys []string, createdContainerID string) {
	if len(keys) == 0 {
		return
	}
	var toUnmount []string
	p.mu.Lock()
	if createdContainerID != "" {
		if p.containerBinds == nil {
			p.containerBinds = map[string][]string{}
		}
		if p.containerBindGen == nil {
			p.containerBindGen = map[string]uint64{}
		}
		p.createGen++
		p.containerBinds[createdContainerID] = slices.Clone(keys)
		p.containerBindGen[createdContainerID] = p.createGen
	}
	dirtyPersisted := false
	for _, k := range keys {
		if cnt := p.pendingCounts[k] - 1; cnt > 0 {
			p.pendingCounts[k] = cnt
		} else {
			delete(p.pendingCounts, k)
		}
		if createdContainerID == "" && !p.isBindReferencedLocked(k) {
			if stagePath, ok := p.stagedPaths[k]; ok {
				toUnmount = append(toUnmount, stagePath)
				p.deleteStagedKeyLocked(k)
			}
			if _, had := p.persistedSources[k]; had {
				delete(p.persistedSources, k)
				dirtyPersisted = true
			}
		}
	}
	if dirtyPersisted && p.policy.PersistentData && p.policy.DataDir != "" {
		p.savePersistedBindsLocked(p.policy.DataDir)
	}
	unmountFn := p.UnmountBindFn
	p.mu.Unlock()

	for _, sp := range toUnmount {
		_ = unmountFn(sp)
	}
}

func (p *PodProxy) isBindReferencedLocked(key string) bool {
	if p.pendingCounts[key] > 0 {
		return true
	}
	for _, keys := range p.containerBinds {
		if slices.Contains(keys, key) {
			return true
		}
	}
	return false
}

func (p *PodProxy) triggerReconcileStagedBinds() {
	p.mu.Lock()
	select {
	case <-p.closedCh:
		p.mu.Unlock()
		return
	default:
	}
	if p.reconcileRunning {
		p.reconcilePending = true
		p.mu.Unlock()
		return
	}
	p.reconcileRunning = true
	p.mu.Unlock()

	go func() {
		for {
			p.reconcileStagedBinds()
			p.mu.Lock()
			if !p.reconcilePending {
				p.reconcileRunning = false
				p.mu.Unlock()
				return
			}
			select {
			case <-p.closedCh:
				p.reconcilePending = false
				p.reconcileRunning = false
				p.mu.Unlock()
				return
			default:
			}
			p.reconcilePending = false
			p.mu.Unlock()
		}
	}()
}

func (p *PodProxy) reconcileStagedBinds() {
	p.mu.Lock()
	snapGen := p.createGen
	p.mu.Unlock()

	req, err := http.NewRequestWithContext(p.closeCtx, http.MethodGet, "http://docker/containers/json?all=1", nil)
	if err != nil {
		return
	}
	_, cli := p.ensureUpstream()
	resp, err := cli.Do(req)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var list []struct {
		ID     string `json:"Id"`
		Mounts []struct {
			Source string `json:"Source"`
		} `json:"Mounts"`
	}
	if json.NewDecoder(resp.Body).Decode(&list) != nil {
		return
	}
	alive := make(map[string]struct{}, len(list))
	mountedSources := make(map[string]struct{})
	for _, item := range list {
		alive[item.ID] = struct{}{}
		for _, m := range item.Mounts {
			if m.Source != "" {
				mountedSources[filepath.Clean(m.Source)] = struct{}{}
			}
		}
	}

	var toUnmount []string
	p.mu.Lock()
	for cid := range p.containerBinds {
		if _, ok := alive[cid]; !ok {
			if p.containerBindGen[cid] > snapGen {
				continue
			}
			delete(p.containerBinds, cid)
			delete(p.containerBindGen, cid)
		}
	}
	dirtyPersisted := false
	for key, stagePath := range p.stagedPaths {
		_, usedInDaemon := mountedSources[filepath.Clean(stagePath)]
		if !p.isBindReferencedLocked(key) && !usedInDaemon {
			toUnmount = append(toUnmount, stagePath)
			p.deleteStagedKeyLocked(key)
			if _, had := p.persistedSources[key]; had {
				delete(p.persistedSources, key)
				dirtyPersisted = true
			}
		}
	}
	if dirtyPersisted && p.policy.PersistentData && p.policy.DataDir != "" {
		p.savePersistedBindsLocked(p.policy.DataDir)
	}
	unmountFn := p.UnmountBindFn
	p.mu.Unlock()

	for _, sp := range toUnmount {
		_ = unmountFn(sp)
	}
}

type proxyPolicyError struct {
	status int
	reason string
	err    error
}

func (e *proxyPolicyError) Error() string {
	return e.err.Error()
}

func (e *proxyPolicyError) Unwrap() error {
	return e.err
}

func newPolicyError(status int, reason string, err error) error {
	return &proxyPolicyError{status: status, reason: reason, err: err}
}

func extractPolicyReason(err error, fallback string) string {
	var pe *proxyPolicyError
	if errors.As(err, &pe) && pe.reason != "" {
		return pe.reason
	}
	return fallback
}

func extractPolicyStatus(err error, fallback int) int {
	var pe *proxyPolicyError
	if errors.As(err, &pe) && pe.status > 0 {
		return pe.status
	}
	return fallback
}

type proxyStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *proxyStatusWriter) WriteHeader(code int) {
	if w.status == 0 || w.status == http.StatusContinue {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *proxyStatusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *proxyStatusWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *proxyStatusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("http.Hijacker not supported")
	}
	if w.status == 0 {
		w.status = http.StatusSwitchingProtocols
	}
	return hj.Hijack()
}

func (w *proxyStatusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// bufferedResponseWriter buffers a small JSON upstream response so create-time
// bind references are committed or released before the client sees the status.
type bufferedResponseWriter struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{header: make(http.Header)}
}

func (w *bufferedResponseWriter) Header() http.Header { return w.header }

func (w *bufferedResponseWriter) WriteHeader(code int) {
	if w.status == 0 || w.status == http.StatusContinue {
		w.status = code
	}
}

func (w *bufferedResponseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.buf.Write(b)
}

func (w *bufferedResponseWriter) writeTo(dst http.ResponseWriter) {
	for k, vals := range w.header {
		for _, v := range vals {
			dst.Header().Add(k, v)
		}
	}
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	dst.WriteHeader(status)
	if w.buf.Len() > 0 {
		_, _ = dst.Write(w.buf.Bytes())
	}
}

func writeDockerError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	var stackBuf [256]byte
	b := append(stackBuf[:0], `{"message":`...)
	b = strconv.AppendQuote(b, msg)
	b = append(b, "}\n"...)
	_, _ = w.Write(b)
}
