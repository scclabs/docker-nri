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

// Command docker-nri provides Pod-scoped sandboxed Docker Engine instances
// via containerd NRI without privileged containers or Kubernetes UserNS.
//
// The same static binary serves three modes:
//   - default daemon: installs the host bundle into /opt/docker-nri and serves
//     containerd NRI events (20-docker-nri) + per-Pod HTTP ReverseProxies.
//   - docker-nri-runc / runc / buildkit-runc (by argv[0] or --runc-wrapper):
//     sanitizes OCI config.json / process specs before exec'ing host runc.
//   - --spawn-daemon: joins the Pod's NetNS, cgroup, and private MountNS before
//     exec'ing per-Pod dockerd.
//
// All policy, logging, audit, metrics, storage, lifecycle, and daemon.json
// settings come exclusively from the RuntimeConfig file (--config-file); CLI
// flags only locate host infrastructure.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"

	"github.com/scclabs/docker-nri/internal/nri"
	"github.com/scclabs/docker-nri/internal/runcwrap"
)

var version = "dev"

const (
	defaultSocketPath = "/var/run/nri/nri.sock"
	defaultPluginName = "docker-nri"
	defaultPluginIdx  = "20"
	defaultBundleSrc  = "/bundle"
	bundleStampName   = ".bundle-stamp"
)

type cliOptions struct {
	spawnDaemon    bool
	mirrorProxy    bool
	showVersion    bool
	socketPath     string
	pluginName     string
	pluginIdx      string
	optDir         string
	bundleSrc      string
	runtimeRoot    string
	dataRoot       string
	containerdSock string
	lxcfsRoot      string
	policyFile     string
	daemonSock     string
	configFile     string
}

func main() {
	// Pin main() to M0 (the TGID leader thread) so namespace worker threads
	// that call runtime.LockOSThread() + setns(CLONE_NEWNS) never run on M0 and
	// never mutate /proc/<tgid>/ns/mnt.
	runtime.LockOSThread()
	os.Exit(run(os.Args[0], os.Args[1:]))
}

func parseCLIOptions(args []string) (cliOptions, error) {
	fsFlags := flag.NewFlagSet("docker-nri", flag.ContinueOnError)
	var opts cliOptions

	fsFlags.BoolVar(&opts.spawnDaemon, "spawn-daemon", false, "Internal helper: enter Pod namespaces/cgroup and exec dockerd.")
	fsFlags.BoolVar(&opts.mirrorProxy, "mirror-proxy", false, "Internal helper: per-Pod transparent OCI registry mirror proxy.")
	fsFlags.BoolVar(&opts.showVersion, "version", false, "Print version and exit.")
	fsFlags.StringVar(&opts.socketPath, "socket-path", defaultSocketPath, "Path to containerd NRI socket.")
	fsFlags.StringVar(&opts.pluginName, "plugin-name", defaultPluginName, "NRI plugin name.")
	fsFlags.StringVar(&opts.pluginIdx, "plugin-idx", defaultPluginIdx, "NRI plugin index (two digits; must run after rootfs/volume NRI plugins with index < 20).")
	fsFlags.StringVar(&opts.optDir, "opt-dir", nri.DefaultHostOptDir, "Host directory where dockerd, docker-nri-runc, and static clients are installed.")
	fsFlags.StringVar(&opts.bundleSrc, "bundle-src", defaultBundleSrc, "In-image bundle directory installed into --opt-dir at startup.")
	fsFlags.StringVar(&opts.runtimeRoot, "runtime-root", nri.DefaultRuntimeRoot, "Host runtime directory for per-Pod sockets and staged mounts.")
	fsFlags.StringVar(&opts.dataRoot, "data-root", nri.DefaultDataRoot, "Host directory for per-Pod dockerd data-root.")
	fsFlags.StringVar(&opts.containerdSock, "containerd-sock", nri.DefaultContainerdSock, "Host containerd gRPC socket.")
	fsFlags.StringVar(&opts.lxcfsRoot, "lxcfs-root", nri.DefaultLXCFSRoot, "Host LXCFS FUSE mountpoint auto-injected when active (\"-\" to disable).")
	fsFlags.StringVar(&opts.policyFile, "policy-file", "", "Internal: path to policy.json (--spawn-daemon mode).")
	fsFlags.StringVar(&opts.daemonSock, "daemon-sock", "", "Internal: path to daemon.sock (--spawn-daemon mode).")
	fsFlags.StringVar(&opts.configFile, "config-file", "", "Path to the RuntimeConfig JSON file (single source of policy).")

	if err := fsFlags.Parse(args); err != nil {
		return opts, err
	}
	return opts, nil
}

// loadRuntimeConfig loads and validates the RuntimeConfig from path.
func loadRuntimeConfig(path string) (*nri.RuntimeConfig, error) {
	rc, err := nri.LoadRuntimeConfig(path)
	if err != nil {
		return nil, err
	}
	if err := rc.Validate(); err != nil {
		return nil, err
	}
	return rc, nil
}

func run(argv0 string, args []string) int {
	switch filepath.Base(argv0) {
	case "docker-nri-runc", "runc", "buildkit-runc":
		return runcwrap.Run(args)
	}
	if len(args) > 0 && args[0] == "--runc-wrapper" {
		return runcwrap.Run(args[1:])
	}

	opts, err := parseCLIOptions(args)
	if err != nil {
		return 2
	}
	if opts.showVersion {
		fmt.Println(version)
		return 0
	}
	if opts.spawnDaemon {
		if err := nri.RunSpawnDaemon(opts.optDir, opts.containerdSock, opts.policyFile, opts.daemonSock); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri --spawn-daemon: %v\n", err)
			return 1
		}
		return 0
	}
	if opts.mirrorProxy {
		if err := nri.RunMirrorProxy(); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri --mirror-proxy: %v\n", err)
			return 1
		}
		return 0
	}
	rc, err := loadRuntimeConfig(opts.configFile)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "docker-nri config: %v\n", err)
		return 1
	}
	return runDaemon(opts, rc)
}

// startHTTPServer serves handler on addr in the background.
func startHTTPServer(name, addr string, handler http.Handler, logger *slog.Logger) (*http.Server, net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if logger != nil {
				logger.Error("HTTP server exited", "server", name, "addr", addr, "error", err)
			}
		}
	}()
	return srv, ln, nil
}

// startMetricsServer serves /metrics, /healthz, and /readyz.
func startMetricsServer(addr string, m *nri.Metrics, logger *slog.Logger) (*http.Server, net.Listener, error) {
	return startHTTPServer("metrics", addr, m.Handler(), logger)
}

// startHealthServer serves only /healthz and /readyz (kubelet httpGet probes).
func startHealthServer(addr string, ready func() bool, logger *slog.Logger) (*http.Server, net.Listener, error) {
	return startHTTPServer("health", addr, nri.NewHealthHandler(ready), logger)
}

func shutdownServer(srv *http.Server) {
	shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = srv.Shutdown(shutCtx)
	cancel()
}

// syncReadyPlugin wraps the Plugin so readiness flips true only once the NRI
// Synchronize of the current connection (re-listening every recovered Pod
// docker.sock) has completed.
type syncReadyPlugin struct {
	*nri.Plugin
	onSynchronized atomic.Pointer[func()]
}

func (s *syncReadyPlugin) Synchronize(ctx context.Context, pods []*api.PodSandbox, containers []*api.Container) ([]*api.ContainerUpdate, error) {
	upd, err := s.Plugin.Synchronize(ctx, pods, containers)
	if err == nil {
		if fn := s.onSynchronized.Load(); fn != nil {
			(*fn)()
		}
	}
	return upd, err
}

func runDaemon(opts cliOptions, rc *nri.RuntimeConfig) int {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(64 << 20)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}

	logger := nri.NewLogger(rc.Logging.Level, rc.Logging.Format, os.Stderr)
	logf := func(format string, args ...any) {
		logger.Info(fmt.Sprintf(format, args...))
	}

	installStart := time.Now()
	unchanged, err := installHostBundle(opts.bundleSrc, opts.optDir)
	if err != nil {
		logger.Error("Failed to install host bundle", "optDir", opts.optDir, "error", err)
		return 1
	}
	if err := nri.EnsureSharedRuntimeRoot(opts.runtimeRoot); err != nil {
		logger.Error("Failed to prepare shared runtime root", "runtimeRoot", opts.runtimeRoot, "error", err)
		return 1
	}
	emptyDir := filepath.Join(opts.runtimeRoot, "empty")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		logger.Error("Failed to prepare empty reaper jail dir", "dir", emptyDir, "error", err)
		return 1
	}
	_ = os.Chmod(emptyDir, 0o555)
	if err := nri.EnsureSharedRuntimeRoot(opts.dataRoot); err != nil {
		logger.Error("Failed to prepare shared data root", "dataRoot", opts.dataRoot, "error", err)
		return 1
	}
	logger.Info("Installed docker-nri bundle", "optDir", opts.optDir, "runtimeRoot", opts.runtimeRoot,
		"version", version, "unchanged", unchanged, "duration", time.Since(installStart).String())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// B8: in-process readiness, true only after the current NRI connection's
	// Synchronize completed; false on disconnect or shutdown signal.
	var (
		readyMu  sync.Mutex
		nriReady atomic.Bool
	)
	go func() {
		<-ctx.Done()
		readyMu.Lock()
		nriReady.Store(false)
		readyMu.Unlock()
	}()

	auditLogger := &nri.AuditLogger{
		Logger:  logger,
		Enabled: rc.Audit.Enabled,
	}
	metrics := nri.NewMetrics(version)
	metrics.ReadyFn = nriReady.Load

	p := &nri.Plugin{
		HostOptDir:     opts.optDir,
		RuntimeRoot:    opts.runtimeRoot,
		DataRoot:       opts.dataRoot,
		ContainerdSock: opts.containerdSock,
		LXCFSRoot:      opts.lxcfsRoot,
		SelfBin:        filepath.Join(opts.optDir, "bin", "docker-nri"),
		Logf:           logf,
		Config:         rc,
		Metrics:        metrics,
		Audit:          auditLogger,
		Logger:         logger,
	}
	metrics.SnapshotFn = p.MetricsSnapshot

	healthAddr := rc.EffectiveHealthAddr()
	metricsAddr := strings.TrimSpace(rc.Metrics.Addr)
	if metricsAddr != healthAddr {
		healthSrv, ln, err := startHealthServer(healthAddr, nriReady.Load, logger)
		if err != nil {
			logger.Error("Failed to start health HTTP server", "addr", healthAddr, "error", err)
			return 1
		}
		logger.Info("Listening for health probes", "addr", ln.Addr().String())
		defer shutdownServer(healthSrv)
	}
	if metricsAddr != "" {
		metricsSrv, ln, err := startMetricsServer(metricsAddr, metrics, logger)
		if err != nil {
			logger.Error("Failed to start metrics HTTP server", "addr", metricsAddr, "error", err)
			return 1
		}
		logger.Info("Listening for Prometheus metrics", "addr", ln.Addr().String())
		defer shutdownServer(metricsSrv)
	}

	go p.RunMaintenanceLoop(ctx)

	handler := &syncReadyPlugin{Plugin: p}
	for {
		readyMu.Lock()
		nriReady.Store(false)
		connected := true
		readyMu.Unlock()
		closed := make(chan struct{})
		var closeOnce sync.Once
		onSync := func() {
			readyMu.Lock()
			if connected && ctx.Err() == nil {
				nriReady.Store(true)
			}
			readyMu.Unlock()
		}
		handler.onSynchronized.Store(&onSync)
		s, err := stub.New(handler,
			stub.WithPluginName(opts.pluginName),
			stub.WithPluginIdx(opts.pluginIdx),
			stub.WithSocketPath(opts.socketPath),
			stub.WithOnClose(func() {
				readyMu.Lock()
				connected = false
				nriReady.Store(false)
				readyMu.Unlock()
				logger.Warn("NRI connection closed; will reconnect")
				closeOnce.Do(func() { close(closed) })
			}),
		)
		if err != nil {
			logger.Error("Failed to create NRI stub", "error", err)
			if !sleepOrDone(ctx, 2*time.Second) {
				p.CloseListenersGracefully()
				return 0
			}
			continue
		}

		if err := s.Start(ctx); err != nil {
			logger.Error("Failed to connect to NRI socket", "socket", opts.socketPath, "error", err)
			if !sleepOrDone(ctx, 2*time.Second) {
				p.CloseListenersGracefully()
				return 0
			}
			continue
		}
		logger.Info("Connected to containerd NRI", "socket", opts.socketPath, "plugin", opts.pluginIdx+"-"+opts.pluginName)

		select {
		case <-ctx.Done():
			nriReady.Store(false)
			s.Stop()
			s.Wait()
			p.CloseListenersGracefully()
			logger.Info("Shut down docker-nri cleanly (live Pod daemons preserved)")
			return 0
		case <-closed:
			nriReady.Store(false)
			s.Wait()
			if !sleepOrDone(ctx, time.Second) {
				p.CloseListenersGracefully()
				return 0
			}
		}
	}
}

func sleepOrDone(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// installHostBundle installs the self binary and in-image bundle into optDir.
// A .bundle-stamp fingerprint (version + self binary identity + bundle tree
// signature) makes restarts O(1): when it matches and the installed targets
// exist, nothing is copied. It reports whether installation was skipped.
func installHostBundle(bundleSrc, optDir string) (bool, error) {
	if optDir == "" {
		return true, nil
	}
	selfPath, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("locate executable: %w", err)
	}
	selfInfo, err := os.Stat(selfPath)
	if err != nil {
		return false, fmt.Errorf("stat executable: %w", err)
	}
	binDir := filepath.Join(optDir, "bin")
	shimDir := filepath.Join(optDir, "shim-bin")
	daemonDst := filepath.Join(binDir, "docker-nri")
	runcWrapperDst := filepath.Join(binDir, "docker-nri-runc")
	stampPath := filepath.Join(optDir, bundleStampName)

	bundleSig, bundleFiles, err := bundleSignature(bundleSrc)
	if err != nil {
		return false, err
	}
	key := bundleStampKey(selfInfo, bundleSig)
	if stampMatches(stampPath, key) && bundleInstalled(optDir, daemonDst, selfInfo.Size(), bundleFiles) {
		return true, nil
	}

	clientBinDir := filepath.Join(optDir, "client", "bin")
	clientPluginDir := filepath.Join(optDir, "client", "cli-plugins")
	for _, d := range []string{binDir, shimDir, clientBinDir, clientPluginDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return false, fmt.Errorf("mkdir %s: %w", d, err)
		}
	}

	// Install self once; docker-nri-runc is a relative symlink to it (argv[0]
	// basename dispatch selects the runc wrapper mode).
	if err := copyBinaryAtomic(selfPath, daemonDst); err != nil {
		return false, err
	}
	if err := symlinkAtomic("docker-nri", runcWrapperDst); err != nil {
		return false, err
	}

	// Install shim-bin/{runc,buildkit-runc} -> /opt/docker-nri/bin/docker-nri-runc
	// so BuildKit embedded in dockerd is also routed through docker-nri-runc.
	for _, shimName := range []string{"runc", "buildkit-runc"} {
		if err := symlinkAtomic(runcWrapperDst, filepath.Join(shimDir, shimName)); err != nil {
			return false, err
		}
	}
	// Remove the containerd CLI shipped by v0.3 bundles (replaced by native gRPC).
	_ = os.Remove(filepath.Join(binDir, "ctr"))

	if len(bundleFiles) > 0 {
		if err := copyTreeBinaries(bundleSrc, optDir); err != nil {
			return false, err
		}
	}

	sum, err := fileSHA256(daemonDst)
	if err != nil {
		return false, err
	}
	stamp := key + "sha256 " + sum + "\n"
	if err := writeFileAtomic(stampPath, []byte(stamp), 0o644); err != nil {
		return false, fmt.Errorf("write bundle stamp: %w", err)
	}
	return false, nil
}

// bundleStampKey identifies the installed content without hashing it.
func bundleStampKey(selfInfo os.FileInfo, bundleSig string) string {
	return "version " + version + "\n" +
		"self " + strconv.FormatInt(selfInfo.Size(), 10) + " " + strconv.FormatInt(selfInfo.ModTime().UnixNano(), 10) + "\n" +
		"bundle " + bundleSig + "\n"
}

func stampMatches(stampPath, key string) bool {
	raw, err := os.ReadFile(stampPath)
	return err == nil && strings.HasPrefix(string(raw), key)
}

// bundleSignature fingerprints bundleSrc by relative path, size, mode, and
// mtime of every non-directory entry (no content reads).
func bundleSignature(bundleSrc string) (string, []string, error) {
	if bundleSrc == "" {
		return "none", nil, nil
	}
	if _, err := os.Stat(bundleSrc); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "none", nil, nil
		}
		return "", nil, err
	}
	h := sha256.New()
	var files []string
	err := filepath.WalkDir(bundleSrc, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rErr := filepath.Rel(bundleSrc, p)
		if rErr != nil || rel == "." || d.IsDir() {
			return rErr
		}
		info, iErr := d.Info()
		if iErr != nil {
			return iErr
		}
		_, _ = fmt.Fprintf(h, "%s\x00%d\x00%o\x00%d\n", rel, info.Size(), info.Mode(), info.ModTime().UnixNano())
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return "", nil, fmt.Errorf("scan bundle %s: %w", bundleSrc, err)
	}
	return hex.EncodeToString(h.Sum(nil)), files, nil
}

func bundleInstalled(optDir, daemonDst string, selfSize int64, bundleFiles []string) bool {
	if fi, err := os.Stat(daemonDst); err != nil || fi.Size() != selfSize {
		return false
	}
	for _, rel := range []string{"bin/docker-nri-runc", "shim-bin/runc", "shim-bin/buildkit-runc"} {
		if _, err := os.Stat(filepath.Join(optDir, rel)); err != nil {
			return false
		}
	}
	for _, rel := range bundleFiles {
		if _, err := os.Lstat(filepath.Join(optDir, rel)); err != nil {
			return false
		}
	}
	return true
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeFileAtomic(dst string, data []byte, perm fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(perm)
	}
	if cErr := tmp.Close(); err == nil {
		err = cErr
	}
	if err == nil {
		err = os.Rename(tmpName, dst)
	}
	if err != nil {
		_ = os.Remove(tmpName)
	}
	return err
}

func copyTreeBinaries(srcRoot, dstRoot string) error {
	return filepath.WalkDir(srcRoot, func(srcPath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcRoot, srcPath)
		if err != nil || rel == "." {
			return err
		}
		dstPath := filepath.Join(dstRoot, rel)
		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}
		if d.Type()&os.ModeSymlink != 0 {
			target, lErr := os.Readlink(srcPath)
			if lErr != nil {
				return lErr
			}
			return symlinkAtomic(target, dstPath)
		}
		return copyBinaryAtomic(srcPath, dstPath)
	})
}

func copyBinaryAtomic(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer func() { _ = src.Close() }()

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".install-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		cleanup()
		return err
	}
	return nil
}

func symlinkAtomic(target, linkPath string) error {
	if cur, err := os.Readlink(linkPath); err == nil && cur == target {
		return nil
	}
	tmp := linkPath + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, linkPath); err != nil && !errors.Is(err, os.ErrExist) {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
