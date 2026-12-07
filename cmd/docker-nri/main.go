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
// The same static binary serves four modes:
//   - default daemon: installs the host bundle into /opt/docker-nri and serves
//     containerd NRI events (20-docker-nri) + per-Pod HTTP ReverseProxies.
//   - docker-nri-runc / runc / buildkit-runc (by argv[0] or --runc-wrapper):
//     sanitizes OCI config.json / process specs before exec'ing host runc.
//   - --spawn-daemon: joins the Pod's NetNS, cgroup, and private MountNS before
//     exec'ing per-Pod dockerd.
//   - --health-check: verifies NRI socket and readiness file.
package main

import (
	"context"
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
	"sync"
	"syscall"
	"time"

	"github.com/containerd/nri/pkg/stub"

	"github.com/scclabs/docker-nri/internal/nri"
	"github.com/scclabs/docker-nri/internal/runcwrap"
)

var version = "dev"

const (
	defaultSocketPath = "/var/run/nri/nri.sock"
	defaultReadyFile  = "/tmp/docker-nri.ready"
	defaultPluginName = "docker-nri"
	defaultPluginIdx  = "20"
	defaultBundleSrc  = "/bundle"
)

type cliOptions struct {
	spawnDaemon         bool
	healthCheck         bool
	showVersion         bool
	socketPath          string
	readyFile           string
	pluginName          string
	pluginIdx           string
	optDir              string
	bundleSrc           string
	runtimeRoot         string
	dataRoot            string
	containerdSock      string
	lxcfsRoot           string
	policyFile          string
	daemonSock          string
	configFile          string
	metricsAddr         string
	logLevel            string
	logFormat           string
	auditLog            bool
	maxStorageLimit     string
	defaultStorageLimit string
	registryCertsDir    string
}

func main() {
	// Pin main() to M0 (the TGID leader thread) so disposable goroutines that
	// call runtime.LockOSThread() + setns(CLONE_NEWNS) never run on M0 and
	// never mutate /proc/<tgid>/ns/mnt used by kubelet exec probes.
	runtime.LockOSThread()
	os.Exit(run(os.Args[0], os.Args[1:]))
}

func parseCLIOptions(args []string) (cliOptions, map[string]bool, error) {
	fsFlags := flag.NewFlagSet("docker-nri", flag.ContinueOnError)
	var opts cliOptions

	fsFlags.BoolVar(&opts.spawnDaemon, "spawn-daemon", false, "Internal helper: enter Pod namespaces/cgroup and exec dockerd.")
	fsFlags.BoolVar(&opts.healthCheck, "health-check", false, "Check daemon readiness and exit 0 when healthy.")
	fsFlags.BoolVar(&opts.showVersion, "version", false, "Print version and exit.")
	fsFlags.StringVar(&opts.socketPath, "socket-path", defaultSocketPath, "Path to containerd NRI socket.")
	fsFlags.StringVar(&opts.readyFile, "ready-file", defaultReadyFile, "Local readiness file written while connected to NRI.")
	fsFlags.StringVar(&opts.pluginName, "plugin-name", defaultPluginName, "NRI plugin name.")
	fsFlags.StringVar(&opts.pluginIdx, "plugin-idx", defaultPluginIdx, "NRI plugin index (two digits, after 10-overlay-nri).")
	fsFlags.StringVar(&opts.optDir, "opt-dir", nri.DefaultHostOptDir, "Host directory where dockerd, docker-nri-runc, and static clients are installed.")
	fsFlags.StringVar(&opts.bundleSrc, "bundle-src", defaultBundleSrc, "In-image bundle directory copied into --opt-dir at startup.")
	fsFlags.StringVar(&opts.runtimeRoot, "runtime-root", nri.DefaultRuntimeRoot, "Host runtime directory for per-Pod sockets and staged mounts.")
	fsFlags.StringVar(&opts.dataRoot, "data-root", nri.DefaultDataRoot, "Host directory for per-Pod dockerd data-root.")
	fsFlags.StringVar(&opts.containerdSock, "containerd-sock", nri.DefaultContainerdSock, "Host containerd gRPC socket.")
	fsFlags.StringVar(&opts.lxcfsRoot, "lxcfs-root", nri.DefaultLXCFSRoot, "Host LXCFS FUSE mountpoint auto-injected when active (\"-\" to disable).")
	fsFlags.StringVar(&opts.policyFile, "policy-file", "", "Path to policy.json (--spawn-daemon mode).")
	fsFlags.StringVar(&opts.daemonSock, "daemon-sock", "", "Path to daemon.sock (--spawn-daemon mode).")
	fsFlags.StringVar(&opts.configFile, "config-file", "", "Path to RuntimeConfig JSON file.")
	fsFlags.StringVar(&opts.metricsAddr, "metrics-addr", "", "HTTP listen address for /metrics, /healthz, and /readyz (overrides config.json).")
	fsFlags.StringVar(&opts.logLevel, "log-level", "", "Structured log level: debug, info, warn, error (overrides config.json).")
	fsFlags.StringVar(&opts.logFormat, "log-format", "", "Structured log format: text or json (overrides config.json).")
	fsFlags.BoolVar(&opts.auditLog, "audit-log", false, "Enable structured security and lifecycle audit log events.")
	fsFlags.StringVar(&opts.maxStorageLimit, "max-storage-limit", "", "Maximum allowed ephemeral storage-limit annotation (overrides config.json).")
	fsFlags.StringVar(&opts.defaultStorageLimit, "default-storage-limit", "", "Default ephemeral storage-limit when annotation is unset (overrides config.json).")
	fsFlags.StringVar(&opts.registryCertsDir, "registry-certs-dir", "", "Directory containing per-registry TLS certs (overrides config.json).")

	if err := fsFlags.Parse(args); err != nil {
		return opts, nil, err
	}
	visited := make(map[string]bool)
	fsFlags.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	return opts, visited, nil
}

func resolveRuntimeConfig(opts cliOptions, visited map[string]bool) (*nri.RuntimeConfig, error) {
	rc, err := nri.LoadRuntimeConfig(opts.configFile)
	if err != nil {
		return nil, err
	}
	if visited["metrics-addr"] || opts.metricsAddr != "" {
		rc.Metrics.Addr = opts.metricsAddr
	}
	if visited["log-level"] || opts.logLevel != "" {
		rc.Logging.Level = opts.logLevel
	}
	if visited["log-format"] || opts.logFormat != "" {
		rc.Logging.Format = opts.logFormat
	}
	if visited["audit-log"] {
		rc.Audit.Enabled = opts.auditLog
	} else if opts.auditLog {
		rc.Audit.Enabled = true
	}
	if visited["max-storage-limit"] || opts.maxStorageLimit != "" {
		rc.Storage.MaxLimit = opts.maxStorageLimit
	}
	if visited["default-storage-limit"] || opts.defaultStorageLimit != "" {
		rc.Storage.DefaultLimit = opts.defaultStorageLimit
	}
	if visited["registry-certs-dir"] || opts.registryCertsDir != "" {
		rc.Daemon.RegistryCertsDir = opts.registryCertsDir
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

	opts, visited, err := parseCLIOptions(args)
	if err != nil {
		return 2
	}
	if opts.showVersion {
		fmt.Println(version)
		return 0
	}
	if opts.healthCheck {
		return runHealthCheck(opts.socketPath, opts.readyFile)
	}
	if opts.spawnDaemon {
		if err := nri.RunSpawnDaemon(opts.optDir, opts.containerdSock, opts.policyFile, opts.daemonSock); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri --spawn-daemon: %v\n", err)
			return 1
		}
		return 0
	}
	rc, err := resolveRuntimeConfig(opts, visited)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "docker-nri config: %v\n", err)
		return 1
	}
	return runDaemon(opts, rc)
}

func runHealthCheck(socketPath, readyFile string) int {
	if _, err := os.Stat(readyFile); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "docker-nri not ready: %v\n", err)
		return 1
	}
	fi, err := os.Stat(socketPath)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "docker-nri NRI socket missing: %v\n", err)
		return 1
	}
	if fi.Mode()&os.ModeSocket == 0 {
		_, _ = fmt.Fprintf(os.Stderr, "docker-nri path is not a unix socket: %s\n", socketPath)
		return 1
	}
	return 0
}

func startMetricsServer(addr string, m *nri.Metrics, logger *slog.Logger) (*http.Server, net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           m.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			if logger != nil {
				logger.Error("Metrics HTTP server exited", "addr", addr, "error", err)
			}
		}
	}()
	return srv, ln, nil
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

	if err := installHostBundle(opts.bundleSrc, opts.optDir); err != nil {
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
	logger.Info("Installed docker-nri bundle", "optDir", opts.optDir, "runtimeRoot", opts.runtimeRoot, "version", version)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	defer func() { _ = os.Remove(opts.readyFile) }()

	auditLogger := &nri.AuditLogger{
		Logger:  logger,
		Enabled: rc.Audit.Enabled,
	}
	metrics := nri.NewMetrics(version)
	metrics.ReadyFn = func() bool {
		_, err := os.Stat(opts.readyFile)
		return err == nil
	}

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

	if rc.Metrics.Addr != "" {
		metricsSrv, ln, err := startMetricsServer(rc.Metrics.Addr, metrics, logger)
		if err != nil {
			logger.Error("Failed to start metrics HTTP server", "addr", rc.Metrics.Addr, "error", err)
			return 1
		}
		logger.Info("Listening for Prometheus metrics and health probes", "addr", ln.Addr().String())
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = metricsSrv.Shutdown(shutCtx)
			cancel()
		}()
	}

	go p.RunMaintenanceLoop(ctx)

	for {
		_ = os.Remove(opts.readyFile)
		closed := make(chan struct{})
		var closeOnce sync.Once
		s, err := stub.New(p,
			stub.WithPluginName(opts.pluginName),
			stub.WithPluginIdx(opts.pluginIdx),
			stub.WithSocketPath(opts.socketPath),
			stub.WithOnClose(func() {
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

		if err := os.WriteFile(opts.readyFile, []byte(version+"\n"), 0o644); err != nil {
			logger.Warn("Could not write readiness file", "readyFile", opts.readyFile, "error", err)
		}
		logger.Info("Connected to containerd NRI", "socket", opts.socketPath, "plugin", opts.pluginIdx+"-"+opts.pluginName)

		select {
		case <-ctx.Done():
			_ = os.Remove(opts.readyFile)
			s.Stop()
			s.Wait()
			p.CloseListenersGracefully()
			logger.Info("Shut down docker-nri cleanly (live Pod daemons preserved)")
			return 0
		case <-closed:
			_ = os.Remove(opts.readyFile)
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

func installHostBundle(bundleSrc, optDir string) error {
	if optDir == "" {
		return nil
	}
	selfPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	binDir := filepath.Join(optDir, "bin")
	shimDir := filepath.Join(optDir, "shim-bin")
	clientBinDir := filepath.Join(optDir, "client", "bin")
	clientPluginDir := filepath.Join(optDir, "client", "cli-plugins")
	for _, d := range []string{binDir, shimDir, clientBinDir, clientPluginDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}

	// Install self as both docker-nri and docker-nri-runc.
	daemonDst := filepath.Join(binDir, "docker-nri")
	runcWrapperDst := filepath.Join(binDir, "docker-nri-runc")
	if err := copyBinaryAtomic(selfPath, daemonDst); err != nil {
		return err
	}
	if err := copyBinaryAtomic(selfPath, runcWrapperDst); err != nil {
		return err
	}

	// Install shim-bin/{runc,buildkit-runc} -> /opt/docker-nri/bin/docker-nri-runc
	// so BuildKit embedded in dockerd is also routed through docker-nri-runc.
	for _, shimName := range []string{"runc", "buildkit-runc"} {
		if err := symlinkAtomic(runcWrapperDst, filepath.Join(shimDir, shimName)); err != nil {
			return err
		}
	}

	if bundleSrc != "" {
		if _, err := os.Stat(bundleSrc); err == nil {
			if err := copyTreeBinaries(bundleSrc, optDir); err != nil {
				return err
			}
		}
	}
	return nil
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
