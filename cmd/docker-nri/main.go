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
	"log"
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

func main() {
	// Pin main() to M0 (the TGID leader thread) so disposable goroutines that
	// call runtime.LockOSThread() + setns(CLONE_NEWNS) never run on M0 and
	// never mutate /proc/<tgid>/ns/mnt used by kubelet exec probes.
	runtime.LockOSThread()
	os.Exit(run(os.Args[0], os.Args[1:]))
}

func run(argv0 string, args []string) int {
	switch filepath.Base(argv0) {
	case "docker-nri-runc", "runc", "buildkit-runc":
		return runcwrap.Run(args)
	}
	if len(args) > 0 && args[0] == "--runc-wrapper" {
		return runcwrap.Run(args[1:])
	}

	fsFlags := flag.NewFlagSet("docker-nri", flag.ContinueOnError)
	var (
		spawnDaemon    bool
		healthCheck    bool
		showVersion    bool
		socketPath     string
		readyFile      string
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
	)
	fsFlags.BoolVar(&spawnDaemon, "spawn-daemon", false, "Internal helper: enter Pod namespaces/cgroup and exec dockerd.")
	fsFlags.BoolVar(&healthCheck, "health-check", false, "Check daemon readiness and exit 0 when healthy.")
	fsFlags.BoolVar(&showVersion, "version", false, "Print version and exit.")
	fsFlags.StringVar(&socketPath, "socket-path", defaultSocketPath, "Path to containerd NRI socket.")
	fsFlags.StringVar(&readyFile, "ready-file", defaultReadyFile, "Local readiness file written while connected to NRI.")
	fsFlags.StringVar(&pluginName, "plugin-name", defaultPluginName, "NRI plugin name.")
	fsFlags.StringVar(&pluginIdx, "plugin-idx", defaultPluginIdx, "NRI plugin index (two digits, after 10-overlay-nri).")
	fsFlags.StringVar(&optDir, "opt-dir", nri.DefaultHostOptDir, "Host directory where dockerd, docker-nri-runc, and static clients are installed.")
	fsFlags.StringVar(&bundleSrc, "bundle-src", defaultBundleSrc, "In-image bundle directory copied into --opt-dir at startup.")
	fsFlags.StringVar(&runtimeRoot, "runtime-root", nri.DefaultRuntimeRoot, "Host runtime directory for per-Pod sockets and staged mounts.")
	fsFlags.StringVar(&dataRoot, "data-root", nri.DefaultDataRoot, "Host directory for per-Pod dockerd data-root.")
	fsFlags.StringVar(&containerdSock, "containerd-sock", nri.DefaultContainerdSock, "Host containerd gRPC socket.")
	fsFlags.StringVar(&lxcfsRoot, "lxcfs-root", nri.DefaultLXCFSRoot, "Host LXCFS FUSE mountpoint auto-injected when active (\"-\" to disable).")
	fsFlags.StringVar(&policyFile, "policy-file", "", "Path to policy.json (--spawn-daemon mode).")
	fsFlags.StringVar(&daemonSock, "daemon-sock", "", "Path to daemon.sock (--spawn-daemon mode).")

	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	if showVersion {
		fmt.Println(version)
		return 0
	}
	if healthCheck {
		return runHealthCheck(socketPath, readyFile)
	}
	if spawnDaemon {
		if err := nri.RunSpawnDaemon(optDir, containerdSock, policyFile, daemonSock); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "docker-nri --spawn-daemon: %v\n", err)
			return 1
		}
		return 0
	}
	return runDaemon(socketPath, readyFile, pluginName, pluginIdx, bundleSrc, optDir, runtimeRoot, dataRoot, containerdSock, lxcfsRoot)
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

func runDaemon(socketPath, readyFile, pluginName, pluginIdx, bundleSrc, optDir, runtimeRoot, dataRoot, containerdSock, lxcfsRoot string) int {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(64 << 20)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}

	if err := installHostBundle(bundleSrc, optDir); err != nil {
		log.Printf("Failed to install host bundle into %s: %v", optDir, err)
		return 1
	}
	if err := nri.EnsureSharedRuntimeRoot(runtimeRoot); err != nil {
		log.Printf("Failed to prepare shared runtime root %s: %v", runtimeRoot, err)
		return 1
	}
	emptyDir := filepath.Join(runtimeRoot, "empty")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		log.Printf("Failed to prepare empty reaper jail dir %s: %v", emptyDir, err)
		return 1
	}
	_ = os.Chmod(emptyDir, 0o555)
	if err := nri.EnsureSharedRuntimeRoot(dataRoot); err != nil {
		log.Printf("Failed to prepare shared data root %s: %v", dataRoot, err)
		return 1
	}
	log.Printf("Installed docker-nri bundle optDir=%s runtimeRoot=%s version=%s", optDir, runtimeRoot, version)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	defer func() { _ = os.Remove(readyFile) }()

	p := &nri.Plugin{
		HostOptDir:     optDir,
		RuntimeRoot:    runtimeRoot,
		DataRoot:       dataRoot,
		ContainerdSock: containerdSock,
		LXCFSRoot:      lxcfsRoot,
		SelfBin:        filepath.Join(optDir, "bin", "docker-nri"),
		Logf:           log.Printf,
	}

	for {
		_ = os.Remove(readyFile)
		closed := make(chan struct{})
		var closeOnce sync.Once
		s, err := stub.New(p,
			stub.WithPluginName(pluginName),
			stub.WithPluginIdx(pluginIdx),
			stub.WithSocketPath(socketPath),
			stub.WithOnClose(func() {
				log.Printf("NRI connection closed; will reconnect")
				closeOnce.Do(func() { close(closed) })
			}),
		)
		if err != nil {
			log.Printf("Failed to create NRI stub: %v", err)
			if !sleepOrDone(ctx, 2*time.Second) {
				p.CloseListenersGracefully()
				return 0
			}
			continue
		}

		if err := s.Start(ctx); err != nil {
			log.Printf("Failed to connect to NRI socket %s: %v", socketPath, err)
			if !sleepOrDone(ctx, 2*time.Second) {
				p.CloseListenersGracefully()
				return 0
			}
			continue
		}

		if err := os.WriteFile(readyFile, []byte(version+"\n"), 0o644); err != nil {
			log.Printf("Warning: could not write readiness file %s: %v", readyFile, err)
		}
		log.Printf("Connected to containerd NRI socket=%s plugin=%s-%s", socketPath, pluginIdx, pluginName)

		select {
		case <-ctx.Done():
			_ = os.Remove(readyFile)
			s.Stop()
			s.Wait()
			p.CloseListenersGracefully()
			log.Printf("Shut down docker-nri cleanly (live Pod daemons preserved)")
			return 0
		case <-closed:
			_ = os.Remove(readyFile)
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
