//go:build linux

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

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/adaptation"
	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/docker-nri/internal/nri"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// unixRelay forwards Unix-socket connections so tests can abruptly sever active
// plugin connections (simulating containerd process exit/restart, since
// adaptation.Stop does not close already-accepted external plugin sockets).
type unixRelay struct {
	mu    sync.Mutex
	ln    net.Listener
	conns []net.Conn
}

func startUnixRelay(t *testing.T, listenPath, targetPath string) *unixRelay {
	t.Helper()
	_ = os.Remove(listenPath)
	ln, err := net.Listen("unix", listenPath)
	if err != nil {
		t.Fatalf("listen relay %s: %v", listenPath, err)
	}
	r := &unixRelay{ln: ln}
	go func() {
		for {
			c1, err := ln.Accept()
			if err != nil {
				return
			}
			c2, err := net.Dial("unix", targetPath)
			if err != nil {
				_ = c1.Close()
				continue
			}
			r.mu.Lock()
			r.conns = append(r.conns, c1, c2)
			r.mu.Unlock()
			go func() { _, _ = io.Copy(c2, c1); _ = c2.Close() }()
			go func() { _, _ = io.Copy(c1, c2); _ = c1.Close() }()
		}
	}()
	return r
}

func (r *unixRelay) Stop() {
	r.mu.Lock()
	ln := r.ln
	conns := r.conns
	r.conns = nil
	r.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestE2EDaemonBinaryLinuxBundleInstallReconnectAndGracefulShutdown(t *testing.T) {
	// EnsureSharedRuntimeRoot requires mount(2) privileges (CAP_SYS_ADMIN / root).
	// Skip gracefully only if running unprivileged without mount capability.
	work := newShortTempDir(t, "dnri-bin-*")
	probeDir := filepath.Join(work, "probe-mnt")
	if err := nri.EnsureSharedRuntimeRoot(probeDir); err != nil {
		t.Skipf("EnsureSharedRuntimeRoot unavailable in this container (requires mount capability): %v", err)
	}
	nri.UnmountSubtree(probeDir)

	nriSock := filepath.Join(work, "nri.sock")
	nriBackendSock := filepath.Join(work, "nri-backend.sock")
	ctrdSock := filepath.Join(work, "ctrd.sock")
	optDir := filepath.Join(work, "opt")
	bundleSrc := filepath.Join(work, "bundle")
	runtimeRoot := filepath.Join(work, "run")
	dataRoot := filepath.Join(work, "data")
	emptyPlug := filepath.Join(work, "empty-plugins")
	for _, d := range []string{
		filepath.Join(bundleSrc, "client", "bin"),
		filepath.Join(optDir, "bin"),
		runtimeRoot, dataRoot, emptyPlug,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bundleSrc, "client", "bin", "docker"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Legacy v0.3 ctr binary that installHostBundle must clean up.
	if err := os.WriteFile(filepath.Join(optDir, "bin", "ctr"), []byte("legacy"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		nri.UnmountSubtree(runtimeRoot)
		nri.UnmountSubtree(dataRoot)
	})

	// Seed an orphaned containerd namespace and orphaned disk pod state to verify
	// Synchronize sweeps both on daemon startup.
	ctrd := newMockContainerdServer(t, ctrdSock)
	ctrd.SeedNamespace("docker-nri-orphan-ghost", &mockContainerdNS{
		Containers: []string{"c1"},
	})
	orphanKey := "orphan-disk-pod"
	orphanPriv := filepath.Join(runtimeRoot, orphanKey, "private")
	orphanData := filepath.Join(dataRoot, orphanKey)
	_ = os.MkdirAll(orphanPriv, 0o700)
	_ = os.MkdirAll(orphanData, 0o700)
	orphanPol := nri.Policy{
		PodKey:       orphanKey,
		PodNamespace: "default",
		PodName:      "ghost",
		WorkloadPID:  999999,
		PrivateDir:   orphanPriv,
		DataDir:      orphanData,
	}
	polBytes, _ := json.Marshal(orphanPol)
	stBytes, _ := json.Marshal(nri.PodState{PodKey: orphanKey, NeverSpawned: true})
	_ = os.WriteFile(filepath.Join(orphanPriv, "policy.json"), polBytes, 0o600)
	_ = os.WriteFile(filepath.Join(orphanPriv, "state.json"), stBytes, 0o600)

	startNRI := func() (*adaptation.Adaptation, *unixRelay) {
		_ = os.Remove(nriBackendSock)
		rt, err := adaptation.New("e2e-linux-ctrd", "2.0.5",
			func(ctx context.Context, cb adaptation.SyncCB) error {
				_, err := cb(ctx, nil, nil)
				return err
			},
			func(_ context.Context, _ []*api.ContainerUpdate) ([]*api.ContainerUpdate, error) {
				return nil, nil
			},
			adaptation.WithSocketPath(nriBackendSock),
			adaptation.WithPluginPath(emptyPlug),
			adaptation.WithPluginConfigPath(emptyPlug),
		)
		if err != nil {
			t.Fatalf("adaptation.New: %v", err)
		}
		if err := rt.Start(); err != nil {
			t.Fatalf("adaptation.Start: %v", err)
		}
		relay := startUnixRelay(t, nriSock, nriBackendSock)
		return rt, relay
	}
	rt, relay := startNRI()
	defer func() {
		if relay != nil {
			relay.Stop()
		}
		if rt != nil {
			rt.Stop()
		}
	}()

	healthPort := reserveFreeTCPPort(t)
	metricsPort := reserveFreeTCPPort(t)
	cfgPath := filepath.Join(work, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"logging": {"level": "info", "format": "json"},
		"audit": {"enabled": true},
		"metrics": {"addr": "127.0.0.1:%d", "healthAddr": "127.0.0.1:%d"}
	}`, metricsPort, healthPort)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	daemonCmd := exec.Command(e2eBinPath,
		"--socket-path="+nriSock,
		"--containerd-sock="+ctrdSock,
		"--opt-dir="+optDir,
		"--bundle-src="+bundleSrc,
		"--runtime-root="+runtimeRoot,
		"--data-root="+dataRoot,
		"--lxcfs-root=-",
		"--config-file="+cfgPath,
	)
	var daemonLogs syncBuffer
	daemonCmd.Stderr = &daemonLogs
	if err := daemonCmd.Start(); err != nil {
		t.Fatalf("start docker-nri daemon: %v", err)
	}
	daemonDone := make(chan error, 1)
	go func() { daemonDone <- daemonCmd.Wait() }()
	t.Cleanup(func() {
		if daemonCmd.Process != nil {
			_ = daemonCmd.Process.Signal(syscall.SIGKILL)
		}
	})

	healthURL := fmt.Sprintf("http://127.0.0.1:%d", healthPort)
	metricsURL := fmt.Sprintf("http://127.0.0.1:%d/metrics", metricsPort)
	httpStatus := func(u string) int {
		cli := &http.Client{Timeout: 1 * time.Second}
		resp, err := cli.Get(u)
		if err != nil {
			return 0
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Wait for /readyz == 200 after NRI Synchronize.
	waitForCondition(t, 10*time.Second, "docker-nri daemon /readyz == 200", func() bool {
		return httpStatus(healthURL+"/readyz") == http.StatusOK
	})
	if code := httpStatus(healthURL + "/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz = %d, want 200", code)
	}

	// Verify bundle installation & legacy ctr removal & .bundle-stamp.
	for _, rel := range []string{"bin/docker-nri", "bin/docker-nri-runc", "shim-bin/runc", "shim-bin/buildkit-runc", "client/bin/docker", ".bundle-stamp"} {
		if _, err := os.Stat(filepath.Join(optDir, rel)); err != nil {
			t.Fatalf("missing installed path %s: %v", rel, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(optDir, "bin", "ctr")); !os.IsNotExist(err) {
		t.Fatalf("legacy bin/ctr should have been removed: %v", err)
	}

	// Verify Synchronize swept BOTH orphaned disk pod state AND orphaned containerd namespace!
	waitForCondition(t, 5*time.Second, "orphan disk pod swept", func() bool {
		_, err := os.Stat(filepath.Join(runtimeRoot, orphanKey))
		return os.IsNotExist(err)
	})
	if ctrd.HasNamespace("docker-nri-orphan-ghost") {
		t.Fatal("orphan containerd namespace docker-nri-orphan-ghost was not swept")
	}

	// Verify Prometheus /metrics exposition.
	mResp, err := http.Get(metricsURL)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if !strings.Contains(string(mBody), `docker_nri_build_info{version="e2e-test"} 1`) ||
		!strings.Contains(string(mBody), `docker_nri_orphan_cleanups_total 2`) {
		t.Fatalf("unexpected /metrics output:\n%s", mBody)
	}

	// Simulate containerd NRI disconnect -> /readyz MUST flip 503, then recover to 200 on reconnect!
	relay.Stop()
	relay = nil
	rt.Stop()
	rt = nil
	waitForCondition(t, 5*time.Second, "/readyz flips 503 on NRI disconnect", func() bool {
		return httpStatus(healthURL+"/readyz") == http.StatusServiceUnavailable
	})
	rt, relay = startNRI()
	waitForCondition(t, 10*time.Second, "/readyz recovers 200 after NRI reconnect", func() bool {
		return httpStatus(healthURL+"/readyz") == http.StatusOK
	})

	// Send SIGTERM -> daemon must exit cleanly with code 0.
	if err := daemonCmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM daemon: %v", err)
	}
	select {
	case err := <-daemonDone:
		if err != nil {
			t.Fatalf("daemon exited with non-zero on SIGTERM: %v\nlogs:\n%s", err, daemonLogs.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("daemon did not exit cleanly within 10s after SIGTERM\nlogs:\n%s", daemonLogs.String())
	}
}
