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
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestE2EMirrorProxyLinuxSubprocessLifecycleAndParentDeathCleanup(t *testing.T) {
	mirrors := map[string]nri.MirrorTarget{
		"nvcr.io": {Scheme: "https", Host: "cr.mirror.local:7443", PathPrefix: "proxy/nvcr.io"},
	}
	caCert, caKey, err := nri.GenerateEphemeralMirrorCA(mirrors)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Regression test under -race: SpawnMirrorProxy error path must not race rawCfg clear.
	if _, err := nri.SpawnMirrorProxy("/bin/false", nri.MirrorProxyConfig{
		CACertPEM:  caCert,
		CAKeyPEM:   caKey,
		ProxyToken: "race-check-token",
		Mirrors:    mirrors,
	}); err == nil {
		t.Fatal("expected SpawnMirrorProxy(/bin/false) to fail")
	}

	// 2. Spawn a real `docker-nri --mirror-proxy` child process with a dummy parent
	// process so we can verify auth enforcement, blind CONNECT tunneling, AND
	// automatic orphan cleanup via pidfd/Pdeathsig when the parent dies!
	parentCmd := exec.Command("sleep", "60")
	if err := parentCmd.Start(); err != nil {
		t.Fatalf("start dummy parent: %v", err)
	}
	t.Cleanup(func() {
		if parentCmd.Process != nil {
			_ = parentCmd.Process.Kill()
			_ = parentCmd.Wait()
		}
	})
	parentPID := parentCmd.Process.Pid
	parentTicks, ok := nri.ReadProcessStartTicks("/proc", parentPID)
	if !ok {
		t.Fatalf("ReadProcessStartTicks(%d) failed", parentPID)
	}

	cfg := nri.MirrorProxyConfig{
		CACertPEM:        caCert,
		CAKeyPEM:         caKey,
		ProxyToken:       "subproc-secret-tok",
		Mirrors:          mirrors,
		Fallback:         true,
		ParentPID:        parentPID,
		ParentStartTicks: parentTicks,
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	child := exec.Command(e2eBinPath, "--mirror-proxy")
	child.ExtraFiles = []*os.File{cfgR, readyW}
	if err := child.Start(); err != nil {
		t.Fatalf("start --mirror-proxy: %v", err)
	}
	_ = cfgR.Close()
	_ = readyW.Close()

	if _, err := cfgW.Write(rawCfg); err != nil {
		t.Fatalf("write cfg pipe: %v", err)
	}
	_ = cfgW.Close()

	portRaw, err := io.ReadAll(io.LimitReader(readyR, 64))
	_ = readyR.Close()
	if err != nil {
		t.Fatalf("read ready pipe: %v", err)
	}
	port, err := nri.ParseMirrorProxyPort(string(portRaw))
	if err != nil {
		t.Fatalf("ParseMirrorProxyPort(%q): %v", portRaw, err)
	}
	proxyBase := fmt.Sprintf("http://127.0.0.1:%d", port)

	// Unauthenticated request returns 407.
	resp, err := http.Get(proxyBase)
	if err != nil {
		t.Fatalf("GET mirror-proxy without auth: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated status = %d, want 407", resp.StatusCode)
	}

	// Authorized blind CONNECT tunnel to a local non-mirrored TLS server works end-to-end.
	targetTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "TUNNEL-OK")
	}))
	defer targetTLS.Close()

	proxyURL, _ := url.Parse(proxyBase)
	proxyURL.User = url.UserPassword("docker-nri", "subproc-secret-tok")
	tunCli := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	rTun, err := tunCli.Get(targetTLS.URL)
	if err != nil {
		t.Fatalf("blind CONNECT via real --mirror-proxy: %v", err)
	}
	tunBody, _ := io.ReadAll(rTun.Body)
	_ = rTun.Body.Close()
	if rTun.StatusCode != http.StatusOK || string(tunBody) != "TUNNEL-OK" {
		t.Fatalf("blind CONNECT resp = %d %q, want 200 TUNNEL-OK", rTun.StatusCode, tunBody)
	}

	// Kill parent process -> --mirror-proxy MUST exit automatically via pidfd watcher (zero orphan process)!
	childDone := make(chan error, 1)
	go func() { childDone <- child.Wait() }()

	if err := parentCmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("kill dummy parent: %v", err)
	}
	_ = parentCmd.Wait()

	select {
	case err := <-childDone:
		if err != nil {
			t.Fatalf("--mirror-proxy exited with error on parent death: %v", err)
		}
	case <-time.After(5 * time.Second):
		_ = child.Process.Kill()
		t.Fatalf("--mirror-proxy pid=%d stayed alive after parent death (orphan leak)", child.Process.Pid)
	}

	// Port must no longer be listening.
	if conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("mirror-proxy port %d still accepting connections after exit", port)
	}
}
