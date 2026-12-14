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

package nri

import (
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveReachableMirrorsSkipsLoopback(t *testing.T) {
	t.Parallel()
	mirrors, insecure := resolveReachableMirrors([]string{
		"http://127.0.0.1:5000",
		"http://localhost:5000",
		"http://[::1]:5000",
		"https://registry-1.docker.io",
		"https://cr.example.com/v2/proxy/docker.io",
		"http://10.0.0.5:5000",
		"https://mirror.example.com",
		"ftp://bad.example.com",
	})
	if want := []string{"http://10.0.0.5:5000", "https://mirror.example.com"}; !slices.Equal(mirrors, want) {
		t.Fatalf("mirrors = %v, want %v", mirrors, want)
	}
	if want := []string{"10.0.0.5:5000"}; !slices.Equal(insecure, want) {
		t.Fatalf("insecure = %v, want %v", insecure, want)
	}
}

func TestBuildDockerdEnvWhitelist(t *testing.T) {
	t.Parallel()
	parent := []string{
		"TZ=UTC", "LANG=C.UTF-8", "LC_ALL=C", "SECRET_TOKEN=x",
		"KUBERNETES_SERVICE_HOST=10.0.0.1", "GOGC=off", "HTTP_PROXY=http://parent",
	}
	pol := Policy{
		PodKey:           "pod-1",
		MemoryLimitBytes: 1000,
		ProxyEnv:         []string{"HTTPS_PROXY=http://pod-proxy", "EVIL=1"},
	}
	env := buildDockerdEnv(parent, pol, "/run/x/private/policy.json", "/run/docker-nri", "/opt/docker-nri")
	has := func(kv string) bool { return slices.Contains(env, kv) }
	for _, want := range []string{"TZ=UTC", "LANG=C.UTF-8", "LC_ALL=C", "GOGC=100", "GOMEMLIMIT=800", "HTTPS_PROXY=http://pod-proxy", "DOCKER_NRI_POD_KEY=pod-1"} {
		if !has(want) {
			t.Fatalf("env missing %q: %v", want, env)
		}
	}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case "SECRET_TOKEN", "KUBERNETES_SERVICE_HOST", "EVIL", "HTTP_PROXY":
			t.Fatalf("non-whitelisted %q leaked: %v", kv, env)
		}
		if kv == "GOGC=off" {
			t.Fatalf("parent GOGC overrode dockerd tuning: %v", env)
		}
	}
	env = buildDockerdEnv(nil, Policy{PodKey: "p"}, "/p", "/r", "/o")
	for _, kv := range env {
		if strings.HasPrefix(kv, "GOMEMLIMIT=") {
			t.Fatalf("GOMEMLIMIT set without memory limit: %v", env)
		}
	}
}

func TestWatchProcessExit(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	ticks, ok := ReadProcessStartTicks("/proc", pid)
	if !ok {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("ReadProcessStartTicks failed")
	}

	if _, err := WatchProcessExit(pid, ticks+1, func() {}); err == nil {
		t.Fatal("WatchProcessExit must reject a starttime mismatch")
	}

	var fired atomic.Int32
	done := make(chan struct{})
	stop, err := WatchProcessExit(pid, ticks, func() {
		fired.Add(1)
		close(done)
	})
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Skipf("pidfd unavailable: %v", err)
	}
	defer stop()
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("onExit not called after process exit")
	}
	stop()
	if n := fired.Load(); n != 1 {
		t.Fatalf("onExit called %d times", n)
	}

	// stop() before exit suppresses onExit.
	cmd2 := exec.Command("sleep", "30")
	if err := cmd2.Start(); err != nil {
		t.Fatal(err)
	}
	var fired2 atomic.Int32
	stop2, err := WatchProcessExit(cmd2.Process.Pid, 0, func() { fired2.Add(1) })
	if err != nil {
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
		t.Fatal(err)
	}
	stop2()
	stop2()
	_ = cmd2.Process.Kill()
	_ = cmd2.Wait()
	time.Sleep(100 * time.Millisecond)
	if n := fired2.Load(); n != 0 {
		t.Fatalf("onExit called %d times after stop", n)
	}
}

func TestTerminateProcessPidfd(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("start sleep: %v", err)
	}
	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }()
	TerminateProcess(cmd.Process.Pid, 2*time.Second)
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("TerminateProcess did not terminate the child")
	}
}
