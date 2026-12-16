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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scclabs/docker-nri/internal/nri"
)

func hasMountUnder(t *testing.T, prefix string) bool {
	t.Helper()
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatalf("read /proc/self/mountinfo: %v", err)
	}
	cleanPfx := filepath.Clean(prefix)
	for line := range strings.SplitSeq(string(raw), "\n") {
		_, mp, _, _, ok := nri.ParseMountInfoLine(line)
		if !ok {
			continue
		}
		if mp == cleanPfx || strings.HasPrefix(mp, cleanPfx+"/") {
			return true
		}
	}
	return false
}

func TestE2ELinuxKernelMountStagingAndZeroMountLeak(t *testing.T) {
	work := newShortTempDir(t, "dnri-kern-*")
	runtimeRoot := filepath.Join(work, "run")
	if err := nri.EnsureSharedRuntimeRoot(runtimeRoot); err != nil {
		t.Skipf("Linux mount capabilities unavailable in this environment: %v", err)
	}
	t.Cleanup(func() {
		nri.UnmountSubtree(runtimeRoot)
	})

	// 1. PrepareGuestClientMounts mounts a 64k nosuid,nodev,noexec tmpfs and creates bin/cli-plugins.
	optDir := filepath.Join(work, "opt")
	for _, d := range []string{
		filepath.Join(optDir, "client", "bin"),
		filepath.Join(optDir, "client", "cli-plugins"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	guestDir := filepath.Join(runtimeRoot, "pod-k1", "guest")
	if err := os.MkdirAll(guestDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := nri.PrepareGuestClientMounts(optDir, guestDir); err != nil {
		t.Fatalf("PrepareGuestClientMounts: %v", err)
	}
	if !hasMountUnder(t, guestDir) {
		t.Fatalf("expected tmpfs mount at %s in /proc/self/mountinfo", guestDir)
	}
	for _, sub := range []string{"bin", "cli-plugins"} {
		if fi, err := os.Stat(filepath.Join(guestDir, sub)); err != nil || !fi.IsDir() {
			t.Fatalf("expected %s dir under guestDir: err=%v", sub, err)
		}
	}

	// 2. Real openat2 + open_tree + move_mount bind staging & unstaging.
	selfPID := os.Getpid()
	selfTicks, ok := nri.ReadProcessStartTicks("/proc", selfPID)
	if !ok || selfTicks == 0 {
		t.Fatalf("ReadProcessStartTicks(%d) failed", selfPID)
	}
	srcDir := filepath.Join(work, "workload-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("kernel-stage-ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	bindsDir := filepath.Join(runtimeRoot, "pod-k1", "private", "binds", "main")
	if err := os.MkdirAll(bindsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	key, stagePath, newlyMounted, err := nri.StageContainerBind(nri.BindStageRequest{
		WorkloadPID:        selfPID,
		WorkloadStartTicks: selfTicks,
		BindsDir:           bindsDir,
		RawSrc:             srcDir,
		Forbidden:          []string{"/run/docker"},
		HostForbidden:      []string{"/opt/docker-nri", "/var/lib/docker-nri", runtimeRoot},
		UID:                0,
		GID:                0,
		ReadOnly:           false,
	})
	if err != nil {
		t.Fatalf("StageContainerBind(positive) failed: %v", err)
	}
	if key == "" || !newlyMounted || !hasMountUnder(t, stagePath) {
		t.Fatalf("StageContainerBind returned key=%q newly=%v mounted=%v", key, newlyMounted, hasMountUnder(t, stagePath))
	}
	// Verify file visible through staged bind mount and bidirectional writes work!
	got, err := os.ReadFile(filepath.Join(stagePath, "hello.txt"))
	if err != nil || string(got) != "kernel-stage-ok" {
		t.Fatalf("read via staged bind: got=%q err=%v", got, err)
	}
	if err := os.WriteFile(filepath.Join(stagePath, "reply.txt"), []byte("from-inner"), 0o644); err != nil {
		t.Fatalf("write via staged bind: %v", err)
	}
	if gotReply, err := os.ReadFile(filepath.Join(srcDir, "reply.txt")); err != nil || string(gotReply) != "from-inner" {
		t.Fatalf("reply not visible in workload source: got=%q err=%v", gotReply, err)
	}

	// UnmountStagedBind detaches the mount completely with zero leak!
	if err := nri.UnmountStagedBind(stagePath); err != nil {
		t.Fatalf("UnmountStagedBind: %v", err)
	}
	if hasMountUnder(t, stagePath) {
		t.Fatalf("staged bind %s still mounted after UnmountStagedBind", stagePath)
	}

	// 3. Negative security rejections via real kernel openat2/fstatfs checks (must leave zero mounts!).
	symlinkToEtc := filepath.Join(work, "link-to-etc")
	if err := os.Symlink("/etc", symlinkToEtc); err != nil {
		t.Fatal(err)
	}
	symlinkToForbidden := filepath.Join(work, "link-to-forbidden")
	forbiddenReal := filepath.Join(work, "secret-platform")
	_ = os.MkdirAll(forbiddenReal, 0o755)
	if err := os.Symlink(forbiddenReal, symlinkToForbidden); err != nil {
		t.Fatal(err)
	}

	negCases := []struct {
		name string
		req  nri.BindStageRequest
	}{
		{
			name: "pseudo-fs /proc rejected",
			req: nri.BindStageRequest{
				WorkloadPID: selfPID, WorkloadStartTicks: selfTicks, BindsDir: bindsDir,
				RawSrc: "/proc",
			},
		},
		{
			name: "pseudo-fs /sys rejected",
			req: nri.BindStageRequest{
				WorkloadPID: selfPID, WorkloadStartTicks: selfTicks, BindsDir: bindsDir,
				RawSrc: "/sys",
			},
		},
		{
			name: "symlink to forbidden prefix rejected post-openat2",
			req: nri.BindStageRequest{
				WorkloadPID: selfPID, WorkloadStartTicks: selfTicks, BindsDir: bindsDir,
				RawSrc:    symlinkToForbidden,
				Forbidden: []string{forbiddenReal},
			},
		},
		{
			name: "non-root RW symlink to /etc rejected",
			req: nri.BindStageRequest{
				WorkloadPID: selfPID, WorkloadStartTicks: selfTicks, BindsDir: bindsDir,
				RawSrc:   symlinkToEtc,
				UID:      1000,
				GID:      1000,
				ReadOnly: false,
			},
		},
		{
			name: "host-forbidden runtimeRoot rejected",
			req: nri.BindStageRequest{
				WorkloadPID: selfPID, WorkloadStartTicks: selfTicks, BindsDir: bindsDir,
				RawSrc:        guestDir,
				HostForbidden: []string{runtimeRoot},
			},
		},
		{
			name: "recycled workload PID starttime mismatch rejected",
			req: nri.BindStageRequest{
				WorkloadPID: selfPID, WorkloadStartTicks: selfTicks + 77777, BindsDir: bindsDir,
				RawSrc: srcDir,
			},
		},
	}
	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, sp, _, err := nri.StageContainerBind(tc.req); err == nil {
				_ = nri.UnmountStagedBind(sp)
				t.Fatalf("StageContainerBind(%s) unexpectedly succeeded -> %s", tc.name, sp)
			}
			if hasMountUnder(t, bindsDir) {
				t.Fatalf("rejected StageContainerBind(%s) leaked mount under %s", tc.name, bindsDir)
			}
		})
	}

	// 4. Real StagePodShm + full UnmountSubtree cleanup -> ZERO mounts left anywhere under runtimeRoot!
	privDir := filepath.Join(runtimeRoot, "pod-k1", "private")
	if err := nri.StagePodShm(selfPID, selfTicks, privDir); err != nil {
		t.Fatalf("StagePodShm: %v", err)
	}
	nri.UnmountSubtree(runtimeRoot)
	if hasMountUnder(t, runtimeRoot) {
		t.Fatalf("UnmountSubtree leaked mounts under %s", runtimeRoot)
	}
}

func TestE2ELinuxKernelPidfdWatchAndTerminateProcess(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep: %v", err)
	}
	reaped := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(reaped)
	}()
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-reaped
	})

	if !nri.ProcessAlive(pid) {
		t.Fatalf("ProcessAlive(%d) = false for live sleep", pid)
	}
	ticks, ok := nri.ReadProcessStartTicks("/proc", pid)
	if !ok || ticks == 0 {
		t.Fatalf("ReadProcessStartTicks(%d) failed", pid)
	}
	// Recycled/wrong ticks must fail to arm watcher!
	if stopBad, err := nri.WatchProcessExit(pid, ticks+12345, func() {}); err == nil {
		stopBad()
		t.Fatal("WatchProcessExit accepted mismatched startTicks")
	}

	var exitNotified atomic.Bool
	stopWatch, err := nri.WatchProcessExit(pid, ticks, func() {
		exitNotified.Store(true)
	})
	if err != nil {
		t.Fatalf("WatchProcessExit(%d): %v", pid, err)
	}
	defer stopWatch()

	// TerminateProcess uses pidfd_send_signal(SIGTERM) -> child exits promptly & watcher fires!
	nri.TerminateProcess(pid, 3*time.Second)
	<-reaped

	waitForCondition(t, 3*time.Second, "pidfd WatchProcessExit callback fired", func() bool {
		return exitNotified.Load()
	})
	if nri.ProcessAlive(pid) {
		t.Fatalf("ProcessAlive(%d) = true after termination and reap", pid)
	}
}
