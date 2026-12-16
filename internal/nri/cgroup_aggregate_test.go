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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCgFile(t *testing.T, dir, file, val string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), []byte(val+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readCgFile(t *testing.T, dir, file string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

func TestSyncPodCgroupLimitsManagedAggregatesSiblings(t *testing.T) {
	t.Parallel()

	const (
		gi     = int64(1) << 30
		podRel = "/kubepods.slice/pod-agg.slice"
		mainCg = podRel + "/main.scope"
		sideCg = podRel + "/side.scope"
		unmgd  = podRel + "/istio.scope"
	)
	setup := func(t *testing.T, podMem, podCPU string) (cgRoot, podDir, dockerDir string) {
		cgRoot = t.TempDir()
		podDir = filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"))
		dockerDir = filepath.Join(podDir, "docker")
		writeCgFile(t, podDir, "memory.max", podMem)
		writeCgFile(t, podDir, "cpu.max", podCPU)
		writeCgFile(t, podDir, "pids.max", "max")
		main := filepath.Join(cgRoot, strings.TrimPrefix(mainCg, "/"))
		side := filepath.Join(cgRoot, strings.TrimPrefix(sideCg, "/"))
		other := filepath.Join(cgRoot, strings.TrimPrefix(unmgd, "/"))
		writeCgFile(t, main, "memory.max", "2147483648")  // 2Gi
		writeCgFile(t, main, "cpu.max", "200000 100000")  // 2 cores
		writeCgFile(t, side, "memory.max", "1073741824")  // 1Gi
		writeCgFile(t, side, "cpu.max", "50000 50000")    // 1 core, other period
		writeCgFile(t, other, "memory.max", "536870912")  // unmanaged: ignored
		writeCgFile(t, other, "cpu.max", "100000 100000") // unmanaged: ignored
		return cgRoot, podDir, dockerDir
	}

	t.Run("sum within pod limit", func(t *testing.T) {
		t.Parallel()
		cgRoot, _, dockerDir := setup(t, "8589934592", "800000 100000")
		if err := SyncPodCgroupLimitsManaged(cgRoot, podRel, mainCg, []string{mainCg, sideCg, mainCg}, nil, 0); err != nil {
			t.Fatal(err)
		}
		if got, want := readCgFile(t, dockerDir, "memory.max"), "3221225472"; got != want {
			t.Fatalf("docker memory.max = %s, want %s (2Gi+1Gi)", got, want)
		}
		if got, want := readCgFile(t, dockerDir, "cpu.max"), "300000 100000"; got != want {
			t.Fatalf("docker cpu.max = %q, want %q (2+1 cores)", got, want)
		}
	})

	t.Run("capped at pod limit", func(t *testing.T) {
		t.Parallel()
		cgRoot, _, dockerDir := setup(t, "2684354560", "250000 100000") // 2.5Gi, 2.5 cores
		if err := SyncPodCgroupLimitsManaged(cgRoot, podRel, mainCg, []string{sideCg}, nil, 0); err != nil {
			t.Fatal(err)
		}
		if got, want := readCgFile(t, dockerDir, "memory.max"), "2684354560"; got != want {
			t.Fatalf("docker memory.max = %s, want pod cap %s", got, want)
		}
		if got, want := readCgFile(t, dockerDir, "cpu.max"), "250000 100000"; got != want {
			t.Fatalf("docker cpu.max = %q, want pod cap %q", got, want)
		}
	})

	t.Run("any unlimited yields max or pod cap", func(t *testing.T) {
		t.Parallel()
		cgRoot, podDir, dockerDir := setup(t, "max", "max 100000")
		writeCgFile(t, filepath.Join(podDir, "side.scope"), "memory.max", "max")
		writeCgFile(t, filepath.Join(podDir, "side.scope"), "cpu.max", "max 100000")
		if err := SyncPodCgroupLimitsManaged(cgRoot, podRel, mainCg, []string{mainCg, sideCg}, nil, 0); err != nil {
			t.Fatal(err)
		}
		if got := readCgFile(t, dockerDir, "memory.max"); got != "max" {
			t.Fatalf("docker memory.max = %s, want max", got)
		}
		if got := readCgFile(t, dockerDir, "cpu.max"); !strings.HasPrefix(got, "max ") {
			t.Fatalf("docker cpu.max = %q, want max", got)
		}

		// Pod limited: unlimited sibling collapses to the pod cap.
		writeCgFile(t, podDir, "memory.max", "4294967296")
		writeCgFile(t, podDir, "cpu.max", "400000 100000")
		if err := SyncPodCgroupLimitsManaged(cgRoot, podRel, mainCg, []string{mainCg, sideCg}, nil, 0); err != nil {
			t.Fatal(err)
		}
		if got := readCgFile(t, dockerDir, "memory.max"); got != "4294967296" {
			t.Fatalf("docker memory.max = %s, want pod cap 4Gi", got)
		}
		if got := readCgFile(t, dockerDir, "cpu.max"); got != "400000 100000" {
			t.Fatalf("docker cpu.max = %q, want pod cap", got)
		}
	})

	t.Run("res overrides primary", func(t *testing.T) {
		t.Parallel()
		cgRoot, _, dockerDir := setup(t, "17179869184", "1600000 100000")
		res := newTestLinuxResources(4*gi, 400000, 100000, 0)
		if err := SyncPodCgroupLimitsManaged(cgRoot, podRel, mainCg, []string{mainCg, sideCg}, res, 0); err != nil {
			t.Fatal(err)
		}
		if got, want := readCgFile(t, dockerDir, "memory.max"), "5368709120"; got != want {
			t.Fatalf("docker memory.max = %s, want %s (4Gi res + 1Gi)", got, want)
		}
		if got, want := readCgFile(t, dockerDir, "cpu.max"), "500000 100000"; got != want {
			t.Fatalf("docker cpu.max = %q, want %q", got, want)
		}
	})

	t.Run("single managed keeps legacy behaviour", func(t *testing.T) {
		t.Parallel()
		cgRoot, _, dockerDir := setup(t, "8589934592", "800000 100000")
		if err := SyncPodCgroupLimitsWithCap(cgRoot, podRel, mainCg, nil, 0); err != nil {
			t.Fatal(err)
		}
		if got := readCgFile(t, dockerDir, "memory.max"); got != "2147483648" {
			t.Fatalf("docker memory.max = %s, want main container 2Gi", got)
		}
	})

	t.Run("unbounded sibling prevents podDir clamp in Prepare and Sync", func(t *testing.T) {
		t.Parallel()
		cgRoot, podDir, dockerDir := setup(t, "max", "max 100000")
		writeCgFile(t, podDir, "pids.max", "max")
		writeCgFile(t, filepath.Join(podDir, "main.scope"), "pids.max", "2048")
		// Sibling container exists with "max" (unbounded) limits; podDir must never be clamped
		// to main.scope's single-container limits, whereas dockerDir receives main's fallback cap.
		writeCgFile(t, filepath.Join(podDir, "side.scope"), "memory.max", "max")
		writeCgFile(t, filepath.Join(podDir, "side.scope"), "cpu.max", "max 100000")
		writeCgFile(t, filepath.Join(podDir, "side.scope"), "pids.max", "max")

		if _, err := PreparePodCgroupsWithLimit(cgRoot, podRel, mainCg, 4096); err != nil {
			t.Fatalf("PreparePodCgroupsWithLimit: %v", err)
		}
		if got := readCgFile(t, podDir, "memory.max"); got != "max" {
			t.Fatalf("Prepare clamped podDir memory.max = %s, want max when sibling exists", got)
		}
		if got := readCgFile(t, podDir, "cpu.max"); !strings.HasPrefix(got, "max") {
			t.Fatalf("Prepare clamped podDir cpu.max = %q, want max when sibling exists", got)
		}
		if got := readCgFile(t, podDir, "pids.max"); got != "max" {
			t.Fatalf("Prepare clamped podDir pids.max = %s, want max when sibling exists", got)
		}
		if got := readCgFile(t, dockerDir, "memory.max"); got != "2147483648" {
			t.Fatalf("Prepare dockerDir memory.max = %s, want 2147483648", got)
		}

		res := newTestLinuxResources(3*gi, 300000, 100000, 1024)
		if err := SyncPodCgroupLimitsWithCap(cgRoot, podRel, mainCg, res, 4096); err != nil {
			t.Fatalf("SyncPodCgroupLimitsWithCap: %v", err)
		}
		if got := readCgFile(t, podDir, "memory.max"); got != "max" {
			t.Fatalf("Sync clamped podDir memory.max = %s, want max when sibling exists", got)
		}
		if got := readCgFile(t, podDir, "cpu.max"); !strings.HasPrefix(got, "max") {
			t.Fatalf("Sync clamped podDir cpu.max = %q, want max when sibling exists", got)
		}
		if got := readCgFile(t, podDir, "pids.max"); got != "max" {
			t.Fatalf("Sync clamped podDir pids.max = %s, want max when sibling exists", got)
		}
		if got := readCgFile(t, dockerDir, "memory.max"); got != "3221225472" {
			t.Fatalf("Sync dockerDir memory.max = %s, want 3221225472", got)
		}
	})
}
