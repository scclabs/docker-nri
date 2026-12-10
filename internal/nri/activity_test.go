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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadDockerCgroupActivity(t *testing.T) {
	cgRoot := t.TempDir()
	podCg := "/kubepods.slice/pod-test.slice"
	dockerDir := filepath.Join(cgRoot, podCg, "docker")
	daemonDir := filepath.Join(cgRoot, podCg, "docker-daemon")
	for _, d := range []string{dockerDir, daemonDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(dockerDir, "cpu.stat"), []byte("usage_usec 1250000\nuser_usec 1000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daemonDir, "cpu.stat"), []byte("usage_usec 250000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dockerDir, "io.stat"), []byte("252:0 rbytes=1048576 wbytes=2097152 rios=10 wios=20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daemonDir, "io.stat"), []byte("252:0 rbytes=512 wbytes=1024\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cpuUsec, ioBytes := ReadDockerCgroupActivity(cgRoot, podCg)
	if cpuUsec != 1500000 {
		t.Fatalf("cpuUsec = %d, want 1500000", cpuUsec)
	}
	wantIO := uint64(1048576 + 2097152 + 512 + 1024)
	if ioBytes != wantIO {
		t.Fatalf("ioBytes = %d, want %d", ioBytes, wantIO)
	}

	// Empty podCgroup degrades gracefully to zero.
	c0, i0 := ReadDockerCgroupActivity(cgRoot, "")
	if c0 != 0 || i0 != 0 {
		t.Fatalf("empty podCgroup returned (%d, %d), want (0, 0)", c0, i0)
	}
}

func TestWritePodActivityFiles(t *testing.T) {
	cgRoot := t.TempDir()
	guestDir := t.TempDir()
	podCg := "/kubepods.slice/pod-act.slice"
	dockerDir := filepath.Join(cgRoot, podCg, "docker")
	if err := os.MkdirAll(dockerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dockerDir, "cpu.stat"), []byte("usage_usec 4200000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dockerDir, "io.stat"), []byte("8:0 rbytes=4096 wbytes=8192\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	p := &Plugin{
		CgroupRoot: cgRoot,
	}
	now := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	entry := &podEntry{
		started: true,
		state: PodState{
			Policy: Policy{
				PodCgroup: podCg,
				GuestDir:  guestDir,
			},
		},
	}

	p.writePodActivityFiles(entry, now)

	raw, err := os.ReadFile(filepath.Join(guestDir, ActivityFilename))
	if err != nil {
		t.Fatalf("read %s: %v", ActivityFilename, err)
	}
	var got DockerActivity
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal %s: %v", ActivityFilename, err)
	}
	if got.CPUUsec != 4200000 {
		t.Fatalf("CPUUsec = %d, want 4200000", got.CPUUsec)
	}
	if got.IOBytes != 12288 {
		t.Fatalf("IOBytes = %d, want 12288", got.IOBytes)
	}
	if got.UpdatedAt != now.Format(time.RFC3339Nano) {
		t.Fatalf("UpdatedAt = %q, want %q", got.UpdatedAt, now.Format(time.RFC3339Nano))
	}
}
