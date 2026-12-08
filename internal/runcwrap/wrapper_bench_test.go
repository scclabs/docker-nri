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

package runcwrap

import (
	"os"
	"path/filepath"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/scclabs/docker-nri/internal/nri"
)

func benchmarkSanitizeOCISpec(b *testing.B, count int) {
	dir := b.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	pidDir := filepath.Join(fakeProc, "5678")
	if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
		b.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pidDir, "status"), []byte("Name:\tdevbox\nCapBnd:\t00000000000404fb\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "oom_score_adj"), []byte("-997\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "limits"), []byte("Max open files            65535                65535                files\n"), 0o644)

	privateDir := filepath.Join(dir, "run", "pod-1", "private")
	dataDir := filepath.Join(dir, "data", "pod-1")
	pol := nri.Policy{
		PodKey:           "pod-1",
		WorkloadPID:      5678,
		PodCgroup:        "/kubepods.slice/kubepods-pod1.slice",
		PrivateDir:       privateDir,
		BindsDir:         filepath.Join(privateDir, "binds"),
		DataDir:          dataDir,
		MemoryLimitBytes: 32 << 30,
		CPUQuota:         800000,
		CPUPeriod:        100000,
		PidsLimit:        8192,
		GPUDevices: []nri.GPUDevice{
			{HostPath: "/dev/nvidia0", Path: "/dev/nvidia0", Major: 195, Minor: 0, IsPrimaryCard: true},
			{HostPath: "/dev/nvidiactl", Path: "/dev/nvidiactl", Major: 195, Minor: 255},
		},
		DriverMounts: []nri.DriverMount{
			{HostPath: "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07", ContainerPath: "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07"},
		},
	}
	cgRoot := filepath.Join(dir, "cgroup")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for range count {
			spec := &specs.Spec{
				Process: &specs.Process{
					Capabilities: &specs.LinuxCapabilities{
						Bounding:  []string{"CAP_SYS_ADMIN", "CAP_CHOWN", "CAP_NET_BIND_SERVICE"},
						Effective: []string{"CAP_SYS_ADMIN", "CAP_CHOWN"},
						Permitted: []string{"CAP_SYS_ADMIN", "CAP_CHOWN"},
					},
					Rlimits: []specs.POSIXRlimit{
						{Type: "RLIMIT_NOFILE", Soft: 1048576, Hard: 1048576},
					},
				},
				Mounts: []specs.Mount{
					{Destination: "/proc", Type: "proc", Source: "proc"},
					{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"rw"}},
					{Destination: "/w", Type: "bind", Source: filepath.Join(privateDir, "binds", "abc123"), Options: []string{"rbind", "rw"}},
				},
				Linux: &specs.Linux{
					Namespaces: []specs.LinuxNamespace{
						{Type: specs.PIDNamespace, Path: ""},
						{Type: specs.UTSNamespace, Path: ""},
					},
					Devices: []specs.LinuxDevice{
						{Path: "/dev/null", Type: "c", Major: 1, Minor: 3},
						{Path: "/dev/nvidia0", Type: "c", Major: 195, Minor: 0},
					},
				},
			}
			if err := SanitizeOCISpec(spec, pol, "ctr-bench", fakeProc, cgRoot); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkSanitizeOCISpec_100(b *testing.B) {
	benchmarkSanitizeOCISpec(b, 100)
}

func BenchmarkSanitizeOCISpec_10000(b *testing.B) {
	benchmarkSanitizeOCISpec(b, 10000)
}
