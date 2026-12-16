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

	"github.com/containerd/nri/pkg/api"
)

func TestParseResViewMounts(t *testing.T) {
	hostRoot := t.TempDir()
	fuseDir := filepath.Join(hostRoot, "run", "resview-nri", "fuse")
	if err := os.MkdirAll(fuseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fuseDir, "meminfo"), []byte("MemTotal: 1024 kB\n"), 0o444); err != nil {
		t.Fatal(err)
	}

	hostMI := strings.Join([]string{
		"100 1 0:142 / /run/resview-nri/fuse ro,nosuid,nodev,noexec shared:50 - fuse.resview resview-nri ro",
		"101 1 0:143 / /var/lib/lxcfs rw,nosuid,nodev shared:51 - fuse.lxcfs lxcfs rw",
	}, "\n") + "\n"

	ctrMI := strings.Join([]string{
		"200 10 0:142 /meminfo /proc/meminfo ro,nosuid,nodev,noexec - fuse.resview resview-nri ro",
		"201 10 0:142 /cpuinfo /proc/cpuinfo ro,nosuid,nodev,noexec - fuse.resview resview-nri ro",
		"202 10 0:142 /pressure-memory /proc/pressure/memory ro,nosuid,nodev,noexec - fuse.resview resview-nri ro",
		"203 10 0:142 /c/c-0123456789abcdef/sys-cpu /sys/devices/system/cpu ro,nosuid,nodev,noexec - fuse.resview resview-nri ro",
		"204 10 0:142 /c/c-0123456789abcdef/partitions /proc/partitions ro,nosuid,nodev,noexec - fuse.resview resview-nri ro",
		// Disallowed destination must be ignored.
		"205 10 0:142 /meminfo /etc/passwd ro,nosuid,nodev,noexec - fuse.resview resview-nri ro",
		// Forged mount with wrong device ID must be ignored.
		"206 10 0:999 /stat /proc/stat ro,nosuid,nodev,noexec - fuse.resview resview-nri ro",
		// Traversal rootField must be ignored.
		"207 10 0:142 /../../etc/shadow /proc/uptime ro,nosuid,nodev,noexec - fuse.resview resview-nri ro",
	}, "\n") + "\n"

	got := ParseResViewMounts(strings.NewReader(hostMI), strings.NewReader(ctrMI), hostRoot)
	want := []ResViewMount{
		{HostPath: "/run/resview-nri/fuse/cpuinfo", ContainerPath: "/proc/cpuinfo"},
		{HostPath: "/run/resview-nri/fuse/meminfo", ContainerPath: "/proc/meminfo"},
		{HostPath: "/run/resview-nri/fuse/c/c-0123456789abcdef/partitions", ContainerPath: "/proc/partitions"},
		{HostPath: "/run/resview-nri/fuse/pressure-memory", ContainerPath: "/proc/pressure/memory"},
		{HostPath: "/run/resview-nri/fuse/c/c-0123456789abcdef/sys-cpu", ContainerPath: "/sys/devices/system/cpu"},
	}
	if len(got) != len(want) {
		t.Fatalf("ParseResViewMounts len=%d, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mount[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	if fr := ResViewFuseRoot(got); fr != "/run/resview-nri/fuse" {
		t.Fatalf("ResViewFuseRoot = %q, want /run/resview-nri/fuse", fr)
	}
}

func TestDiscoverPodResViewAndSingleProcessOOM(t *testing.T) {
	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc")
	hostRoot := filepath.Join(tmp, "host")
	cgRoot := filepath.Join(tmp, "cgroup")

	fuseDir := filepath.Join(hostRoot, "run", "resview-nri", "fuse")
	if err := os.MkdirAll(fuseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fuseDir, "meminfo"), []byte("MemTotal: 1024 kB\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(procRoot, "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(procRoot, "4242"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "1", "mountinfo"), []byte(
		"100 1 0:142 / /run/resview-nri/fuse ro,nosuid,nodev,noexec shared:50 - fuse.resview resview-nri ro\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "4242", "mountinfo"), []byte(
		"200 10 0:142 /meminfo /proc/meminfo ro,nosuid,nodev,noexec - fuse.resview resview-nri ro\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	ctrCgRel := "/kubepods.slice/pod123.slice/cri-containerd-abc.scope"
	ctrCgDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrCgRel, "/"))
	if err := os.MkdirAll(ctrCgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ctrCgDir, "memory.oom.group"), []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mounts, singleOOM := DiscoverPodResView(procRoot, hostRoot, cgRoot, ctrCgRel, 4242)
	if !singleOOM {
		t.Fatal("expected singleOOM=true")
	}
	if len(mounts) != 1 || mounts[0].ContainerPath != "/proc/meminfo" || mounts[0].HostPath != "/run/resview-nri/fuse/meminfo" {
		t.Fatalf("unexpected mounts: %+v", mounts)
	}
}

func TestPreparePodCgroupsPropagatesCpusetAndSingleProcessOOM(t *testing.T) {
	cgRoot := t.TempDir()
	podRel := "/kubepods.slice/pod123.slice"
	ctrRel := podRel + "/cri-containerd-abc.scope"
	podDir := filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"))
	ctrDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrRel, "/"))
	if err := os.MkdirAll(ctrDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, val := range map[string]string{
		"memory.max":       "8589934592\n",
		"cpu.max":          "400000 100000\n",
		"cpuset.cpus":      "16-19\n",
		"cpuset.mems":      "0\n",
		"memory.oom.group": "0\n",
	} {
		if err := os.WriteFile(filepath.Join(ctrDir, name), []byte(val), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := PreparePodCgroupsWithLimit(cgRoot, podRel, ctrRel, DefaultInnerPidsLimit); err != nil {
		t.Fatalf("PreparePodCgroupsWithLimit: %v", err)
	}
	dockerDir := filepath.Join(podDir, "docker")
	for _, dir := range []string{podDir, dockerDir} {
		for name, want := range map[string]string{
			"cpuset.cpus":      "16-19",
			"cpuset.mems":      "0",
			"memory.oom.group": "0",
		} {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatalf("read %s/%s: %v", dir, name, err)
			}
			if got := strings.TrimSpace(string(raw)); got != want {
				t.Errorf("%s/%s = %q, want %q", dir, name, got, want)
			}
		}
	}
}

func TestHasResViewOCIHook(t *testing.T) {
	if HasResViewOCIHook(nil) {
		t.Fatal("nil hooks should return false")
	}
	hooks := &api.Hooks{
		CreateContainer: []*api.Hook{{
			Path: "/opt/resview-nri/bin/resview-nri",
			Args: []string{"/opt/resview-nri/bin/resview-nri", "--oci-hook", "--container-key=c-0123456789abcdef"},
		}},
	}
	if !HasResViewOCIHook(hooks) {
		t.Fatal("expected HasResViewOCIHook=true")
	}
}

func TestResViewFuseRootFromPartitionsAndSysMounts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mounts []ResViewMount
		want   string
	}{
		{
			name: "proc partitions per-container mount",
			mounts: []ResViewMount{
				{HostPath: "/run/resview-nri/fuse/c/c-0123456789abcdef/partitions", ContainerPath: "/proc/partitions"},
			},
			want: "/run/resview-nri/fuse",
		},
		{
			name: "sys cpu under c/<key>",
			mounts: []ResViewMount{
				{HostPath: "/run/resview-nri/fuse/c/c-0123456789abcdef/sys-cpu", ContainerPath: "/sys/devices/system/cpu"},
			},
			want: "/run/resview-nri/fuse",
		},
		{
			name: "sys cpu under .sys/<key>",
			mounts: []ResViewMount{
				{HostPath: "/run/resview-nri/fuse/.sys/c-0123456789abcdef/sys-cpu", ContainerPath: "/sys/devices/system/cpu"},
			},
			want: "/run/resview-nri/fuse",
		},
		{
			name: "sys cpu under fuse/.sys/<key>",
			mounts: []ResViewMount{
				{HostPath: "/var/run/resview-nri/fuse/.sys/c-fedcba9876543210/sys-node", ContainerPath: "/sys/devices/system/node"},
			},
			want: "/var/run/resview-nri/fuse",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResViewFuseRoot(tc.mounts); got != tc.want {
				t.Fatalf("ResViewFuseRoot(%+v) = %q, want %q", tc.mounts, got, tc.want)
			}
		})
	}
}
