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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestParseRuncArgsAndResolvePolicyPath(t *testing.T) {
	t.Parallel()

	inv := ParseRuncArgs([]string{
		"--root", "/run/containerd/runc/docker-nri-pod-123",
		"--log", "/tmp/runc.log",
		"--log-format", "json",
		"create",
		"--bundle", "/run/bundle-1",
		"--pid-file", "/run/init.pid",
		"cid-abc",
	})
	if inv.Subcommand != "create" || inv.BundleDir != "/run/bundle-1" || inv.ContainerID != "cid-abc" {
		t.Fatalf("unexpected ParsedInvocation: %+v", inv)
	}

	p1, err := ResolvePolicyPath("/run/docker-nri", []string{"CONTAINERD_NAMESPACE=docker-nri-pod-123"}, inv)
	if err != nil || p1 != "/run/docker-nri/pod-123/private/policy.json" {
		t.Fatalf("ResolvePolicyPath(env) = (%q, %v)", p1, err)
	}

	p2, err := ResolvePolicyPath("/run/docker-nri", nil, inv)
	if err != nil || p2 != "/run/docker-nri/pod-123/private/policy.json" {
		t.Fatalf("ResolvePolicyPath(--root fallback) = (%q, %v)", p2, err)
	}
}

func TestSanitizeOCISpecLocksDownHostEscapes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(dir, "run", "pod-1", "private")
	dataDir := filepath.Join(dir, "data", "pod-1")
	rootfs := filepath.Join(dir, "bundle", "rootfs")
	if err := os.MkdirAll(filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu"), 0o755); err != nil {
		t.Fatal(err)
	}

	pol := nri.Policy{
		PodKey:      "pod-1",
		WorkloadPID: 5678,
		PodCgroup:   "/kubepods.slice/kubepods-pod1.slice",
		PrivateDir:  privateDir,
		BindsDir:    filepath.Join(privateDir, "binds"),
		DataDir:     dataDir,
		GPUDevices: []nri.GPUDevice{
			{HostPath: "/dev/nvidia2", Path: "/dev/nvidia0", Major: 195, Minor: 2, IsPrimaryCard: true},
		},
		DriverMounts: []nri.DriverMount{
			{
				HostPath:      "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07",
				ContainerPath: "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07",
			},
		},
	}

	// Simulate an attacker spec produced by `--privileged --net=host --pid=host`:
	// network and pid omitted, SYS_ADMIN present, seccomp nil, wildcard devices,
	// rw sysfs, and GPU #0 (minor 0, NOT allocated!) + GPU #2 (minor 2, allocated).
	spec := &specs.Spec{
		Root: &specs.Root{Path: rootfs},
		Process: &specs.Process{
			NoNewPrivileges: false,
			ApparmorProfile: "unconfined",
			Capabilities: &specs.LinuxCapabilities{
				Bounding:  []string{"CAP_SYS_ADMIN", "CAP_NET_ADMIN", "CAP_MKNOD", "CAP_CHOWN"},
				Effective: []string{"CAP_SYS_ADMIN", "CAP_CHOWN"},
				Permitted: []string{"CAP_SYS_ADMIN", "CAP_CHOWN"},
			},
		},
		Mounts: []specs.Mount{
			{Destination: "/proc", Type: "proc", Source: "proc"},
			{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"rw"}},
			{
				Destination: "/w",
				Type:        "bind",
				Source:      filepath.Join(privateDir, "binds", "abc123"),
				Options:     []string{"rbind", "rw"},
			},
			{
				Destination: "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07",
				Type:        "bind",
				Source:      "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07",
				Options:     []string{"bind", "rw"},
			},
		},
		Linux: &specs.Linux{
			CgroupsPath: "/system.slice/escape",
			// Omitted network & pid (--net=host --pid=host), host /proc/1/ns/ipc, fresh uts.
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.IPCNamespace, Path: "/proc/1/ns/ipc"},
				{Type: specs.UTSNamespace, Path: ""},
				{Type: specs.UserNamespace, Path: ""},
			},
			Devices: []specs.LinuxDevice{
				{Path: "/dev/null", Type: "c", Major: 1, Minor: 3},
				{Path: "/dev/sda", Type: "b", Major: 8, Minor: 0},
				{Path: "/dev/nvidia0", Type: "c", Major: 195, Minor: 0}, // unauthorized GPU #0!
				{Path: "/dev/nvidia2", Type: "c", Major: 195, Minor: 2}, // authorized GPU #2!
			},
		},
	}

	if err := SanitizeOCISpec(spec, pol, "inner-ctr-99", fakeProc, filepath.Join(dir, "cgroup")); err != nil {
		t.Fatalf("SanitizeOCISpec() error = %v", err)
	}
	ensureDriverSonameSymlinks(rootfs, spec.Mounts)

	// 1. Capabilities & NoNewPrivileges & Seccomp.
	if !spec.Process.NoNewPrivileges {
		t.Fatal("NoNewPrivileges must be forced true")
	}
	if slices.Contains(spec.Process.Capabilities.Bounding, "CAP_SYS_ADMIN") ||
		slices.Contains(spec.Process.Capabilities.Bounding, "CAP_NET_ADMIN") ||
		slices.Contains(spec.Process.Capabilities.Bounding, "CAP_MKNOD") {
		t.Fatalf("dangerous capabilities leaked: %+v", spec.Process.Capabilities)
	}
	if !slices.Contains(spec.Process.Capabilities.Bounding, "CAP_CHOWN") {
		t.Fatalf("expected CAP_CHOWN preserved: %+v", spec.Process.Capabilities)
	}
	if spec.Linux.Seccomp == nil {
		t.Fatal("Seccomp must be populated when nil")
	}
	if !slices.Contains(spec.Linux.MaskedPaths, "/proc/kcore") || !slices.Contains(spec.Linux.ReadonlyPaths, "/proc/sys") {
		t.Fatalf("MaskedPaths/ReadonlyPaths missing: masked=%v ro=%v", spec.Linux.MaskedPaths, spec.Linux.ReadonlyPaths)
	}

	// 2. Namespaces: network, pid, ipc redirected to DevBox PID 5678; uts stays fresh (""); userns stripped.
	nsMap := map[specs.LinuxNamespaceType]string{}
	for _, ns := range spec.Linux.Namespaces {
		if ns.Type == specs.UserNamespace {
			t.Fatal("UserNamespace should have been stripped under hostUsers: true")
		}
		nsMap[ns.Type] = ns.Path
	}
	wantDevboxNS := func(name string) string {
		return filepath.Join(fakeProc, "5678", "ns", name)
	}
	if nsMap[specs.NetworkNamespace] != wantDevboxNS("net") {
		t.Fatalf("network ns = %q, want %q", nsMap[specs.NetworkNamespace], wantDevboxNS("net"))
	}
	if nsMap[specs.PIDNamespace] != wantDevboxNS("pid") {
		t.Fatalf("pid ns = %q, want %q", nsMap[specs.PIDNamespace], wantDevboxNS("pid"))
	}
	if nsMap[specs.IPCNamespace] != wantDevboxNS("ipc") {
		t.Fatalf("ipc ns = %q, want %q", nsMap[specs.IPCNamespace], wantDevboxNS("ipc"))
	}
	if nsMap[specs.UTSNamespace] != "" {
		t.Fatalf("uts ns = %q, want empty (fresh isolated UTS)", nsMap[specs.UTSNamespace])
	}

	// 3. Cgroup confinement.
	if spec.Linux.CgroupsPath != "/kubepods.slice/kubepods-pod1.slice/docker/inner-ctr-99" {
		t.Fatalf("CgroupsPath = %q", spec.Linux.CgroupsPath)
	}

	// 4. Devices filtered: /dev/sda and unauthorized GPU #0 (minor 0) dropped; GPU #2 mapped to /dev/nvidia0.
	if len(spec.Linux.Devices) != 2 {
		t.Fatalf("Devices = %+v, want [/dev/null, /dev/nvidia0(minor=2)]", spec.Linux.Devices)
	}
	if spec.Linux.Devices[1].Minor != 2 || spec.Linux.Devices[1].Path != "/dev/nvidia0" {
		t.Fatalf("GPU device = %+v, want Minor=2 at /dev/nvidia0", spec.Linux.Devices[1])
	}

	// 5. sysfs & driver mount forced read-only; SONAME symlinks created.
	if !slices.Contains(spec.Mounts[1].Options, "ro") || !slices.Contains(spec.Mounts[3].Options, "ro") {
		t.Fatalf("expected sysfs and driver mounts forced ro: %+v", spec.Mounts)
	}
	target1, err := os.Readlink(filepath.Join(rootfs, "usr", "lib", "x86_64-linux-gnu", "libcuda.so.1"))
	if err != nil || target1 != "libcuda.so.550.90.07" {
		t.Fatalf("libcuda.so.1 symlink = (%q, %v), want libcuda.so.550.90.07", target1, err)
	}
	if !slices.Contains(spec.Process.Env, "LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu") {
		t.Fatalf("expected LD_LIBRARY_PATH injected for cross-distro GPU libs, got %v", spec.Process.Env)
	}

	// 6. Unauthorized host bind mount (/etc/shadow) must fail closed!
	spec.Mounts = append(spec.Mounts, specs.Mount{
		Destination: "/leak",
		Type:        "bind",
		Source:      "/etc/shadow",
		Options:     []string{"bind", "ro"},
	})
	err = SanitizeOCISpec(spec, pol, "inner-ctr-99", fakeProc, filepath.Join(dir, "cgroup"))
	if err == nil || !strings.Contains(err.Error(), "forbidden host bind mount source") {
		t.Fatalf("expected /etc/shadow host bind to fail closed, got %v", err)
	}
}

func TestSanitizeExecArgsStripsPrivilegedCaps(t *testing.T) {
	t.Parallel()

	got := sanitizeExecCLIArgs([]string{"--root", "/r", "exec", "--cap", "CAP_SYS_ADMIN", "--cap=CHOWN", "cid", "sh"})
	if !slices.Contains(got, "--no-new-privs") {
		t.Fatalf("expected --no-new-privs injected: %v", got)
	}
	for _, tok := range got {
		if strings.Contains(tok, "SYS_ADMIN") {
			t.Fatalf("SYS_ADMIN was not stripped from exec args: %v", got)
		}
	}
	if !slices.Contains(got, "--cap=CAP_CHOWN") {
		t.Fatalf("expected CAP_CHOWN kept: %v", got)
	}

	// Container command flags like `sh -c "echo hi"` must not be mistaken for runc --cap/-c,
	// while `-c=SYS_ADMIN` before <container-id> must be stripped.
	got2 := sanitizeExecCLIArgs([]string{
		"--root", "/r", "exec", "-u", "0", "-c=CAP_SYS_ADMIN", "-c", "NET_BIND_SERVICE",
		"cid", "sh", "-c", "echo hi",
	})
	want2 := []string{
		"--root", "/r", "exec", "--no-new-privs", "-u", "0", "-c", "CAP_NET_BIND_SERVICE",
		"cid", "sh", "-c", "echo hi",
	}
	if !slices.Equal(got2, want2) {
		t.Fatalf("sanitizeExecCLIArgs mismatch:\n got: %v\nwant: %v", got2, want2)
	}

	// Explicit `--` terminates runc exec flags.
	got3 := sanitizeExecCLIArgs([]string{"exec", "--", "cid", "sh", "-c", "id"})
	want3 := []string{"exec", "--no-new-privs", "--", "cid", "sh", "-c", "id"}
	if !slices.Equal(got3, want3) {
		t.Fatalf("sanitizeExecCLIArgs (--) mismatch:\n got: %v\nwant: %v", got3, want3)
	}

	// Known value-taking flag `--pidfd-socket` consumes its socket argument so following
	// `--cap CAP_SYS_ADMIN` is still stripped while container `sh -c` stays intact.
	got4 := sanitizeExecCLIArgs([]string{
		"exec", "--pidfd-socket", "/run/pidfd.sock", "--cap", "CAP_SYS_ADMIN", "cid", "sh", "-c", "echo ok",
	})
	want4 := []string{
		"exec", "--no-new-privs", "--pidfd-socket", "/run/pidfd.sock", "cid", "sh", "-c", "echo ok",
	}
	if !slices.Equal(got4, want4) {
		t.Fatalf("sanitizeExecCLIArgs (--pidfd-socket) mismatch:\n got: %v\nwant: %v", got4, want4)
	}

	// Unknown value-taking flag must fail closed and still strip --cap CAP_SYS_ADMIN.
	got5 := sanitizeExecCLIArgs([]string{
		"exec", "--future-runc-flag", "/some/val", "--cap", "CAP_SYS_ADMIN", "cid", "sh",
	})
	for _, tok := range got5 {
		if strings.Contains(tok, "SYS_ADMIN") {
			t.Fatalf("unknown flag bypassed cap filtering: %v", got5)
		}
	}
}

func TestSanitizeMountsRedirectsHostShmToPodShm(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(dir, "run", "pod-1", "private")
	pol := nri.Policy{
		PodKey:      "pod-1",
		WorkloadPID: 5678,
		PodCgroup:   "/kubepods.slice/kubepods-pod1.slice",
		PrivateDir:  privateDir,
	}

	// Case 1: without staged <privateDir>/shm -> converted to isolated tmpfs.
	spec1 := &specs.Spec{
		Mounts: []specs.Mount{
			{Destination: "/dev/shm", Type: "bind", Source: "/dev/shm", Options: []string{"rbind", "rw"}},
		},
	}
	if err := SanitizeOCISpec(spec1, pol, "ctr-shm-1", fakeProc, filepath.Join(dir, "cgroup")); err != nil {
		t.Fatalf("SanitizeOCISpec(tmpfs fallback) error = %v", err)
	}
	if spec1.Mounts[0].Type != "tmpfs" || spec1.Mounts[0].Source != "shm" {
		t.Fatalf("expected tmpfs fallback, got %+v", spec1.Mounts[0])
	}

	// Case 2: with staged <privateDir>/shm -> redirected to Pod's /dev/shm.
	podShm := filepath.Join(privateDir, "shm")
	if err := os.MkdirAll(podShm, 0o755); err != nil {
		t.Fatal(err)
	}
	spec2 := &specs.Spec{
		Mounts: []specs.Mount{
			{Destination: "/dev/shm", Type: "bind", Source: "/dev/shm", Options: []string{"rbind", "rw"}},
		},
	}
	if err := SanitizeOCISpec(spec2, pol, "ctr-shm-2", fakeProc, filepath.Join(dir, "cgroup")); err != nil {
		t.Fatalf("SanitizeOCISpec(podShm) error = %v", err)
	}
	if spec2.Mounts[0].Type != "bind" || spec2.Mounts[0].Source != podShm {
		t.Fatalf("expected bind source %q, got %+v", podShm, spec2.Mounts[0])
	}
}

func TestSecurityRuncWrapClampsLimitsCapsAndBlocksVolumeSubmounts(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Simulate an outer Pod that dropped SETUID/SETGID and only kept CHOWN + DAC_OVERRIDE (0x3).
	if err := os.WriteFile(filepath.Join(fakeProc, "5678", "status"), []byte("CapBnd:\t0000000000000003\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dataDir := filepath.Join(dir, "data", "p-1")
	cleanVolData := filepath.Join(dataDir, "volumes", "clean", "_data")
	if err := os.MkdirAll(cleanVolData, 0o755); err != nil {
		t.Fatal(err)
	}

	pol := nri.Policy{
		PodKey:           "p-1",
		WorkloadPID:      5678,
		PodCgroup:        "/kubepods.slice/kubepods-pod1.slice",
		DataDir:          dataDir,
		MemoryLimitBytes: 4 << 30, // 4 GiB
		CPUQuota:         200000,  // 2 cores
		CPUPeriod:        100000,
		PidsLimit:        4096,
	}

	spec := &specs.Spec{
		Process: &specs.Process{
			Capabilities: &specs.LinuxCapabilities{
				Bounding:  []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_AUDIT_WRITE", "CAP_SETUID"},
				Effective: []string{"CAP_CHOWN", "CAP_SETFCAP", "CAP_SETUID"},
				Permitted: []string{"CAP_CHOWN", "CAP_SETFCAP", "CAP_SETUID"},
			},
		},
		Mounts: []specs.Mount{
			{Destination: "/vol", Type: "bind", Source: cleanVolData, Options: []string{"rbind", "rw"}},
		},
	}

	if err := SanitizeOCISpec(spec, pol, "ctr-sec", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(clean) error = %v", err)
	}

	// 1. Dynamic CapBnd intersection: SETFCAP, SETPCAP, AUDIT_WRITE, and SETUID (absent in 0x3) all stripped!
	if !slices.Equal(spec.Process.Capabilities.Bounding, []string{"CAP_CHOWN", "CAP_DAC_OVERRIDE"}) {
		t.Fatalf("clamped Bounding = %v, want [CAP_CHOWN CAP_DAC_OVERRIDE]", spec.Process.Capabilities.Bounding)
	}

	// 2. Leaf cgroup resources populated & clamped to Pod budget!
	if spec.Linux.Resources.Memory == nil || spec.Linux.Resources.Memory.Limit == nil || *spec.Linux.Resources.Memory.Limit != 4<<30 {
		t.Fatalf("Memory.Limit = %+v, want 4GiB", spec.Linux.Resources.Memory)
	}
	if spec.Linux.Resources.CPU == nil || spec.Linux.Resources.CPU.Quota == nil || *spec.Linux.Resources.CPU.Quota != 200000 {
		t.Fatalf("CPU = %+v, want quota=200000", spec.Linux.Resources.CPU)
	}
	if spec.Linux.Resources.Pids == nil || spec.Linux.Resources.Pids.Limit == nil || *spec.Linux.Resources.Pids.Limit != 4096 {
		t.Fatalf("Pids = %+v, want 4096", spec.Linux.Resources.Pids)
	}

	// 3. Volume with opts.json (poisoned local o=bind volume) MUST fail closed!
	if err := os.WriteFile(filepath.Join(dataDir, "volumes", "clean", "opts.json"), []byte(`{"MountType":"none","MountDevice":"/","MountOpts":"bind"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SanitizeOCISpec(spec, pol, "ctr-sec", fakeProc, filepath.Join(dir, "cg")); err == nil || !strings.Contains(err.Error(), "opts.json") {
		t.Fatalf("expected opts.json volume to be rejected, got %v", err)
	}
	_ = os.Remove(filepath.Join(dataDir, "volumes", "clean", "opts.json"))

	// 4. Volume submount present in /proc/1/mountinfo MUST fail closed!
	if err := os.MkdirAll(filepath.Join(fakeProc, "1"), 0o755); err != nil {
		t.Fatal(err)
	}
	mountInfoLine := fmt.Sprintf("99 28 8:2 / %s rw,relatime - ext4 /dev/sda2 rw\n", cleanVolData)
	if err := os.WriteFile(filepath.Join(fakeProc, "1", "mountinfo"), []byte(mountInfoLine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SanitizeOCISpec(spec, pol, "ctr-sec", fakeProc, filepath.Join(dir, "cg")); err == nil || !strings.Contains(err.Error(), "forbidden submount") {
		t.Fatalf("expected submount inside volumes/ to be rejected, got %v", err)
	}
}

func TestSecurityRound2RuncUpdateOomAndRlimits(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	pidDir := filepath.Join(fakeProc, "5678")
	if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Guaranteed Pod (-997) -> minOom must be 0; Max open files = 65535.
	_ = os.WriteFile(filepath.Join(pidDir, "oom_score_adj"), []byte("-997\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "limits"), []byte("Max open files            65535                65535                files\nMax realtime priority     0                    0\n"), 0o644)

	pol := nri.Policy{
		PodKey:           "p-r2",
		WorkloadPID:      5678,
		PodCgroup:        "/kubepods.slice/pod1.slice",
		MemoryLimitBytes: 32 << 30,
		CPUQuota:         800000,
		CPUPeriod:        100000,
		PidsLimit:        629145,
	}

	neg1000 := -1000
	spec := &specs.Spec{
		Process: &specs.Process{
			OOMScoreAdj: &neg1000,
			Rlimits: []specs.POSIXRlimit{
				{Type: "RLIMIT_NOFILE", Soft: 1048576, Hard: 1048576},
				{Type: "RLIMIT_RTPRIO", Soft: 99, Hard: 99},
			},
		},
	}
	if err := SanitizeOCISpec(spec, pol, "ctr-r2", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec() error = %v", err)
	}
	if spec.Process.OOMScoreAdj == nil || *spec.Process.OOMScoreAdj != 0 {
		t.Fatalf("OOMScoreAdj = %v, want 0", spec.Process.OOMScoreAdj)
	}
	if spec.Process.Rlimits[0].Hard != 65535 || spec.Process.Rlimits[1].Hard != 0 {
		t.Fatalf("Rlimits = %+v, want NOFILE=65535 and RTPRIO=0", spec.Process.Rlimits)
	}

	// SanitizeUpdateResources clamps 64Gi / 100 cores / 500k pids and strips Devices!
	mem64G := int64(64 << 30)
	quota100 := int64(10000000)
	pids500k := int64(500000)
	upd := &specs.LinuxResources{
		Memory:  &specs.LinuxMemory{Limit: &mem64G, Swap: &mem64G},
		CPU:     &specs.LinuxCPU{Quota: &quota100},
		Pids:    &specs.LinuxPids{Limit: &pids500k},
		Devices: []specs.LinuxDeviceCgroup{{Allow: true, Access: "rwm"}},
	}
	SanitizeUpdateResources(upd, pol)
	if *upd.Memory.Limit != (32<<30) || *upd.CPU.Quota != 800000 || *upd.Pids.Limit != 8192 || upd.Devices != nil {
		t.Fatalf("SanitizeUpdateResources() = %+v", upd)
	}
}

func TestSanitizeOCISpecInjectsAndValidatesLXCFSMounts(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	lxcfsProcDir := filepath.Join(dir, "lxcfs", "proc")
	if err := os.MkdirAll(lxcfsProcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"meminfo", "cpuinfo", "stat"} {
		if err := os.WriteFile(filepath.Join(lxcfsProcDir, f), []byte("ok\n"), 0o444); err != nil {
			t.Fatal(err)
		}
	}

	pol := nri.Policy{
		PodKey:       "pod-lxcfs",
		WorkloadPID:  5678,
		PodCgroup:    "/kubepods.slice/pod1.slice",
		PrivateDir:   filepath.Join(dir, "priv"),
		LXCFSProcDir: lxcfsProcDir,
	}

	spec := &specs.Spec{
		Mounts: []specs.Mount{
			{Destination: "/proc", Type: "proc", Source: "proc"},
		},
	}
	if err := SanitizeOCISpec(spec, pol, "inner-lxcfs-1", fakeProc, filepath.Join(dir, "cgroup")); err != nil {
		t.Fatalf("SanitizeOCISpec(lxcfs) error = %v", err)
	}

	byDst := map[string]specs.Mount{}
	for _, m := range spec.Mounts {
		byDst[m.Destination] = m
	}
	for _, name := range []string{"meminfo", "cpuinfo", "stat"} {
		m, ok := byDst["/proc/"+name]
		if !ok {
			t.Fatalf("missing injected LXCFS mount /proc/%s", name)
		}
		if m.Source != filepath.Join(lxcfsProcDir, name) || !slices.Contains(m.Options, "ro") {
			t.Fatalf("unexpected LXCFS mount /proc/%s: %+v", name, m)
		}
	}

	spec.Mounts = append(spec.Mounts, specs.Mount{
		Destination: "/etc/meminfo",
		Type:        "bind",
		Source:      filepath.Join(lxcfsProcDir, "meminfo"),
		Options:     []string{"bind", "ro"},
	})
	if err := SanitizeOCISpec(spec, pol, "inner-lxcfs-1", fakeProc, filepath.Join(dir, "cgroup")); err == nil {
		t.Fatal("expected LXCFS source mounted outside /proc/<name> to be rejected")
	}
}

func TestNestedPIDNSSelectionPidsCompensationAndEnvSanitization(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}

	pol := nri.Policy{
		PodKey:      "pod-nested",
		WorkloadPID: 5678,
		PodCgroup:   "/kubepods.slice/pod1.slice",
		PrivateDir:  filepath.Join(dir, "priv"),
		PidsLimit:   4096,
	}

	// 1. Default private PIDNS -> nested mode enabled; explicit --pids-limit=1 bumped to 2 for reaper slot.
	limitOne := int64(1)
	specDefault := &specs.Spec{
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{{Type: specs.PIDNamespace}},
			Resources:  &specs.LinuxResources{Pids: &specs.LinuxPids{Limit: &limitOne}},
		},
	}
	if err := SanitizeOCISpec(specDefault, pol, "ctr-nested", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(default) error = %v", err)
	}
	if !ShouldUseNestedPIDNS(specDefault, pol) {
		t.Fatal("expected ShouldUseNestedPIDNS = true for default private PIDNS")
	}
	if specDefault.Linux.Resources.Pids == nil || *specDefault.Linux.Resources.Pids.Limit != 2 {
		t.Fatalf("pids.limit = %+v, want 2 (1+1 reaper slot)", specDefault.Linux.Resources.Pids)
	}

	// 2. Explicit --pid=host (omitted PIDNS redirected to /proc/5678/ns/pid) -> nested mode disabled!
	specHostPID := &specs.Spec{
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{{Type: specs.NetworkNamespace}},
		},
	}
	if err := SanitizeOCISpec(specHostPID, pol, "ctr-hostpid", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(hostpid) error = %v", err)
	}
	if ShouldUseNestedPIDNS(specHostPID, pol) {
		t.Fatal("expected ShouldUseNestedPIDNS = false for --pid=host")
	}

	// 3. Pod annotation pid-mode=isolated -> nested mode disabled!
	polIso := pol
	polIso.IsolatePID = true
	if ShouldUseNestedPIDNS(specDefault, polIso) {
		t.Fatal("expected ShouldUseNestedPIDNS = false when Policy.IsolatePID is true")
	}

	// 4. stripNestedPIDNSEnv removes spoofed vars, appendNestedPIDNSEnv injects them when reaper exists.
	// When pol.PrivateDir is set, DOCKER_NRI_EMPTY_DIR points to <PrivateDir>/empty so jailed BuildKit
	// runs succeed even when runtimeRoot (/run/docker-nri) is read-only.
	optDir := filepath.Join(dir, "opt")
	roRunRoot := filepath.Join(dir, "ro-run")
	if err := os.MkdirAll(roRunRoot, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roRunRoot, 0o755) })
	if err := os.MkdirAll(filepath.Join(optDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	reaperPath := filepath.Join(optDir, "bin", "docker-nri-reaper")
	if err := os.WriteFile(reaperPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cleaned := stripNestedPIDNSEnv([]string{
		"PATH=/usr/bin",
		envParentPIDNS + "=/proc/1/ns/pid",
		envReaperBin + "=/evil",
		envEmptyDir + "=/etc",
	})
	if len(cleaned) != 1 || cleaned[0] != "PATH=/usr/bin" {
		t.Fatalf("stripNestedPIDNSEnv() = %v, want [PATH=/usr/bin]", cleaned)
	}
	injected := appendNestedPIDNSEnv(cleaned, pol, optDir, roRunRoot)
	wantParent := envParentPIDNS + "=/proc/5678/ns/pid"
	wantReaper := envReaperBin + "=" + reaperPath
	wantEmpty := envEmptyDir + "=" + filepath.Join(pol.PrivateDir, "empty")
	if !slices.Contains(injected, wantParent) || !slices.Contains(injected, wantReaper) || !slices.Contains(injected, wantEmpty) {
		t.Fatalf("appendNestedPIDNSEnv() = %v, missing expected vars (wantEmpty=%q)", injected, wantEmpty)
	}
	info, err := os.Stat(filepath.Join(pol.PrivateDir, "empty"))
	if err != nil || !info.IsDir() {
		t.Fatalf("stat <PrivateDir>/empty = (%v, %v), want directory", info, err)
	}

	// Fallback when PrivateDir is unset: uses <runRoot>/empty.
	runRoot := filepath.Join(dir, "run")
	polNoPriv := pol
	polNoPriv.PrivateDir = ""
	injectedFallback := appendNestedPIDNSEnv(cleaned, polNoPriv, optDir, runRoot)
	wantFallbackEmpty := envEmptyDir + "=" + filepath.Join(runRoot, "empty")
	if !slices.Contains(injectedFallback, wantFallbackEmpty) {
		t.Fatalf("appendNestedPIDNSEnv(no PrivateDir) = %v, missing %q", injectedFallback, wantFallbackEmpty)
	}
}

func TestSecurityAdversarialOCIHardening(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(dir, "run", "pod-1", "private")
	bindsDir := filepath.Join(privateDir, "binds")
	dataDir := filepath.Join(dir, "data", "pod-1")
	_ = os.MkdirAll(bindsDir, 0o700)
	_ = os.MkdirAll(dataDir, 0o700)

	pol := nri.Policy{
		PodKey:      "pod-1",
		WorkloadPID: 5678,
		PodCgroup:   "/kubepods.slice/kubepods-pod1.slice",
		MountPath:   "/run/devbox-docker",
		PrivateDir:  privateDir,
		BindsDir:    bindsDir,
		DataDir:     dataDir,
		GPUDevices: []nri.GPUDevice{
			{HostPath: "/dev/nvidia0", Path: "/dev/nvidia0", Major: 195, Minor: 0, IsPrimaryCard: true},
			{HostPath: "/dev/nvidia1", Path: "/dev/nvidia1", Major: 195, Minor: 1, IsPrimaryCard: true},
		},
	}

	// 1. Sysctl stripping + empty allow-all Seccomp replacement + per-container GPU cgroup restriction + tmpfs hardening.
	spec := &specs.Spec{
		Mounts: []specs.Mount{
			{Destination: "/tmp/work", Type: "tmpfs", Source: "tmpfs", Options: []string{"rw", "suid", "dev"}},
		},
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.NetworkNamespace, Path: ""},
				{Type: specs.PIDNamespace, Path: ""},
			},
			Sysctl: map[string]string{
				"kernel.core_pattern":  "|/tmp/pwn",
				"vm.overcommit_memory": "1",
				"net.ipv4.ip_forward":  "1",
			},
			Seccomp: &specs.LinuxSeccomp{
				DefaultAction: specs.ActAllow,
				Syscalls:      nil,
			},
			Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia0", Type: "c", Major: 195, Minor: 0},
			},
		},
	}
	if err := SanitizeOCISpec(spec, pol, "ctr-adv", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec() error = %v", err)
	}
	if _, bad := spec.Linux.Sysctl["kernel.core_pattern"]; bad {
		t.Fatalf("kernel.core_pattern sysctl leaked: %+v", spec.Linux.Sysctl)
	}
	if _, bad := spec.Linux.Sysctl["vm.overcommit_memory"]; bad {
		t.Fatalf("vm.overcommit_memory sysctl leaked: %+v", spec.Linux.Sysctl)
	}
	if spec.Linux.Sysctl["net.ipv4.ip_forward"] != "1" || spec.Linux.Sysctl["net.ipv4.ping_group_range"] == "" {
		t.Fatalf("expected net.ipv4 sysctls kept, got %+v", spec.Linux.Sysctl)
	}
	if len(spec.Linux.Seccomp.Syscalls) == 0 {
		t.Fatal("empty allow-all Seccomp profile was not replaced with DefaultRuntimeSeccomp")
	}
	hasIoUringBlocked := false
	for _, sc := range spec.Linux.Seccomp.Syscalls {
		if slices.Contains(sc.Names, "io_uring_setup") && slices.Contains(sc.Names, "pidfd_getfd") {
			hasIoUringBlocked = true
			break
		}
	}
	if !hasIoUringBlocked {
		t.Fatal("DefaultRuntimeSeccomp missing io_uring_setup / pidfd_getfd blocks")
	}
	for _, rule := range spec.Linux.Resources.Devices {
		if rule.Minor != nil && *rule.Minor == 1 && rule.Major != nil && *rule.Major == 195 && rule.Allow {
			t.Fatalf("unrequested GPU minor=1 allowed in device cgroup rules: %+v", rule)
		}
	}
	tmpfsOpts := spec.Mounts[0].Options
	if slices.Contains(tmpfsOpts, "suid") || slices.Contains(tmpfsOpts, "dev") ||
		!slices.Contains(tmpfsOpts, "nosuid") || !slices.Contains(tmpfsOpts, "nodev") {
		t.Fatalf("tmpfs options not hardened: %v", tmpfsOpts)
	}

	// /dev tmpfs must enforce nosuid but NEVER add nodev (which breaks /dev/null with EACCES).
	specDev := &specs.Spec{
		Mounts: []specs.Mount{
			{Destination: "/dev", Type: "tmpfs", Source: "tmpfs", Options: []string{"suid", "strictatime", "mode=755", "size=65536k"}},
		},
	}
	if err := SanitizeOCISpec(specDev, pol, "ctr-dev", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(/dev tmpfs) error = %v", err)
	}
	devOpts := specDev.Mounts[0].Options
	if !slices.Contains(devOpts, "nosuid") || slices.Contains(devOpts, "suid") || slices.Contains(devOpts, "nodev") {
		t.Fatalf("/dev tmpfs options invalid (must have nosuid and must not have nodev): %v", devOpts)
	}

	// 2. Shared Pod NetNS strips ALL sysctls.
	specSharedNet := &specs.Spec{
		Linux: &specs.Linux{
			Sysctl: map[string]string{"net.ipv4.ip_forward": "1"},
		},
	}
	if err := SanitizeOCISpec(specSharedNet, pol, "ctr-net", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatal(err)
	}
	if len(specSharedNet.Linux.Sysctl) != 0 {
		t.Fatalf("expected all sysctls stripped on shared Pod netns, got %+v", specSharedNet.Linux.Sysctl)
	}

	// 3. Forbidden bind/socket/internal-runtime/symlink-escape/tmpfs mounts must fail closed.
	outsideFile := filepath.Join(dir, "host-secret.txt")
	_ = os.WriteFile(outsideFile, []byte("secret"), 0o600)
	escapedLink := filepath.Join(dataDir, "escape-link")
	_ = os.Symlink(outsideFile, escapedLink)

	forbiddenMounts := []specs.Mount{
		{Destination: "/ctrd.sock", Type: "bind", Source: "/run/containerd/containerd.sock", Options: []string{"bind"}},
		{Destination: "/k8s-runc", Type: "bind", Source: "/run/containerd/runc/k8s.io/pod1", Options: []string{"bind"}},
		{Destination: "/daemon.sock", Type: "bind", Source: filepath.Join(privateDir, "daemon.sock"), Options: []string{"bind"}},
		{Destination: "/policy.json", Type: "bind", Source: filepath.Join(privateDir, "policy.json"), Options: []string{"bind"}},
		{Destination: "/statfs", Type: "bind", Source: filepath.Join(dataDir, ".statfs"), Options: []string{"bind"}},
		{Destination: "/escape", Type: "bind", Source: escapedLink, Options: []string{"bind"}},
		{Destination: "/proc/meminfo", Type: "tmpfs", Source: "tmpfs"},
		{Destination: "/run/devbox-docker/bin", Type: "tmpfs", Source: "tmpfs"},
	}
	for _, fm := range forbiddenMounts {
		badSpec := &specs.Spec{Mounts: []specs.Mount{fm}}
		if err := SanitizeOCISpec(badSpec, pol, "ctr-bad", fakeProc, filepath.Join(dir, "cg")); err == nil {
			t.Fatalf("expected forbidden mount %+v to fail closed", fm)
		}
	}

	// 4. Spoofed DOCKER_NRI_POLICY_FILE outside runtimeRoot must be rejected.
	if _, err := ResolvePolicyPath("/run/docker-nri", []string{"DOCKER_NRI_POLICY_FILE=/etc/passwd"}, ParsedInvocation{}); err == nil {
		t.Fatal("expected spoofed DOCKER_NRI_POLICY_FILE=/etc/passwd to be rejected")
	}
}

func hasExactCharDeviceRule(rules []specs.LinuxDeviceCgroup, maj, minNum int64) bool {
	for _, r := range rules {
		if r.Allow && r.Type == "c" && r.Major != nil && *r.Major == maj && r.Minor != nil && *r.Minor == minNum && r.Access == "rwm" {
			return true
		}
	}
	return false
}

func TestSanitizeOCISpecAllowedDevicesAndMIGCapIsolation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bdf := range []string{"0000:17:00.0", "0000:65:00.0"} {
		if err := os.MkdirAll(filepath.Join(fakeProc, "driver", "nvidia", "gpus", bdf), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Non-NVIDIA AllowedDevices accepted with exact cgroup rules; unallocated /dev/kmsg & block devices stripped; /proc/driver/nvidia masked.
	polExtra := nri.Policy{
		PodKey:      "pod-dev",
		WorkloadPID: 5678,
		PodCgroup:   "/kubepods.slice/kubepods-pod1.slice",
		AllowedDevices: []nri.AllowedDevice{
			{HostPath: "/dev/infiniband/uverbs2", Path: "/dev/infiniband/uverbs0", Major: 231, Minor: 192},
			{HostPath: "/dev/net/tun", Path: "/dev/net/tun", Major: 10, Minor: 200},
			{HostPath: "/dev/kfd", Path: "/dev/kfd", Major: 237, Minor: 0},
		},
	}
	specExtra := &specs.Spec{
		Linux: &specs.Linux{
			Devices: []specs.LinuxDevice{
				{Path: "/dev/null", Type: "c", Major: 1, Minor: 3},
				{Path: "/dev/infiniband/uverbs2", Type: "c", Major: 231, Minor: 192},
				{Path: "/dev/net/tun", Type: "c", Major: 10, Minor: 200},
				{Path: "/dev/kfd", Type: "c", Major: 237, Minor: 0},
				{Path: "/dev/kmsg", Type: "c", Major: 1, Minor: 11},
				{Path: "/dev/sda", Type: "b", Major: 8, Minor: 0},
			},
		},
	}
	if err := SanitizeOCISpec(specExtra, polExtra, "ctr-dev-extra", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(extra devices) error = %v", err)
	}
	var gotPaths []string
	for _, d := range specExtra.Linux.Devices {
		gotPaths = append(gotPaths, d.Path)
	}
	wantPaths := []string{"/dev/null", "/dev/infiniband/uverbs0", "/dev/net/tun", "/dev/kfd"}
	if !slices.Equal(gotPaths, wantPaths) {
		t.Fatalf("kept device paths = %v, want %v", gotPaths, wantPaths)
	}
	for _, pair := range [][2]int64{{231, 192}, {10, 200}, {237, 0}} {
		if !hasExactCharDeviceRule(specExtra.Linux.Resources.Devices, pair[0], pair[1]) {
			t.Fatalf("missing exact device cgroup rule for (%d, %d): %+v", pair[0], pair[1], specExtra.Linux.Resources.Devices)
		}
	}
	if hasExactCharDeviceRule(specExtra.Linux.Resources.Devices, 1, 11) {
		t.Fatalf("unallocated /dev/kmsg (1,11) must not have cgroup allow rule: %+v", specExtra.Linux.Resources.Devices)
	}
	if !slices.Contains(specExtra.Linux.MaskedPaths, "/proc/driver/nvidia") {
		t.Fatalf("expected /proc/driver/nvidia masked when only AllowedDevices are used: %v", specExtra.Linux.MaskedPaths)
	}

	// 2. MIG cap isolation: only requested MIG cap (238, 13) gets an exact rule; no wildcard major 238 rule and unrequested caps/GPUs stay denied/masked.
	polMIG := nri.Policy{
		PodKey:      "pod-mig",
		WorkloadPID: 5678,
		PodCgroup:   "/kubepods.slice/kubepods-pod1.slice",
		GPUDevices: []nri.GPUDevice{
			{HostPath: "/dev/nvidia-caps/nvidia-cap12", Path: "/dev/nvidia-caps/nvidia-cap12", Major: 238, Minor: 12, IsMIGCap: true, UUID: "MIG-1111"},
			{HostPath: "/dev/nvidia-caps/nvidia-cap13", Path: "/dev/nvidia-caps/nvidia-cap13", Major: 238, Minor: 13, IsMIGCap: true, UUID: "MIG-2222"},
			{HostPath: "/dev/nvidiactl", Path: "/dev/nvidiactl", Major: 195, Minor: 255},
		},
		AllowedDevices: []nri.AllowedDevice{
			{HostPath: "/dev/net/tun", Path: "/dev/net/tun", Major: 10, Minor: 200},
		},
		DriverMounts: []nri.DriverMount{
			{HostPath: "/proc/driver/nvidia/gpus/0000:17:00.0", ContainerPath: "/proc/driver/nvidia/gpus/0000:17:00.0"},
		},
	}
	specMIG := &specs.Spec{
		Linux: &specs.Linux{
			Devices: []specs.LinuxDevice{
				{Path: "/dev/nvidia-caps/nvidia-cap13", Type: "c", Major: 238, Minor: 13},
				{Path: "/dev/nvidia-caps/nvidia-cap99", Type: "c", Major: 238, Minor: 99},
				{Path: "/dev/nvidiactl", Type: "c", Major: 195, Minor: 255},
				{Path: "/dev/net/tun", Type: "c", Major: 10, Minor: 200},
			},
		},
	}
	if err := SanitizeOCISpec(specMIG, polMIG, "ctr-mig", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(MIG) error = %v", err)
	}
	if len(specMIG.Linux.Devices) != 3 {
		t.Fatalf("MIG devices = %+v, want 3 devices (nvidia-cap13, nvidiactl, tun)", specMIG.Linux.Devices)
	}
	if !hasExactCharDeviceRule(specMIG.Linux.Resources.Devices, 238, 13) ||
		!hasExactCharDeviceRule(specMIG.Linux.Resources.Devices, 195, 255) ||
		!hasExactCharDeviceRule(specMIG.Linux.Resources.Devices, 10, 200) {
		t.Fatalf("missing expected MIG/control/extra cgroup rules: %+v", specMIG.Linux.Resources.Devices)
	}
	for _, r := range specMIG.Linux.Resources.Devices {
		if r.Allow && r.Major != nil && *r.Major == 238 {
			if r.Minor == nil || *r.Minor != 13 {
				t.Fatalf("unexpected broad or unrequested nvidia-caps cgroup rule: %+v", r)
			}
		}
	}
	if !slices.Contains(specMIG.Linux.MaskedPaths, "/proc/driver/nvidia/gpus/0000:65:00.0") ||
		slices.Contains(specMIG.Linux.MaskedPaths, "/proc/driver/nvidia/gpus/0000:17:00.0") {
		t.Fatalf("unexpected unallocated GPU proc masking: %v", specMIG.Linux.MaskedPaths)
	}
}

func TestSanitizeOCISpecExtraAllowedCapabilitiesAndCapBnd(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(fakeProc, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Baseline 0x404fb | CAP_NET_RAW (bit 13 = 0x2000) | CAP_MKNOD (bit 27 = 0x8000000) = 0x80424fb.
	// CAP_IPC_LOCK (bit 14) and CAP_SYS_ADMIN (bit 21) are NOT in CapBnd.
	if err := os.WriteFile(filepath.Join(fakeProc, "5678", "status"), []byte("CapBnd:\t00000000080424fb\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pol := nri.Policy{
		PodKey:                   "pod-caps",
		WorkloadPID:              5678,
		PodCgroup:                "/kubepods.slice/kubepods-pod1.slice",
		ExtraAllowedCapabilities: []string{"net_raw", "CAP_NET_RAW", "ipc_lock", "CAP_SYS_ADMIN", "cap_mknod", "CAP_CHOWN", "CAP_BOGUS"},
	}

	spec := &specs.Spec{
		Process: &specs.Process{
			Capabilities: &specs.LinuxCapabilities{
				Bounding:    []string{"net_raw", "CAP_IPC_LOCK", "CAP_SYS_ADMIN", "CAP_MKNOD", "CAP_CHOWN", "CAP_NET_ADMIN"},
				Effective:   []string{"net_raw", "CAP_IPC_LOCK", "CAP_SYS_ADMIN", "CAP_MKNOD", "CAP_CHOWN", "CAP_NET_ADMIN"},
				Permitted:   []string{"net_raw", "CAP_IPC_LOCK", "CAP_SYS_ADMIN", "CAP_MKNOD", "CAP_CHOWN", "CAP_NET_ADMIN"},
				Inheritable: []string{"net_raw", "CAP_IPC_LOCK", "CAP_MKNOD"},
				Ambient:     []string{"net_raw", "CAP_SYS_ADMIN", "CAP_MKNOD"},
			},
		},
	}
	if err := SanitizeOCISpec(spec, pol, "ctr-caps", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(extra caps) error = %v", err)
	}
	wantCaps := []string{"CAP_NET_RAW", "CAP_MKNOD", "CAP_CHOWN"}
	if !slices.Equal(spec.Process.Capabilities.Bounding, wantCaps) ||
		!slices.Equal(spec.Process.Capabilities.Effective, wantCaps) ||
		!slices.Equal(spec.Process.Capabilities.Permitted, wantCaps) {
		t.Fatalf("unexpected sanitized caps: %+v, want %v", spec.Process.Capabilities, wantCaps)
	}
	if !slices.Equal(spec.Process.Capabilities.Inheritable, []string{"CAP_NET_RAW", "CAP_MKNOD"}) ||
		!slices.Equal(spec.Process.Capabilities.Ambient, []string{"CAP_NET_RAW", "CAP_MKNOD"}) {
		t.Fatalf("unexpected inheritable/ambient caps: %+v", spec.Process.Capabilities)
	}

	// Verify exec CLI filtering with effectiveAllowedCapabilities respects CapBnd intersection.
	execAllowed := effectiveAllowedCapabilities(fakeProc, 5678, pol.ExtraAllowedCapabilities)
	execGot := sanitizeExecCLIArgsWithAllowed([]string{
		"exec", "--cap", "net_raw", "--cap=CAP_IPC_LOCK", "-c", "CAP_SYS_ADMIN", "--cap=mknod", "cid", "sh",
	}, execAllowed)
	execWant := []string{"exec", "--no-new-privs", "--cap", "CAP_NET_RAW", "--cap=CAP_MKNOD", "cid", "sh"}
	if !slices.Equal(execGot, execWant) {
		t.Fatalf("sanitizeExecCLIArgsWithAllowed() = %v, want %v", execGot, execWant)
	}

	// Missing /proc/<pid>/status fallback deduplicates, normalizes, and drops unknown capabilities.
	fallback := effectiveAllowedCapabilities(fakeProc, 999999, []string{"net_raw", "CAP_NET_RAW", "CAP_CHOWN", "CAP_BOGUS"})
	if !slices.Contains(fallback, "CAP_NET_RAW") || slices.Contains(fallback, "CAP_BOGUS") {
		t.Fatalf("unexpected fallback caps: %v", fallback)
	}
	countChown := 0
	countNetRaw := 0
	for _, c := range fallback {
		switch c {
		case "CAP_CHOWN":
			countChown++
		case "CAP_NET_RAW":
			countNetRaw++
		}
	}
	if countChown != 1 || countNetRaw != 1 {
		t.Fatalf("expected deduplicated capabilities in fallback, got %v", fallback)
	}
}

func TestSanitizePolicyPidsLimitAndMaxNofileOverrides(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	pidDir := filepath.Join(fakeProc, "5678")
	if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	limitsContent := "Max open files            65535                65535                files\n" +
		"Max processes             32768                32768                processes\n" +
		"Max realtime priority     0                    0\n"
	if err := os.WriteFile(filepath.Join(pidDir, "limits"), []byte(limitsContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. DefaultInnerPidsLimit=16384 (< Pod PidsLimit 629145) & DefaultMaxNofile=32768 override defaults.
	pol1 := nri.Policy{
		PodKey:                "pod-lim1",
		WorkloadPID:           5678,
		PodCgroup:             "/kubepods.slice/pod1.slice",
		PidsLimit:             629145,
		DefaultInnerPidsLimit: 16384,
		DefaultMaxNofile:      32768,
	}
	spec1 := &specs.Spec{
		Process: &specs.Process{
			Rlimits: []specs.POSIXRlimit{
				{Type: "RLIMIT_NOFILE", Soft: 1048576, Hard: 1048576},
				{Type: "RLIMIT_NPROC", Soft: 30000, Hard: 30000},
			},
		},
	}
	if err := SanitizeOCISpec(spec1, pol1, "ctr-lim1", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(lim1) error = %v", err)
	}
	if spec1.Linux.Resources.Pids == nil || spec1.Linux.Resources.Pids.Limit == nil || *spec1.Linux.Resources.Pids.Limit != 16384 {
		t.Fatalf("Pids.Limit = %+v, want 16384", spec1.Linux.Resources.Pids)
	}
	if spec1.Process.Rlimits[0].Hard != 32768 || spec1.Process.Rlimits[0].Soft != 32768 {
		t.Fatalf("RLIMIT_NOFILE = %+v, want 32768", spec1.Process.Rlimits[0])
	}
	if spec1.Process.Rlimits[1].Hard != 16384 || spec1.Process.Rlimits[1].Soft != 16384 {
		t.Fatalf("RLIMIT_NPROC = %+v, want 16384", spec1.Process.Rlimits[1])
	}
	pids500k := int64(500000)
	upd1 := &specs.LinuxResources{Pids: &specs.LinuxPids{Limit: &pids500k}}
	SanitizeUpdateResources(upd1, pol1)
	if *upd1.Pids.Limit != 16384 {
		t.Fatalf("SanitizeUpdateResources(pol1) Pids.Limit = %d, want 16384", *upd1.Pids.Limit)
	}

	// 2. DefaultInnerPidsLimit=2048 clamps lower than Pod PidsLimit=4096.
	pol2 := pol1
	pol2.PidsLimit = 4096
	pol2.DefaultInnerPidsLimit = 2048
	spec2 := &specs.Spec{
		Process: &specs.Process{
			Rlimits: []specs.POSIXRlimit{{Type: "RLIMIT_NPROC", Soft: 8192, Hard: 8192}},
		},
	}
	if err := SanitizeOCISpec(spec2, pol2, "ctr-lim2", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(lim2) error = %v", err)
	}
	if *spec2.Linux.Resources.Pids.Limit != 2048 || spec2.Process.Rlimits[0].Hard != 2048 {
		t.Fatalf("pol2 limits = (pids=%d, nproc=%d), want (2048, 2048)", *spec2.Linux.Resources.Pids.Limit, spec2.Process.Rlimits[0].Hard)
	}
	pids500k2 := int64(500000)
	upd2 := &specs.LinuxResources{Pids: &specs.LinuxPids{Limit: &pids500k2}}
	SanitizeUpdateResources(upd2, pol2)
	if *upd2.Pids.Limit != 2048 {
		t.Fatalf("SanitizeUpdateResources(pol2) Pids.Limit = %d, want 2048", *upd2.Pids.Limit)
	}

	// 3. DefaultInnerPidsLimit=16384 is still capped by Pod PidsLimit=4096.
	pol3 := pol1
	pol3.PidsLimit = 4096
	pol3.DefaultInnerPidsLimit = 16384
	spec3 := &specs.Spec{
		Process: &specs.Process{
			Rlimits: []specs.POSIXRlimit{{Type: "RLIMIT_NPROC", Soft: 16384, Hard: 16384}},
		},
	}
	if err := SanitizeOCISpec(spec3, pol3, "ctr-lim3", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(lim3) error = %v", err)
	}
	if *spec3.Linux.Resources.Pids.Limit != 4096 || spec3.Process.Rlimits[0].Hard != 4096 {
		t.Fatalf("pol3 limits = (pids=%d, nproc=%d), want (4096, 4096)", *spec3.Linux.Resources.Pids.Limit, spec3.Process.Rlimits[0].Hard)
	}
	pids500k3 := int64(500000)
	upd3 := &specs.LinuxResources{Pids: &specs.LinuxPids{Limit: &pids500k3}}
	SanitizeUpdateResources(upd3, pol3)
	if *upd3.Pids.Limit != 4096 {
		t.Fatalf("SanitizeUpdateResources(pol3) Pids.Limit = %d, want 4096", *upd3.Pids.Limit)
	}

	// 4. Outer Pod RLIMIT_NOFILE=4096 cannot be exceeded even when DefaultMaxNofile=32768.
	if err := os.WriteFile(filepath.Join(pidDir, "limits"), []byte("Max open files            4096                 4096                 files\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec4 := &specs.Spec{
		Process: &specs.Process{
			Rlimits: []specs.POSIXRlimit{{Type: "RLIMIT_NOFILE", Soft: 32768, Hard: 32768}},
		},
	}
	if err := SanitizeOCISpec(spec4, pol1, "ctr-lim4", fakeProc, filepath.Join(dir, "cg")); err != nil {
		t.Fatalf("SanitizeOCISpec(lim4) error = %v", err)
	}
	if spec4.Process.Rlimits[0].Hard != 4096 || spec4.Process.Rlimits[0].Soft != 4096 {
		t.Fatalf("RLIMIT_NOFILE = %+v, want clamped to outer Pod 4096", spec4.Process.Rlimits[0])
	}

	// 5. Unlimited outer limits still clamp to DefaultMaxNofile and DefaultInnerPidsLimit.
	rlimitsOut := sanitizeOCIRlimits(
		[]specs.POSIXRlimit{
			{Type: "RLIMIT_NOFILE", Soft: 1048576, Hard: 1048576},
			{Type: "RLIMIT_NPROC", Soft: 999999, Hard: 999999},
		},
		map[string]uint64{
			"RLIMIT_NOFILE": nri.RlimitUnlimited,
			"RLIMIT_NPROC":  nri.RlimitUnlimited,
		},
		nri.Policy{DefaultInnerPidsLimit: 12288, DefaultMaxNofile: 16384},
	)
	if rlimitsOut[0].Hard != 16384 || rlimitsOut[1].Hard != 12288 {
		t.Fatalf("sanitizeOCIRlimits(unlimited) = %+v, want (16384, 12288)", rlimitsOut)
	}
}

func TestSanitizeNamespacesDisallowHostNetworkAndPID(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	fakeProc := filepath.Join(dir, "proc")
	cgRoot := filepath.Join(dir, "cg")
	for _, pid := range []string{"5678", "5680", "8888"} {
		if err := os.MkdirAll(filepath.Join(fakeProc, pid, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, cgSub := range []string{
		filepath.Join("kubepods.slice", "kubepods-pod1.slice", "cri-containerd-outer.scope"),
		filepath.Join("kubepods.slice", "kubepods-pod1.slice", "docker", "ctr-sibling"),
	} {
		if err := os.MkdirAll(filepath.Join(cgRoot, cgSub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(fakeProc, "5680", "cgroup"), []byte("0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-outer.scope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeProc, "8888", "cgroup"), []byte("0::/kubepods.slice/kubepods-pod1.slice/docker/ctr-sibling\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	allowFalse := false
	pol := nri.Policy{
		PodKey:           "pod-ns",
		WorkloadPID:      5678,
		PodCgroup:        "/kubepods.slice/kubepods-pod1.slice",
		PrivateDir:       filepath.Join(dir, "priv"),
		AllowHostNetwork: &allowFalse,
		AllowHostPID:     &allowFalse,
	}

	nsByType := func(namespaces []specs.LinuxNamespace) map[specs.LinuxNamespaceType]string {
		out := make(map[specs.LinuxNamespaceType]string, len(namespaces))
		for _, ns := range namespaces {
			out[ns.Type] = ns.Path
		}
		return out
	}

	// 1. Omitted NetworkNamespace & PIDNamespace (--net=host --pid=host) -> forced fresh ("").
	specOmitted := &specs.Spec{}
	if err := SanitizeOCISpec(specOmitted, pol, "ctr-ns1", fakeProc, cgRoot); err != nil {
		t.Fatalf("SanitizeOCISpec(omitted) error = %v", err)
	}
	ns1 := nsByType(specOmitted.Linux.Namespaces)
	if p, ok := ns1[specs.NetworkNamespace]; !ok || p != "" {
		t.Fatalf("NetworkNamespace = (%q, %v), want fresh \"\"", p, ok)
	}
	if p, ok := ns1[specs.PIDNamespace]; !ok || p != "" {
		t.Fatalf("PIDNamespace = (%q, %v), want fresh \"\"", p, ok)
	}
	if !ShouldUseNestedPIDNS(specOmitted, pol) {
		t.Fatal("expected ShouldUseNestedPIDNS = true when fresh PIDNS forced and IsolatePID=false")
	}
	if specOmitted.Linux.Sysctl["net.ipv4.ping_group_range"] == "" {
		t.Fatalf("expected ping_group_range sysctl enabled in forced fresh NetNS, got %+v", specOmitted.Linux.Sysctl)
	}

	// 2. Explicit DevBox Pod NetNS/PIDNS paths -> forced fresh ("").
	specPodNS := &specs.Spec{
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.NetworkNamespace, Path: filepath.Join(fakeProc, "5678", "ns", "net")},
				{Type: specs.PIDNamespace, Path: filepath.Join(fakeProc, "5678", "ns", "pid")},
			},
		},
	}
	if err := SanitizeOCISpec(specPodNS, pol, "ctr-ns2", fakeProc, cgRoot); err != nil {
		t.Fatalf("SanitizeOCISpec(podNS) error = %v", err)
	}
	ns2 := nsByType(specPodNS.Linux.Namespaces)
	if ns2[specs.NetworkNamespace] != "" || ns2[specs.PIDNamespace] != "" {
		t.Fatalf("Pod NetNS/PIDNS paths must be replaced with \"\": %+v", ns2)
	}

	// 3. Outer DevBox child PIDNS (5680) and host NetNS (/proc/1/ns/net) -> forced fresh ("").
	specOuterChild := &specs.Spec{
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.NetworkNamespace, Path: "/proc/1/ns/net"},
				{Type: specs.PIDNamespace, Path: filepath.Join(fakeProc, "5680", "ns", "pid")},
			},
		},
	}
	if err := SanitizeOCISpec(specOuterChild, pol, "ctr-ns3", fakeProc, cgRoot); err != nil {
		t.Fatalf("SanitizeOCISpec(outerChild) error = %v", err)
	}
	ns3 := nsByType(specOuterChild.Linux.Namespaces)
	if ns3[specs.NetworkNamespace] != "" || ns3[specs.PIDNamespace] != "" {
		t.Fatalf("host NetNS and outer child PIDNS must be replaced with \"\": %+v", ns3)
	}

	// 4. Private execNetnsPrefix NetNS and sibling inner container PIDNS (8888) -> preserved.
	execNetns := filepath.Join(pol.PrivateDir, "exec", "netns", "sandbox-1")
	siblingPIDNS := filepath.Join(fakeProc, "8888", "ns", "pid")
	specAllowed := &specs.Spec{
		Linux: &specs.Linux{
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.NetworkNamespace, Path: execNetns},
				{Type: specs.PIDNamespace, Path: siblingPIDNS},
			},
		},
	}
	if err := SanitizeOCISpec(specAllowed, pol, "ctr-ns4", fakeProc, cgRoot); err != nil {
		t.Fatalf("SanitizeOCISpec(allowed) error = %v", err)
	}
	ns4 := nsByType(specAllowed.Linux.Namespaces)
	if ns4[specs.NetworkNamespace] != execNetns || ns4[specs.PIDNamespace] != siblingPIDNS {
		t.Fatalf("expected execNetns and sibling inner PIDNS preserved, got %+v", ns4)
	}
}
