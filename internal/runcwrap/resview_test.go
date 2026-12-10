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
	"strconv"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestSanitizeOCISpecInjectsResViewHookAndStripsUntrustedHooks(t *testing.T) {
	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc")
	cgRoot := filepath.Join(tmp, "cgroup")
	pid := 4242
	if err := os.MkdirAll(filepath.Join(procRoot, strconv.Itoa(pid), "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cgRoot, "kubepods.slice", "pod1.slice"), 0o755); err != nil {
		t.Fatal(err)
	}

	lxcfsProc := filepath.Join(tmp, "lxcfs", "proc")
	if err := os.MkdirAll(lxcfsProc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lxcfsProc, "meminfo"), []byte(""), 0o444); err != nil {
		t.Fatal(err)
	}

	privDir := filepath.Join(tmp, "run", "pod1", "private")
	pol := nri.Policy{
		PodKey:            "pod1",
		WorkloadPID:       pid,
		PodCgroup:         "/kubepods.slice/pod1.slice",
		PrivateDir:        privDir,
		BindsDir:          filepath.Join(privDir, "binds"),
		DataDir:           filepath.Join(tmp, "data", "pod1"),
		LXCFSProcDir:      lxcfsProc,
		SingleProcessOOM:  true,
		RuntimeHookBin:    "/opt/docker-nri/bin/docker-nri-runc",
		RuntimePolicyPath: filepath.Join(privDir, "policy.json"),
		ResViewMounts: []nri.ResViewMount{
			{HostPath: "/run/resview-nri/fuse/meminfo", ContainerPath: "/proc/meminfo"},
			{HostPath: "/run/resview-nri/fuse/c/c-0123456789abcdef/sys-cpu", ContainerPath: "/sys/devices/system/cpu"},
		},
	}

	optDir := t.TempDir()
	fakeDockerd := filepath.Join(optDir, "bin", "dockerd")
	if err := os.MkdirAll(filepath.Dir(fakeDockerd), 0o755); err != nil {
		t.Fatalf("mkdir fake bin: %v", err)
	}
	if err := os.WriteFile(fakeDockerd, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake dockerd: %v", err)
	}
	fakeProcExe := filepath.Join(t.TempDir(), "exe")
	if err := os.Symlink(fakeDockerd, fakeProcExe); err != nil {
		t.Fatalf("symlink fake exe: %v", err)
	}
	pol.RuntimeHookBin = filepath.Join(optDir, "bin", "docker-nri-runc")

	spec := &specs.Spec{
		Process: &specs.Process{},
		Linux:   &specs.Linux{},
		Mounts: []specs.Mount{
			{Destination: "/proc", Type: "proc", Source: "proc"},
			{Destination: "/sys", Type: "sysfs", Source: "sysfs"},
		},
		Hooks: &specs.Hooks{
			Prestart: []specs.Hook{
				{Path: "/evil/prestart", Args: []string{"evil"}},
				{Path: fakeProcExe, Args: []string{"libnetwork-setkey", "-exec-root=/run/docker-nri/pod1/private/exec", "ctr123", "netctlr"}},
			},
			CreateContainer: []specs.Hook{{Path: "/evil/create"}},
		},
	}

	if err := SanitizeOCISpec(spec, pol, "ctr123", procRoot, cgRoot); err != nil {
		t.Fatalf("SanitizeOCISpec: %v", err)
	}

	// Untrusted hooks must be stripped; libnetwork-setkey Prestart and our trusted resview hook remain.
	if spec.Hooks == nil || len(spec.Hooks.Prestart) != 1 || spec.Hooks.Prestart[0].Args[0] != "libnetwork-setkey" || len(spec.Hooks.CreateContainer) != 1 {
		t.Fatalf("unexpected spec.Hooks: %+v", spec.Hooks)
	}
	h := spec.Hooks.CreateContainer[0]
	if h.Path != pol.RuntimeHookBin {
		t.Fatalf("hook path = %q, want %q", h.Path, pol.RuntimeHookBin)
	}
	if len(h.Args) != 3 || h.Args[1] != "--resview-oci-hook" || h.Args[2] != "--policy-file="+pol.RuntimePolicyPath {
		t.Fatalf("unexpected hook args: %v", h.Args)
	}
	// Legacy LXCFS mounts must be skipped when ResViewMounts is active.
	for _, m := range spec.Mounts {
		if m.Destination == "/proc/meminfo" {
			t.Fatalf("legacy LXCFS mount should not be injected when ResViewMounts is non-empty: %+v", m)
		}
	}
	// Single-process OOM must propagate into Unified cgroup v2 settings.
	if spec.Linux.Resources == nil || spec.Linux.Resources.Unified["memory.oom.group"] != "0" {
		t.Fatalf("expected Unified[memory.oom.group]=0, got %+v", spec.Linux.Resources)
	}

	// When neither /proc nor /sys is mounted, no resview hook should be injected.
	scratchSpec := &specs.Spec{
		Process: &specs.Process{},
		Linux:   &specs.Linux{},
		Mounts:  []specs.Mount{},
		Hooks:   &specs.Hooks{CreateContainer: []specs.Hook{{Path: "/evil/hook"}}},
	}
	if err := SanitizeOCISpec(scratchSpec, pol, "ctr456", procRoot, cgRoot); err != nil {
		t.Fatalf("SanitizeOCISpec(scratch): %v", err)
	}
	if scratchSpec.Hooks != nil {
		t.Fatalf("expected nil Hooks for spec without /proc or /sys, got %+v", scratchSpec.Hooks)
	}
}
