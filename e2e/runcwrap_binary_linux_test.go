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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestE2ERuncWrapBinaryLinuxCreateExecUpdateAndFailClosed(t *testing.T) {
	work := newShortTempDir(t, "dnri-runc-lnx-*")
	fakeRunc, dumpDir := writeFakeHostRunc(t, work)
	runtimeRoot := filepath.Join(work, "run")
	optDir := filepath.Join(work, "opt")
	podKey := "pod-runc-e2e"
	privDir := filepath.Join(runtimeRoot, podKey, "private")
	bindsDir := filepath.Join(privDir, "binds", "main")
	stagedBind := filepath.Join(bindsDir, "deadbeef")
	shmDir := filepath.Join(privDir, "shm")
	emptyDir := filepath.Join(privDir, "empty")
	dataDir := filepath.Join(work, "data", podKey)

	for _, d := range []string{
		filepath.Join(optDir, "bin"),
		stagedBind, shmDir, emptyDir, dataDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Create fake docker-nri-reaper and fake dockerd binary for hook trust check.
	reaperBin := filepath.Join(optDir, "bin", "docker-nri-reaper")
	fakeDockerd := filepath.Join(optDir, "bin", "dockerd")
	if err := os.WriteFile(reaperBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeDockerd, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	selfPID := os.Getpid()
	selfTicks, ok := nri.ReadProcessStartTicks("/proc", selfPID)
	if !ok || selfTicks == 0 {
		t.Fatalf("ReadProcessStartTicks(%d) failed on Linux", selfPID)
	}

	writePolicy := func(pol nri.Policy) string {
		polPath := filepath.Join(privDir, "policy.json")
		raw, err := json.Marshal(pol)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(polPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return polPath
	}

	capAll := uint64(0xfffffffffff)
	minOom := 50
	pol := nri.Policy{
		PodKey:                podKey,
		PodNamespace:          "default",
		PodName:               "runc-pod",
		WorkloadPID:           selfPID,
		WorkloadStartTicks:    selfTicks,
		PodCgroup:             "/kubepods.slice/kubepods-burstable-podrunc.slice",
		MountPath:             "/run/docker",
		GuestDir:              filepath.Join(runtimeRoot, podKey, "guest"),
		PrivateDir:            privDir,
		BindsDir:              filepath.Join(privDir, "binds"),
		DataDir:               dataDir,
		MemoryLimitBytes:      1 << 30,
		CPUQuota:              100000,
		CPUPeriod:             100000,
		PidsLimit:             512,
		DefaultInnerPidsLimit: 512,
		OuterCapBnd:           &capAll,
		MinInnerOomScoreAdj:   &minOom,
		SingleProcessOOM:      true,
	}
	polPath := writePolicy(pol)

	baseEnv := []string{
		"PATH=/usr/bin:/bin",
		"DOCKER_NRI_HOST_RUNC=" + fakeRunc,
		"DOCKER_NRI_RUNTIME_ROOT=" + runtimeRoot,
		"DOCKER_NRI_OPT_DIR=" + optDir,
		"DOCKER_NRI_POLICY_FILE=" + polPath,
		"E2E_RUNC_DUMP_DIR=" + dumpDir,
	}
	runcBin := filepath.Join(e2eBinRoot, "bin", "docker-nri-runc")
	buildkitBin := filepath.Join(e2eBinRoot, "bin", "buildkit-runc")

	// 1. Positive `create` + BuildKit nested PIDNS + full OCI spec sanitization.
	makeBundle := func(name string, spec specs.Spec) string {
		bDir := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Join(bDir, "rootfs"), 0o755); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bDir, "config.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return bDir
	}

	oomNeg := -500
	memOver := int64(8 << 30)
	pidsSmall := int64(10)
	bundleSpec := specs.Spec{
		Version: "1.0.2",
		Root:    &specs.Root{Path: "rootfs"},
		Process: &specs.Process{
			NoNewPrivileges: false,
			OOMScoreAdj:     &oomNeg,
			ApparmorProfile: "unconfined",
			Capabilities: &specs.LinuxCapabilities{
				Bounding:  []string{"CAP_SYS_ADMIN", "CAP_NET_BIND_SERVICE", "CAP_CHOWN"},
				Effective: []string{"CAP_SYS_ADMIN", "CAP_NET_BIND_SERVICE"},
				Permitted: []string{"CAP_SYS_ADMIN", "CAP_NET_BIND_SERVICE"},
			},
		},
		Hooks: &specs.Hooks{
			Prestart: []specs.Hook{
				{Path: fakeDockerd, Args: []string{"libnetwork-setkey", "ctr-ok", "ns"}},
				{Path: "/bin/sh", Args: []string{"sh", "-c", "evil"}},
			},
		},
		Mounts: []specs.Mount{
			{Destination: "/proc", Type: "proc", Source: "proc"},
			{Destination: "/dev/shm", Type: "bind", Source: "/dev/shm", Options: []string{"rbind", "rw"}},
			{Destination: "/work", Type: "bind", Source: stagedBind, Options: []string{"rbind", "rw"}},
			{Destination: "/sys", Type: "sysfs", Source: "sysfs", Options: []string{"rw"}},
		},
		Linux: &specs.Linux{
			CgroupsPath: "/evil/host/cgroup",
			Namespaces: []specs.LinuxNamespace{
				{Type: specs.PIDNamespace},
				{Type: specs.NetworkNamespace},
				{Type: specs.MountNamespace},
				{Type: specs.UserNamespace},
			},
			Sysctl: map[string]string{
				"net.ipv4.ip_forward": "1",
				"kernel.shmmax":       "999999",
			},
			Resources: &specs.LinuxResources{
				Memory:  &specs.LinuxMemory{Limit: &memOver},
				Pids:    &specs.LinuxPids{Limit: &pidsSmall},
				Unified: map[string]string{"pids.max": "max", "memory.max": "max"},
			},
		},
	}
	bDir := makeBundle("bundle-create", bundleSpec)
	_ = os.RemoveAll(dumpDir)
	code, _, stderr := runRuncWrapperBinary(buildkitBin, baseEnv, "", "create", "--bundle", bDir, "ctr-ok")
	if code != 0 {
		t.Fatalf("buildkit-runc create failed: code=%d stderr=%q", code, stderr)
	}

	// Verify nested PIDNS env injected pointing at <privateDir>/empty!
	dumpedEnvBytes, _ := os.ReadFile(filepath.Join(dumpDir, "env.txt"))
	dumpedEnv := string(dumpedEnvBytes)
	wantParent := fmt.Sprintf("DOCKER_NRI_PARENT_PIDNS=/proc/%d/ns/pid", selfPID)
	wantReaper := "DOCKER_NRI_REAPER_BIN=" + reaperBin
	wantEmpty := "DOCKER_NRI_EMPTY_DIR=" + emptyDir
	for _, want := range []string{wantParent, wantReaper, wantEmpty} {
		if !strings.Contains(dumpedEnv, want) {
			t.Fatalf("expected %q in runc-real env:\n%s", want, dumpedEnv)
		}
	}

	// Inspect sanitized config.json written back to bundle.
	sanitizedRaw, err := os.ReadFile(filepath.Join(bDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var gotSpec specs.Spec
	if err := json.Unmarshal(sanitizedRaw, &gotSpec); err != nil {
		t.Fatal(err)
	}
	if !gotSpec.Process.NoNewPrivileges {
		t.Fatal("NoNewPrivileges must be true")
	}
	if gotSpec.Process.ApparmorProfile == "unconfined" {
		t.Fatal("ApparmorProfile unconfined was not stripped")
	}
	if gotSpec.Process.OOMScoreAdj == nil || *gotSpec.Process.OOMScoreAdj < 50 {
		t.Fatalf("OOMScoreAdj not clamped >= 50: %v", gotSpec.Process.OOMScoreAdj)
	}
	if slices.Contains(gotSpec.Process.Capabilities.Bounding, "CAP_SYS_ADMIN") {
		t.Fatalf("CAP_SYS_ADMIN leaked in Bounding: %v", gotSpec.Process.Capabilities.Bounding)
	}
	if !slices.Contains(gotSpec.Process.Capabilities.Bounding, "CAP_NET_BIND_SERVICE") {
		t.Fatalf("CAP_NET_BIND_SERVICE unexpectedly dropped: %v", gotSpec.Process.Capabilities.Bounding)
	}
	if gotSpec.Linux.CgroupsPath != pol.PodCgroup+"/docker/ctr-ok" {
		t.Fatalf("CgroupsPath = %q, want %s/docker/ctr-ok", gotSpec.Linux.CgroupsPath, pol.PodCgroup)
	}
	if gotSpec.Linux.Resources.Memory == nil || *gotSpec.Linux.Resources.Memory.Limit != 1<<30 {
		t.Fatalf("Memory.Limit not clamped to 1GiB: %+v", gotSpec.Linux.Resources.Memory)
	}
	// Explicit small pidsLimit=10 gets +1 reaper slot -> 11.
	if gotSpec.Linux.Resources.Pids == nil || *gotSpec.Linux.Resources.Pids.Limit != 11 {
		t.Fatalf("Pids.Limit = %v, want 11 (10 + 1 reaper slot)", gotSpec.Linux.Resources.Pids)
	}
	// Attacker Unified overrides stripped; only SingleProcessOOM memory.oom.group=0 present.
	if gotSpec.Linux.Resources.Unified["pids.max"] != "" || gotSpec.Linux.Resources.Unified["memory.oom.group"] != "0" {
		t.Fatalf("unexpected Unified map: %+v", gotSpec.Linux.Resources.Unified)
	}
	if gotSpec.Linux.Seccomp == nil || len(gotSpec.Linux.Seccomp.Syscalls) == 0 {
		t.Fatal("default seccomp profile was not injected")
	}
	if _, hasKernel := gotSpec.Linux.Sysctl["kernel.shmmax"]; hasKernel {
		t.Fatalf("unsafe kernel.shmmax sysctl leaked: %+v", gotSpec.Linux.Sysctl)
	}
	if gotSpec.Linux.Sysctl["net.ipv4.ip_forward"] != "1" {
		t.Fatalf("safe net.ipv4 sysctl dropped: %+v", gotSpec.Linux.Sysctl)
	}
	if gotSpec.Hooks == nil || len(gotSpec.Hooks.Prestart) != 1 || gotSpec.Hooks.Prestart[0].Args[0] != "libnetwork-setkey" {
		t.Fatalf("hooks not sanitized properly: %+v", gotSpec.Hooks)
	}
	for _, m := range gotSpec.Mounts {
		switch m.Destination {
		case "/dev/shm":
			if m.Source != shmDir {
				t.Fatalf("/dev/shm source = %q, want %q", m.Source, shmDir)
			}
		case "/work":
			if !slices.Contains(m.Options, "nosuid") || !slices.Contains(m.Options, "nodev") {
				t.Fatalf("/work staged bind missing nosuid/nodev: %v", m.Options)
			}
		case "/sys":
			if !slices.Contains(m.Options, "ro") {
				t.Fatalf("/sys missing ro: %v", m.Options)
			}
		}
	}

	// 2. Positive `exec` sanitization: strips --cap CAP_SYS_ADMIN, injects --no-new-privs, sanitizes --process JSON.
	procFile := filepath.Join(work, "exec-process.json")
	execProc := specs.Process{
		Args:            []string{"/bin/sh"},
		NoNewPrivileges: false,
		OOMScoreAdj:     &oomNeg,
		Capabilities: &specs.LinuxCapabilities{
			Bounding:  []string{"CAP_SYS_ADMIN", "CAP_CHOWN"},
			Effective: []string{"CAP_SYS_ADMIN", "CAP_CHOWN"},
			Permitted: []string{"CAP_SYS_ADMIN", "CAP_CHOWN"},
		},
	}
	rawExec, _ := json.Marshal(execProc)
	if err := os.WriteFile(procFile, rawExec, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(dumpDir)
	code, _, stderr = runRuncWrapperBinary(runcBin, baseEnv, "",
		"exec", "--cap", "CAP_SYS_ADMIN", "--cap", "CAP_CHOWN", "--process", procFile, "ctr-ok")
	if code != 0 {
		t.Fatalf("runc exec failed: code=%d stderr=%q", code, stderr)
	}
	dumpedArgs, _ := os.ReadFile(filepath.Join(dumpDir, "args.txt"))
	if strings.Contains(string(dumpedArgs), "CAP_SYS_ADMIN") || !strings.Contains(string(dumpedArgs), "--no-new-privs") {
		t.Fatalf("sanitized exec args wrong:\n%s", dumpedArgs)
	}
	sanExecRaw, _ := os.ReadFile(procFile)
	var gotExec specs.Process
	_ = json.Unmarshal(sanExecRaw, &gotExec)
	if !gotExec.NoNewPrivileges || slices.Contains(gotExec.Capabilities.Bounding, "CAP_SYS_ADMIN") {
		t.Fatalf("sanitized exec process.json wrong: %+v", gotExec)
	}

	// 3. Positive `update` via stdin `-` with forbidden CLI flags & oversized resources + Unified override.
	_ = os.RemoveAll(dumpDir)
	updateEnv := append(append([]string{}, baseEnv...), "E2E_RUNC_READ_STDIN=1")
	updateJSON := `{"memory":{"limit":99999999999},"pids":{"limit":999999},"unified":{"pids.max":"max"}}`
	code, _, stderr = runRuncWrapperBinary(runcBin, updateEnv, updateJSON,
		"update", "--kernel-memory", "100m", "--cpuset-cpus", "0-7", "--resources", "-", "ctr-ok")
	if code != 0 {
		t.Fatalf("runc update stdin failed: code=%d stderr=%q", code, stderr)
	}
	dumpedArgs, _ = os.ReadFile(filepath.Join(dumpDir, "args.txt"))
	if strings.Contains(string(dumpedArgs), "--kernel-memory") || strings.Contains(string(dumpedArgs), "--cpuset-cpus") {
		t.Fatalf("forbidden update CLI flags leaked:\n%s", dumpedArgs)
	}
	dumpedStdin, _ := os.ReadFile(filepath.Join(dumpDir, "stdin.txt"))
	var gotUpd specs.LinuxResources
	if err := json.Unmarshal(dumpedStdin, &gotUpd); err != nil {
		t.Fatalf("unmarshal update stdin %q: %v", dumpedStdin, err)
	}
	if gotUpd.Memory == nil || *gotUpd.Memory.Limit != 1<<30 || gotUpd.Pids == nil || *gotUpd.Pids.Limit != 512 || len(gotUpd.Unified) != 0 {
		t.Fatalf("update stdin resources not sanitized: %+v", gotUpd)
	}

	// 4. Negative fail-closed: forbidden host bind mount in config.json leaves zero .nri.tmp and never execs runc-real.
	badSpec := bundleSpec
	badSpec.Mounts = append([]specs.Mount{}, bundleSpec.Mounts...)
	badSpec.Mounts = append(badSpec.Mounts, specs.Mount{
		Destination: "/host-etc", Type: "bind", Source: "/etc", Options: []string{"rbind", "ro"},
	})
	badBundle := makeBundle("bundle-bad-bind", badSpec)
	_ = os.RemoveAll(dumpDir)
	code, _, _ = runRuncWrapperBinary(runcBin, baseEnv, "", "create", "--bundle", badBundle, "ctr-bad")
	if code == 0 {
		t.Fatal("create with forbidden host /etc bind must fail closed")
	}
	if _, err := os.Stat(filepath.Join(dumpDir, "invoked")); !os.IsNotExist(err) {
		t.Fatal("forbidden bind unexpectedly invoked runc-real")
	}
	if _, err := os.Stat(filepath.Join(badBundle, "config.json.nri.tmp")); !os.IsNotExist(err) {
		t.Fatal("failed create left orphan config.json.nri.tmp")
	}

	// 5. Negative fail-closed: recycled WorkloadPID (wrong start ticks) rejected on create, exec, AND update!
	recycledPol := pol
	recycledPol.WorkloadStartTicks = selfTicks + 999999
	writePolicy(recycledPol)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"create", []string{"create", "--bundle", bDir, "ctr-recycled"}},
		{"exec", []string{"exec", "ctr-recycled", "/bin/sh"}},
		{"update", []string{"update", "--resources", "-", "ctr-recycled"}},
	} {
		_ = os.RemoveAll(dumpDir)
		code, _, stderr = runRuncWrapperBinary(runcBin, baseEnv, updateJSON, tc.args...)
		if code == 0 || !strings.Contains(stderr, "recycled") {
			t.Fatalf("recycled PID %s: code=%d stderr=%q, want fail-closed", tc.name, code, stderr)
		}
		if _, err := os.Stat(filepath.Join(dumpDir, "invoked")); !os.IsNotExist(err) {
			t.Fatalf("recycled PID %s unexpectedly invoked runc-real", tc.name)
		}
	}
}
