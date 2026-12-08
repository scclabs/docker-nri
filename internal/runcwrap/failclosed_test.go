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
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/scclabs/docker-nri/internal/nri"
)

// writeFakeStat writes a minimal /proc/<pid>/stat whose field 22 (starttime) is ticks.
func writeFakeStat(t testing.TB, procRoot string, pid int, ticks uint64) {
	t.Helper()
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	fields := make([]string, 30)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[19] = strconv.FormatUint(ticks, 10)
	line := strconv.Itoa(pid) + " (sh) " + strings.Join(fields, " ") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestExecFailsClosedOnPolicyAndIdentityErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	runtimeRoot := filepath.Join(dir, "run")
	privDir := filepath.Join(runtimeRoot, "pod-x", "private")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	procRoot := filepath.Join(dir, "proc")
	writeFakeStat(t, procRoot, 4242, 777)
	policyPath := filepath.Join(privDir, "policy.json")
	env := []string{"DOCKER_NRI_POLICY_FILE=" + policyPath}
	args := []string{"exec", "--cap", "CAP_SYS_ADMIN", "cid", "sh"}
	inv := ParseRuncArgs(args)

	// 1. Missing policy.json.
	if _, err := prepareExec(runtimeRoot, procRoot, env, inv, args); err == nil {
		t.Fatal("prepareExec with missing policy.json must fail closed")
	}
	// 2. Corrupt policy.json.
	if err := os.WriteFile(policyPath, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareExec(runtimeRoot, procRoot, env, inv, args); err == nil {
		t.Fatal("prepareExec with corrupt policy.json must fail closed")
	}
	// 3. Start ticks mismatch (recycled PID).
	write := func(pol nri.Policy) {
		raw, err := json.Marshal(pol)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(policyPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(nri.Policy{PodKey: "pod-x", WorkloadPID: 4242, WorkloadStartTicks: 778})
	if _, err := prepareExec(runtimeRoot, procRoot, env, inv, args); err == nil {
		t.Fatal("prepareExec with starttime mismatch must fail closed")
	}
	// 4. Dead workload PID.
	write(nri.Policy{PodKey: "pod-x", WorkloadPID: 9999})
	if _, err := prepareExec(runtimeRoot, procRoot, env, inv, args); err == nil {
		t.Fatal("prepareExec with dead workload PID must fail closed")
	}
	// 5. Unresolvable policy location.
	if _, err := prepareExec(runtimeRoot, procRoot, nil, ParseRuncArgs([]string{"exec", "cid"}), args); err == nil {
		t.Fatal("prepareExec without a resolvable policy must fail closed")
	}
	// 6. Valid identity: CapBnd snapshot strips SYS_ADMIN.
	capBnd := uint64(1) << 0 // CAP_CHOWN only
	write(nri.Policy{PodKey: "pod-x", WorkloadPID: 4242, WorkloadStartTicks: 777, OuterCapBnd: &capBnd})
	got, err := prepareExec(runtimeRoot, procRoot, env, inv, args)
	if err != nil {
		t.Fatalf("prepareExec(valid) error = %v", err)
	}
	for _, tok := range got {
		if strings.Contains(tok, "SYS_ADMIN") {
			t.Fatalf("SYS_ADMIN survived exec sanitization: %v", got)
		}
	}
}

func TestSanitizeOCISpecRejectsRecycledWorkloadPID(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	procRoot := filepath.Join(dir, "proc")
	writeFakeStat(t, procRoot, 5678, 100)
	pol := nri.Policy{
		PodKey:             "pod-1",
		WorkloadPID:        5678,
		WorkloadStartTicks: 101,
		PodCgroup:          "/kubepods.slice/kubepods-pod1.slice",
	}
	if err := SanitizeOCISpec(&specs.Spec{}, pol, "c", procRoot, filepath.Join(dir, "cgroup")); err == nil {
		t.Fatal("SanitizeOCISpec must reject a recycled WorkloadPID")
	}
	pol.WorkloadStartTicks = 100
	if err := SanitizeOCISpec(&specs.Spec{}, pol, "c", procRoot, filepath.Join(dir, "cgroup")); err != nil {
		t.Fatalf("SanitizeOCISpec(matching ticks) error = %v", err)
	}
}

func TestSanitizeMountsAcceptsPerAttachmentBindsSubdirs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	procRoot := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(procRoot, "5678", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(dir, "run", "pod-1", "private")
	pol := nri.Policy{
		PodKey:      "pod-1",
		WorkloadPID: 5678,
		PodCgroup:   "/kubepods.slice/kubepods-pod1.slice",
		PrivateDir:  privateDir,
		// Attachment-scoped policy: BindsDir points at the attachment subdir.
		BindsDir: filepath.Join(privateDir, "binds", "sidecar"),
	}
	ok := []string{
		filepath.Join(privateDir, "binds", "sidecar", "abc"),
		filepath.Join(privateDir, "binds", "main", "def"),
		filepath.Join(privateDir, "binds", "legacykey"),
	}
	for _, src := range ok {
		spec := &specs.Spec{Mounts: []specs.Mount{{Destination: "/w", Type: "bind", Source: src, Options: []string{"rbind"}}}}
		if err := SanitizeOCISpec(spec, pol, "c", procRoot, filepath.Join(dir, "cgroup")); err != nil {
			t.Fatalf("staged source %q rejected: %v", src, err)
		}
	}
	bad := []string{
		filepath.Join(privateDir, "binds"),
		filepath.Join(privateDir, "policy.json"),
		filepath.Join(privateDir, "daemon.sock"),
	}
	for _, src := range bad {
		spec := &specs.Spec{Mounts: []specs.Mount{{Destination: "/w", Type: "bind", Source: src, Options: []string{"rbind"}}}}
		if err := SanitizeOCISpec(spec, pol, "c", procRoot, filepath.Join(dir, "cgroup")); err == nil {
			t.Fatalf("private source %q must be rejected", src)
		}
	}
}

func FuzzParseRuncArgsAndExecSanitize(f *testing.F) {
	f.Add("--root\x00/r", "SYS_ADMIN", "sh\x00--cap\x00CAP_SYS_ADMIN", `{"capabilities":{"bounding":["CAP_SYS_ADMIN"]},"oomScoreAdj":-1000}`)
	f.Add("", "cap_sys_admin", "", `{"rlimits":[{"type":"RLIMIT_NOFILE","hard":99999999,"soft":1}]}`)
	f.Add("--log=", "CHOWN", "--\x00x", `{}`)
	f.Add("", "", "", `null`)
	f.Fuzz(func(t *testing.T, rawPrefix, capVal, rawTail, rawProc string) {
		var prefix []string
		if rawPrefix != "" {
			prefix = strings.Split(rawPrefix, "\x00")
		}
		if slices.Contains(prefix, "exec") {
			return
		}
		var tail []string
		if rawTail != "" {
			tail = strings.Split(rawTail, "\x00")
		}
		const cid = "cid-fuzz"
		args := append(append([]string{}, prefix...), "exec", "--cap", capVal, "-c", capVal, "--cap="+capVal, "-c="+capVal, cid)
		args = append(args, tail...)
		_ = ParseRuncArgs(args)
		out := sanitizeExecCLIArgsWithAllowed(args, AllowedOCICapabilities)
		// Every capability flag between "exec" and the container ID must be allowed.
		execAt := slices.Index(out, "exec")
		cidAt := slices.Index(out, cid)
		if execAt < 0 || cidAt < execAt {
			t.Fatalf("sanitizer lost exec/container-id: %q -> %q", args, out)
		}
		flags := out[execAt+1 : cidAt]
		for i := 0; i < len(flags); i++ {
			v := ""
			switch {
			case flags[i] == "--cap" || flags[i] == "-c":
				if i+1 < len(flags) {
					v = flags[i+1]
					i++
				}
			case strings.HasPrefix(flags[i], "--cap="):
				v = strings.TrimPrefix(flags[i], "--cap=")
			case strings.HasPrefix(flags[i], "-c="):
				v = strings.TrimPrefix(flags[i], "-c=")
			default:
				continue
			}
			if !slices.Contains(AllowedOCICapabilities, normalizeCapName(v)) {
				t.Fatalf("disallowed capability %q survived: %q -> %q", v, args, out)
			}
		}
		if again := sanitizeExecCLIArgsWithAllowed(out, AllowedOCICapabilities); !slices.Equal(again, out) {
			t.Fatalf("sanitizer not idempotent: %q -> %q -> %q", args, out, again)
		}

		var proc specs.Process
		if json.Unmarshal([]byte(rawProc), &proc) != nil {
			return
		}
		sanitizeProcess(&proc, AllowedOCICapabilities, 0, map[string]uint64{"RLIMIT_NOFILE": nri.DefaultMaxNofile}, nri.Policy{})
		if !proc.NoNewPrivileges {
			t.Fatal("NoNewPrivileges not enforced")
		}
		if proc.OOMScoreAdj != nil && *proc.OOMScoreAdj < 0 {
			t.Fatalf("negative oomScoreAdj %d survived", *proc.OOMScoreAdj)
		}
		if proc.Capabilities != nil {
			for _, set := range [][]string{proc.Capabilities.Bounding, proc.Capabilities.Effective, proc.Capabilities.Permitted, proc.Capabilities.Inheritable, proc.Capabilities.Ambient} {
				for _, c := range set {
					if !slices.Contains(AllowedOCICapabilities, c) {
						t.Fatalf("capability %q survived process sanitization: %+v", c, proc.Capabilities)
					}
				}
			}
		}
	})
}
