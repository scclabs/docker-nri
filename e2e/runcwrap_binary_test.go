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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scclabs/docker-nri/internal/nri"
)

// writeFakeHostRunc installs an executable POSIX sh stub that records its argv,
// selected env vars, and optional stdin into dumpDir so tests can assert exactly
// what docker-nri-runc exec'd.
func writeFakeHostRunc(t *testing.T, dir string) (runcPath, dumpDir string) {
	t.Helper()
	dumpDir = filepath.Join(dir, "runc-dump")
	if err := os.MkdirAll(dumpDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runcPath = filepath.Join(dir, "runc-real")
	script := `#!/bin/sh
set -eu
mkdir -p "$E2E_RUNC_DUMP_DIR"
printf '%s\n' "$@" > "$E2E_RUNC_DUMP_DIR/args.txt"
env | grep '^DOCKER_NRI_' | sort > "$E2E_RUNC_DUMP_DIR/env.txt" || true
touch "$E2E_RUNC_DUMP_DIR/invoked"
if [ "${E2E_RUNC_READ_STDIN:-0}" = "1" ]; then
  cat > "$E2E_RUNC_DUMP_DIR/stdin.txt"
fi
exit "${E2E_RUNC_EXIT_CODE:-0}"
`
	if err := os.WriteFile(runcPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return runcPath, dumpDir
}

func runRuncWrapperBinary(binPath string, env []string, stdin string, args ...string) (int, string, string) {
	cmd := exec.Command(binPath, args...)
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if ok := errorAsExit(err, &ee); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return code, stdout.String(), stderr.String()
}

func errorAsExit(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func TestE2ERuncWrapBinaryMulticallAllowlistAndFailClosed(t *testing.T) {
	work := newShortTempDir(t, "dnri-runc-*")
	fakeRunc, dumpDir := writeFakeHostRunc(t, work)
	runtimeRoot := filepath.Join(work, "run")
	if err := os.MkdirAll(runtimeRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	baseEnv := []string{
		"PATH=/usr/bin:/bin",
		"DOCKER_NRI_HOST_RUNC=" + fakeRunc,
		"DOCKER_NRI_RUNTIME_ROOT=" + runtimeRoot,
		"DOCKER_NRI_OPT_DIR=" + filepath.Join(work, "opt"),
		"E2E_RUNC_DUMP_DIR=" + dumpDir,
	}

	// 1. Multicall aliases (docker-nri-runc, runc, buildkit-runc, --runc-wrapper)
	// must allowlisted-passthrough safe subcommands and strip attacker-injected nested PIDNS env!
	for _, tc := range []struct {
		name string
		bin  string
		args []string
	}{
		{"docker-nri-runc state", filepath.Join(e2eBinRoot, "bin", "docker-nri-runc"), []string{"state", "ctr-1"}},
		{"runc ps", filepath.Join(e2eBinRoot, "bin", "runc"), []string{"ps", "ctr-1"}},
		{"buildkit-runc kill", filepath.Join(e2eBinRoot, "bin", "buildkit-runc"), []string{"kill", "ctr-1", "SIGTERM"}},
		{"--runc-wrapper delete", e2eBinPath, []string{"--runc-wrapper", "delete", "--force", "ctr-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.RemoveAll(dumpDir)
			env := append(append([]string{}, baseEnv...),
				"DOCKER_NRI_PARENT_PIDNS=/proc/1/ns/pid",
				"DOCKER_NRI_REAPER_BIN=/tmp/evil-reaper",
				"DOCKER_NRI_EMPTY_DIR=/tmp/evil-empty",
			)
			code, _, stderr := runRuncWrapperBinary(tc.bin, env, "", tc.args...)
			if code != 0 {
				t.Fatalf("code=%d stderr=%q, want 0", code, stderr)
			}
			if _, err := os.Stat(filepath.Join(dumpDir, "invoked")); err != nil {
				t.Fatalf("expected fake runc-real to be invoked: %v", err)
			}
			dumpedEnv, _ := os.ReadFile(filepath.Join(dumpDir, "env.txt"))
			for _, stripped := range []string{"DOCKER_NRI_PARENT_PIDNS", "DOCKER_NRI_REAPER_BIN", "DOCKER_NRI_EMPTY_DIR"} {
				if strings.Contains(string(dumpedEnv), stripped) {
					t.Fatalf("attacker env %s leaked to runc-real:\n%s", stripped, dumpedEnv)
				}
			}
		})
	}

	runcBin := filepath.Join(e2eBinRoot, "bin", "docker-nri-runc")

	// 2. Forbidden subcommands must fail closed without ever exec'ing runc-real.
	for _, sub := range []string{"checkpoint", "restore", "unknowncmd"} {
		_ = os.RemoveAll(dumpDir)
		code, _, stderr := runRuncWrapperBinary(runcBin, baseEnv, "", sub, "ctr-1")
		if code == 0 || !strings.Contains(stderr, "forbidden by policy") {
			t.Fatalf("subcommand %q: code=%d stderr=%q, want non-zero forbidden", sub, code, stderr)
		}
		if _, err := os.Stat(filepath.Join(dumpDir, "invoked")); !os.IsNotExist(err) {
			t.Fatalf("forbidden subcommand %q unexpectedly invoked runc-real", sub)
		}
	}

	// 3. Fail-closed on missing policy, corrupt policy, and path-traversal DOCKER_NRI_POLICY_FILE
	// across create, run, exec, and update — never invoking runc-real and leaving zero .nri.tmp files.
	bundleDir := filepath.Join(work, "bundle")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "config.json"), []byte(`{"ociVersion":"1.0.2"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	badPodPriv := filepath.Join(runtimeRoot, "badpod", "private")
	if err := os.MkdirAll(badPodPriv, 0o700); err != nil {
		t.Fatal(err)
	}
	corruptPol := filepath.Join(badPodPriv, "policy.json")
	if err := os.WriteFile(corruptPol, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}

	outsidePol := filepath.Join(work, "outside", "private", "policy.json")
	if err := os.MkdirAll(filepath.Dir(outsidePol), 0o700); err != nil {
		t.Fatal(err)
	}
	polBytes, _ := json.Marshal(nri.Policy{PodKey: "outside", WorkloadPID: 999999, PodCgroup: "/kubepods.slice/p"})
	if err := os.WriteFile(outsidePol, polBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	failCases := []struct {
		name     string
		extraEnv []string
		args     []string
	}{
		{"create missing policy", nil, []string{"create", "--bundle", bundleDir, "ctr-1"}},
		{"run missing policy", nil, []string{"run", "--bundle", bundleDir, "ctr-1"}},
		{"exec missing policy", nil, []string{"exec", "ctr-1", "/bin/sh"}},
		{"update missing policy", nil, []string{"update", "--resources", "-", "ctr-1"}},
		{"create corrupt policy", []string{"DOCKER_NRI_POLICY_FILE=" + corruptPol}, []string{"create", "--bundle", bundleDir, "ctr-1"}},
		{"create policy outside runtimeRoot", []string{"DOCKER_NRI_POLICY_FILE=" + outsidePol}, []string{"create", "--bundle", bundleDir, "ctr-1"}},
		{"update policy outside runtimeRoot", []string{"DOCKER_NRI_POLICY_FILE=" + outsidePol}, []string{"update", "ctr-1"}},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.RemoveAll(dumpDir)
			env := append(append([]string{}, baseEnv...), tc.extraEnv...)
			code, _, _ := runRuncWrapperBinary(runcBin, env, `{"memory":{"limit":1048576}}`, tc.args...)
			if code == 0 {
				t.Fatalf("%s unexpectedly exited 0", tc.name)
			}
			if _, err := os.Stat(filepath.Join(dumpDir, "invoked")); !os.IsNotExist(err) {
				t.Fatalf("%s unexpectedly invoked runc-real", tc.name)
			}
			if _, err := os.Stat(filepath.Join(bundleDir, "config.json.nri.tmp")); !os.IsNotExist(err) {
				t.Fatalf("%s left orphan config.json.nri.tmp", tc.name)
			}
		})
	}
}
