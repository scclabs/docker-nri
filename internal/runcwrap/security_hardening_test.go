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
	"slices"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestIsTrustedDockerdHookPathFailClosedAndSameFile(t *testing.T) {
	optDir := t.TempDir()
	dockerdBin := filepath.Join(optDir, "bin", "dockerd")
	if err := os.MkdirAll(filepath.Dir(dockerdBin), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(dockerdBin, []byte("real"), 0o755); err != nil {
		t.Fatalf("write dockerd: %v", err)
	}
	symlinkToDockerd := filepath.Join(t.TempDir(), "exe")
	if err := os.Symlink(dockerdBin, symlinkToDockerd); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	spoofed := filepath.Join(t.TempDir(), "dockerd")
	if err := os.WriteFile(spoofed, []byte("evil"), 0o755); err != nil {
		t.Fatalf("write spoofed: %v", err)
	}

	if !isTrustedDockerdHookPath(dockerdBin, optDir) {
		t.Fatal("expected exact dockerd binary to be trusted")
	}
	if !isTrustedDockerdHookPath(symlinkToDockerd, optDir) {
		t.Fatal("expected symlink to exact dockerd binary to be trusted")
	}
	if isTrustedDockerdHookPath(spoofed, optDir) {
		t.Fatal("expected spoofed binary named 'dockerd' to be rejected")
	}
	if isTrustedDockerdHookPath("/proc/999999/exe", optDir) {
		t.Fatal("expected unreadable/missing /proc/<pid>/exe to fail closed")
	}
}

func TestParseRuncArgsRootlessAndSubcommandAllowlist(t *testing.T) {
	inv := ParseRuncArgs([]string{"--root", "/run/runc", "--rootless", "true", "create", "--bundle", "/b", "c1"})
	if inv.Subcommand != "create" || inv.BundleDir != "/b" || inv.ContainerID != "c1" {
		t.Fatalf("ParseRuncArgs with --rootless = %+v", inv)
	}
	if !isAllowedRuncSubcommand("create") || !isAllowedRuncSubcommand("exec") || !isAllowedRuncSubcommand("") {
		t.Fatal("expected standard subcommands to be allowed")
	}
	if isAllowedRuncSubcommand("checkpoint") || isAllowedRuncSubcommand("restore") || isAllowedRuncSubcommand("unknown-cmd") {
		t.Fatal("expected checkpoint/restore/unknown subcommands to be rejected")
	}
}

func TestNonRootOuterCapsBoundedByCapPrmAndSecurityLabelsInherited(t *testing.T) {
	bnd := uint64(0x00000000a80425fb) // standard default bounding set
	prm := uint64(0)                  // non-root has 0 permitted caps
	pol := nri.Policy{
		ContainerUID:         1000,
		OuterCapBnd:          &bnd,
		OuterCapPrm:          &prm,
		OuterAppArmorProfile: "docker-default",
		OuterSELinuxLabel:    "system_u:system_r:container_t:s0:c1,c2",
	}

	caps := effectivePolicyCapabilities("/nonexistent-proc", &pol)
	if len(caps) != 0 {
		t.Fatalf("non-root effectivePolicyCapabilities = %v, want empty (bounded by CapPrm=0)", caps)
	}

	// Non-root with missing CapPrm must fail closed.
	polNoPrm := nri.Policy{ContainerUID: 1000, OuterCapBnd: &bnd}
	if caps2 := effectivePolicyCapabilities("/nonexistent-proc", &polNoPrm); len(caps2) != 0 {
		t.Fatalf("non-root with missing CapPrm = %v, want empty", caps2)
	}

	proc := &specs.Process{ApparmorProfile: "unconfined"}
	sanitizeProcess(proc, caps, 0, nil, pol)
	if proc.ApparmorProfile != "docker-default" {
		t.Fatalf("ApparmorProfile = %q, want docker-default", proc.ApparmorProfile)
	}
	if proc.SelinuxLabel != "system_u:system_r:container_t:s0:c1,c2" {
		t.Fatalf("SelinuxLabel = %q, want inherited SELinux label", proc.SelinuxLabel)
	}
}

func TestSanitizeMountsAddsNoSuidNoDevToStagedBinds(t *testing.T) {
	privDir := t.TempDir()
	bindsDir := filepath.Join(privDir, "binds")
	staged := filepath.Join(bindsDir, "k1")
	if err := os.MkdirAll(staged, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	pol := nri.Policy{
		PrivateDir: privDir,
		BindsDir:   bindsDir,
	}
	spec := &specs.Spec{
		Mounts: []specs.Mount{
			{Destination: "/work", Type: "bind", Source: staged, Options: []string{"rbind", "rw"}},
		},
	}
	if err := sanitizeMounts(spec, pol, "/proc"); err != nil {
		t.Fatalf("sanitizeMounts: %v", err)
	}
	opts := spec.Mounts[0].Options
	if !slices.Contains(opts, "nosuid") || !slices.Contains(opts, "nodev") {
		t.Fatalf("staged bind mount options = %v, want nosuid and nodev", opts)
	}
}
