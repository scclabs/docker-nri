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

package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestHealthCheckAndBundleInstall(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dbk-main-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	if code := run("docker-broker", []string{"--version"}); code != 0 {
		t.Fatalf("run(--version) = %d, want 0", code)
	}

	sockPath := filepath.Join(shortDir, "nri.sock")
	readyFile := filepath.Join(shortDir, "ready")
	if code := run("docker-broker", []string{"--health-check", "--socket-path=" + sockPath, "--ready-file=" + readyFile}); code != 1 {
		t.Fatalf("health-check before ready = %d, want 1", code)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := os.WriteFile(readyFile, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run("docker-broker", []string{"--health-check", "--socket-path=" + sockPath, "--ready-file=" + readyFile}); code != 0 {
		t.Fatalf("health-check when ready = %d, want 0", code)
	}

	srcBundle := filepath.Join(shortDir, "bundle")
	if err := os.MkdirAll(filepath.Join(srcBundle, "client", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcBundle, "client", "bin", "docker"), []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	optDir := filepath.Join(shortDir, "opt")
	if err := installHostBundle(srcBundle, optDir); err != nil {
		t.Fatalf("installHostBundle() error = %v", err)
	}
	for _, rel := range []string{
		"bin/docker-broker",
		"bin/devbox-runc",
		"shim-bin/runc",
		"shim-bin/buildkit-runc",
		"client/bin/docker",
	} {
		if _, err := os.Stat(filepath.Join(optDir, rel)); err != nil {
			t.Fatalf("missing installed path %s: %v", rel, err)
		}
	}
}
