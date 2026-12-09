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

package runcwrap

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestOpenResViewBeneathRejectsSymlinks(t *testing.T) {
	rootfs := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootfs, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootfs, "proc", "meminfo"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(rootfs, "proc", "cpuinfo")); err != nil {
		t.Fatal(err)
	}

	fd, err := openResViewBeneath(rootfs, "proc/meminfo")
	if err != nil {
		t.Fatalf("openResViewBeneath(proc/meminfo): %v", err)
	}
	_ = unix.Close(fd)

	if fd, err := openResViewBeneath(rootfs, "proc/cpuinfo"); !errors.Is(err, unix.ELOOP) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		t.Fatalf("expected ELOOP for symlink target, got err=%v", err)
	}
}
