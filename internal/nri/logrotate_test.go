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
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRotateLogIfOversizeSerializedPerPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dockerd.log")
	payload := bytes.Repeat([]byte("0123456789abcdef\n"), 200) // 3400 bytes
	if err := os.WriteFile(logPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	var rotations atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rotated, err := RotateLogIfOversize(logPath, 1000, 340)
			if err != nil {
				t.Errorf("RotateLogIfOversize error = %v", err)
			}
			if rotated {
				rotations.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := rotations.Load(); n != 1 {
		t.Fatalf("rotations = %d, want exactly 1 (serialized per path)", n)
	}
	backup, err := os.ReadFile(logPath + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backup, payload[len(payload)-340:]) {
		t.Fatalf("backup = %q, want last 340 bytes", backup)
	}
	if fi, err := os.Stat(logPath); err != nil || fi.Size() != 0 {
		t.Fatalf("log not truncated: %v %v", fi, err)
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".rotate-*.tmp"))
	if len(matches) != 0 {
		t.Fatalf("leftover temp files: %v", matches)
	}
}

func TestRotateLogIfOversizeRefusesSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "victim")
	big := strings.Repeat("x", 4096)
	if err := os.WriteFile(target, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "dockerd.log")
	if err := os.Symlink(target, logPath); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if rotated, err := RotateLogIfOversize(logPath, 100, 10); rotated || err == nil {
		t.Fatalf("symlinked log must not rotate: rotated=%t err=%v", rotated, err)
	}
	if raw, _ := os.ReadFile(target); string(raw) != big {
		t.Fatal("symlink target was modified")
	}
}

func TestForgetRotateLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "dockerd.log")
	key := rotateLockKey(logPath)

	_ = rotateLockFor(logPath)
	if _, ok := rotateLocks.Load(key); !ok {
		t.Fatal("expected rotateLocks entry to exist after rotateLockFor")
	}

	ForgetRotateLock(logPath)
	if _, ok := rotateLocks.Load(key); ok {
		t.Fatal("expected ForgetRotateLock to remove rotateLocks entry")
	}
	ForgetRotateLock("")
}
