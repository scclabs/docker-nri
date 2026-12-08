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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const (
	defaultRotateKeepTailBytes int64 = 256 << 10 // 256 KiB
	defaultSanitizedTailBytes  int64 = 4 << 10   // 4 KiB
)

var sensitiveLogPathRedactor = strings.NewReplacer(
	"/run/docker-nri/", "[REDACTED]/",
	"/var/lib/docker-nri/", "[REDACTED]/",
	"/opt/docker-nri/", "[REDACTED]/",
	"/sys/fs/cgroup/", "[REDACTED]/",
	"/run/docker-nri", "[REDACTED]",
	"/var/lib/docker-nri", "[REDACTED]",
	"/opt/docker-nri", "[REDACTED]",
	"/sys/fs/cgroup", "[REDACTED]",
)

// rotateLocks serializes RotateLogIfOversize per cleaned log path so the
// spawn path and the periodic sweeper never interleave read/rename/truncate.
var rotateLocks sync.Map // map[string]*sync.Mutex

func rotateLockKey(logPath string) string {
	key := filepath.Clean(logPath)
	if abs, err := filepath.Abs(key); err == nil {
		return abs
	}
	return key
}

func rotateLockFor(logPath string) *sync.Mutex {
	mu, _ := rotateLocks.LoadOrStore(rotateLockKey(logPath), &sync.Mutex{})
	return mu.(*sync.Mutex)
}

// ForgetRotateLock drops the per-path mutex entry once a sandbox's log file has
// been torn down so rotateLocks stays bounded across 100k+ sandbox lifetimes.
func ForgetRotateLock(logPath string) {
	if strings.TrimSpace(logPath) == "" {
		return
	}
	rotateLocks.Delete(rotateLockKey(logPath))
}

// RotateLogIfOversize checks whether logPath exceeds maxBytes and, if so,
// atomically archives the trailing keepTailBytes (default 256 KiB when <= 0) to
// logPath+".1" before truncating logPath in place so open O_APPEND descriptors
// continue writing cleanly without SIGPIPE.
//
// Rotation is serialized per path, and the size check, tail read and
// truncation all go through a single O_RDWR|O_NOFOLLOW descriptor so a
// concurrent rename/symlink swap of logPath cannot redirect the truncate.
func RotateLogIfOversize(logPath string, maxBytes, keepTailBytes int64) (bool, error) {
	if strings.TrimSpace(logPath) == "" || maxBytes <= 0 {
		return false, nil
	}
	if keepTailBytes <= 0 {
		keepTailBytes = defaultRotateKeepTailBytes
	}

	mu := rotateLockFor(logPath)
	mu.Lock()
	defer mu.Unlock()

	f, err := os.OpenFile(logPath, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("docker-nri: open log %s: %w", logPath, err)
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("docker-nri: stat open log %s: %w", logPath, err)
	}
	size := fi.Size()
	if !fi.Mode().IsRegular() || size <= maxBytes {
		return false, nil
	}

	readSize := min(size, keepTailBytes)
	buf := make([]byte, readSize)
	n, readErr := f.ReadAt(buf, size-readSize)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return false, fmt.Errorf("docker-nri: read tail of %s: %w", logPath, readErr)
	}
	buf = buf[:n]

	backupPath := logPath + ".1"
	tmp, err := os.CreateTemp(filepath.Dir(logPath), ".rotate-*.tmp")
	if err != nil {
		return false, fmt.Errorf("docker-nri: create temp rotation file for %s: %w", logPath, err)
	}
	tmpName := tmp.Name()
	fail := func(format string, err error) (bool, error) {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return false, fmt.Errorf(format, backupPath, err)
	}

	if _, err := tmp.Write(buf); err != nil {
		return fail("docker-nri: write rotated log %s: %w", err)
	}
	// Carry over anything appended since the tail snapshot so the window in
	// which concurrent writes are lost is limited to the final truncate.
	if cur, sErr := f.Stat(); sErr == nil && cur.Size() > size {
		if _, err := io.Copy(tmp, io.NewSectionReader(f, size, cur.Size()-size)); err != nil {
			return fail("docker-nri: write rotated log %s: %w", err)
		}
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail("docker-nri: chmod rotated log %s: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("docker-nri: close rotated log %s: %w", backupPath, err)
	}
	if err := os.Rename(tmpName, backupPath); err != nil {
		_ = os.Remove(tmpName)
		return false, fmt.Errorf("docker-nri: rename rotated log %s: %w", backupPath, err)
	}

	if err := f.Truncate(0); err != nil {
		return false, fmt.Errorf("docker-nri: truncate log %s: %w", logPath, err)
	}
	return true, nil
}

// ReadSanitizedLogTail reads up to maxBytes (default 4 KiB when <= 0) from the
// end of logPath, drops any leading partial line when truncated mid-file, and
// redacts sensitive host path prefixes before surfacing logs in guest status.json.
func ReadSanitizedLogTail(logPath string, maxBytes int64) string {
	if strings.TrimSpace(logPath) == "" {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = defaultSanitizedTailBytes
	}

	f, err := os.Open(logPath)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 {
		return ""
	}

	size := fi.Size()
	truncated := size > maxBytes
	readSize := min(size, maxBytes)
	offset := size - readSize
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return ""
	}

	buf := make([]byte, readSize)
	n, readErr := io.ReadFull(f, buf)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return ""
	}
	buf = buf[:n]
	if truncated {
		if nl := bytes.IndexByte(buf, '\n'); nl >= 0 {
			buf = buf[nl+1:]
		}
	}
	return sensitiveLogPathRedactor.Replace(string(buf))
}
