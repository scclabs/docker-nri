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

// RotateLogIfOversize checks whether logPath exceeds maxBytes and, if so,
// atomically archives the trailing keepTailBytes (default 256 KiB when <= 0) to
// logPath+".1" before truncating logPath in place so open O_APPEND descriptors
// continue writing cleanly without SIGPIPE.
func RotateLogIfOversize(logPath string, maxBytes, keepTailBytes int64) (bool, error) {
	if strings.TrimSpace(logPath) == "" || maxBytes <= 0 {
		return false, nil
	}
	if keepTailBytes <= 0 {
		keepTailBytes = defaultRotateKeepTailBytes
	}

	fi, err := os.Stat(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("docker-nri: stat log %s: %w", logPath, err)
	}
	if !fi.Mode().IsRegular() || fi.Size() <= maxBytes {
		return false, nil
	}

	f, err := os.Open(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("docker-nri: open log %s: %w", logPath, err)
	}
	curInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return false, fmt.Errorf("docker-nri: stat open log %s: %w", logPath, err)
	}
	size := curInfo.Size()
	if size <= maxBytes {
		_ = f.Close()
		return false, nil
	}

	readSize := min(size, keepTailBytes)
	offset := size - readSize
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		_ = f.Close()
		return false, fmt.Errorf("docker-nri: seek log %s: %w", logPath, err)
	}
	buf := make([]byte, readSize)
	n, readErr := io.ReadFull(f, buf)
	_ = f.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return false, fmt.Errorf("docker-nri: read tail of %s: %w", logPath, readErr)
	}
	buf = buf[:n]

	backupPath := logPath + ".1"
	tmp, err := os.CreateTemp(filepath.Dir(logPath), ".rotate-*.tmp")
	if err != nil {
		return false, fmt.Errorf("docker-nri: create temp rotation file for %s: %w", logPath, err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }

	if _, err := tmp.Write(buf); err != nil {
		_ = tmp.Close()
		cleanup()
		return false, fmt.Errorf("docker-nri: write rotated log %s: %w", backupPath, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return false, fmt.Errorf("docker-nri: chmod rotated log %s: %w", backupPath, err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return false, fmt.Errorf("docker-nri: close rotated log %s: %w", backupPath, err)
	}
	if err := os.Rename(tmpName, backupPath); err != nil {
		cleanup()
		return false, fmt.Errorf("docker-nri: rename rotated log %s: %w", backupPath, err)
	}

	if err := os.Truncate(logPath, 0); err != nil {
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
