//go:build !linux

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
	"strings"
)

func createMissingSymlinksInRootfs(rootfs, relDir string, links [][2]string) {
	cur := filepath.Clean(rootfs)
	if info, err := os.Lstat(cur); err != nil || !info.IsDir() {
		return
	}
	for seg := range strings.SplitSeq(relDir, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return
		}
		next := filepath.Join(cur, seg)
		info, err := os.Lstat(next)
		if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.Mkdir(next, 0o755); mkErr != nil {
				return
			}
		} else if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return
		}
		cur = next
	}
	for _, pair := range links {
		linkPath := filepath.Join(cur, pair[0])
		if _, err := os.Lstat(linkPath); err == nil {
			continue
		}
		_ = os.Symlink(pair[1], linkPath)
	}
}
