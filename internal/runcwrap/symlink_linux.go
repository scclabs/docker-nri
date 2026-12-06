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
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

func createMissingSymlinksInRootfs(rootfs, relDir string, links [][2]string) {
	rootFD, err := unix.Open(rootfs, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(rootFD) }()

	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	}
	curFD, err := unix.Dup(rootFD)
	if err != nil {
		return
	}
	unix.CloseOnExec(curFD)

	var built string
	for seg := range strings.SplitSeq(relDir, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if built == "" {
			built = seg
		} else {
			built += "/" + seg
		}
		nextFD, stepErr := unix.Openat2(rootFD, built, how)
		if errors.Is(stepErr, unix.ENOENT) {
			dirFD, openErr := unix.Open(fmt.Sprintf("/proc/self/fd/%d", curFD), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if openErr != nil {
				_ = unix.Close(curFD)
				return
			}
			_ = unix.Mkdirat(dirFD, seg, 0o755)
			_ = unix.Close(dirFD)
			nextFD, stepErr = unix.Openat2(rootFD, built, how)
		}
		_ = unix.Close(curFD)
		if stepErr != nil {
			return
		}
		curFD = nextFD
	}

	dirFD, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", curFD), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	_ = unix.Close(curFD)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(dirFD) }()

	for _, pair := range links {
		linkName, targetName := pair[0], pair[1]
		var st unix.Stat_t
		if unix.Fstatat(dirFD, linkName, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
			continue
		}
		_ = unix.Symlinkat(targetName, dirFD, linkName)
	}
}
