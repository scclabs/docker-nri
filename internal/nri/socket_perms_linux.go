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

package nri

import (
	"fmt"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

// guestSocketAnchor is a handle to the filesystem inode that backs the guest
// socket path. It is created once, immediately after the listener binds that
// path, and keeps the socket inode reachable without ever resolving the path
// again: the guestDir is bind-mounted read-write into the workload container,
// which can rename the live socket away and plant a symlink (or any other file)
// at the canonical path. Permission updates applied through the path would follow
// that substitution, letting a root workload container make the daemon
// chmod/chown an arbitrary path of its choosing inside the daemon's mount
// namespace (for example the docker-nri binary, breaking every inner container
// start on the node).
type guestSocketAnchor struct {
	path     string
	fd       int
	dev, ino uint64
}

// anchorGuestSocket opens path without following a final symlink and verifies
// that it names a unix socket, returning a handle that keeps that exact inode
// reachable for the lifetime of the listener. O_PATH is used because the socket
// cannot be opened for I/O; it still provides a stable reference whose identity
// is checked with fstat instead of trusting the path.
func anchorGuestSocket(path string) (*guestSocketAnchor, error) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open guest socket: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("fstat guest socket: %w", err)
	}
	// O_NOFOLLOW returns a handle to the symlink itself rather than failing, so
	// the entry type has to be checked explicitly.
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("guest socket path is not a socket (entry type %#o)", st.Mode&unix.S_IFMT)
	}
	return &guestSocketAnchor{path: path, fd: fd, dev: uint64(st.Dev), ino: st.Ino}, nil
}

// apply sets mode and ownership on the anchored inode, never on whatever the
// path happens to name now.
//
// The descriptor cannot be handed to fchmod/fchown: an O_PATH descriptor is
// rejected by both, and the descriptor the netpoller holds for the listener
// refers to the socket object rather than to the filesystem inode clients
// connect through, so fchmod on it silently succeeds without changing the file
// mode. /proc/self/fd/<fd> resolves the magic link back to the anchored inode,
// which makes chmod reach the right inode even after the socket has been renamed
// away; ownership uses fchownat(AT_EMPTY_PATH) for the same reason. Both need
// /proc, which the daemon already requires (it reads /proc/<pid>/status), and
// both fail closed if the anchor is unusable.
func (a *guestSocketAnchor) apply(mode os.FileMode, uid, gid int) guestSocketPermsResult {
	var res guestSocketPermsResult
	if a == nil || a.fd < 0 {
		res.modeErr = fmt.Errorf("guest socket anchor is not open")
		return res
	}
	procPath := "/proc/self/fd/" + strconv.Itoa(a.fd)
	if err := os.Chmod(procPath, mode.Perm()); err != nil {
		res.modeErr = fmt.Errorf("chmod %s: %w", procPath, err)
	}
	if uid != -1 || gid != -1 {
		if err := unix.Fchownat(a.fd, "", uid, gid, unix.AT_EMPTY_PATH); err != nil {
			res.ownerErr = fmt.Errorf("fchownat: %w", err)
		}
	}
	return res
}

// replaced reports whether the guest socket path still names the anchored inode.
// A missing entry, a symlink, any non-socket entry, or a different inode all mean
// the workload renamed the live socket away and substituted something else.
func (a *guestSocketAnchor) replaced() bool {
	if a == nil || a.fd < 0 {
		return false
	}
	fi, err := os.Lstat(a.path)
	if err != nil {
		return true
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return uint64(st.Dev) != a.dev || st.Ino != a.ino
}

// close releases the anchored descriptor. The inode itself stays alive as long
// as the listener holds it open.
func (a *guestSocketAnchor) close() {
	if a == nil || a.fd < 0 {
		return
	}
	_ = unix.Close(a.fd)
	a.fd = -1
}
