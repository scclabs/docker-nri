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

package nri

import (
	"fmt"
	"os"
	"syscall"
)

// guestSocketAnchor records the identity of the guest socket inode so that a
// path substituted after the listener was created can be detected. Platforms
// without O_PATH and fchownat(AT_EMPTY_PATH) cannot hold the inode open, so the
// update itself still has to go through the path; the identity recorded here is
// re-checked immediately before every update, which narrows the substitution
// window to the single lstat/chmod syscall pair of that update.
type guestSocketAnchor struct {
	path     string
	dev, ino uint64
}

// anchorGuestSocket verifies that path names a unix socket and records its
// identity.
func anchorGuestSocket(path string) (*guestSocketAnchor, error) {
	dev, ino, err := guestSocketPathIdentity(path)
	if err != nil {
		return nil, err
	}
	return &guestSocketAnchor{path: path, dev: dev, ino: ino}, nil
}

// apply sets mode and ownership on the anchored guest socket, refusing to act
// once the path no longer names the anchored inode so that a substituted symlink
// cannot redirect the update to another file.
func (a *guestSocketAnchor) apply(mode os.FileMode, uid, gid int) guestSocketPermsResult {
	var res guestSocketPermsResult
	if a == nil {
		res.modeErr = fmt.Errorf("guest socket anchor is not set")
		return res
	}
	if a.replaced() {
		res.modeErr = fmt.Errorf("refusing to update permissions of a replaced socket path")
		return res
	}
	if err := os.Chmod(a.path, mode.Perm()); err != nil {
		res.modeErr = err
		return res
	}
	if uid != -1 || gid != -1 {
		if err := os.Chown(a.path, uid, gid); err != nil {
			res.ownerErr = err
		}
	}
	return res
}

// replaced reports whether the guest socket path still names the anchored inode.
// A missing entry, a symlink, any non-socket entry, or a different inode all mean
// the live socket was renamed away and something else was put in its place.
func (a *guestSocketAnchor) replaced() bool {
	if a == nil {
		return false
	}
	dev, ino, err := guestSocketPathIdentity(a.path)
	if err != nil {
		return true
	}
	return dev != a.dev || ino != a.ino
}

// guestSocketPathIdentity returns the device and inode of the entry at path
// without following a final symlink, rejecting anything that is not a socket.
func guestSocketPathIdentity(path string) (dev, ino uint64, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, 0, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
		return 0, 0, fmt.Errorf("guest socket path is not a socket (entry type %s)", fi.Mode().Type())
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("guest socket path has no usable stat information")
	}
	return uint64(st.Dev), st.Ino, nil
}

// close is a no-op: this platform holds no descriptor for the guest socket.
func (a *guestSocketAnchor) close() {}
