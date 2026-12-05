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

package broker

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// EnsureSharedRuntimeRoot ensures runtimeRoot exists and is a shared mount
// point so staged bind mounts propagate cleanly between host /proc/1/ns/mnt and
// per-Pod dockerd mount namespaces.
func EnsureSharedRuntimeRoot(runtimeRoot string) error {
	if err := os.MkdirAll(runtimeRoot, 0o700); err != nil {
		return fmt.Errorf("mkdir runtime root %s: %w", runtimeRoot, err)
	}
	isMP, isShared := checkMountPointShared("/proc/self/mountinfo", runtimeRoot)
	if !isMP {
		if err := unix.Mount(runtimeRoot, runtimeRoot, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("self-bind runtime root %s: %w", runtimeRoot, err)
		}
	}
	if !isShared {
		if err := unix.Mount("", runtimeRoot, "", unix.MS_SHARED, ""); err != nil {
			return fmt.Errorf("make-shared runtime root %s: %w", runtimeRoot, err)
		}
	}
	return nil
}

func checkMountPointShared(mountInfoFile, target string) (isMountPoint, isShared bool) {
	cleaned := filepath.Clean(target)
	f, err := os.Open(mountInfoFile)
	if err != nil {
		return false, false
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		before, _, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		fields := strings.Fields(before)
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMountPath(fields[4])
		if mp == cleaned {
			isMountPoint = true
			isShared = false
			for _, opt := range fields[6:] {
				if strings.HasPrefix(opt, "shared:") {
					isShared = true
				}
			}
		}
	}
	return isMountPoint, isShared
}

// PrepareGuestClientMounts bind-mounts the host static Docker CLI and CLI
// plugins read-only into guestDir/{bin,cli-plugins} so even UID 0 with
// CAP_DAC_OVERRIDE inside a DevBox cannot tamper with shared binaries.
func PrepareGuestClientMounts(hostOptDir, guestDir string) error {
	if err := os.MkdirAll(guestDir, 0o755); err != nil {
		return fmt.Errorf("mkdir guest dir %s: %w", guestDir, err)
	}
	pairs := [][2]string{
		{filepath.Join(hostOptDir, "client", "bin"), filepath.Join(guestDir, "bin")},
		{filepath.Join(hostOptDir, "client", "cli-plugins"), filepath.Join(guestDir, "cli-plugins")},
	}
	for _, p := range pairs {
		src, dst := p[0], p[1]
		if _, err := os.Stat(src); err != nil {
			return fmt.Errorf("missing client bundle dir %s: %w", src, err)
		}
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dst, err)
		}
		isMP, _ := checkMountPointShared("/proc/self/mountinfo", dst)
		if !isMP {
			if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
				return fmt.Errorf("bind-mount %s -> %s: %w", src, dst, err)
			}
		}
		roFlags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV)
		if err := unix.Mount("", dst, "", roFlags, ""); err != nil {
			return fmt.Errorf("remount read-only %s: %w", dst, err)
		}
	}
	return nil
}

// ValidateBindSourcePath rejects pseudo-filesystems and broker/init runtime
// directories from being bind-mounted into inner containers.
func ValidateBindSourcePath(containerMountPath, rawSrc string) (string, error) {
	if !strings.HasPrefix(rawSrc, "/") {
		return "", fmt.Errorf("bind source %q must be an absolute path", rawSrc)
	}
	cleaned := path.Clean(rawSrc)
	blockedPrefixes := []string{
		"/proc",
		"/sys",
		"/dev",
		"/run/devbox",
		"/run/devbox-ssh",
		"/run/devbox-docker",
		"/mnt/.devbox-rootdisk",
	}
	if containerMountPath != "" {
		blockedPrefixes = append(blockedPrefixes, path.Clean(containerMountPath))
	}
	for _, pfx := range blockedPrefixes {
		if cleaned == pfx || strings.HasPrefix(cleaned, pfx+"/") {
			return "", fmt.Errorf("bind-mounting %q is forbidden", rawSrc)
		}
	}
	return cleaned, nil
}

// StageContainerBind resolves rawSrc strictly inside /proc/<devboxPID>/root via
// openat2(RESOLVE_IN_ROOT) (creating missing leaf directories inside the
// container root when needed) and clones the mount across mount namespaces onto
// a content-addressed entry in bindsDir using setns + open_tree + move_mount.
func StageContainerBind(devboxPID int, containerMountPath, bindsDir, rawSrc string) (string, string, bool, error) {
	cleaned, err := ValidateBindSourcePath(containerMountPath, rawSrc)
	if err != nil {
		return "", "", false, err
	}

	type stageResult struct {
		bindKey   string
		stagePath string
		mounted   bool
		err       error
	}
	resCh := make(chan stageResult, 1)

	// Run on a dedicated locked OS thread that exits without UnlockOSThread so
	// Go's runtime terminates the thread after CLONE_FS / temporary setns.
	go func() {
		runtime.LockOSThread()
		key, sp, mounted, sErr := stageContainerBindOnLockedThread(devboxPID, containerMountPath, bindsDir, rawSrc, cleaned)
		resCh <- stageResult{bindKey: key, stagePath: sp, mounted: mounted, err: sErr}
	}()

	res := <-resCh
	return res.bindKey, res.stagePath, res.mounted, res.err
}

// StagePodShm clones the DevBox container's /dev/shm mount onto <privateDir>/shm
// so `docker run --ipc=host` shares the Pod's /dev/shm (e.g. 4Gi Memory emptyDir
// for PyTorch DataLoader / NCCL) without ever exposing host /dev/shm.
func StagePodShm(devboxPID int, privateDir string) error {
	if devboxPID <= 1 || privateDir == "" {
		return nil
	}
	shmStage := filepath.Join(privateDir, "shm")
	if isMP, _ := checkMountPointShared("/proc/self/mountinfo", shmStage); isMP {
		return nil
	}
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		errCh <- stagePodShmOnLockedThread(devboxPID, shmStage)
	}()
	return <-errCh
}

func stagePodShmOnLockedThread(devboxPID int, shmStage string) error {
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("unshare CLONE_FS: %w", err)
	}
	origMntFD, err := unix.Open("/proc/self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open broker mntns: %w", err)
	}
	defer func() { _ = unix.Close(origMntFD) }()

	ctrMntFD, err := unix.Open(fmt.Sprintf("/proc/%d/ns/mnt", devboxPID), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open container mntns: %w", err)
	}
	defer func() { _ = unix.Close(ctrMntFD) }()

	rootFD, err := unix.Open(fmt.Sprintf("/proc/%d/root", devboxPID), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open container root: %w", err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	if err := unix.Setns(ctrMntFD, unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("enter container mntns: %w", err)
	}
	shmFD, err := unix.Openat2(rootFD, "dev/shm", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		_ = unix.Setns(origMntFD, unix.CLONE_NEWNS)
		return fmt.Errorf("open container /dev/shm: %w", err)
	}
	defer func() { _ = unix.Close(shmFD) }()

	treeFD, treeErr := unix.OpenTree(shmFD, "", uint(unix.OPEN_TREE_CLONE|unix.OPEN_TREE_CLOEXEC|unix.AT_EMPTY_PATH))
	restoreErr := unix.Setns(origMntFD, unix.CLONE_NEWNS)
	if treeErr != nil {
		return fmt.Errorf("open_tree /dev/shm: %w", treeErr)
	}
	defer func() { _ = unix.Close(treeFD) }()
	if restoreErr != nil {
		return fmt.Errorf("restore broker mntns: %w", restoreErr)
	}

	if err := os.MkdirAll(shmStage, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", shmStage, err)
	}
	if err := unix.MoveMount(treeFD, "", unix.AT_FDCWD, shmStage, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		_ = os.RemoveAll(shmStage)
		return fmt.Errorf("move_mount /dev/shm: %w", err)
	}
	return nil
}

func stageContainerBindOnLockedThread(devboxPID int, containerMountPath, bindsDir, rawSrc, cleaned string) (string, string, bool, error) {
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return "", "", false, fmt.Errorf("unshare CLONE_FS: %w", err)
	}
	origMntFD, err := unix.Open("/proc/self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", "", false, fmt.Errorf("open broker mntns: %w", err)
	}
	defer func() { _ = unix.Close(origMntFD) }()

	ctrMntPath := fmt.Sprintf("/proc/%d/ns/mnt", devboxPID)
	ctrMntFD, err := unix.Open(ctrMntPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", "", false, fmt.Errorf("open container mntns %s: %w", ctrMntPath, err)
	}
	defer func() { _ = unix.Close(ctrMntFD) }()

	// Open /proc/<devboxPID>/root BEFORE entering container mntns because inside
	// container mntns /proc is mounted for the container's child PID namespace.
	ctrRoot := fmt.Sprintf("/proc/%d/root", devboxPID)
	ctrRootReal, rootLinkErr := os.Readlink(ctrRoot)
	rootFD, err := unix.Open(ctrRoot, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", "", false, fmt.Errorf("open container root %s: %w", ctrRoot, err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	// Enter <devboxPID>'s MountNS so check_mnt() in fs/namespace.c permits
	// open_tree(OPEN_TREE_CLONE) on any mount inside the DevBox container.
	if err := unix.Setns(ctrMntFD, unix.CLONE_NEWNS); err != nil {
		return "", "", false, fmt.Errorf("enter container mntns: %w", err)
	}

	targetFD, err := openOrCreateInRoot(rootFD, cleaned)
	if err != nil {
		_ = unix.Setns(origMntFD, unix.CLONE_NEWNS)
		return "", "", false, err
	}
	defer func() { _ = unix.Close(targetFD) }()

	var st unix.Stat_t
	if err := unix.Fstat(targetFD, &st); err != nil {
		_ = unix.Setns(origMntFD, unix.CLONE_NEWNS)
		return "", "", false, fmt.Errorf("fstat resolved bind source %q: %w", rawSrc, err)
	}
	isDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR

	var rootSt unix.Stat_t
	isContainerRoot := cleaned == "/" || cleaned == "/run"
	if unix.Fstat(rootFD, &rootSt) == nil && st.Dev == rootSt.Dev && st.Ino == rootSt.Ino {
		isContainerRoot = true
	}

	openTreeFlags := uint(unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC | unix.AT_EMPTY_PATH)
	if !isContainerRoot {
		openTreeFlags |= uint(unix.AT_RECURSIVE)
	}
	treeFD, err := unix.OpenTree(targetFD, "", openTreeFlags)
	// Always restore broker MountNS immediately after open_tree so host /proc is active.
	restoreErr := unix.Setns(origMntFD, unix.CLONE_NEWNS)
	if err != nil {
		return "", "", false, fmt.Errorf("open_tree %q: %w", rawSrc, err)
	}
	defer func() { _ = unix.Close(treeFD) }()
	if restoreErr != nil {
		return "", "", false, fmt.Errorf("restore broker mntns: %w", restoreErr)
	}

	fdProcPath := fmt.Sprintf("/proc/self/fd/%d", targetFD)
	resolvedLink, err := os.Readlink(fdProcPath)
	if err != nil {
		resolvedLink = fmt.Sprintf("dev:%d:ino:%d:%s", st.Dev, st.Ino, cleaned)
	} else if rootLinkErr == nil && ctrRootReal != "/" {
		if rel, ok := strings.CutPrefix(resolvedLink, ctrRootReal); ok {
			if rel == "" {
				rel = "/"
			}
			if _, vErr := ValidateBindSourcePath(containerMountPath, rel); vErr != nil {
				return "", "", false, vErr
			}
		}
	} else if rootLinkErr == nil && ctrRootReal == "/" {
		if _, vErr := ValidateBindSourcePath(containerMountPath, resolvedLink); vErr != nil {
			return "", "", false, vErr
		}
	}

	sum := sha256.Sum256([]byte(resolvedLink))
	bindKey := hex.EncodeToString(sum[:12])
	stagePath := filepath.Join(bindsDir, bindKey)

	if isMP, _ := checkMountPointShared("/proc/self/mountinfo", stagePath); isMP {
		return bindKey, stagePath, false, nil
	}

	if err := os.MkdirAll(bindsDir, 0o700); err != nil {
		return "", "", false, fmt.Errorf("mkdir binds dir: %w", err)
	}
	if isDir {
		if err := os.MkdirAll(stagePath, 0o755); err != nil {
			return "", "", false, fmt.Errorf("mkdir stage target %s: %w", stagePath, err)
		}
	} else {
		f, createErr := os.OpenFile(stagePath, os.O_CREATE|os.O_RDWR, 0o644)
		if createErr != nil {
			return "", "", false, fmt.Errorf("create stage file %s: %w", stagePath, createErr)
		}
		_ = f.Close()
	}

	if err := unix.MoveMount(treeFD, "", unix.AT_FDCWD, stagePath, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		_ = os.RemoveAll(stagePath)
		return "", "", false, fmt.Errorf("move_mount %q: %w", rawSrc, err)
	}
	return bindKey, stagePath, true, nil
}

func openOrCreateInRoot(rootFD int, cleanedAbsPath string) (int, error) {
	rel := strings.TrimPrefix(cleanedAbsPath, "/")
	if rel == "" {
		rel = "."
	}
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT,
	}
	fd, err := unix.Openat2(rootFD, rel, how)
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return -1, fmt.Errorf("resolve %q in container root: %w", cleanedAbsPath, err)
	}

	// Standard Docker -v auto-creates missing host directories. Walk each
	// component under RESOLVE_IN_ROOT so symlinks at any level remain confined
	// to rootFD.
	parts := strings.Split(rel, "/")
	curFD, dupErr := unix.Dup(rootFD)
	if dupErr != nil {
		return -1, dupErr
	}
	unix.CloseOnExec(curFD)

	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		nextFD, stepErr := unix.Openat2(curFD, part, how)
		if errors.Is(stepErr, unix.ENOENT) {
			dirFD, openDirErr := unix.Openat2(curFD, ".", &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_IN_ROOT,
			})
			if openDirErr != nil {
				_ = unix.Close(curFD)
				return -1, fmt.Errorf("open parent dir for %q: %w", cleanedAbsPath, openDirErr)
			}
			mkErr := unix.Mkdirat(dirFD, part, 0o755)
			_ = unix.Close(dirFD)
			if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				_ = unix.Close(curFD)
				return -1, fmt.Errorf("mkdir %q in container root: %w", cleanedAbsPath, mkErr)
			}
			nextFD, stepErr = unix.Openat2(curFD, part, how)
		}
		_ = unix.Close(curFD)
		if stepErr != nil {
			return -1, fmt.Errorf("resolve %q in container root: %w", cleanedAbsPath, stepErr)
		}
		curFD = nextFD
	}
	return curFD, nil
}

// UnmountStagedBind detaches and deletes a single staged bind mount.
func UnmountStagedBind(stagePath string) error {
	if stagePath == "" {
		return nil
	}
	if err := unix.Unmount(stagePath, unix.MNT_DETACH); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return os.RemoveAll(stagePath)
}

// UnmountSubtree detaches every mount point at or beneath prefix (deepest first).
func UnmountSubtree(prefix string) {
	cleaned := filepath.Clean(prefix)
	if cleaned == "/" || cleaned == "" {
		return
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return
	}
	var mounts []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		_, mp, _, ok := parseMountInfoFields(sc.Text())
		if !ok {
			continue
		}
		if mp == cleaned || strings.HasPrefix(mp, cleaned+"/") {
			mounts = append(mounts, mp)
		}
	}
	_ = f.Close()

	slices.SortFunc(mounts, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(b, a)
	})
	for _, mp := range mounts {
		_ = unix.Unmount(mp, unix.MNT_DETACH)
	}
}
