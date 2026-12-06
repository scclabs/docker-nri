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
	"bufio"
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

// BindMountDataDisk bind-mounts a kubelet-prepared RWO block volume path
// (resolved inside host /proc/1/ns/mnt) onto dataDir under /var/lib/docker-nri.
func BindMountDataDisk(kubeletHostSource, dataDir string) error {
	src := filepath.Clean(kubeletHostSource)
	dst := filepath.Clean(dataDir)
	if src == "" || src == "/" || dst == "" || dst == "/" {
		return fmt.Errorf("invalid data disk mount %q -> %q", kubeletHostSource, dataDir)
	}
	errCh := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		errCh <- bindMountDataDiskOnLockedThread(src, dst)
	}()
	return <-errCh
}

func bindMountDataDiskOnLockedThread(hostSrc, hostDst string) error {
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		return fmt.Errorf("unshare CLONE_FS: %w", err)
	}
	if err := setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("join host mntns: %w", err)
	}
	if err := ensureHostDirShared(filepath.Dir(hostDst)); err != nil {
		return err
	}
	if _, err := os.Stat(hostSrc); err != nil {
		return fmt.Errorf("stat kubelet data mount %s: %w", hostSrc, err)
	}
	if err := os.MkdirAll(hostDst, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", hostDst, err)
	}
	if isMP, isShared := checkMountPointShared("/proc/1/mountinfo", hostDst); isMP {
		if !isShared {
			_ = unix.Mount("", hostDst, "", unix.MS_SHARED, "")
		}
		return nil
	}
	if err := unix.Mount(hostSrc, hostDst, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind-mount data disk %s -> %s: %w", hostSrc, hostDst, err)
	}
	if err := unix.Mount("", hostDst, "", unix.MS_SHARED, ""); err != nil {
		return fmt.Errorf("make-shared data disk %s: %w", hostDst, err)
	}
	return nil
}

// CleanupLegacyHostDirs removes unused legacy /opt/docker-broker host artifacts
// left behind by the pre-rename DaemonSet once no process references them.
func CleanupLegacyHostDirs() {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if unix.Unshare(unix.CLONE_FS) != nil {
			return
		}
		if setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS) != nil {
			return
		}
		// Skip if any live process still runs from /opt/docker-broker.
		if procs, err := os.ReadDir("/proc"); err == nil {
			for _, e := range procs {
				if !e.IsDir() {
					continue
				}
				exe, lErr := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
				if lErr == nil && strings.HasPrefix(exe, "/opt/docker-broker/") {
					return
				}
			}
		}
		_ = os.RemoveAll("/opt/docker-broker")
		unmountSubtreeFromMountInfo("/proc/1/mountinfo", "/run/devbox-docker")
		_ = os.RemoveAll("/run/devbox-docker")
		unmountSubtreeFromMountInfo("/proc/1/mountinfo", "/var/lib/devbox-docker")
		_ = os.RemoveAll("/var/lib/devbox-docker")
	}()
	<-done
}

// PrepareGuestClientMounts validates the host static Docker CLI and CLI plugin
// directories and creates the read-only mountpoint target directories inside guestDir.
// CreateContainer injects explicit read-only OCI mounts onto <mount>/bin and
// <mount>/cli-plugins so runc enforces MS_RDONLY inside the container MountNS.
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
		if err := os.MkdirAll(dst, 0o555); err != nil {
			return fmt.Errorf("mkdir %s: %w", dst, err)
		}
	}
	return nil
}

// EnforceGuestReadOnlyInContainerNS enters a live workload container's mount
// namespace on a dedicated disposable OS thread and remounts <mountPath>/bin and
// <mountPath>/cli-plugins read-only, protecting pre-existing containers across
// DaemonSet rolling upgrades.
func EnforceGuestReadOnlyInContainerNS(devboxPID int, mountPath string) {
	if devboxPID <= 1 || strings.TrimSpace(mountPath) == "" {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if unix.Unshare(unix.CLONE_FS) != nil {
			return
		}
		nsPath := fmt.Sprintf("/proc/%d/ns/mnt", devboxPID)
		if setnsByPath(nsPath, unix.CLONE_NEWNS) != nil {
			return
		}
		roFlags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV)
		for _, sub := range []string{"bin", "cli-plugins"} {
			target := path.Join(mountPath, sub)
			_ = unix.Mount("", target, "", roFlags, "")
		}
	}()
	<-done
}

// ValidateBindSourcePath rejects pseudo-filesystems and NRI/init runtime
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
		"/run/docker-nri",
		"/mnt/.devbox-rootdisk",
		"/mnt/.devbox-docker",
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
// a deterministic entry in bindsDir using setns + open_tree + move_mount.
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

// StagePodShm clones the workload container's /dev/shm mount onto <privateDir>/shm
// so `docker run --ipc=host` shares the Pod's /dev/shm without exposing host /dev/shm.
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
		return fmt.Errorf("open daemon mntns: %w", err)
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
		return fmt.Errorf("restore daemon mntns: %w", restoreErr)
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
		return "", "", false, fmt.Errorf("open daemon mntns: %w", err)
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
	// open_tree(OPEN_TREE_CLONE) on any mount inside the target container.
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
	// Always restore daemon MountNS immediately after open_tree so host /proc is active.
	restoreErr := unix.Setns(origMntFD, unix.CLONE_NEWNS)
	if err != nil {
		return "", "", false, fmt.Errorf("open_tree %q: %w", rawSrc, err)
	}
	defer func() { _ = unix.Close(treeFD) }()
	if restoreErr != nil {
		return "", "", false, fmt.Errorf("restore daemon mntns: %w", restoreErr)
	}

	fdProcPath := fmt.Sprintf("/proc/self/fd/%d", targetFD)
	if resolvedLink, lErr := os.Readlink(fdProcPath); lErr == nil && rootLinkErr == nil {
		if ctrRootReal != "/" {
			if rel, ok := strings.CutPrefix(resolvedLink, ctrRootReal); ok {
				if rel == "" {
					rel = "/"
				}
				if _, vErr := ValidateBindSourcePath(containerMountPath, rel); vErr != nil {
					return "", "", false, vErr
				}
			}
		} else {
			if _, vErr := ValidateBindSourcePath(containerMountPath, resolvedLink); vErr != nil {
				return "", "", false, vErr
			}
		}
	}

	// Key by the normalized container path so bindKey stays invariant across
	// Pod restarts and cross-node block device migrations.
	bindKey := CanonicalBindKey(cleaned)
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

// UnmountSubtree detaches every mount point at or beneath prefix (deepest first)
// in both the daemon mount namespace and host /proc/1/ns/mnt so kubelet CSI
// NodeUnpublishVolume never hits EBUSY.
func UnmountSubtree(prefix string) {
	cleaned := filepath.Clean(prefix)
	if cleaned == "/" || cleaned == "" || cleaned == "." {
		return
	}
	unmountSubtreeFromMountInfo("/proc/self/mountinfo", cleaned)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread()
		if unix.Unshare(unix.CLONE_FS) != nil {
			return
		}
		if setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS) != nil {
			return
		}
		unmountSubtreeFromMountInfo("/proc/1/mountinfo", cleaned)
	}()
	<-done
}

func unmountSubtreeFromMountInfo(mountInfoPath, cleanedPrefix string) {
	f, err := os.Open(mountInfoPath)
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
		if mp == cleanedPrefix || strings.HasPrefix(mp, cleanedPrefix+"/") {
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
