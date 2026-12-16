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
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// ---------------------------------------------------------------------------
// Resident mount-namespace worker pool
// ---------------------------------------------------------------------------

// nsWorkerCount resident locked OS threads execute every cross-mount-namespace
// operation (open_tree staging, /dev/shm cloning, read-only enforcement, data
// disk binds, host subtree unmounts). Each worker unshares CLONE_FS once, keeps
// a descriptor to its original mount namespace, and restores namespace, cwd,
// and filesystem credentials after every task. A worker whose restore fails is
// retired (its thread exits because it is never unlocked) and replaced, so the
// common path never pays for clone()+exit of a disposable thread.
const nsWorkerCount = 2

type nsTask struct {
	fn   func() error
	done chan error
}

var (
	nsPoolOnce  sync.Once
	nsPoolTasks chan nsTask
)

// runInNSWorker executes fn on a resident namespace worker thread.
func runInNSWorker(fn func() error) error {
	nsPoolOnce.Do(func() {
		nsPoolTasks = make(chan nsTask)
		for range nsWorkerCount {
			go nsWorkerLoop()
		}
	})
	t := nsTask{fn: fn, done: make(chan error, 1)}
	nsPoolTasks <- t
	return <-t.done
}

func nsWorkerLoop() {
	runtime.LockOSThread()
	// Never UnlockOSThread: if this goroutine returns, the runtime terminates the
	// (possibly namespace-tainted) OS thread instead of reusing it.
	if err := unix.Unshare(unix.CLONE_FS); err != nil {
		disposableWorkerLoop(err)
		return
	}
	origMntFD, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		disposableWorkerLoop(err)
		return
	}
	for t := range nsPoolTasks {
		t.done <- safeRunTask(t.fn)
		if !restoreWorkerThread(origMntFD) {
			_ = unix.Close(origMntFD)
			go nsWorkerLoop()
			return
		}
	}
}

// disposableWorkerLoop serves tasks on fresh locked threads when the resident
// worker could not be initialized (e.g. restricted seccomp profiles in tests).
func disposableWorkerLoop(_ error) {
	for t := range nsPoolTasks {
		done := make(chan error, 1)
		fn := t.fn
		go func() {
			runtime.LockOSThread()
			if err := unix.Unshare(unix.CLONE_FS); err != nil {
				done <- fmt.Errorf("unshare CLONE_FS: %w", err)
				return
			}
			done <- safeRunTask(fn)
		}()
		t.done <- <-done
	}
}

func safeRunTask(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("namespace worker panic: %v", r)
		}
	}()
	return fn()
}

func restoreWorkerThread(origMntFD int) bool {
	ok := true
	if err := unix.Setns(origMntFD, unix.CLONE_NEWNS); err != nil {
		ok = false
	}
	if err := unix.Chdir("/"); err != nil {
		ok = false
	}
	if !restoreFSCreds() {
		ok = false
	}
	return ok
}

// setFSCreds switches the calling thread's filesystem UID/GID (and supplementary
// groups) so subsequent VFS permission checks run as the workload user. Only
// the calling thread is affected (raw syscalls bypass Go's allthreads setuid).
func setFSCreds(uid, gid uint32, groups []uint32) error {
	if len(groups) > 0 {
		if _, _, e := unix.RawSyscall(unix.SYS_SETGROUPS, uintptr(len(groups)), uintptrOf(&groups[0]), 0); e != 0 {
			return fmt.Errorf("setgroups: %w", e)
		}
	} else {
		if _, _, e := unix.RawSyscall(unix.SYS_SETGROUPS, 0, 0, 0); e != 0 {
			return fmt.Errorf("setgroups: %w", e)
		}
	}
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSGID, uintptr(gid), 0, 0)
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, uintptr(uid), 0, 0)
	// setfsuid/setfsgid return the previous value; confirm by re-querying both.
	curGid, _, _ := unix.RawSyscall(unix.SYS_SETFSGID, ^uintptr(0), 0, 0)
	curUid, _, _ := unix.RawSyscall(unix.SYS_SETFSUID, ^uintptr(0), 0, 0)
	if uint32(curGid) != gid || uint32(curUid) != uid {
		restoreFSCreds()
		return fmt.Errorf("setfsuid/setfsgid(%d:%d) failed (got %d:%d)", uid, gid, uint32(curUid), uint32(curGid))
	}
	return nil
}

func restoreFSCreds() bool {
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSUID, 0, 0, 0)
	_, _, _ = unix.RawSyscall(unix.SYS_SETFSGID, 0, 0, 0)
	gid0 := [1]uint32{0}
	_, _, _ = unix.RawSyscall(unix.SYS_SETGROUPS, 1, uintptrOf(&gid0[0]), 0)
	curUid, _, _ := unix.RawSyscall(unix.SYS_SETFSUID, ^uintptr(0), 0, 0)
	curGid, _, _ := unix.RawSyscall(unix.SYS_SETFSGID, ^uintptr(0), 0, 0)
	return uint32(curUid) == 0 && uint32(curGid) == 0
}

// ---------------------------------------------------------------------------
// O(1) mount point detection
// ---------------------------------------------------------------------------

// isMountPointFast reports whether p is a mount point using statx: first the
// STATX_ATTR_MOUNT_ROOT attribute (Linux 5.8+), then STATX_MNT_ID parent/child
// comparison, falling back to a mountinfo scan only on old kernels.
func isMountPointFast(p string) bool {
	cleaned := filepath.Clean(p)
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, cleaned, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_MNT_ID, &stx); err != nil {
		return false
	}
	if stx.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT != 0 {
		return stx.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0
	}
	if stx.Mask&unix.STATX_MNT_ID != 0 {
		var parent unix.Statx_t
		if err := unix.Statx(unix.AT_FDCWD, filepath.Dir(cleaned), unix.AT_NO_AUTOMOUNT, unix.STATX_MNT_ID, &parent); err == nil && parent.Mask&unix.STATX_MNT_ID != 0 {
			return parent.Mnt_id != stx.Mnt_id
		}
	}
	isMP, _ := checkMountPointShared("/proc/self/mountinfo", cleaned)
	return isMP
}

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

	// Fast substring prefilter using basename (works even if parent path contains spaces).
	baseBytes := []byte(filepath.Base(cleaned))
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		lineBytes := sc.Bytes()
		if len(baseBytes) > 0 && !bytes.Contains(lineBytes, baseBytes) {
			continue
		}
		_, mp, _, shared, ok := ParseMountInfoLine(string(lineBytes))
		if ok && mp == cleaned {
			isMountPoint = true
			isShared = shared
		}
	}
	return isMountPoint, isShared
}

// BindMountDataDisk bind-mounts a kubelet-prepared RWO block volume path
// (resolved inside host /proc/1/ns/mnt) onto dataDir under /var/lib/docker-nri.
// An existing dataDir mount whose root inode differs from the current kubelet
// source (stale mount left by a same-name Pod recreated with a new UID) is
// detached and re-bound.
func BindMountDataDisk(kubeletHostSource, dataDir string) error {
	src := filepath.Clean(kubeletHostSource)
	dst := filepath.Clean(dataDir)
	if src == "" || src == "/" || dst == "" || dst == "/" {
		return fmt.Errorf("invalid data disk mount %q -> %q", kubeletHostSource, dataDir)
	}
	return runInNSWorker(func() error {
		return bindMountDataDiskInHostNS(src, dst)
	})
}

func bindMountDataDiskInHostNS(hostSrc, hostDst string) error {
	if err := setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("join host mntns: %w", err)
	}
	if err := ensureHostDirShared(filepath.Dir(hostDst)); err != nil {
		return err
	}
	var srcSt unix.Stat_t
	if err := unix.Stat(hostSrc, &srcSt); err != nil {
		return fmt.Errorf("stat kubelet data mount %s: %w", hostSrc, err)
	}
	// Require the persistent data-mount source to live on a separate filesystem
	// device from kubelet root so an emptyDir on the node root disk cannot
	// bypass ephemeral storage quotas.
	var kubeletSt unix.Stat_t
	kubeletErr := unix.Stat("/var/lib/kubelet", &kubeletSt)
	if kubeletErr != nil {
		kubeletErr = unix.Stat("/", &kubeletSt)
	}
	if kubeletErr == nil && srcSt.Dev == kubeletSt.Dev {
		return fmt.Errorf("data-mount source %s shares filesystem device (%d) with kubelet root; persistent data-mount requires a dedicated volume", hostSrc, srcSt.Dev)
	}
	if err := os.MkdirAll(hostDst, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", hostDst, err)
	}
	if isMP, isShared := checkMountPointShared("/proc/1/mountinfo", hostDst); isMP {
		var dstSt unix.Stat_t
		if unix.Stat(hostDst, &dstSt) == nil && dstSt.Dev == srcSt.Dev && dstSt.Ino == srcSt.Ino {
			if !isShared {
				_ = unix.Mount("", hostDst, "", unix.MS_SHARED, "")
			}
			return nil
		}
		// Stale source (different volume): detach everything beneath and rebind.
		unmountSubtreeFromMountInfo("/proc/1/mountinfo", hostDst)
	}
	if err := unix.Mount(hostSrc, hostDst, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind-mount data disk %s -> %s: %w", hostSrc, hostDst, err)
	}
	if err := unix.Mount("", hostDst, "", unix.MS_SHARED, ""); err != nil {
		return fmt.Errorf("make-shared data disk %s: %w", hostDst, err)
	}
	return nil
}

// PrepareGuestClientMounts mounts a dedicated size-bounded tmpfs onto guestDir
// (isolating host /run capacity from container-writable guest mounts), validates
// the host static Docker CLI and CLI plugin directories, and creates the
// read-only mountpoint target directories inside guestDir.
// CreateContainer injects explicit read-only OCI mounts onto <mount>/bin and
// <mount>/cli-plugins so runc enforces MS_RDONLY inside the container MountNS.
func PrepareGuestClientMounts(hostOptDir, guestDir string) error {
	if err := os.MkdirAll(guestDir, 0o755); err != nil {
		return fmt.Errorf("mkdir guest dir %s: %w", guestDir, err)
	}
	if !isMountPointFast(guestDir) {
		if err := unix.Mount("tmpfs", guestDir, "tmpfs",
			unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=64k,nr_inodes=16,mode=0755"); err != nil {
			return fmt.Errorf("mount dedicated tmpfs on guest dir %s: %w", guestDir, err)
		}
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

// procHandle pins a process identity: the /proc/<pid> directory descriptor
// becomes unusable (ESRCH) once the process exits, so every later openat
// through it is guaranteed to address the verified process, never a recycled PID.
type procHandle struct {
	dirFD int
}

func openVerifiedProc(pid int, wantTicks uint64) (*procHandle, error) {
	if pid <= 1 {
		return nil, fmt.Errorf("invalid workload PID %d", pid)
	}
	dirFD, err := unix.Open("/proc/"+strconv.Itoa(pid), unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /proc/%d: %w", pid, err)
	}
	if wantTicks != 0 {
		statFD, sErr := unix.Openat(dirFD, "stat", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if sErr != nil {
			_ = unix.Close(dirFD)
			return nil, fmt.Errorf("workload PID %d exited: %w", pid, sErr)
		}
		buf := make([]byte, 1024)
		n, _ := unix.Read(statFD, buf)
		_ = unix.Close(statFD)
		got, ok := parseStatStartTicks(buf[:max(n, 0)])
		if !ok || got != wantTicks {
			_ = unix.Close(dirFD)
			return nil, fmt.Errorf("workload PID %d was recycled (starttime %d != %d)", pid, got, wantTicks)
		}
	}
	return &procHandle{dirFD: dirFD}, nil
}

func (h *procHandle) open(name string, flags int) (int, error) {
	return unix.Openat(h.dirFD, name, flags|unix.O_CLOEXEC, 0)
}

func (h *procHandle) readlink(name string) (string, error) {
	for size := 256; size <= 8192; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(h.dirFD, name, buf)
		if err != nil {
			return "", err
		}
		if n < len(buf) {
			return string(buf[:n]), nil
		}
	}
	return "", unix.ENAMETOOLONG
}

func (h *procHandle) close() { _ = unix.Close(h.dirFD) }

// EnforceGuestReadOnlyInContainerNS enters a live workload container's mount
// namespace on a namespace worker and remounts <mountPath>/{bin,cli-plugins,cgroup,storage}
// read-only, protecting pre-existing containers across DaemonSet rolling upgrades.
func EnforceGuestReadOnlyInContainerNS(workloadPID int, startTicks uint64, mountPath string) {
	if workloadPID <= 1 || strings.TrimSpace(mountPath) == "" {
		return
	}
	_ = runInNSWorker(func() error {
		h, err := openVerifiedProc(workloadPID, startTicks)
		if err != nil {
			return err
		}
		mntFD, err := h.open("ns/mnt", unix.O_RDONLY)
		h.close()
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(mntFD) }()
		if err := unix.Setns(mntFD, unix.CLONE_NEWNS); err != nil {
			return err
		}
		roFlags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV)
		for _, sub := range []string{"bin", "cli-plugins", "cgroup", "storage"} {
			_ = unix.Mount("", path.Join(mountPath, sub), "", roFlags, "")
		}
		return nil
	})
}

// BindStageRequest describes one inner-container bind source to stage.
type BindStageRequest struct {
	WorkloadPID        int
	WorkloadStartTicks uint64
	// BindsDir is the attachment-private staging directory (<privateDir>/binds/<token>).
	BindsDir string
	RawSrc   string
	// StageName overrides the deterministic entry name (used when re-staging a
	// persisted bind at its recorded location).
	StageName string
	// Forbidden lists dynamic container-path prefixes rejected as sources.
	Forbidden []string
	// HostForbidden lists host paths the resolved source may never reach.
	HostForbidden []string
	// UID/GID/Groups are the workload credentials used to create missing directories
	// and enforce DAC read/search checks for non-root outer clients.
	UID, GID uint32
	Groups   []uint32
	// ReadOnly reports whether the inner-container bind mount is read-only (:ro).
	ReadOnly bool
}

// StageContainerBind resolves req.RawSrc strictly inside /proc/<pid>/root via
// openat2(RESOLVE_IN_ROOT) (creating missing directories as the workload user)
// and clones the mount across mount namespaces onto <BindsDir>/<key> using
// setns + open_tree + move_mount. Kernel pseudo-filesystems are rejected by
// superblock magic, and recursive clones never include forbidden submounts.
func StageContainerBind(req BindStageRequest) (string, string, bool, error) {
	cleaned, err := ValidateBindSourcePath(req.RawSrc, req.Forbidden)
	if err != nil {
		return "", "", false, err
	}
	bindKey := req.StageName
	if bindKey == "" {
		bindKey = CanonicalBindKey(cleaned)
	}
	if strings.ContainsAny(bindKey, "/\x00") || bindKey == "." || bindKey == ".." {
		return "", "", false, fmt.Errorf("invalid stage name %q", bindKey)
	}
	stagePath := filepath.Join(req.BindsDir, bindKey)
	var mounted bool
	err = runInNSWorker(func() error {
		var sErr error
		mounted, sErr = stageContainerBindOnWorker(req, cleaned, stagePath)
		return sErr
	})
	if err != nil {
		return "", "", false, err
	}
	return bindKey, stagePath, mounted, nil
}

// StagePodShm clones the workload container's /dev/shm mount onto <privateDir>/shm
// so `docker run --ipc=host` shares the Pod's /dev/shm without exposing host /dev/shm.
func StagePodShm(workloadPID int, startTicks uint64, privateDir string) error {
	if workloadPID <= 1 || privateDir == "" {
		return nil
	}
	shmStage := filepath.Join(privateDir, "shm")
	if isMountPointFast(shmStage) {
		return nil
	}
	return runInNSWorker(func() error {
		return stagePodShmOnWorker(workloadPID, startTicks, shmStage)
	})
}

func stagePodShmOnWorker(workloadPID int, startTicks uint64, shmStage string) error {
	origMntFD, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open daemon mntns: %w", err)
	}
	defer func() { _ = unix.Close(origMntFD) }()

	h, err := openVerifiedProc(workloadPID, startTicks)
	if err != nil {
		return err
	}
	ctrMntFD, err := h.open("ns/mnt", unix.O_RDONLY)
	if err != nil {
		h.close()
		return fmt.Errorf("open container mntns: %w", err)
	}
	defer func() { _ = unix.Close(ctrMntFD) }()
	rootFD, err := h.open("root", unix.O_PATH|unix.O_DIRECTORY)
	h.close()
	if err != nil {
		return fmt.Errorf("open container root: %w", err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	if err := unix.Setns(ctrMntFD, unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("enter container mntns: %w", err)
	}
	shmFD, err := unix.Openat2(rootFD, "dev/shm", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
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

// forbiddenSubmountFSTypes mirrors ForbiddenBindFSMagic by mountinfo fstype name.
var forbiddenSubmountFSTypes = map[string]struct{}{
	"proc": {}, "sysfs": {}, "devpts": {}, "cgroup": {}, "cgroup2": {}, "debugfs": {},
	"tracefs": {}, "securityfs": {}, "bpf": {}, "pstore": {}, "efivarfs": {}, "nsfs": {},
}

// checkSubmounts rejects a recursive clone of containerPath whose submounts
// include a kernel pseudo-filesystem or reach a forbidden prefix (e.g. a
// ServiceAccount token tmpfs beneath /var).
func checkSubmounts(mountInfo []byte, containerPath string, forbidden []string) error {
	for line := range bytes.SplitSeq(mountInfo, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		_, mp, fsType, _, ok := ParseMountInfoLine(string(line))
		if !ok || mp == containerPath || !pathHasPrefix(mp, containerPath) && containerPath != "/" {
			continue
		}
		if _, bad := forbiddenSubmountFSTypes[fsType]; bad {
			return fmt.Errorf("bind source %q contains forbidden %s submount %q", containerPath, fsType, mp)
		}
		if _, err := ValidateBindSourcePath(mp, forbidden); err != nil {
			return fmt.Errorf("bind source %q contains protected submount %q", containerPath, mp)
		}
	}
	return nil
}

func stageContainerBindOnWorker(req BindStageRequest, cleaned, stagePath string) (bool, error) {
	// Fast path for root clients: already staged (e.g. reused by another inner container).
	// Non-root clients always verify post-symlink checkPath and DAC permissions first so
	// an earlier :ro mount of a symlink (/tmp/link -> /etc) cannot bypass :rw checks.
	alreadyMounted := isMountPointFast(stagePath)
	if alreadyMounted && req.UID == 0 {
		return false, nil
	}
	var existingStageSt unix.Stat_t
	var haveExistingStageSt bool
	if alreadyMounted {
		haveExistingStageSt = unix.Stat(stagePath, &existingStageSt) == nil
	}

	origMntFD, err := unix.Open("/proc/thread-self/ns/mnt", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, fmt.Errorf("open daemon mntns: %w", err)
	}
	defer func() { _ = unix.Close(origMntFD) }()

	h, err := openVerifiedProc(req.WorkloadPID, req.WorkloadStartTicks)
	if err != nil {
		return false, err
	}
	ctrMntFD, err := h.open("ns/mnt", unix.O_RDONLY)
	if err != nil {
		h.close()
		return false, fmt.Errorf("open container mntns: %w", err)
	}
	defer func() { _ = unix.Close(ctrMntFD) }()
	// Open /proc/<pid>/root BEFORE entering container mntns because inside the
	// container mntns /proc is mounted for the container's child PID namespace.
	rootFD, err := h.open("root", unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		h.close()
		return false, fmt.Errorf("open container root: %w", err)
	}
	defer func() { _ = unix.Close(rootFD) }()
	var mountInfo []byte
	if miFD, miErr := h.open("mountinfo", unix.O_RDONLY); miErr == nil {
		f := os.NewFile(uintptr(miFD), "mountinfo")
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(f)
		_ = f.Close()
		mountInfo = buf.Bytes()
	}
	ctrRootReal, rootLinkErr := h.readlink("root")
	h.close()

	// Enter the workload MountNS so check_mnt() in fs/namespace.c permits
	// open_tree(OPEN_TREE_CLONE) on any mount inside the target container.
	if err := unix.Setns(ctrMntFD, unix.CLONE_NEWNS); err != nil {
		return false, fmt.Errorf("enter container mntns: %w", err)
	}

	targetFD, err := openOrCreateInRoot(rootFD, cleaned, req.UID, req.GID, req.Groups)
	if err != nil {
		_ = unix.Setns(origMntFD, unix.CLONE_NEWNS)
		return false, err
	}
	defer func() { _ = unix.Close(targetFD) }()

	var stfs unix.Statfs_t
	if err := unix.Fstatfs(targetFD, &stfs); err != nil {
		_ = unix.Setns(origMntFD, unix.CLONE_NEWNS)
		return false, fmt.Errorf("fstatfs bind source %q: %w", req.RawSrc, err)
	}
	if name, bad := ForbiddenBindFSMagic[int64(stfs.Type)&0xffffffff]; bad {
		_ = unix.Setns(origMntFD, unix.CLONE_NEWNS)
		return false, fmt.Errorf("bind-mounting %q is forbidden (%s filesystem)", req.RawSrc, name)
	}

	var st unix.Stat_t
	if err := unix.Fstat(targetFD, &st); err != nil {
		_ = unix.Setns(origMntFD, unix.CLONE_NEWNS)
		return false, fmt.Errorf("fstat resolved bind source %q: %w", req.RawSrc, err)
	}
	if req.UID != 0 {
		if dacErr := verifyBindSourceDAC(rootFD, cleaned, st, req.UID, req.GID, req.Groups); dacErr != nil {
			_ = unix.Setns(origMntFD, unix.CLONE_NEWNS)
			return false, dacErr
		}
	}
	isDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR

	var rootSt unix.Stat_t
	isContainerRoot := cleaned == "/" || cleaned == "/run"
	if unix.Fstat(rootFD, &rootSt) == nil && st.Dev == rootSt.Dev && st.Ino == rootSt.Ino {
		isContainerRoot = true
	}

	sameExistingInode := alreadyMounted && haveExistingStageSt && existingStageSt.Dev == st.Dev && existingStageSt.Ino == st.Ino
	treeFD := -1
	var treeErr error
	if !sameExistingInode {
		openTreeFlags := uint(unix.OPEN_TREE_CLONE | unix.OPEN_TREE_CLOEXEC | unix.AT_EMPTY_PATH)
		if !isContainerRoot {
			openTreeFlags |= uint(unix.AT_RECURSIVE)
		}
		treeFD, treeErr = unix.OpenTree(targetFD, "", openTreeFlags)
	}
	// Always restore the daemon MountNS immediately after open_tree so host /proc is active.
	restoreErr := unix.Setns(origMntFD, unix.CLONE_NEWNS)
	if treeErr != nil {
		return false, fmt.Errorf("open_tree %q: %w", req.RawSrc, treeErr)
	}
	if treeFD >= 0 {
		defer func() { _ = unix.Close(treeFD) }()
	}
	if restoreErr != nil {
		return false, fmt.Errorf("restore daemon mntns: %w", restoreErr)
	}

	resolvedLink, lErr := os.Readlink("/proc/thread-self/fd/" + strconv.Itoa(targetFD))
	if lErr != nil || rootLinkErr != nil {
		return false, fmt.Errorf("verify resolved bind source %q: %w", req.RawSrc, errors.Join(lErr, rootLinkErr))
	}
	checkPath := resolvedLink
	if ctrRootReal != "/" {
		if rel, ok := strings.CutPrefix(resolvedLink, ctrRootReal); ok {
			if rel == "" {
				rel = "/"
			}
			checkPath = rel
		}
	}
	if _, vErr := ValidateBindSourcePath(checkPath, req.Forbidden); vErr != nil {
		return false, vErr
	}
	if req.UID != 0 && !req.ReadOnly {
		if rwErr := IsNonRootForbiddenRWBindPath(checkPath); rwErr != nil {
			return false, rwErr
		}
	}
	if !isContainerRoot && len(mountInfo) > 0 {
		if sErr := checkSubmounts(mountInfo, checkPath, req.Forbidden); sErr != nil {
			return false, sErr
		}
	}
	for _, hostPfx := range req.HostForbidden {
		cleanedPfx := filepath.Clean(hostPfx)
		if cleanedPfx != "" && cleanedPfx != "/" && cleanedPfx != "." && pathHasPrefix(resolvedLink, cleanedPfx) {
			return false, fmt.Errorf("bind-mounting %q (resolved to %q) is forbidden", req.RawSrc, resolvedLink)
		}
	}
	if sameExistingInode {
		return false, nil
	}
	if alreadyMounted {
		_ = unix.Unmount(stagePath, unix.MNT_DETACH)
	}

	if err := os.MkdirAll(req.BindsDir, 0o700); err != nil {
		return false, fmt.Errorf("mkdir binds dir: %w", err)
	}
	if isDir {
		if err := os.MkdirAll(stagePath, 0o755); err != nil {
			return false, fmt.Errorf("mkdir stage target %s: %w", stagePath, err)
		}
	} else {
		f, createErr := os.OpenFile(stagePath, os.O_CREATE|os.O_RDWR, 0o644)
		if createErr != nil {
			return false, fmt.Errorf("create stage file %s: %w", stagePath, createErr)
		}
		_ = f.Close()
	}

	if err := unix.MoveMount(treeFD, "", unix.AT_FDCWD, stagePath, unix.MOVE_MOUNT_F_EMPTY_PATH); err != nil {
		_ = os.RemoveAll(stagePath)
		return false, fmt.Errorf("move_mount %q: %w", req.RawSrc, err)
	}
	// Enforce MS_NOSUID|MS_NODEV on every staged bind mount (preserving MS_RDONLY
	// if the source mount is read-only).
	remountFlags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_NOSUID | unix.MS_NODEV)
	var stagedFS unix.Statfs_t
	if unix.Statfs(stagePath, &stagedFS) == nil && stagedFS.Flags&unix.ST_RDONLY != 0 {
		remountFlags |= unix.MS_RDONLY
	}
	if err := unix.Mount("", stagePath, "", remountFlags, ""); err != nil {
		_ = unix.Unmount(stagePath, unix.MNT_DETACH)
		_ = os.RemoveAll(stagePath)
		return false, fmt.Errorf("remount nosuid,nodev on staged bind %q: %w", req.RawSrc, err)
	}
	return true, nil
}

// verifyBindSourceDAC enforces real Linux kernel DAC read/search permission on
// cleanedAbsPath beneath rootFD under setFSCreds(uid, gid, groups) (where
// setfsuid(0 -> non-zero) clears CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH),
// preventing a non-root client from bind-mounting 0700 /root or 0600 /etc/shadow.
func verifyBindSourceDAC(rootFD int, cleanedAbsPath string, targetSt unix.Stat_t, uid, gid uint32, groups []uint32) error {
	if uid == 0 {
		return nil
	}
	if err := setFSCreds(uid, gid, groups); err != nil {
		return err
	}
	defer restoreFSCreds()

	rel := strings.TrimPrefix(cleanedAbsPath, "/")
	if rel == "" {
		rel = "."
	}
	dacFD, err := unix.Openat2(rootFD, rel, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		// Linux vfs_open returns ENXIO on S_IFSOCK only after path traversal and
		// may_open(MAY_READ) DAC checks have succeeded.
		if errors.Is(err, unix.ENXIO) && (targetSt.Mode&unix.S_IFMT) == unix.S_IFSOCK {
			return nil
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return newPolicyError(403, "nonroot_dac_denied",
				fmt.Errorf("docker-nri: non-root client (uid=%d) lacks read/search permission on bind source %q: %w", uid, cleanedAbsPath, err))
		}
		return fmt.Errorf("verify DAC on bind source %q: %w", cleanedAbsPath, err)
	}
	var dacSt unix.Stat_t
	statErr := unix.Fstat(dacFD, &dacSt)
	_ = unix.Close(dacFD)
	if statErr != nil {
		return fmt.Errorf("fstat DAC handle for %q: %w", cleanedAbsPath, statErr)
	}
	if dacSt.Dev != targetSt.Dev || dacSt.Ino != targetSt.Ino {
		return fmt.Errorf("bind source %q changed during resolution", cleanedAbsPath)
	}
	return nil
}

func wrapNonRootOpenErr(uid uint32, cleanedAbsPath, action string, err error) error {
	if uid != 0 && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)) {
		return newPolicyError(403, "nonroot_dac_denied",
			fmt.Errorf("docker-nri: non-root client (uid=%d) cannot %s %q: %w", uid, action, cleanedAbsPath, err))
	}
	return fmt.Errorf("%s %q in container root: %w", action, cleanedAbsPath, err)
}

// openOrCreateInRoot resolves cleanedAbsPath beneath rootFD, creating missing
// directory components. For non-root workloads (uid != 0) every path lookup and
// mkdirat runs under setfsuid/setfsgid(uid, gid) so the kernel's own DAC checks
// decide whether the workload user can traverse/create it (EACCES otherwise)
// and new directories are owned by the workload user, never by host root.
func openOrCreateInRoot(rootFD int, cleanedAbsPath string, uid, gid uint32, groups []uint32) (int, error) {
	if uid != 0 {
		if err := setFSCreds(uid, gid, groups); err != nil {
			return -1, err
		}
		defer restoreFSCreds()
	}
	rel := strings.TrimPrefix(cleanedAbsPath, "/")
	if rel == "" {
		rel = "."
	}
	how := &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	}
	fd, err := unix.Openat2(rootFD, rel, how)
	if err == nil {
		return fd, nil
	}
	if !errors.Is(err, unix.ENOENT) {
		return -1, wrapNonRootOpenErr(uid, cleanedAbsPath, "resolve", err)
	}

	parts := strings.Split(rel, "/")
	curFD, dupErr := unix.Dup(rootFD)
	if dupErr != nil {
		return -1, dupErr
	}
	unix.CloseOnExec(curFD)

	var built string
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if built == "" {
			built = part
		} else {
			built += "/" + part
		}
		nextFD, stepErr := unix.Openat2(rootFD, built, how)
		if errors.Is(stepErr, unix.ENOENT) {
			dirFD, openDirErr := unix.Openat2(curFD, ".", &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
			})
			if openDirErr != nil {
				_ = unix.Close(curFD)
				return -1, wrapNonRootOpenErr(uid, cleanedAbsPath, "open parent dir for", openDirErr)
			}
			mkErr := unix.Mkdirat(dirFD, part, 0o755)
			_ = unix.Close(dirFD)
			if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				_ = unix.Close(curFD)
				return -1, wrapNonRootOpenErr(uid, cleanedAbsPath, "mkdir", mkErr)
			}
			nextFD, stepErr = unix.Openat2(rootFD, built, how)
		}
		_ = unix.Close(curFD)
		if stepErr != nil {
			return -1, wrapNonRootOpenErr(uid, cleanedAbsPath, "resolve", stepErr)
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
	_ = runInNSWorker(func() error {
		if err := setnsByPath("/proc/1/ns/mnt", unix.CLONE_NEWNS); err != nil {
			return err
		}
		unmountSubtreeFromMountInfo("/proc/1/mountinfo", cleaned)
		return nil
	})
}

func unmountSubtreeFromMountInfo(mountInfoPath, cleanedPrefix string) {
	f, err := os.Open(mountInfoPath)
	if err != nil {
		return
	}
	var mounts []string
	prefixBytes := []byte(cleanedPrefix)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	for sc.Scan() {
		lineBytes := sc.Bytes()
		if !bytes.Contains(lineBytes, prefixBytes) {
			continue
		}
		_, mp, _, _, ok := ParseMountInfoLine(string(lineBytes))
		if !ok {
			continue
		}
		if pathHasPrefix(mp, cleanedPrefix) {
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
