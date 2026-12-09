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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/scclabs/docker-nri/internal/nri"
)

type ociHookState struct {
	Bundle string `json:"bundle"`
}

type ociBundleConfig struct {
	Root struct {
		Path string `json:"path"`
	} `json:"root"`
}

// RunResViewOCIHook executes inside the inner container's mount namespace right
// after runc mounts /proc and /sys and before pivot_root, read-only bind
// mounting the Pod's snapshotted resview-nri FUSE views using symlink-safe
// openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS).
func RunResViewOCIHook(stdin io.Reader, args []string, runtimeRoot string) error {
	var policyFile string
	for i := 0; i < len(args); i++ {
		if val, ok := cutFlagValue(args, &i, "--policy-file"); ok {
			policyFile = strings.TrimSpace(val)
			i-- // loop increments i
		}
	}
	if runtimeRoot == "" {
		runtimeRoot = nri.DefaultRuntimeRoot
	}
	cleanedPF := filepath.Clean(policyFile)
	if cleanedPF == "" || !filepath.IsAbs(cleanedPF) ||
		!strings.HasSuffix(cleanedPF, string(filepath.Separator)+"private"+string(filepath.Separator)+"policy.json") ||
		!hasPathPrefix(cleanedPF, filepath.Clean(runtimeRoot)) {
		return fmt.Errorf("invalid --policy-file %q", policyFile)
	}

	rawPol, err := os.ReadFile(cleanedPF)
	if err != nil {
		return fmt.Errorf("read policy %s: %w", cleanedPF, err)
	}
	var pol nri.Policy
	if err := json.Unmarshal(rawPol, &pol); err != nil {
		return fmt.Errorf("parse policy %s: %w", cleanedPF, err)
	}
	if len(pol.ResViewMounts) == 0 {
		return nil
	}

	var state ociHookState
	if err := json.NewDecoder(io.LimitReader(stdin, 1<<20)).Decode(&state); err != nil {
		return fmt.Errorf("decode OCI hook state: %w", err)
	}
	if state.Bundle == "" || !filepath.IsAbs(state.Bundle) {
		return fmt.Errorf("OCI hook state has invalid bundle path %q", state.Bundle)
	}
	rootfs, err := resolveHookBundleRootfs(filepath.Clean(state.Bundle))
	if err != nil {
		return err
	}
	if sameHostRootInode(rootfs) {
		return fmt.Errorf("refusing to mount resview views onto host root %q", rootfs)
	}

	return applyResViewMounts(rootfs, pol.ResViewMounts)
}

func resolveHookBundleRootfs(bundle string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	if err != nil {
		return "", fmt.Errorf("read bundle config.json: %w", err)
	}
	var cfg ociBundleConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "", fmt.Errorf("parse bundle config.json: %w", err)
	}
	if cfg.Root.Path == "" {
		return "", errors.New("bundle config.json has empty root.path")
	}
	if filepath.IsAbs(cfg.Root.Path) {
		return filepath.Clean(cfg.Root.Path), nil
	}
	return filepath.Clean(filepath.Join(bundle, cfg.Root.Path)), nil
}

func applyResViewMounts(rootfs string, mounts []nri.ResViewMount) error {
	for _, m := range mounts {
		dst := path.Clean(m.ContainerPath)
		if !nri.IsAllowedResViewContainerPath(dst) {
			return fmt.Errorf("disallowed resview destination %q", m.ContainerPath)
		}
		src := filepath.Clean(m.HostPath)
		if !filepath.IsAbs(src) || src == "/" {
			return fmt.Errorf("invalid resview host source %q", m.HostPath)
		}
		if _, err := os.Stat(src); err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOTCONN) {
				// Gracefully degrade if resview-nri was uninstalled while the Pod was running.
				continue
			}
			return fmt.Errorf("stat resview source %s: %w", src, err)
		}
		relDst := strings.TrimPrefix(dst, "/")
		if err := bindMountResViewBeneath(rootfs, src, relDst); err != nil {
			return err
		}
	}
	return nil
}

func bindMountResViewBeneath(rootfs, src, relDst string) error {
	const roFlags = unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV | unix.MS_NOEXEC

	fd, err := openResViewBeneath(rootfs, relDst)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			// Minimal images (e.g. scratch) or disabled kernel subtrees may omit the target.
			return nil
		}
		return fmt.Errorf("resolve resview target %s under %s: %w", relDst, rootfs, err)
	}
	bindErr := unix.Mount(src, "/proc/self/fd/"+strconv.Itoa(fd), "", unix.MS_BIND, "")
	_ = unix.Close(fd)
	if bindErr != nil {
		if errors.Is(bindErr, unix.ENOENT) || errors.Is(bindErr, unix.ENOTCONN) {
			return nil
		}
		return fmt.Errorf("bind mount %s -> %s: %w", src, filepath.Join(rootfs, relDst), bindErr)
	}

	postFD, err := openResViewBeneath(rootfs, relDst)
	if err != nil {
		return fmt.Errorf("reopen resview target %s under %s: %w", relDst, rootfs, err)
	}
	defer func() { _ = unix.Close(postFD) }()
	postPath := "/proc/self/fd/" + strconv.Itoa(postFD)
	if err := unix.Mount("", postPath, "", roFlags, ""); err != nil && !errors.Is(err, unix.EPERM) {
		return fmt.Errorf("remount read-only %s: %w", filepath.Join(rootfs, relDst), err)
	}
	return nil
}

func openResViewBeneath(rootfs, relPath string) (int, error) {
	cleanRel := filepath.Clean(relPath)
	if cleanRel == "." || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return -1, fmt.Errorf("unsafe relative mount path %q", relPath)
	}
	rootFD, err := unix.Open(rootfs, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	defer func() { _ = unix.Close(rootFD) }()

	fd, err := unix.Openat2(rootFD, cleanRel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	switch {
	case err == nil:
		var st unix.Stat_t
		if fErr := unix.Fstat(fd, &st); fErr != nil || st.Mode&unix.S_IFMT == unix.S_IFLNK {
			_ = unix.Close(fd)
			return -1, unix.ELOOP
		}
		return fd, nil
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EPERM), errors.Is(err, unix.E2BIG):
		return openResViewNoFollowWalk(rootFD, cleanRel)
	default:
		return -1, err
	}
}

func openResViewNoFollowWalk(rootFD int, cleanRel string) (int, error) {
	curFD, err := unix.Dup(rootFD)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(cleanRel, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			_ = unix.Close(curFD)
			return -1, fmt.Errorf("invalid path component %q in %q", part, cleanRel)
		}
		flags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		nextFD, err := unix.Openat(curFD, part, flags, 0)
		_ = unix.Close(curFD)
		if err != nil {
			return -1, err
		}
		var st unix.Stat_t
		if fErr := unix.Fstat(nextFD, &st); fErr != nil {
			_ = unix.Close(nextFD)
			return -1, fErr
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			_ = unix.Close(nextFD)
			return -1, unix.ELOOP
		}
		curFD = nextFD
	}
	return curFD, nil
}
