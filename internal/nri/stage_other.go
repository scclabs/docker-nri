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
	"errors"
	"fmt"
	"path"
	"strings"
)

var errLinuxOnly = errors.New("docker-nri mount staging requires linux")

func EnsureSharedRuntimeRoot(string) error { return errLinuxOnly }

func BindMountDataDisk(string, string) error { return errLinuxOnly }

func CleanupLegacyHostDirs() {}

func PrepareGuestClientMounts(string, string) error { return errLinuxOnly }

func EnforceGuestReadOnlyInContainerNS(int, string) {}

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

func StageContainerBind(int, string, string, string) (string, string, bool, error) {
	return "", "", false, errLinuxOnly
}

func StagePodShm(int, string) error { return nil }

func UnmountStagedBind(string) error { return nil }

func UnmountSubtree(string) {}
