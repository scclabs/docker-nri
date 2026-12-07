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
	"syscall"
	"time"
)

func SpawnPodDockerd(string, string, string, string, string) (int, error) {
	return 0, errLinuxOnly
}

func SpawnPodDockerdWithLogLimit(string, string, string, string, string, int64, int64) (int, error) {
	return 0, errLinuxOnly
}

func RunSpawnDaemon(string, string, string, string) error {
	return errLinuxOnly
}

func TerminateProcess(int, time.Duration) {}

func ProcessAlive(int) bool { return false }

func CleanupPodCgroups(string, string) {}

func PurgeContainerdNamespace(string, string, string) {}

func SweepOrphanContainerdNamespaces(string, string, map[string]struct{}) {}

func SweepOrphanContainerdNamespacesCount(string, string, map[string]struct{}) int { return 0 }

func StatfsVolumeBytes(dataDir string) (int64, int64, int64, bool) {
	if dataDir == "" {
		return 0, 0, 0, false
	}
	var stfs syscall.Statfs_t
	if err := syscall.Statfs(dataDir, &stfs); err != nil || stfs.Blocks == 0 || stfs.Bsize <= 0 {
		return 0, 0, 0, false
	}
	bsize := int64(stfs.Bsize)
	limit := int64(stfs.Blocks) * bsize
	free := int64(stfs.Bfree) * bsize
	avail := int64(stfs.Bavail) * bsize
	used := max(limit-free, 0)
	return used, limit, avail, true
}

func MeasurePodStorageBytes(_, _, _, dataDir string) int64 {
	return measureDirDiskBytes(dataDir)
}
