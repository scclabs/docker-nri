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

package broker

import (
	"io/fs"
	"path/filepath"
	"time"
)

func ResolvePodCgroups(int, string) (string, string, error) {
	return "", "", errLinuxOnly
}

func PreparePodCgroups(string, string, string) (string, error) {
	return "", errLinuxOnly
}

func SpawnPodDockerd(string, string, string, string, string) (int, error) {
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

func MeasurePodStorageBytes(_, _, _, dataDir string) int64 {
	var total int64
	_ = filepath.WalkDir(dataDir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}
