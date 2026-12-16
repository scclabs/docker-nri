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

import "errors"

var errLinuxOnly = errors.New("docker-nri mount staging requires linux")

// BindStageRequest describes one inner-container bind source to stage.
type BindStageRequest struct {
	WorkloadPID        int
	WorkloadStartTicks uint64
	BindsDir           string
	RawSrc             string
	StageName          string
	Forbidden          []string
	HostForbidden      []string
	UID, GID           uint32
	Groups             []uint32
	ReadOnly           bool
}

func EnsureSharedRuntimeRoot(string) error { return errLinuxOnly }

func BindMountDataDisk(string, string) error { return errLinuxOnly }

func PrepareGuestClientMounts(string, string) error { return errLinuxOnly }

func EnforceGuestReadOnlyInContainerNS(int, uint64, string) {}

func StageContainerBind(BindStageRequest) (string, string, bool, error) {
	return "", "", false, errLinuxOnly
}

func StagePodShm(int, uint64, string) error { return nil }

func UnmountStagedBind(string) error { return nil }

func UnmountSubtree(string) {}
