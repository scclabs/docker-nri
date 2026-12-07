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
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReadNvidiaMinorUUIDMapAndSelectGPUDevicesExtended(t *testing.T) {
	t.Parallel()

	procRoot := filepath.Join(t.TempDir(), "proc")
	gpu0InfoDir := filepath.Join(procRoot, "driver", "nvidia", "gpus", "0000:17:00.0")
	gpu1InfoDir := filepath.Join(procRoot, "driver", "nvidia", "gpus", "0000:65:00.0")
	for _, d := range []string{gpu0InfoDir, gpu1InfoDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(gpu0InfoDir, "information"), []byte("Model:\tNVIDIA A100\nGPU UUID:\tGPU-11111111-aaaa-bbbb-cccc-000000000001\nDevice Minor:\t2\n"), 0o444)
	_ = os.WriteFile(filepath.Join(gpu1InfoDir, "information"), []byte("Model:\tNVIDIA A100\nGPU UUID:\tGPU-22222222-aaaa-bbbb-cccc-000000000002\nDevice Minor:\t5\n"), 0o444)

	minorMap := readNvidiaMinorUUIDMap(procRoot)
	if minorMap[2] != "GPU-11111111-aaaa-bbbb-cccc-000000000001" ||
		minorMap[5] != "GPU-22222222-aaaa-bbbb-cccc-000000000002" {
		t.Fatalf("unexpected minorMap: %+v", minorMap)
	}

	all := []GPUDevice{
		{HostPath: "/dev/nvidia2", Path: "/dev/nvidia0", Major: 195, Minor: 2, IsPrimaryCard: true, UUID: minorMap[2]},
		{HostPath: "/dev/nvidia5", Path: "/dev/nvidia1", Major: 195, Minor: 5, IsPrimaryCard: true, UUID: minorMap[5]},
		{HostPath: "/dev/nvidia-caps/nvidia-cap12", Path: "/dev/nvidia-caps/nvidia-cap12", Major: 238, Minor: 12, IsMIGCap: true, UUID: "MIG-aaaa-1111"},
		{HostPath: "/dev/nvidia-caps/nvidia-cap13", Path: "/dev/nvidia-caps/nvidia-cap13", Major: 238, Minor: 13, IsMIGCap: true, UUID: "MIG-bbbb-2222"},
		{HostPath: "/dev/nvidiactl", Path: "/dev/nvidiactl", Major: 195, Minor: 255},
		{HostPath: "/dev/nvidia-uvm", Path: "/dev/nvidia-uvm", Major: 508, Minor: 0},
	}

	// Count == 0 and no DeviceIDs returns nil (does not include IsMIGCap).
	zeroSel, err := SelectGPUDevices(all, 0, nil)
	if err != nil || len(zeroSel) != 0 {
		t.Fatalf("SelectGPUDevices(0, nil) = (%+v, %v), want (nil, nil)", zeroSel, err)
	}

	// Case-insensitive UUID with nvidia.com/gpu= prefix selects primary card + shared MIG caps?
	// Selecting explicit primary UUID without explicit MIG selects that card, MIG caps, and control nodes.
	byUUID, err := SelectGPUDevices(all, 0, []string{"nvidia.com/gpu=gpu-22222222-aaaa-bbbb-cccc-000000000002"})
	if err != nil {
		t.Fatalf("SelectGPUDevices(UUID) error = %v", err)
	}
	if byUUID[0].Path != "/dev/nvidia1" || len(byUUID) != 5 {
		t.Fatalf("SelectGPUDevices(UUID) = %+v, want nvidia1 + 2 migCaps + 2 control", byUUID)
	}

	// Duplicate IDs (index + UUID referring to same card) deduplicate cleanly.
	dedupSel, err := SelectGPUDevices(all, 0, []string{"1", "GPU-22222222-AAAA-BBBB-CCCC-000000000002"})
	if err != nil {
		t.Fatalf("SelectGPUDevices(dedup) error = %v", err)
	}
	if len(dedupSel) != 5 || dedupSel[0].Path != "/dev/nvidia1" {
		t.Fatalf("SelectGPUDevices(dedup) = %+v", dedupSel)
	}

	// Explicit MIG UUID selects ONLY that MIG cap (plus control devices), excluding unselected MIG caps and unselected cards.
	migSel, err := SelectGPUDevices(all, 0, []string{"nvidia.com/gpu=mig-bbbb-2222"})
	if err != nil {
		t.Fatalf("SelectGPUDevices(MIG UUID) error = %v", err)
	}
	var migPaths []string
	for _, d := range migSel {
		migPaths = append(migPaths, d.Path)
	}
	wantMIGPaths := []string{"/dev/nvidia-caps/nvidia-cap13", "/dev/nvidiactl", "/dev/nvidia-uvm"}
	if !slices.Equal(migPaths, wantMIGPaths) {
		t.Fatalf("SelectGPUDevices(MIG UUID) paths = %v, want %v", migPaths, wantMIGPaths)
	}

	// MIG-only Pod (no primary cards) supports count == -1 and explicit MIG UUID.
	migOnly := all[2:]
	migAll, err := SelectGPUDevices(migOnly, -1, nil)
	if err != nil || len(migAll) != 4 {
		t.Fatalf("SelectGPUDevices(migOnly, -1) = (%+v, %v), want 4 devices", migAll, err)
	}
}

func TestDiscoverPodExtraDevices(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	procRoot := filepath.Join(tmp, "proc")
	hostRoot := filepath.Join(tmp, "hostroot")
	pidDev := filepath.Join(procRoot, "4242", "root", "dev")
	hostDev := filepath.Join(hostRoot, "dev")

	for _, d := range []string{
		filepath.Join(pidDev, "infiniband"),
		filepath.Join(pidDev, "dri"),
		filepath.Join(pidDev, "net"),
		filepath.Join(pidDev, "vfio"),
		filepath.Join(hostDev, "infiniband"),
		filepath.Join(hostDev, "dri"),
		filepath.Join(hostDev, "net"),
		filepath.Join(hostDev, "vfio"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Create placeholder files in pidDev so os.ReadDir sees them; real filesystem
	// call without character devices must return empty slice (never regular files).
	for _, rel := range []string{
		"kfd",
		"davinci0",
		"davinci_manager",
		"devmm_svm",
		"hisi_hdc",
		"mem",
		"sda",
		filepath.Join("infiniband", "uverbs0"),
		filepath.Join("infiniband", "rdma_cm"),
		filepath.Join("dri", "renderD128"),
		filepath.Join("dri", "card0"),
		filepath.Join("net", "tun"),
		filepath.Join("vfio", "10"),
	} {
		if err := os.WriteFile(filepath.Join(pidDev, rel), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if realDevs := DiscoverPodExtraDevices(procRoot, hostRoot, 4242, []string{"/dev/net/tun"}); len(realDevs) != 0 {
		t.Fatalf("regular files should not be discovered as char devices: %+v", realDevs)
	}

	// Also create host placeholders where /dev/dri/renderD129 corresponds to container /dev/dri/renderD128.
	for _, rel := range []string{
		filepath.Join("dri", "renderD129"),
		filepath.Join("infiniband", "uverbs2"),
		filepath.Join("net", "tun"),
	} {
		if err := os.WriteFile(filepath.Join(hostDev, rel), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	metaMap := map[string]devNodeMeta{
		filepath.Join(pidDev, "kfd"):                      {Major: 237, Minor: 0, FileMode: 0o660},
		filepath.Join(pidDev, "davinci0"):                 {Major: 239, Minor: 0, FileMode: 0o660},
		filepath.Join(pidDev, "davinci_manager"):          {Major: 240, Minor: 0, FileMode: 0o660},
		filepath.Join(pidDev, "devmm_svm"):                {Major: 241, Minor: 0, FileMode: 0o660},
		filepath.Join(pidDev, "hisi_hdc"):                 {Major: 242, Minor: 0, FileMode: 0o660},
		filepath.Join(pidDev, "mem"):                      {Major: 1, Minor: 1, FileMode: 0o600},
		filepath.Join(pidDev, "sda"):                      {Major: 8, Minor: 0, FileMode: 0o660},
		filepath.Join(pidDev, "infiniband", "uverbs0"):    {Major: 231, Minor: 192, FileMode: 0o666},
		filepath.Join(pidDev, "infiniband", "rdma_cm"):    {Major: 10, Minor: 125, FileMode: 0o666},
		filepath.Join(pidDev, "dri", "renderD128"):        {Major: 226, Minor: 129, FileMode: 0o666},
		filepath.Join(pidDev, "dri", "card0"):             {Major: 226, Minor: 0, FileMode: 0o660},
		filepath.Join(pidDev, "net", "tun"):               {Major: 10, Minor: 200, FileMode: 0o666},
		filepath.Join(pidDev, "vfio", "10"):               {Major: 244, Minor: 10, FileMode: 0o660},
		filepath.Join(hostDev, "dri", "renderD129"):       {Major: 226, Minor: 129, FileMode: 0o666},
		filepath.Join(hostDev, "infiniband", "uverbs2"):   {Major: 231, Minor: 192, FileMode: 0o666},
		filepath.Join(hostDev, "net", "tun"):              {Major: 10, Minor: 200, FileMode: 0o666},
	}
	statFn := func(p string) (devNodeMeta, bool) {
		m, ok := metaMap[p]
		return m, ok
	}

	got := discoverPodExtraDevices(pidDev, hostDev, []string{"/dev/net/tun", "/dev/vfio/*", "/dev/mem", "/dev/../etc/*"}, statFn)
	gotPaths := make([]string, 0, len(got))
	hostByPath := make(map[string]string, len(got))
	for _, d := range got {
		gotPaths = append(gotPaths, d.Path)
		hostByPath[d.Path] = d.HostPath
	}

	wantPaths := []string{
		"/dev/davinci0",
		"/dev/davinci_manager",
		"/dev/devmm_svm",
		"/dev/dri/renderD128",
		"/dev/hisi_hdc",
		"/dev/infiniband/rdma_cm",
		"/dev/infiniband/uverbs0",
		"/dev/kfd",
		"/dev/net/tun",
		"/dev/vfio/10",
	}
	if !slices.Equal(gotPaths, wantPaths) {
		t.Fatalf("discoverPodExtraDevices() paths = %v, want %v", gotPaths, wantPaths)
	}
	if hostByPath["/dev/dri/renderD128"] != "/dev/dri/renderD129" {
		t.Fatalf("renderD128 hostPath = %q, want /dev/dri/renderD129", hostByPath["/dev/dri/renderD128"])
	}
	if hostByPath["/dev/infiniband/uverbs0"] != "/dev/infiniband/uverbs2" {
		t.Fatalf("uverbs0 hostPath = %q, want /dev/infiniband/uverbs2", hostByPath["/dev/infiniband/uverbs2"])
	}
	if hostByPath["/dev/kfd"] != "/dev/kfd" {
		t.Fatalf("kfd fallback hostPath = %q, want /dev/kfd", hostByPath["/dev/kfd"])
	}
}
