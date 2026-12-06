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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
)

func TestParseContainerConfigAndByteQuantity(t *testing.T) {
	t.Parallel()

	if cfg, err := ParseContainerConfig(nil, "devbox"); err != nil || cfg != nil {
		t.Fatalf("empty annotations = (%v, %v), want (nil, nil)", cfg, err)
	}

	cfg, err := ParseContainerConfig(map[string]string{
		"docker.nri.scclabs.dev/mount.devbox":         "/run/devbox-docker",
		"docker.nri.scclabs.dev/storage-limit.devbox": "60Gi",
	}, "devbox")
	if err != nil || cfg == nil {
		t.Fatalf("ParseContainerConfig() = (%v, %v), want valid config", cfg, err)
	}
	if cfg.MountPath != "/run/devbox-docker" || cfg.StorageLimitBytes != 60*(1<<30) {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	for _, badMount := range []string{"relative/path", "/usr", "/etc", "/run/devbox-docker/", "/run/../etc"} {
		_, err := ParseContainerConfig(map[string]string{
			"docker.nri.scclabs.dev/mount.devbox": badMount,
		}, "devbox")
		if err == nil {
			t.Fatalf("expected mount path %q to be rejected", badMount)
		}
	}

	for _, badLimit := range []string{"0", "-5Gi", "invalid"} {
		_, err := ParseContainerConfig(map[string]string{
			"docker.nri.scclabs.dev/mount.devbox":         "/run/devbox-docker",
			"docker.nri.scclabs.dev/storage-limit.devbox": badLimit,
		}, "devbox")
		if err == nil {
			t.Fatalf("expected storage-limit %q to be rejected", badLimit)
		}
	}
}

func TestSelectGPUDevicesMapsHostMinorCorrectly(t *testing.T) {
	t.Parallel()

	podGPUs := []GPUDevice{
		{HostPath: "/dev/nvidia3", Path: "/dev/nvidia0", Major: 195, Minor: 3, IsPrimaryCard: true},
		{HostPath: "/dev/nvidiactl", Path: "/dev/nvidiactl", Major: 195, Minor: 255},
		{HostPath: "/dev/nvidia-uvm", Path: "/dev/nvidia-uvm", Major: 508, Minor: 0},
	}

	selected, err := SelectGPUDevices(podGPUs, -1, nil)
	if err != nil {
		t.Fatalf("SelectGPUDevices(--gpus all) error = %v", err)
	}
	if len(selected) != 3 || selected[0].HostPath != "/dev/nvidia3" || selected[0].Path != "/dev/nvidia0" {
		t.Fatalf("unexpected GPU selection: %+v", selected)
	}

	if _, err := SelectGPUDevices(podGPUs, 2, nil); err == nil {
		t.Fatal("expected requesting 2 GPUs on 1-GPU Pod to fail")
	}
	if _, err := SelectGPUDevices(nil, -1, nil); err == nil {
		t.Fatal("expected requesting GPUs on 0-GPU Pod to fail")
	}
}

func TestPodProxySecurityRewritesQuotaAndBindRefcounts(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dbk-prx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "d.sock")
	guestSock := filepath.Join(shortDir, "g.sock")

	var (
		mu             sync.Mutex
		lastCreateBody map[string]any
		liveContainers = map[string]bool{}
	)

	daemonLn, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = daemonLn.Close() })

	daemonMux := http.NewServeMux()
	daemonMux.HandleFunc("/_ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})
	daemonMux.HandleFunc("/v1.47/containers/create", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		mu.Lock()
		lastCreateBody = m
		liveContainers["cid-123"] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"cid-123","Warnings":[]}`))
	})
	daemonMux.HandleFunc("/v1.47/containers/cid-123", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			mu.Lock()
			delete(liveContainers, "cid-123")
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		}
	})
	daemonMux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		var out []map[string]string
		for cid := range liveContainers {
			out = append(out, map[string]string{"Id": cid})
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(out)
	})
	daemonSrv := &http.Server{Handler: daemonMux}
	go func() { _ = daemonSrv.Serve(daemonLn) }()
	t.Cleanup(func() { _ = daemonSrv.Close() })

	pol := Policy{
		PodKey:            "pod-uid-1",
		DevboxPID:         4242,
		MountPath:         "/run/devbox-docker",
		StorageLimitBytes: 100 << 20, // 100 MiB
		PrivateDir:        filepath.Join(shortDir, "priv"),
		BindsDir:          filepath.Join(shortDir, "priv", "binds"),
		DataDir:           filepath.Join(shortDir, "data"),
		GPUDevices: []GPUDevice{
			{HostPath: "/dev/nvidia2", Path: "/dev/nvidia0", Major: 195, Minor: 2, IsPrimaryCard: true},
			{HostPath: "/dev/nvidiactl", Path: "/dev/nvidiactl", Major: 195, Minor: 255},
		},
		DriverMounts: []DriverMount{
			{HostPath: "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07", ContainerPath: "/usr/lib/x86_64-linux-gnu/libcuda.so.550.90.07"},
		},
	}

	var unmounted []string
	var currentUsage int64 = 10 << 20

	proxy := NewPodProxy(pol, guestSock, daemonSock)
	proxy.StageBindFn = func(_ int, mountPath, bindsDir, rawSrc string) (string, string, bool, error) {
		cleaned, vErr := ValidateBindSourcePath(mountPath, rawSrc)
		if vErr != nil {
			return "", "", false, vErr
		}
		key := strings.Trim(strings.ReplaceAll(cleaned, "/", "_"), "_")
		if key == "" {
			key = "root"
		}
		return key, filepath.Join(bindsDir, key), true, nil
	}
	proxy.UnmountBindFn = func(sp string) error {
		mu.Lock()
		unmounted = append(unmounted, sp)
		mu.Unlock()
		return nil
	}
	proxy.MeasureFn = func(Policy) int64 {
		mu.Lock()
		defer mu.Unlock()
		return currentUsage
	}

	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.CloseListener)
	go proxy.WaitUntilDaemonReady()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", guestSock)
			},
		},
		Timeout: 5 * time.Second,
	}

	// 1. Blocked endpoints return 403 Forbidden.
	for _, ep := range []string{"/v1.47/swarm/init", "/v1.47/plugins/install", "/nodes", "/v1.47/services"} {
		resp, err := client.Post("http://docker"+ep, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatalf("POST %s error = %v", ep, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("POST %s status = %d, want 403", ep, resp.StatusCode)
		}
	}

	// 2. Forbidden bind mount (/proc or /run/devbox-docker) returns 400.
	badCreate := `{"Image":"alpine","HostConfig":{"Binds":["/proc:/hostproc"]}}`
	resp, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(badCreate))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected /proc bind to return 400, got %d", resp.StatusCode)
	}

	// 3. Valid create with --privileged, CapAdd=[SYS_ADMIN, CHOWN], -v /workspace:/w, named volume, and --gpus all.
	createPayload := map[string]any{
		"Image": "nvidia/cuda:12.4.1-base-ubuntu22.04",
		"HostConfig": map[string]any{
			"Privileged":   true,
			"SecurityOpt":  []string{"seccomp=unconfined"},
			"CapAdd":       []string{"SYS_ADMIN", "NET_ADMIN", "CHOWN"},
			"CgroupParent": "/escape",
			"Binds":        []string{"/workspace:/w:rw,rshared", "myvol:/named"},
			"DeviceRequests": []map[string]any{
				{
					"Count":        -1,
					"Capabilities": [][]string{{"gpu"}},
				},
			},
		},
	}
	rawCreate, _ := json.Marshal(createPayload)
	resp, err = client.Post("http://docker/v1.47/containers/create", "application/json", bytes.NewReader(rawCreate))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /containers/create status = %d, want 201", resp.StatusCode)
	}

	mu.Lock()
	gotHC, _ := lastCreateBody["HostConfig"].(map[string]any)
	mu.Unlock()

	if gotHC["Privileged"] != false {
		t.Fatalf("Privileged = %v, want false", gotHC["Privileged"])
	}
	if _, has := gotHC["SecurityOpt"]; has {
		t.Fatalf("SecurityOpt was not stripped: %v", gotHC["SecurityOpt"])
	}
	if _, has := gotHC["DeviceRequests"]; has {
		t.Fatalf("DeviceRequests should be consumed and removed: %v", gotHC["DeviceRequests"])
	}
	if gotHC["Runtime"] != "docker-nri-runc" {
		t.Fatalf("Runtime = %v, want docker-nri-runc", gotHC["Runtime"])
	}
	caps, _ := gotHC["CapAdd"].([]any)
	if len(caps) != 1 || caps[0] != "CHOWN" {
		t.Fatalf("CapAdd = %v, want [CHOWN]", caps)
	}
	devs, _ := gotHC["Devices"].([]any)
	if len(devs) != 2 {
		t.Fatalf("Devices = %v, want 2 GPU devices", devs)
	}
	firstDev, _ := devs[0].(map[string]any)
	if firstDev["PathOnHost"] != "/dev/nvidia2" || firstDev["PathInContainer"] != "/dev/nvidia0" {
		t.Fatalf("GPU host->container mapping = %+v, want /dev/nvidia2 -> /dev/nvidia0", firstDev)
	}
	binds, _ := gotHC["Binds"].([]any)
	if len(binds) != 2 {
		t.Fatalf("Binds = %v, want staged /workspace + named myvol (driver mounts injected by devbox-runc)", binds)
	}
	if !strings.HasSuffix(binds[0].(string), "/binds/workspace:/w:rw") {
		t.Fatalf("staged bind[0] = %q, expected rshared stripped and staged path", binds[0])
	}
	if binds[1].(string) != "myvol:/named" {
		t.Fatalf("named volume bind[1] = %q, want myvol:/named", binds[1])
	}

	// 4. Delete container and verify staged bind mount is garbage-collected.
	delReq, _ := http.NewRequest(http.MethodDelete, "http://docker/v1.47/containers/cid-123", nil)
	delResp, err := client.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(unmounted)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	if len(unmounted) != 1 || !strings.HasSuffix(unmounted[0], "/binds/workspace") {
		t.Fatalf("unmounted staged binds = %v, want [.../binds/workspace]", unmounted)
	}
	// 5. Exceed storage quota and verify 507 Insufficient Storage.
	currentUsage = 150 << 20
	mu.Unlock()
	proxy.invalidateUsageCache()

	quotaResp, err := client.Post("http://docker/v1.47/images/create?fromImage=alpine", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = quotaResp.Body.Close()
	if quotaResp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("over-quota POST /images/create = %d, want 507", quotaResp.StatusCode)
	}
}

func TestNRIPluginCreateContainerInjectsMountAndEnv(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dbk-nri-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	p := &Plugin{
		HostOptDir:     filepath.Join(shortDir, "opt"),
		RuntimeRoot:    filepath.Join(shortDir, "run"),
		DataRoot:       filepath.Join(shortDir, "data"),
		PrepareGuestFn: func(_, _ string) error { return nil },
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sandbox-abcdef123456",
		Uid:       "11111111-2222-3333-4444-555555555555",
		Namespace: "modelbest",
		Name:      "gpu-devbox",
		Annotations: map[string]string{
			"docker.nri.scclabs.dev/mount.devbox":         "/run/devbox-docker",
			"docker.nri.scclabs.dev/storage-limit.devbox": "40Gi",
		},
	}
	ctr := &api.Container{
		Id:   "ctr-1",
		Name: "devbox",
		Env:  []string{"PATH=/usr/local/nvidia/bin:/usr/bin:/bin", "HOME=/root"},
	}

	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil {
		t.Fatalf("CreateContainer() error = %v", err)
	}
	if adj == nil || len(adj.Mounts) != 3 {
		t.Fatalf("unexpected ContainerAdjustment mounts: %+v", adj)
	}
	if adj.Mounts[0].Destination != "/run/devbox-docker" || !slices.Contains(adj.Mounts[0].Options, "noexec") {
		t.Fatalf("mount[0] = %+v, want /run/devbox-docker with noexec", adj.Mounts[0])
	}
	if adj.Mounts[1].Destination != "/run/devbox-docker/bin" || !slices.Contains(adj.Mounts[1].Options, "ro") {
		t.Fatalf("mount[1] = %+v, want /run/devbox-docker/bin with ro", adj.Mounts[1])
	}
	if adj.Mounts[2].Destination != "/run/devbox-docker/cli-plugins" || !slices.Contains(adj.Mounts[2].Options, "ro") {
		t.Fatalf("mount[2] = %+v, want /run/devbox-docker/cli-plugins with ro", adj.Mounts[2])
	}

	var gotPath, gotDockerHost string
	for _, kv := range adj.Env {
		switch kv.Key {
		case "PATH":
			gotPath = kv.Value
		case "DOCKER_HOST":
			gotDockerHost = kv.Value
		}
	}
	if gotPath != "/run/devbox-docker/bin:/usr/local/nvidia/bin:/usr/bin:/bin" {
		t.Fatalf("adjusted PATH = %q", gotPath)
	}
	if gotDockerHost != "unix:///run/devbox-docker/docker.sock" {
		t.Fatalf("adjusted DOCKER_HOST = %q", gotDockerHost)
	}

	sockStat, err := os.Stat(filepath.Join(adj.Mounts[0].Source, "docker.sock"))
	if err != nil || sockStat.Mode()&os.ModeSocket == 0 {
		t.Fatalf("guest docker.sock was not pre-bound before container creation: (%v, %v)", sockStat, err)
	}
	if sockStat.Mode().Perm() != 0o660 {
		t.Fatalf("guest docker.sock perm = %#o, want 0660", sockStat.Mode().Perm())
	}
}

func TestPersistentDataMountStripsVolumeAndPreservesDataAcrossStop(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-pvc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	var boundSrc, boundDst string
	p := &Plugin{
		HostOptDir:     filepath.Join(shortDir, "opt"),
		RuntimeRoot:    filepath.Join(shortDir, "run"),
		DataRoot:       filepath.Join(shortDir, "data"),
		PrepareGuestFn: func(_, _ string) error { return nil },
		BindDataDiskFn: func(src, dst string) error {
			boundSrc, boundDst = src, dst
			return os.MkdirAll(dst, 0o700)
		},
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod1 := &api.PodSandbox{
		Id:        "sbx-1",
		Uid:       "aaaa1111-2222-3333-4444-555555555555",
		Namespace: "modelbest",
		Name:      "persist-box",
		Annotations: map[string]string{
			"docker.nri.scclabs.dev/mount.devbox":      "/run/devbox-docker",
			"docker.nri.scclabs.dev/data-mount.devbox": "/mnt/.devbox-docker",
		},
	}
	kubeletPVCMount := filepath.Join(shortDir, "kubelet-pvc")
	if err := os.MkdirAll(kubeletPVCMount, 0o755); err != nil {
		t.Fatal(err)
	}
	ctr1 := &api.Container{
		Id:   "ctr-p1",
		Name: "devbox",
		Mounts: []*api.Mount{
			{Destination: "/mnt/.devbox-docker", Source: kubeletPVCMount, Type: "bind"},
		},
	}

	adj, _, err := p.CreateContainer(context.Background(), pod1, ctr1)
	if err != nil {
		t.Fatalf("CreateContainer(persistent) error = %v", err)
	}
	wantKey, err := DeterministicPodKey("modelbest", "persist-box")
	if err != nil {
		t.Fatal(err)
	}
	if boundSrc != kubeletPVCMount || boundDst != filepath.Join(shortDir, "data", wantKey) {
		t.Fatalf("BindDataDisk = (%q -> %q), want (%q -> %q)", boundSrc, boundDst, kubeletPVCMount, filepath.Join(shortDir, "data", wantKey))
	}
	// Verify /mnt/.devbox-docker was stripped from container mount table!
	removedDataMount := false
	for _, m := range adj.Mounts {
		if dst, marked := m.IsMarkedForRemoval(); marked && dst == "/mnt/.devbox-docker" {
			removedDataMount = true
			continue
		}
		if m.Destination == "/mnt/.devbox-docker" {
			t.Fatalf("raw /mnt/.devbox-docker must not be added: %+v", m)
		}
	}
	if !removedDataMount {
		t.Fatalf("expected /mnt/.devbox-docker marked for removal in %+v", adj.Mounts)
	}

	// Simulate an image layer file stored inside DataDir on the persistent PVC,
	// plus a persisted bind manifest entry.
	markerFile := filepath.Join(boundDst, "overlay2-keep.txt")
	if err := os.WriteFile(markerFile, []byte("keep-across-stop"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]string{CanonicalBindKey("/workspace/html"): "/workspace/html"}
	mBytes, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(boundDst, PersistedBindsFilename), mBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Stop the Pod and verify DataDir contents are NOT deleted!
	if _, err := p.StopContainer(context.Background(), pod1, ctr1); err != nil {
		t.Fatalf("StopContainer() error = %v", err)
	}
	if err := p.StopPodSandbox(context.Background(), pod1); err != nil {
		t.Fatalf("StopPodSandbox() error = %v", err)
	}
	if got, err := os.ReadFile(markerFile); err != nil || string(got) != "keep-across-stop" {
		t.Fatalf("persistent DataDir file lost on StopPodSandbox: (%q, %v)", string(got), err)
	}

	// Verify RestagePersistedBinds restores /workspace/html on a new Pod UID with identical deterministic key!
	var restaged []string
	proxy2 := NewPodProxy(Policy{
		PodKey:         wantKey,
		DevboxPID:      9999,
		MountPath:      "/run/devbox-docker",
		PersistentData: true,
		BindsDir:       filepath.Join(shortDir, "run", wantKey, "private", "binds"),
		DataDir:        boundDst,
	}, filepath.Join(shortDir, "g2.sock"), filepath.Join(shortDir, "d2.sock"))
	proxy2.StageBindFn = func(_ int, _, bindsDir, rawSrc string) (string, string, bool, error) {
		restaged = append(restaged, rawSrc)
		k := CanonicalBindKey(rawSrc)
		return k, filepath.Join(bindsDir, k), true, nil
	}
	proxy2.RestagePersistedBinds(proxy2.PolicySnapshot())
	if len(restaged) != 1 || restaged[0] != "/workspace/html" {
		t.Fatalf("RestagePersistedBinds() = %v, want [/workspace/html]", restaged)
	}
}

func TestSecurityC1VolumeDriverBypassBlocked(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-c1-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "daemon.sock")
	guestSock := filepath.Join(shortDir, "guest.sock")

	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_ping" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Name":"v1","Driver":"local"}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	proxy := NewPodProxy(Policy{PodKey: "pod-c1", DevboxPID: 1234}, guestSock, daemonSock)
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.CloseListener)
	proxy.WaitUntilDaemonReady()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", guestSock)
			},
		},
	}

	// 1. Exploit C-1: docker volume create --opt type=none --opt device=/ --opt o=bind rootvol -> MUST 400!
	exploitBody := `{"Name":"rootvol","Driver":"local","DriverOpts":{"type":"none","device":"/","o":"bind"}}`
	resp, err := client.Post("http://docker/v1.47/volumes/create", "application/json", strings.NewReader(exploitBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /volumes/create with o=bind,device=/ status = %d, want 400", resp.StatusCode)
	}

	// 2. Custom volume plugin -> MUST 400!
	resp2, err := client.Post("http://docker/v1.47/volumes/create", "application/json", strings.NewReader(`{"Name":"v","Driver":"nfs"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /volumes/create with Driver=nfs status = %d, want 400", resp2.StatusCode)
	}

	// 3. Inline VolumeOptions.DriverConfig.Options in POST /containers/create -> MUST 400!
	ctrCreate := `{"Image":"ubuntu:24.04","HostConfig":{"Mounts":[{"Type":"volume","Source":"v2","Target":"/host","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","device":"/","o":"bind"}}}}]}}`
	resp3, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(ctrCreate))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST /containers/create with VolumeOptions.DriverConfig status = %d, want 400", resp3.StatusCode)
	}

	// 4. Plain named volume without DriverOpts -> MUST 201!
	resp4, err := client.Post("http://docker/v1.47/volumes/create", "application/json", strings.NewReader(`{"Name":"cleanvol","Driver":"local"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusCreated {
		t.Fatalf("POST /volumes/create clean volume status = %d, want 201", resp4.StatusCode)
	}
}

func TestReadEffectivePodLimitsAndCapBnd(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Burstable Pod: pod slice has "max", container scope has 32Gi / 8 cores / 629145 pids.
	podDir := filepath.Join(dir, "cg", "kubepods.slice", "pod1.slice")
	ctrDir := filepath.Join(podDir, "devbox.scope")
	if err := os.MkdirAll(ctrDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(podDir, "memory.max"), []byte("max\n"), 0o644)
	_ = os.WriteFile(filepath.Join(podDir, "cpu.max"), []byte("max 100000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte("34359738368\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "cpu.max"), []byte("800000 100000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "pids.max"), []byte("629145\n"), 0o644)

	memB, cpuQ, cpuPer, pidsM := ReadEffectivePodLimits(filepath.Join(dir, "cg"), "/kubepods.slice/pod1.slice", "/kubepods.slice/pod1.slice/devbox.scope")
	if memB != 34359738368 || cpuQ != 800000 || cpuPer != 100000 || pidsM != 629145 {
		t.Fatalf("ReadEffectivePodLimits() = (%d, %d, %d, %d)", memB, cpuQ, cpuPer, pidsM)
	}

	procDir := filepath.Join(dir, "proc", "42")
	_ = os.MkdirAll(procDir, 0o755)
	_ = os.WriteFile(filepath.Join(procDir, "status"), []byte("Name:\tdevbox-init\nCapBnd:\t00000000000404fb\n"), 0o644)
	mask, ok := ReadProcessCapBnd(filepath.Join(dir, "proc"), 42)
	if !ok || mask != 0x404fb {
		t.Fatalf("ReadProcessCapBnd() = (%#x, %v), want (0x404fb, true)", mask, ok)
	}
}
