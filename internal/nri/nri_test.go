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
	if cfg.MountPath != "/run/devbox-docker" || cfg.StorageLimitBytes != 60*(1<<30) || cfg.IsolatePID {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	isoCfg, err := ParseContainerConfig(map[string]string{
		"docker.nri.scclabs.dev/mount.devbox":    "/run/devbox-docker",
		"docker.nri.scclabs.dev/pid-mode.devbox": "isolated",
	}, "devbox")
	if err != nil || isoCfg == nil || !isoCfg.IsolatePID {
		t.Fatalf("ParseContainerConfig(pid-mode=isolated) = (%+v, %v), want IsolatePID=true", isoCfg, err)
	}

	if _, err := ParseContainerConfig(map[string]string{
		"docker.nri.scclabs.dev/mount.devbox":    "/run/devbox-docker",
		"docker.nri.scclabs.dev/pid-mode.devbox": "invalid-mode",
	}, "devbox"); err == nil {
		t.Fatal("expected invalid pid-mode to be rejected")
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
		WorkloadPID:       4242,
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
	proxy.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		bindsDir, rawSrc := req.BindsDir, req.RawSrc
		cleaned, vErr := ValidateBindSourcePath(rawSrc, req.Forbidden)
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
	if pm, has := gotHC["PidMode"]; has && pm != "" {
		t.Fatalf("default PidMode = %v, want omitted (nested child PIDNS handled by docker-nri-runc)", pm)
	}
	mu.Lock()
	gotEnv, _ := lastCreateBody["Env"].([]any)
	mu.Unlock()
	for _, e := range gotEnv {
		if s, _ := e.(string); s == "TINI_SUBREAPER=true" {
			t.Fatalf("unexpected TINI_SUBREAPER=true in default nested PIDNS mode Env: %v", gotEnv)
		}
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
		t.Fatalf("Binds = %v, want staged /workspace + named myvol (driver mounts injected by docker-nri-runc)", binds)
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
	// Quota checks never block on measurement: a refresh populates the cache.
	proxy.RefreshQuotaSync()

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
	// Verify /mnt/.devbox-docker was stripped and /run/devbox-docker/storage was added ro!
	removedDataMount := false
	addedStorageStatfs := false
	for _, m := range adj.Mounts {
		if dst, marked := m.IsMarkedForRemoval(); marked && dst == "/mnt/.devbox-docker" {
			removedDataMount = true
			continue
		}
		if m.Destination == "/mnt/.devbox-docker" {
			t.Fatalf("raw /mnt/.devbox-docker must not be added: %+v", m)
		}
		if m.Destination == "/run/devbox-docker/storage" && m.Source == filepath.Join(boundDst, ".statfs") {
			addedStorageStatfs = true
		}
	}
	if !removedDataMount {
		t.Fatalf("expected /mnt/.devbox-docker marked for removal in %+v", adj.Mounts)
	}
	if !addedStorageStatfs {
		t.Fatalf("expected /run/devbox-docker/storage -> .statfs mount in %+v", adj.Mounts)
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
		WorkloadPID:    9999,
		MountPath:      "/run/devbox-docker",
		PersistentData: true,
		BindsDir:       filepath.Join(shortDir, "run", wantKey, "private", "binds"),
		DataDir:        boundDst,
	}, filepath.Join(shortDir, "g2.sock"), filepath.Join(shortDir, "d2.sock"))
	proxy2.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		bindsDir, rawSrc := req.BindsDir, req.RawSrc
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

	proxy := NewPodProxy(Policy{PodKey: "pod-c1", WorkloadPID: 1234}, guestSock, daemonSock)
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

func TestSecurityRound2ProxyHardening(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-r2-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "daemon.sock")
	guestSock := filepath.Join(shortDir, "guest.sock")

	var mu sync.Mutex
	var lastUpdate map[string]any
	var lastCreate map[string]any

	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/_ping":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/info"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Name":"gn-host","NCPU":128,"MemTotal":1081818771456,"DockerRootDir":"/var/lib/docker-nri/p-abc","Warnings":["cgroup /kubepods warning"]}`))
		case strings.HasSuffix(r.URL.Path, "/update"):
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			_ = json.Unmarshal(raw, &lastUpdate)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Warnings":null}`))
		case strings.HasSuffix(r.URL.Path, "/containers/create"):
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			_ = json.Unmarshal(raw, &lastCreate)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"cid-1"}`))
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	pol := Policy{
		PodKey:           "p-r2",
		PodName:          "docker-dev",
		WorkloadPID:      999999,
		MemoryLimitBytes: 32 << 30, // 32 GiB
		CPUQuota:         800000,   // 8 cores
		CPUPeriod:        100000,
		PidsLimit:        629145,
	}
	proxy := NewPodProxy(pol, guestSock, daemonSock)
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

	// N-5: GET /info virtualizes NCPU, MemTotal, Name, DockerRootDir, and strips host warnings.
	infoResp, err := client.Get("http://docker/v1.47/info")
	if err != nil {
		t.Fatal(err)
	}
	infoBytes, _ := io.ReadAll(infoResp.Body)
	_ = infoResp.Body.Close()
	var infoObj map[string]any
	_ = json.Unmarshal(infoBytes, &infoObj)
	if int(infoObj["NCPU"].(float64)) != 8 || int64(infoObj["MemTotal"].(float64)) != (32<<30) || infoObj["DockerRootDir"] != "/var/lib/docker" || infoObj["Name"] != "docker-dev" {
		t.Fatalf("virtualized /info = %+v", infoObj)
	}

	// N-1: POST /containers/{id}/update clamps Memory, CpuQuota, and PidsLimit to 32Gi / 8 cores / 8192!
	updResp, err := client.Post("http://docker/v1.47/containers/abc123/update", "application/json",
		strings.NewReader(`{"Memory":68719476736,"MemorySwap":68719476736,"CpuQuota":10000000,"PidsLimit":500000}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = updResp.Body.Close()
	if updResp.StatusCode != http.StatusOK {
		t.Fatalf("update status = %d, want 200", updResp.StatusCode)
	}
	mu.Lock()
	gotMem := int64(lastUpdate["Memory"].(float64))
	gotQuota := int64(lastUpdate["CpuQuota"].(float64))
	gotPids := int64(lastUpdate["PidsLimit"].(float64))
	mu.Unlock()
	if gotMem != (32<<30) || gotQuota != 800000 || gotPids != 8192 {
		t.Fatalf("clamped update = (mem=%d, quota=%d, pids=%d), want (32Gi, 800000, 8192)", gotMem, gotQuota, gotPids)
	}

	// N-2: syslog log-driver dialing host unix socket -> MUST 400!
	logResp, err := client.Post("http://docker/v1.47/containers/create", "application/json",
		strings.NewReader(`{"Image":"ubuntu","HostConfig":{"LogConfig":{"Type":"syslog","Config":{"syslog-address":"unix:///var/run/nri/nri.sock"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = logResp.Body.Close()
	if logResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("syslog unix socket create status = %d, want 400", logResp.StatusCode)
	}

	// N-4a: DeviceCgroupRules -> MUST 400!
	dcrResp, err := client.Post("http://docker/v1.47/containers/create", "application/json",
		strings.NewReader(`{"Image":"ubuntu","HostConfig":{"DeviceCgroupRules":["c 195:* rwm"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = dcrResp.Body.Close()
	if dcrResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("DeviceCgroupRules create status = %d, want 400", dcrResp.StatusCode)
	}

	// N-3 + N-4b + N-4c: OomScoreAdj=-1000 -> clamped to 0; ShmSize=64g -> clamped to 32Gi; Ulimits nofile=1048576 -> clamped to 65535!
	okResp, err := client.Post("http://docker/v1.47/containers/create", "application/json",
		strings.NewReader(`{"Image":"ubuntu","HostConfig":{"OomScoreAdj":-1000,"ShmSize":68719476736,"Ulimits":[{"Name":"nofile","Soft":1048576,"Hard":1048576}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d, want 201", okResp.StatusCode)
	}
	mu.Lock()
	hc := lastCreate["HostConfig"].(map[string]any)
	gotOom := int(hc["OomScoreAdj"].(float64))
	gotShm := int64(hc["ShmSize"].(float64))
	ul := hc["Ulimits"].([]any)[0].(map[string]any)
	gotHard := int64(ul["Hard"].(float64))
	mu.Unlock()
	if gotOom != 0 || gotShm != (32<<30) || gotHard != 65535 {
		t.Fatalf("clamped create knobs = (oom=%d, shm=%d, nofile=%d), want (0, 32Gi, 65535)", gotOom, gotShm, gotHard)
	}
}

func TestPodProxyPIDPrivateEscapeAndSystemInfoQuota(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-info-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "d.sock")
	guestDir := filepath.Join(shortDir, "guest")
	if err := os.MkdirAll(guestDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guestSock := filepath.Join(guestDir, "docker.sock")

	var (
		mu             sync.Mutex
		lastCreateBody map[string]any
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
	daemonMux.HandleFunc("/v1.47/info", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ID":"pod-docker","Driver":"overlayfs","DriverStatus":[["driver-type","io.containerd.snapshotter.v1"]]}`))
	})
	daemonMux.HandleFunc("/v1.47/containers/create", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		mu.Lock()
		lastCreateBody = m
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"cid-priv","Warnings":[]}`))
	})
	daemonSrv := &http.Server{Handler: daemonMux}
	go func() { _ = daemonSrv.Serve(daemonLn) }()
	t.Cleanup(func() { _ = daemonSrv.Close() })

	pol := Policy{
		PodKey:            "pod-q1",
		WorkloadPID:       2345,
		MountPath:         "/run/devbox-docker",
		StorageLimitBytes: 50 << 30, // 50 GiB
		GuestDir:          guestDir,
		PrivateDir:        filepath.Join(shortDir, "priv"),
		BindsDir:          filepath.Join(shortDir, "priv", "binds"),
		DataDir:           filepath.Join(shortDir, "data"),
	}
	proxy := NewPodProxy(pol, guestSock, daemonSock)
	proxy.MeasureFn = func(Policy) int64 { return 12 << 30 } // 12 GiB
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

	privResp, err := client.Post(
		"http://docker/v1.47/containers/create",
		"application/json",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"PidMode":"private"}}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = privResp.Body.Close()
	if privResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /containers/create (--pid=private) = %d, want 201", privResp.StatusCode)
	}
	mu.Lock()
	privHC, _ := lastCreateBody["HostConfig"].(map[string]any)
	mu.Unlock()
	if pm, exists := privHC["PidMode"]; exists && pm != "" {
		t.Fatalf("expected PidMode removed for --pid=private, got %v", pm)
	}

	// Explicit --pid=host passes through and injects TINI_SUBREAPER=true for Pod-level debugging.
	hostResp, err := client.Post(
		"http://docker/v1.47/containers/create",
		"application/json",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"PidMode":"host"}}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = hostResp.Body.Close()
	if hostResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /containers/create (--pid=host) = %d, want 201", hostResp.StatusCode)
	}
	mu.Lock()
	hostHC, _ := lastCreateBody["HostConfig"].(map[string]any)
	hostEnv, _ := lastCreateBody["Env"].([]any)
	mu.Unlock()
	if hostHC["PidMode"] != "host" {
		t.Fatalf("expected PidMode=host preserved, got %v", hostHC["PidMode"])
	}
	hasTini := false
	for _, e := range hostEnv {
		if s, _ := e.(string); s == "TINI_SUBREAPER=true" {
			hasTini = true
		}
	}
	if !hasTini {
		t.Fatalf("expected TINI_SUBREAPER=true for explicit --pid=host, got %v", hostEnv)
	}

	infoResp, err := client.Get("http://docker/v1.47/info")
	if err != nil {
		t.Fatal(err)
	}
	infoBytes, _ := io.ReadAll(infoResp.Body)
	_ = infoResp.Body.Close()
	if !strings.Contains(string(infoBytes), "Quota Limit") || !strings.Contains(string(infoBytes), "50.00 GiB") {
		t.Fatalf("GET /info missing enriched Quota Limit: %s", string(infoBytes))
	}

	rawQuota, err := os.ReadFile(filepath.Join(guestDir, QuotaFilename))
	if err != nil {
		t.Fatalf("missing guest quota.json: %v", err)
	}
	var qs QuotaStatus
	if err := json.Unmarshal(rawQuota, &qs); err != nil {
		t.Fatalf("invalid quota.json: %v", err)
	}
	if qs.Mode != "ephemeral" || qs.UsedBytes != 12<<30 || qs.LimitBytes != 50<<30 || qs.AvailableBytes != 38<<30 {
		t.Fatalf("unexpected quota.json: %+v", qs)
	}
}

func TestCgroupFastProcResolutionAndPodLimitConvergence(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	procRoot := filepath.Join(dir, "proc")
	cgRoot := filepath.Join(dir, "cgroup")

	podRel := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod99.slice"
	ctrRel := podRel + "/cri-containerd-devbox.scope"
	podDir := filepath.Join(cgRoot, strings.TrimPrefix(podRel, "/"))
	ctrDir := filepath.Join(cgRoot, strings.TrimPrefix(ctrRel, "/"))
	if err := os.MkdirAll(ctrDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(procRoot, "777"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procRoot, "777", "cgroup"), []byte("0::"+ctrRel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	gotPod, gotCtr, err := ResolvePodCgroupsWithProc(777, procRoot, cgRoot)
	if err != nil {
		t.Fatalf("ResolvePodCgroupsWithProc() error = %v", err)
	}
	if gotPod != podRel || gotCtr != ctrRel {
		t.Fatalf("got (%q, %q), want (%q, %q)", gotPod, gotCtr, podRel, ctrRel)
	}

	_ = os.WriteFile(filepath.Join(podDir, "memory.max"), []byte("max\n"), 0o644)
	_ = os.WriteFile(filepath.Join(podDir, "cpu.max"), []byte("max 100000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte("8589934592\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ctrDir, "cpu.max"), []byte("400000 100000\n"), 0o644)

	if _, err := PreparePodCgroups(cgRoot, gotPod, gotCtr); err != nil {
		t.Fatalf("PreparePodCgroups() error = %v", err)
	}
	podMem, _ := os.ReadFile(filepath.Join(podDir, "memory.max"))
	podCPU, _ := os.ReadFile(filepath.Join(podDir, "cpu.max"))
	if strings.TrimSpace(string(podMem)) != "8589934592" {
		t.Fatalf("expected Burstable memory.max converged onto podDir, got %q", string(podMem))
	}
	if strings.TrimSpace(string(podCPU)) != "400000 100000" {
		t.Fatalf("expected Burstable cpu.max converged onto podDir, got %q", string(podCPU))
	}
}

func TestMeasurePodStorageBytesDeduplicatesHardlinksAndSparseFiles(t *testing.T) {
	t.Parallel()

	dataDir := t.TempDir()
	realFile := filepath.Join(dataDir, "layer.bin")
	payload := bytes.Repeat([]byte("A"), 64*1024)
	if err := os.WriteFile(realFile, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	singleBytes, err := MeasurePodStorageBytes("", "pod-x", dataDir)
	if err != nil || singleBytes <= 0 {
		t.Fatalf("expected positive allocated bytes, got (%d, %v)", singleBytes, err)
	}

	if err := os.Link(realFile, filepath.Join(dataDir, "layer-hardlink.bin")); err != nil {
		t.Fatal(err)
	}
	afterHardlink, err := MeasurePodStorageBytes("", "pod-x", dataDir)
	if err != nil || afterHardlink != singleBytes {
		t.Fatalf("hardlink double-counted: got (%d, %v), want %d", afterHardlink, err, singleBytes)
	}

	sparseFile, err := os.Create(filepath.Join(dataDir, "sparse.img"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sparseFile.Truncate(200 << 20); err != nil {
		_ = sparseFile.Close()
		t.Fatal(err)
	}
	_ = sparseFile.Close()
	afterSparse, err := MeasurePodStorageBytes("", "pod-x", dataDir)
	if err != nil || afterSparse >= 50<<20 {
		t.Fatalf("sparse file apparent size counted instead of allocated blocks: got (%d, %v)", afterSparse, err)
	}
}

func TestNRIPluginLXCFSInjectionAndEarlyCgroupMount(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-lxcfs-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	procRoot := filepath.Join(shortDir, "proc")
	cgRoot := filepath.Join(shortDir, "cgroup")
	hostRoot := filepath.Join(shortDir, "hostroot")
	podCg := "/kubepods.slice/pod-lxcfs.slice"
	pauseCg := podCg + "/pause.scope"
	if err := os.MkdirAll(filepath.Join(cgRoot, strings.TrimPrefix(pauseCg, "/")), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(procRoot, "321"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(procRoot, "321", "cgroup"), []byte("0::"+pauseCg+"\n"), 0o644)

	lxcfsProc := filepath.Join(hostRoot, "var", "lib", "lxcfs", "proc")
	if err := os.MkdirAll(lxcfsProc, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"meminfo", "cpuinfo", "stat", "uptime"} {
		_ = os.WriteFile(filepath.Join(lxcfsProc, f), []byte("virtualized\n"), 0o444)
	}
	mountInfoFile := filepath.Join(shortDir, "mountinfo")
	_ = os.WriteFile(mountInfoFile, []byte("99 1 0:55 / /var/lib/lxcfs rw,nosuid,nodev,relatime shared:40 - fuse.lxcfs lxcfs rw\n"), 0o644)

	p := &Plugin{
		HostOptDir:     filepath.Join(shortDir, "opt"),
		RuntimeRoot:    filepath.Join(shortDir, "run"),
		DataRoot:       filepath.Join(shortDir, "data"),
		CgroupRoot:     cgRoot,
		ProcRoot:       procRoot,
		HostRoot:       hostRoot,
		HostMountInfo:  mountInfoFile,
		LXCFSRoot:      DefaultLXCFSRoot,
		PrepareGuestFn: func(_, _ string) error { return nil },
	}
	t.Cleanup(p.CloseListenersGracefully)

	pod := &api.PodSandbox{
		Id:        "sbx-lxcfs",
		Uid:       "bbbb1111-2222-3333-4444-555555555555",
		Namespace: "default",
		Name:      "devbox-lxcfs",
		Pid:       321,
		Annotations: map[string]string{
			"docker.nri.scclabs.dev/mount.devbox": "/run/devbox-docker",
		},
	}
	ctr := &api.Container{
		Id:   "ctr-l1",
		Name: "devbox",
		Mounts: []*api.Mount{
			{Destination: "/proc/uptime", Source: "/var/lib/lxcfs/proc/uptime", Type: "bind"},
		},
	}

	adj, _, err := p.CreateContainer(context.Background(), pod, ctr)
	if err != nil {
		t.Fatalf("CreateContainer() error = %v", err)
	}

	gotDsts := map[string]string{}
	for _, m := range adj.Mounts {
		gotDsts[m.Destination] = m.Source
	}
	wantCgHost := filepath.Join(cgRoot, strings.TrimPrefix(podCg, "/"))
	if gotDsts["/run/devbox-docker/cgroup"] != wantCgHost {
		t.Fatalf("missing /run/devbox-docker/cgroup -> %q in %+v", wantCgHost, gotDsts)
	}
	for _, wantProc := range []string{"/proc/meminfo", "/proc/cpuinfo", "/proc/stat"} {
		if gotDsts[wantProc] != "/var/lib/lxcfs"+wantProc {
			t.Fatalf("missing LXCFS mount for %s in %+v", wantProc, gotDsts)
		}
	}
	if _, dup := gotDsts["/proc/uptime"]; dup {
		t.Fatal("should not duplicate already-mounted /proc/uptime")
	}
}

func TestSecurityAdversarialCaseBypassDuplicateKeysAndSysctls(t *testing.T) {
	shortDir, err := os.MkdirTemp("/tmp", "dnri-adv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })

	daemonSock := filepath.Join(shortDir, "daemon.sock")
	guestSock := filepath.Join(shortDir, "guest.sock")

	var mu sync.Mutex
	var lastCreate map[string]any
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
		raw, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		mu.Lock()
		lastCreate = m
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"cid-adv"}`))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	pol := Policy{
		PodKey:           "pod-adv",
		WorkloadPID:      999999,
		MountPath:        "/run/devbox-docker",
		DataMountPath:    "/mnt/.devbox-docker",
		MemoryLimitBytes: 1 << 30,
		PrivateDir:       filepath.Join(shortDir, "priv"),
		BindsDir:         filepath.Join(shortDir, "priv", "binds"),
	}
	proxy := NewPodProxy(pol, guestSock, daemonSock)
	proxy.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		bindsDir, rawSrc := req.BindsDir, req.RawSrc
		cleaned, vErr := ValidateBindSourcePath(rawSrc, req.Forbidden)
		if vErr != nil {
			return "", "", false, vErr
		}
		key := CanonicalBindKey(cleaned)
		return key, filepath.Join(bindsDir, key), true, nil
	}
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

	// 1. Case-variant & Unicode case-folding ('ſ' U+017F -> 's') bypass attempts -> MUST 400!
	casesMust400 := []struct {
		name string
		body string
	}{
		{"lowercase hostconfig binds", `{"Image":"alpine","hostconfig":{"binds":["/proc:/leak"],"privileged":true}}`},
		{"unicode HoſtConfig bypass", `{"Image":"alpine","HoſtConfig":{"Binds":["/proc:/leak"],"Privileged":true}}`},
		{"duplicate HostConfig keys", `{"Image":"alpine","HostConfig":{},"hostconfig":{"Privileged":true}}`},
		{"duplicate Binds keys", `{"Image":"alpine","HostConfig":{"Binds":[],"binds":["/proc:/leak"]}}`},
		{"kernel sysctl injection", `{"Image":"alpine","HostConfig":{"Sysctls":{"kernel.core_pattern":"|/evil"}}}`},
		{"sysctl on host networkMode", `{"Image":"alpine","HostConfig":{"NetworkMode":"host","Sysctls":{"net.ipv4.ip_forward":"1"}}}`},
		{"tmpfs over /proc/meminfo", `{"Image":"alpine","HostConfig":{"Tmpfs":{"/proc/meminfo":"rw"}}}`},
		{"tmpfs over MountPath", `{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"tmpfs","Target":"/run/devbox-docker/bin"}]}}`},
	}
	for _, tc := range casesMust400 {
		resp, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(tc.body))
		if err != nil {
			t.Fatalf("%s error = %v", tc.name, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s status = %d, want 400", tc.name, resp.StatusCode)
		}
	}

	// Verify >32 keys in normalizeMapKeys still catches case collisions in heapSeen.
	bigMap := map[string]any{}
	for i := range 35 {
		bigMap["k"+string(rune('A'+(i%26)))+string(rune('0'+(i/26)))] = i
	}
	bigMap["HostConfig"] = map[string]any{}
	bigMap["hostconfig"] = map[string]any{}
	if err := normalizeMapKeys(bigMap, canonicalTopLevelKeys); err == nil {
		t.Fatal("expected duplicate case-variant key in >32-key map to fail")
	}

	// 1b. Volume create Unicode/duplicate key hardening + re-marshaling.
	for _, badVol := range []string{
		`{"Name":"v","DriverOptſ":{"o":"bind","device":"/","type":"none"}}`,
		`{"Name":"v","DriverOpts":{"o":"bind"},"driveropts":{}}`,
	} {
		vResp, vErr := client.Post("http://docker/v1.47/volumes/create", "application/json", strings.NewReader(badVol))
		if vErr != nil {
			t.Fatal(vErr)
		}
		_ = vResp.Body.Close()
		if vResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("volume create %s status = %d, want 400", badVol, vResp.StatusCode)
		}
	}
	// Identical duplicate key where last value is empty {} must forward ONLY the re-marshaled empty {}.
	dupVolResp, err := client.Post("http://docker/v1.47/volumes/create", "application/json",
		strings.NewReader(`{"Name":"v","DriverOpts":{"type":"none","o":"bind","device":"/"},"DriverOpts":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = dupVolResp.Body.Close()
	if dupVolResp.StatusCode != http.StatusCreated {
		t.Fatalf("re-marshaled clean duplicate DriverOpts status = %d, want 201", dupVolResp.StatusCode)
	}
	mu.Lock()
	gotVolOpts, _ := lastCreate["DriverOpts"].(map[string]any)
	mu.Unlock()
	if len(gotVolOpts) != 0 {
		t.Fatalf("forwarded volume DriverOpts = %+v, want empty {} (re-marshaled)", gotVolOpts)
	}

	// 2. /secrets and /configs endpoints blocked with 403.
	for _, ep := range []string{"/v1.47/secrets", "/v1.47/configs/create"} {
		resp, err := client.Post("http://docker"+ep, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", ep, resp.StatusCode)
		}
	}

	// 3. Lowercase hostconfig with benign net.ipv4 sysctl + tmpfs suid/dev/oversize + MaskedPaths -> sanitized & 201.
	okBody := `{"Image":"alpine","hostconfig":{"privileged":true,"maskedpaths":[],"readonlypaths":[],"cgroup":"container:other","tmpfs":{"/scratch":"rw,suid,dev,size=10Gi"},"sysctls":{"net.ipv4.ip_unprivileged_port_start":"0"}}}`
	resp, err := client.Post("http://docker/v1.47/containers/create", "application/json", strings.NewReader(okBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("benign lowercase create status = %d, want 201", resp.StatusCode)
	}
	mu.Lock()
	hc, _ := lastCreate["HostConfig"].(map[string]any)
	mu.Unlock()
	if hc["Privileged"] != false {
		t.Fatalf("Privileged = %v, want false", hc["Privileged"])
	}
	for _, forbidden := range []string{"MaskedPaths", "ReadonlyPaths", "Cgroup", "hostconfig", "privileged"} {
		if _, exists := hc[forbidden]; exists {
			t.Fatalf("forbidden/unnormalized key %q remained in HostConfig: %+v", forbidden, hc)
		}
		if _, exists := lastCreate[forbidden]; exists {
			t.Fatalf("forbidden/unnormalized key %q remained at top-level: %+v", forbidden, lastCreate)
		}
	}
	tmpfsMap, _ := hc["Tmpfs"].(map[string]any)
	optsStr, _ := tmpfsMap["/scratch"].(string)
	if strings.Contains(optsStr, ",suid") || strings.HasPrefix(optsStr, "suid") ||
		strings.Contains(optsStr, ",dev") || !strings.Contains(optsStr, "nosuid") ||
		!strings.Contains(optsStr, "nodev") || !strings.Contains(optsStr, "size=1073741824") {
		t.Fatalf("sanitized Tmpfs opts = %q, want nosuid,nodev and clamped size=1073741824", optsStr)
	}
}

func TestSecurityAdversarialAnnotationPathsAndCrossSandboxIsolation(t *testing.T) {
	t.Parallel()

	// /run/docker-nri must remain allowed as container mount annotation path (Dockerfile cli-plugins search path).
	if cfg, err := ParseContainerConfig(map[string]string{
		AnnotationMountPrefix + "devbox": "/run/docker-nri",
	}, "devbox"); err != nil || cfg == nil || cfg.MountPath != "/run/docker-nri" {
		t.Fatalf("expected /run/docker-nri mount annotation to be allowed, got (%+v, %v)", cfg, err)
	}

	for _, badMount := range []string{
		"/proc/self",
		"/sys/fs/cgroup",
		"/dev/shm",
		"/var/lib/docker-nri/p1",
		"/opt/docker-nri/bin",
		"/run/devbox:evil",
		"/run/devbox,ro",
		"/run/devbox\nDOCKER_HOST=evil",
	} {
		if _, err := ParseContainerConfig(map[string]string{
			AnnotationMountPrefix + "devbox": badMount,
		}, "devbox"); err == nil {
			t.Fatalf("expected annotation mount %q to be rejected", badMount)
		}
	}

	// Verify gsp_*.bin mount without "nvidia" anywhere in the line is matched by prefilter.
	hostRoot := t.TempDir()
	ctrRoot := t.TempDir()
	gspRel := filepath.Join("lib", "firmware", "gsp_ga10x.bin")
	if err := os.MkdirAll(filepath.Join(hostRoot, "lib", "firmware"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ctrRoot, "lib", "firmware"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostRoot, gspRel), []byte("fw"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(hostRoot, gspRel), filepath.Join(ctrRoot, gspRel)); err != nil {
		t.Fatal(err)
	}
	mi := "101 1 0:50 / /lib/firmware/gsp_ga10x.bin ro,relatime - ext4 /dev/sda1 ro\n"
	gspMounts := parseNvidiaDriverMounts(strings.NewReader(mi), hostRoot, ctrRoot)
	if len(gspMounts) != 1 || gspMounts[0].ContainerPath != "/lib/firmware/gsp_ga10x.bin" {
		t.Fatalf("parseNvidiaDriverMounts(gsp_ga10x.bin) = %+v, want 1 match", gspMounts)
	}

	// Verify measureDirDiskBytes traverses deeply nested dirs (>32 levels) without holding O(depth) FDs.
	deepRoot := t.TempDir()
	cur := deepRoot
	for range 40 {
		cur = filepath.Join(cur, "d")
	}
	if err := os.MkdirAll(cur, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cur, "f.bin"), bytes.Repeat([]byte("x"), 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if gotBytes := measureDirDiskBytes(deepRoot); gotBytes <= 0 {
		t.Fatalf("measureDirDiskBytes(deepRoot) = %d, want > 0", gotBytes)
	}

	if _, err := SelectGPUDevices([]GPUDevice{{HostPath: "/dev/nvidia0", Path: "/dev/nvidia0", Major: 195, Minor: 0, IsPrimaryCard: true}}, -5, nil); err == nil {
		t.Fatal("expected SelectGPUDevices(count=-5) to fail")
	}

	// Cross-sandbox keyBySandbox isolation on persistent deterministic podKey.
	shortDir, err := os.MkdirTemp("/tmp", "dnri-xsbx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
	pvcSrc := filepath.Join(shortDir, "pvc")
	_ = os.MkdirAll(pvcSrc, 0o755)
	p := &Plugin{
		HostOptDir:     filepath.Join(shortDir, "opt"),
		RuntimeRoot:    filepath.Join(shortDir, "run"),
		DataRoot:       filepath.Join(shortDir, "data"),
		LXCFSRoot:      "-",
		PrepareGuestFn: func(_, _ string) error { return nil },
		BindDataDiskFn: func(_, dst string) error { return os.MkdirAll(dst, 0o700) },
	}
	t.Cleanup(p.CloseListenersGracefully)

	anns := map[string]string{
		AnnotationMountPrefix + "devbox":     "/run/devbox-docker",
		AnnotationDataMountPrefix + "devbox": "/mnt/.devbox-docker",
	}
	podOld := &api.PodSandbox{Id: "sbx-old", Uid: "u1", Namespace: "ns1", Name: "p1", Annotations: anns}
	ctr := &api.Container{Id: "c1", Name: "devbox", Mounts: []*api.Mount{{Destination: "/mnt/.devbox-docker", Source: pvcSrc}}}
	if _, _, err := p.CreateContainer(context.Background(), podOld, ctr); err != nil {
		t.Fatal(err)
	}
	podNew := &api.PodSandbox{Id: "sbx-new", Uid: "u2", Namespace: "ns1", Name: "p1", Annotations: anns}
	if _, _, err := p.CreateContainer(context.Background(), podNew, ctr); err != nil {
		t.Fatal(err)
	}
	// Late RemovePodSandbox for sbx-old MUST NOT tear down sbx-new!
	if err := p.RemovePodSandbox(context.Background(), podOld); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	_, newStillAlive := p.keyBySandbox["sbx-new"]
	_, oldStillPresent := p.keyBySandbox["sbx-old"]
	p.mu.Unlock()
	if !newStillAlive || oldStillPresent {
		t.Fatalf("cross-sandbox isolation failed: newStillAlive=%t oldStillPresent=%t", newStillAlive, oldStillPresent)
	}
}
