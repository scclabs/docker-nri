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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"
)

func setupBenchGPUProc(b *testing.B) (procRoot, hostRoot string) {
	b.Helper()
	dir := b.TempDir()
	procRoot = filepath.Join(dir, "proc")
	hostRoot = filepath.Join(dir, "hostroot")

	pidDir := filepath.Join(procRoot, "5678")
	if err := os.MkdirAll(filepath.Join(pidDir, "root", "dev"), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(hostRoot, "dev"), 0o755); err != nil {
		b.Fatal(err)
	}
	libDir := filepath.Join("usr", "lib", "x86_64-linux-gnu")
	if err := os.MkdirAll(filepath.Join(pidDir, "root", libDir), 0o755); err != nil {
		b.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(hostRoot, libDir), 0o755); err != nil {
		b.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pidDir, "oom_score_adj"), []byte("-997\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pidDir, "limits"), []byte(
		"Limit                     Soft Limit           Hard Limit           Units\n"+
			"Max cpu time              unlimited            unlimited            seconds\n"+
			"Max file size             unlimited            unlimited            bytes\n"+
			"Max data size             unlimited            unlimited            bytes\n"+
			"Max stack size            8388608              unlimited            bytes\n"+
			"Max core file size        0                    unlimited            bytes\n"+
			"Max resident set          unlimited            unlimited            bytes\n"+
			"Max processes             127350               127350               processes\n"+
			"Max open files            1048576              1048576              files\n"+
			"Max locked memory         65536                65536                bytes\n"+
			"Max address space         unlimited            unlimited            bytes\n"+
			"Max file locks            unlimited            unlimited            locks\n"+
			"Max pending signals       127350               127350               signals\n"+
			"Max msgqueue size         819200               819200               bytes\n"+
			"Max nice priority         0                    0\n"+
			"Max realtime priority     0                    0\n"+
			"Max realtime timeout      unlimited            unlimited            us\n",
	), 0o644)

	var mi strings.Builder
	for i := range 250 {
		fmt.Fprintf(&mi, "%d 1 0:%d / /var/lib/kubelet/pods/p%d/volumes/kubernetes.io~empty-dir/d%d rw,relatime shared:%d - tmpfs tmpfs rw\n", i+10, i+20, i, i, i+10)
	}
	_ = os.WriteFile(filepath.Join(pidDir, "mountinfo"), []byte(mi.String()), 0o644)
	return procRoot, hostRoot
}

func benchmarkRewriteContainerCreate(b *testing.B, count int) {
	dir := b.TempDir()
	pol := Policy{
		PodKey:            "pod-bench",
		DevboxPID:         os.Getpid(),
		MountPath:         "/run/devbox-docker",
		StorageLimitBytes: 50 << 30,
		MemoryLimitBytes:  32 << 30,
		CPUQuota:          800000,
		CPUPeriod:         100000,
		PidsLimit:         8192,
		PrivateDir:        filepath.Join(dir, "priv"),
		BindsDir:          filepath.Join(dir, "priv", "binds"),
		DataDir:           filepath.Join(dir, "data"),
		GPUDevices: []GPUDevice{
			{HostPath: "/dev/nvidia0", Path: "/dev/nvidia0", Major: 195, Minor: 0, IsPrimaryCard: true},
			{HostPath: "/dev/nvidiactl", Path: "/dev/nvidiactl", Major: 195, Minor: 255},
		},
	}
	proxy := NewPodProxy(pol, filepath.Join(dir, "g.sock"), filepath.Join(dir, "d.sock"))
	proxy.StageBindFn = func(_ int, mountPath, bindsDir, rawSrc string) (string, string, bool, error) {
		cleaned, err := ValidateBindSourcePath(mountPath, rawSrc)
		if err != nil {
			return "", "", false, err
		}
		key := CanonicalBindKey(cleaned)
		return key, filepath.Join(bindsDir, key), true, nil
	}
	proxy.UnmountBindFn = func(string) error { return nil }
	proxy.MeasureFn = func(Policy) int64 { return 1 << 30 }
	proxy.MarkReady()
	b.Cleanup(proxy.CloseListener)

	body := []byte(`{"Image":"ubuntu:24.04","Env":["FOO=bar"],"HostConfig":{"Privileged":true,"CapAdd":["SYS_ADMIN","CHOWN"],"Binds":["/workspace:/w:rw,rshared"],"LogConfig":{"Type":"json-file","Config":{"max-size":"50m"}},"OomScoreAdj":-1000,"ShmSize":68719476736,"Ulimits":[{"Name":"nofile","Soft":1048576,"Hard":1048576}],"DeviceRequests":[{"Count":-1,"Capabilities":[["gpu"]]}]}}`)
	_ = body

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := range count {
			_ = j
			payload := map[string]any{
				"Image": "ubuntu:24.04",
				"Env":   []any{"FOO=bar"},
				"HostConfig": map[string]any{
					"Privileged":  true,
					"CapAdd":      []any{"SYS_ADMIN", "CHOWN"},
					"Binds":       []any{"/workspace:/w:rw,rshared"},
					"OomScoreAdj": float64(-1000),
					"ShmSize":     float64(68719476736),
					"Ulimits": []any{
						map[string]any{"Name": "nofile", "Soft": float64(1048576), "Hard": float64(1048576)},
					},
					"DeviceRequests": []any{
						map[string]any{"Count": float64(-1), "Capabilities": []any{[]any{"gpu"}}},
					},
				},
			}
			_, keys, _, err := proxy.rewriteContainerCreate(pol, payload)
			if err != nil {
				b.Fatal(err)
			}
			proxy.releasePendingBinds(keys, "")
		}
	}
}

func BenchmarkProxyRewriteContainerCreate_100(b *testing.B) {
	benchmarkRewriteContainerCreate(b, 100)
}

func BenchmarkProxyRewriteContainerCreate_10000(b *testing.B) {
	benchmarkRewriteContainerCreate(b, 10000)
}

func benchmarkProxyServeHTTPBlocked(b *testing.B, count int) {
	dir := b.TempDir()
	proxy := NewPodProxy(Policy{PodKey: "pod-bench"}, filepath.Join(dir, "g.sock"), filepath.Join(dir, "d.sock"))
	proxy.MarkReady()
	b.Cleanup(proxy.CloseListener)

	req := httptest.NewRequest(http.MethodPost, "http://docker/v1.47/swarm/init", bytes.NewReader([]byte(`{}`)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for range count {
			rec := httptest.NewRecorder()
			proxy.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				b.Fatalf("status = %d, want 403", rec.Code)
			}
			_, _ = io.Copy(io.Discard, rec.Result().Body)
		}
	}
}

func BenchmarkProxyServeHTTPBlocked_100(b *testing.B) {
	benchmarkProxyServeHTTPBlocked(b, 100)
}

func BenchmarkProxyServeHTTPBlocked_10000(b *testing.B) {
	benchmarkProxyServeHTTPBlocked(b, 10000)
}

func benchmarkPluginPodLifecycle(b *testing.B, count int) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		dir, err := os.MkdirTemp("/tmp", "dnri-b-*")
		if err != nil {
			b.Fatal(err)
		}
		p := &Plugin{
			HostOptDir:      filepath.Join(dir, "opt"),
			RuntimeRoot:     filepath.Join(dir, "run"),
			DataRoot:        filepath.Join(dir, "data"),
			LXCFSRoot:       "-",
			PrepareGuestFn:  func(_, _ string) error { return nil },
			TeardownWaitMax: 1,
		}
		b.StartTimer()
		for j := range count {
			id := strconv.Itoa(j)
			pod := &api.PodSandbox{
				Id:        "sbx-" + id,
				Uid:       "uid-" + id,
				Namespace: "default",
				Name:      "pod-" + id,
				Annotations: map[string]string{
					"docker.nri.scclabs.dev/mount.devbox": "/run/devbox-docker",
				},
			}
			ctr := &api.Container{
				Id:   "ctr-" + id,
				Name: "devbox",
				Env:  []string{"PATH=/usr/bin:/bin"},
			}
			if _, _, err := p.CreateContainer(context.Background(), pod, ctr); err != nil {
				b.Fatal(err)
			}
			if err := p.RemovePodSandbox(context.Background(), pod); err != nil {
				b.Fatal(err)
			}
		}
		b.StopTimer()
		p.CloseListenersGracefully()
		_ = os.RemoveAll(dir)
		b.StartTimer()
	}
}

func BenchmarkPluginPodLifecycle_100(b *testing.B) {
	benchmarkPluginPodLifecycle(b, 100)
}

func BenchmarkPluginPodLifecycle_10000(b *testing.B) {
	benchmarkPluginPodLifecycle(b, 10000)
}

func benchmarkDiscoverPodGPU(b *testing.B, count int) {
	procRoot, hostRoot := setupBenchGPUProc(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for range count {
			_, _ = DiscoverPodGPU(procRoot, hostRoot, 5678)
		}
	}
}

func BenchmarkDiscoverPodGPU_100(b *testing.B) {
	benchmarkDiscoverPodGPU(b, 100)
}

func BenchmarkDiscoverPodGPU_10000(b *testing.B) {
	benchmarkDiscoverPodGPU(b, 10000)
}

func benchmarkMeasurePodStorageBytes(b *testing.B, numFiles int) {
	dataDir := b.TempDir()
	subDir := filepath.Join(dataDir, "volumes", "v1", "_data")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		b.Fatal(err)
	}
	payload := []byte("data")
	for i := range numFiles {
		_ = os.WriteFile(filepath.Join(subDir, "f-"+strconv.Itoa(i)), payload, 0o644)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = MeasurePodStorageBytes("", "", "pod-bench", dataDir)
	}
}

func BenchmarkMeasurePodStorageBytes_100Files(b *testing.B) {
	benchmarkMeasurePodStorageBytes(b, 100)
}

func BenchmarkMeasurePodStorageBytes_10000Files(b *testing.B) {
	benchmarkMeasurePodStorageBytes(b, 10000)
}

func benchmarkReadProcessRlimits(b *testing.B, count int) {
	procRoot, _ := setupBenchGPUProc(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for range count {
			_ = ReadProcessRlimits(procRoot, 5678)
		}
	}
}

func BenchmarkReadProcessRlimits_100(b *testing.B) {
	benchmarkReadProcessRlimits(b, 100)
}

func BenchmarkReadProcessRlimits_10000(b *testing.B) {
	benchmarkReadProcessRlimits(b, 10000)
}
