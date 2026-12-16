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

package e2e

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"
	"google.golang.org/grpc/codes"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestE2EFaultInvalidInputsZeroResidual(t *testing.T) {
	allowHostNet := false
	env := newE2EEnv(t, withConfigMutator(func(rc *nri.RuntimeConfig) {
		rc.Storage.DefaultLimit = "5Gi"
		rc.Storage.MaxLimit = "10Gi"
		rc.Policy.AllowedNamespaces = []string{"allowed-*", "default"}
		rc.Policy.DeniedNamespaces = []string{"kube-system", "allowed-blocked"}
		rc.Policy.AllowedRegistries = []string{"registry.internal/*"}
		rc.Policy.BlockedRegistries = []string{"registry.internal/evil/*"}
		rc.Policy.AllowHostNetwork = &allowHostNet
		rc.Policy.ForbiddenBindPrefixes = []string{"/run/secrets/platform"}
	}))

	// 1. Invalid admission inputs must fail NRI CreateContainer and leave ZERO residual state.
	invalidPods := []struct {
		name      string
		namespace string
		anns      map[string]string
		mounts    []*api.Mount
	}{
		{"relative mount", "default", map[string]string{nri.AnnotationMountPrefix + "main": "run/docker"}, nil},
		{"forbidden /etc mount", "default", map[string]string{nri.AnnotationMountPrefix + "main": "/etc"}, nil},
		{"forbidden /proc sub mount", "default", map[string]string{nri.AnnotationMountPrefix + "main": "/proc/docker"}, nil},
		{"colon in mount", "default", map[string]string{nri.AnnotationMountPrefix + "main": "/run/docker:ro"}, nil},
		{"comma in mount", "default", map[string]string{nri.AnnotationMountPrefix + "main": "/run/docker,foo"}, nil},
		{"overlapping mount and data-mount", "default", map[string]string{
			nri.AnnotationMountPrefix + "main":     "/run/docker",
			nri.AnnotationDataMountPrefix + "main": "/run/docker/data",
		}, []*api.Mount{{Destination: "/run/docker/data", Source: "/tmp/pvc"}}},
		{"data-mount without container volume", "default", map[string]string{
			nri.AnnotationMountPrefix + "main":     "/run/docker",
			nri.AnnotationDataMountPrefix + "main": "/mnt/missing-pvc",
		}, nil},
		{"storage-limit exceeds maxLimit", "default", map[string]string{
			nri.AnnotationMountPrefix + "main":        "/run/docker",
			nri.AnnotationStorageLimitPrefix + "main": "20Gi",
		}, nil},
		{"invalid pid-mode", "default", map[string]string{
			nri.AnnotationMountPrefix + "main":   "/run/docker",
			nri.AnnotationPIDModePrefix + "main": "host",
		}, nil},
		{"negative idle-timeout", "default", map[string]string{
			nri.AnnotationMountPrefix + "main":       "/run/docker",
			nri.AnnotationIdleTimeoutPrefix + "main": "-5m",
		}, nil},
		{"invalid socket-mode 0777", "default", map[string]string{
			nri.AnnotationMountPrefix + "main":      "/run/docker",
			nri.AnnotationSocketModePrefix + "main": "0777",
		}, nil},
		{"negative socket-uid", "default", map[string]string{
			nri.AnnotationMountPrefix + "main":     "/run/docker",
			nri.AnnotationSocketUIDPrefix + "main": "-1",
		}, nil},
		{"denied namespace", "kube-system", map[string]string{nri.AnnotationMountPrefix + "main": "/run/docker"}, nil},
		{"deny beats allow namespace", "allowed-blocked", map[string]string{nri.AnnotationMountPrefix + "main": "/run/docker"}, nil},
		{"unlisted namespace", "other-ns", map[string]string{nri.AnnotationMountPrefix + "main": "/run/docker"}, nil},
	}

	for i, tc := range invalidPods {
		t.Run("admission/"+tc.name, func(t *testing.T) {
			pod := &api.PodSandbox{
				Id:          fmt.Sprintf("sb-bad-%d", i),
				Uid:         fmt.Sprintf("bad-uid-%d", i),
				Name:        fmt.Sprintf("bad-pod-%d", i),
				Namespace:   tc.namespace,
				Annotations: tc.anns,
			}
			ctr := &api.Container{
				Id:           fmt.Sprintf("ctr-bad-%d", i),
				PodSandboxId: pod.Id,
				Name:         "main",
				Mounts:       tc.mounts,
			}
			_, err := env.createAndStartContainer(pod, ctr)
			if err == nil {
				t.Fatalf("expected admission error for %q, got nil", tc.name)
			}
			// Verify zero residual directories or tracked pods!
			if entries, _ := os.ReadDir(env.runtimeRoot); len(entries) != 0 {
				t.Fatalf("admission failure %q left orphan runtimeRoot entries: %v", tc.name, entries)
			}
			if entries, _ := os.ReadDir(env.dataRoot); len(entries) != 0 {
				t.Fatalf("admission failure %q left orphan dataRoot entries: %v", tc.name, entries)
			}
			if len(env.plugin.MetricsSnapshot().Pods) != 0 {
				t.Fatalf("admission failure %q leaked tracked pod in MetricsSnapshot", tc.name)
			}
		})
	}

	// 2. Start one valid non-root Pod to exercise ALL proxy invalid-input & policy-denial paths.
	podUID := "neg-proxy-uid"
	podKey, _ := nri.SanitizePodKey(podUID, "sb-neg-proxy")
	podCg := "/kubepods.slice/kubepods-burstable-podneg.slice"
	ctrCg := podCg + "/cri-containerd-main.scope"
	env.setupFakePodCgroup(podCg, ctrCg, 2<<30, "100000 100000", 1024)
	pid := 25001
	env.addFakeWorkloadProc(pid, podCg, ctrCg, 1000, 1000, "")

	pod := &api.PodSandbox{
		Id: "sb-neg-proxy", Uid: podUID, Name: "neg-proxy-pod", Namespace: "allowed-team",
		Annotations: map[string]string{
			nri.AnnotationMountPrefix + "main":        "/run/docker",
			nri.AnnotationStorageLimitPrefix + "main": "10Mi",
			nri.AnnotationLazyStartPrefix + "main":    "false",
		},
	}
	ctr := &api.Container{
		Id: "ctr-neg-main", PodSandboxId: pod.Id, Name: "main", Pid: uint32(pid),
		User: &api.User{Uid: 1000, Gid: 1000},
	}
	if _, err := env.createAndStartContainer(pod, ctr); err != nil {
		t.Fatalf("create valid pod: %v", err)
	}
	cli := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)

	// Blocked control-plane endpoints -> 403.
	for _, ep := range []string{"/plugins", "/v1.45/plugins/pull", "/swarm/init", "/nodes", "/services/create", "/secrets", "/configs"} {
		code, _ := doJSONReq(t, cli, http.MethodGet, ep, nil)
		if code != http.StatusForbidden {
			t.Fatalf("blocked endpoint %s = %d, want 403", ep, code)
		}
	}

	// Malformed JSON & case-variant duplicate JSON keys -> 400.
	for _, ep := range []string{"/containers/create", "/containers/c1/update", "/containers/c1/exec", "/volumes/create"} {
		code, _ := doJSONReq(t, cli, http.MethodPost, ep, "{not-valid-json")
		if code != http.StatusBadRequest {
			t.Fatalf("malformed JSON on %s = %d, want 400", ep, code)
		}
	}
	code, _ := doJSONReq(t, cli, http.MethodPost, "/containers/create",
		`{"Image":"registry.internal/app:1","HostConfig":{"Privileged":false,"privileged":true}}`)
	if code != http.StatusBadRequest {
		t.Fatalf("case-variant duplicate keys = %d, want 400", code)
	}

	// Disallowed volume drivers & options -> 400.
	code, _ = doJSONReq(t, cli, http.MethodPost, "/volumes/create", map[string]any{"Name": "v1", "Driver": "nfs"})
	if code != http.StatusBadRequest {
		t.Fatalf("nfs volume driver = %d, want 400", code)
	}
	code, _ = doJSONReq(t, cli, http.MethodPost, "/volumes/create", map[string]any{
		"Name": "v2", "Driver": "local", "DriverOpts": map[string]string{"o": "bind", "device": "/etc"},
	})
	if code != http.StatusBadRequest {
		t.Fatalf("local bind DriverOpts = %d, want 400", code)
	}

	// Disallowed log drivers / opts / oversized max-size -> 400.
	for _, logCfg := range []map[string]any{
		{"Type": "syslog"},
		{"Type": "json-file", "Config": map[string]string{"path": "/etc/passwd"}},
		{"Type": "json-file", "Config": map[string]string{"max-size": "200m"}},
	} {
		code, _ = doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{
			"Image":      "registry.internal/app:1",
			"HostConfig": map[string]any{"LogConfig": logCfg},
		})
		if code != http.StatusBadRequest {
			t.Fatalf("bad logCfg %+v = %d, want 400", logCfg, code)
		}
	}

	// Unsafe sysctl, host network forbidden, non-root RW bind to /etc and /, forbidden bind prefix.
	badCreates := []struct {
		name    string
		payload map[string]any
	}{
		{"unsafe sysctl", map[string]any{
			"Image":      "registry.internal/app:1",
			"HostConfig": map[string]any{"Sysctls": map[string]string{"kernel.shmmax": "1"}},
		}},
		{"host network forbidden", map[string]any{
			"Image":      "registry.internal/app:1",
			"HostConfig": map[string]any{"NetworkMode": "host"},
		}},
		{"non-root RW /etc bind", map[string]any{
			"Image":      "registry.internal/app:1",
			"HostConfig": map[string]any{"Binds": []string{"/etc:/host-etc:rw"}},
		}},
		{"non-root RW / bind", map[string]any{
			"Image":      "registry.internal/app:1",
			"HostConfig": map[string]any{"Binds": []string{"/:/host-root:rw"}},
		}},
		{"operator forbidden prefix bind", map[string]any{
			"Image":      "registry.internal/app:1",
			"HostConfig": map[string]any{"Binds": []string{"/run/secrets/platform/tok:/tok:ro"}},
		}},
		{"docker mount dir bind", map[string]any{
			"Image":      "registry.internal/app:1",
			"HostConfig": map[string]any{"Binds": []string{"/run/docker:/sock:ro"}},
		}},
		{"blocked registry container create", map[string]any{
			"Image": "registry.internal/evil/miner:latest",
		}},
		{"unlisted registry container create", map[string]any{
			"Image": "docker.io/library/alpine:latest",
		}},
	}
	for _, tc := range badCreates {
		code, _ = doJSONReq(t, cli, http.MethodPost, "/containers/create", tc.payload)
		if code != http.StatusBadRequest && code != http.StatusForbidden {
			t.Fatalf("%s = %d, want 400/403", tc.name, code)
		}
	}
	if env.stagedBindCount() != 0 {
		t.Fatalf("failed creates leaked %d staged binds", env.stagedBindCount())
	}

	// Archive guard: missing ?path=, absolute bind path, RELATIVE path under WorkingDir targeting bind, PUT on RO mount.
	code, cResp := doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{
		"Image":      "registry.internal/app:1",
		"WorkingDir": "/app",
		"HostConfig": map[string]any{
			"Binds": []string{"/workspace/secret:/app/secret:ro"},
			"Mounts": []map[string]any{
				{"Type": "volume", "Source": "v-ro", "Target": "/rovol", "ReadOnly": true},
			},
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create archive test container = %d %s", code, cResp)
	}
	var cObj struct {
		ID string `json:"Id"`
	}
	_ = json.Unmarshal(cResp, &cObj)

	if code, _ = doJSONReq(t, cli, http.MethodGet, "/containers/"+cObj.ID+"/archive", nil); code != http.StatusBadRequest {
		t.Fatalf("archive missing path = %d, want 400", code)
	}
	if code, _ = doJSONReq(t, cli, http.MethodGet, "/containers/"+cObj.ID+"/archive?path=/app/secret/key", nil); code != http.StatusForbidden {
		t.Fatalf("archive absolute bind path = %d, want 403", code)
	}
	// Regression test for WorkingDir relative archive path bypass fix!
	if code, _ = doJSONReq(t, cli, http.MethodGet, "/containers/"+cObj.ID+"/archive?path=secret/key", nil); code != http.StatusForbidden {
		t.Fatalf("archive relative WorkingDir bind path = %d, want 403", code)
	}
	if code, _ = doJSONReq(t, cli, http.MethodPut, "/containers/"+cObj.ID+"/archive?path=/rovol/file", []byte("tar")); code != http.StatusForbidden {
		t.Fatalf("archive PUT on RO volume mount = %d, want 403", code)
	}

	// Registry & build policy rejections: /images/create, /grpc, /build?networkmode=host, /build?remote=...,
	// disallowed FROM, unresolved ARG, symlink ancestor, duplicate Dockerfile, corrupt tar.
	if code, _ = doJSONReq(t, cli, http.MethodPost, "/images/create?fromImage=docker.io/library/alpine&tag=latest", nil); code != http.StatusForbidden {
		t.Fatalf("unlisted image pull = %d, want 403", code)
	}
	if code, _ = doJSONReq(t, cli, http.MethodPost, "/grpc", nil); code != http.StatusForbidden {
		t.Fatalf("/grpc under registry policy = %d, want 403", code)
	}
	if code, _ = doJSONReq(t, cli, http.MethodPost, "/build?networkmode=host", makeBuildContextTar(t, false, map[string]string{"Dockerfile": "FROM registry.internal/ok:1\n"})); code != http.StatusForbidden {
		t.Fatalf("/build?networkmode=host = %d, want 403", code)
	}
	if code, _ = doJSONReq(t, cli, http.MethodPost, "/build?remote=https://evil.example/repo.git", nil); code != http.StatusForbidden {
		t.Fatalf("/build?remote= = %d, want 403", code)
	}
	if code, _ = doJSONReq(t, cli, http.MethodPost, "/build", makeBuildContextTar(t, false, map[string]string{"Dockerfile": "FROM registry.internal/evil/x:1\n"})); code != http.StatusForbidden {
		t.Fatalf("/build blocked FROM = %d, want 403", code)
	}
	if code, _ = doJSONReq(t, cli, http.MethodPost, "/build", makeBuildContextTar(t, false, map[string]string{"Dockerfile": "ARG X\nFROM $X\n"})); code != http.StatusForbidden {
		t.Fatalf("/build unresolved ARG = %d, want 403", code)
	}
	if code, _ = doJSONReq(t, cli, http.MethodPost, "/build", []byte("corrupt-tar-bytes")); code != http.StatusForbidden {
		t.Fatalf("/build corrupt tar = %d, want 403", code)
	}
	// Duplicate Dockerfile entry in tar -> 403.
	var dupBuf bytes.Buffer
	dupTW := tar.NewWriter(&dupBuf)
	for _, df := range []string{"FROM registry.internal/ok:1\n", "FROM docker.io/evil:1\n"} {
		_ = dupTW.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o644, Size: int64(len(df)), Typeflag: tar.TypeReg})
		_, _ = dupTW.Write([]byte(df))
	}
	_ = dupTW.Close()
	if code, _ = doJSONReq(t, cli, http.MethodPost, "/build", dupBuf.Bytes()); code != http.StatusForbidden {
		t.Fatalf("/build duplicate Dockerfile = %d, want 403", code)
	}

	// Storage quota exceeded -> 507 Insufficient Storage, then reclaimed -> 201 OK!
	ns := nri.ContainerdNamespace(podKey)
	env.ctrd.SeedNamespace(ns, &mockContainerdNS{
		Snapshots: []mockSnapshotInfo{{Name: "big", Parent: ""}},
		Usage:     map[string]int64{"big": 12 << 20}, // 12MiB > 10MiB storage-limit
	})
	// Refresh quota synchronously via GET /info.
	code, _ = doJSONReq(t, cli, http.MethodGet, "/info", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /info before quota check = %d", code)
	}
	code, qBody := doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{"Image": "registry.internal/app:1"})
	if code != http.StatusInsufficientStorage || !strings.Contains(string(qBody), "quota exceeded") {
		t.Fatalf("over-quota container create = %d body=%s, want 507", code, qBody)
	}
	// Reclaim space -> next GET /info refreshes cache -> create succeeds!
	env.ctrd.SeedNamespace(ns, &mockContainerdNS{
		Snapshots: []mockSnapshotInfo{{Name: "small", Parent: ""}},
		Usage:     map[string]int64{"small": 1 << 20},
	})
	code, _ = doJSONReq(t, cli, http.MethodGet, "/info", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /info after reclaim = %d", code)
	}
	code, _ = doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{"Image": "registry.internal/app:1"})
	if code != http.StatusCreated {
		t.Fatalf("post-reclaim create = %d, want 201", code)
	}

	metricsText := env.scrapeMetrics(t)
	if !strings.Contains(metricsText, "docker_nri_quota_rejections_total 1") {
		t.Fatalf("expected quota_rejections_total=1 in metrics:\n%s", metricsText)
	}

	env.stopAndRemovePod(pod, ctr)
	env.assertNoOrphanPodState(t, podKey, false)
}

func TestE2EConcurrencyConflictsAndRaces(t *testing.T) {
	t.Run("concurrent multi-container CreateContainer serialization", func(t *testing.T) {
		env := newE2EEnv(t)
		podUID := "conc-create-uid"
		podKey, _ := nri.SanitizePodKey(podUID, "sb-conc-create")
		pod := &api.PodSandbox{
			Id: "sb-conc-create", Uid: podUID, Name: "conc-pod", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "c1": "/run/d1",
				nri.AnnotationMountPrefix + "c2": "/run/d2",
				nri.AnnotationMountPrefix + "c3": "/run/d3",
				nri.AnnotationMountPrefix + "c4": "/run/d4",
			},
		}
		var wg sync.WaitGroup
		errs := make(chan error, 4)
		ctrs := make([]*api.Container, 4)
		for i := range 4 {
			name := fmt.Sprintf("c%d", i+1)
			ctrs[i] = &api.Container{Id: "ctr-" + name, PodSandboxId: pod.Id, Name: name, Pid: uint32(26001 + i)}
			env.addFakeWorkloadProc(26001+i, "", "", 0, 0, "")
			wg.Add(1)
			go func(c *api.Container) {
				defer wg.Done()
				if _, err := env.createAndStartContainer(pod, c); err != nil {
					errs <- err
				}
			}(ctrs[i])
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent CreateContainer failed: %v", err)
		}
		// Verify all 4 guest sockets exist and respond!
		podDir := filepath.Join(env.runtimeRoot, podKey)
		entries, _ := os.ReadDir(podDir)
		guestCount := 0
		for _, e := range entries {
			if e.Name() == "guest" || strings.HasPrefix(e.Name(), "guest-") {
				guestCount++
			}
		}
		if guestCount != 4 {
			t.Fatalf("expected 4 distinct guest dirs, got %d (%v)", guestCount, entries)
		}
		env.stopAndRemovePod(pod, ctrs...)
		env.assertNoOrphanPodState(t, podKey, false)
	})

	t.Run("lazy-start thundering herd + maxContainersPerPod cross-proxy race + metrics scrape churn", func(t *testing.T) {
		env := newE2EEnv(t, withConfigMutator(func(rc *nri.RuntimeConfig) {
			rc.Policy.MaxContainersPerPod = 3
		}))
		podUID := "herd-uid"
		podKey, _ := nri.SanitizePodKey(podUID, "sb-herd")
		pod := &api.PodSandbox{
			Id: "sb-herd", Uid: podUID, Name: "herd-pod", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":    "/run/d-main",
				nri.AnnotationMountPrefix + "sidecar": "/run/d-side",
				nri.AnnotationLazyStartPrefix + "main": "true",
			},
		}
		ctr1 := &api.Container{Id: "ctr-h1", PodSandboxId: pod.Id, Name: "main", Pid: 26101}
		ctr2 := &api.Container{Id: "ctr-h2", PodSandboxId: pod.Id, Name: "sidecar", Pid: 26102}
		env.addFakeWorkloadProc(26101, "", "", 0, 0, "")
		env.addFakeWorkloadProc(26102, "", "", 0, 0, "")
		if _, err := env.createAndStartContainer(pod, ctr1); err != nil {
			t.Fatal(err)
		}
		if _, err := env.createAndStartContainer(pod, ctr2); err != nil {
			t.Fatal(err)
		}
		sock1 := filepath.Join(env.runtimeRoot, podKey, "guest", "docker.sock")
		sock2 := filepath.Join(env.runtimeRoot, podKey, "guest-sidecar", "docker.sock")

		// 16 concurrent lazy-start wake requests -> exactly 1 spawn, all 16 succeed!
		var herdWG sync.WaitGroup
		var okCount atomic.Int32
		for i := range 16 {
			sock := sock1
			if i%2 == 1 {
				sock = sock2
			}
			herdWG.Add(1)
			go func(s string) {
				defer herdWG.Done()
				cli := newUnixHTTPClient(s, 10*time.Second)
				code, _ := doJSONReq(t, cli, http.MethodGet, "/_ping", nil)
				if code == http.StatusOK {
					okCount.Add(1)
				}
			}(sock)
		}
		herdWG.Wait()
		if okCount.Load() != 16 {
			t.Fatalf("thundering herd okCount = %d, want 16", okCount.Load())
		}
		if env.spawnCount.Load() != 1 {
			t.Fatalf("thundering herd spawned %d daemons, want 1", env.spawnCount.Load())
		}

		// Add small upstream create latency so all 12 goroutines overlap on maxContainersPerPod=3!
		md := env.dockerdForKey(podKey)
		md.createDelay.Store(int64(20 * time.Millisecond))

		// Simultaneously hammer /metrics scrapes while 12 creates race across 2 proxies.
		stopScrape := make(chan struct{})
		var scrapeWG sync.WaitGroup
		for range 4 {
			scrapeWG.Add(1)
			go func() {
				defer scrapeWG.Done()
				for {
					select {
					case <-stopScrape:
						return
					default:
						_ = env.httpStatus(env.metricAddr + "/metrics")
					}
				}
			}()
		}

		var createdCnt, rejected429 atomic.Int32
		var createWG sync.WaitGroup
		for i := range 12 {
			sock := sock1
			if i%2 == 1 {
				sock = sock2
			}
			createWG.Add(1)
			go func(s string) {
				defer createWG.Done()
				cli := newUnixHTTPClient(s, 10*time.Second)
				code, _ := doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{"Image": "alpine"})
				switch code {
				case http.StatusCreated:
					createdCnt.Add(1)
				case http.StatusTooManyRequests:
					rejected429.Add(1)
				}
			}(sock)
		}
		createWG.Wait()
		close(stopScrape)
		scrapeWG.Wait()

		if createdCnt.Load() > 3 || createdCnt.Load() == 0 {
			t.Fatalf("concurrent maxContainersPerPod=3: created=%d rejected429=%d", createdCnt.Load(), rejected429.Load())
		}
		if createdCnt.Load()+rejected429.Load() != 12 {
			t.Fatalf("unexpected status mix: created=%d rejected429=%d", createdCnt.Load(), rejected429.Load())
		}
		if md.ContainerCount() != int(createdCnt.Load()) {
			t.Fatalf("dockerd container count %d != createdCnt %d", md.ContainerCount(), createdCnt.Load())
		}
		// Prune & verify zero leaked createSlots: 3 fresh creates must all succeed!
		md.createDelay.Store(0)
		cli1 := newUnixHTTPClient(sock1, 10*time.Second)
		code, _ := doJSONReq(t, cli1, http.MethodPost, "/containers/prune", nil)
		if code != http.StatusOK {
			t.Fatalf("prune = %d", code)
		}
		for i := range 3 {
			code, _ = doJSONReq(t, cli1, http.MethodPost, "/containers/create", map[string]any{"Image": "alpine"})
			if code != http.StatusCreated {
				t.Fatalf("post-prune create #%d = %d (possible leaked createSlots)", i+1, code)
			}
		}

		env.stopAndRemovePod(pod, ctr1, ctr2)
		env.assertNoOrphanPodState(t, podKey, false)
	})

	t.Run("superseded SandboxID eviction and delayed StopContainer for stale ContainerID", func(t *testing.T) {
		env := newE2EEnv(t)
		podKey, _ := nri.DeterministicPodKey("default", "recreate-pod")
		pvcSrc := filepath.Join(env.rootDir, "pvc-sup")
		_ = os.MkdirAll(pvcSrc, 0o755)

		// Sandbox 1 starts eagerly with dockerd.
		env.addFakeWorkloadProc(26201, "", "", 0, 0, "")
		pod1 := &api.PodSandbox{
			Id: "sb-old", Uid: "uid-old", Name: "recreate-pod", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":     "/run/docker",
				nri.AnnotationDataMountPrefix + "main": "/mnt/data",
				nri.AnnotationLazyStartPrefix + "main": "false",
			},
		}
		ctr1 := &api.Container{
			Id: "ctr-old-1", PodSandboxId: pod1.Id, Name: "main", Pid: 26201,
			Mounts: []*api.Mount{{Destination: "/mnt/data", Source: pvcSrc}},
		}
		if _, err := env.createAndStartContainer(pod1, ctr1); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "old sandbox dockerd spawned", func() bool {
			return env.dockerdForKey(podKey) != nil
		})
		oldPID := env.dockerdForKey(podKey).pid

		// Sandbox 2 arrives for SAME deterministic podKey BEFORE Sandbox 1 StopPodSandbox!
		env.addFakeWorkloadProc(26202, "", "", 0, 0, "")
		pod2 := &api.PodSandbox{
			Id: "sb-new", Uid: "uid-new", Name: "recreate-pod", Namespace: "default",
			Annotations: pod1.Annotations,
		}
		ctr2v1 := &api.Container{
			Id: "ctr-new-v1", PodSandboxId: pod2.Id, Name: "main", Pid: 26202,
			Mounts: []*api.Mount{{Destination: "/mnt/data", Source: pvcSrc}},
		}
		if _, err := env.createAndStartContainer(pod2, ctr2v1); err != nil {
			t.Fatal(err)
		}
		// Old dockerd MUST have been terminated by superseding CreateContainer!
		env.daemonMu.Lock()
		oldTerminated := false
		for _, pid := range env.terminatedPIDs {
			if pid == oldPID {
				oldTerminated = true
				break
			}
		}
		env.daemonMu.Unlock()
		if !oldTerminated {
			t.Fatalf("superseded sandbox dockerd pid=%d was NOT terminated", oldPID)
		}

		// Delayed StopPodSandbox(pod1) MUST NOT tear down live pod2!
		_ = env.runtime.StopPodSandbox(context.Background(), &api.StopPodSandboxRequest{Pod: pod1})
		_ = env.runtime.RemovePodSandbox(context.Background(), &api.RemovePodSandboxRequest{Pod: pod1})

		cli2 := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)
		if code, _ := doJSONReq(t, cli2, http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("delayed StopPodSandbox(old) broke live pod2: /_ping=%d", code)
		}

		// Container restart inside pod2: ctr-new-v2 replaces ctr-new-v1, then delayed StopContainer(ctr-new-v1) arrives!
		env.addFakeWorkloadProc(26203, "", "", 0, 0, "")
		ctr2v2 := &api.Container{
			Id: "ctr-new-v2", PodSandboxId: pod2.Id, Name: "main", Pid: 26203,
			Mounts: []*api.Mount{{Destination: "/mnt/data", Source: pvcSrc}},
		}
		if _, err := env.createAndStartContainer(pod2, ctr2v2); err != nil {
			t.Fatal(err)
		}
		if _, err := env.runtime.StopContainer(context.Background(), &api.StopContainerRequest{Pod: pod2, Container: ctr2v1}); err != nil {
			t.Fatal(err)
		}
		// Live ctr-new-v2 MUST still work!
		if code, _ := doJSONReq(t, cli2, http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("delayed StopContainer(old ContainerID) tore down live recreated container: /_ping=%d", code)
		}

		env.stopAndRemovePod(pod2, ctr2v2)
		env.assertNoOrphanPodState(t, podKey, true)
	})

	t.Run("spawn racing with teardown terminates just-spawned dockerd with zero orphans", func(t *testing.T) {
		env := newE2EEnv(t)
		spawnEntered := make(chan struct{})
		releaseSpawn := make(chan struct{})
		var spawnedPID atomic.Int32
		env.daemonMu.Lock()
		env.spawnHook = func(_, daemonSock string) (int, *mockDockerd, error) {
			close(spawnEntered)
			<-releaseSpawn
			pid := int(env.nextPID.Add(1))
			spawnedPID.Store(int32(pid))
			return pid, nil, nil
		}
		env.daemonMu.Unlock()

		podUID := "race-teardown-uid"
		podKey, _ := nri.SanitizePodKey(podUID, "sb-race-td")
		ns := nri.ContainerdNamespace(podKey)
		env.ctrd.SeedNamespace(ns, &mockContainerdNS{Containers: []string{"late-ctr"}})
		env.addFakeWorkloadProc(26301, "", "", 0, 0, "")
		pod := &api.PodSandbox{
			Id: "sb-race-td", Uid: podUID, Name: "race-td", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":     "/run/docker",
				nri.AnnotationLazyStartPrefix + "main": "false",
			},
		}
		ctr := &api.Container{Id: "ctr-rtd", PodSandboxId: pod.Id, Name: "main", Pid: 26301}
		if _, err := env.createAndStartContainer(pod, ctr); err != nil {
			t.Fatal(err)
		}
		// Wait until spawnForEntryWithTrigger is inside SpawnDaemonFn, then tear down Pod!
		<-spawnEntered
		env.stopAndRemovePod(pod, ctr)

		// Now let the in-flight spawn finish returning a PID -> Plugin must immediately kill it & purge NS!
		close(releaseSpawn)
		waitForCondition(t, 5*time.Second, "late-spawned dockerd terminated", func() bool {
			pid := int(spawnedPID.Load())
			if pid == 0 {
				return false
			}
			env.daemonMu.Lock()
			defer env.daemonMu.Unlock()
			for _, tp := range env.terminatedPIDs {
				if tp == pid {
					return true
				}
			}
			return false
		})
		waitForCondition(t, 5*time.Second, "late-spawned containerd namespace purged", func() bool {
			return !env.ctrd.HasNamespace(ns)
		})
		env.assertNoOrphanPodState(t, podKey, false)
	})

	t.Run("reconcileStagedBinds TOCTOU must not unmount concurrently created container bind", func(t *testing.T) {
		env := newE2EEnv(t)
		podUID := "toctou-bind-uid"
		podKey, _ := nri.SanitizePodKey(podUID, "sb-toctou")
		env.addFakeWorkloadProc(26401, "", "", 0, 0, "")
		pod := &api.PodSandbox{
			Id: "sb-toctou", Uid: podUID, Name: "toctou-pod", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":     "/run/docker",
				nri.AnnotationLazyStartPrefix + "main": "false",
			},
		}
		ctr := &api.Container{Id: "ctr-toctou", PodSandboxId: pod.Id, Name: "main", Pid: 26401}
		if _, err := env.createAndStartContainer(pod, ctr); err != nil {
			t.Fatal(err)
		}
		cli := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)

		// Create container A with /work-a.
		code, respA := doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{
			"Image":      "alpine",
			"HostConfig": map[string]any{"Binds": []string{"/work-a:/a:rw"}},
		})
		if code != http.StatusCreated {
			t.Fatalf("create A = %d %s", code, respA)
		}
		var objA struct {
			ID string `json:"Id"`
		}
		_ = json.Unmarshal(respA, &objA)

		// Pause reconcile's GET /containers/json?all=1 AFTER deleting A, create B with /work-b,
		// then let reconcile finish using the stale empty container list!
		md := env.dockerdForKey(podKey)
		listPaused := make(chan struct{})
		releaseList := make(chan struct{})
		var hookedOnce atomic.Bool
		md.mu.Lock()
		md.onContainersList = func() {
			if hookedOnce.CompareAndSwap(false, true) {
				close(listPaused)
				<-releaseList
			}
		}
		md.mu.Unlock()

		// Deleting A triggers reconcileStagedBinds in background.
		code, _ = doJSONReq(t, cli, http.MethodDelete, "/containers/"+objA.ID, nil)
		if code != http.StatusNoContent {
			t.Fatalf("delete A = %d", code)
		}
		<-listPaused

		// While reconcile is mid-flight, create container B with /work-b!
		code, respB := doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{
			"Image":      "alpine",
			"HostConfig": map[string]any{"Binds": []string{"/work-b:/b:rw"}},
		})
		if code != http.StatusCreated {
			t.Fatalf("create B during reconcile = %d %s", code, respB)
		}
		// Snapshot B's staged bind path.
		var objB struct {
			ID string `json:"Id"`
		}
		_ = json.Unmarshal(respB, &objB)
		bStagePath := md.Container(objB.ID).Mounts[0].Source

		// Release reconcile with the stale snapshot!
		close(releaseList)
		// Wait for A's bind to unmount (total staged binds goes from 2 -> 1).
		waitForCondition(t, 3*time.Second, "stale bind A unmounted while B preserved", func() bool {
			return env.unmountCnt.Load() >= 1
		})
		// Give reconcile a brief settle beat and assert B's staged bind is STILL mounted!
		time.Sleep(50 * time.Millisecond)
		env.bindMu.Lock()
		_, bStillStaged := env.stagedBinds[bStagePath]
		env.bindMu.Unlock()
		if !bStillStaged {
			t.Fatalf("TOCTOU bug: reconcileStagedBinds unmounted newly created container B's bind %s!", bStagePath)
		}

		// Now deleting B must unmount B cleanly -> 0 staged binds!
		code, _ = doJSONReq(t, cli, http.MethodDelete, "/containers/"+objB.ID, nil)
		if code != http.StatusNoContent {
			t.Fatalf("delete B = %d", code)
		}
		waitForCondition(t, 3*time.Second, "bind B unmounted after delete B", func() bool {
			return env.stagedBindCount() == 0
		})

		env.stopAndRemovePod(pod, ctr)
		env.assertNoOrphanPodState(t, podKey, false)
	})
}

func TestE2EDependencyTimeoutsDisconnectsAndFaultCleanup(t *testing.T) {
	t.Run("upstream dockerd ready timeout returns 503 and client cancel aborts immediately", func(t *testing.T) {
		env := newE2EEnv(t, withReadyTimeout(250*time.Millisecond))
		env.daemonMu.Lock()
		env.spawnHook = func(_, daemonSock string) (int, *mockDockerd, error) {
			pid := int(env.nextPID.Add(1))
			d, err := startMockDockerd(daemonSock, pid)
			if err != nil {
				return 0, nil, err
			}
			d.pingFail.Store(true) // Never passes /_ping!
			return pid, d, nil
		}
		env.daemonMu.Unlock()

		podUID := "timeout-uid"
		podKey, _ := nri.SanitizePodKey(podUID, "sb-timeout")
		env.addFakeWorkloadProc(27001, "", "", 0, 0, "")
		pod := &api.PodSandbox{
			Id: "sb-timeout", Uid: podUID, Name: "timeout-pod", Namespace: "default",
			Annotations: map[string]string{nri.AnnotationMountPrefix + "main": "/run/docker"},
		}
		ctr := &api.Container{Id: "ctr-to", PodSandboxId: pod.Id, Name: "main", Pid: 27001}
		if _, err := env.createAndStartContainer(pod, ctr); err != nil {
			t.Fatal(err)
		}
		cli := newUnixHTTPClient(env.guestSockForKey(podKey), 5*time.Second)

		// Client context cancellation aborts quickly before readyTimeout.
		cCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		req, _ := http.NewRequestWithContext(cCtx, http.MethodGet, "http://docker/_ping", nil)
		start := time.Now()
		if _, err := cli.Do(req); err == nil {
			t.Fatal("expected cancelled request to error")
		}
		if time.Since(start) > 200*time.Millisecond {
			t.Fatalf("cancelled request waited too long: %s", time.Since(start))
		}

		// Full ready timeout returns 503 Service Unavailable.
		code, body := doJSONReq(t, cli, http.MethodGet, "/_ping", nil)
		if code != http.StatusServiceUnavailable {
			t.Fatalf("ready timeout status = %d body=%s, want 503", code, body)
		}

		env.stopAndRemovePod(pod, ctr)
		env.assertNoOrphanPodState(t, podKey, false)
	})

	t.Run("upstream disconnect on create rolls back staged binds, slots, and persistent manifest", func(t *testing.T) {
		env := newE2EEnv(t, withConfigMutator(func(rc *nri.RuntimeConfig) {
			rc.Policy.MaxContainersPerPod = 1
		}))
		podKey, _ := nri.DeterministicPodKey("default", "rollback-pod")
		pvcSrc := filepath.Join(env.rootDir, "pvc-rb")
		_ = os.MkdirAll(pvcSrc, 0o755)
		env.addFakeWorkloadProc(27101, "", "", 0, 0, "")

		pod := &api.PodSandbox{
			Id: "sb-rb", Uid: "uid-rb", Name: "rollback-pod", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":     "/run/docker",
				nri.AnnotationDataMountPrefix + "main": "/mnt/data",
				nri.AnnotationLazyStartPrefix + "main": "false",
			},
		}
		ctr := &api.Container{
			Id: "ctr-rb", PodSandboxId: pod.Id, Name: "main", Pid: 27101,
			Mounts: []*api.Mount{{Destination: "/mnt/data", Source: pvcSrc}},
		}
		if _, err := env.createAndStartContainer(pod, ctr); err != nil {
			t.Fatal(err)
		}
		cli := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)
		if code, _ := doJSONReq(t, cli, http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("initial /_ping = %d", code)
		}

		md := env.dockerdForKey(podKey)
		// 1. Upstream drops connection mid-create -> 502, staged bind unmounted, .docker-nri-binds.json cleaned!
		md.dropConnOnCreate.Store(true)
		code, _ := doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{
			"Image":      "alpine",
			"HostConfig": map[string]any{"Binds": []string{"/ephem-dir:/data:rw"}},
		})
		if code != http.StatusBadGateway {
			t.Fatalf("upstream drop on create = %d, want 502", code)
		}
		if env.stagedBindCount() != 0 {
			t.Fatalf("staged binds leaked after upstream drop: %d", env.stagedBindCount())
		}
		manifestPath := filepath.Join(env.dataRoot, podKey, nri.PersistedBindsFilename)
		if raw, err := os.ReadFile(manifestPath); err == nil && strings.Contains(string(raw), "/ephem-dir") {
			t.Fatalf("failed create left orphan entry in %s: %s", manifestPath, raw)
		}

		// 2. Upstream fails /containers/json during maxContainersPerPod -> fail-closed 503, slot released!
		md.dropConnOnCreate.Store(false)
		md.listFail.Store(true)
		code, _ = doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{"Image": "alpine"})
		if code != http.StatusServiceUnavailable {
			t.Fatalf("listFail on maxContainersPerPod = %d, want 503", code)
		}
		// 3. Upstream fails /containers/{id}/json during archive -> fail-closed 502!
		md.listFail.Store(false)
		code, cResp := doJSONReq(t, cli, http.MethodPost, "/containers/create", map[string]any{"Image": "alpine"})
		if code != http.StatusCreated {
			t.Fatalf("create after recovery = %d (leaked slot?)", code)
		}
		_ = cResp
		// Close upstream daemon abruptly -> archive inspect fails closed with 502!
		md.Close()
		code, _ = doJSONReq(t, cli, http.MethodGet, "/containers/ctr-0001/archive?path=/ok", nil)
		if code != http.StatusBadGateway {
			t.Fatalf("archive inspect when upstream closed = %d, want 502", code)
		}

		env.stopAndRemovePod(pod, ctr)
		env.assertNoOrphanPodState(t, podKey, true)
	})

	t.Run("containerd gRPC error preserves cached quota and outage does not block teardown", func(t *testing.T) {
		env := newE2EEnv(t)
		podUID := "ctrd-fault-uid"
		podKey, _ := nri.SanitizePodKey(podUID, "sb-ctrd-fault")
		ns := nri.ContainerdNamespace(podKey)
		env.ctrd.SeedNamespace(ns, &mockContainerdNS{
			Snapshots: []mockSnapshotInfo{{Name: "s1", Parent: ""}},
			Usage:     map[string]int64{"s1": 7 << 20},
		})
		env.addFakeWorkloadProc(27201, "", "", 0, 0, "")
		pod := &api.PodSandbox{
			Id: "sb-ctrd-fault", Uid: podUID, Name: "ctrd-fault-pod", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":        "/run/docker",
				nri.AnnotationStorageLimitPrefix + "main": "10Mi",
				nri.AnnotationLazyStartPrefix + "main":    "false",
			},
		}
		ctr := &api.Container{Id: "ctr-cf", PodSandboxId: pod.Id, Name: "main", Pid: 27201}
		if _, err := env.createAndStartContainer(pod, ctr); err != nil {
			t.Fatal(err)
		}
		cli := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)

		// First /info populates cached usage = 7MiB.
		if code, _ := doJSONReq(t, cli, http.MethodGet, "/info", nil); code != http.StatusOK {
			t.Fatalf("initial /info = %d", code)
		}
		guestDir := filepath.Join(env.runtimeRoot, podKey, "guest")
		if qs, err := env.readQuotaFile(guestDir); err != nil || qs.UsedBytes != 7<<20 {
			t.Fatalf("initial quota.json = %+v err=%v", qs, err)
		}

		// Inject containerd Usage Unavailable error -> cached 7MiB MUST be preserved (never overwritten with 0)!
		env.ctrd.SetForceError("Usage", codes.Unavailable)
		if code, _ := doJSONReq(t, cli, http.MethodGet, "/info", nil); code != http.StatusOK {
			t.Fatalf("/info during containerd error = %d", code)
		}
		if qs, err := env.readQuotaFile(guestDir); err != nil || qs.UsedBytes != 7<<20 {
			t.Fatalf("quota.json lost cached usage on containerd error: %+v err=%v", qs, err)
		}

		// Stop containerd gRPC server completely -> teardown must still complete cleanly and remove local dirs!
		env.ctrd.Stop()
		start := time.Now()
		env.stopAndRemovePod(pod, ctr)
		if time.Since(start) > 5*time.Second {
			t.Fatalf("teardown hung with containerd down: %s", time.Since(start))
		}
		waitForCondition(t, 5*time.Second, "runtime dir removed despite containerd outage", func() bool {
			_, err := os.Stat(filepath.Join(env.runtimeRoot, podKey))
			return os.IsNotExist(err)
		})
		waitForCondition(t, 5*time.Second, "ephemeral data dir removed despite containerd outage", func() bool {
			_, err := os.Stat(filepath.Join(env.dataRoot, podKey))
			return os.IsNotExist(err)
		})
	})

	t.Run("partial CreateContainer failure rolls back dirs and preserves live sibling state", func(t *testing.T) {
		env := newE2EEnv(t)
		pvcSrc := filepath.Join(env.rootDir, "pvc-partial")
		_ = os.MkdirAll(pvcSrc, 0o755)

		// 1. Fail PrepareGuestFn on a brand-new persistent Pod after BindDataDiskFn succeeds.
		prepErr := errors.New("injected guest mount failure")
		env.prepareGuestErr.Store(&prepErr)
		podFail := &api.PodSandbox{
			Id: "sb-partial", Uid: "uid-partial", Name: "partial-pod", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":     "/run/docker",
				nri.AnnotationDataMountPrefix + "main": "/mnt/data",
			},
		}
		ctrFail := &api.Container{
			Id: "ctr-partial", PodSandboxId: podFail.Id, Name: "main", Pid: 27301,
			Mounts: []*api.Mount{{Destination: "/mnt/data", Source: pvcSrc}},
		}
		if _, err := env.createAndStartContainer(podFail, ctrFail); err == nil {
			t.Fatal("expected PrepareGuestFn failure")
		}
		failKey, _ := nri.DeterministicPodKey("default", "partial-pod")
		if _, err := os.Stat(filepath.Join(env.runtimeRoot, failKey)); !os.IsNotExist(err) {
			t.Fatalf("failed CreateContainer left orphan runtime dir %s", failKey)
		}
		if len(env.plugin.MetricsSnapshot().Pods) != 0 {
			t.Fatal("failed CreateContainer leaked pod in MetricsSnapshot")
		}

		// 2. Succeed on primary container, then fail PrepareGuestFn on second sibling container ->
		// primary remains healthy and zero orphan guest-sidecar dir remains!
		env.prepareGuestErr.Store(nil)
		env.addFakeWorkloadProc(27302, "", "", 0, 0, "")
		podShared := &api.PodSandbox{
			Id: "sb-shared-partial", Uid: "uid-shared-partial", Name: "shared-partial", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":    "/run/docker",
				nri.AnnotationMountPrefix + "sidecar": "/run/sidecar-docker",
			},
		}
		sharedKey, _ := nri.SanitizePodKey(podShared.Uid, podShared.Id)
		ctrMain := &api.Container{Id: "ctr-sp-main", PodSandboxId: podShared.Id, Name: "main", Pid: 27302}
		if _, err := env.createAndStartContainer(podShared, ctrMain); err != nil {
			t.Fatalf("primary create failed: %v", err)
		}

		env.prepareGuestErr.Store(&prepErr)
		ctrSide := &api.Container{Id: "ctr-sp-side", PodSandboxId: podShared.Id, Name: "sidecar", Pid: 27303}
		if _, err := env.createAndStartContainer(podShared, ctrSide); err == nil {
			t.Fatal("expected sidecar PrepareGuestFn failure")
		}
		env.prepareGuestErr.Store(nil)

		if _, err := os.Stat(filepath.Join(env.runtimeRoot, sharedKey, "guest-sidecar")); !os.IsNotExist(err) {
			t.Fatal("failed sibling CreateContainer left orphan guest-sidecar dir")
		}
		// Primary container must still work seamlessly!
		cli := newUnixHTTPClient(env.guestSockForKey(sharedKey), 10*time.Second)
		if code, _ := doJSONReq(t, cli, http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("primary /_ping after failed sibling = %d, want 200", code)
		}
		env.stopAndRemovePod(podShared, ctrMain)
		env.assertNoOrphanPodState(t, sharedKey, false)
	})
}

func TestE2EWatchdogCrashLoopRestartRecoveryAndOrphanCleanup(t *testing.T) {
	t.Run("watchdog restarts up to maxRestarts, marks crash-loop failed, and recovers after window", func(t *testing.T) {
		env := newE2EEnv(t, withConfigMutator(func(rc *nri.RuntimeConfig) {
			rc.Lifecycle.WatchdogMaxRestarts = 2
			rc.Lifecycle.WatchdogWindow = "250ms"
		}))

		podUID := "wd-uid"
		podKey, _ := nri.SanitizePodKey(podUID, "sb-wd")
		env.addFakeWorkloadProc(28001, "", "", 0, 0, "")
		pod := &api.PodSandbox{
			Id: "sb-wd", Uid: podUID, Name: "wd-pod", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":     "/run/docker",
				nri.AnnotationLazyStartPrefix + "main": "false",
			},
		}
		ctr := &api.Container{Id: "ctr-wd", PodSandboxId: pod.Id, Name: "main", Pid: 28001}
		if _, err := env.createAndStartContainer(pod, ctr); err != nil {
			t.Fatal(err)
		}
		guestDir := filepath.Join(env.runtimeRoot, podKey, "guest")
		cli := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)
		if code, _ := doJSONReq(t, cli, http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("initial /_ping = %d", code)
		}

		crashDaemon := func() int {
			md := env.dockerdForKey(podKey)
			if md == nil {
				t.Fatal("missing mock dockerd before crash")
			}
			oldPID := md.pid
			md.Close()
			env.killFakeProc(oldPID)
			return oldPID
		}

		// Crash #1 and #2 -> Watchdog restarts automatically and serves 200 OK!
		for restartNum := 1; restartNum <= 2; restartNum++ {
			oldPID := crashDaemon()
			env.plugin.RunMaintenanceOnce(time.Now())
			waitForCondition(t, 5*time.Second, fmt.Sprintf("watchdog restart #%d", restartNum), func() bool {
				md := env.dockerdForKey(podKey)
				return md != nil && md.pid != oldPID
			})
			if code, _ := doJSONReq(t, cli, http.MethodGet, "/_ping", nil); code != http.StatusOK {
				t.Fatalf("post-restart #%d /_ping = %d", restartNum, code)
			}
		}

		// Crash #3 within WatchdogWindow -> Watchdog refuses further restart and marks failed!
		crashDaemon()
		env.plugin.RunMaintenanceOnce(time.Now())
		stFailed, err := env.readStatusFile(guestDir)
		if err != nil {
			t.Fatalf("readStatusFile after crash-loop: %v", err)
		}
		if stFailed.State != "failed" || !strings.Contains(stFailed.LastError, "crash-looping") || stFailed.Restarts != 2 {
			t.Fatalf("expected crash-loop failed status, got %+v", stFailed)
		}
		if code, body := doJSONReq(t, cli, http.MethodGet, "/_ping", nil); code != http.StatusServiceUnavailable || !strings.Contains(string(body), "crash-looping") {
			t.Fatalf("request during crash-loop = %d %s, want 503 crash-looping", code, body)
		}

		// Once WatchdogWindow expires, next request recovers cleanly!
		time.Sleep(300 * time.Millisecond)
		if code, _ := doJSONReq(t, cli, http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("recovery after watchdog window expiry = %d, want 200", code)
		}
		metricsText := env.scrapeMetrics(t)
		if !strings.Contains(metricsText, "docker_nri_daemon_restarts_total 2") {
			t.Fatalf("expected daemon_restarts_total=2:\n%s", metricsText)
		}

		env.stopAndRemovePod(pod, ctr)
		env.assertNoOrphanPodState(t, podKey, false)
	})

	t.Run("plugin restart recovery of live/multi/persistent/v0.3 pods + full orphan cleanup", func(t *testing.T) {
		env := newE2EEnv(t)

		// Pod A: live ephemeral Pod with running dockerd.
		podA := &api.PodSandbox{
			Id: "sb-rec-a", Uid: "uid-rec-a", Name: "rec-a", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":     "/run/docker",
				nri.AnnotationLazyStartPrefix + "main": "false",
			},
		}
		keyA, _ := nri.SanitizePodKey(podA.Uid, podA.Id)
		ctrA := &api.Container{Id: "ctr-rec-a", PodSandboxId: podA.Id, Name: "main", Pid: 28101}
		env.addFakeWorkloadProc(28101, "", "", 0, 0, "")
		if _, err := env.createAndStartContainer(podA, ctrA); err != nil {
			t.Fatal(err)
		}
		cliA := newUnixHTTPClient(env.guestSockForKey(keyA), 10*time.Second)
		if code, _ := doJSONReq(t, cliA, http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("Pod A pre-restart /_ping = %d", code)
		}
		pidABefore := env.dockerdForKey(keyA).pid

		// Pod B: live multi-container Pod whose primary dies before restart while sidecar survives!
		podB := &api.PodSandbox{
			Id: "sb-rec-b", Uid: "uid-rec-b", Name: "rec-b", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":        "/run/docker",
				nri.AnnotationMountPrefix + "sidecar":     "/run/sidecar-docker",
				nri.AnnotationLazyStartPrefix + "main":    "false",
				nri.AnnotationLazyStartPrefix + "sidecar": "false",
			},
		}
		keyB, _ := nri.SanitizePodKey(podB.Uid, podB.Id)
		ctrB1 := &api.Container{Id: "ctr-rec-b1", PodSandboxId: podB.Id, Name: "main", Pid: 28102}
		ctrB2 := &api.Container{Id: "ctr-rec-b2", PodSandboxId: podB.Id, Name: "sidecar", Pid: 28103}
		env.addFakeWorkloadProc(28102, "", "", 0, 0, "")
		env.addFakeWorkloadProc(28103, "", "", 0, 0, "")
		if _, err := env.createAndStartContainer(podB, ctrB1); err != nil {
			t.Fatal(err)
		}
		if _, err := env.createAndStartContainer(podB, ctrB2); err != nil {
			t.Fatal(err)
		}
		// Kill Pod B's primary process right before plugin restarts (sidecar stays alive!).
		env.killFakeProc(28102)
		env.unregisterCRIContainer(ctrB1.Id)

		// Pod C: live persistent Pod with persisted bind manifest.
		pvcC := filepath.Join(env.rootDir, "pvc-rec-c")
		_ = os.MkdirAll(pvcC, 0o755)
		podC := &api.PodSandbox{
			Id: "sb-rec-c", Uid: "uid-rec-c", Name: "rec-c", Namespace: "default",
			Annotations: map[string]string{
				nri.AnnotationMountPrefix + "main":     "/run/docker",
				nri.AnnotationDataMountPrefix + "main": "/mnt/data",
				nri.AnnotationLazyStartPrefix + "main": "false",
			},
		}
		keyC, _ := nri.DeterministicPodKey(podC.Namespace, podC.Name)
		ctrC := &api.Container{
			Id: "ctr-rec-c", PodSandboxId: podC.Id, Name: "main", Pid: 28104,
			Mounts: []*api.Mount{{Destination: "/mnt/data", Source: pvcC}},
		}
		env.addFakeWorkloadProc(28104, "", "", 0, 0, "")
		if _, err := env.createAndStartContainer(podC, ctrC); err != nil {
			t.Fatal(err)
		}
		cliC := newUnixHTTPClient(env.guestSockForKey(keyC), 10*time.Second)
		if code, _ := doJSONReq(t, cliC, http.MethodPost, "/containers/create", map[string]any{
			"Image":      "alpine",
			"HostConfig": map[string]any{"Binds": []string{"/persisted-work:/work:ro"}},
		}); code != http.StatusCreated {
			t.Fatalf("Pod C create bind = %d", code)
		}

		// Pod D: legacy v0.3 state.json format (embedded "policy", no policy.json).
		keyD := "legacy-v03-pod"
		privD := filepath.Join(env.runtimeRoot, keyD, "private")
		guestD := filepath.Join(env.runtimeRoot, keyD, "guest")
		dataD := filepath.Join(env.dataRoot, keyD)
		_ = os.MkdirAll(privD, 0o700)
		_ = os.MkdirAll(guestD, 0o755)
		_ = os.MkdirAll(dataD, 0o700)
		dSockD := filepath.Join(privD, "daemon.sock")
		pidD := 28105
		env.addFakeWorkloadProc(pidD, "", "", 0, 0, "")
		daemonD, err := startMockDockerd(dSockD, 28199)
		if err != nil {
			t.Fatal(err)
		}
		env.procMu.Lock()
		env.alivePIDs[28199] = true
		env.procMu.Unlock()
		env.daemonMu.Lock()
		env.daemons[dSockD] = daemonD
		env.daemonMu.Unlock()
		podD := &api.PodSandbox{Id: "sb-rec-d", Uid: keyD, Name: "rec-d", Namespace: "default"}
		env.registerCRI(podD, nil)
		legacyJSON, _ := json.Marshal(map[string]any{
			"dockerdPid": 28199,
			"daemonSock": dSockD,
			"guestSock":  filepath.Join(guestD, "docker.sock"),
			"policy": map[string]any{
				"podKey":        keyD,
				"podNamespace":  "default",
				"podName":       "rec-d",
				"sandboxId":     "sb-rec-d",
				"containerName": "main",
				"workloadPid":   pidD,
				"mountPath":     "/run/docker",
				"guestDir":      guestD,
				"privateDir":    privD,
				"bindsDir":      filepath.Join(privD, "binds"),
				"dataDir":       dataD,
			},
		})
		if err := os.WriteFile(filepath.Join(privD, "state.json"), legacyJSON, 0o600); err != nil {
			t.Fatal(err)
		}

		// Orphan E: dead ephemeral Pod missed during offline window + seeded containerd NS + dockerd.pid!
		keyE := "orphan-ephem-e"
		privE := filepath.Join(env.runtimeRoot, keyE, "private")
		dataE := filepath.Join(env.dataRoot, keyE)
		_ = os.MkdirAll(privE, 0o700)
		_ = os.MkdirAll(dataE, 0o700)
		_ = os.WriteFile(filepath.Join(privE, "dockerd.pid"), []byte(strconv.Itoa(28299)+"\n"), 0o600)
		env.procMu.Lock()
		env.alivePIDs[28299] = true
		env.procMu.Unlock()
		nsE := nri.ContainerdNamespace(keyE)
		env.ctrd.SeedNamespace(nsE, &mockContainerdNS{Containers: []string{"orphan-c"}})
		polE, _ := json.Marshal(nri.Policy{
			PodKey: keyE, PodNamespace: "default", PodName: "dead-e",
			WorkloadPID: 28201, PrivateDir: privE, DataDir: dataE,
		})
		stE, _ := json.Marshal(nri.PodState{PodKey: keyE, NeverSpawned: false})
		_ = os.WriteFile(filepath.Join(privE, "policy.json"), polE, 0o600)
		_ = os.WriteFile(filepath.Join(privE, "state.json"), stE, 0o600)

		// Orphan F: dead persistent Pod -> runtime dir & NS purged, persistent marker PRESERVED!
		keyF, _ := nri.DeterministicPodKey("default", "dead-persist-f")
		privF := filepath.Join(env.runtimeRoot, keyF, "private")
		dataF := filepath.Join(env.dataRoot, keyF)
		_ = os.MkdirAll(privF, 0o700)
		_ = os.MkdirAll(dataF, 0o700)
		markerF := filepath.Join(dataF, "user-pvc.keep")
		_ = os.WriteFile(markerF, []byte("precious"), 0o644)
		nsF := nri.ContainerdNamespace(keyF)
		env.ctrd.SeedNamespace(nsF, &mockContainerdNS{Images: []string{"old-img"}})
		polF, _ := json.Marshal(nri.Policy{
			PodKey: keyF, PodNamespace: "default", PodName: "dead-persist-f",
			WorkloadPID: 28202, PrivateDir: privF, DataDir: dataF, PersistentData: true,
		})
		stF, _ := json.Marshal(nri.PodState{PodKey: keyF, NeverSpawned: false})
		_ = os.WriteFile(filepath.Join(privF, "policy.json"), polF, 0o600)
		_ = os.WriteFile(filepath.Join(privF, "state.json"), stF, 0o600)

		// Orphan G: stray containerd namespace with no disk state.
		env.ctrd.SeedNamespace("docker-nri-stray-ns", &mockContainerdNS{Containers: []string{"stray"}})

		// Perform full Plugin restart!
		spawnsBefore := env.spawnCount.Load()
		stagesBefore := env.stageCount.Load()
		env.RestartPlugin(t)

		// 1. Pod A recovered seamlessly with SAME running dockerd (no respawn!).
		if code, _ := doJSONReq(t, newUnixHTTPClient(env.guestSockForKey(keyA), 5*time.Second), http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("Pod A post-restart /_ping = %d", code)
		}
		if env.dockerdForKey(keyA).pid != pidABefore {
			t.Fatalf("Pod A dockerd PID changed across restart: %d -> %d", pidABefore, env.dockerdForKey(keyA).pid)
		}
		if env.spawnCount.Load() != spawnsBefore {
			t.Fatalf("restart unexpectedly respawned live daemons: %d -> %d", spawnsBefore, env.spawnCount.Load())
		}

		// 2. Pod B promoted surviving sidecar and serves traffic on sidecar socket!
		sideSockB := filepath.Join(env.runtimeRoot, keyB, "guest-sidecar", "docker.sock")
		if code, _ := doJSONReq(t, newUnixHTTPClient(sideSockB, 5*time.Second), http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("Pod B sidecar post-restart /_ping = %d", code)
		}

		// 3. Pod C recovered and restaged persisted binds!
		if code, _ := doJSONReq(t, newUnixHTTPClient(env.guestSockForKey(keyC), 5*time.Second), http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("Pod C post-restart /_ping = %d", code)
		}
		if env.stageCount.Load() <= stagesBefore {
			t.Fatalf("Pod C persisted binds were not restaged across restart")
		}

		// 4. Legacy v0.3 Pod D recovered and serves traffic!
		if code, _ := doJSONReq(t, newUnixHTTPClient(filepath.Join(guestD, "docker.sock"), 5*time.Second), http.MethodGet, "/_ping", nil); code != http.StatusOK {
			t.Fatalf("Legacy v0.3 Pod D post-restart /_ping = %d", code)
		}

		// 5. Orphan E completely purged (runtime dir, data dir, containerd NS, dockerd.pid killed)!
		env.assertNoOrphanPodState(t, keyE, false)
		env.daemonMu.Lock()
		killedFilePID := false
		for _, tp := range env.terminatedPIDs {
			if tp == 28299 {
				killedFilePID = true
				break
			}
		}
		env.daemonMu.Unlock()
		if !killedFilePID {
			t.Fatal("orphan dockerd.pid=28299 was not terminated during orphan sweep")
		}

		// 6. Orphan F runtime dir & NS purged, persistent PVC marker PRESERVED!
		env.assertNoOrphanPodState(t, keyF, true)
		if got, err := os.ReadFile(markerF); err != nil || string(got) != "precious" {
			t.Fatalf("persistent orphan F data destroyed: got=%q err=%v", got, err)
		}

		// 7. Stray containerd namespace swept & orphan metrics recorded!
		if env.ctrd.HasNamespace("docker-nri-stray-ns") {
			t.Fatal("stray containerd namespace docker-nri-stray-ns was not swept on restart")
		}
		metricsText := env.scrapeMetrics(t)
		if !strings.Contains(metricsText, "docker_nri_orphan_cleanups_total 3") {
			t.Fatalf("expected orphan_cleanups_total=3 (E + F + stray NS):\n%s", metricsText)
		}

		// Cleanly tear down all surviving Pods and verify zero residual state!
		env.stopAndRemovePod(podA, ctrA)
		env.stopAndRemovePod(podB, ctrB2)
		env.stopAndRemovePod(podC, ctrC)
		env.stopAndRemovePod(podD)
		env.assertNoOrphanPodState(t, keyA, false)
		env.assertNoOrphanPodState(t, keyB, false)
		env.assertNoOrphanPodState(t, keyC, true)
		env.assertNoOrphanPodState(t, keyD, false)
		if len(env.plugin.MetricsSnapshot().Pods) != 0 {
			t.Fatalf("expected 0 remaining tracked pods, got %+v", env.plugin.MetricsSnapshot().Pods)
		}
	})
}
