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
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/api"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestE2EPositiveEphemeralLazyLifecycleAndContracts(t *testing.T) {
	env := newE2EEnv(t, withConfigMutator(func(rc *nri.RuntimeConfig) {
		rc.Logging.DockerdLogMaxBytes = 256
		rc.Logging.DockerdLogTailBytes = 64
		rc.Storage.DefaultLimit = "10Gi"
		rc.Storage.MaxLimit = "50Gi"
	}))

	// Verify health & readiness endpoints right after NRI Synchronize.
	if code := env.httpStatus(env.healthAddr + "/healthz"); code != http.StatusOK {
		t.Fatalf("/healthz = %d, want 200", code)
	}
	if code := env.httpStatus(env.healthAddr + "/readyz"); code != http.StatusOK {
		t.Fatalf("/readyz = %d, want 200", code)
	}
	if code := env.httpStatus(env.healthAddr + "/metrics"); code != http.StatusNotFound {
		t.Fatalf("health server /metrics = %d, want 404 (metrics must stay separated)", code)
	}

	podUID := "ephem-uid-001"
	podKey, err := nri.SanitizePodKey(podUID, "sb-ephem-1")
	if err != nil {
		t.Fatal(err)
	}
	podCg := "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podephem001.slice"
	ctrCg := podCg + "/cri-containerd-main001.scope"
	pauseCg := podCg + "/cri-containerd-pause.scope"
	env.setupFakePodCgroup(podCg, ctrCg, 4<<30, "200000 100000", 2048)
	if err := os.MkdirAll(filepath.Join(env.cgroupRoot, strings.TrimPrefix(pauseCg, "/")), 0o755); err != nil {
		t.Fatal(err)
	}

	sbPID := 21001
	ctrPID := 21002
	env.addFakeWorkloadProc(sbPID, podCg, pauseCg, 0, 0, "")
	env.addFakeWorkloadProc(ctrPID, podCg, ctrCg, 0, 0, "127.0.0.1 localhost\n10.96.0.10 api.internal\n")

	// Seed containerd snapshot + content usage to test quota measurement and leaves-first purge.
	ns := nri.ContainerdNamespace(podKey)
	env.ctrd.SeedNamespace(ns, &mockContainerdNS{
		Tasks:      map[string]uint32{"t-1": 99999},
		Containers: []string{"t-1"},
		Leases:     []string{"lease-1"},
		Images:     []string{"docker.io/library/alpine:latest"},
		Snapshots: []mockSnapshotInfo{
			{Name: "base", Parent: ""},
			{Name: "mid", Parent: "base"},
			{Name: "leaf", Parent: "mid"},
		},
		Usage: map[string]int64{
			"base": 4 << 20,
			"mid":  2 << 20,
			"leaf": 1 << 20,
		},
		Content: map[string]int64{
			"sha256:aaa": 3 << 20,
		},
	})
	env.ctrd.SeedNamespace(ns+"-p", &mockContainerdNS{})
	env.ctrd.SeedNamespace(ns+"_history", &mockContainerdNS{})

	pod := &api.PodSandbox{
		Id:        "sb-ephem-1",
		Uid:       podUID,
		Name:      "dev-ephem-pod",
		Namespace: "default",
		Pid:       uint32(sbPID),
		Annotations: map[string]string{
			nri.AnnotationMountPrefix + "main":        "/run/docker",
			nri.AnnotationStorageLimitPrefix + "main": "10Gi",
			nri.AnnotationLazyStartPrefix + "main":    "true",
			nri.AnnotationIdleTimeoutPrefix + "main":  "2s",
		},
	}
	ctr := &api.Container{
		Id:           "ctr-ephem-main",
		PodSandboxId: pod.Id,
		Name:         "main",
		Pid:          uint32(ctrPID),
		Env:          []string{"PATH=/usr/bin:/bin"},
	}

	adj, err := env.createAndStartContainer(pod, ctr)
	if err != nil {
		t.Fatalf("createAndStartContainer: %v", err)
	}

	// Verify ContainerAdjustment contract: mounts & env.
	mountByDst := map[string]*api.Mount{}
	for _, m := range adj.GetMounts() {
		mountByDst[m.GetDestination()] = m
	}
	for _, wantDst := range []string{"/run/docker", "/run/docker/bin", "/run/docker/cli-plugins", "/run/docker/cgroup"} {
		m, ok := mountByDst[wantDst]
		if !ok {
			t.Fatalf("missing injected mount %q in adjustment: %+v", wantDst, adj.GetMounts())
		}
		if wantDst == "/run/docker" {
			for _, opt := range []string{"rw", "nosuid", "nodev", "noexec"} {
				if !slices.Contains(m.GetOptions(), opt) {
					t.Fatalf("guest mount options %v missing %q", m.GetOptions(), opt)
				}
			}
		} else {
			if !slices.Contains(m.GetOptions(), "ro") {
				t.Fatalf("mount %q options %v missing ro", wantDst, m.GetOptions())
			}
		}
	}
	envMap := map[string]string{}
	for _, kv := range adj.GetEnv() {
		envMap[kv.GetKey()] = kv.GetValue()
	}
	if envMap["DOCKER_HOST"] != "unix:///run/docker/docker.sock" {
		t.Fatalf("DOCKER_HOST = %q", envMap["DOCKER_HOST"])
	}
	if envMap["DOCKER_NRI_CLI_PLUGINS_DIR"] != "/run/docker/cli-plugins" {
		t.Fatalf("DOCKER_NRI_CLI_PLUGINS_DIR = %q", envMap["DOCKER_NRI_CLI_PLUGINS_DIR"])
	}
	if !strings.HasPrefix(envMap["PATH"], "/run/docker/bin:") {
		t.Fatalf("PATH = %q, want /run/docker/bin prefix", envMap["PATH"])
	}

	// Lazy-start contract: status.json must be idle and dockerd not spawned yet.
	guestDir := filepath.Join(env.runtimeRoot, podKey, "guest")
	st, err := env.readStatusFile(guestDir)
	if err != nil {
		t.Fatalf("readStatusFile: %v", err)
	}
	if st.State != "idle" || st.Mode != "ephemeral" || !st.LazyStart || st.DockerdAlive {
		t.Fatalf("unexpected idle status.json: %+v", st)
	}
	if env.spawnCount.Load() != 0 {
		t.Fatalf("spawnCount = %d during lazy-start idle, want 0", env.spawnCount.Load())
	}

	// Prometheus metrics reflect 1 idle ephemeral pod and 0 active daemons.
	metricsText := env.scrapeMetrics(t)
	if !strings.Contains(metricsText, `docker_nri_active_pods{mode="ephemeral",state="idle"} 1`) {
		t.Fatalf("metrics missing idle pod gauge:\n%s", metricsText)
	}
	if !strings.Contains(metricsText, `docker_nri_active_daemons 0`) {
		t.Fatalf("metrics missing active_daemons=0:\n%s", metricsText)
	}

	// First Docker API call (GET /info) transparently wakes dockerd (trigger=lazy).
	cli := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)
	code, rawInfo := doJSONReq(t, cli, http.MethodGet, "/v1.45/info", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /info = %d body=%s", code, rawInfo)
	}
	if env.spawnCount.Load() != 1 {
		t.Fatalf("spawnCount = %d after lazy wake, want 1", env.spawnCount.Load())
	}

	var info map[string]any
	if err := json.Unmarshal(rawInfo, &info); err != nil {
		t.Fatalf("unmarshal /info: %v", err)
	}
	if int64(info["MemTotal"].(float64)) != 4<<30 {
		t.Fatalf("info.MemTotal = %v, want %d", info["MemTotal"], int64(4<<30))
	}
	if int(info["NCPU"].(float64)) != 2 {
		t.Fatalf("info.NCPU = %v, want 2", info["NCPU"])
	}
	if info["Name"] != "dev-ephem-pod" {
		t.Fatalf("info.Name = %v, want dev-ephem-pod", info["Name"])
	}
	if info["DockerRootDir"] != "/var/lib/docker" {
		t.Fatalf("info.DockerRootDir = %v, want /var/lib/docker", info["DockerRootDir"])
	}
	// Warnings containing docker-nri or kubepods must be stripped.
	for _, w := range info["Warnings"].([]any) {
		ws := w.(string)
		if strings.Contains(ws, "docker-nri") || strings.Contains(ws, "kubepods") {
			t.Fatalf("unsanitized host warning leaked in /info: %q", ws)
		}
	}
	// DriverStatus must expose Quota Mode/Used/Limit/Available.
	dsRaw, _ := json.Marshal(info["DriverStatus"])
	for _, want := range []string{"Quota Mode", "ephemeral", "Quota Used", "10.00 MiB", "Quota Limit", "10.00 GiB", "Quota Available"} {
		if !strings.Contains(string(dsRaw), want) {
			t.Fatalf("DriverStatus missing %q: %s", want, dsRaw)
		}
	}

	// Verify quota.json and status.json contracts.
	qs, err := env.readQuotaFile(guestDir)
	if err != nil {
		t.Fatalf("readQuotaFile: %v", err)
	}
	if qs.Mode != "ephemeral" || qs.UsedBytes != 10<<20 || qs.LimitBytes != 10<<30 || qs.AvailableBytes != (10<<30)-(10<<20) {
		t.Fatalf("unexpected quota.json: %+v", qs)
	}
	waitForCondition(t, 3*time.Second, "status.json becomes ready", func() bool {
		s, err := env.readStatusFile(guestDir)
		return err == nil && s.State == "ready" && s.DockerdAlive && s.DockerdPID > 1
	})

	// Write cgroup activity counters and run maintenance to verify activity.json contract.
	env.writeDockerCgroupActivity(podCg, 50000, 12000, 4096, 8192)
	env.plugin.RunMaintenanceOnce(time.Now())
	act, err := env.readActivityFile(guestDir)
	if err != nil {
		t.Fatalf("readActivityFile: %v", err)
	}
	if act.CPUUsec != 62000 || act.IOBytes != 12288 || act.LastAPIAt == "" || act.UpdatedAt == "" {
		t.Fatalf("unexpected activity.json: %+v", act)
	}

	// Test POST /containers/create rewriting, bind staging, log-opt max-size=10m, exec, update, archive, delete.
	createPayload := map[string]any{
		"Image":      "alpine:latest",
		"WorkingDir": "/app",
		"HostConfig": map[string]any{
			"Privileged":  true,
			"SecurityOpt": []string{"seccomp=unconfined"},
			"CapAdd":      []string{"SYS_ADMIN", "NET_BIND_SERVICE"},
			"OomScoreAdj": -500,
			"ShmSize":     int64(99 << 30),
			"LogConfig": map[string]any{
				"Type": "json-file",
				"Config": map[string]string{
					"max-size": "10m",
					"max-file": "3",
				},
			},
			"Sysctls": map[string]string{
				"net.ipv4.ip_local_port_range": "1024 65535",
			},
			"Binds": []string{"/workspace:/data:rw"},
			"Mounts": []map[string]any{
				{"Type": "bind", "Source": "/cache", "Target": "/cache", "ReadOnly": true},
			},
		},
	}
	code, createResp := doJSONReq(t, cli, http.MethodPost, "/v1.45/containers/create", createPayload)
	if code != http.StatusCreated {
		t.Fatalf("POST /containers/create = %d body=%s", code, createResp)
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.Unmarshal(createResp, &created); err != nil || created.ID == "" {
		t.Fatalf("unexpected create response: %s", createResp)
	}
	if env.stagedBindCount() != 2 {
		t.Fatalf("stagedBindCount = %d, want 2", env.stagedBindCount())
	}

	md := env.dockerdForKey(podKey)
	recCtr := md.Container(created.ID)
	if recCtr == nil {
		t.Fatalf("mock dockerd missing created container %s", created.ID)
	}
	hc := recCtr.CreateBody["HostConfig"].(map[string]any)
	if hc["Privileged"] != false {
		t.Fatalf("Privileged not forced false: %v", hc["Privileged"])
	}
	if _, hasSec := hc["SecurityOpt"]; hasSec {
		t.Fatalf("SecurityOpt should have been stripped: %v", hc["SecurityOpt"])
	}
	if hc["Runtime"] != "docker-nri-runc" {
		t.Fatalf("Runtime = %v, want docker-nri-runc", hc["Runtime"])
	}
	if hc["CgroupnsMode"] != "private" {
		t.Fatalf("CgroupnsMode = %v, want private", hc["CgroupnsMode"])
	}
	if int(hc["OomScoreAdj"].(float64)) != 100 {
		t.Fatalf("OomScoreAdj = %v, want 100 (clamped to workload floor)", hc["OomScoreAdj"])
	}
	if int64(hc["ShmSize"].(float64)) != 4<<30 {
		t.Fatalf("ShmSize = %v, want 4GiB", hc["ShmSize"])
	}
	if caps, _ := hc["CapAdd"].([]any); len(caps) != 1 || caps[0] != "NET_BIND_SERVICE" {
		t.Fatalf("CapAdd = %v, want [NET_BIND_SERVICE]", hc["CapAdd"])
	}
	if eh, _ := hc["ExtraHosts"].([]any); !slices.Contains(eh, any("api.internal:10.96.0.10")) {
		t.Fatalf("ExtraHosts = %v, missing Pod /etc/hosts entry", eh)
	}
	bindsDir := filepath.Join(env.runtimeRoot, podKey, "private", "binds")
	if b, _ := hc["Binds"].([]any); len(b) != 1 || !strings.HasPrefix(b[0].(string), bindsDir) {
		t.Fatalf("rewritten Binds = %v, want prefix %s", b, bindsDir)
	}

	// Start container -> idle timeout must NOT stop dockerd while a container is running.
	code, _ = doJSONReq(t, cli, http.MethodPost, "/v1.45/containers/"+created.ID+"/start", nil)
	if code != http.StatusNoContent {
		t.Fatalf("start container = %d, want 204", code)
	}
	env.plugin.RunMaintenanceOnce(time.Now().Add(10 * time.Second))
	if st2, _ := env.readStatusFile(guestDir); st2.State != "ready" {
		t.Fatalf("daemon idle-stopped while inner container was running: %+v", st2)
	}

	// Exec strips Privileged=true; Update clamps limits; Archive allowed on non-bind path.
	code, _ = doJSONReq(t, cli, http.MethodPost, "/v1.45/containers/"+created.ID+"/exec", map[string]any{
		"Cmd": []string{"id"}, "Privileged": true,
	})
	if code != http.StatusCreated {
		t.Fatalf("exec create = %d, want 201", code)
	}
	if len(recCtr.ExecBodies) != 1 || recCtr.ExecBodies[0]["Privileged"] != false {
		t.Fatalf("exec Privileged not forced false: %+v", recCtr.ExecBodies)
	}
	code, _ = doJSONReq(t, cli, http.MethodPost, "/v1.45/containers/"+created.ID+"/update", map[string]any{
		"Memory": int64(99 << 30), "PidsLimit": int64(999999),
	})
	if code != http.StatusOK {
		t.Fatalf("container update = %d, want 200", code)
	}
	if int64(recCtr.UpdateBody["Memory"].(float64)) != 4<<30 || int64(recCtr.UpdateBody["PidsLimit"].(float64)) != 2048 {
		t.Fatalf("update limits not clamped: %+v", recCtr.UpdateBody)
	}
	code, archBody := doJSONReq(t, cli, http.MethodGet, "/v1.45/containers/"+created.ID+"/archive?path=/app/ok.txt", nil)
	if code != http.StatusOK || string(archBody) != "ARCHIVE-OK" {
		t.Fatalf("allowed archive GET = %d %q", code, archBody)
	}

	// Stop & delete container -> staged binds must be reconciled and unmounted back to 0.
	code, _ = doJSONReq(t, cli, http.MethodPost, "/v1.45/containers/"+created.ID+"/stop", nil)
	if code != http.StatusNoContent {
		t.Fatalf("stop container = %d", code)
	}
	code, _ = doJSONReq(t, cli, http.MethodDelete, "/v1.45/containers/"+created.ID, nil)
	if code != http.StatusNoContent {
		t.Fatalf("delete container = %d", code)
	}
	waitForCondition(t, 3*time.Second, "staged binds unmounted after container delete", func() bool {
		return env.stagedBindCount() == 0
	})

	// Test dockerd.log rotation via maintenance pass.
	logPath := filepath.Join(env.runtimeRoot, podKey, "private", "dockerd.log")
	oversizeLog := strings.Repeat("dockerd-line-0123456789\n", 20)
	if err := os.WriteFile(logPath, []byte(oversizeLog), 0o600); err != nil {
		t.Fatal(err)
	}
	env.plugin.RunMaintenanceOnce(time.Now())
	rotated, err := os.ReadFile(logPath + ".1")
	if err != nil || len(rotated) == 0 || len(rotated) > 64 {
		t.Fatalf("dockerd.log.1 after rotation: len=%d err=%v", len(rotated), err)
	}
	curLog, _ := os.ReadFile(logPath)
	if len(curLog) != 0 {
		t.Fatalf("dockerd.log should be truncated in place after rotation, got %d bytes", len(curLog))
	}

	// Idle auto-stop triggers once no running containers and idle-timeout elapsed.
	env.plugin.RunMaintenanceOnce(time.Now().Add(10 * time.Second))
	stIdle, err := env.readStatusFile(guestDir)
	if err != nil {
		t.Fatalf("readStatusFile after idle stop: %v", err)
	}
	if stIdle.State != "idle" || stIdle.DockerdAlive {
		t.Fatalf("expected idle state after idle stop, got %+v", stIdle)
	}
	actIdle, _ := env.readActivityFile(guestDir)
	if actIdle.ActiveRequests != 0 {
		t.Fatalf("expected ActiveRequests=0 after idle stop, got %+v", actIdle)
	}

	// Transparent re-wake after idle stop.
	code, pingBody := doJSONReq(t, cli, http.MethodGet, "/_ping", nil)
	if code != http.StatusOK || string(pingBody) != "OK" {
		t.Fatalf("GET /_ping after idle stop = %d %q", code, pingBody)
	}
	if env.spawnCount.Load() != 2 {
		t.Fatalf("spawnCount = %d after re-wake, want 2", env.spawnCount.Load())
	}

	// Check metrics & audit log contracts before teardown.
	metricsText = env.scrapeMetrics(t)
	for _, wantMetric := range []string{
		`docker_nri_daemon_spawns_total{trigger="lazy",result="ok"} 2`,
		`docker_nri_daemon_idle_stops_total 1`,
		`docker_nri_nri_callback_total{callback="CreateContainer",result="ok"} 1`,
		`docker_nri_proxy_requests_total{method="POST",status_class="2xx"}`,
	} {
		if !strings.Contains(metricsText, wantMetric) {
			t.Fatalf("metrics missing %q:\n%s", wantMetric, metricsText)
		}
	}
	auditEvents := env.auditBuf.Events()
	seenAudit := map[string]bool{}
	for _, ev := range auditEvents {
		if actName, ok := ev["action"].(string); ok {
			seenAudit[actName] = true
		}
	}
	for _, wantEv := range []string{"pod_admission", "daemon_spawn", "container_create", "container_exec", "daemon_idle"} {
		if !seenAudit[wantEv] {
			t.Fatalf("missing audit action %q in %v", wantEv, seenAudit)
		}
	}

	// Teardown Pod -> verify complete cleanup with zero orphans and leaves-first snapshot deletion.
	env.stopAndRemovePod(pod, ctr)
	env.assertNoOrphanPodState(t, podKey, false)
	delOrder := env.ctrd.SnapshotDeleteOrder()
	if !slices.Equal(delOrder, []string{"leaf", "mid", "base"}) {
		t.Fatalf("containerd snapshot delete order = %v, want [leaf mid base]", delOrder)
	}
	if len(env.plugin.MetricsSnapshot().Pods) != 0 {
		t.Fatalf("expected 0 tracked pods after teardown, got %+v", env.plugin.MetricsSnapshot().Pods)
	}
}

func TestE2EPositivePersistentDataMountAndRecreate(t *testing.T) {
	env := newE2EEnv(t)

	podKey, err := nri.DeterministicPodKey("prod", "stateful-devbox")
	if err != nil {
		t.Fatal(err)
	}
	podCg := "/kubepods.slice/kubepods-burstable-podpersist.slice"
	ctrCg := podCg + "/cri-containerd-main.scope"
	env.setupFakePodCgroup(podCg, ctrCg, 2<<30, "100000 100000", 1024)
	pvcSrc := filepath.Join(env.rootDir, "kubelet-pvc-vol")
	if err := os.MkdirAll(pvcSrc, 0o755); err != nil {
		t.Fatal(err)
	}

	// Pod 1: create with data-mount PVC.
	pid1 := 22001
	env.addFakeWorkloadProc(pid1, podCg, ctrCg, 0, 0, "")
	pod1 := &api.PodSandbox{
		Id:        "sb-persist-1",
		Uid:       "uid-persist-1",
		Name:      "stateful-devbox",
		Namespace: "prod",
		Annotations: map[string]string{
			nri.AnnotationMountPrefix + "main":     "/run/docker",
			nri.AnnotationDataMountPrefix + "main": "/mnt/docker-data",
			nri.AnnotationLazyStartPrefix + "main": "false",
		},
	}
	ctr1 := &api.Container{
		Id:           "ctr-persist-1",
		PodSandboxId: pod1.Id,
		Name:         "main",
		Pid:          uint32(pid1),
		Mounts: []*api.Mount{
			{Destination: "/mnt/docker-data", Source: pvcSrc, Type: "bind"},
		},
	}
	adj, err := env.createAndStartContainer(pod1, ctr1)
	if err != nil {
		t.Fatalf("Pod 1 createAndStartContainer: %v", err)
	}

	// Verify data-mount was stripped and <mount>/storage injected RO.
	removedDataMount := false
	for _, m := range adj.GetMounts() {
		if m.GetDestination() == "/run/docker/storage" && slices.Contains(m.GetOptions(), "ro") {
			removedDataMount = true
		}
	}
	if !removedDataMount {
		t.Fatalf("expected /run/docker/storage RO mount in adjustment: %+v", adj.GetMounts())
	}

	// Eager start should spawn dockerd immediately.
	cli1 := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)
	code, infoRaw := doJSONReq(t, cli1, http.MethodGet, "/info", nil)
	if code != http.StatusOK || !strings.Contains(string(infoRaw), `"persistent"`) {
		t.Fatalf("persistent GET /info = %d %s", code, infoRaw)
	}

	// Create container with a bind mount so .docker-nri-binds.json is written into persistent DataDir.
	code, _ = doJSONReq(t, cli1, http.MethodPost, "/containers/create", map[string]any{
		"Image": "ubuntu:24.04",
		"HostConfig": map[string]any{
			"Binds": []string{"/workspace/project:/code:ro"},
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("persistent container create = %d", code)
	}
	dataDir := filepath.Join(env.dataRoot, podKey)
	markerFile := filepath.Join(dataDir, "persisted-image-layer.marker")
	if err := os.WriteFile(markerFile, []byte("keep-me"), 0o644); err != nil {
		t.Fatal(err)
	}
	bindsManifest := filepath.Join(dataDir, nri.PersistedBindsFilename)
	if raw, err := os.ReadFile(bindsManifest); err != nil || !strings.Contains(string(raw), "/workspace/project") {
		t.Fatalf("missing persisted binds manifest %s: raw=%q err=%v", bindsManifest, raw, err)
	}

	// Tear down Pod 1 -> runtime dir removed, persistent data & binds manifest MUST survive!
	env.stopAndRemovePod(pod1, ctr1)
	env.assertNoOrphanPodState(t, podKey, true)
	if got, err := os.ReadFile(markerFile); err != nil || string(got) != "keep-me" {
		t.Fatalf("persistent marker file lost on teardown: got=%q err=%v", got, err)
	}

	// Recreate Pod 2 with same namespace/name and NEW SandboxID/UID -> restages persisted binds!
	prevStages := env.stageCount.Load()
	pid2 := 22002
	env.addFakeWorkloadProc(pid2, podCg, ctrCg, 0, 0, "")
	pod2 := &api.PodSandbox{
		Id:        "sb-persist-2",
		Uid:       "uid-persist-2",
		Name:      "stateful-devbox",
		Namespace: "prod",
		Annotations: map[string]string{
			nri.AnnotationMountPrefix + "main":     "/run/docker",
			nri.AnnotationDataMountPrefix + "main": "/mnt/docker-data",
			nri.AnnotationLazyStartPrefix + "main": "false",
		},
	}
	ctr2 := &api.Container{
		Id:           "ctr-persist-2",
		PodSandboxId: pod2.Id,
		Name:         "main",
		Pid:          uint32(pid2),
		Mounts: []*api.Mount{
			{Destination: "/mnt/docker-data", Source: pvcSrc, Type: "bind"},
		},
	}
	if _, err := env.createAndStartContainer(pod2, ctr2); err != nil {
		t.Fatalf("Pod 2 createAndStartContainer: %v", err)
	}
	cli2 := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)
	code, _ = doJSONReq(t, cli2, http.MethodGet, "/_ping", nil)
	if code != http.StatusOK {
		t.Fatalf("Pod 2 /_ping = %d, want 200", code)
	}
	waitForCondition(t, 3*time.Second, "persisted binds restaged on Pod 2", func() bool {
		return env.stageCount.Load() > prevStages
	})
	if got, err := os.ReadFile(markerFile); err != nil || string(got) != "keep-me" {
		t.Fatalf("persistent marker missing in Pod 2: got=%q err=%v", got, err)
	}

	env.stopAndRemovePod(pod2, ctr2)
	env.assertNoOrphanPodState(t, podKey, true)
	if _, err := os.Stat(markerFile); err != nil {
		t.Fatalf("persistent marker must survive Pod 2 teardown: %v", err)
	}
}

func TestE2EPositiveMultiContainerSharedPodAndInPlaceResize(t *testing.T) {
	env := newE2EEnv(t, withConfigMutator(func(rc *nri.RuntimeConfig) {
		rc.Policy.MaxContainersPerPod = 2
	}))

	podUID := "multi-uid-001"
	podKey, err := nri.SanitizePodKey(podUID, "sb-multi-1")
	if err != nil {
		t.Fatal(err)
	}
	podCg := "/kubepods.slice/kubepods-burstable-podmulti.slice"
	ctrMainCg := podCg + "/cri-containerd-main.scope"
	ctrSideCg := podCg + "/cri-containerd-sidecar.scope"
	env.setupFakePodCgroup(podCg, ctrMainCg, 2<<30, "100000 100000", 1024)
	env.setupFakePodCgroup(podCg, ctrSideCg, 2<<30, "100000 100000", 1024)
	// Pod-level ceiling is 8GiB / 4 cores so multi-container sum (2+2=4GiB, 1+1=2 cores) fits cleanly.
	podDir := filepath.Join(env.cgroupRoot, strings.TrimPrefix(podCg, "/"))
	_ = os.WriteFile(filepath.Join(podDir, "memory.max"), []byte("8589934592\n"), 0o644)
	_ = os.WriteFile(filepath.Join(podDir, "cpu.max"), []byte("400000 100000\n"), 0o644)

	pidMain := 23001
	pidSide := 23002
	env.addFakeWorkloadProc(pidMain, podCg, ctrMainCg, 1000, 1000, "")
	env.addFakeWorkloadProc(pidSide, podCg, ctrSideCg, 0, 0, "")

	pod := &api.PodSandbox{
		Id:        "sb-multi-1",
		Uid:       podUID,
		Name:      "multi-pod",
		Namespace: "default",
		Annotations: map[string]string{
			nri.AnnotationMountPrefix + "main":          "/run/docker",
			nri.AnnotationIdleTimeoutPrefix + "main":    "2s",
			nri.AnnotationMountPrefix + "sidecar":       "/run/sidecar-docker",
			nri.AnnotationSocketModePrefix + "sidecar":  "0600",
			nri.AnnotationIdleTimeoutPrefix + "sidecar": "off",
		},
	}
	ctrMain := &api.Container{
		Id:           "ctr-multi-main",
		PodSandboxId: pod.Id,
		Name:         "main",
		Pid:          uint32(pidMain),
		User:         &api.User{Uid: 1000, Gid: 1000},
	}
	ctrSide := &api.Container{
		Id:           "ctr-multi-sidecar",
		PodSandboxId: pod.Id,
		Name:         "sidecar",
		Pid:          uint32(pidSide),
	}

	if _, err := env.createAndStartContainer(pod, ctrMain); err != nil {
		t.Fatalf("create main: %v", err)
	}
	if _, err := env.createAndStartContainer(pod, ctrSide); err != nil {
		t.Fatalf("create sidecar: %v", err)
	}

	mainSock := filepath.Join(env.runtimeRoot, podKey, "guest", "docker.sock")
	sideSock := filepath.Join(env.runtimeRoot, podKey, "guest-sidecar", "docker.sock")

	// Verify socket permissions: sidecar explicit 0600.
	if fi, err := os.Stat(sideSock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("sidecar socket mode = %o (err=%v), want 0600", fi.Mode().Perm(), err)
	}

	cliMain := newUnixHTTPClient(mainSock, 10*time.Second)
	cliSide := newUnixHTTPClient(sideSock, 10*time.Second)

	// Wake via main, verify sidecar shares the exact same dockerd (spawnCount stays 1).
	code, _ := doJSONReq(t, cliMain, http.MethodGet, "/info", nil)
	if code != http.StatusOK {
		t.Fatalf("main /info = %d", code)
	}
	code, _ = doJSONReq(t, cliSide, http.MethodGet, "/_ping", nil)
	if code != http.StatusOK {
		t.Fatalf("sidecar /_ping = %d", code)
	}
	if env.spawnCount.Load() != 1 {
		t.Fatalf("expected 1 shared dockerd spawn for multi-container pod, got %d", env.spawnCount.Load())
	}

	// Verify quota.json written to BOTH guest directories.
	for _, gd := range []string{filepath.Dir(mainSock), filepath.Dir(sideSock)} {
		if _, err := env.readQuotaFile(gd); err != nil {
			t.Fatalf("missing quota.json in %s: %v", gd, err)
		}
	}

	// Mutual forbidden bind prefixes: main cannot bind sidecar's mount path and vice versa.
	code, _ = doJSONReq(t, cliMain, http.MethodPost, "/containers/create", map[string]any{
		"Image":      "alpine",
		"HostConfig": map[string]any{"Binds": []string{"/run/sidecar-docker:/leak:ro"}},
	})
	if code != http.StatusBadRequest && code != http.StatusForbidden {
		t.Fatalf("main binding sidecar mount path should be rejected, got %d", code)
	}
	code, _ = doJSONReq(t, cliSide, http.MethodPost, "/containers/create", map[string]any{
		"Image":      "alpine",
		"HostConfig": map[string]any{"Binds": []string{"/run/docker:/leak:ro"}},
	})
	if code != http.StatusBadRequest && code != http.StatusForbidden {
		t.Fatalf("sidecar binding main mount path should be rejected, got %d", code)
	}

	// Shared maxContainersPerPod=2 across main and sidecar.
	code, _ = doJSONReq(t, cliMain, http.MethodPost, "/containers/create", map[string]any{"Image": "alpine"})
	if code != http.StatusCreated {
		t.Fatalf("create 1 via main = %d", code)
	}
	code, _ = doJSONReq(t, cliSide, http.MethodPost, "/containers/create", map[string]any{"Image": "alpine"})
	if code != http.StatusCreated {
		t.Fatalf("create 2 via sidecar = %d", code)
	}
	code, limitBody := doJSONReq(t, cliMain, http.MethodPost, "/containers/create", map[string]any{"Image": "alpine"})
	if code != http.StatusTooManyRequests || !strings.Contains(string(limitBody), "docker container prune -f") {
		t.Fatalf("create 3 exceeding Pod limit = %d body=%s, want 429", code, limitBody)
	}
	// Prune stopped containers via sidecar -> reclaims slots for main!
	code, _ = doJSONReq(t, cliSide, http.MethodPost, "/containers/prune", nil)
	if code != http.StatusOK {
		t.Fatalf("prune = %d", code)
	}
	code, _ = doJSONReq(t, cliMain, http.MethodPost, "/containers/create", map[string]any{"Image": "alpine"})
	if code != http.StatusCreated {
		t.Fatalf("create after prune = %d, want 201", code)
	}

	// Sidecar idle-timeout=off disables Pod idle stop even past main's 2s timeout.
	env.plugin.RunMaintenanceOnce(time.Now().Add(10 * time.Second))
	if st, _ := env.readStatusFile(filepath.Dir(sideSock)); st.State != "ready" {
		t.Fatalf("sidecar idle-timeout=off failed to prevent idle stop: %+v", st)
	}

	// In-Place Pod Resize via real NRI UpdateContainer + PostUpdateContainer:
	// Resize main from 2GiB/1CPU to 4GiB/2CPU -> docker subtree should aggregate 4+2=6GiB and 2+1=3CPU!
	ctx := context.Background()
	newRes := &api.LinuxResources{
		Memory: &api.LinuxMemory{Limit: &api.OptionalInt64{Value: 4 << 30}},
		Cpu:    &api.LinuxCPU{Quota: &api.OptionalInt64{Value: 200000}, Period: &api.OptionalUInt64{Value: 100000}},
	}
	if _, err := env.runtime.UpdateContainer(ctx, &api.UpdateContainerRequest{
		Pod: pod, Container: ctrMain, LinuxResources: newRes,
	}); err != nil {
		t.Fatalf("UpdateContainer: %v", err)
	}
	// Simulate containerd writing main's updated cgroup files before PostUpdateContainer.
	mainCgDir := filepath.Join(env.cgroupRoot, strings.TrimPrefix(ctrMainCg, "/"))
	_ = os.WriteFile(filepath.Join(mainCgDir, "memory.max"), []byte("4294967296\n"), 0o644)
	_ = os.WriteFile(filepath.Join(mainCgDir, "cpu.max"), []byte("200000 100000\n"), 0o644)
	if err := env.runtime.PostUpdateContainer(ctx, &api.PostUpdateContainerRequest{
		Pod: pod, Container: ctrMain,
	}); err != nil {
		t.Fatalf("PostUpdateContainer: %v", err)
	}

	dockerCgDir := filepath.Join(podDir, "docker")
	memRaw, _ := os.ReadFile(filepath.Join(dockerCgDir, "memory.max"))
	if strings.TrimSpace(string(memRaw)) != "6442450944" { // 4GiB + 2GiB = 6GiB
		t.Fatalf("aggregated docker/memory.max = %q, want 6442450944 (6GiB)", strings.TrimSpace(string(memRaw)))
	}
	cpuRaw, _ := os.ReadFile(filepath.Join(dockerCgDir, "cpu.max"))
	if strings.TrimSpace(string(cpuRaw)) != "300000 100000" { // 2 + 1 = 3 cores
		t.Fatalf("aggregated docker/cpu.max = %q, want '300000 100000'", strings.TrimSpace(string(cpuRaw)))
	}

	// Primary container exits -> sidecar promoted, dockerd MUST remain alive!
	env.killFakeProc(pidMain)
	ctrMain.State = api.ContainerState_CONTAINER_STOPPED
	if _, err := env.runtime.StopContainer(ctx, &api.StopContainerRequest{Pod: pod, Container: ctrMain}); err != nil {
		t.Fatalf("StopContainer(main): %v", err)
	}
	env.unregisterCRIContainer(ctrMain.Id)
	code, _ = doJSONReq(t, cliSide, http.MethodGet, "/_ping", nil)
	if code != http.StatusOK {
		t.Fatalf("sidecar /_ping after main exit = %d, want 200", code)
	}

	// Last container exits -> full teardown with zero orphans.
	env.stopAndRemovePod(pod, ctrSide)
	env.assertNoOrphanPodState(t, podKey, false)
}

func makeBuildContextTar(t *testing.T, gzipped bool, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	var tw *tar.Writer
	var gw *gzip.Writer
	if gzipped {
		gw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(gw)
	} else {
		tw = tar.NewWriter(&buf)
	}
	for name, content := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if gw != nil {
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestE2EPositiveBuildRegistryVolumesAndResViewSkipLXCFS(t *testing.T) {
	env := newE2EEnv(t, withConfigMutator(func(rc *nri.RuntimeConfig) {
		rc.Policy.AllowedRegistries = []string{"registry.internal/*"}
		rc.Policy.BlockedRegistries = []string{"registry.internal/banned/*"}
		rc.Policy.AllowedHostDevices = []string{"/dev/net/tun"}
	}))

	// Configure active fake LXCFS so we can verify both injection and resview-hook skip.
	lxcfsDir := filepath.Join(env.rootDir, "lxcfs")
	lxcfsProc := filepath.Join(lxcfsDir, "proc")
	if err := os.MkdirAll(lxcfsProc, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"cpuinfo", "meminfo", "uptime"} {
		_ = os.WriteFile(filepath.Join(lxcfsProc, f), []byte("ok\n"), 0o444)
	}
	miPath := filepath.Join(env.rootDir, "mountinfo")
	_ = os.WriteFile(miPath, []byte("55 1 0:42 / "+lxcfsDir+" rw,nosuid,nodev - fuse.lxcfs lxcfs rw\n"), 0o644)
	env.plugin.LXCFSRoot = lxcfsDir
	env.plugin.HostMountInfo = miPath
	env.plugin.HostRoot = ""

	podUID := "reg-uid-001"
	podKey, _ := nri.SanitizePodKey(podUID, "sb-reg-1")
	podCg := "/kubepods.slice/kubepods-burstable-podreg.slice"
	ctrCg := podCg + "/cri-containerd-main.scope"
	env.setupFakePodCgroup(podCg, ctrCg, 2<<30, "100000 100000", 1024)
	pid := 24001
	env.addFakeWorkloadProc(pid, podCg, ctrCg, 0, 0, "")

	pod := &api.PodSandbox{
		Id: "sb-reg-1", Uid: podUID, Name: "reg-pod", Namespace: "default",
		Annotations: map[string]string{
			nri.AnnotationMountPrefix + "main":     "/run/docker",
			nri.AnnotationLazyStartPrefix + "main": "false",
		},
	}
	ctr := &api.Container{
		Id: "ctr-reg-main", PodSandboxId: pod.Id, Name: "main", Pid: uint32(pid),
	}
	adj, err := env.createAndStartContainer(pod, ctr)
	if err != nil {
		t.Fatalf("createAndStartContainer: %v", err)
	}
	// LXCFS mounts should be injected when no resview hook is present.
	hasLXCFSMeminfo := false
	for _, m := range adj.GetMounts() {
		if m.GetDestination() == "/proc/meminfo" {
			hasLXCFSMeminfo = true
		}
	}
	if !hasLXCFSMeminfo {
		t.Fatalf("expected /proc/meminfo LXCFS mount when active without resview hook")
	}

	// Second Pod WITH resview-nri OCI hook -> LXCFS injection MUST be skipped!
	podRV := &api.PodSandbox{
		Id: "sb-rv-1", Uid: "rv-uid-001", Name: "rv-pod", Namespace: "default",
		Annotations: map[string]string{nri.AnnotationMountPrefix + "main": "/run/docker"},
	}
	ctrRV := &api.Container{
		Id: "ctr-rv-main", PodSandboxId: podRV.Id, Name: "main", Pid: 24002,
		Hooks: &api.Hooks{
			CreateContainer: []*api.Hook{{Path: "/opt/resview-nri/bin/resview-nri"}},
		},
	}
	env.addFakeWorkloadProc(24002, podCg, ctrCg, 0, 0, "")
	adjRV, err := env.createAndStartContainer(podRV, ctrRV)
	if err != nil {
		t.Fatalf("resview pod create: %v", err)
	}
	for _, m := range adjRV.GetMounts() {
		if strings.HasPrefix(m.GetDestination(), "/proc/") {
			t.Fatalf("LXCFS mount %q should be skipped when resview-nri hook is present", m.GetDestination())
		}
	}
	rvKey, _ := nri.SanitizePodKey(podRV.Uid, podRV.Id)
	env.stopAndRemovePod(podRV, ctrRV)
	env.assertNoOrphanPodState(t, rvKey, false)

	// Test allowed registry pulls, local import, clean volumes, and tar + tar.gz Dockerfile builds.
	cli := newUnixHTTPClient(env.guestSockForKey(podKey), 10*time.Second)
	code, _ := doJSONReq(t, cli, http.MethodPost, "/images/create?fromImage=registry.internal/team/app&tag=v1", nil)
	if code != http.StatusOK {
		t.Fatalf("allowed image pull = %d, want 200", code)
	}
	code, _ = doJSONReq(t, cli, http.MethodPost, "/images/create?fromSrc=-", []byte("tar-stream"))
	if code != http.StatusOK {
		t.Fatalf("local image import = %d, want 200", code)
	}
	code, _ = doJSONReq(t, cli, http.MethodPost, "/volumes/create", map[string]any{
		"Name": "clean-vol", "Driver": "local",
	})
	if code != http.StatusCreated {
		t.Fatalf("clean local volume create = %d, want 201", code)
	}

	// Build with plain tar + multi-stage + scratch + ARG + ?buildargs override.
	dfPlain := "# escape=`\nARG BASE=registry.internal/team/base\nARG TAG=dev\nFROM ${BASE}:${TAG} AS builder\nRUN echo ok\nFROM scratch\nCOPY --from=builder /out /out\n"
	tarBody := makeBuildContextTar(t, false, map[string]string{"Dockerfile": dfPlain})
	code, body := doJSONReq(t, cli, http.MethodPost, `/build?buildargs=%7B%22TAG%22%3A%22v2%22%7D`, tarBody)
	if code != http.StatusOK {
		t.Fatalf("allowed plain tar /build = %d body=%s", code, body)
	}

	// Build with gzipped tar context and custom ?dockerfile=ci/Dockerfile.prod.
	gzBody := makeBuildContextTar(t, true, map[string]string{
		"ci/Dockerfile.prod": "FROM registry.internal/team/runtime:1.0\n",
	})
	code, body = doJSONReq(t, cli, http.MethodPost, `/build?dockerfile=ci/Dockerfile.prod`, gzBody)
	if code != http.StatusOK {
		t.Fatalf("allowed tar.gz /build = %d body=%s", code, body)
	}

	env.stopAndRemovePod(pod, ctr)
	env.assertNoOrphanPodState(t, podKey, false)
}
