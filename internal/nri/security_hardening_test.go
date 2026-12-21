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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/containerd/nri/pkg/api"
)

func newShortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "dnri-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func newTestUnixUpstreamProxy(t *testing.T, pol Policy, handler http.Handler) *PodProxy {
	t.Helper()
	sockDir := newShortSocketDir(t)
	daemonSock := filepath.Join(sockDir, "daemon.sock")
	guestSock := filepath.Join(sockDir, "guest.sock")

	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		t.Fatalf("listen upstream unix: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	proxy := NewPodProxy(pol, guestSock, daemonSock)
	proxy.MarkReady()
	return proxy
}

func TestArchiveEndpointRejectsBindMounts(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/containers/ctr1/json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Mounts":[{"Type":"bind","Destination":"/mnt/work"},{"Type":"volume","Destination":"/data"}]}`)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/containers/bad/json" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	proxy := newTestUnixUpstreamProxy(t, Policy{PodKey: "pod-archive"}, upstream)

	// Targeting bind mount or traversing through/into it must be forbidden.
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodGet, "/v1.45/containers/ctr1/archive?path=/mnt/work"},
		{http.MethodPut, "/v1.45/containers/ctr1/archive?path=/mnt/work/sub/file"},
		{http.MethodHead, "/v1.45/containers/ctr1/archive?path=/mnt"},
		{http.MethodGet, "/v1.45/containers/ctr1/archive?path=/"},
	} {
		req := httptest.NewRequest(tc.method, tc.target, strings.NewReader("tarbytes"))
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s: got %d, want 403 (body=%s)", tc.method, tc.target, rec.Code, rec.Body.String())
		}
	}

	// Missing path must return 400.
	reqMissing := httptest.NewRequest(http.MethodGet, "/v1.45/containers/ctr1/archive", nil)
	recMissing := httptest.NewRecorder()
	proxy.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusBadRequest {
		t.Fatalf("missing path: got %d, want 400", recMissing.Code)
	}

	// Upstream inspect error must fail closed (502).
	reqFail := httptest.NewRequest(http.MethodGet, "/v1.45/containers/bad/archive?path=/app", nil)
	recFail := httptest.NewRecorder()
	proxy.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusBadGateway {
		t.Fatalf("inspect failure: got %d, want 502", recFail.Code)
	}

	// Non-bind path inside container rootfs is allowed.
	reqOK := httptest.NewRequest(http.MethodGet, "/v1.45/containers/ctr1/archive?path=/app/file.txt", nil)
	recOK := httptest.NewRecorder()
	proxy.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("non-bind archive: got %d, want 200 (body=%s)", recOK.Code, recOK.Body.String())
	}
}

func TestNonRootPolicyDisallowsHostPIDAndRWSystemBinds(t *testing.T) {
	pol := Policy{
		PodKey:       "nonroot-pod",
		ContainerUID: 1000,
		ContainerGID: 1000,
	}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"c1"}`)
	})
	proxy := newTestUnixUpstreamProxy(t, pol, upstream)
	proxy.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		return "k1", "/run/docker-nri/nonroot-pod/private/binds/k1", true, nil
	}

	// --pid=host must be rejected for non-root outer workload.
	reqPID := httptest.NewRequest(http.MethodPost, "/containers/create",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"PidMode":"host"}}`))
	recPID := httptest.NewRecorder()
	proxy.ServeHTTP(recPID, reqPID)
	if recPID.Code != http.StatusForbidden {
		t.Fatalf("non-root --pid=host: got %d, want 403 (body=%s)", recPID.Code, recPID.Body.String())
	}

	// rw bind of /etc must be rejected for non-root outer workload.
	reqBindRW := httptest.NewRequest(http.MethodPost, "/containers/create",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"Binds":["/etc:/host-etc:rw"]}}`))
	recBindRW := httptest.NewRecorder()
	proxy.ServeHTTP(recBindRW, reqBindRW)
	if recBindRW.Code != http.StatusForbidden {
		t.Fatalf("non-root rw /etc bind: got %d, want 403 (body=%s)", recBindRW.Code, recBindRW.Body.String())
	}

	// ro bind of /etc is allowed.
	reqBindRO := httptest.NewRequest(http.MethodPost, "/containers/create",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"Binds":["/etc:/host-etc:ro"]}}`))
	recBindRO := httptest.NewRecorder()
	proxy.ServeHTTP(recBindRO, reqBindRO)
	if recBindRO.Code != http.StatusCreated {
		t.Fatalf("non-root ro /etc bind: got %d, want 201 (body=%s)", recBindRO.Code, recBindRO.Body.String())
	}
}

func TestGuestSocketModeForNonRootContainerUID(t *testing.T) {
	dir := newShortSocketDir(t)
	guestSock := filepath.Join(dir, "docker.sock")
	daemonSock := filepath.Join(dir, "daemon.sock")

	proxy := NewPodProxy(Policy{
		PodKey:       "nonroot-sock",
		ContainerUID: 1000,
	}, guestSock, daemonSock)
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatalf("ListenAndServeGuestSocket: %v", err)
	}
	defer proxy.CloseListener()

	fi, err := os.Stat(guestSock)
	if err != nil {
		t.Fatalf("stat guestSock: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("guestSock mode = %#o, want 0600 for non-root ContainerUID without socket-gid", perm)
	}
}

func TestUpdatePolicyAppliesGuestSocketModeToLiveListener(t *testing.T) {
	dir := newShortSocketDir(t)
	guestSock := filepath.Join(dir, "docker.sock")
	daemonSock := filepath.Join(dir, "daemon.sock")

	proxy := NewPodProxy(Policy{PodKey: "sock-mode-update", SocketMode: 0o660}, guestSock, daemonSock)
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatalf("ListenAndServeGuestSocket: %v", err)
	}
	t.Cleanup(proxy.CloseListener)

	for _, want := range []os.FileMode{0o600, 0o660, 0o600} {
		proxy.UpdatePolicy(Policy{PodKey: "sock-mode-update", SocketMode: want})
		fi, err := os.Stat(guestSock)
		if err != nil {
			t.Fatalf("stat guestSock: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != want {
			t.Fatalf("guestSock mode after UpdatePolicy = %#o, want %#o", perm, want)
		}
	}
}

// TestUpdatePolicyIgnoresReplacedGuestSocketPath guards the guest socket
// permission update against path substitution: the guestDir is bind-mounted
// read-write into the workload, so a root workload process can rename the live
// socket away and plant a symlink at the canonical path. A subsequent policy
// update (lazy-start wake, sibling-container stop, in-place resize) must apply
// mode/ownership to the listener's own inode and must never follow the path.
func TestUpdatePolicyIgnoresReplacedGuestSocketPath(t *testing.T) {
	dir := newShortSocketDir(t)
	guestSock := filepath.Join(dir, "docker.sock")
	daemonSock := filepath.Join(dir, "daemon.sock")
	liveSock := filepath.Join(dir, "real.sock")

	// Stand-in for any path visible in the daemon's mount namespace
	// (e.g. /opt/docker-nri/bin/docker-nri): root-owned, not writable, exec-less.
	victim := filepath.Join(dir, "victim-copy")
	if err := os.WriteFile(victim, []byte("victim\n"), 0o440); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	if err := os.Chmod(victim, 0o440); err != nil {
		t.Fatalf("chmod victim: %v", err)
	}

	uid, gidZero := 4242, 0
	base := Policy{
		PodKey:       "h1-replace",
		ContainerUID: 4242,
		SocketUID:    &uid,
		SocketGID:    &gidZero,
		SocketMode:   0o660,
	}
	proxy := NewPodProxy(base, guestSock, daemonSock)
	if err := proxy.ListenAndServeGuestSocket(); err != nil {
		t.Fatalf("ListenAndServeGuestSocket: %v", err)
	}
	t.Cleanup(proxy.CloseListener)

	var mu sync.Mutex
	var logs []string
	proxy.Logf = func(format string, args ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, args...))
		mu.Unlock()
	}

	if err := os.Rename(guestSock, liveSock); err != nil {
		t.Fatalf("rename live guest socket: %v", err)
	}
	if err := os.Symlink(victim, guestSock); err != nil {
		t.Fatalf("plant symlink at guest socket path: %v", err)
	}

	updated := base
	updated.SocketMode = 0o600
	proxy.UpdatePolicy(updated)

	// The symlink target must be untouched: no chmod, no chown.
	vfi, err := os.Lstat(victim)
	if err != nil {
		t.Fatalf("lstat victim: %v", err)
	}
	if perm := vfi.Mode().Perm(); perm != 0o440 {
		t.Fatalf("planted symlink target mode = %#o, want 0440: guest socket path substitution must not change other files", perm)
	}

	if runtime.GOOS != "linux" {
		return
	}

	// On Linux the permissions land on the listener's own inode.
	lfi, err := os.Lstat(liveSock)
	if err != nil {
		t.Fatalf("lstat live socket: %v", err)
	}
	if perm := lfi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("live socket inode mode = %#o, want 0600 (permissions must follow the listener fd)", perm)
	}

	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "no longer refers") {
		t.Fatalf("expected a guest socket path replacement warning, got logs: %q", joined)
	}
}

func TestStorageWriteQuotaIncludesPutArchiveAndBodyCap(t *testing.T) {
	if !isStorageWriteEndpoint(http.MethodPut, "/containers/abc/archive") {
		t.Fatal("PUT /containers/{id}/archive must be classified as a storage write endpoint")
	}
	if isStorageWriteEndpoint(http.MethodGet, "/containers/abc/archive") {
		t.Fatal("GET /containers/{id}/archive must not be classified as a storage write endpoint")
	}
}

func makeBuildContextTar(t *testing.T, files map[string]string, gzipped bool) []byte {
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
			t.Fatalf("write tar header %s: %v", name, err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("write tar body %s: %v", name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if gw != nil {
		if err := gw.Close(); err != nil {
			t.Fatalf("close gzip: %v", err)
		}
	}
	return buf.Bytes()
}

func TestRegistryPolicyBlocksGRPCAndInspectsBuildDockerfile(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	})
	pol := Policy{
		PodKey:            "reg-policy",
		AllowedRegistries: []string{"ghcr.io/scclabs/*"},
	}
	proxy := newTestUnixUpstreamProxy(t, pol, upstream)

	// POST /grpc must be blocked when registry policy is configured.
	reqGRPC := httptest.NewRequest(http.MethodPost, "/grpc", nil)
	recGRPC := httptest.NewRecorder()
	proxy.ServeHTTP(recGRPC, reqGRPC)
	if recGRPC.Code != http.StatusForbidden {
		t.Fatalf("POST /grpc with registry policy: got %d, want 403", recGRPC.Code)
	}

	// POST /build with disallowed FROM image must be rejected.
	badTar := makeBuildContextTar(t, map[string]string{
		"Dockerfile": "FROM docker.io/library/ubuntu:24.04\nRUN echo hi\n",
	}, false)
	reqBad := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(badTar))
	recBad := httptest.NewRecorder()
	proxy.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("POST /build disallowed FROM: got %d, want 403 (body=%s)", recBad.Code, recBad.Body.String())
	}

	// POST /build with allowed multi-stage gzipped Dockerfile (incl. ARG and scratch) succeeds.
	goodTarGz := makeBuildContextTar(t, map[string]string{
		"Dockerfile": "ARG TAG=v1\nFROM --platform=linux/amd64 ghcr.io/scclabs/base:${TAG} AS builder\nFROM builder\nFROM scratch\n",
	}, true)
	reqGood := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(goodTarGz))
	recGood := httptest.NewRecorder()
	proxy.ServeHTTP(recGood, reqGood)
	if recGood.Code != http.StatusOK {
		t.Fatalf("POST /build allowed FROM: got %d, want 200 (body=%s)", recGood.Code, recGood.Body.String())
	}
}

func TestSyncPodCgroupLimitsSyncsCpuset(t *testing.T) {
	cgRoot := t.TempDir()
	podDir := filepath.Join(cgRoot, "kubepods", "pod1")
	ctrDir := filepath.Join(podDir, "ctr1")
	if err := os.MkdirAll(ctrDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(podDir, "cpuset.cpus"), []byte("\n"), 0o644); err != nil {
		t.Fatalf("write pod cpuset: %v", err)
	}

	res := &api.LinuxResources{
		Cpu: &api.LinuxCPU{
			Cpus: "0-3",
			Mems: "0",
		},
	}
	if err := SyncPodCgroupLimitsManaged(cgRoot, "/kubepods/pod1", "/kubepods/pod1/ctr1", nil, res, DefaultInnerPidsLimit); err != nil {
		t.Fatalf("SyncPodCgroupLimitsManaged: %v", err)
	}
	gotCpus, err := os.ReadFile(filepath.Join(podDir, "docker", "cpuset.cpus"))
	if err != nil {
		t.Fatalf("read docker cpuset.cpus: %v", err)
	}
	if strings.TrimSpace(string(gotCpus)) != "0-3" {
		t.Fatalf("docker cpuset.cpus = %q, want 0-3", strings.TrimSpace(string(gotCpus)))
	}
	gotMems, err := os.ReadFile(filepath.Join(podDir, "docker", "cpuset.mems"))
	if err != nil {
		t.Fatalf("read docker cpuset.mems: %v", err)
	}
	if strings.TrimSpace(string(gotMems)) != "0" {
		t.Fatalf("docker cpuset.mems = %q, want 0", strings.TrimSpace(string(gotMems)))
	}
}

func TestReadProcessCapPrmGroupsAndSecurityLabels(t *testing.T) {
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "42")
	if err := os.MkdirAll(filepath.Join(pidDir, "attr", "apparmor"), 0o755); err != nil {
		t.Fatalf("mkdir proc: %v", err)
	}
	status := "Name:\tapp\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 2000 3000\nCapPrm:\t0000000000000000\nCapBnd:\t00000000a80425fb\n"
	if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte(status), 0o644); err != nil {
		t.Fatalf("write status: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "attr", "apparmor", "current"), []byte("cri-containerd.apparmor.d (enforce)\n"), 0o644); err != nil {
		t.Fatalf("write apparmor: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "attr", "current"), []byte("system_u:system_r:container_t:s0:c1,c2\x00"), 0o644); err != nil {
		t.Fatalf("write selinux: %v", err)
	}

	prm, ok := ReadProcessCapPrm(procRoot, 42)
	if !ok || prm != 0 {
		t.Fatalf("ReadProcessCapPrm = (%x, %t), want (0, true)", prm, ok)
	}
	groups := ReadProcessGroups(procRoot, 42)
	if len(groups) != 3 || groups[0] != 1000 || groups[1] != 2000 || groups[2] != 3000 {
		t.Fatalf("ReadProcessGroups = %v, want [1000 2000 3000]", groups)
	}
	aa, se := ReadProcessSecurityLabels(procRoot, 42)
	if aa != "cri-containerd.apparmor.d" {
		t.Fatalf("appArmor = %q, want cri-containerd.apparmor.d", aa)
	}
	if se != "system_u:system_r:container_t:s0:c1,c2" {
		t.Fatalf("selinux = %q", se)
	}
}

func TestEffectiveClientUIDPrivilegeBoundary(t *testing.T) {
	uid1000 := 1000
	gid2000 := 2000
	uid0 := 0
	pol := Policy{
		PodKey:          "socket-uid-pod",
		ContainerUID:    0,
		ContainerGID:    0,
		ContainerGroups: []uint32{0},
		SocketUID:       &uid1000,
		SocketGID:       &gid2000,
	}
	if got := pol.EffectiveClientUID(); got != 1000 {
		t.Fatalf("EffectiveClientUID() = %d, want 1000", got)
	}
	if got := pol.EffectiveClientGID(); got != 2000 {
		t.Fatalf("EffectiveClientGID() = %d, want 2000", got)
	}
	polRootSock := Policy{ContainerUID: 500, ContainerGID: 600, SocketUID: &uid0, SocketGID: &uid0}
	if polRootSock.EffectiveClientUID() != 500 || polRootSock.EffectiveClientGID() != 600 {
		t.Fatalf("SocketUID=0 must fall back to ContainerUID/GID, got (%d, %d)", polRootSock.EffectiveClientUID(), polRootSock.EffectiveClientGID())
	}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"Id":"c1"}`)
	})
	proxy := newTestUnixUpstreamProxy(t, pol, upstream)

	var stageReqs []BindStageRequest
	var failNonReadOnlySymlink bool
	proxy.StageBindFn = func(req BindStageRequest) (string, string, bool, error) {
		stageReqs = append(stageReqs, req)
		if failNonReadOnlySymlink && !req.ReadOnly && req.RawSrc == "/tmp/link-to-etc" {
			return "", "", false, os.ErrPermission
		}
		return "k-" + filepath.Base(req.RawSrc), "/run/docker-nri/socket-uid-pod/private/binds/k1", true, nil
	}

	// 1. --pid=host must be denied when PID 1 is root (ContainerUID=0) but SocketUID=1000.
	reqPID := httptest.NewRequest(http.MethodPost, "/containers/create",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"PidMode":"host"}}`))
	recPID := httptest.NewRecorder()
	proxy.ServeHTTP(recPID, reqPID)
	if recPID.Code != http.StatusForbidden {
		t.Fatalf("SocketUID=1000 --pid=host: got %d, want 403 (body=%s)", recPID.Code, recPID.Body.String())
	}

	// 2. RW bind of /etc in both HostConfig.Binds and HostConfig.Mounts must be denied BEFORE stageOne runs.
	for _, body := range []string{
		`{"Image":"alpine","HostConfig":{"Binds":["/etc:/host-etc:rw"]}}`,
		`{"Image":"alpine","HostConfig":{"Binds":["/etc:/host-etc"]}}`,
		`{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"/etc","Target":"/host-etc"}]}}`,
		`{"Image":"alpine","HostConfig":{"Mounts":[{"Type":"bind","Source":"/etc","Target":"/host-etc","ReadOnly":false}]}}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/containers/create", strings.NewReader(body))
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("SocketUID=1000 rw /etc (%s): got %d, want 403 (body=%s)", body, rec.Code, rec.Body.String())
		}
	}
	if len(stageReqs) != 0 {
		t.Fatalf("StageBindFn must not be called for forbidden RW /etc binds, got %d calls", len(stageReqs))
	}

	// 3. RO bind of /etc is allowed, stages with UID=1000/GID=2000/ReadOnly=true, and does not leak root supplementary groups.
	reqRO := httptest.NewRequest(http.MethodPost, "/containers/create",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"Binds":["/etc:/host-etc:ro"]}}`))
	recRO := httptest.NewRecorder()
	proxy.ServeHTTP(recRO, reqRO)
	if recRO.Code != http.StatusCreated {
		t.Fatalf("SocketUID=1000 ro /etc: got %d, want 201 (body=%s)", recRO.Code, recRO.Body.String())
	}
	if len(stageReqs) != 1 {
		t.Fatalf("expected 1 stage call, got %d", len(stageReqs))
	}
	if got := stageReqs[0]; got.UID != 1000 || got.GID != 2000 || !got.ReadOnly || len(got.Groups) != 0 {
		t.Fatalf("BindStageRequest = %+v, want UID=1000 GID=2000 ReadOnly=true Groups=[]", got)
	}

	// 4. Caching a :ro bind (e.g. symlink /tmp/link-to-etc -> /etc) must NOT skip StageBindFn when upgraded to :rw.
	reqSymlinkRO := httptest.NewRequest(http.MethodPost, "/containers/create",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"Binds":["/tmp/link-to-etc:/mnt:ro"]}}`))
	recSymlinkRO := httptest.NewRecorder()
	proxy.ServeHTTP(recSymlinkRO, reqSymlinkRO)
	if recSymlinkRO.Code != http.StatusCreated {
		t.Fatalf("symlink ro bind: got %d, want 201", recSymlinkRO.Code)
	}
	failNonReadOnlySymlink = true
	reqSymlinkRW := httptest.NewRequest(http.MethodPost, "/containers/create",
		strings.NewReader(`{"Image":"alpine","HostConfig":{"Binds":["/tmp/link-to-etc:/mnt:rw"]}}`))
	recSymlinkRW := httptest.NewRecorder()
	proxy.ServeHTTP(recSymlinkRW, reqSymlinkRW)
	if recSymlinkRW.Code == http.StatusCreated {
		t.Fatal("upgrading cached :ro symlink bind to :rw must re-validate via StageBindFn(ReadOnly=false) and fail")
	}
	if last := stageReqs[len(stageReqs)-1]; last.RawSrc != "/tmp/link-to-etc" || last.ReadOnly {
		t.Fatalf("last stage call = %+v, want RawSrc=/tmp/link-to-etc ReadOnly=false", last)
	}
}

type rawTarEntry struct {
	name     string
	typeflag byte
	body     string
	linkname string
}

func makeRawTar(t *testing.T, entries []rawTarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		size := int64(len(e.body))
		if tf != tar.TypeReg && tf != tar.TypeRegA {
			size = 0
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:     e.name,
			Mode:     0o644,
			Size:     size,
			Typeflag: tf,
			Linkname: e.linkname,
		}); err != nil {
			t.Fatalf("write raw tar header %s: %v", e.name, err)
		}
		if size > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("write raw tar body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close raw tar: %v", err)
	}
	return buf.Bytes()
}

func TestBuildRegistryPolicyBuildArgsEscapeMultiArgAndTarHardening(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	})
	pol := Policy{
		PodKey:            "reg-build-hardening",
		AllowedRegistries: []string{"ghcr.io/scclabs/*"},
	}
	proxy := newTestUnixUpstreamProxy(t, pol, upstream)

	// 1. ?buildargs= override replacing allowed default ARG with blocked registry must be rejected (403).
	dfArg := makeBuildContextTar(t, map[string]string{
		"Dockerfile": "ARG BASE=ghcr.io/scclabs/base:v1\nFROM ${BASE}\n",
	}, false)
	reqOverride := httptest.NewRequest(http.MethodPost, `/build?buildargs=%7B%22BASE%22%3A%22docker.io%2Flibrary%2Falpine%3Alatest%22%7D`, bytes.NewReader(dfArg))
	recOverride := httptest.NewRecorder()
	proxy.ServeHTTP(recOverride, reqOverride)
	if recOverride.Code != http.StatusForbidden {
		t.Fatalf("POST /build with disallowed buildargs override: got %d, want 403 (body=%s)", recOverride.Code, recOverride.Body.String())
	}

	// 2. Malformed ?buildargs= JSON must fail closed with 400 Bad Request.
	reqBadJSON := httptest.NewRequest(http.MethodPost, `/build?buildargs=%7Bnot-json`, bytes.NewReader(dfArg))
	recBadJSON := httptest.NewRecorder()
	proxy.ServeHTTP(recBadJSON, reqBadJSON)
	if recBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("POST /build with invalid buildargs JSON: got %d, want 400 (body=%s)", recBadJSON.Code, recBadJSON.Body.String())
	}

	// 3. Multi-variable ARG + `# escape=` backtick directive + stage-scoped ARG isolation.
	dfBacktick := "# escape=`\n" +
		"ARG REG=ghcr.io/scclabs `\n" +
		"    REPO=app TAG=v2\n" +
		"FROM `\n" +
		"  ${REG}/${REPO}:${TAG} AS stage1\n" +
		"ARG REG=docker.io/evil\n" +
		"FROM ${REG}/${REPO}:${TAG}\n"
	tarBacktick := makeBuildContextTar(t, map[string]string{"Dockerfile": dfBacktick}, false)
	reqBTGood := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(tarBacktick))
	recBTGood := httptest.NewRecorder()
	proxy.ServeHTTP(recBTGood, reqBTGood)
	if recBTGood.Code != http.StatusOK {
		t.Fatalf("POST /build with backtick escape & multi-ARG: got %d, want 200 (body=%s)", recBTGood.Code, recBTGood.Body.String())
	}
	reqBTBad := httptest.NewRequest(http.MethodPost, `/build?buildargs=%7B%22REG%22%3A%22quay.io%2Fevil%22%7D`, bytes.NewReader(tarBacktick))
	recBTBad := httptest.NewRecorder()
	proxy.ServeHTTP(recBTBad, reqBTBad)
	if recBTBad.Code != http.StatusForbidden {
		t.Fatalf("POST /build with backtick escape + disallowed buildargs: got %d, want 403 (body=%s)", recBTBad.Code, recBTBad.Body.String())
	}

	// 4. Self-referential `FROM ubuntu AS ubuntu` must still validate `ubuntu` before recording stage alias.
	tarSelfAlias := makeBuildContextTar(t, map[string]string{
		"Dockerfile": "FROM ubuntu AS ubuntu\n",
	}, false)
	reqSelfAlias := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(tarSelfAlias))
	recSelfAlias := httptest.NewRecorder()
	proxy.ServeHTTP(recSelfAlias, reqSelfAlias)
	if recSelfAlias.Code != http.StatusForbidden {
		t.Fatalf("POST /build self-referential FROM ubuntu AS ubuntu: got %d, want 403", recSelfAlias.Code)
	}

	// 5. Duplicate Dockerfile tar entries (overwrite attack) must be rejected after scanning to EOF.
	dupTar := makeRawTar(t, []rawTarEntry{
		{name: "Dockerfile", typeflag: tar.TypeReg, body: "FROM ghcr.io/scclabs/base:v1\n"},
		{name: "README.md", typeflag: tar.TypeReg, body: "innocent padding\n"},
		{name: "./Dockerfile", typeflag: tar.TypeReg, body: "FROM docker.io/library/alpine:latest\n"},
	})
	reqDup := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(dupTar))
	recDup := httptest.NewRecorder()
	proxy.ServeHTTP(recDup, reqDup)
	if recDup.Code == http.StatusOK {
		t.Fatal("POST /build with duplicate Dockerfile tar entry must be rejected")
	}

	// 6. Non-regular Dockerfile entry (symlink / directory) must be rejected; legacy TypeRegA regular file is accepted.
	symTar := makeRawTar(t, []rawTarEntry{
		{name: "Dockerfile", typeflag: tar.TypeSymlink, linkname: "real.df"},
		{name: "real.df", typeflag: tar.TypeReg, body: "FROM docker.io/library/alpine:latest\n"},
	})
	reqSym := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(symTar))
	recSym := httptest.NewRecorder()
	proxy.ServeHTTP(recSym, reqSym)
	if recSym.Code == http.StatusOK {
		t.Fatal("POST /build with symlink Dockerfile tar entry must be rejected")
	}

	regATar := makeRawTar(t, []rawTarEntry{
		{name: "Dockerfile", typeflag: tar.TypeRegA, body: "FROM ghcr.io/scclabs/base:v1\n"},
	})
	reqRegA := httptest.NewRequest(http.MethodPost, "/build", bytes.NewReader(regATar))
	recRegA := httptest.NewRecorder()
	proxy.ServeHTTP(recRegA, reqRegA)
	if recRegA.Code != http.StatusOK {
		t.Fatalf("POST /build with TypeRegA Dockerfile: got %d, want 200 (body=%s)", recRegA.Code, recRegA.Body.String())
	}
}

func TestArchiveEndpointRejectsPutOnReadOnlyVolumeAndTmpfsMounts(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/containers/ctr-ro/json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"Mounts":[`+
				`{"Type":"volume","Destination":"/ro-vol","RW":false},`+
				`{"Type":"volume","Destination":"/rw-vol","RW":true},`+
				`{"Type":"tmpfs","Destination":"/ro-tmpfs","RW":false}`+
				`]}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	proxy := newTestUnixUpstreamProxy(t, Policy{PodKey: "pod-archive-ro"}, upstream)

	for _, target := range []string{
		"/v1.45/containers/ctr-ro/archive?path=/ro-vol",
		"/v1.45/containers/ctr-ro/archive?path=/ro-vol/nested/file.txt",
		"/v1.45/containers/ctr-ro/archive?path=/ro-tmpfs/secret",
		"/v1.45/containers/ctr-ro/archive?path=/",
	} {
		req := httptest.NewRequest(http.MethodPut, target, strings.NewReader("tarbytes"))
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("PUT %s: got %d, want 403 (body=%s)", target, rec.Code, rec.Body.String())
		}
	}

	// GET on a read-only non-bind volume mount and PUT on a read-write volume mount remain allowed.
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodGet, "/v1.45/containers/ctr-ro/archive?path=/ro-vol/nested/file.txt"},
		{http.MethodPut, "/v1.45/containers/ctr-ro/archive?path=/rw-vol/nested/file.txt"},
	} {
		req := httptest.NewRequest(tc.method, tc.target, strings.NewReader("tarbytes"))
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: got %d, want 200 (body=%s)", tc.method, tc.target, rec.Code, rec.Body.String())
		}
	}
}
