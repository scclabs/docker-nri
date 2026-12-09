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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
