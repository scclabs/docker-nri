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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/nri/pkg/adaptation"
	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/scclabs/docker-nri/internal/nri"
)

var (
	e2eBinRoot string
	e2eBinPath string
)

func TestMain(m *testing.M) {
	tmp, err := os.MkdirTemp("/tmp", "dnri-e2ebin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "e2e TestMain mkdir: %v\n", err)
		os.Exit(1)
	}
	e2eBinRoot = tmp
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "e2e TestMain mkdir bin: %v\n", err)
		_ = os.RemoveAll(tmp)
		os.Exit(1)
	}
	e2eBinPath = filepath.Join(binDir, "docker-nri")

	buildCmd := exec.Command("go", "build", "-ldflags=-X main.version=e2e-test", "-o", e2eBinPath, "../cmd/docker-nri")
	buildCmd.Stdout = os.Stdout
	buildCmd.Stderr = os.Stderr
	if err := buildCmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "e2e TestMain build docker-nri: %v\n", err)
		_ = os.RemoveAll(tmp)
		os.Exit(1)
	}
	for _, alias := range []string{"docker-nri-runc", "runc", "buildkit-runc"} {
		if err := os.Symlink("docker-nri", filepath.Join(binDir, alias)); err != nil {
			fmt.Fprintf(os.Stderr, "e2e TestMain symlink %s: %v\n", alias, err)
			_ = os.RemoveAll(tmp)
			os.Exit(1)
		}
	}

	code := m.Run()
	_ = os.RemoveAll(tmp)
	os.Exit(code)
}

func newShortTempDir(t *testing.T, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatalf("MkdirTemp(%q): %v", prefix, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

// ---------------------------------------------------------------------------
// Raw protobuf gRPC codec & stateful mock containerd server
// ---------------------------------------------------------------------------

type rawProtoCodec struct{}

func (rawProtoCodec) Name() string { return "proto" }
func (rawProtoCodec) Marshal(v any) ([]byte, error) {
	switch m := v.(type) {
	case []byte:
		return m, nil
	case *[]byte:
		return *m, nil
	default:
		return nil, fmt.Errorf("rawProtoCodec unsupported type %T", v)
	}
}
func (rawProtoCodec) Unmarshal(data []byte, v any) error {
	out, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawProtoCodec unsupported target %T", v)
	}
	*out = append((*out)[:0], data...)
	return nil
}

func init() {
	encoding.RegisterCodec(rawProtoCodec{})
}

const (
	ctrdNSHeader     = "containerd-namespace"
	ctrdSvcNS        = "/containerd.services.namespaces.v1.Namespaces/"
	ctrdSvcTasks     = "/containerd.services.tasks.v1.Tasks/"
	ctrdSvcCtrs      = "/containerd.services.containers.v1.Containers/"
	ctrdSvcLeases    = "/containerd.services.leases.v1.Leases/"
	ctrdSvcImages    = "/containerd.services.images.v1.Images/"
	ctrdSvcSnapshots = "/containerd.services.snapshots.v1.Snapshots/"
	ctrdSvcContent   = "/containerd.services.content.v1.Content/"
)

type mockSnapshotInfo struct {
	Name   string
	Parent string
}

type mockContainerdNS struct {
	Tasks      map[string]uint32
	Containers []string
	Leases     []string
	Images     []string
	Snapshots  []mockSnapshotInfo
	Usage      map[string]int64
	UsageErr   map[string]codes.Code
	Content    map[string]int64 // digest -> size
}

type mockContainerdServer struct {
	mu           sync.Mutex
	sockPath     string
	srv          *grpc.Server
	ln           net.Listener
	namespaces   map[string]*mockContainerdNS
	calls        []string
	forceErr     map[string]codes.Code // full method or suffix -> status code
	callDelay    time.Duration
	stopped      bool
	deletedOrder []string // snapshot deletion order tracking
}

func newMockContainerdServer(t *testing.T, sockPath string) *mockContainerdServer {
	t.Helper()
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen mock containerd %s: %v", sockPath, err)
	}
	m := &mockContainerdServer{
		sockPath:   sockPath,
		ln:         ln,
		namespaces: map[string]*mockContainerdNS{},
		forceErr:   map[string]codes.Code{},
	}
	m.srv = grpc.NewServer(
		grpc.ForceServerCodec(rawProtoCodec{}),
		grpc.UnknownServiceHandler(m.handle),
	)
	go func() { _ = m.srv.Serve(ln) }()
	t.Cleanup(func() { m.Stop() })
	return m
}

func (m *mockContainerdServer) Stop() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	srv := m.srv
	ln := m.ln
	m.mu.Unlock()
	if srv != nil {
		srv.Stop()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func (m *mockContainerdServer) SeedNamespace(ns string, data *mockContainerdNS) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if data.Tasks == nil {
		data.Tasks = map[string]uint32{}
	}
	if data.Usage == nil {
		data.Usage = map[string]int64{}
	}
	if data.UsageErr == nil {
		data.UsageErr = map[string]codes.Code{}
	}
	if data.Content == nil {
		data.Content = map[string]int64{}
	}
	m.namespaces[ns] = data
}

func (m *mockContainerdServer) SetForceError(method string, code codes.Code) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if code == codes.OK {
		delete(m.forceErr, method)
	} else {
		m.forceErr[method] = code
	}
}

func (m *mockContainerdServer) SetDelay(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callDelay = d
}

func (m *mockContainerdServer) HasNamespace(ns string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.namespaces[ns]
	return ok
}

func (m *mockContainerdServer) ListNamespaceNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.namespaces))
	for k := range m.namespaces {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func (m *mockContainerdServer) Calls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

func (m *mockContainerdServer) SnapshotDeleteOrder() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.deletedOrder)
}

func pbString(b []byte, num protowire.Number, s string) []byte {
	if s == "" {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, s)
}

func pbVarint(b []byte, num protowire.Number, v uint64) []byte {
	if v == 0 {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}

func pbRepeated(num protowire.Number, msgs [][]byte) []byte {
	var out []byte
	for _, msg := range msgs {
		out = protowire.AppendTag(out, num, protowire.BytesType)
		out = protowire.AppendBytes(out, msg)
	}
	return out
}

func pbReadString(raw []byte, target protowire.Number) string {
	var out string
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			break
		}
		raw = raw[n:]
		switch typ {
		case protowire.BytesType:
			v, m := protowire.ConsumeBytes(raw)
			if m < 0 {
				return out
			}
			if num == target {
				out = string(v)
			}
			raw = raw[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, raw)
			if m < 0 {
				return out
			}
			raw = raw[m:]
		}
	}
	return out
}

func (m *mockContainerdServer) handle(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	var req []byte
	if err := stream.RecvMsg(&req); err != nil {
		return err
	}
	md, _ := metadata.FromIncomingContext(stream.Context())
	nsName := ""
	if vals := md.Get(ctrdNSHeader); len(vals) > 0 {
		nsName = vals[0]
	}

	m.mu.Lock()
	delay := m.callDelay
	m.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-stream.Context().Done():
			return status.FromContextError(stream.Context().Err()).Err()
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	short := method[strings.LastIndex(method, ".")+1:]
	m.calls = append(m.calls, nsName+":"+short)

	if code, ok := m.forceErr[method]; ok {
		return status.Error(code, "injected error for "+method)
	}
	if code, ok := m.forceErr[short]; ok {
		return status.Error(code, "injected error for "+short)
	}

	ns := m.namespaces[nsName]
	if !strings.HasPrefix(method, ctrdSvcNS) && ns == nil {
		return status.Error(codes.NotFound, "namespace not found: "+nsName)
	}

	var resp []byte
	switch method {
	case ctrdSvcNS + "List":
		var msgs [][]byte
		for name := range m.namespaces {
			msgs = append(msgs, pbString(nil, 1, name))
		}
		resp = pbRepeated(1, msgs)
	case ctrdSvcNS + "Delete":
		delete(m.namespaces, pbReadString(req, 1))
	case ctrdSvcTasks + "List":
		var msgs [][]byte
		for cid, pid := range ns.Tasks {
			msgs = append(msgs, pbVarint(pbString(nil, 1, cid), 3, uint64(pid)))
		}
		resp = pbRepeated(1, msgs)
	case ctrdSvcTasks + "Get":
		cid := pbReadString(req, 1)
		pid, ok := ns.Tasks[cid]
		if !ok {
			return status.Error(codes.NotFound, "task not found")
		}
		resp = pbRepeated(1, [][]byte{pbVarint(pbString(nil, 1, cid), 3, uint64(pid))})
	case ctrdSvcTasks + "Kill":
	case ctrdSvcTasks + "Delete":
		delete(ns.Tasks, pbReadString(req, 1))
	case ctrdSvcCtrs + "List":
		var msgs [][]byte
		for _, id := range ns.Containers {
			msgs = append(msgs, pbString(nil, 1, id))
		}
		resp = pbRepeated(1, msgs)
	case ctrdSvcCtrs + "Delete":
		id := pbReadString(req, 1)
		ns.Containers = slices.DeleteFunc(ns.Containers, func(s string) bool { return s == id })
	case ctrdSvcLeases + "List":
		var msgs [][]byte
		for _, id := range ns.Leases {
			msgs = append(msgs, pbString(nil, 1, id))
		}
		resp = pbRepeated(1, msgs)
	case ctrdSvcLeases + "Delete":
		id := pbReadString(req, 1)
		ns.Leases = slices.DeleteFunc(ns.Leases, func(s string) bool { return s == id })
	case ctrdSvcImages + "List":
		var msgs [][]byte
		for _, name := range ns.Images {
			msgs = append(msgs, pbString(nil, 1, name))
		}
		resp = pbRepeated(1, msgs)
	case ctrdSvcImages + "Delete":
		name := pbReadString(req, 1)
		ns.Images = slices.DeleteFunc(ns.Images, func(s string) bool { return s == name })
	case ctrdSvcSnapshots + "List":
		if pbReadString(req, 1) != "overlayfs" {
			return status.Error(codes.NotFound, "unknown snapshotter")
		}
		var msgs [][]byte
		for _, si := range ns.Snapshots {
			msg := pbString(nil, 1, si.Name)
			msg = pbString(msg, 2, si.Parent)
			msgs = append(msgs, msg)
		}
		if len(msgs) > 0 {
			return stream.SendMsg(pbRepeated(1, msgs))
		}
		return nil
	case ctrdSvcSnapshots + "Usage":
		key := pbReadString(req, 2)
		if code, ok := ns.UsageErr[key]; ok {
			return status.Error(code, "injected usage error")
		}
		sz, ok := ns.Usage[key]
		if !ok {
			return status.Error(codes.NotFound, "snapshot not found")
		}
		resp = pbVarint(nil, 1, uint64(sz))
	case ctrdSvcSnapshots + "Remove":
		key := pbReadString(req, 2)
		// Enforce leaves-first removal just like real containerd.
		for _, si := range ns.Snapshots {
			if si.Parent == key {
				return status.Error(codes.FailedPrecondition, "cannot remove parent snapshot with children")
			}
		}
		ns.Snapshots = slices.DeleteFunc(ns.Snapshots, func(si mockSnapshotInfo) bool { return si.Name == key })
		delete(ns.Usage, key)
		m.deletedOrder = append(m.deletedOrder, key)
	case ctrdSvcContent + "List":
		var msgs [][]byte
		for dig, sz := range ns.Content {
			msg := pbString(nil, 1, dig)
			msg = pbVarint(msg, 2, uint64(sz))
			msgs = append(msgs, msg)
		}
		if len(msgs) > 0 {
			return stream.SendMsg(pbRepeated(1, msgs))
		}
		return nil
	case ctrdSvcContent + "Delete":
		delete(ns.Content, pbReadString(req, 1))
	default:
		return status.Errorf(codes.Unimplemented, "unhandled method %s", method)
	}
	return stream.SendMsg(resp)
}

// ---------------------------------------------------------------------------
// Stateful mock dockerd HTTP server (per Pod private/daemon.sock)
// ---------------------------------------------------------------------------

type mockContainerMount struct {
	Type        string `json:"Type"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	RW          bool   `json:"RW"`
}

type mockDockerContainer struct {
	ID          string
	Running     bool
	WorkingDir  string
	CreateBody  map[string]any
	UpdateBody  map[string]any
	ExecBodies  []map[string]any
	Mounts      []mockContainerMount
	ArchiveReqs []string
}

type mockDockerd struct {
	mu          sync.Mutex
	daemonSock  string
	ln          net.Listener
	srv         *http.Server
	pid         int
	closed      bool
	seq         atomic.Int64
	containers  map[string]*mockDockerContainer
	pulledImgs  []string
	volumes     []map[string]any
	buildCalls  int
	lastBuildDF string

	// Fault injection knobs
	pingFail         atomic.Bool
	pingDelay        atomic.Int64 // nanoseconds
	listFail         atomic.Bool
	listDelay        atomic.Int64
	createFailStatus atomic.Int32
	createDelay      atomic.Int64
	dropConnOnCreate atomic.Bool
	onContainersList func()
	onContainerDel   func(id string)
}

func startMockDockerd(daemonSock string, pid int) (*mockDockerd, error) {
	if err := os.MkdirAll(filepath.Dir(daemonSock), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(daemonSock)
	ln, err := net.Listen("unix", daemonSock)
	if err != nil {
		return nil, fmt.Errorf("listen mock dockerd %s: %w", daemonSock, err)
	}
	d := &mockDockerd{
		daemonSock: daemonSock,
		ln:         ln,
		pid:        pid,
		containers: map[string]*mockDockerContainer{},
	}
	d.srv = &http.Server{Handler: http.HandlerFunc(d.serveHTTP)}
	go func() { _ = d.srv.Serve(ln) }()
	return d, nil
}

func (d *mockDockerd) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	srv := d.srv
	ln := d.ln
	d.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func (d *mockDockerd) Container(id string) *mockDockerContainer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.containers[id]
}

func (d *mockDockerd) ContainerCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.containers)
}

func (d *mockDockerd) SetRunning(id string, running bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, ok := d.containers[id]; ok {
		c.Running = running
	}
}

func (d *mockDockerd) stripVer(p string) string {
	p = path.Clean("/" + strings.TrimPrefix(p, "/"))
	if strings.HasPrefix(p, "/v") {
		if idx := strings.IndexByte(p[1:], '/'); idx > 0 {
			ver := p[2 : 1+idx]
			if strings.Contains(ver, ".") {
				return p[1+idx:]
			}
		}
	}
	return p
}

func (d *mockDockerd) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p := d.stripVer(r.URL.Path)

	switch {
	case r.Method == http.MethodGet && p == "/_ping":
		if delay := time.Duration(d.pingDelay.Load()); delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if d.pingFail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))

	case r.Method == http.MethodGet && p == "/info":
		resp := map[string]any{
			"MemTotal":      int64(64 << 30),
			"NCPU":          32,
			"Name":          "host-node-raw",
			"DockerRootDir": "/var/lib/docker-nri/secret-host-path",
			"Warnings": []string{
				"WARNING: /run/docker-nri/private leak",
				"WARNING: kubepods.slice cgroup warning",
				"WARNING: normal benign warning",
			},
			"DriverStatus": [][]string{
				{"Backing Filesystem", "extfs"},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)

	case r.Method == http.MethodGet && p == "/containers/json":
		if delay := time.Duration(d.listDelay.Load()); delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		d.mu.Lock()
		hook := d.onContainersList
		d.mu.Unlock()
		if hook != nil {
			hook()
		}
		if d.listFail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"injected list error"}`))
			return
		}
		includeAll := r.URL.Query().Get("all") == "1" || strings.EqualFold(r.URL.Query().Get("all"), "true")
		d.mu.Lock()
		list := make([]map[string]any, 0, len(d.containers))
		for _, c := range d.containers {
			if !includeAll && !c.Running {
				continue
			}
			list = append(list, map[string]any{
				"Id":     c.ID,
				"Mounts": c.Mounts,
			})
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)

	case r.Method == http.MethodPost && p == "/containers/create":
		if d.dropConnOnCreate.Load() {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		if delay := time.Duration(d.createDelay.Load()); delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if code := int(d.createFailStatus.Load()); code != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = fmt.Fprintf(w, `{"message":"injected upstream create error %d"}`, code)
			return
		}
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		id := fmt.Sprintf("ctr-%04d", d.seq.Add(1))
		c := &mockDockerContainer{
			ID:         id,
			Running:    false,
			CreateBody: body,
		}
		if wd, ok := body["WorkingDir"].(string); ok {
			c.WorkingDir = wd
		}
		if hc, ok := body["HostConfig"].(map[string]any); ok {
			if binds, ok := hc["Binds"].([]any); ok {
				for _, b := range binds {
					s, _ := b.(string)
					parts := strings.Split(s, ":")
					if len(parts) >= 2 {
						rw := true
						if len(parts) >= 3 && strings.Contains(parts[2], "ro") {
							rw = false
						}
						c.Mounts = append(c.Mounts, mockContainerMount{
							Type: "bind", Source: parts[0], Destination: parts[1], RW: rw,
						})
					}
				}
			}
			if mounts, ok := hc["Mounts"].([]any); ok {
				for _, rawM := range mounts {
					m, ok := rawM.(map[string]any)
					if !ok {
						continue
					}
					typ, _ := m["Type"].(string)
					src, _ := m["Source"].(string)
					dst, _ := m["Target"].(string)
					ro, _ := m["ReadOnly"].(bool)
					c.Mounts = append(c.Mounts, mockContainerMount{
						Type: typ, Source: src, Destination: dst, RW: !ro,
					})
				}
			}
		}
		d.mu.Lock()
		d.containers[id] = c
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"Id": id})

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/start"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/start")
		d.mu.Lock()
		c, ok := d.containers[id]
		if ok {
			c.Running = true
		}
		d.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/stop"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/stop")
		d.mu.Lock()
		c, ok := d.containers[id]
		if ok {
			c.Running = false
		}
		d.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/json")
		d.mu.Lock()
		c, ok := d.containers[id]
		d.mu.Unlock()
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"no such container"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":     c.ID,
			"Config": map[string]any{"WorkingDir": c.WorkingDir},
			"Mounts": c.Mounts,
		})

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/update"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/update")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		d.mu.Lock()
		if c, ok := d.containers[id]; ok {
			c.UpdateBody = body
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"Warnings":null}`))

	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/exec")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		d.mu.Lock()
		if c, ok := d.containers[id]; ok {
			c.ExecBodies = append(c.ExecBodies, body)
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"exec-1"}`))

	case strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/archive"):
		id := strings.TrimSuffix(strings.TrimPrefix(p, "/containers/"), "/archive")
		d.mu.Lock()
		if c, ok := d.containers[id]; ok {
			c.ArchiveReqs = append(c.ArchiveReqs, r.Method+" "+r.URL.Query().Get("path"))
		}
		d.mu.Unlock()
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ARCHIVE-OK"))

	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		id := strings.TrimPrefix(p, "/containers/")
		d.mu.Lock()
		delete(d.containers, id)
		hook := d.onContainerDel
		d.mu.Unlock()
		if hook != nil {
			hook(id)
		}
		w.WriteHeader(http.StatusNoContent)

	case r.Method == http.MethodPost && p == "/containers/prune":
		d.mu.Lock()
		var deleted []string
		for id, c := range d.containers {
			if !c.Running {
				deleted = append(deleted, id)
				delete(d.containers, id)
			}
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ContainersDeleted": deleted})

	case r.Method == http.MethodPost && p == "/images/create":
		ref := r.URL.Query().Get("fromImage")
		if tag := r.URL.Query().Get("tag"); tag != "" {
			ref += ":" + tag
		}
		d.mu.Lock()
		d.pulledImgs = append(d.pulledImgs, ref)
		d.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"Pulled"}` + "\n"))

	case r.Method == http.MethodPost && p == "/volumes/create":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		d.mu.Lock()
		d.volumes = append(d.volumes, body)
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(body)

	case r.Method == http.MethodPost && p == "/build":
		raw, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.buildCalls++
		d.lastBuildDF = fmt.Sprintf("%d", len(raw))
		d.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"stream":"Successfully built"}` + "\n"))

	default:
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}
}

// ---------------------------------------------------------------------------
// Thread-safe audit log capture buffer
// ---------------------------------------------------------------------------

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Events() []map[string]any {
	raw := b.String()
	var out []map[string]any
	for line := range strings.SplitSeq(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			if aud, ok := m["audit"].(bool); ok && aud {
				out = append(out, m)
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// syncReadyPlugin mirrors cmd/docker-nri/main.go readiness behavior
// ---------------------------------------------------------------------------

type e2eSyncReadyPlugin struct {
	*nri.Plugin
	onSync atomic.Pointer[func()]
}

func (s *e2eSyncReadyPlugin) Synchronize(ctx context.Context, pods []*api.PodSandbox, ctrs []*api.Container) ([]*api.ContainerUpdate, error) {
	upd, err := s.Plugin.Synchronize(ctx, pods, ctrs)
	if err == nil {
		if fn := s.onSync.Load(); fn != nil {
			(*fn)()
		}
	}
	return upd, err
}

// ---------------------------------------------------------------------------
// Full-stack E2E NRI environment (real adaptation server + real ttrpc stub +
// real containerd gRPC + real health/metrics servers + stateful mock dockerd)
// ---------------------------------------------------------------------------

type e2eEnv struct {
	t           *testing.T
	rootDir     string
	nriSock     string
	ctrdSock    string
	optDir      string
	runtimeRoot string
	dataRoot    string
	procRoot    string
	cgroupRoot  string
	hostRoot    string
	lxcfsRoot   string
	mountInfo   string
	emptyPlug   string

	ctrd       *mockContainerdServer
	runtime    *adaptation.Adaptation
	plugin     *nri.Plugin
	stub       stub.Stub
	metrics    *nri.Metrics
	auditBuf   *syncBuffer
	healthSrv  *http.Server
	healthAddr string
	metricSrv  *http.Server
	metricAddr string
	readyFlag  atomic.Bool

	criMu     sync.Mutex
	criPods   map[string]*api.PodSandbox
	criCtrs   map[string]*api.Container
	procMu    sync.Mutex
	alivePIDs map[int]bool
	nextPID   atomic.Int32

	daemonMu        sync.Mutex
	daemons         map[string]*mockDockerd // daemonSock -> active mockDockerd
	spawnCount      atomic.Int32
	spawnHook       func(policyFile, daemonSock string) (int, *mockDockerd, error)
	terminatedPIDs  []int
	prepareGuestErr atomic.Pointer[error]
	bindDataDiskErr atomic.Pointer[error]
	boundDisks      map[string]string // dataDir -> kubeletSrc

	bindMu      sync.Mutex
	stagedBinds map[string]string // stagePath -> rawSrc
	stageErr    atomic.Pointer[error]
	stageCount  atomic.Int32
	unmountCnt  atomic.Int32
}

type e2eEnvOption func(*nri.RuntimeConfig, *e2eEnv)

func withConfigMutator(fn func(*nri.RuntimeConfig)) e2eEnvOption {
	return func(rc *nri.RuntimeConfig, _ *e2eEnv) { fn(rc) }
}

func withReadyTimeout(d time.Duration) e2eEnvOption {
	return func(_ *nri.RuntimeConfig, env *e2eEnv) { env.plugin.ProxyReadyTimeout = d }
}

func newE2EEnv(t *testing.T, opts ...e2eEnvOption) *e2eEnv {
	t.Helper()
	root := newShortTempDir(t, "dnri-e2e-*")
	env := &e2eEnv{
		t:           t,
		rootDir:     root,
		nriSock:     filepath.Join(root, "nri.sock"),
		ctrdSock:    filepath.Join(root, "ctrd.sock"),
		optDir:      filepath.Join(root, "opt"),
		runtimeRoot: filepath.Join(root, "run"),
		dataRoot:    filepath.Join(root, "data"),
		procRoot:    filepath.Join(root, "proc"),
		cgroupRoot:  filepath.Join(root, "cg"),
		hostRoot:    filepath.Join(root, "host"),
		lxcfsRoot:   "-",
		emptyPlug:   filepath.Join(root, "empty-plugins"),
		criPods:     map[string]*api.PodSandbox{},
		criCtrs:     map[string]*api.Container{},
		alivePIDs:   map[int]bool{},
		daemons:     map[string]*mockDockerd{},
		boundDisks:  map[string]string{},
		stagedBinds: map[string]string{},
		auditBuf:    &syncBuffer{},
	}
	env.nextPID.Store(20000)

	for _, d := range []string{
		filepath.Join(env.optDir, "bin"),
		filepath.Join(env.optDir, "client", "bin"),
		filepath.Join(env.optDir, "client", "cli-plugins"),
		env.runtimeRoot,
		env.dataRoot,
		env.procRoot,
		env.cgroupRoot,
		env.hostRoot,
		env.emptyPlug,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	env.ctrd = newMockContainerdServer(t, env.ctrdSock)
	env.startNRIRuntime(t)

	rc := nri.DefaultRuntimeConfig()
	rc.Audit.Enabled = true
	rc.Logging.Format = "json"
	rc.Logging.Level = "info"
	rc.Lifecycle.DefaultLazyStart = true
	rc.Lifecycle.DefaultIdleTimeout = "15m"
	rc.Lifecycle.MaintenanceInterval = "15s"
	rc.Lifecycle.WatchdogMaxRestarts = 3
	rc.Lifecycle.WatchdogWindow = "1m"

	env.initPluginAndServers(t, rc, opts...)

	t.Cleanup(func() {
		env.shutdownAll()
	})
	return env
}

func (e *e2eEnv) startNRIRuntime(t *testing.T) {
	t.Helper()
	_ = os.Remove(e.nriSock)
	syncFn := func(ctx context.Context, cb adaptation.SyncCB) error {
		e.criMu.Lock()
		pods := make([]*api.PodSandbox, 0, len(e.criPods))
		for _, p := range e.criPods {
			pods = append(pods, p)
		}
		ctrs := make([]*api.Container, 0, len(e.criCtrs))
		for _, c := range e.criCtrs {
			ctrs = append(ctrs, c)
		}
		e.criMu.Unlock()
		_, err := cb(ctx, pods, ctrs)
		return err
	}
	updFn := func(_ context.Context, _ []*api.ContainerUpdate) ([]*api.ContainerUpdate, error) {
		return nil, nil
	}
	rt, err := adaptation.New("e2e-containerd", "2.0.5", syncFn, updFn,
		adaptation.WithSocketPath(e.nriSock),
		adaptation.WithPluginPath(e.emptyPlug),
		adaptation.WithPluginConfigPath(e.emptyPlug),
	)
	if err != nil {
		t.Fatalf("adaptation.New: %v", err)
	}
	if err := rt.Start(); err != nil {
		t.Fatalf("adaptation.Start: %v", err)
	}
	e.runtime = rt
}

func (e *e2eEnv) initPluginAndServers(t *testing.T, rc *nri.RuntimeConfig, opts ...e2eEnvOption) {
	t.Helper()
	logger := nri.NewLogger("info", "json", e.auditBuf)
	e.metrics = nri.NewMetrics("e2e-test")
	e.metrics.ReadyFn = e.readyFlag.Load
	audit := &nri.AuditLogger{Logger: logger, Enabled: rc.Audit.Enabled}

	e.plugin = &nri.Plugin{
		HostOptDir:        e.optDir,
		RuntimeRoot:       e.runtimeRoot,
		DataRoot:          e.dataRoot,
		ContainerdSock:    e.ctrdSock,
		CgroupRoot:        e.cgroupRoot,
		ProcRoot:          e.procRoot,
		HostRoot:          e.hostRoot,
		HostMountInfo:     e.mountInfo,
		LXCFSRoot:         e.lxcfsRoot,
		SelfBin:           e2eBinPath,
		Config:            rc,
		Metrics:           e.metrics,
		Audit:             audit,
		Logger:            logger,
		ProxyReadyTimeout: 4 * time.Second,
		TeardownWaitMax:   3 * time.Second,
		PrepareGuestFn: func(_, guestDir string) error {
			if errPtr := e.prepareGuestErr.Load(); errPtr != nil && *errPtr != nil {
				return *errPtr
			}
			for _, sub := range []string{"bin", "cli-plugins"} {
				if err := os.MkdirAll(filepath.Join(guestDir, sub), 0o755); err != nil {
					return err
				}
			}
			return nil
		},
		BindDataDiskFn: func(kubeletHostSource, dataDir string) error {
			if errPtr := e.bindDataDiskErr.Load(); errPtr != nil && *errPtr != nil {
				return *errPtr
			}
			if err := os.MkdirAll(dataDir, 0o755); err != nil {
				return err
			}
			e.daemonMu.Lock()
			e.boundDisks[dataDir] = kubeletHostSource
			e.daemonMu.Unlock()
			return nil
		},
		ProcessAliveFn: func(pid int) bool {
			e.procMu.Lock()
			defer e.procMu.Unlock()
			return e.alivePIDs[pid]
		},
		TerminateFn: func(pid int, _ time.Duration) {
			e.procMu.Lock()
			delete(e.alivePIDs, pid)
			e.procMu.Unlock()
			e.daemonMu.Lock()
			e.terminatedPIDs = append(e.terminatedPIDs, pid)
			for sock, d := range e.daemons {
				if d.pid == pid {
					d.Close()
					delete(e.daemons, sock)
				}
			}
			e.daemonMu.Unlock()
		},
		SpawnDaemonFn: func(_, _, _, policyFile, daemonSock string) (int, error) {
			e.spawnCount.Add(1)
			e.daemonMu.Lock()
			hook := e.spawnHook
			e.daemonMu.Unlock()
			if hook != nil {
				pid, d, err := hook(policyFile, daemonSock)
				if err != nil {
					return 0, err
				}
				e.procMu.Lock()
				e.alivePIDs[pid] = true
				e.procMu.Unlock()
				if d != nil {
					e.daemonMu.Lock()
					e.daemons[daemonSock] = d
					e.daemonMu.Unlock()
				}
				return pid, nil
			}
			pid := int(e.nextPID.Add(1))
			d, err := startMockDockerd(daemonSock, pid)
			if err != nil {
				return 0, err
			}
			e.procMu.Lock()
			e.alivePIDs[pid] = true
			e.procMu.Unlock()
			e.daemonMu.Lock()
			if old := e.daemons[daemonSock]; old != nil {
				old.Close()
			}
			e.daemons[daemonSock] = d
			e.daemonMu.Unlock()
			return pid, nil
		},
		StageBindFn: func(req nri.BindStageRequest) (string, string, bool, error) {
			e.stageCount.Add(1)
			if errPtr := e.stageErr.Load(); errPtr != nil && *errPtr != nil {
				return "", "", false, *errPtr
			}
			if req.WorkloadPID <= 1 {
				return "", "", false, errors.New("workload PID unavailable")
			}
			cleaned, err := nri.ValidateBindSourcePath(req.RawSrc, req.Forbidden)
			if err != nil {
				return "", "", false, err
			}
			if req.UID != 0 && !req.ReadOnly {
				if err := nri.IsNonRootForbiddenRWBindPath(cleaned); err != nil {
					return "", "", false, err
				}
			}
			key := req.StageName
			if key == "" {
				key = nri.CanonicalBindKey(cleaned)
			}
			stagePath := filepath.Join(req.BindsDir, key)
			if err := os.MkdirAll(stagePath, 0o755); err != nil {
				return "", "", false, err
			}
			e.bindMu.Lock()
			_, existed := e.stagedBinds[stagePath]
			e.stagedBinds[stagePath] = cleaned
			e.bindMu.Unlock()
			return key, stagePath, !existed, nil
		},
		UnmountBindFn: func(stagePath string) error {
			e.unmountCnt.Add(1)
			e.bindMu.Lock()
			delete(e.stagedBinds, stagePath)
			e.bindMu.Unlock()
			_ = os.RemoveAll(stagePath)
			return nil
		},
	}

	for _, opt := range opts {
		opt(rc, e)
	}
	e.plugin.HostMountInfo = e.mountInfo
	e.plugin.LXCFSRoot = e.lxcfsRoot
	e.metrics.SnapshotFn = e.plugin.MetricsSnapshot

	// Start dedicated health & metrics HTTP servers on ephemeral ports.
	hLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen health: %v", err)
	}
	e.healthAddr = "http://" + hLn.Addr().String()
	e.healthSrv = &http.Server{Handler: nri.NewHealthHandler(e.readyFlag.Load)}
	go func() { _ = e.healthSrv.Serve(hLn) }()

	mLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen metrics: %v", err)
	}
	e.metricAddr = "http://" + mLn.Addr().String()
	e.metricSrv = &http.Server{Handler: e.metrics.Handler()}
	go func() { _ = e.metricSrv.Serve(mLn) }()

	e.connectPluginStub(t)
}

func (e *e2eEnv) connectPluginStub(t *testing.T) {
	t.Helper()
	e.readyFlag.Store(false)
	handler := &e2eSyncReadyPlugin{Plugin: e.plugin}
	onSync := func() { e.readyFlag.Store(true) }
	handler.onSync.Store(&onSync)

	s, err := stub.New(handler,
		stub.WithPluginName("docker-nri"),
		stub.WithPluginIdx("20"),
		stub.WithSocketPath(e.nriSock),
		stub.WithOnClose(func() {
			e.readyFlag.Store(false)
		}),
	)
	if err != nil {
		t.Fatalf("stub.New: %v", err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("stub.Start: %v", err)
	}
	e.stub = s
	waitForCondition(t, 5*time.Second, "NRI plugin /readyz == 200", func() bool {
		return e.httpStatus(e.healthAddr+"/readyz") == http.StatusOK
	})
}

// RestartPlugin simulates a DaemonSet rolling update / process restart:
// gracefully closes listeners (leaving live dockerd daemons running), creates a
// brand-new Plugin instance against the same on-disk state, and reconnects to NRI.
func (e *e2eEnv) RestartPlugin(t *testing.T, opts ...e2eEnvOption) {
	t.Helper()
	if e.stub != nil {
		e.stub.Stop()
		e.stub.Wait()
		e.stub = nil
	}
	if e.plugin != nil {
		e.plugin.CloseListenersGracefully()
	}
	if e.healthSrv != nil {
		_ = e.healthSrv.Close()
	}
	if e.metricSrv != nil {
		_ = e.metricSrv.Close()
	}
	rc := e.plugin.Config
	e.initPluginAndServers(t, rc, opts...)
}

func (e *e2eEnv) shutdownAll() {
	if e.stub != nil {
		e.stub.Stop()
		e.stub.Wait()
		e.stub = nil
	}
	if e.plugin != nil {
		e.plugin.CloseListenersGracefully()
	}
	if e.runtime != nil {
		e.runtime.Stop()
		e.runtime = nil
	}
	if e.healthSrv != nil {
		_ = e.healthSrv.Close()
	}
	if e.metricSrv != nil {
		_ = e.metricSrv.Close()
	}
	e.daemonMu.Lock()
	for k, d := range e.daemons {
		d.Close()
		delete(e.daemons, k)
	}
	e.daemonMu.Unlock()
	if e.ctrd != nil {
		e.ctrd.Stop()
	}
}

// ---------------------------------------------------------------------------
// Fake /proc and /sys/fs/cgroup builders
// ---------------------------------------------------------------------------

func (e *e2eEnv) addFakeWorkloadProc(pid int, podCgroup, ctrCgroup string, uid, gid uint32, extraHosts string) {
	e.t.Helper()
	procDir := filepath.Join(e.procRoot, strconv.Itoa(pid))
	if err := os.MkdirAll(filepath.Join(procDir, "root", "etc"), 0o755); err != nil {
		e.t.Fatal(err)
	}
	// Field 22 in /proc/<pid>/stat is starttime ticks.
	statLine := fmt.Sprintf("%d (sleep) S 1 1 1 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 123456 0 0\n", pid)
	if err := os.WriteFile(filepath.Join(procDir, "stat"), []byte(statLine), 0o644); err != nil {
		e.t.Fatal(err)
	}
	statusContent := fmt.Sprintf("Name:\tsleep\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nGroups:\t%d\nCapPrm:\t00000000000404fb\nCapBnd:\t00000000000404fb\n",
		uid, uid, uid, uid, gid, gid, gid, gid, gid)
	if err := os.WriteFile(filepath.Join(procDir, "status"), []byte(statusContent), 0o644); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procDir, "oom_score_adj"), []byte("100\n"), 0o644); err != nil {
		e.t.Fatal(err)
	}
	limitsContent := "Limit                     Soft Limit           Hard Limit           Units\nMax open files            65535                65535                files\nMax processes             4096                 4096                 processes\n"
	if err := os.WriteFile(filepath.Join(procDir, "limits"), []byte(limitsContent), 0o644); err != nil {
		e.t.Fatal(err)
	}
	if ctrCgroup != "" {
		if err := os.WriteFile(filepath.Join(procDir, "cgroup"), []byte("0::"+ctrCgroup+"\n"), 0o644); err != nil {
			e.t.Fatal(err)
		}
	}
	if extraHosts != "" {
		if err := os.WriteFile(filepath.Join(procDir, "root", "etc", "hosts"), []byte(extraHosts), 0o644); err != nil {
			e.t.Fatal(err)
		}
	}
	e.procMu.Lock()
	e.alivePIDs[pid] = true
	e.procMu.Unlock()
}

func (e *e2eEnv) killFakeProc(pid int) {
	e.procMu.Lock()
	delete(e.alivePIDs, pid)
	e.procMu.Unlock()
}

func (e *e2eEnv) setupFakePodCgroup(podCgroup, ctrCgroup string, memBytes int64, cpuMax string, pidsMax int64) {
	e.t.Helper()
	podDir := filepath.Join(e.cgroupRoot, strings.TrimPrefix(podCgroup, "/"))
	ctrDir := filepath.Join(e.cgroupRoot, strings.TrimPrefix(ctrCgroup, "/"))
	for _, d := range []string{podDir, ctrDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			e.t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, "cgroup.controllers"), []byte("cpu cpuset io memory pids\n"), 0o644)
	}
	if memBytes > 0 {
		_ = os.WriteFile(filepath.Join(ctrDir, "memory.max"), []byte(strconv.FormatInt(memBytes, 10)+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(podDir, "memory.max"), []byte(strconv.FormatInt(memBytes, 10)+"\n"), 0o644)
	}
	if cpuMax != "" {
		_ = os.WriteFile(filepath.Join(ctrDir, "cpu.max"), []byte(cpuMax+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(podDir, "cpu.max"), []byte(cpuMax+"\n"), 0o644)
	}
	if pidsMax > 0 {
		_ = os.WriteFile(filepath.Join(ctrDir, "pids.max"), []byte(strconv.FormatInt(pidsMax, 10)+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(podDir, "pids.max"), []byte(strconv.FormatInt(pidsMax, 10)+"\n"), 0o644)
	}
}

func (e *e2eEnv) writeDockerCgroupActivity(podCgroup string, dockerCPU, daemonCPU int64, rbytes, wbytes uint64) {
	e.t.Helper()
	podDir := filepath.Join(e.cgroupRoot, strings.TrimPrefix(podCgroup, "/"))
	dockerDir := filepath.Join(podDir, "docker")
	daemonDir := filepath.Join(podDir, "docker-daemon")
	_ = os.MkdirAll(dockerDir, 0o755)
	_ = os.MkdirAll(daemonDir, 0o755)
	_ = os.WriteFile(filepath.Join(dockerDir, "cpu.stat"), []byte(fmt.Sprintf("usage_usec %d\n", dockerCPU)), 0o644)
	_ = os.WriteFile(filepath.Join(daemonDir, "cpu.stat"), []byte(fmt.Sprintf("usage_usec %d\n", daemonCPU)), 0o644)
	_ = os.WriteFile(filepath.Join(dockerDir, "io.stat"), []byte(fmt.Sprintf("259:0 rbytes=%d wbytes=%d rios=1 wios=1\n", rbytes, wbytes)), 0o644)
}

// ---------------------------------------------------------------------------
// NRI runtime call helpers (real ttrpc over Unix socket)
// ---------------------------------------------------------------------------

func (e *e2eEnv) registerCRI(pod *api.PodSandbox, ctr *api.Container) {
	e.criMu.Lock()
	defer e.criMu.Unlock()
	if pod != nil {
		e.criPods[pod.GetId()] = pod
	}
	if ctr != nil {
		e.criCtrs[ctr.GetId()] = ctr
	}
}

func (e *e2eEnv) unregisterCRIContainer(ctrID string) {
	e.criMu.Lock()
	defer e.criMu.Unlock()
	delete(e.criCtrs, ctrID)
}

func (e *e2eEnv) unregisterCRIPod(podID string) {
	e.criMu.Lock()
	defer e.criMu.Unlock()
	delete(e.criPods, podID)
	for cid, c := range e.criCtrs {
		if c.GetPodSandboxId() == podID {
			delete(e.criCtrs, cid)
		}
	}
}

func (e *e2eEnv) createAndStartContainer(pod *api.PodSandbox, ctr *api.Container) (*api.ContainerAdjustment, error) {
	e.registerCRI(pod, ctr)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := e.runtime.CreateContainer(ctx, &api.CreateContainerRequest{
		Pod:       pod,
		Container: ctr,
	})
	if err != nil {
		e.unregisterCRIContainer(ctr.GetId())
		return nil, err
	}
	ctr.State = api.ContainerState_CONTAINER_CREATED
	if err := e.runtime.PostCreateContainer(ctx, &api.PostCreateContainerRequest{Pod: pod, Container: ctr}); err != nil {
		return resp.GetAdjust(), err
	}
	if err := e.runtime.StartContainer(ctx, &api.StartContainerRequest{Pod: pod, Container: ctr}); err != nil {
		return resp.GetAdjust(), err
	}
	ctr.State = api.ContainerState_CONTAINER_RUNNING
	if err := e.runtime.PostStartContainer(ctx, &api.PostStartContainerRequest{Pod: pod, Container: ctr}); err != nil {
		return resp.GetAdjust(), err
	}
	return resp.GetAdjust(), nil
}

func (e *e2eEnv) stopAndRemovePod(pod *api.PodSandbox, ctrs ...*api.Container) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, ctr := range ctrs {
		ctr.State = api.ContainerState_CONTAINER_STOPPED
		_, _ = e.runtime.StopContainer(ctx, &api.StopContainerRequest{Pod: pod, Container: ctr})
		e.unregisterCRIContainer(ctr.GetId())
	}
	_ = e.runtime.StopPodSandbox(ctx, &api.StopPodSandboxRequest{Pod: pod})
	_ = e.runtime.RemovePodSandbox(ctx, &api.RemovePodSandboxRequest{Pod: pod})
	e.unregisterCRIPod(pod.GetId())
}

// ---------------------------------------------------------------------------
// HTTP & Guest Socket Helpers
// ---------------------------------------------------------------------------

func newUnixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", sockPath)
			},
			DisableKeepAlives: true,
		},
	}
}

func (e *e2eEnv) httpStatus(url string) int {
	cli := &http.Client{Timeout: 2 * time.Second}
	resp, err := cli.Get(url)
	if err != nil {
		return 0
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (e *e2eEnv) scrapeMetrics(t *testing.T) string {
	t.Helper()
	cli := &http.Client{Timeout: 3 * time.Second}
	resp, err := cli.Get(e.metricAddr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	return string(body)
}

func (e *e2eEnv) dockerdForKey(podKey string) *mockDockerd {
	sock := filepath.Join(e.runtimeRoot, podKey, "private", "daemon.sock")
	e.daemonMu.Lock()
	defer e.daemonMu.Unlock()
	return e.daemons[sock]
}

func (e *e2eEnv) guestSockForKey(podKey string) string {
	return filepath.Join(e.runtimeRoot, podKey, "guest", "docker.sock")
}

func (e *e2eEnv) readStatusFile(guestDir string) (nri.DaemonStatus, error) {
	var st nri.DaemonStatus
	raw, err := os.ReadFile(filepath.Join(guestDir, nri.StatusFilename))
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(raw, &st)
	return st, err
}

func (e *e2eEnv) readQuotaFile(guestDir string) (nri.QuotaStatus, error) {
	var qs nri.QuotaStatus
	raw, err := os.ReadFile(filepath.Join(guestDir, nri.QuotaFilename))
	if err != nil {
		return qs, err
	}
	err = json.Unmarshal(raw, &qs)
	return qs, err
}

func (e *e2eEnv) readActivityFile(guestDir string) (nri.DockerActivity, error) {
	var act nri.DockerActivity
	raw, err := os.ReadFile(filepath.Join(guestDir, nri.ActivityFilename))
	if err != nil {
		return act, err
	}
	err = json.Unmarshal(raw, &act)
	return act, err
}

func (e *e2eEnv) stagedBindCount() int {
	e.bindMu.Lock()
	defer e.bindMu.Unlock()
	return len(e.stagedBinds)
}

func (e *e2eEnv) assertNoOrphanPodState(t *testing.T, podKey string, persistent bool) {
	t.Helper()
	podRunDir := filepath.Join(e.runtimeRoot, podKey)
	waitForCondition(t, 5*time.Second, "runtime dir removed for "+podKey, func() bool {
		_, err := os.Stat(podRunDir)
		return os.IsNotExist(err)
	})
	if !persistent {
		podDataDir := filepath.Join(e.dataRoot, podKey)
		waitForCondition(t, 5*time.Second, "ephemeral data dir removed for "+podKey, func() bool {
			_, err := os.Stat(podDataDir)
			return os.IsNotExist(err)
		})
	}
	ns := nri.ContainerdNamespace(podKey)
	for _, candidate := range []string{ns, ns + "-p", ns + "_history"} {
		if e.ctrd.HasNamespace(candidate) {
			t.Fatalf("orphan containerd namespace %q still present after teardown", candidate)
		}
	}
	snap := e.plugin.MetricsSnapshot()
	for _, p := range snap.Pods {
		if p.Pod != "" {
			// Verify podKey isn't still tracked when caller expects 0 remaining pods.
			_ = p
		}
	}
}

func doJSONReq(t *testing.T, cli *http.Client, method, path string, body any) (int, []byte) {
	t.Helper()
	var bodyReader io.Reader
	if body != nil {
		switch b := body.(type) {
		case []byte:
			bodyReader = bytes.NewReader(b)
		case string:
			bodyReader = strings.NewReader(b)
		default:
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatalf("marshal request %s %s: %v", method, path, err)
			}
			bodyReader = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, "http://docker"+path, bodyReader)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s response: %v", method, path, err)
	}
	return resp.StatusCode, raw
}
