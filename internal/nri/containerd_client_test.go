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
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

func TestSnapshotRemovalOrderLeavesFirst(t *testing.T) {
	// base <- l1 <- l2 <- {active-a, active-b}; base2 standalone; parent outside set.
	infos := []snapshotInfo{
		{Name: "base"},
		{Name: "l2", Parent: "l1"},
		{Name: "active-a", Parent: "l2"},
		{Name: "l1", Parent: "base"},
		{Name: "active-b", Parent: "l2"},
		{Name: "base2", Parent: "outside"},
	}
	order := snapshotRemovalOrder(infos)
	if len(order) != len(infos) {
		t.Fatalf("order=%v, want %d entries", order, len(infos))
	}
	pos := map[string]int{}
	for i, n := range order {
		pos[n] = i
	}
	for _, si := range infos {
		if pp, ok := pos[si.Parent]; ok && pp < pos[si.Name] {
			t.Fatalf("parent %s removed before child %s: %v", si.Parent, si.Name, order)
		}
	}
}

func TestSnapshotRemovalOrderCycleStillAttempted(t *testing.T) {
	order := snapshotRemovalOrder([]snapshotInfo{{Name: "a", Parent: "b"}, {Name: "b", Parent: "a"}, {Name: "c"}})
	slices.Sort(order)
	if !slices.Equal(order, []string{"a", "b", "c"}) {
		t.Fatalf("order=%v", order)
	}
}

func TestProtoDecodeHelpers(t *testing.T) {
	// ListNamespacesResponse{namespaces: [{name: "a"}, {name: "b", labels: ...}]}
	ns1 := appendStringField(nil, 1, "a")
	ns2 := appendStringField(nil, 1, "b")
	ns2 = protowire.AppendTag(ns2, 2, protowire.BytesType)
	ns2 = protowire.AppendBytes(ns2, appendStringField(appendStringField(nil, 1, "k"), 2, "v"))
	var resp []byte
	for _, m := range [][]byte{ns1, ns2} {
		resp = protowire.AppendTag(resp, 1, protowire.BytesType)
		resp = protowire.AppendBytes(resp, m)
	}
	got, err := repeatedSubmessageString(resp, 1, 1)
	if err != nil || !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("got=%v err=%v", got, err)
	}

	proc := appendStringField(nil, 1, "cid")
	proc = appendStringField(proc, 2, "eid")
	proc = appendUint32Field(proc, 3, 4242)
	p, err := decodeProcess(proc)
	if err != nil || p.ContainerID != "cid" || p.ID != "eid" || p.PID != 4242 {
		t.Fatalf("p=%+v err=%v", p, err)
	}

	if _, err := repeatedSubmessageString([]byte{0x0a, 0xff}, 1, 1); err == nil {
		t.Fatal("expected parse error for truncated message")
	}
	if appendBoolField(nil, 1, false) != nil || appendStringField(nil, 1, "") != nil {
		t.Fatal("zero values must be omitted")
	}
}

func TestRawCodecRoundTrip(t *testing.T) {
	c := rawCodec{}
	b, err := c.Marshal([]byte{1, 2})
	if err != nil || len(b) != 2 {
		t.Fatalf("marshal: %v %v", b, err)
	}
	var out []byte
	if err := c.Unmarshal([]byte{3, 4}, &out); err != nil || !slices.Equal(out, []byte{3, 4}) {
		t.Fatalf("unmarshal: %v %v", out, err)
	}
	if _, err := c.Marshal("x"); err == nil {
		t.Fatal("expected error for unsupported type")
	}
}

// fakeContainerd implements the subset of containerd services used by the client.
type fakeContainerd struct {
	mu         sync.Mutex
	namespaces map[string]*fakeNS
	calls      []string
}

type fakeNS struct {
	tasks      map[string]uint32
	containers []string
	leases     []string
	images     []string
	snapshots  []snapshotInfo
	usage      map[string]int64
	usageErr   map[string]codes.Code
	content    []string
}

func encodeRepeated(num protowire.Number, msgs [][]byte) []byte {
	var out []byte
	for _, m := range msgs {
		out = protowire.AppendTag(out, num, protowire.BytesType)
		out = protowire.AppendBytes(out, m)
	}
	return out
}

func (f *fakeContainerd) handle(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	var req []byte
	if err := stream.RecvMsg(&req); err != nil {
		return err
	}
	md, _ := metadata.FromIncomingContext(stream.Context())
	nsName := ""
	if v := md.Get(containerdNamespaceHeader); len(v) > 0 {
		nsName = v[0]
	}
	str := func(num protowire.Number) string {
		var s string
		_ = walkFields(req, func(n protowire.Number, typ protowire.Type, val []byte, _ uint64) {
			if n == num && typ == protowire.BytesType {
				s = string(val)
			}
		})
		return s
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	short := method[strings.LastIndex(method, ".")+1:]
	f.calls = append(f.calls, nsName+":"+short)
	ns := f.namespaces[nsName]
	needNS := !strings.HasPrefix(method, svcNamespaces)
	if needNS && ns == nil {
		return status.Error(codes.NotFound, "namespace not found")
	}
	var resp []byte
	switch method {
	case svcNamespaces + "List":
		var msgs [][]byte
		for n := range f.namespaces {
			msgs = append(msgs, appendStringField(nil, 1, n))
		}
		resp = encodeRepeated(1, msgs)
	case svcNamespaces + "Delete":
		delete(f.namespaces, str(1))
	case svcTasks + "List":
		var msgs [][]byte
		for id, pid := range ns.tasks {
			msgs = append(msgs, appendUint32Field(appendStringField(nil, 1, id), 3, pid))
		}
		resp = encodeRepeated(1, msgs)
	case svcTasks + "Get":
		pid, ok := ns.tasks[str(1)]
		if !ok {
			return status.Error(codes.NotFound, "no task")
		}
		resp = encodeRepeated(1, [][]byte{appendUint32Field(appendStringField(nil, 1, str(1)), 3, pid)})
	case svcTasks + "Kill":
	case svcTasks + "Delete":
		delete(ns.tasks, str(1))
	case svcContainers + "List":
		var msgs [][]byte
		for _, id := range ns.containers {
			msgs = append(msgs, appendStringField(nil, 1, id))
		}
		resp = encodeRepeated(1, msgs)
	case svcContainers + "Delete":
		ns.containers = slices.DeleteFunc(ns.containers, func(s string) bool { return s == str(1) })
	case svcLeases + "List":
		var msgs [][]byte
		for _, id := range ns.leases {
			msgs = append(msgs, appendStringField(nil, 1, id))
		}
		resp = encodeRepeated(1, msgs)
	case svcLeases + "Delete":
		ns.leases = slices.DeleteFunc(ns.leases, func(s string) bool { return s == str(1) })
	case svcImages + "List":
		var msgs [][]byte
		for _, id := range ns.images {
			msgs = append(msgs, appendStringField(nil, 1, id))
		}
		resp = encodeRepeated(1, msgs)
	case svcImages + "Delete":
		ns.images = slices.DeleteFunc(ns.images, func(s string) bool { return s == str(1) })
	case svcSnapshots + "List":
		if str(1) != "overlayfs" {
			return status.Error(codes.InvalidArgument, "unknown snapshotter")
		}
		// Stream two batches to exercise multi-message server streams.
		var a, b [][]byte
		for i, si := range ns.snapshots {
			m := appendStringField(appendStringField(nil, 1, si.Name), 2, si.Parent)
			if i%2 == 0 {
				a = append(a, m)
			} else {
				b = append(b, m)
			}
		}
		if err := stream.SendMsg(encodeRepeated(1, a)); err != nil {
			return err
		}
		resp = encodeRepeated(1, b)
	case svcSnapshots + "Remove":
		key := str(2)
		for _, si := range ns.snapshots {
			if si.Parent == key {
				return status.Error(codes.FailedPrecondition, "has children")
			}
		}
		ns.snapshots = slices.DeleteFunc(ns.snapshots, func(si snapshotInfo) bool { return si.Name == key })
	case svcSnapshots + "Usage":
		if code, bad := ns.usageErr[str(2)]; bad {
			return status.Error(code, "injected snapshot usage failure")
		}
		resp = protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(ns.usage[str(2)]))
	case svcContent + "List":
		var msgs [][]byte
		for _, d := range ns.content {
			msgs = append(msgs, appendStringField(nil, 1, d))
		}
		resp = encodeRepeated(1, msgs)
	case svcContent + "Delete":
		ns.content = slices.DeleteFunc(ns.content, func(s string) bool { return s == str(1) })
	default:
		return status.Errorf(codes.Unimplemented, "unknown method %s", method)
	}
	return stream.SendMsg(resp)
}

func startFakeContainerd(t *testing.T, f *fakeContainerd) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ctrd")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.UnknownServiceHandler(f.handle), grpc.ForceServerCodec(rawCodec{}))
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		closeContainerdClients()
		srv.Stop()
		_ = os.RemoveAll(dir)
	})
	return sock
}

func newFakeNS() *fakeNS {
	return &fakeNS{
		tasks:      map[string]uint32{"c1": 101},
		containers: []string{"c1", "c2"},
		leases:     []string{"l1"},
		images:     []string{"docker.io/library/alpine:latest"},
		snapshots: []snapshotInfo{
			{Name: "base"},
			{Name: "mid", Parent: "base"},
			{Name: "top-a", Parent: "mid"},
			{Name: "top-b", Parent: "mid"},
		},
		usage:   map[string]int64{"base": 1000, "mid": 200, "top-a": 30, "top-b": 4},
		content: []string{"sha256:aa", "sha256:bb"},
	}
}

func TestContainerdClientPurgeNamespace(t *testing.T) {
	f := &fakeContainerd{namespaces: map[string]*fakeNS{
		"docker-nri-pod1":         newFakeNS(),
		"docker-nri-pod1_history": newFakeNS(),
		"docker-nri-pod2":         newFakeNS(),
		"k8s.io":                  newFakeNS(),
	}}
	sock := startFakeContainerd(t, f)

	PurgeContainerdNamespace(sock, ContainerdNamespace("pod1"))

	f.mu.Lock()
	defer f.mu.Unlock()
	for _, gone := range []string{"docker-nri-pod1", "docker-nri-pod1_history"} {
		if _, ok := f.namespaces[gone]; ok {
			t.Fatalf("namespace %s not purged; calls=%v", gone, f.calls)
		}
	}
	for _, kept := range []string{"docker-nri-pod2", "k8s.io"} {
		if _, ok := f.namespaces[kept]; !ok {
			t.Fatalf("namespace %s unexpectedly purged", kept)
		}
	}
	// Bottom-up snapshot removal must succeed in a single pass: exactly 4 Remove calls per namespace.
	removes := 0
	for _, c := range f.calls {
		if c == "docker-nri-pod1:Snapshots/Remove" {
			removes++
		}
	}
	if removes != 4 {
		t.Fatalf("expected 4 snapshot removals in one pass, got %d: %v", removes, f.calls)
	}
}

func TestContainerdClientSweepMeasureAndTaskPID(t *testing.T) {
	f := &fakeContainerd{namespaces: map[string]*fakeNS{
		"docker-nri-live":           newFakeNS(),
		"docker-nri-live-p":         newFakeNS(),
		"docker-nri-orphan":         newFakeNS(),
		"docker-nri-orphan_history": newFakeNS(),
		"k8s.io":                    newFakeNS(),
	}}
	sock := startFakeContainerd(t, f)

	if got, err := MeasurePodStorageBytes(sock, "live", ""); err != nil || got != 1234 {
		t.Fatalf("MeasurePodStorageBytes=(%d, %v), want (1234, nil)", got, err)
	}
	if got := ContainerdTaskPID(sock, K8sContainerdNamespace, "c1"); got != 101 {
		t.Fatalf("ContainerdTaskPID=%d, want 101", got)
	}
	if got := ContainerdTaskPID(sock, K8sContainerdNamespace, "missing"); got != 0 {
		t.Fatalf("ContainerdTaskPID(missing)=%d, want 0", got)
	}

	n := SweepOrphanContainerdNamespacesCount(sock, map[string]struct{}{"live": {}})
	if n != 2 {
		t.Fatalf("swept %d namespaces, want 2", n)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, kept := range []string{"docker-nri-live", "docker-nri-live-p", "k8s.io"} {
		if _, ok := f.namespaces[kept]; !ok {
			t.Fatalf("live namespace %s purged", kept)
		}
	}
	if len(f.namespaces) != 3 {
		t.Fatalf("namespaces left: %d", len(f.namespaces))
	}
}

func TestContainerdClientUnreachableSocketIsBounded(t *testing.T) {
	dir, err := os.MkdirTemp("", "ctrd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	defer closeContainerdClients()
	sock := filepath.Join(dir, "missing.sock")
	ctx, cancel := context.WithTimeout(context.Background(), containerdListTimeout+containerdListTimeout)
	defer cancel()
	done := make(chan struct{})
	go func() {
		_ = SweepOrphanContainerdNamespacesCount(sock, nil)
		_ = ContainerdTaskPID(sock, K8sContainerdNamespace, "x")
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("calls against a missing socket did not return within the timeout")
	}
	if got, err := MeasurePodStorageBytes("", "pod", ""); err != nil || got != 0 {
		t.Fatalf("empty socket measure=(%d, %v)", got, err)
	}
}

func TestMeasurePodStorageBytesErrorPreservesSharedQuotaCache(t *testing.T) {
	ns := newFakeNS()
	f := &fakeContainerd{namespaces: map[string]*fakeNS{
		"docker-nri-qpod": ns,
	}}
	sock := startFakeContainerd(t, f)

	pol := Policy{
		PodKey:            "qpod",
		StorageLimitBytes: 10000,
	}
	shared := &SharedQuotaState{}
	px1 := NewPodProxy(pol, "/tmp/q1.sock", "/tmp/qd.sock")
	px2 := NewPodProxy(pol, "/tmp/q2.sock", "/tmp/qd.sock")
	px1.ShareQuotaState(shared)
	px2.ShareQuotaState(shared)
	measureFn := func(p Policy) (int64, error) {
		return MeasurePodStorageBytes(sock, p.PodKey, p.DataDir)
	}
	px1.MeasureErrFn = measureFn
	px2.MeasureErrFn = measureFn

	// 1. Healthy measurement caches 1234 bytes and shares it across sibling attachment proxies.
	if used := px1.RefreshQuotaSync().UsedBytes; used != 1234 {
		t.Fatalf("initial RefreshQuotaSync = %d, want 1234", used)
	}
	if got2 := px2.usageBytes.Load(); got2 != 1234 {
		t.Fatalf("sibling proxy usageBytes = %d, want shared 1234", got2)
	}

	// 2. ConcurrentNotFound during snapshot GC is ignored (treated as 0 for that removed snapshot).
	f.mu.Lock()
	ns.usageErr = map[string]codes.Code{"top-b": codes.NotFound}
	f.mu.Unlock()
	if got, err := MeasurePodStorageBytes(sock, "qpod", ""); err != nil || got != 1230 {
		t.Fatalf("MeasurePodStorageBytes(NotFound) = (%d, %v), want (1230, nil)", got, err)
	}
	if used := px2.RefreshQuotaSync().UsedBytes; used != 1230 {
		t.Fatalf("RefreshQuotaSync after NotFound = %d, want 1230", used)
	}

	// 3. Transient RPC error/timeout returns an error and preserves last known usageBytes (1230)
	// rather than overwriting the quota cache with a partial sum!
	f.mu.Lock()
	ns.usageErr = map[string]codes.Code{"base": codes.DeadlineExceeded}
	f.mu.Unlock()
	if _, err := MeasurePodStorageBytes(sock, "qpod", ""); err == nil {
		t.Fatal("expected MeasurePodStorageBytes error when Snapshot/Usage times out")
	}
	if used := px1.RefreshQuotaSync().UsedBytes; used != 1230 {
		t.Fatalf("RefreshQuotaSync on RPC error = %d, want preserved 1230", used)
	}
	if got2 := px2.usageBytes.Load(); got2 != 1230 {
		t.Fatalf("sibling proxy usageBytes after RPC error = %d, want preserved 1230", got2)
	}
}
