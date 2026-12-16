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

// Minimal native containerd gRPC client. It speaks the stable containerd v1
// service API over a single shared grpc.ClientConn per socket, hand-encoding the
// handful of protobuf messages it needs with protowire so docker-nri neither
// ships the ctr binary nor depends on the containerd client module.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

const (
	containerdNamespaceHeader = "containerd-namespace"
	// K8sContainerdNamespace is the containerd namespace used by the CRI plugin.
	K8sContainerdNamespace = "k8s.io"

	containerdListTimeout    = 5 * time.Second
	containerdMeasureTimeout = 15 * time.Second
	containerdMeasureWorkers = 4
	containerdPurgeTimeout   = 20 * time.Second

	svcNamespaces = "/containerd.services.namespaces.v1.Namespaces/"
	svcTasks      = "/containerd.services.tasks.v1.Tasks/"
	svcContainers = "/containerd.services.containers.v1.Containers/"
	svcLeases     = "/containerd.services.leases.v1.Leases/"
	svcImages     = "/containerd.services.images.v1.Images/"
	svcSnapshots  = "/containerd.services.snapshots.v1.Snapshots/"
	svcContent    = "/containerd.services.content.v1.Content/"
)

// purgeSnapshotters lists the snapshotters inspected for per-Pod namespaces.
// Unknown snapshotters return an error that is ignored.
var purgeSnapshotters = []string{"overlayfs", "native"}

// rawCodec passes pre-encoded protobuf bytes through gRPC untouched. It keeps
// the "proto" name so the wire content-type stays application/grpc+proto.
type rawCodec struct{}

var _ encoding.Codec = rawCodec{}

func (rawCodec) Name() string { return "proto" }

func (rawCodec) Marshal(v any) ([]byte, error) {
	switch m := v.(type) {
	case []byte:
		return m, nil
	case *[]byte:
		return *m, nil
	default:
		return nil, fmt.Errorf("rawCodec: unsupported message type %T", v)
	}
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	m, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawCodec: unsupported message type %T", v)
	}
	*m = append((*m)[:0], data...)
	return nil
}

// ContainerdClient is a minimal containerd gRPC client bound to one socket.
type ContainerdClient struct {
	conn *grpc.ClientConn
}

var (
	containerdClientsMu sync.Mutex
	containerdClients   = map[string]*ContainerdClient{}
)

// containerdClientFor returns the shared, lazily-created client for sock.
// grpc.NewClient does not dial eagerly, so this never blocks.
func containerdClientFor(sock string) (*ContainerdClient, error) {
	if strings.TrimSpace(sock) == "" {
		return nil, errors.New("containerd socket not configured")
	}
	containerdClientsMu.Lock()
	defer containerdClientsMu.Unlock()
	if c := containerdClients[sock]; c != nil {
		return c, nil
	}
	target := sock
	if !strings.Contains(sock, "://") {
		target = "unix://" + sock
	}
	conn, err := grpc.NewClient(target,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawCodec{})),
		grpc.WithAuthority("localhost"),
	)
	if err != nil {
		return nil, err
	}
	c := &ContainerdClient{conn: conn}
	containerdClients[sock] = c
	return c, nil
}

// closeContainerdClients closes and forgets all shared connections (tests).
func closeContainerdClients() {
	containerdClientsMu.Lock()
	defer containerdClientsMu.Unlock()
	for k, c := range containerdClients {
		_ = c.conn.Close()
		delete(containerdClients, k)
	}
}

func nsContext(ctx context.Context, ns string) context.Context {
	if ns == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, containerdNamespaceHeader, ns)
}

func (c *ContainerdClient) unary(ctx context.Context, ns, method string, req []byte) ([]byte, error) {
	var resp []byte
	if err := c.conn.Invoke(nsContext(ctx, ns), method, req, &resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// serverStream invokes a server-streaming RPC and calls fn for each message.
func (c *ContainerdClient) serverStream(ctx context.Context, ns, method string, req []byte, fn func([]byte)) error {
	desc := &grpc.StreamDesc{ServerStreams: true}
	st, err := c.conn.NewStream(nsContext(ctx, ns), desc, method)
	if err != nil {
		return err
	}
	if err := st.SendMsg(req); err != nil {
		return err
	}
	if err := st.CloseSend(); err != nil {
		return err
	}
	for {
		var msg []byte
		if err := st.RecvMsg(&msg); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		fn(msg)
	}
}

// ---------------------------------------------------------------------------
// protowire helpers
// ---------------------------------------------------------------------------

func appendStringField(b []byte, num protowire.Number, s string) []byte {
	if s == "" {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, s)
}

func appendBoolField(b []byte, num protowire.Number, v bool) []byte {
	if !v {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, 1)
}

func appendUint32Field(b []byte, num protowire.Number, v uint32) []byte {
	if v == 0 {
		return b
	}
	b = protowire.AppendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, uint64(v))
}

// walkFields iterates the top-level fields of a protobuf message. For
// length-delimited fields val holds the payload; for varints num holds the value.
func walkFields(b []byte, fn func(num protowire.Number, typ protowire.Type, val []byte, varint uint64)) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return protowire.ParseError(n)
		}
		b = b[n:]
		switch typ {
		case protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			fn(num, typ, v, 0)
			b = b[m:]
		case protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			fn(num, typ, nil, v)
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return nil
}

// repeatedSubmessageString decodes resp (field listNum = repeated message) and
// extracts string field strNum from every submessage.
func repeatedSubmessageString(resp []byte, listNum, strNum protowire.Number) ([]string, error) {
	var out []string
	var inner error
	err := walkFields(resp, func(num protowire.Number, typ protowire.Type, val []byte, _ uint64) {
		if num != listNum || typ != protowire.BytesType {
			return
		}
		s, e := submessageString(val, strNum)
		if e != nil {
			inner = e
			return
		}
		if s != "" {
			out = append(out, s)
		}
	})
	if err == nil {
		err = inner
	}
	return out, err
}

func submessageString(msg []byte, strNum protowire.Number) (string, error) {
	var s string
	err := walkFields(msg, func(num protowire.Number, typ protowire.Type, val []byte, _ uint64) {
		if num == strNum && typ == protowire.BytesType {
			s = string(val)
		}
	})
	return s, err
}

// ---------------------------------------------------------------------------
// Typed RPC wrappers (field numbers from containerd/api v1 protos)
// ---------------------------------------------------------------------------

// ListNamespaces -> ListNamespacesResponse{repeated Namespace namespaces = 1}, Namespace{name = 1}.
func (c *ContainerdClient) ListNamespaces(ctx context.Context) ([]string, error) {
	resp, err := c.unary(ctx, "", svcNamespaces+"List", nil)
	if err != nil {
		return nil, err
	}
	return repeatedSubmessageString(resp, 1, 1)
}

// DeleteNamespace -> DeleteNamespaceRequest{name = 1}.
func (c *ContainerdClient) DeleteNamespace(ctx context.Context, ns string) error {
	_, err := c.unary(ctx, "", svcNamespaces+"Delete", appendStringField(nil, 1, ns))
	return err
}

// containerdProcess mirrors containerd.v1.types.Process{container_id=1, id=2, pid=3}.
type containerdProcess struct {
	ContainerID string
	ID          string
	PID         uint32
}

func decodeProcess(msg []byte) (containerdProcess, error) {
	var p containerdProcess
	err := walkFields(msg, func(num protowire.Number, typ protowire.Type, val []byte, v uint64) {
		switch {
		case num == 1 && typ == protowire.BytesType:
			p.ContainerID = string(val)
		case num == 2 && typ == protowire.BytesType:
			p.ID = string(val)
		case num == 3 && typ == protowire.VarintType:
			p.PID = uint32(v)
		}
	})
	return p, err
}

// ListTasks -> ListTasksResponse{repeated Process tasks = 1}.
func (c *ContainerdClient) ListTasks(ctx context.Context, ns string) ([]containerdProcess, error) {
	resp, err := c.unary(ctx, ns, svcTasks+"List", nil)
	if err != nil {
		return nil, err
	}
	var out []containerdProcess
	var inner error
	err = walkFields(resp, func(num protowire.Number, typ protowire.Type, val []byte, _ uint64) {
		if num == 1 && typ == protowire.BytesType {
			p, e := decodeProcess(val)
			if e != nil {
				inner = e
				return
			}
			out = append(out, p)
		}
	})
	if err == nil {
		err = inner
	}
	return out, err
}

// GetTask -> GetRequest{container_id = 1}, GetResponse{Process process = 1}.
func (c *ContainerdClient) GetTask(ctx context.Context, ns, id string) (containerdProcess, error) {
	resp, err := c.unary(ctx, ns, svcTasks+"Get", appendStringField(nil, 1, id))
	if err != nil {
		return containerdProcess{}, err
	}
	var p containerdProcess
	var inner error
	err = walkFields(resp, func(num protowire.Number, typ protowire.Type, val []byte, _ uint64) {
		if num == 1 && typ == protowire.BytesType {
			p, inner = decodeProcess(val)
		}
	})
	if err == nil {
		err = inner
	}
	return p, err
}

// KillTask -> KillRequest{container_id = 1, exec_id = 2, signal = 3, all = 4}.
func (c *ContainerdClient) KillTask(ctx context.Context, ns, id string, sig uint32, all bool) error {
	req := appendStringField(nil, 1, id)
	req = appendUint32Field(req, 3, sig)
	req = appendBoolField(req, 4, all)
	_, err := c.unary(ctx, ns, svcTasks+"Kill", req)
	return err
}

// DeleteTask -> DeleteTaskRequest{container_id = 1}.
func (c *ContainerdClient) DeleteTask(ctx context.Context, ns, id string) error {
	_, err := c.unary(ctx, ns, svcTasks+"Delete", appendStringField(nil, 1, id))
	return err
}

// ListContainers -> ListContainersResponse{repeated Container containers = 1}, Container{id = 1}.
func (c *ContainerdClient) ListContainers(ctx context.Context, ns string) ([]string, error) {
	resp, err := c.unary(ctx, ns, svcContainers+"List", nil)
	if err != nil {
		return nil, err
	}
	return repeatedSubmessageString(resp, 1, 1)
}

// DeleteContainer -> DeleteContainerRequest{id = 1}.
func (c *ContainerdClient) DeleteContainer(ctx context.Context, ns, id string) error {
	_, err := c.unary(ctx, ns, svcContainers+"Delete", appendStringField(nil, 1, id))
	return err
}

// ListLeases -> ListResponse{repeated Lease leases = 1}, Lease{id = 1}.
func (c *ContainerdClient) ListLeases(ctx context.Context, ns string) ([]string, error) {
	resp, err := c.unary(ctx, ns, svcLeases+"List", nil)
	if err != nil {
		return nil, err
	}
	return repeatedSubmessageString(resp, 1, 1)
}

// DeleteLease -> DeleteRequest{id = 1, sync = 2}.
func (c *ContainerdClient) DeleteLease(ctx context.Context, ns, id string) error {
	req := appendStringField(nil, 1, id)
	req = appendBoolField(req, 2, true)
	_, err := c.unary(ctx, ns, svcLeases+"Delete", req)
	return err
}

// ListImages -> ListImagesResponse{repeated Image images = 1}, Image{name = 1}.
func (c *ContainerdClient) ListImages(ctx context.Context, ns string) ([]string, error) {
	resp, err := c.unary(ctx, ns, svcImages+"List", nil)
	if err != nil {
		return nil, err
	}
	return repeatedSubmessageString(resp, 1, 1)
}

// DeleteImage -> DeleteImageRequest{name = 1, sync = 2}.
func (c *ContainerdClient) DeleteImage(ctx context.Context, ns, name string, sync bool) error {
	req := appendStringField(nil, 1, name)
	req = appendBoolField(req, 2, sync)
	_, err := c.unary(ctx, ns, svcImages+"Delete", req)
	return err
}

// snapshotInfo mirrors containerd.services.snapshots.v1.Info{name = 1, parent = 2}.
type snapshotInfo struct {
	Name   string
	Parent string
}

// ListSnapshots streams ListSnapshotsRequest{snapshotter = 1} ->
// ListSnapshotsResponse{repeated Info info = 1}.
func (c *ContainerdClient) ListSnapshots(ctx context.Context, ns, snapshotter string) ([]snapshotInfo, error) {
	var out []snapshotInfo
	var inner error
	err := c.serverStream(ctx, ns, svcSnapshots+"List", appendStringField(nil, 1, snapshotter), func(msg []byte) {
		e := walkFields(msg, func(num protowire.Number, typ protowire.Type, val []byte, _ uint64) {
			if num != 1 || typ != protowire.BytesType {
				return
			}
			var si snapshotInfo
			if e := walkFields(val, func(n protowire.Number, t protowire.Type, v []byte, _ uint64) {
				if t != protowire.BytesType {
					return
				}
				switch n {
				case 1:
					si.Name = string(v)
				case 2:
					si.Parent = string(v)
				}
			}); e != nil {
				inner = e
				return
			}
			if si.Name != "" {
				out = append(out, si)
			}
		})
		if e != nil {
			inner = e
		}
	})
	if err == nil {
		err = inner
	}
	return out, err
}

// RemoveSnapshot -> RemoveSnapshotRequest{snapshotter = 1, key = 2}.
func (c *ContainerdClient) RemoveSnapshot(ctx context.Context, ns, snapshotter, key string) error {
	req := appendStringField(nil, 1, snapshotter)
	req = appendStringField(req, 2, key)
	_, err := c.unary(ctx, ns, svcSnapshots+"Remove", req)
	return err
}

// SnapshotUsage -> UsageRequest{snapshotter = 1, key = 2}, UsageResponse{size = 1, inodes = 2}.
func (c *ContainerdClient) SnapshotUsage(ctx context.Context, ns, snapshotter, key string) (int64, error) {
	req := appendStringField(nil, 1, snapshotter)
	req = appendStringField(req, 2, key)
	resp, err := c.unary(ctx, ns, svcSnapshots+"Usage", req)
	if err != nil {
		return 0, err
	}
	var size int64
	err = walkFields(resp, func(num protowire.Number, typ protowire.Type, _ []byte, v uint64) {
		if num == 1 && typ == protowire.VarintType {
			size = int64(v)
		}
	})
	return size, err
}

// ListContent streams ListContentRequest{} -> ListContentResponse{repeated Info info = 1}, Info{digest = 1}.
func (c *ContainerdClient) ListContent(ctx context.Context, ns string) ([]string, error) {
	var out []string
	var inner error
	err := c.serverStream(ctx, ns, svcContent+"List", nil, func(msg []byte) {
		ds, e := repeatedSubmessageString(msg, 1, 1)
		if e != nil {
			inner = e
			return
		}
		out = append(out, ds...)
	})
	if err == nil {
		err = inner
	}
	return out, err
}

// ListContentTotalBytes streams ListContentRequest{} ->
// ListContentResponse{repeated Info info = 1}, Info{digest = 1, size = 2} and
// returns the total size in bytes of all blobs in namespace ns.
func (c *ContainerdClient) ListContentTotalBytes(ctx context.Context, ns string) (int64, error) {
	var total int64
	var inner error
	err := c.serverStream(ctx, ns, svcContent+"List", nil, func(msg []byte) {
		e := walkFields(msg, func(num protowire.Number, typ protowire.Type, val []byte, _ uint64) {
			if num != 1 || typ != protowire.BytesType {
				return
			}
			if e := walkFields(val, func(n protowire.Number, t protowire.Type, _ []byte, v uint64) {
				if n == 2 && t == protowire.VarintType && v > 0 {
					total += int64(v)
				}
			}); e != nil {
				inner = e
			}
		})
		if e != nil {
			inner = e
		}
	})
	if err == nil {
		err = inner
	}
	return total, err
}

// DeleteContent -> DeleteContentRequest{digest = 1}.
func (c *ContainerdClient) DeleteContent(ctx context.Context, ns, digest string) error {
	_, err := c.unary(ctx, ns, svcContent+"Delete", appendStringField(nil, 1, digest))
	return err
}

// snapshotRemovalOrder returns snapshot keys ordered leaves-first so that every
// child is removed before its parent in a single pass (Kahn's algorithm over the
// in-namespace Parent -> Children DAG). Members of malformed cycles are appended
// last so they are still attempted.
func snapshotRemovalOrder(infos []snapshotInfo) []string {
	children := make(map[string]int, len(infos))
	parentOf := make(map[string]string, len(infos))
	for _, si := range infos {
		if _, ok := children[si.Name]; !ok {
			children[si.Name] = 0
		}
		parentOf[si.Name] = si.Parent
	}
	for _, si := range infos {
		if _, ok := children[si.Parent]; ok && si.Parent != "" {
			children[si.Parent]++
		}
	}
	queue := make([]string, 0, len(infos))
	for _, si := range infos {
		if children[si.Name] == 0 {
			queue = append(queue, si.Name)
		}
	}
	order := make([]string, 0, len(children))
	done := make(map[string]bool, len(children))
	for i := 0; i < len(queue); i++ {
		name := queue[i]
		if done[name] {
			continue
		}
		done[name] = true
		order = append(order, name)
		if parent := parentOf[name]; parent != "" {
			if _, ok := children[parent]; ok {
				children[parent]--
				if children[parent] == 0 {
					queue = append(queue, parent)
				}
			}
		}
	}
	for _, si := range infos {
		if !done[si.Name] {
			done[si.Name] = true
			order = append(order, si.Name)
		}
	}
	return order
}

// ---------------------------------------------------------------------------
// High-level operations used by the plugin
// ---------------------------------------------------------------------------

// PurgeContainerdNamespace removes all tasks, containers, leases, images,
// snapshots, content, and the namespace itself (including BuildKit's
// <ns>_history and <ns>-p plugin namespaces) over the shared gRPC connection.
func PurgeContainerdNamespace(containerdSock, ns string) {
	if ns == "" {
		return
	}
	c, err := containerdClientFor(containerdSock)
	if err != nil {
		return
	}
	targets := []string{ns, ns + "-p", ns + "_history"}
	ctx, cancel := context.WithTimeout(context.Background(), containerdListTimeout)
	all, err := c.ListNamespaces(ctx)
	cancel()
	if err == nil {
		for _, cand := range all {
			if matchesPodContainerdNamespace(cand, ns) && !containsString(targets, cand) {
				targets = append(targets, cand)
			}
		}
	}
	for _, target := range targets {
		c.purgeOneNamespace(target)
	}
}

// SweepOrphanContainerdNamespacesCount purges `docker-nri-*` containerd
// namespaces whose PodKey is not in liveKeys and returns how many were purged.
func SweepOrphanContainerdNamespacesCount(containerdSock string, liveKeys map[string]struct{}) int {
	c, err := containerdClientFor(containerdSock)
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), containerdListTimeout)
	all, err := c.ListNamespaces(ctx)
	cancel()
	if err != nil {
		return 0
	}
	live := make(map[string]struct{}, len(liveKeys))
	for key := range liveKeys {
		live[ContainerdNamespace(key)] = struct{}{}
	}
	cleaned := 0
	for _, ns := range all {
		if !strings.HasPrefix(ns, "docker-nri-") {
			continue
		}
		if isLiveContainerdNamespace(live, ns) {
			continue
		}
		c.purgeOneNamespace(ns)
		cleaned++
	}
	return cleaned
}

func (c *ContainerdClient) purgeOneNamespace(ns string) {
	ctx, cancel := context.WithTimeout(context.Background(), containerdPurgeTimeout)
	defer cancel()

	if tasks, err := c.ListTasks(ctx, ns); err == nil {
		for _, t := range tasks {
			_ = c.KillTask(ctx, ns, t.ContainerID, uint32(syscall.SIGKILL), true)
		}
		for _, t := range tasks {
			for attempt := 0; attempt < 10; attempt++ {
				if err := c.DeleteTask(ctx, ns, t.ContainerID); err == nil || ctx.Err() != nil {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	if ids, err := c.ListContainers(ctx, ns); err == nil {
		for _, id := range ids {
			_ = c.DeleteContainer(ctx, ns, id)
		}
	}
	if ids, err := c.ListLeases(ctx, ns); err == nil {
		for _, id := range ids {
			_ = c.DeleteLease(ctx, ns, id)
		}
	}
	if imgs, err := c.ListImages(ctx, ns); err == nil {
		for i, name := range imgs {
			// Only the final delete waits for synchronous garbage collection.
			_ = c.DeleteImage(ctx, ns, name, i == len(imgs)-1)
		}
	}
	for _, sn := range purgeSnapshotters {
		infos, err := c.ListSnapshots(ctx, ns, sn)
		if err != nil {
			continue
		}
		for _, key := range snapshotRemovalOrder(infos) {
			_ = c.RemoveSnapshot(ctx, ns, sn, key)
		}
	}
	if blobs, err := c.ListContent(ctx, ns); err == nil {
		for _, d := range blobs {
			_ = c.DeleteContent(ctx, ns, d)
		}
	}
	_ = c.DeleteNamespace(ctx, ns)
}

// MeasurePodStorageBytes returns the allocated disk usage of dataDir
// (deduplicating hardlinks and sparse holes) plus the snapshot usage and
// content store blob sizes in containerd namespace docker-nri-<podKey>, using
// bounded concurrency and returning a non-nil error if any containerd RPC
// fails or times out so callers never overwrite cached usage with partial sums.
func MeasurePodStorageBytes(containerdSock, podKey, dataDir string) (int64, error) {
	total := measureDirDiskBytes(dataDir)
	if containerdSock == "" || podKey == "" {
		return total, nil
	}
	c, err := containerdClientFor(containerdSock)
	if err != nil {
		return total, err
	}
	ns := ContainerdNamespace(podKey)
	ctx, cancel := context.WithTimeout(context.Background(), containerdMeasureTimeout)
	defer cancel()

	const sn = "overlayfs"
	infos, err := c.ListSnapshots(ctx, ns, sn)
	if err != nil && status.Code(err) != codes.NotFound {
		return total, err
	}
	if len(infos) > 0 {
		workCtx, cancelWork := context.WithCancel(ctx)
		defer cancelWork()

		var (
			nextIdx   atomic.Int64
			snapBytes atomic.Int64
			errMu     sync.Mutex
			firstErr  error
			wg        sync.WaitGroup
		)
		workers := min(containerdMeasureWorkers, len(infos))
		wg.Add(workers)
		for range workers {
			go func() {
				defer wg.Done()
				for {
					i := int(nextIdx.Add(1) - 1)
					if i >= len(infos) || workCtx.Err() != nil {
						return
					}
					b, uErr := c.SnapshotUsage(workCtx, ns, sn, infos[i].Name)
					if uErr != nil {
						if status.Code(uErr) == codes.NotFound {
							continue
						}
						errMu.Lock()
						if firstErr == nil {
							firstErr = uErr
							cancelWork()
						}
						errMu.Unlock()
						return
					}
					if b > 0 {
						snapBytes.Add(b)
					}
				}
			}()
		}
		wg.Wait()
		if firstErr != nil {
			return total, firstErr
		}
		total += snapBytes.Load()
	}

	contentBytes, err := c.ListContentTotalBytes(ctx, ns)
	if err != nil && status.Code(err) != codes.NotFound {
		return total, err
	}
	if contentBytes > 0 {
		total += contentBytes
	}
	return total, nil
}

// ContainerdTaskPID returns the init PID of task id in namespace ns, or 0.
func ContainerdTaskPID(containerdSock, ns, id string) int {
	if id == "" {
		return 0
	}
	c, err := containerdClientFor(containerdSock)
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	p, err := c.GetTask(ctx, ns, id)
	if err != nil || p.PID <= 1 {
		return 0
	}
	return int(p.PID)
}

// isLiveContainerdNamespace reports whether ns is a live base namespace or its
// BuildKit "-p" / "_history" companion.
func isLiveContainerdNamespace(live map[string]struct{}, ns string) bool {
	if _, ok := live[ns]; ok {
		return true
	}
	for _, suf := range [...]string{"-p", "_history"} {
		if base, ok := strings.CutSuffix(ns, suf); ok {
			if _, live := live[base]; live {
				return true
			}
		}
	}
	return false
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
