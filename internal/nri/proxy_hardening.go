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
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
)

// isContainerArchiveEndpoint matches GET/PUT/HEAD /containers/{id}/archive.
func isContainerArchiveEndpoint(method, normPath string) (string, bool) {
	switch method {
	case http.MethodGet, http.MethodPut, http.MethodHead:
	default:
		return "", false
	}
	mid, ok := strings.CutPrefix(normPath, "/containers/")
	if !ok {
		return "", false
	}
	mid, ok = strings.CutSuffix(mid, "/archive")
	if !ok || mid == "" || strings.Contains(mid, "/") {
		return "", false
	}
	return mid, true
}

// handleContainerArchive intercepts GET/PUT/HEAD /containers/{id}/archive
// (docker cp) and rejects any request whose ?path= targets or traverses a bind
// mount, preventing relative-symlink escapes through Moby's ResolvePath.
func (p *PodProxy) handleContainerArchive(w http.ResponseWriter, r *http.Request, containerID string) {
	rawPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if rawPath == "" {
		p.Metrics.IncPolicyDenial("archive_invalid_path")
		p.Audit.Log("container_archive", "deny", "archive_invalid_path", "container", containerID)
		writeDockerError(w, http.StatusBadRequest, "docker-nri: missing required 'path' query parameter for archive")
		return
	}
	cleanTarget := path.Clean("/" + rawPath)

	_, cli := p.ensureUpstream()
	inspectURL := "http://docker/containers/" + url.PathEscape(containerID) + "/json"
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, inspectURL, nil)
	if err != nil {
		writeDockerError(w, http.StatusBadGateway, fmt.Sprintf("docker-nri: build inspect request: %v", err))
		return
	}
	resp, err := cli.Do(upReq)
	if err != nil {
		p.Metrics.IncPolicyDenial("archive_inspect_failed")
		p.Audit.Log("container_archive", "deny", "archive_inspect_failed", "container", containerID, "error", err.Error())
		writeDockerError(w, http.StatusBadGateway, fmt.Sprintf("docker-nri: inspect container for archive validation failed: %v", err))
		return
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(body)
		return
	}
	if readErr != nil || resp.StatusCode != http.StatusOK {
		p.Metrics.IncPolicyDenial("archive_inspect_failed")
		p.Audit.Log("container_archive", "deny", "archive_inspect_failed", "container", containerID, "status", resp.StatusCode)
		writeDockerError(w, http.StatusBadGateway, "docker-nri: unable to verify container mounts for archive operation")
		return
	}

	var inspected struct {
		Mounts []struct {
			Type        string `json:"Type"`
			Destination string `json:"Destination"`
		} `json:"Mounts"`
	}
	if err := json.Unmarshal(body, &inspected); err != nil {
		p.Metrics.IncPolicyDenial("archive_inspect_failed")
		p.Audit.Log("container_archive", "deny", "archive_inspect_failed", "container", containerID, "error", err.Error())
		writeDockerError(w, http.StatusBadGateway, "docker-nri: failed to parse container mounts for archive validation")
		return
	}

	for _, m := range inspected.Mounts {
		if !strings.EqualFold(strings.TrimSpace(m.Type), "bind") || strings.TrimSpace(m.Destination) == "" {
			continue
		}
		bindDst := path.Clean("/" + m.Destination)
		if cleanTarget == "/" || cleanTarget == bindDst || pathHasPrefix(cleanTarget, bindDst) || pathHasPrefix(bindDst, cleanTarget) {
			p.Metrics.IncPolicyDenial("archive_bind_mount")
			p.Audit.Log("container_archive", "deny", "archive_bind_mount",
				"container", containerID, "method", r.Method, "path", cleanTarget, "bind_destination", bindDst)
			writeDockerError(w, http.StatusForbidden, fmt.Sprintf(
				"docker-nri: archive operation on %q targets or traverses bind mount %q and is forbidden; access the bound directory directly inside the workload container",
				cleanTarget, bindDst))
			return
		}
	}

	rp, _ := p.ensureUpstream()
	rp.ServeHTTP(w, r)
}

// applyGuestSocketPermissions configures guestSock mode and ownership.
// When the outer workload runs as non-root (ContainerUID > 0) and no explicit
// socket-uid/socket-gid override is set, the socket is restricted to
// ContainerUID:0 with mode 0600 so other UIDs or GID 0 cannot access dockerd.
func (p *PodProxy) applyGuestSocketPermissions(pol Policy) error {
	mode := os.FileMode(0o660)
	if pol.ContainerUID > 0 && pol.SocketUID == nil && pol.SocketGID == nil {
		mode = 0o600
	}
	if pol.SocketMode == 0o600 || pol.SocketMode == 0o660 {
		mode = pol.SocketMode
	}
	if err := os.Chmod(p.guestSock, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", p.guestSock, err)
	}
	uid, gid := -1, -1
	if pol.SocketUID != nil || pol.SocketGID != nil {
		if pol.SocketUID != nil {
			uid = *pol.SocketUID
		}
		if pol.SocketGID != nil {
			gid = *pol.SocketGID
		}
	} else if pol.ContainerUID > 0 {
		uid = int(pol.ContainerUID)
		gid = 0
	}
	if uid != -1 || gid != -1 {
		if err := os.Chown(p.guestSock, uid, gid); err != nil {
			p.logf("Warning: chown guest socket %s (%d:%d) pod=%s: %v", p.guestSock, uid, gid, pol.PodKey, err)
		}
	}
	return nil
}

// nonRootForbiddenRWBindPrefixes lists root-owned system directories that a
// non-root outer workload (ContainerUID != 0) may not bind-mount read-write
// into an inner container.
var nonRootForbiddenRWBindPrefixes = []string{
	"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32",
	"/boot", "/root", "/var/lib", "/opt",
}

func isNonRootForbiddenRWBind(pol Policy, rawSrc string, readOnly bool) error {
	if pol.ContainerUID == 0 || readOnly {
		return nil
	}
	cleaned := path.Clean("/" + strings.TrimSpace(rawSrc))
	if cleaned == "/" {
		return newPolicyError(http.StatusForbidden, "nonroot_rw_system_bind",
			errors.New("docker-nri: non-root workload cannot bind-mount '/' read-write into an inner container"))
	}
	for _, pfx := range nonRootForbiddenRWBindPrefixes {
		if cleaned == pfx || pathHasPrefix(cleaned, pfx) {
			return newPolicyError(http.StatusForbidden, "nonroot_rw_system_bind", fmt.Errorf(
				"docker-nri: non-root workload cannot bind-mount system directory %q read-write; mount it read-only (:ro)",
				cleaned))
		}
	}
	return nil
}

func bindOptsHasRO(opts string) bool {
	for tok := range strings.SplitSeq(opts, ",") {
		if strings.TrimSpace(tok) == "ro" {
			return true
		}
	}
	return false
}

// maxInspectedBuildContextBytes caps the build context buffered in memory when
// registry policy requires inspecting the Dockerfile inside POST /build.
const maxInspectedBuildContextBytes = 64 << 20 // 64 MiB

// inspectBuildContextRegistryPolicy buffers the POST /build tar (or tar.gz)
// context, extracts the target Dockerfile, validates every FROM base image
// against pol.AllowedRegistries/BlockedRegistries, and restores r.Body so the
// upstream reverse proxy streams the exact original payload.
func inspectBuildContextRegistryPolicy(pol Policy, r *http.Request) error {
	if len(pol.AllowedRegistries) == 0 && len(pol.BlockedRegistries) == 0 {
		return nil
	}
	if r.Body == nil {
		return newPolicyError(http.StatusForbidden, "build_dockerfile_missing",
			errors.New("docker-nri: empty build context cannot be verified against registry policy"))
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxInspectedBuildContextBytes+1))
	if err != nil {
		return newPolicyError(http.StatusBadRequest, "build_context_read",
			fmt.Errorf("docker-nri: read build context: %w", err))
	}
	if int64(len(raw)) > maxInspectedBuildContextBytes {
		return newPolicyError(http.StatusRequestEntityTooLarge, "build_context_too_large",
			fmt.Errorf("docker-nri: build context exceeds %d MiB registry-inspection limit", maxInspectedBuildContextBytes/(1<<20)))
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))

	dockerfilePath := strings.TrimSpace(r.URL.Query().Get("dockerfile"))
	if dockerfilePath == "" {
		dockerfilePath = "Dockerfile"
	}
	targetDF := strings.TrimPrefix(path.Clean("/"+dockerfilePath), "/")

	dfBytes, err := extractDockerfileFromTar(raw, targetDF)
	if err != nil {
		return newPolicyError(http.StatusForbidden, "build_dockerfile_inspect", err)
	}
	fromRefs, err := parseDockerfileFromRefs(dfBytes)
	if err != nil {
		return newPolicyError(http.StatusForbidden, "build_dockerfile_parse", err)
	}
	if len(fromRefs) == 0 {
		return newPolicyError(http.StatusForbidden, "build_dockerfile_parse",
			errors.New("docker-nri: Dockerfile contains no FROM instruction"))
	}
	for _, ref := range fromRefs {
		if err := CheckRegistryAllowed(pol.AllowedRegistries, pol.BlockedRegistries, ref); err != nil {
			return newPolicyError(http.StatusForbidden, "registry_denied", err)
		}
	}
	return nil
}

func extractDockerfileFromTar(raw []byte, targetRel string) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errors.New("docker-nri: empty build context")
	}
	var tr *tar.Reader
	// Detect gzip header (0x1f 0x8b).
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("docker-nri: decompress gzip build context: %w", err)
		}
		defer func() { _ = gz.Close() }()
		tr = tar.NewReader(gz)
	} else {
		tr = tar.NewReader(bytes.NewReader(raw))
	}

	const maxDockerfileBytes = 2 << 20
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("docker-nri: inspect tar build context (unsupported compression or corrupt archive): %w", err)
		}
		name := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if name == targetRel {
			if hdr.Typeflag != tar.TypeReg {
				return nil, fmt.Errorf("docker-nri: Dockerfile %q in build context must be a regular file", targetRel)
			}
			return io.ReadAll(io.LimitReader(tr, maxDockerfileBytes))
		}
	}
	return nil, fmt.Errorf("docker-nri: Dockerfile %q not found in build context", targetRel)
}

// parseDockerfileFromRefs extracts all external base image references from
// FROM instructions in a Dockerfile, skipping "scratch" and earlier AS stage
// aliases, and resolving simple pre-FROM ARG defaults ($VAR / ${VAR}).
func parseDockerfileFromRefs(df []byte) ([]string, error) {
	var refs []string
	stages := map[string]struct{}{}
	args := map[string]string{}

	sc := bufio.NewScanner(bytes.NewReader(df))
	sc.Buffer(make([]byte, 0, 16*1024), 1<<20)
	var logical strings.Builder
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if logical.Len() == 0 && (line == "" || strings.HasPrefix(line, "#")) {
			continue
		}
		if strings.HasSuffix(line, `\`) {
			logical.WriteString(strings.TrimSpace(strings.TrimSuffix(line, `\`)))
			logical.WriteByte(' ')
			continue
		}
		logical.WriteString(line)
		stmt := strings.TrimSpace(logical.String())
		logical.Reset()
		if stmt == "" {
			continue
		}
		fields := strings.Fields(stmt)
		if len(fields) < 2 {
			continue
		}
		kw := strings.ToUpper(fields[0])
		switch kw {
		case "ARG":
			if k, v, hasEq := strings.Cut(fields[1], "="); hasEq && k != "" {
				args[k] = strings.Trim(v, `"'`)
			}
		case "FROM":
			idx := 1
			for idx < len(fields) && strings.HasPrefix(fields[idx], "--") {
				idx++
			}
			if idx >= len(fields) {
				return nil, errors.New("docker-nri: malformed FROM instruction in Dockerfile")
			}
			img := expandDockerfileArgs(fields[idx], args)
			if strings.Contains(img, "$") {
				return nil, fmt.Errorf("docker-nri: unresolvable ARG variable in FROM %q while registry policy is enforced", fields[idx])
			}
			// Record stage alias ("FROM <img...> AS <stage>")
			if idx+2 < len(fields) && strings.EqualFold(fields[idx+1], "AS") {
				stages[strings.ToLower(fields[idx+2])] = struct{}{}
			}
			lowerImg := strings.ToLower(img)
			if lowerImg == "scratch" {
				continue
			}
			if _, isStage := stages[lowerImg]; isStage {
				continue
			}
			refs = append(refs, img)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("docker-nri: scan Dockerfile: %w", err)
	}
	return refs, nil
}

func expandDockerfileArgs(s string, args map[string]string) string {
	if !strings.Contains(s, "$") {
		return s
	}
	return os.Expand(s, func(key string) string {
		if v, ok := args[key]; ok {
			return v
		}
		return "$" + key
	})
}
