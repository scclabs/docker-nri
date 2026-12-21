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
		Config struct {
			WorkingDir string `json:"WorkingDir"`
		} `json:"Config"`
		Mounts []struct {
			Type        string `json:"Type"`
			Destination string `json:"Destination"`
			RW          *bool  `json:"RW"`
		} `json:"Mounts"`
	}
	if err := json.Unmarshal(body, &inspected); err != nil {
		p.Metrics.IncPolicyDenial("archive_inspect_failed")
		p.Audit.Log("container_archive", "deny", "archive_inspect_failed", "container", containerID, "error", err.Error())
		writeDockerError(w, http.StatusBadGateway, "docker-nri: failed to parse container mounts for archive validation")
		return
	}
	if !strings.HasPrefix(rawPath, "/") {
		if wd := strings.TrimSpace(inspected.Config.WorkingDir); wd != "" {
			cleanTarget = path.Clean(path.Join("/", wd, rawPath))
		}
	}

	for _, m := range inspected.Mounts {
		if strings.TrimSpace(m.Destination) == "" {
			continue
		}
		mntDst := path.Clean("/" + m.Destination)
		if cleanTarget != "/" && cleanTarget != mntDst && !pathHasPrefix(cleanTarget, mntDst) && !pathHasPrefix(mntDst, cleanTarget) {
			continue
		}
		if r.Method == http.MethodPut && m.RW != nil && !*m.RW {
			p.Metrics.IncPolicyDenial("archive_readonly_mount")
			p.Audit.Log("container_archive", "deny", "archive_readonly_mount",
				"container", containerID, "method", r.Method, "path", cleanTarget, "mount_type", m.Type, "mount_destination", mntDst)
			writeDockerError(w, http.StatusForbidden, fmt.Sprintf(
				"docker-nri: PUT archive operation on %q targets or traverses read-only %s mount %q and is forbidden",
				cleanTarget, strings.ToLower(strings.TrimSpace(m.Type)), mntDst))
			return
		}
		if strings.EqualFold(strings.TrimSpace(m.Type), "bind") {
			p.Metrics.IncPolicyDenial("archive_bind_mount")
			p.Audit.Log("container_archive", "deny", "archive_bind_mount",
				"container", containerID, "method", r.Method, "path", cleanTarget, "bind_destination", mntDst)
			writeDockerError(w, http.StatusForbidden, fmt.Sprintf(
				"docker-nri: archive operation on %q targets or traverses bind mount %q and is forbidden; access the bound directory directly inside the workload container",
				cleanTarget, mntDst))
			return
		}
	}

	rp, _ := p.ensureUpstream()
	rp.ServeHTTP(w, r)
}

// guestSocketPermsResult reports the outcome of an anchored guest socket
// permission update (see guestSocketAnchor.apply).
type guestSocketPermsResult struct {
	// modeErr is fatal: the socket mode could not be enforced.
	modeErr error
	// ownerErr is a non-fatal warning: ownership could not be changed (e.g.
	// EPERM when the daemon does not run as root).
	ownerErr error
}

// guestSocketModeAndOwner derives the mode and the uid/gid (-1 = leave as is)
// to apply to the guest socket from the Pod policy.
func guestSocketModeAndOwner(pol Policy) (mode os.FileMode, uid, gid int) {
	mode = os.FileMode(0o660)
	if pol.ContainerUID > 0 && pol.SocketUID == nil && pol.SocketGID == nil {
		mode = 0o600
	}
	if pol.SocketMode == 0o600 || pol.SocketMode == 0o660 {
		mode = pol.SocketMode
	}
	uid, gid = -1, -1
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
	return mode, uid, gid
}

// applyGuestSocketPermissions configures guestSock mode and ownership.
// When the outer workload runs as non-root (ContainerUID > 0) and no explicit
// socket-uid/socket-gid override is set, the socket is restricted to
// ContainerUID:0 with mode 0600 so other UIDs or GID 0 cannot access dockerd.
//
// Permissions are applied through the anchor taken when the listener bound the
// socket rather than through the path. The guestDir is bind-mounted writable
// into the workload container, so a root workload process can rename the live
// socket away and plant a symlink at the canonical path; resolving that path
// would make the daemon chmod/chown an arbitrary file inside its mount
// namespace. A substitution is detected and reported, and on Linux the update
// still targets the socket inode the workload connects through, so the
// configured mode and ownership are never silently lost.
func (p *PodProxy) applyGuestSocketPermissions(pol Policy, anchor *guestSocketAnchor) error {
	if anchor == nil {
		return fmt.Errorf("chmod %s: no anchored guest socket", p.guestSock)
	}
	if anchor.replaced() {
		p.logf("Warning: guest socket path %s no longer refers to the live listener socket; mode and ownership applied to the socket inode instead pod=%s", p.guestSock, pol.PodKey)
	}
	mode, uid, gid := guestSocketModeAndOwner(pol)
	res := anchor.apply(mode, uid, gid)
	if res.ownerErr != nil {
		p.logf("Warning: chown guest socket %s (%d:%d) pod=%s: %v", p.guestSock, uid, gid, pol.PodKey, res.ownerErr)
	}
	if res.modeErr != nil {
		return fmt.Errorf("chmod %s: %w", p.guestSock, res.modeErr)
	}
	return nil
}

// nonRootForbiddenRWBindPrefixes lists root-owned system directories that a
// non-root outer client (EffectiveClientUID() != 0) may not bind-mount
// read-write into an inner container.
var nonRootForbiddenRWBindPrefixes = []string{
	"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32",
	"/boot", "/root", "/var/lib", "/opt",
}

// IsNonRootForbiddenRWBindPath rejects root-owned system directories ("/" and
// nonRootForbiddenRWBindPrefixes) when a non-root client requests a read-write
// inner-container bind mount (enforced both pre-staging and post-symlink).
func IsNonRootForbiddenRWBindPath(rawSrc string) error {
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

func isNonRootForbiddenRWBind(pol Policy, rawSrc string, readOnly bool) error {
	if pol.EffectiveClientUID() == 0 || readOnly {
		return nil
	}
	return IsNonRootForbiddenRWBindPath(rawSrc)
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
// (including ?buildargs= overrides) against pol.AllowedRegistries/BlockedRegistries,
// and restores r.Body so the upstream reverse proxy streams the exact original payload.
func inspectBuildContextRegistryPolicy(pol Policy, r *http.Request) error {
	if len(pol.AllowedRegistries) == 0 && len(pol.BlockedRegistries) == 0 {
		return nil
	}
	var buildArgs map[string]string
	if rawBuildArgs := strings.TrimSpace(r.URL.Query().Get("buildargs")); rawBuildArgs != "" {
		var parsed map[string]*string
		if err := json.Unmarshal([]byte(rawBuildArgs), &parsed); err != nil {
			return newPolicyError(http.StatusBadRequest, "build_invalid_buildargs",
				fmt.Errorf("docker-nri: invalid buildargs query JSON: %w", err))
		}
		if len(parsed) > 0 {
			buildArgs = make(map[string]string, len(parsed))
			for k, v := range parsed {
				if v != nil {
					buildArgs[k] = *v
				}
			}
		}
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
	fromRefs, err := parseDockerfileFromRefs(dfBytes, buildArgs)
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
	var (
		dfBytes []byte
		found   bool
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("docker-nri: inspect tar build context (unsupported compression or corrupt archive): %w", err)
		}
		name := strings.TrimPrefix(path.Clean("/"+hdr.Name), "/")
		if name != "" && name != targetRel && pathHasPrefix(targetRel, name) &&
			(hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink) {
			return nil, fmt.Errorf("docker-nri: Dockerfile ancestor %q in build context cannot be a link", name)
		}
		if name == targetRel {
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				return nil, fmt.Errorf("docker-nri: Dockerfile %q in build context must be a regular file", targetRel)
			}
			if found {
				return nil, fmt.Errorf("docker-nri: duplicate Dockerfile entry %q in build context is forbidden", targetRel)
			}
			data, rErr := io.ReadAll(io.LimitReader(tr, maxDockerfileBytes+1))
			if rErr != nil {
				return nil, fmt.Errorf("docker-nri: read Dockerfile %q from build context: %w", targetRel, rErr)
			}
			if len(data) > maxDockerfileBytes {
				return nil, fmt.Errorf("docker-nri: Dockerfile %q exceeds %d MiB size limit", targetRel, maxDockerfileBytes/(1<<20))
			}
			dfBytes = data
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("docker-nri: Dockerfile %q not found in build context", targetRel)
	}
	return dfBytes, nil
}

// parseDockerfileFromRefs extracts all external base image references from
// FROM instructions in a Dockerfile, skipping "scratch" and earlier AS stage
// aliases, honoring `# escape=` directives (`\` or “ ` “), and resolving
// pre-FROM ARG defaults overridden by buildArgs ($VAR / ${VAR}).
func parseDockerfileFromRefs(df []byte, buildArgs map[string]string) ([]string, error) {
	var refs []string
	stages := map[string]struct{}{}
	declaredArgs := map[string]bool{}
	argValues := map[string]string{}

	escapeChar := rune('\\')
	inDirectives := true
	seenEscape := false
	seenFirstFrom := false

	processStmt := func(stmt string) error {
		if stmt == "" {
			return nil
		}
		fields := strings.Fields(stmt)
		if len(fields) < 2 {
			return nil
		}
		kw := strings.ToUpper(fields[0])
		switch kw {
		case "ARG":
			if seenFirstFrom {
				return nil
			}
			rest := strings.TrimSpace(stmt[len(fields[0]):])
			for _, tok := range parseDockerfileArgTokens(rest, escapeChar) {
				k, v, hasEq := strings.Cut(tok, "=")
				k = strings.TrimSpace(k)
				if k == "" {
					continue
				}
				declaredArgs[k] = true
				if override, ok := buildArgs[k]; ok {
					argValues[k] = override
				} else if hasEq {
					unquoted := unquoteDockerfileArg(v, escapeChar)
					argValues[k] = expandDockerfileArgs(unquoted, declaredArgs, argValues)
				}
			}
		case "FROM":
			seenFirstFrom = true
			idx := 1
			for idx < len(fields) && strings.HasPrefix(fields[idx], "--") {
				idx++
			}
			if idx >= len(fields) {
				return errors.New("docker-nri: malformed FROM instruction in Dockerfile")
			}
			img := expandDockerfileArgs(fields[idx], declaredArgs, argValues)
			if img == "" || strings.Contains(img, "$") {
				return fmt.Errorf("docker-nri: unresolvable ARG variable in FROM %q while registry policy is enforced", fields[idx])
			}
			lowerImg := strings.ToLower(img)
			_, isPrevStage := stages[lowerImg]
			// Record stage alias ("FROM <img...> AS <stage>") AFTER checking isPrevStage
			// so self-referential "FROM ubuntu AS ubuntu" still validates "ubuntu".
			if idx+2 < len(fields) && strings.EqualFold(fields[idx+1], "AS") {
				stages[strings.ToLower(fields[idx+2])] = struct{}{}
			}
			if lowerImg == "scratch" || isPrevStage {
				return nil
			}
			refs = append(refs, img)
		}
		return nil
	}

	sc := bufio.NewScanner(bytes.NewReader(df))
	sc.Buffer(make([]byte, 0, 16*1024), 1<<20)
	var logical strings.Builder
	continuing := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if inDirectives {
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, "#") {
				k, v, isDir := parseDockerfileDirective(line[1:])
				if isDir {
					if strings.EqualFold(k, "escape") {
						if seenEscape {
							return nil, errors.New("docker-nri: duplicate escape directive in Dockerfile")
						}
						seenEscape = true
						switch v {
						case `\`:
							escapeChar = '\\'
						case "`":
							escapeChar = '`'
						default:
							return nil, fmt.Errorf("docker-nri: invalid Dockerfile escape directive %q", v)
						}
					}
					continue
				}
				inDirectives = false
				continue
			}
			inDirectives = false
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if !continuing && line == "" {
			continue
		}
		escStr := string(escapeChar)
		if strings.HasSuffix(line, escStr) {
			logical.WriteString(strings.TrimSpace(strings.TrimSuffix(line, escStr)))
			logical.WriteByte(' ')
			continuing = true
			continue
		}
		continuing = false
		logical.WriteString(line)
		stmt := strings.TrimSpace(logical.String())
		logical.Reset()
		if err := processStmt(stmt); err != nil {
			return nil, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("docker-nri: scan Dockerfile: %w", err)
	}
	if logical.Len() > 0 {
		if err := processStmt(strings.TrimSpace(logical.String())); err != nil {
			return nil, err
		}
	}
	return refs, nil
}

func parseDockerfileDirective(commentBody string) (key, val string, ok bool) {
	k, v, hasEq := strings.Cut(strings.TrimSpace(commentBody), "=")
	if !hasEq {
		return "", "", false
	}
	k = strings.TrimSpace(k)
	v = strings.TrimSpace(v)
	if k == "" || v == "" {
		return "", "", false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isNum := c >= '0' && c <= '9'
		if (!isAlpha && i == 0) || (!isAlpha && !isNum && c != '-' && c != '_') {
			return "", "", false
		}
	}
	return k, v, true
}

func parseDockerfileArgTokens(s string, escape rune) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	inToken := false
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if quote != 0 {
			if quote == '"' && ch == escape && i+1 < len(runes) {
				cur.WriteRune(ch)
				i++
				cur.WriteRune(runes[i])
				continue
			}
			cur.WriteRune(ch)
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == ' ' || ch == '\t' {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		inToken = true
		if ch == '"' || ch == '\'' {
			quote = ch
			cur.WriteRune(ch)
			continue
		}
		if ch == escape && i+1 < len(runes) {
			cur.WriteRune(ch)
			i++
			cur.WriteRune(runes[i])
			continue
		}
		cur.WriteRune(ch)
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func unquoteDockerfileArg(v string, escape rune) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		q := v[0]
		inner := v[1 : len(v)-1]
		if q == '\'' {
			return inner
		}
		var out strings.Builder
		runes := []rune(inner)
		for i := 0; i < len(runes); i++ {
			if runes[i] == escape && i+1 < len(runes) {
				i++
			}
			out.WriteRune(runes[i])
		}
		return out.String()
	}
	var out strings.Builder
	runes := []rune(v)
	for i := 0; i < len(runes); i++ {
		if runes[i] == escape && i+1 < len(runes) {
			i++
		}
		out.WriteRune(runes[i])
	}
	return out.String()
}

func expandDockerfileArgs(s string, declared map[string]bool, values map[string]string) string {
	if !strings.Contains(s, "$") {
		return s
	}
	return os.Expand(s, func(key string) string {
		if name, fallback, ok := strings.Cut(key, ":-"); ok && name != "" {
			if !declared[name] {
				return "$" + key
			}
			if v := values[name]; v != "" {
				return v
			}
			return expandDockerfileArgs(fallback, declared, values)
		}
		if name, alt, ok := strings.Cut(key, ":+"); ok && name != "" {
			if !declared[name] {
				return "$" + key
			}
			if values[name] != "" {
				return expandDockerfileArgs(alt, declared, values)
			}
			return ""
		}
		if v, ok := values[key]; ok {
			return v
		}
		return "$" + key
	})
}
