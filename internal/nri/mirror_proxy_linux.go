//go:build linux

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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	mirrorProxyCfgFD     = 3
	mirrorProxyReadyFD   = 4
	mirrorProxyStartWait = 5 * time.Second
	maxMirrorProxyCfgLen = 2 << 20 // 2 MiB
)

// SpawnMirrorProxy launches a lightweight per-Pod --mirror-proxy child process
// inside the caller's already-entered Pod NetNS, jailed MountNS, and
// <podCgroup>/docker-daemon cgroup. Sensitive bootstrap material (ephemeral CA
// private key, proxy auth token, optional mirror auth JSON) is delivered solely
// over an anonymous pipe and never touches disk.
func SpawnMirrorProxy(selfBin string, cfg MirrorProxyConfig) (int, error) {
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		return 0, fmt.Errorf("marshal mirror proxy config: %w", err)
	}
	defer clear(rawCfg)

	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("create mirror proxy cfg pipe: %w", err)
	}
	readyR, readyW, err := os.Pipe()
	if err != nil {
		_ = cfgR.Close()
		_ = cfgW.Close()
		return 0, fmt.Errorf("create mirror proxy ready pipe: %w", err)
	}

	env := []string{
		"GOMEMLIMIT=16MiB",
		"GOGC=50",
	}
	if tz := os.Getenv("TZ"); tz != "" {
		env = append(env, "TZ="+tz)
	}

	cmd := exec.Command(selfBin, "--mirror-proxy")
	cmd.Env = env
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{cfgR, readyW}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Pdeathsig: syscall.SIGTERM,
	}

	if err := cmd.Start(); err != nil {
		_ = cfgR.Close()
		_ = cfgW.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		return 0, fmt.Errorf("start --mirror-proxy: %w", err)
	}
	// Close child ends in parent immediately.
	_ = cfgR.Close()
	_ = readyW.Close()

	writeErrCh := make(chan error, 1)
	go func() {
		_, wErr := cfgW.Write(rawCfg)
		cErr := cfgW.Close()
		if wErr != nil {
			writeErrCh <- wErr
			return
		}
		writeErrCh <- cErr
	}()

	type portResult struct {
		port int
		err  error
	}
	portCh := make(chan portResult, 1)
	go func() {
		line, rErr := bufio.NewReader(io.LimitReader(readyR, 128)).ReadString('\n')
		_ = readyR.Close()
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			portCh <- portResult{err: fmt.Errorf("read mirror proxy port: %w", rErr)}
			return
		}
		port, pErr := ParseMirrorProxyPort(line)
		portCh <- portResult{port: port, err: pErr}
	}()

	var port int
	select {
	case res := <-portCh:
		if res.err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = cfgW.Close()
			<-writeErrCh
			return 0, res.err
		}
		port = res.port
	case <-time.After(mirrorProxyStartWait):
		_ = readyR.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = cfgW.Close()
		<-writeErrCh
		return 0, errors.New("timed out waiting for --mirror-proxy readiness")
	}

	if wErr := <-writeErrCh; wErr != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 0, fmt.Errorf("deliver mirror proxy config: %w", wErr)
	}

	// Release child so parent can immediately unix.Exec(dockerd) while keeping
	// Pdeathsig bound to the TGID leader thread.
	_ = cmd.Process.Release()
	return port, nil
}

// RunMirrorProxy executes the lightweight per-Pod OCI mirror proxy child mode
// launched by --spawn-daemon.
func RunMirrorProxy() error {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(16 << 20)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}

	cfgFile := os.NewFile(mirrorProxyCfgFD, "mirror-proxy-cfg")
	readyFile := os.NewFile(mirrorProxyReadyFD, "mirror-proxy-ready")
	if cfgFile == nil || readyFile == nil {
		return errors.New("missing inherited mirror proxy pipe descriptors")
	}
	rawCfg, err := io.ReadAll(io.LimitReader(cfgFile, maxMirrorProxyCfgLen+1))
	_ = cfgFile.Close()
	if err != nil {
		_ = readyFile.Close()
		return fmt.Errorf("read mirror proxy config: %w", err)
	}
	if int64(len(rawCfg)) > maxMirrorProxyCfgLen {
		clear(rawCfg)
		_ = readyFile.Close()
		return errors.New("mirror proxy config exceeds size limit")
	}

	var cfg MirrorProxyConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		clear(rawCfg)
		_ = readyFile.Close()
		return fmt.Errorf("parse mirror proxy config: %w", err)
	}
	clear(rawCfg)

	proxy, err := NewMirrorProxy(cfg)
	clear(cfg.CAKeyPEM)
	clear(cfg.MirrorAuthJSON)
	if err != nil {
		_ = readyFile.Close()
		return err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = readyFile.Close()
		return fmt.Errorf("listen 127.0.0.1:0: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		_ = ln.Close()
		_ = readyFile.Close()
		return errors.New("unexpected non-TCP listener address")
	}

	if _, err := io.WriteString(readyFile, strconv.Itoa(tcpAddr.Port)+"\n"); err != nil {
		_ = ln.Close()
		_ = readyFile.Close()
		return fmt.Errorf("write mirror proxy port: %w", err)
	}
	_ = readyFile.Close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// Belt-and-suspenders alongside Pdeathsig: watch parent (dockerd) via pidfd
	// and periodic ppid check so idle-stop or abrupt kills leave zero orphans.
	if cfg.ParentPID > 1 {
		if stopWatch, wErr := WatchProcessExit(cfg.ParentPID, cfg.ParentStartTicks, stop); wErr == nil {
			defer stopWatch()
		} else {
			go func() {
				ticker := time.NewTicker(2 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						if os.Getppid() != cfg.ParentPID || !ProcessMatches("/proc", cfg.ParentPID, cfg.ParentStartTicks) {
							stop()
							return
						}
					}
				}
			}()
		}
	}

	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		return nil
	case serveErr := <-errCh:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !strings.Contains(serveErr.Error(), "use of closed network connection") {
			return serveErr
		}
		return nil
	}
}
