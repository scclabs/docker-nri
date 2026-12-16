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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/scclabs/docker-nri/internal/nri"
)

func TestE2EHelmChartRenderedContractsAndConfigValidation(t *testing.T) {
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm binary not installed in PATH")
	}
	chartDir := filepath.Join("..", "charts", "docker-nri")

	render := func(extraArgs ...string) (string, error) {
		args := append([]string{"template", "docker-nri", chartDir}, extraArgs...)
		out, err := exec.Command(helmBin, args...).CombinedOutput()
		return string(out), err
	}

	// 1. Negative contract: metrics.enabled=true with metrics.port == health.port MUST fail rendering.
	if out, err := render("--set", "metrics.port=9091", "--set", "health.port=9091"); err == nil {
		t.Fatalf("expected helm template to fail when metrics.port == health.port, got:\n%s", out)
	}

	// 2. Render every supported chart profile and validate ConfigMap config.json with nri.LoadRuntimeConfig + Validate!
	profiles := []struct {
		name      string
		args      []string
		wantKinds []string
	}{
		{
			name:      "default",
			args:      nil,
			wantKinds: []string{"ConfigMap", "DaemonSet", "Service"},
		},
		{
			name:      "metrics disabled with networkPolicy",
			args:      []string{"--set", "metrics.enabled=false", "--set", "metrics.networkPolicy.enabled=true"},
			wantKinds: []string{"ConfigMap", "DaemonSet", "NetworkPolicy"},
		},
		{
			name: "map registryMirrors + auth secret + serviceMonitor + audit + certs + admissionPolicy",
			args: []string{
				"--set", "metrics.serviceMonitor.enabled=true",
				"--set", "metrics.networkPolicy.enabled=true",
				"--set", "metrics.networkPolicy.allowedNamespaces={monitoring}",
				"--set", "audit.enabled=true",
				"--set-string", `registryCerts.my-harbor\.local:5000.ca\.crt=-----BEGIN CERTIFICATE-----`,
				"--set-string", `daemon.registryMirrors.docker\.io=cr.example.com/proxy/docker.io`,
				"--set-string", `daemon.registryMirrors.nvcr\.io=cr.example.com/proxy/nvcr.io`,
				"--set", "daemon.registryMirrorFallback=false",
				"--set", "daemon.registryMirrorAuthSecret=harbor-mirror-pull",
				"--set", "admissionPolicy.enabled=true",
				"--set", "admissionPolicy.exemptServiceAccounts={system:serviceaccount:devbox-system:devbox-controller}",
			},
			wantKinds: []string{"ConfigMap", "DaemonSet", "Service", "ServiceMonitor", "NetworkPolicy", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"},
		},
		{
			name:      "legacy list registryMirrors",
			args:      []string{"--set", "daemon.registryMirrors={https://mirror.example.com}"},
			wantKinds: []string{"ConfigMap", "DaemonSet", "Service"},
		},
	}

	tmpDir := t.TempDir()
	for _, prof := range profiles {
		t.Run(prof.name, func(t *testing.T) {
			rendered, err := render(prof.args...)
			if err != nil {
				t.Fatalf("helm template failed: %v\n%s", err, rendered)
			}

			seenKinds := map[string]bool{}
			var configJSON string
			var dsChecked bool

			for doc := range strings.SplitSeq(rendered, "\n---") {
				doc = strings.TrimSpace(doc)
				if doc == "" {
					continue
				}
				var obj map[string]any
				if err := yaml.Unmarshal([]byte(doc), &obj); err != nil {
					t.Fatalf("invalid rendered YAML doc: %v\n%s", err, doc)
				}
				if len(obj) == 0 {
					continue
				}
				kind, _ := obj["kind"].(string)
				seenKinds[kind] = true

				if kind == "ConfigMap" {
					meta, _ := obj["metadata"].(map[string]any)
					if name, _ := meta["name"].(string); name == "docker-nri-config" {
						data, _ := obj["data"].(map[string]any)
						configJSON, _ = data["config.json"].(string)
					}
				}
				if kind == "DaemonSet" {
					dsChecked = true
					spec := obj["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
					if spec["automountServiceAccountToken"] != false {
						t.Fatalf("DaemonSet must set automountServiceAccountToken: false")
					}
					if spec["hostPID"] != true || spec["hostNetwork"] != false || spec["hostIPC"] != false {
						t.Fatalf("unexpected DaemonSet host namespaces: hostPID=%v hostNetwork=%v hostIPC=%v",
							spec["hostPID"], spec["hostNetwork"], spec["hostIPC"])
					}
					ctr := spec["containers"].([]any)[0].(map[string]any)
					sc := ctr["securityContext"].(map[string]any)
					if sc["readOnlyRootFilesystem"] != true {
						t.Fatal("DaemonSet container must set readOnlyRootFilesystem: true")
					}
					lp := ctr["livenessProbe"].(map[string]any)["httpGet"].(map[string]any)
					rp := ctr["readinessProbe"].(map[string]any)["httpGet"].(map[string]any)
					if lp["path"] != "/healthz" || lp["port"] != "health" || rp["path"] != "/readyz" || rp["port"] != "health" {
						t.Fatalf("unexpected health probes: liveness=%v readiness=%v", lp, rp)
					}
				}
			}

			for _, wk := range prof.wantKinds {
				if !seenKinds[wk] {
					t.Fatalf("profile %q missing rendered kind %q (seen=%v)", prof.name, wk, seenKinds)
				}
			}
			if !dsChecked || configJSON == "" {
				t.Fatalf("profile %q missing DaemonSet (%v) or docker-nri-config config.json", prof.name, dsChecked)
			}

			cfgPath := filepath.Join(tmpDir, strings.ReplaceAll(prof.name, " ", "_")+".json")
			if err := os.WriteFile(cfgPath, []byte(configJSON), 0o600); err != nil {
				t.Fatal(err)
			}
			rc, err := nri.LoadRuntimeConfig(cfgPath)
			if err != nil {
				t.Fatalf("LoadRuntimeConfig(rendered %q): %v\nconfig.json:\n%s", prof.name, err, configJSON)
			}
			if err := rc.Validate(); err != nil {
				t.Fatalf("RuntimeConfig.Validate(rendered %q): %v\nconfig.json:\n%s", prof.name, err, configJSON)
			}
		})
	}
}
