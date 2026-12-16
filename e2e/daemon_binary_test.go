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
	"path/filepath"
	"strings"
	"testing"
)

func TestE2EDaemonBinaryCLIContractsAndInvalidConfigs(t *testing.T) {
	work := newShortTempDir(t, "dnri-cli-*")

	// 1. --version prints embedded build version and exits 0.
	code, stdout, stderr := runRuncWrapperBinary(e2eBinPath, []string{"PATH=/usr/bin:/bin"}, "", "--version")
	if code != 0 || strings.TrimSpace(stdout) != "e2e-test" {
		t.Fatalf("--version: code=%d stdout=%q stderr=%q, want 0 'e2e-test'", code, stdout, stderr)
	}

	// 2. Unknown / legacy removed CLI flag exits with code 2.
	for _, badFlag := range []string{"--unknown-flag", "--metrics-addr=:9090", "--default-storage-limit=50Gi"} {
		code, _, _ := runRuncWrapperBinary(e2eBinPath, []string{"PATH=/usr/bin:/bin"}, "", badFlag)
		if code != 2 {
			t.Fatalf("flag %q exit code = %d, want 2", badFlag, code)
		}
	}

	// 3. Missing, malformed, or policy-invalid --config-file exits with code 1.
	badConfigs := []struct {
		name    string
		content string
	}{
		{"malformed JSON", `{not-json`},
		{"invalid log level", `{"logging":{"level":"verbose"}}`},
		{"storage maxLimit below defaultLimit", `{"storage":{"defaultLimit":"50Gi","maxLimit":"10Gi"}}`},
		{"invalid idle timeout", `{"lifecycle":{"defaultIdleTimeout":"-5m"}}`},
		{"loopback mirror target", `{"daemon":{"registryMirrors":{"docker.io":"127.0.0.1:5000/proxy"}}}`},
	}
	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(work, strings.ReplaceAll(tc.name, " ", "_")+".json")
			if err := os.WriteFile(cfgPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := runRuncWrapperBinary(e2eBinPath, []string{"PATH=/usr/bin:/bin"}, "", "--config-file="+cfgPath)
			if code != 1 || !strings.Contains(stderr, "docker-nri config") {
				t.Fatalf("%s: code=%d stderr=%q, want exit 1 with config error", tc.name, code, stderr)
			}
		})
	}

	// Missing config file path -> exit 1.
	code, _, stderr = runRuncWrapperBinary(e2eBinPath, []string{"PATH=/usr/bin:/bin"}, "", "--config-file="+filepath.Join(work, "does-not-exist.json"))
	if code != 1 || !strings.Contains(stderr, "docker-nri config") {
		t.Fatalf("missing config file: code=%d stderr=%q, want exit 1", code, stderr)
	}
}
