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
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// runtimeConfigKeys returns "section.field" json keys of RuntimeConfig.
func runtimeConfigKeys() []string {
	var out []string
	rt := reflect.TypeOf(RuntimeConfig{})
	for i := range rt.NumField() {
		sec := rt.Field(i)
		secName := strings.Split(sec.Tag.Get("json"), ",")[0]
		st := sec.Type
		for st.Kind() == reflect.Pointer {
			st = st.Elem()
		}
		if st.Kind() != reflect.Struct {
			continue
		}
		for j := range st.NumField() {
			name := strings.Split(st.Field(j).Tag.Get("json"), ",")[0]
			if name == "" || name == "-" {
				continue
			}
			out = append(out, secName+"."+name)
		}
	}
	sort.Strings(out)
	return out
}

// C7: every RuntimeConfig field is rendered by the Helm ConfigMap and
// documented in docs/configuration.md; every Pod annotation the code parses
// is documented in both README.md and docs/configuration.md.
func TestConfigDriftChartAndDocs(t *testing.T) {
	configmap := readRepoFile(t, "charts/docker-nri/templates/configmap.yaml")
	readme := readRepoFile(t, "README.md")
	configDoc := readRepoFile(t, "docs/configuration.md")

	for _, key := range runtimeConfigKeys() {
		field := key[strings.Index(key, ".")+1:]
		if !strings.Contains(configmap, `"`+field+`"`) {
			t.Errorf("RuntimeConfig %s is not rendered by charts/docker-nri/templates/configmap.yaml", key)
		}
		if !strings.Contains(configDoc, field) {
			t.Errorf("RuntimeConfig %s is not documented in docs/configuration.md", key)
		}
	}

	annRe := regexp.MustCompile(`"docker\.nri\.scclabs\.dev/([a-z-]+)\."`)
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range annRe.FindAllStringSubmatch(string(b), -1) {
			seen[m[1]] = true
		}
	}
	if len(seen) == 0 {
		t.Fatal("no annotations discovered; regexp is stale")
	}
	for ann := range seen {
		if !strings.Contains(readme, "docker.nri.scclabs.dev/"+ann+".") {
			t.Errorf("annotation docker.nri.scclabs.dev/%s.<name> is not documented in README.md", ann)
		}
		if !strings.Contains(configDoc, "docker.nri.scclabs.dev/"+ann+".") {
			t.Errorf("annotation docker.nri.scclabs.dev/%s.<name> is not documented in docs/configuration.md", ann)
		}
	}
}
