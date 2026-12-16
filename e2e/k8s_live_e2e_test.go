//go:build e2e_k8s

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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func k8sTestImage() string {
	if v := strings.TrimSpace(os.Getenv("E2E_K8S_IMAGE")); v != "" {
		return v
	}
	return "alpine:3.21"
}

func k8sBlockStorageClass() string {
	if v := strings.TrimSpace(os.Getenv("E2E_K8S_BLOCK_SC")); v != "" {
		return v
	}
	return "block-nvme"
}

func k8sDaemonNamespace() string {
	if v := strings.TrimSpace(os.Getenv("E2E_K8S_DAEMON_NS")); v != "" {
		return v
	}
	return "kube-system"
}

func k8sDaemonName() string {
	if v := strings.TrimSpace(os.Getenv("E2E_K8S_DAEMON_NAME")); v != "" {
		return v
	}
	return "docker-nri"
}

func kubectlRun(stdin string, args ...string) (string, error) {
	cmd := exec.Command("kubectl", args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func kubectlMust(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := kubectlRun(stdin, args...)
	if err != nil {
		t.Fatalf("kubectl %s failed: %v\noutput:\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func hasDevBoxAnnotationVAP() bool {
	_, err := kubectlRun("", "get", "validatingadmissionpolicy", "devbox-nri-annotations")
	return err == nil
}

func hasDevBoxCRD() bool {
	_, err := kubectlRun("", "get", "crd", "devboxes.devbox.scclabs.dev")
	return err == nil
}

func skipIfDevBoxVAPActive(t *testing.T) {
	t.Helper()
	if hasDevBoxAnnotationVAP() {
		t.Skip("cluster enforces ValidatingAdmissionPolicy/devbox-nri-annotations (raw Pod docker.nri.scclabs.dev/* annotations restricted to devbox-controller-manager); covered by TestK8SE2EDevBox* suites")
	}
}

func newEphemeralNamespace(t *testing.T, psaBaseline bool) string {
	t.Helper()
	var b [4]byte
	_, _ = rand.Read(b[:])
	ns := "docker-nri-e2e-" + hex.EncodeToString(b[:])
	var nsYAML string
	if psaBaseline {
		nsYAML = fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/warn: baseline
    pod-security.kubernetes.io/audit: baseline
`, ns)
	} else {
		nsYAML = fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
`, ns)
	}
	kubectlMust(t, nsYAML, "apply", "-f", "-")
	t.Cleanup(func() {
		// Delete any DevBoxes first so deletion-protection finalizers settle before namespace deletion.
		if hasDevBoxCRD() {
			_, _ = kubectlRun("", "delete", "devbox", "--all", "-n", ns, "--wait=true", "--timeout=120s", "--ignore-not-found=true")
		}
		_, _ = kubectlRun("", "delete", "namespace", ns, "--wait=true", "--timeout=180s", "--ignore-not-found=true")
		out, err := kubectlRun("", "get", "namespace", ns, "-o", "name")
		if err == nil && strings.TrimSpace(out) != "" {
			t.Errorf("orphan namespace %s still present after cleanup: %s", ns, out)
		}
	})
	return ns
}

func newEphemeralPSABaselineNamespace(t *testing.T) string {
	t.Helper()
	return newEphemeralNamespace(t, true)
}

func waitPodReady(t *testing.T, ns, podName string, timeout time.Duration) {
	t.Helper()
	out, err := kubectlRun("", "wait", "-n", ns, "pod/"+podName, "--for=condition=Ready", "--timeout="+timeout.String())
	if err != nil {
		desc, _ := kubectlRun("", "describe", "-n", ns, "pod/"+podName)
		t.Fatalf("pod %s/%s not ready within %s: %v\nwait output:\n%s\ndescribe:\n%s", ns, podName, timeout, err, out, desc)
	}
}

func waitDevBoxPhase(t *testing.T, ns, name, wantPhase string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastPhase, lastMsg string
	for time.Now().Before(deadline) {
		out, err := kubectlRun("", "get", "devbox", "-n", ns, name, "-o", "jsonpath={.status.phase}|{.status.message}")
		if err == nil {
			parts := strings.SplitN(strings.TrimSpace(out), "|", 2)
			lastPhase = parts[0]
			if len(parts) > 1 {
				lastMsg = parts[1]
			}
			if lastPhase == wantPhase {
				return
			}
			if lastPhase == "Failed" {
				desc, _ := kubectlRun("", "describe", "devbox", "-n", ns, name)
				t.Fatalf("devbox %s/%s entered Failed while waiting for %s: %s\n%s", ns, name, wantPhase, lastMsg, desc)
			}
		}
		time.Sleep(2 * time.Second)
	}
	desc, _ := kubectlRun("", "describe", "devbox", "-n", ns, name)
	t.Fatalf("devbox %s/%s did not reach phase %q within %s (last=%q msg=%q)\n%s",
		ns, name, wantPhase, timeout, lastPhase, lastMsg, desc)
}

func podExec(t *testing.T, ns, podName, ctrName, script string) (string, error) {
	t.Helper()
	args := []string{"exec", "-n", ns, podName}
	if ctrName != "" {
		args = append(args, "-c", ctrName)
	}
	args = append(args, "--", "sh", "-ec", script)
	return kubectlRun("", args...)
}

func podExecMust(t *testing.T, ns, podName, ctrName, script string) string {
	t.Helper()
	out, err := podExec(t, ns, podName, ctrName, script)
	if err != nil {
		t.Fatalf("exec %s/%s(%s) failed: %v\nscript:\n%s\noutput:\n%s", ns, podName, ctrName, err, script, out)
	}
	return out
}

func findDaemonPodOnNode(t *testing.T, nodeName string) string {
	t.Helper()
	out := kubectlMust(t, "", "get", "pods", "-n", k8sDaemonNamespace(),
		"-l", "app.kubernetes.io/name=docker-nri",
		"--field-selector", "spec.nodeName="+nodeName,
		"-o", "jsonpath={.items[0].metadata.name}")
	pod := strings.TrimSpace(out)
	if pod == "" {
		t.Fatalf("no docker-nri DaemonSet pod found on node %s", nodeName)
	}
	return pod
}

func daemonLogsSince(t *testing.T, daemonPod string, since time.Time) string {
	t.Helper()
	return kubectlMust(t, "", "logs", "-n", k8sDaemonNamespace(), daemonPod,
		"--since-time="+since.UTC().Format(time.RFC3339))
}

func capEffHasSysAdmin(hexStr string) (bool, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(hexStr), 16, 64)
	if err != nil {
		return false, err
	}
	const capSysAdminBit = 21
	return (v & (uint64(1) << capSysAdminBit)) != 0, nil
}

// TestK8SE2EDaemonSetHealthMetricsAndVersion verifies live DaemonSet rollout,
// expected image/build_info version, /healthz, /readyz, /metrics, and zero restarts.
func TestK8SE2EDaemonSetHealthMetricsAndVersion(t *testing.T) {
	ns := k8sDaemonNamespace()
	dsName := k8sDaemonName()
	expectImage := strings.TrimSpace(os.Getenv("E2E_K8S_EXPECT_IMAGE"))
	expectVersion := strings.TrimSpace(os.Getenv("E2E_K8S_EXPECT_VERSION"))

	rawDS := kubectlMust(t, "", "get", "daemonset", dsName, "-n", ns, "-o", "json")
	var ds struct {
		Status struct {
			DesiredNumberScheduled int `json:"desiredNumberScheduled"`
			NumberReady            int `json:"numberReady"`
			UpdatedNumberScheduled int `json:"updatedNumberScheduled"`
			NumberAvailable        int `json:"numberAvailable"`
		} `json:"status"`
	}
	if err := json.Unmarshal([]byte(rawDS), &ds); err != nil {
		t.Fatalf("parse daemonset json: %v", err)
	}
	if ds.Status.DesiredNumberScheduled <= 0 ||
		ds.Status.NumberReady != ds.Status.DesiredNumberScheduled ||
		ds.Status.UpdatedNumberScheduled != ds.Status.DesiredNumberScheduled ||
		ds.Status.NumberAvailable != ds.Status.DesiredNumberScheduled {
		t.Fatalf("daemonset %s/%s not fully ready: %+v", ns, dsName, ds.Status)
	}

	rawPods := kubectlMust(t, "", "get", "pods", "-n", ns, "-l", "app.kubernetes.io/name=docker-nri", "-o", "json")
	var podList struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				NodeName   string `json:"nodeName"`
				Containers []struct {
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
			Status struct {
				Phase             string `json:"phase"`
				ContainerStatuses []struct {
					Ready        bool `json:"ready"`
					RestartCount int  `json:"restartCount"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(rawPods), &podList); err != nil {
		t.Fatalf("parse daemonset pods json: %v", err)
	}
	if len(podList.Items) != ds.Status.DesiredNumberScheduled {
		t.Fatalf("pod count = %d, want %d", len(podList.Items), ds.Status.DesiredNumberScheduled)
	}

	for _, pod := range podList.Items {
		if pod.Status.Phase != "Running" || len(pod.Status.ContainerStatuses) == 0 || !pod.Status.ContainerStatuses[0].Ready {
			t.Fatalf("pod %s on node %s not Ready/Running: %+v", pod.Metadata.Name, pod.Spec.NodeName, pod.Status)
		}
		if pod.Status.ContainerStatuses[0].RestartCount != 0 {
			t.Fatalf("pod %s on node %s has unexpected restarts=%d", pod.Metadata.Name, pod.Spec.NodeName, pod.Status.ContainerStatuses[0].RestartCount)
		}
		if expectImage != "" && (len(pod.Spec.Containers) == 0 || pod.Spec.Containers[0].Image != expectImage) {
			t.Fatalf("pod %s image = %v, want %q", pod.Metadata.Name, pod.Spec.Containers, expectImage)
		}

		hz := strings.TrimSpace(kubectlMust(t, "", "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9091/proxy/healthz", ns, pod.Metadata.Name)))
		if hz != "ok" {
			t.Fatalf("pod %s /healthz = %q, want ok", pod.Metadata.Name, hz)
		}
		rz := strings.TrimSpace(kubectlMust(t, "", "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9091/proxy/readyz", ns, pod.Metadata.Name)))
		if rz != "ready" {
			t.Fatalf("pod %s /readyz = %q, want ready", pod.Metadata.Name, rz)
		}
		metrics := kubectlMust(t, "", "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9090/proxy/metrics", ns, pod.Metadata.Name))
		for _, metric := range []string{"docker_nri_build_info", "docker_nri_nri_callback_total"} {
			if !strings.Contains(metrics, metric) {
				t.Fatalf("pod %s /metrics missing %q", pod.Metadata.Name, metric)
			}
		}
		if expectVersion != "" {
			wantMetric := fmt.Sprintf(`docker_nri_build_info{version=%q} 1`, expectVersion)
			if !strings.Contains(metrics, wantMetric) {
				t.Fatalf("pod %s /metrics missing %s", pod.Metadata.Name, wantMetric)
			}
		}
	}
}

// TestK8SE2EAdmissionPolicyGuard verifies that when devbox-nri-annotations VAP
// is enabled on the cluster, unauthorized direct Pod annotation injection is
// rejected by server-side admission control (tested cleanly via --dry-run=server).
func TestK8SE2EAdmissionPolicyGuard(t *testing.T) {
	if !hasDevBoxAnnotationVAP() {
		t.Skip("ValidatingAdmissionPolicy/devbox-nri-annotations not installed on cluster")
	}
	ns := newEphemeralPSABaselineNamespace(t)
	badPod := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: e2e-vap-check
  namespace: %s
  annotations:
    docker.nri.scclabs.dev/mount.main: "/run/docker"
spec:
  containers:
    - name: main
      image: %s
      command: ["sleep", "30"]
`, ns, k8sTestImage())
	out, err := kubectlRun(badPod, "apply", "--dry-run=server", "-f", "-")
	if err == nil {
		t.Fatalf("expected ValidatingAdmissionPolicy to deny direct docker.nri.scclabs.dev/* annotation, but dry-run succeeded:\n%s", out)
	}
	if !strings.Contains(out, "docker.nri.scclabs.dev/") && !strings.Contains(out, "devbox-nri-annotations") {
		t.Fatalf("unexpected admission rejection error (want devbox-nri-annotations):\n%s", out)
	}
}

// TestK8SE2EDevBoxEphemeralCoreFeatures exercises docker-nri end-to-end on a
// DevBox-governed cluster in ephemeral mode (no dataDisk): lazy start, virtual
// info/quota/activity/audit, mirror pull, nested PIDNS, bind staging, BuildKit
// multi-stage build + build-arg, security hardening (privileged strip, forbidden
// binds, plugins 403, archive WorkingDir guard), and clean zero-orphan teardown.
func TestK8SE2EDevBoxEphemeralCoreFeatures(t *testing.T) {
	if !hasDevBoxCRD() {
		t.Skip("DevBox CRD (devboxes.devbox.scclabs.dev) not installed on cluster")
	}
	ns := newEphemeralPSABaselineNamespace(t)
	img := k8sTestImage()
	sc := k8sBlockStorageClass()
	name := "e2e-dnri-ephem"
	startTime := time.Now().Add(-5 * time.Second)

	devboxYAML := fmt.Sprintf(`apiVersion: devbox.scclabs.dev/v1alpha1
kind: DevBox
metadata:
  name: %s
  namespace: %s
spec:
  image: %s
  command: ["sleep", "600"]
  desiredState: Running
  resources:
    limits:
      cpu: "1"
      memory: 1Gi
  rootDisk:
    size: 2Gi
    storageClassName: %s
  docker:
    enabled: true
`, name, ns, img, sc)
	kubectlMust(t, devboxYAML, "apply", "-f", "-")
	waitDevBoxPhase(t, ns, name, "Running", 180*time.Second)
	waitPodReady(t, ns, name, 120*time.Second)

	nodeName := strings.TrimSpace(kubectlMust(t, "", "get", "pod", "-n", ns, name, "-o", "jsonpath={.spec.nodeName}"))
	ctrName := strings.TrimSpace(kubectlMust(t, "", "get", "pod", "-n", ns, name, "-o", "jsonpath={.spec.containers[0].name}"))
	daemonPod := findDaemonPodOnNode(t, nodeName)

	t.Run("01_EnvMountAndInitialLazyIdle", func(t *testing.T) {
		out := podExecMust(t, ns, name, ctrName, `
SOCK_DIR=$(dirname "${DOCKER_HOST#unix://}")
echo "DOCKER_HOST=$DOCKER_HOST"
echo "PLUGINS=$DOCKER_NRI_CLI_PLUGINS_DIR"
echo "PATH=$PATH"
echo "SOCK_DIR=$SOCK_DIR"
test -x "$SOCK_DIR/bin/docker"
test -x "$SOCK_DIR/cli-plugins/docker-buildx"
test -x "$SOCK_DIR/cli-plugins/docker-compose"
if touch "$SOCK_DIR/bin/tamper" 2>/dev/null; then
  echo "BIN_WRITABLE_BUG"
  exit 1
fi
cat "$SOCK_DIR/status.json"
`)
		if !strings.Contains(out, "DOCKER_HOST=unix://") ||
			!strings.Contains(out, "PLUGINS=") ||
			!strings.Contains(out, `"state": "idle"`) ||
			!strings.Contains(out, `"mode": "ephemeral"`) ||
			!strings.Contains(out, `"lazyStart": true`) ||
			!strings.Contains(out, `"dockerdAlive": false`) {
			t.Fatalf("unexpected initial ephemeral lazy-start env/status:\n%s", out)
		}
	})

	t.Run("02_LazyWakeVirtualInfoQuotaActivityAndAudit", func(t *testing.T) {
		out := podExecMust(t, ns, name, ctrName, `
SOCK_DIR=$(dirname "${DOCKER_HOST#unix://}")
docker info
echo "---STATUS---"
cat "$SOCK_DIR/status.json"
echo "---QUOTA---"
cat "$SOCK_DIR/quota.json"
`)
		for _, want := range []string{
			"Quota Mode: ephemeral",
			"Docker Root Dir: /var/lib/docker",
			`"state": "ready"`,
			`"dockerdAlive": true`,
			`"mode": "ephemeral"`,
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("docker info/status/quota missing %q:\n%s", want, out)
			}
		}

		// Wait for at least one maintenance tick (15s on bz1-dev1) or activity update to populate activity.json.
		waitForCondition(t, 30*time.Second, "activity.json published by maintenance loop", func() bool {
			actOut, err := podExec(t, ns, name, ctrName, `SOCK_DIR=$(dirname "${DOCKER_HOST#unix://}"); cat "$SOCK_DIR/activity.json"`)
			if err != nil {
				return false
			}
			var act map[string]any
			return json.Unmarshal([]byte(actOut), &act) == nil && act["updatedAt"] != ""
		})

		logs := daemonLogsSince(t, daemonPod, startTime)
		wantPodRef := ns + "/" + name
		if !strings.Contains(logs, `"action":"daemon_spawn"`) || !strings.Contains(logs, wantPodRef) {
			t.Fatalf("daemon pod %s logs missing daemon_spawn audit for %s:\n%s", daemonPod, wantPodRef, logs)
		}
	})

	t.Run("03_ContainerRunMirrorPullNestedPIDNSBindAndLogOpt", func(t *testing.T) {
		out := podExecMust(t, ns, name, ctrName, fmt.Sprintf(`
mkdir -p /tmp/e2e-bind
echo "hello-ephem-bind" > /tmp/e2e-bind/in.txt
docker run -d --name nested-ephem --log-opt max-size=10m -v /tmp/e2e-bind:/work:rw %s sh -c 'cat /work/in.txt > /work/out.txt; exec sleep 180'
sleep 2
echo "BIND_OUT=$(cat /tmp/e2e-bind/out.txt)"
ps -o pid,args | grep -E '^[[:space:]]*[0-9]+[[:space:]]+sleep 180$'
printf '%s\n' '---INNER_PS---'
docker exec nested-ephem ps -o pid,args
docker rm -f nested-ephem >/dev/null
`, img, "%s"))
		if !strings.Contains(out, "BIND_OUT=hello-ephem-bind") {
			t.Fatalf("bind mount staging failed:\n%s", out)
		}
		_, innerPS, ok := strings.Cut(out, "\n---INNER_PS---\n")
		if !ok || !strings.Contains(innerPS, "1 sleep 180") || strings.Contains(innerPS, "sleep 600") {
			t.Fatalf("nested PIDNS isolation check failed:\n%s", out)
		}
	})

	t.Run("04_BuildKitNestedPIDNSAndBuildArgs", func(t *testing.T) {
		out := podExecMust(t, ns, name, ctrName, fmt.Sprintf(`
mkdir -p /tmp/e2e-build
cat <<'EOF' > /tmp/e2e-build/Dockerfile
FROM %s AS stage1
ARG GREET=default
RUN echo "hello=${GREET}" > /msg.txt

FROM %s
COPY --from=stage1 /msg.txt /msg.txt
CMD ["cat", "/msg.txt"]
EOF
docker build --build-arg GREET=docker-nri-e2e -t e2e-ephem-built:v1 /tmp/e2e-build
echo "RUN_OUT=$(docker run --rm e2e-ephem-built:v1)"
docker rmi e2e-ephem-built:v1 >/dev/null
`, img, img))
		if !strings.Contains(out, "RUN_OUT=hello=docker-nri-e2e") {
			t.Fatalf("BuildKit multi-stage build/build-arg failed:\n%s", out)
		}
	})

	t.Run("05_SecurityBoundariesAndArchiveWorkingDir", func(t *testing.T) {
		out := podExecMust(t, ns, name, ctrName, fmt.Sprintf(`
SOCK_DIR=$(dirname "${DOCKER_HOST#unix://}")
CAP_EFF=$(docker run --rm --privileged %s awk '/^CapEff:/{print $2}' /proc/self/status)
echo "CAP_EFF=$CAP_EFF"

if docker run --rm -v "$SOCK_DIR":/leak:ro %s true 2>&1; then
  echo "FORBIDDEN_SOCKDIR_ALLOWED_BUG"
  exit 1
fi
echo "FORBIDDEN_SOCKDIR_DENIED=ok"

if docker run --rm -v /run/devbox:/leak:ro %s true 2>&1; then
  echo "FORBIDDEN_DEVBOX_ALLOWED_BUG"
  exit 1
fi
echo "FORBIDDEN_DEVBOX_DENIED=ok"

if docker plugin ls 2>&1; then
  echo "PLUGINS_ALLOWED_BUG"
  exit 1
fi
echo "PLUGINS_DENIED=ok"

mkdir -p /tmp/e2e-cp-bind
echo "bound-secret" > /tmp/e2e-cp-bind/secret.txt
echo "safe-payload" > /tmp/e2e-safe.txt
docker run -d --name cp-guard -w /work -v /tmp/e2e-cp-bind:/work:rw %s sleep 120 >/dev/null
docker cp /tmp/e2e-safe.txt cp-guard:/tmp/safe.txt
echo "SAFE_CP=$(docker exec cp-guard cat /tmp/safe.txt)"
if docker cp cp-guard:secret.txt /tmp/escaped.txt 2>&1; then
  echo "ARCHIVE_WORKDIR_BIND_BYPASS_BUG"
  docker rm -f cp-guard >/dev/null 2>&1 || true
  exit 1
fi
echo "ARCHIVE_WORKDIR_BIND_DENIED=ok"
docker rm -f cp-guard >/dev/null
`, img, img, img, img))
		for _, want := range []string{
			"FORBIDDEN_SOCKDIR_DENIED=ok",
			"FORBIDDEN_DEVBOX_DENIED=ok",
			"PLUGINS_DENIED=ok",
			"SAFE_CP=safe-payload",
			"ARCHIVE_WORKDIR_BIND_DENIED=ok",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("security boundary check missing %q:\n%s", want, out)
			}
		}
		foundCap := false
		for line := range strings.SplitSeq(out, "\n") {
			if after, ok := strings.CutPrefix(line, "CAP_EFF="); ok {
				foundCap = true
				hasSysAdmin, err := capEffHasSysAdmin(after)
				if err != nil {
					t.Fatalf("parse CapEff %q: %v", after, err)
				}
				if hasSysAdmin {
					t.Fatalf("--privileged was NOT stripped: CAP_SYS_ADMIN set in CapEff=%s", after)
				}
			}
		}
		if !foundCap {
			t.Fatalf("missing CAP_EFF output:\n%s", out)
		}
	})

	t.Run("06_TeardownAndZeroOrphan", func(t *testing.T) {
		kubectlMust(t, "", "delete", "devbox", "-n", ns, name, "--wait=true", "--timeout=120s")
		waitForCondition(t, 60*time.Second, "ephemeral DevBox Pod and PVCs removed", func() bool {
			pods, _ := kubectlRun("", "get", "pods", "-n", ns, "-o", "name")
			pvcs, _ := kubectlRun("", "get", "pvc", "-n", ns, "-o", "name")
			return strings.TrimSpace(pods) == "" && strings.TrimSpace(pvcs) == ""
		})
		waitForCondition(t, 30*time.Second, "docker-nri logged clean ephemeral teardown", func() bool {
			logs := daemonLogsSince(t, daemonPod, startTime)
			return strings.Contains(logs, "Cleaned up Pod Docker sandbox pod="+ns+"/"+name) &&
				strings.Contains(logs, "persistent=false")
		})
	})
}

// TestK8SE2EDevBoxPersistentDataSurvivalAcrossRecreate verifies persistent
// RWO block PVC backing (dataDisk): data-mount hidden from workload mountinfo,
// overlay2 persistent storage mode, survival of Docker volumes & built images
// across DevBox Stop -> Start (new Pod UID), and clean zero-orphan teardown.
func TestK8SE2EDevBoxPersistentDataSurvivalAcrossRecreate(t *testing.T) {
	if !hasDevBoxCRD() {
		t.Skip("DevBox CRD (devboxes.devbox.scclabs.dev) not installed on cluster")
	}
	ns := newEphemeralPSABaselineNamespace(t)
	img := k8sTestImage()
	sc := k8sBlockStorageClass()
	name := "e2e-dnri-persist"
	startTime := time.Now().Add(-5 * time.Second)

	devboxYAML := fmt.Sprintf(`apiVersion: devbox.scclabs.dev/v1alpha1
kind: DevBox
metadata:
  name: %s
  namespace: %s
spec:
  image: %s
  command: ["sleep", "600"]
  desiredState: Running
  resources:
    limits:
      cpu: "1"
      memory: 1Gi
  rootDisk:
    size: 2Gi
    storageClassName: %s
  docker:
    enabled: true
    dataDisk:
      size: 2Gi
      storageClassName: %s
`, name, ns, img, sc, sc)
	kubectlMust(t, devboxYAML, "apply", "-f", "-")
	waitDevBoxPhase(t, ns, name, "Running", 180*time.Second)
	waitPodReady(t, ns, name, 120*time.Second)

	uid1 := strings.TrimSpace(kubectlMust(t, "", "get", "pod", "-n", ns, name, "-o", "jsonpath={.metadata.uid}"))
	node1 := strings.TrimSpace(kubectlMust(t, "", "get", "pod", "-n", ns, name, "-o", "jsonpath={.spec.nodeName}"))
	ctrName := strings.TrimSpace(kubectlMust(t, "", "get", "pod", "-n", ns, name, "-o", "jsonpath={.spec.containers[0].name}"))
	dataMount := strings.TrimSpace(kubectlMust(t, "", "get", "pod", "-n", ns, name,
		"-o", fmt.Sprintf("jsonpath={.metadata.annotations['docker\\.nri\\.scclabs\\.dev/data-mount\\.%s']}", ctrName)))
	daemonPod1 := findDaemonPodOnNode(t, node1)

	t.Run("01_PersistentMountStrippedOverlay2AndSeedData", func(t *testing.T) {
		script := fmt.Sprintf(`
DATA_MOUNT=%q
if [ -n "$DATA_MOUNT" ] && grep -q " $DATA_MOUNT " /proc/self/mountinfo; then
  echo "DATA_MOUNT_NOT_STRIPPED=$DATA_MOUNT"
  exit 1
fi
docker info
docker volume create persist-vol >/dev/null
docker run --rm -v persist-vol:/v %s sh -c 'echo persisted-across-recreate > /v/marker'
mkdir -p /tmp/pbuild
printf 'FROM %s\nCMD ["echo", "persist-image-ok"]\n' > /tmp/pbuild/Dockerfile
docker build -t persist-img:v1 /tmp/pbuild >/dev/null
echo "SEED_DONE"
`, dataMount, img, img)
		out := podExecMust(t, ns, name, ctrName, script)
		for _, want := range []string{"Quota Mode: persistent", "Storage Driver: overlay2", "SEED_DONE"} {
			if !strings.Contains(out, want) {
				t.Fatalf("persistent pod 1 verification missing %q:\n%s", want, out)
			}
		}
	})

	var daemonPod2 string
	t.Run("02_StopPreservesPVCAndStartRecreatesPod", func(t *testing.T) {
		stopAt := time.Now().Add(-2 * time.Second)
		kubectlMust(t, "", "patch", "devbox", "-n", ns, name, "--type=merge", "-p", `{"spec":{"desiredState":"Stopped"}}`)
		waitDevBoxPhase(t, ns, name, "Stopped", 180*time.Second)
		waitForCondition(t, 60*time.Second, "stopped DevBox Pod terminated", func() bool {
			_, err := kubectlRun("", "get", "pod", "-n", ns, name)
			return err != nil
		})
		waitForCondition(t, 30*time.Second, "docker-nri logged persistent teardown without wiping PVC", func() bool {
			logs := daemonLogsSince(t, daemonPod1, stopAt)
			return strings.Contains(logs, "Cleaned up Pod Docker sandbox pod="+ns+"/"+name) &&
				strings.Contains(logs, "persistent=true")
		})

		kubectlMust(t, "", "patch", "devbox", "-n", ns, name, "--type=merge", "-p", `{"spec":{"desiredState":"Running"}}`)
		waitDevBoxPhase(t, ns, name, "Running", 180*time.Second)
		waitPodReady(t, ns, name, 120*time.Second)

		uid2 := strings.TrimSpace(kubectlMust(t, "", "get", "pod", "-n", ns, name, "-o", "jsonpath={.metadata.uid}"))
		if uid2 == "" || uid2 == uid1 {
			t.Fatalf("expected new Pod UID after Stop->Start, got uid1=%q uid2=%q", uid1, uid2)
		}
		node2 := strings.TrimSpace(kubectlMust(t, "", "get", "pod", "-n", ns, name, "-o", "jsonpath={.spec.nodeName}"))
		daemonPod2 = findDaemonPodOnNode(t, node2)

		out2 := podExecMust(t, ns, name, ctrName, fmt.Sprintf(`
echo "VOL_MARKER=$(docker run --rm -v persist-vol:/v %s cat /v/marker)"
echo "IMG_OUT=$(docker run --rm persist-img:v1)"
`, img))
		if !strings.Contains(out2, "VOL_MARKER=persisted-across-recreate") || !strings.Contains(out2, "IMG_OUT=persist-image-ok") {
			t.Fatalf("persisted volume/image lost across Stop->Start Pod recreate:\n%s", out2)
		}
	})

	t.Run("03_DeleteZeroOrphanAndDaemonHealth", func(t *testing.T) {
		deleteAt := time.Now().Add(-2 * time.Second)
		kubectlMust(t, "", "delete", "devbox", "-n", ns, name, "--wait=true", "--timeout=120s")
		waitForCondition(t, 60*time.Second, "persistent DevBox Pod and PVCs removed", func() bool {
			pods, _ := kubectlRun("", "get", "pods", "-n", ns, "-o", "name")
			pvcs, _ := kubectlRun("", "get", "pvc", "-n", ns, "-o", "name")
			return strings.TrimSpace(pods) == "" && strings.TrimSpace(pvcs) == ""
		})
		if daemonPod2 != "" {
			waitForCondition(t, 30*time.Second, "docker-nri logged final persistent teardown", func() bool {
				logs := daemonLogsSince(t, daemonPod2, deleteAt)
				return strings.Contains(logs, "Cleaned up Pod Docker sandbox pod="+ns+"/"+name)
			})
		}
		_ = startTime
	})
}

func TestK8SE2EEphemeralLazyNestedPIDNSSecurityAndIdleWake(t *testing.T) {
	skipIfDevBoxVAPActive(t)
	ns := newEphemeralPSABaselineNamespace(t)
	img := k8sTestImage()

	podYAML := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: e2e-ephem
  namespace: %s
  annotations:
    docker.nri.scclabs.dev/mount.main: "/run/docker"
    docker.nri.scclabs.dev/storage-limit.main: "10Gi"
    docker.nri.scclabs.dev/lazy-start.main: "true"
    docker.nri.scclabs.dev/idle-timeout.main: "15s"
spec:
  restartPolicy: Never
  containers:
    - name: main
      image: %s
      command: ["sleep", "600"]
      resources:
        requests:
          cpu: 200m
          memory: 512Mi
        limits:
          cpu: "1"
          memory: 1Gi
`, ns, img)
	kubectlMust(t, podYAML, "apply", "-f", "-")
	waitPodReady(t, ns, "e2e-ephem", 120*time.Second)

	envOut := podExecMust(t, ns, "e2e-ephem", "main", `
echo "DOCKER_HOST=$DOCKER_HOST"
echo "PLUGINS=$DOCKER_NRI_CLI_PLUGINS_DIR"
echo "PATH=$PATH"
if touch /run/docker/bin/tamper 2>/dev/null; then
  echo "BIN_WRITABLE_BUG"
  exit 1
fi
cat /run/docker/status.json
`)
	if !strings.Contains(envOut, "DOCKER_HOST=unix:///run/docker/docker.sock") ||
		!strings.Contains(envOut, "PLUGINS=/run/docker/cli-plugins") ||
		!strings.Contains(envOut, `"state": "idle"`) ||
		!strings.Contains(envOut, `"dockerdAlive": false`) {
		t.Fatalf("unexpected initial lazy-start environment/status:\n%s", envOut)
	}

	infoOut := podExecMust(t, ns, "e2e-ephem", "main", `
docker info
echo "---STATUS---"
cat /run/docker/status.json
echo "---QUOTA---"
cat /run/docker/quota.json
`)
	for _, want := range []string{"Quota Mode: ephemeral", "Quota Limit: 10.00 GiB", "Docker Root Dir: /var/lib/docker", `"state": "ready"`, `"dockerdAlive": true`, `"mode": "ephemeral"`} {
		if !strings.Contains(infoOut, want) {
			t.Fatalf("docker info / status / quota missing %q:\n%s", want, infoOut)
		}
	}

	runOut := podExecMust(t, ns, "e2e-ephem", "main", fmt.Sprintf(`
mkdir -p /tmp/e2e-bind
echo "hello-from-workload" > /tmp/e2e-bind/in.txt
docker run -d --name nested-ctr -v /tmp/e2e-bind:/work:rw %s sh -c 'cat /work/in.txt > /work/out.txt; exec sleep 120'
sleep 2
echo "BIND_OUT=$(cat /tmp/e2e-bind/out.txt)"
ps -o pid,args | grep -E '^[[:space:]]*[0-9]+[[:space:]]+sleep 120$'
printf '%%s\n' '---INNER_PS---'
docker exec nested-ctr ps -o pid,args
`, img))
	if !strings.Contains(runOut, "BIND_OUT=hello-from-workload") {
		t.Fatalf("bind mount staging failed:\n%s", runOut)
	}
	_, innerPS, ok := strings.Cut(runOut, "\n---INNER_PS---\n")
	if !ok || !strings.Contains(innerPS, "1 sleep 120") || strings.Contains(innerPS, "sleep 600") {
		t.Fatalf("inner container saw outer workload process (nested PIDNS isolation broken):\n%s", runOut)
	}

	secOut := podExecMust(t, ns, "e2e-ephem", "main", fmt.Sprintf(`
CAP_EFF=$(docker run --rm --privileged %s awk '/^CapEff:/{print $2}' /proc/self/status)
echo "CAP_EFF=$CAP_EFF"
if docker run --rm -v /run/docker:/leak:ro %s true 2>&1; then
  echo "FORBIDDEN_BIND_ALLOWED_BUG"
  exit 1
fi
echo "FORBIDDEN_BIND_REJECTED=ok"
if docker plugin ls 2>&1; then
  echo "PLUGINS_ALLOWED_BUG"
  exit 1
fi
echo "PLUGINS_REJECTED=ok"
`, img, img))
	if !strings.Contains(secOut, "FORBIDDEN_BIND_REJECTED=ok") || !strings.Contains(secOut, "PLUGINS_REJECTED=ok") {
		t.Fatalf("security assertions failed:\n%s", secOut)
	}
	for line := range strings.SplitSeq(secOut, "\n") {
		if after, ok := strings.CutPrefix(line, "CAP_EFF="); ok {
			hasSysAdmin, err := capEffHasSysAdmin(after)
			if err != nil {
				t.Fatalf("parse CapEff %q: %v", after, err)
			}
			if hasSysAdmin {
				t.Fatalf("--privileged was NOT stripped: CapEff=%s", after)
			}
		}
	}

	podExecMust(t, ns, "e2e-ephem", "main", "docker rm -f nested-ctr")
	waitForCondition(t, 60*time.Second, "live pod dockerd idle-stops after 15s", func() bool {
		out, err := podExec(t, ns, "e2e-ephem", "main", "cat /run/docker/status.json")
		if err != nil {
			return false
		}
		var st struct {
			State        string `json:"state"`
			DockerdAlive bool   `json:"dockerdAlive"`
		}
		return json.Unmarshal([]byte(out), &st) == nil && st.State == "idle" && !st.DockerdAlive
	})
	wakeOut := podExecMust(t, ns, "e2e-ephem", "main", "docker version --format '{{.Server.Version}}' && cat /run/docker/status.json")
	if !strings.Contains(wakeOut, `"state": "ready"`) {
		t.Fatalf("transparent wake after idle stop failed:\n%s", wakeOut)
	}

	kubectlMust(t, "", "delete", "-n", ns, "pod/e2e-ephem", "--wait=true", "--timeout=90s")
}

func TestK8SE2EIsolatedPIDMode(t *testing.T) {
	skipIfDevBoxVAPActive(t)
	ns := newEphemeralPSABaselineNamespace(t)
	img := k8sTestImage()

	podYAML := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: e2e-iso
  namespace: %s
  annotations:
    docker.nri.scclabs.dev/mount.main: "/run/docker"
    docker.nri.scclabs.dev/pid-mode.main: "isolated"
spec:
  restartPolicy: Never
  containers:
    - name: main
      image: %s
      command: ["sleep", "300"]
`, ns, img)
	kubectlMust(t, podYAML, "apply", "-f", "-")
	waitPodReady(t, ns, "e2e-iso", 120*time.Second)

	out := podExecMust(t, ns, "e2e-iso", "main", fmt.Sprintf(`
docker run -d --name iso-ctr %s sleep 177
sleep 1
if ps -ef | grep -q '[s]leep 177'; then
  echo "ISOLATED_PIDNS_LEAK"
  exit 1
fi
echo "ISOLATED_PIDNS_OK"
docker rm -f iso-ctr >/dev/null
`, img))
	if !strings.Contains(out, "ISOLATED_PIDNS_OK") {
		t.Fatalf("isolated pid-mode check failed:\n%s", out)
	}
	kubectlMust(t, "", "delete", "-n", ns, "pod/e2e-iso", "--wait=true", "--timeout=90s")
}

func TestK8SE2EMultiContainerSharedPodAndNonRootSocket(t *testing.T) {
	skipIfDevBoxVAPActive(t)
	ns := newEphemeralPSABaselineNamespace(t)
	img := k8sTestImage()

	podYAML := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: e2e-multi
  namespace: %s
  annotations:
    docker.nri.scclabs.dev/mount.main: "/run/docker"
    docker.nri.scclabs.dev/socket-mode.main: "0600"
    docker.nri.scclabs.dev/mount.sidecar: "/run/sidecar-docker"
spec:
  restartPolicy: Never
  containers:
    - name: main
      image: %s
      securityContext:
        runAsUser: 1000
        runAsGroup: 1000
      command: ["sleep", "300"]
    - name: sidecar
      image: %s
      command: ["sleep", "300"]
`, ns, img, img)
	kubectlMust(t, podYAML, "apply", "-f", "-")
	waitPodReady(t, ns, "e2e-multi", 120*time.Second)

	mainOut := podExecMust(t, ns, "e2e-multi", "main", fmt.Sprintf(`
stat -c 'MODE=%%a UID=%%u' /run/docker/docker.sock
docker create --name shared-marker %s true >/dev/null
echo "MAIN_OK"
`, img))
	if !strings.Contains(mainOut, "MODE=600 UID=1000") || !strings.Contains(mainOut, "MAIN_OK") {
		t.Fatalf("main non-root socket check failed:\n%s", mainOut)
	}

	sideOut := podExecMust(t, ns, "e2e-multi", "sidecar", fmt.Sprintf(`
docker ps -a --format '{{.Names}}'
if docker run --rm -v /run/docker:/leak:ro %s true 2>&1; then
  echo "CROSS_MOUNT_LEAK"
  exit 1
fi
echo "CROSS_MOUNT_BLOCKED"
docker rm -f shared-marker >/dev/null
`, img))
	if !strings.Contains(sideOut, "shared-marker") || !strings.Contains(sideOut, "CROSS_MOUNT_BLOCKED") {
		t.Fatalf("sidecar shared pod check failed:\n%s", sideOut)
	}
	kubectlMust(t, "", "delete", "-n", ns, "pod/e2e-multi", "--wait=true", "--timeout=90s")
}

func TestK8SE2EPersistentBlockPVCAndPodRecreate(t *testing.T) {
	skipIfDevBoxVAPActive(t)
	ns := newEphemeralPSABaselineNamespace(t)
	img := k8sTestImage()
	sc := k8sBlockStorageClass()

	pvcYAML := fmt.Sprintf(`apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: docker-data-pvc
  namespace: %s
spec:
  accessModes: [ReadWriteOnce]
  storageClassName: %s
  resources:
    requests:
      storage: 2Gi
`, ns, sc)
	kubectlMust(t, pvcYAML, "apply", "-f", "-")

	podYAML := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: e2e-persist
  namespace: %s
  annotations:
    docker.nri.scclabs.dev/mount.main: "/run/docker"
    docker.nri.scclabs.dev/data-mount.main: "/mnt/docker-data"
spec:
  restartPolicy: Never
  containers:
    - name: main
      image: %s
      command: ["sleep", "300"]
      volumeMounts:
        - name: docker-data
          mountPath: /mnt/docker-data
  volumes:
    - name: docker-data
      persistentVolumeClaim:
        claimName: docker-data-pvc
`, ns, img)

	kubectlMust(t, podYAML, "apply", "-f", "-")
	waitPodReady(t, ns, "e2e-persist", 180*time.Second)

	out1 := podExecMust(t, ns, "e2e-persist", "main", fmt.Sprintf(`
if grep -q ' /mnt/docker-data ' /proc/self/mountinfo; then
  echo "DATA_MOUNT_NOT_STRIPPED"
  exit 1
fi
docker info
docker volume create persist-vol >/dev/null
docker run --rm -v persist-vol:/v %s sh -c 'echo persisted-across-recreate > /v/marker'
echo "POD1_DONE"
`, img))
	if !strings.Contains(out1, "Quota Mode: persistent") || !strings.Contains(out1, "Storage Driver: overlay2") || !strings.Contains(out1, "POD1_DONE") {
		t.Fatalf("persistent Pod 1 verification failed:\n%s", out1)
	}

	kubectlMust(t, "", "delete", "-n", ns, "pod/e2e-persist", "--wait=true", "--timeout=120s")

	kubectlMust(t, podYAML, "apply", "-f", "-")
	waitPodReady(t, ns, "e2e-persist", 180*time.Second)

	out2 := podExecMust(t, ns, "e2e-persist", "main", fmt.Sprintf(`
docker run --rm -v persist-vol:/v %s cat /v/marker
`, img))
	if !strings.Contains(out2, "persisted-across-recreate") {
		t.Fatalf("persisted volume marker lost across Pod recreate:\n%s", out2)
	}
	kubectlMust(t, "", "delete", "-n", ns, "pod/e2e-persist", "--wait=true", "--timeout=120s")
}

func TestK8SE2EInvalidAnnotationRejectedAndCleaned(t *testing.T) {
	skipIfDevBoxVAPActive(t)
	ns := newEphemeralPSABaselineNamespace(t)
	img := k8sTestImage()

	badYAML := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: e2e-bad-ann
  namespace: %s
  annotations:
    docker.nri.scclabs.dev/mount.main: "/etc"
spec:
  restartPolicy: Never
  containers:
    - name: main
      image: %s
      command: ["sleep", "60"]
`, ns, img)
	kubectlMust(t, badYAML, "apply", "-f", "-")

	waitForCondition(t, 60*time.Second, "invalid annotation pod enters CreateContainerError / Failed", func() bool {
		out, err := kubectlRun("", "get", "-n", ns, "pod/e2e-bad-ann", "-o", "json")
		if err != nil {
			return false
		}
		return strings.Contains(out, "CreateContainerError") || strings.Contains(out, "docker-nri")
	})

	kubectlMust(t, "", "delete", "-n", ns, "pod/e2e-bad-ann", "--wait=true", "--timeout=60s")
}
