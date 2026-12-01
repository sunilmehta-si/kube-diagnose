package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func heapApp(limit string, log ...string) *snapshot.Snapshot {
	s := snap()
	deployment(s, "api", 1, 0)
	p := pod("api-rs-a", "api")
	if limit != "" {
		p.Spec.Containers[0].Resources.Limits = map[string]string{"memory": limit}
	}
	crashed(&p, 1, "Error", 5)
	s.Pods = []kube.Pod{p}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: log}}
	return s
}

func TestAppRunsOutOfItsOwnHeap(t *testing.T) {
	// A JVM with no heap setting takes a quarter of the limit.
	s := heapApp("2Gi", `Exception in thread "main" java.lang.OutOfMemoryError: Java heap space`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD319", "Deployment shop/api", "the JVM's heap is full (OutOfMemoryError), not because the container ran out of memory",
		"takes a quarter of the container's memory for its heap: 512Mi of the 2Gi limit")
	if !strings.Contains(f.Fix, "-XX:MaxRAMPercentage=75") || !strings.Contains(f.Fix, "only a quarter of the increase") {
		t.Errorf("fix %q", f.Fix)
	}
	// -Xmx in JAVA_TOOL_OPTIONS caps it.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "JAVA_TOOL_OPTIONS", Value: "-Xms256m -Xmx768m"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD319", "Deployment shop/api", "the heap is capped by -Xmx768m (768Mi), and the container's memory limit is 2Gi")
	// A percentage of the limit.
	s.Pods[0].Spec.Containers[0].Env = nil
	s.Pods[0].Spec.Containers[0].Args = []string{"-XX:MaxRAMPercentage=50.0", "-jar", "/app/api.jar"}
	s.Logs[0].Lines = []string{"java.lang.OutOfMemoryError: GC overhead limit exceeded"}
	expect(t, only(t, Diagnose(s)), "KD319", "Deployment shop/api", "the heap is 50% of the memory limit (-XX:MaxRAMPercentage), 1Gi of 2Gi")
	// No limit at all: a quarter of the node.
	s = heapApp("", "java.lang.OutOfMemoryError: Java heap space")
	expect(t, only(t, Diagnose(s)), "KD319", "Deployment shop/api", "no memory limit on the container, the heap is a quarter of the node's memory")
	// Node.
	s = heapApp("4Gi", "FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory")
	s.Pods[0].Status.ContainerStatuses[0].LastTerminationState.Terminated.ExitCode = 134
	f = only(t, Diagnose(s))
	expect(t, f, "KD319", "Deployment shop/api", "Node's heap is full", "does not follow the container's limit, and the container's memory limit is 4Gi")
	if !strings.Contains(f.Fix, "(3072 for the 4Gi limit)") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "NODE_OPTIONS", Value: "--max-old-space-size=1024"}}
	expect(t, only(t, Diagnose(s)), "KD319", "Deployment shop/api", "the heap is capped by --max-old-space-size=1024 (1Gi)")
	// A kernel kill is the memory limit's own rule.
	s = heapApp("256Mi", "java.lang.OutOfMemoryError: Java heap space")
	s.Pods[0].Status.ContainerStatuses[0].LastTerminationState.Terminated.Reason = "OOMKilled"
	s.Pods[0].Status.ContainerStatuses[0].LastTerminationState.Terminated.ExitCode = 137
	if f = only(t, Diagnose(s)); f.Rule != "KD111" {
		t.Errorf("OOMKilled: %s %s", f.Rule, f.Cause)
	}
}
