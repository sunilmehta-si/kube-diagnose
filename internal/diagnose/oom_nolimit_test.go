package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestOOMKilledWithoutALimitIsTheNodeRunningOut(t *testing.T) {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	crashed(&p, 137, "OOMKilled", 4)
	s.Pods = []kube.Pod{p}
	f := only(t, Diagnose(s))
	expect(t, f, "KD111", "Deployment shop/web", "container web has no memory limit and is killed (OOMKilled) because node node-1 ran out of memory",
		"web requests no memory, so its pod is among the first the kernel picks")
	if strings.Contains(f.Cause, "than its limit") {
		t.Errorf("a container with no limit is said to pass it: %s", f.Cause)
	}
	if !strings.HasPrefix(f.Fix, "Set container web's memory request to what it uses and a limit") {
		t.Errorf("fix %q", f.Fix)
	}

	s.Pods[0].Spec.Containers[0].Resources.Requests = map[string]string{"memory": "256Mi"}
	s.Nodes[0].Status.Conditions = append(s.Nodes[0].Status.Conditions,
		kube.Condition{Type: "MemoryPressure", Status: "True", Message: "kubelet has insufficient memory available"})
	f = Diagnose(s).Findings[0]
	expect(t, f, "KD111", "Deployment shop/web", "web requests 256Mi and used more than that",
		"; the node reports MemoryPressure: kubelet has insufficient memory available")
}
