package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestStatefulSetPodStuckOnANodeThatIsDown(t *testing.T) {
	s := snap()
	p := pod("db-0", "")
	p.Metadata.OwnerReferences = []kube.OwnerReference{{Kind: "StatefulSet", Name: "db", Controller: yes()}}
	due := t0.Add(-20 * time.Minute)
	p.Metadata.DeletionTimestamp = &due
	s.Pods = []kube.Pod{p}
	s.Nodes[0].Status.Conditions[0].Status = "Unknown"
	f := byRule(t, Diagnose(s), "KD194")
	expect(t, f, "KD194", "StatefulSet shop/db", "its node node-1 is not ready",
		"StatefulSet db starts no replacement for db-0 while it exists, so that replica stays down")
	if f.Severity != Critical {
		t.Errorf("severity %s", f.Severity)
	}
	if !strings.Contains(f.Fix, "kubectl taint nodes node-1 node.kubernetes.io/out-of-service=nodeshutdown:NoExecute") {
		t.Errorf("fix %q", f.Fix)
	}
}
