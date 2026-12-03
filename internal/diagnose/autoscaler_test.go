package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func pendingForCPU() *snapshot.Snapshot {
	s := snap()
	p := pod("web", "")
	p.Spec.NodeName = ""
	p.Spec.Containers[0].Resources.Requests = map[string]string{"cpu": "4"}
	p.Status.Phase = "Pending"
	p.Status.Conditions = []kube.Condition{{Type: "PodScheduled", Status: "False", Reason: "Unschedulable",
		Message: "0/1 nodes are available: 1 Insufficient cpu. preemption: 0/1 nodes are available: 1 No preemption victims found for incoming pod."}}
	p.Status.ContainerStatuses = nil
	s.Pods = []kube.Pod{p}
	return s
}

func TestAutoscalerAtItsLimit(t *testing.T) {
	s := pendingForCPU()
	s.Events = []kube.Event{
		event("Pod", "web", "NotTriggerScaleUp", "pod didn't trigger scale-up: 1 node(s) didn't match Pod's node affinity/selector", 30*60e9),
		event("Pod", "web", "NotTriggerScaleUp", "pod didn't trigger scale-up: 2 max node group size reached, 1 node(s) didn't match Pod's node affinity/selector", 60e9),
	}
	f := only(t, Diagnose(s))
	expect(t, f, "KD390", "Pod shop/web", "the pod requests 4 cpu and no node has that much free (other pods hold the rest), "+
		"and the cluster autoscaler will not add a node: 2 node groups are at their maximum size")
	if !strings.HasPrefix(f.Fix, "Raise the maximum size of the node group that fits the pod") {
		t.Errorf("fix %q", f.Fix)
	}
	if last := f.Evidence[len(f.Evidence)-1]; last.What != "event NotTriggerScaleUp (3 times)" || !strings.Contains(last.Detail, "max node group size") {
		t.Errorf("the newest autoscaler event is not the evidence: %+v", last)
	}

	s.Events = []kube.Event{event("Pod", "web", "NotTriggerScaleUp", "pod didn't trigger scale-up: 1 in backoff after failed scale-up", 60e9)}
	expect(t, only(t, Diagnose(s)), "KD390", "Pod shop/web", "1 node group is in backoff after a scale-up that failed (cloud quota")
}

func TestAutoscalerFindsNoGroupThatFits(t *testing.T) {
	s := pendingForCPU()
	expect(t, only(t, Diagnose(s)), "KD140", "Pod shop/web")
	// No group's nodes would fit: the pod's request stays the cause, and the autoscaler's words are added.
	s.Events = []kube.Event{event("Pod", "web", "NotTriggerScaleUp", "pod didn't trigger scale-up (it wouldn't fit if a new node is added)", 60e9)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD140", "Pod shop/web", "the pod requests 4 cpu",
		"; the cluster autoscaler adds no node for it either, because no node group's nodes would fit it: it wouldn't fit if a new node is added")
}

func TestKarpenterAtItsNodePoolLimit(t *testing.T) {
	s := pendingForCPU()
	s.Events = []kube.Event{event("Pod", "web", "FailedScheduling", `Failed to schedule pod, all available instance types exceed limits for nodepool: "default"`, 60e9)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD390", "Pod shop/web", "the pod requests 4 cpu", "and Karpenter will not launch a node: every instance type that fits would take NodePool default past its limits")
	if !strings.HasPrefix(f.Fix, "Raise NodePool default's spec.limits") {
		t.Errorf("fix %q", f.Fix)
	}

	// Redacted, the NodePool gets a pseudonym and the finding stands.
	s.Events[0].Message = `Failed to schedule pod, all available instance types exceed limits for nodepool: "payments-gpu"`
	red, err := snapshot.Redact(s)
	if err != nil {
		t.Fatal(err)
	}
	if f := only(t, Diagnose(red)); f.Rule != "KD390" || strings.Contains(f.Cause, "payments-gpu") || !strings.Contains(f.Cause, "NodePool nodepool-") {
		t.Errorf("redacted: %s %s", f.Rule, f.Cause)
	}

	s.Events[0].Message = `Failed to schedule pod, incompatible with nodepool "gpu", daemonset overhead={"cpu":"200m"}, did not tolerate nvidia.com/gpu=true:NoSchedule`
	expect(t, only(t, Diagnose(s)), "KD140", "Pod shop/web", "; Karpenter launches no node for it either: NodePool gpu cannot make a node that fits it")
}
