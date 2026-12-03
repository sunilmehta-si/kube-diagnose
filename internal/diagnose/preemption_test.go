package diagnose

import (
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestPreemptedPodWaitsForRoom(t *testing.T) {
	s := pendingForCPU()
	s.Pods[0].Metadata.Name = "web-7d9c-x2k4p"
	s.Pods[0].Metadata.OwnerReferences = []kube.OwnerReference{{Kind: "ReplicaSet", Name: "web-7d9c"}}
	batch := pod("train", "")
	batch.Metadata.UID = "5f1c2b7e-0d3a-4c55-9e0f-1b2a3c4d5e6f"
	batch.Spec.PriorityClassName = "batch-high"
	s.Pods = append(s.Pods, batch)
	s.PriorityClasses = []kube.PriorityClass{{Metadata: kube.ObjectMeta{Name: "batch-high"}, Value: 100000}}
	ev := event("Pod", "web-7d9c-abcde", "Preempted", "Preempted by pod 5f1c2b7e-0d3a-4c55-9e0f-1b2a3c4d5e6f on node node-1", 120e9)
	ev.Type = "Normal"
	s.Events = []kube.Event{ev}
	f := only(t, Diagnose(s))
	expect(t, f, "KD391", "Pod shop/web-7d9c-x2k4p",
		"the scheduler removed pod web-7d9c-abcde from node node-1 to make room for pod shop/train (PriorityClass batch-high, 100000)",
		"the pod requests 4 cpu", "this pod's priority (no PriorityClass: 0, unless a global default class is set) is lower")
	if e := f.Evidence[len(f.Evidence)-1]; e.Object.Name != "web-7d9c-abcde" || e.Command != "kubectl get events -n shop --field-selector involvedObject.kind=Pod,involvedObject.name=web-7d9c-abcde" {
		t.Errorf("evidence %+v", e)
	}

	// The preemptor is gone or named the old way: the finding still stands, with what is known.
	s.Pods = s.Pods[:1]
	s.Events[0].Message = "Preempted by shop/train on node node-1"
	expect(t, only(t, Diagnose(s)), "KD391", "Pod shop/web-7d9c-x2k4p", "to make room for a pod of higher priority")

	// A Preempted event of another workload says nothing about this one.
	s.Events[0].InvolvedObject.Name = "api-5b8f-qq1zz"
	expect(t, only(t, Diagnose(s)), "KD140", "Pod shop/web-7d9c-x2k4p")
}
