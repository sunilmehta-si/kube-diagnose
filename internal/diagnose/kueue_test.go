package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// kueueJob is a Job that has waited 20 minutes, suspended, for Kueue to admit it from LocalQueue team-a of namespace
// shop, which feeds ClusterQueue gpus; its Workload says what Kueue said.
func kueueJob(said string) *snapshot.Snapshot {
	s := snap()
	var j kube.Job
	j.Metadata = kube.ObjectMeta{Name: "train", Namespace: "shop", CreationTimestamp: t0.Add(-30 * time.Minute), Labels: map[string]string{"kueue.x-k8s.io/queue-name": "team-a"}}
	j.Spec.Suspend = yes()
	j.Status.Conditions = []kube.Condition{{Type: "Suspended", Status: "True", Reason: "JobSuspended", LastTransitionTime: t0.Add(-20 * time.Minute)}}
	s.Jobs = []kube.Job{j}
	s.KueueAPI = "served"
	var lq kube.LocalQueue
	lq.Metadata = kube.ObjectMeta{Name: "team-a", Namespace: "shop"}
	lq.Spec.ClusterQueue = "gpus"
	s.LocalQueues = []kube.LocalQueue{lq}
	var cq kube.ClusterQueue
	cq.Metadata.Name = "gpus"
	cq.Spec.NamespaceSelector = &kube.LabelSelector{}
	cq.Status.Conditions = []kube.Condition{{Type: "Active", Status: "True", Reason: "Ready", Message: "Can admit new workloads"}}
	s.ClusterQueues = []kube.ClusterQueue{cq}
	var w kube.QueuedWorkload
	w.Metadata = kube.ObjectMeta{Name: "job-train-0a1b2", Namespace: "shop", OwnerReferences: []kube.OwnerReference{{Kind: "Job", Name: "train", Controller: yes()}}}
	w.Spec.QueueName = "team-a"
	if said != "" {
		w.Status.Conditions = []kube.Condition{{Type: "QuotaReserved", Status: "False", Reason: "Inadmissible", Message: said}}
	}
	s.QueuedWorkloads = []kube.QueuedWorkload{w}
	return s
}

func TestLocalQueueFeedsAClusterQueueThatDoesNotExist(t *testing.T) {
	s := kueueJob("ClusterQueue gpus doesn't exist")
	s.ClusterQueues[0].Metadata.Name = "gpu"
	f := only(t, Diagnose(s))
	expect(t, f, "KD470", "Job shop/train", "Job train has waited 20m0s for Kueue to admit it from LocalQueue team-a, which feeds ClusterQueue gpus, and the cluster has no ClusterQueue gpus",
		"there is a ClusterQueue gpu, which is probably the one meant")
	if f.Severity != Critical || !strings.Contains(f.Fix, "spec.clusterQueue: gpu") || !strings.Contains(f.Fix, "cannot be changed in place") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	// The evidence: the suspended Job, what Kueue wrote on the Workload, the LocalQueue, and the ClusterQueues there are.
	if len(f.Evidence) != 4 || f.Evidence[1].Detail != "ClusterQueue gpus doesn't exist" || !strings.Contains(f.Evidence[1].Command, "kubectl get workloads.kueue.x-k8s.io job-train-0a1b2 -n shop") ||
		!strings.Contains(f.Evidence[2].Command, "kubectl get localqueues.kueue.x-k8s.io team-a -n shop") || f.Evidence[3].Command != "kubectl get clusterqueues.kueue.x-k8s.io" {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// No name near it: the ClusterQueues there are, are listed.
	s.ClusterQueues[0].Metadata.Name = "batch-cpu"
	f = only(t, Diagnose(s))
	expect(t, f, "KD470", "Job shop/train", "the cluster's ClusterQueues are batch-cpu")
	if !strings.Contains(f.Fix, "Create ClusterQueue gpus") {
		t.Errorf("fix %q", f.Fix)
	}
	// ClusterQueues that could not be read: Kueue's own word is enough.
	s.ClusterQueues = nil
	s.Gaps = []snapshot.Gap{{Resource: "clusterqueues.kueue.x-k8s.io", Error: "forbidden"}}
	expect(t, only(t, Diagnose(s)), "KD470", "Job shop/train", "the cluster has no ClusterQueue gpus")
	// Not read, and Kueue has said nothing yet: no claim that it is missing.
	s.QueuedWorkloads[0].Status.Conditions = nil
	expect(t, only(t, Diagnose(s)), "KD187", "Job shop/train", "waited 20m0s for Kueue to admit it from LocalQueue team-a")
	// The ClusterQueue exists: the Job only waits.
	expect(t, only(t, Diagnose(kueueJob(""))), "KD187", "Job shop/train", "waited 20m0s for Kueue to admit it")
}
