package diagnose

import (
	"encoding/json"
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

func TestClusterQueueNamesAResourceFlavorThatDoesNotExist(t *testing.T) {
	s := kueueJob("ClusterQueue gpus is inactive")
	cq := &s.ClusterQueues[0]
	cq.Spec.ResourceGroups = []kube.ResourceGroup{{CoveredResources: []string{"cpu", "nvidia.com/gpu"}, Flavors: []kube.FlavorQuotas{{Name: "a100"}, {Name: "spot"}}}}
	cq.Status.Conditions = []kube.Condition{{Type: "Active", Status: "False", Reason: "FlavorNotFound", Message: "Can't admit new workloads: references missing ResourceFlavor(s): a100."}}
	var spot, a10 kube.ResourceFlavor
	spot.Metadata.Name, a10.Metadata.Name = "spot", "a10"
	s.ResourceFlavors = []kube.ResourceFlavor{spot, a10}
	f := only(t, Diagnose(s))
	expect(t, f, "KD471", "Job shop/train", "its ClusterQueue gpus is inactive: it counts quota in ResourceFlavor a100, which the cluster does not have",
		"a ClusterQueue with a flavor missing admits nothing", "there is a ResourceFlavor a10, which is probably the one meant")
	if !strings.Contains(f.Fix, "Name flavor a10 in ClusterQueue gpus's spec.resourceGroups in place of a100") {
		t.Errorf("fix %q", f.Fix)
	}
	if len(f.Evidence) != 5 || f.Evidence[3].Detail != cq.Status.Conditions[0].Message || !strings.Contains(f.Evidence[3].Command, "kubectl get clusterqueues.kueue.x-k8s.io gpus -o jsonpath") ||
		f.Evidence[4].What != "the cluster's ResourceFlavors: a10, spot" {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// Two missing, and none near: both are named, and the flavors there are.
	cq.Spec.ResourceGroups[0].Flavors = []kube.FlavorQuotas{{Name: "h100"}, {Name: "on-demand"}, {Name: "spot"}}
	s.ResourceFlavors = s.ResourceFlavors[:1]
	f = only(t, Diagnose(s))
	expect(t, f, "KD471", "Job shop/train", "ResourceFlavors h100, on-demand, which the cluster does not have", "the cluster's ResourceFlavors are spot")
	if !strings.Contains(f.Fix, "Create ResourceFlavors h100, on-demand") {
		t.Errorf("fix %q", f.Fix)
	}
	// Flavors that could not be read: Kueue's condition names them.
	s.ResourceFlavors = nil
	s.Gaps = []snapshot.Gap{{Resource: "resourceflavors.kueue.x-k8s.io", Error: "forbidden"}}
	expect(t, only(t, Diagnose(s)), "KD471", "Job shop/train", "it counts quota in ResourceFlavor a100, which the cluster does not have")
	// Every flavor exists and the queue is active: the Job only waits.
	s = kueueJob("")
	s.ClusterQueues[0].Spec.ResourceGroups = []kube.ResourceGroup{{Flavors: []kube.FlavorQuotas{{Name: "spot"}}}}
	s.ResourceFlavors = []kube.ResourceFlavor{spot}
	expect(t, only(t, Diagnose(s)), "KD187", "Job shop/train", "waited 20m0s for Kueue to admit it")
}

func TestKueueQueueIsStopped(t *testing.T) {
	s := kueueJob("LocalQueue team-a is stopped")
	s.LocalQueues[0].Spec.StopPolicy = "Hold"
	f := only(t, Diagnose(s))
	expect(t, f, "KD472", "Job shop/train", "the queue is stopped: its spec.stopPolicy is Hold, so Kueue admits nothing from it until the policy is None")
	if f.Severity != Warning || !strings.Contains(f.Fix, `kubectl patch localqueues.kueue.x-k8s.io team-a -n shop --type=merge -p '{"spec":{"stopPolicy":"None"}}'`) {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	if e := f.Evidence[len(f.Evidence)-1]; e.What != "LocalQueue team-a has spec.stopPolicy: Hold" || !strings.Contains(e.Command, "kubectl get localqueues.kueue.x-k8s.io team-a -n shop") {
		t.Errorf("evidence %+v", e)
	}
	// The ClusterQueue is the one stopped, and drained: what ran is suspended again, and others wait too.
	s = kueueJob("ClusterQueue gpus is stopped")
	s.ClusterQueues[0].Spec.StopPolicy = "HoldAndDrain"
	s.ClusterQueues[0].Status.PendingWorkloads = 7
	f = only(t, Diagnose(s))
	expect(t, f, "KD472", "Job shop/train", "its ClusterQueue gpus is stopped: its spec.stopPolicy is HoldAndDrain", "HoldAndDrain also evicts what the queue had admitted", "7 workloads wait in the ClusterQueue")
	if !strings.Contains(f.Fix, "kubectl patch clusterqueues.kueue.x-k8s.io gpus --type=merge") {
		t.Errorf("fix %q", f.Fix)
	}
	// stopPolicy None is no stop.
	s.ClusterQueues[0].Spec.StopPolicy = "None"
	expect(t, only(t, Diagnose(s)), "KD187", "Job shop/train", "waited 20m0s for Kueue to admit it")
}

func TestClusterQueueIsInactive(t *testing.T) {
	s := kueueJob("ClusterQueue gpus is inactive")
	cq := &s.ClusterQueues[0]
	cq.Status.PendingWorkloads = 4
	cq.Status.Conditions = []kube.Condition{{Type: "Active", Status: "False", Reason: "AdmissionCheckNotFound", Message: "Can't admit new workloads: references missing AdmissionCheck(s): capacity."}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD473", "Job shop/train", "its ClusterQueue gpus is inactive (AdmissionCheckNotFound): it names an AdmissionCheck the cluster does not have (references missing AdmissionCheck(s): capacity)",
		"4 workloads wait in it")
	if f.Severity != Critical || !strings.Contains(f.Fix, "kubectl get admissionchecks.kueue.x-k8s.io") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	if e := f.Evidence[len(f.Evidence)-1]; e.What != "ClusterQueue gpus is not active: AdmissionCheckNotFound" || e.Detail != cq.Status.Conditions[0].Message {
		t.Errorf("evidence %+v", e)
	}
	for reason, c := range map[string]struct{ message, want string }{
		"AdmissionCheckInactive": {"Can't admit new workloads: references inactive AdmissionCheck(s): capacity.", "an AdmissionCheck it names is not active (references inactive AdmissionCheck(s): capacity): the check's controller is not running"},
		"TopologyNotFound":       {`Can't admit new workloads: there is no Topology "racks" for TAS flavor "a100".`, `a Topology the cluster does not have (there is no Topology "racks" for TAS flavor "a100")`},
		"CohortCycleDetected":    {`Can't admit new workloads: Cohort "research" has a cycle in hierarchy.`, "its cohort's parents form a cycle"},
		"Terminating":            {"Can't admit new workloads; clusterQueue is terminating", "it is being deleted"},
		"Unknown":                {"Can't admit new workloads.", "is inactive (Unknown): Kueue says Can't admit new workloads"},
	} {
		cq.Status.Conditions[0].Reason, cq.Status.Conditions[0].Message = reason, c.message
		expect(t, only(t, Diagnose(s)), "KD473", "Job shop/train", c.want)
	}
	// A missing flavor and a stopped queue keep their own rules.
	cq.Status.Conditions[0].Reason, cq.Status.Conditions[0].Message = "FlavorNotFound", "Can't admit new workloads: references missing ResourceFlavor(s): a100."
	expect(t, only(t, Diagnose(s)), "KD471", "Job shop/train")
	cq.Spec.StopPolicy = "Hold"
	cq.Status.Conditions[0].Reason, cq.Status.Conditions[0].Message = "Stopped", "Can't admit new workloads: is stopped."
	expect(t, only(t, Diagnose(s)), "KD472", "Job shop/train")
}

func TestClusterQueueDoesNotAdmitFromTheNamespace(t *testing.T) {
	s := kueueJob("Workload namespace doesn't match ClusterQueue selector")
	s.ClusterQueues[0].Spec.NamespaceSelector = &kube.LabelSelector{MatchLabels: map[string]string{"kueue": "enabled", "team": "ml"}}
	var ns kube.Namespace
	ns.Metadata = kube.ObjectMeta{Name: "shop", Labels: map[string]string{"kubernetes.io/metadata.name": "shop", "team": "ml"}}
	s.NamespaceObjects = []kube.Namespace{ns}
	f := only(t, Diagnose(s))
	expect(t, f, "KD474", "Job shop/train", "its ClusterQueue gpus admits only from namespaces that match its namespaceSelector (kueue=enabled,team=ml), which namespace shop does not",
		"its labels are kubernetes.io/metadata.name=shop,team=ml")
	if f.Severity != Critical || !strings.Contains(f.Fix, "kubectl label namespace shop kueue=enabled.") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	if n := len(f.Evidence); n != 5 || !strings.Contains(f.Evidence[n-2].Command, "{.spec.namespaceSelector}") || !strings.Contains(f.Evidence[n-1].Command, "kubectl get namespace shop") {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// The namespace carries the labels: no finding of this rule.
	s.NamespaceObjects[0].Metadata.Labels["kueue"] = "enabled"
	expect(t, only(t, Diagnose(s)), "KD187", "Job shop/train")
	// Namespaces that could not be read: Kueue's word is taken, and no labels are claimed.
	s.NamespaceObjects = nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD474", "Job shop/train", "which namespace shop does not")
	if strings.Contains(f.Cause, "its labels are") {
		t.Errorf("cause %q", f.Cause)
	}
	// No selector at all selects nothing.
	s.ClusterQueues[0].Spec.NamespaceSelector = nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD474", "Job shop/train", "has no spec.namespaceSelector, which selects no namespace at all")
	if !strings.Contains(f.Fix, "{} admits from every namespace") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestJobRequestsAResourceItsClusterQueueHasNoQuotaFor(t *testing.T) {
	s := kueueJob("couldn't assign flavors to pod set main: resource memory unavailable in ClusterQueue")
	s.ClusterQueues[0].Spec.ResourceGroups = []kube.ResourceGroup{{CoveredResources: []string{"cpu", "nvidia.com/gpu"}, Flavors: []kube.FlavorQuotas{{Name: "a100"}}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD475", "Job shop/train", "its pods request memory, which ClusterQueue gpus has no quota for", "admits a workload only when each is covered", "the queue covers cpu, nvidia.com/gpu")
	if f.Severity != Critical || !strings.Contains(f.Fix, "Add memory to a resource group of ClusterQueue gpus") || !strings.Contains(f.Fix, "excludeResourcePrefixes") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	if e := f.Evidence[len(f.Evidence)-1]; e.What != "the resources ClusterQueue gpus covers: cpu, nvidia.com/gpu" || !strings.Contains(e.Command, "coveredResources") {
		t.Errorf("evidence %+v", e)
	}
	// The queue covers it by now: Kueue's message is stale, and the Job only waits.
	s.ClusterQueues[0].Spec.ResourceGroups[0].CoveredResources = []string{"cpu", "memory", "nvidia.com/gpu"}
	expect(t, only(t, Diagnose(s)), "KD187", "Job shop/train")
}

func TestJobAsksForMoreThanItsClusterQueueCanEverGive(t *testing.T) {
	s := kueueJob("couldn't assign flavors to pod set main: insufficient quota for nvidia.com/gpu in flavor a100, previously considered podsets requests (0) + current podset request (16) > maximum capacity (8)")
	cq := &s.ClusterQueues[0]
	cq.Spec.ResourceGroups = []kube.ResourceGroup{{CoveredResources: []string{"nvidia.com/gpu"}, Flavors: []kube.FlavorQuotas{{Name: "a100"}}}}
	if err := json.Unmarshal([]byte(`[{"name":"nvidia.com/gpu","nominalQuota":"8"}]`), &cq.Spec.ResourceGroups[0].Flavors[0].Resources); err != nil {
		t.Fatal(err)
	}
	f := only(t, Diagnose(s))
	expect(t, f, "KD476", "Job shop/train", "it asks for more than ClusterQueue gpus can ever give: 16 of nvidia.com/gpu in flavor a100, where the queue can give at most 8 (nominalQuota 8)",
		"the Job would not fit in an empty queue")
	if f.Severity != Critical || !strings.Contains(f.Fix, "requests times its parallelism") || !strings.Contains(f.Fix, "a queue in a cohort can also borrow") || !strings.Contains(f.Fix, "job-min-parallelism") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	// In a cohort, with another pod set counted first.
	cq.Spec.CohortName = "research"
	s.QueuedWorkloads[0].Status.Conditions[0].Message = "couldn't assign flavors to pod set workers: insufficient quota for cpu in flavor default, previously considered podsets requests (2) + current podset request (40) > maximum capacity (32)"
	f = only(t, Diagnose(s))
	expect(t, f, "KD476", "Job shop/train", "40 of cpu in flavor default on top of 2 for its other pod sets, where the queue can give at most 32")
	if !strings.Contains(f.Fix, "or its borrowingLimit") {
		t.Errorf("fix %q", f.Fix)
	}
	// Another flavor has room once others finish: that is a wait, not this rule.
	s.QueuedWorkloads[0].Status.Conditions[0].Message += ", insufficient unused quota for cpu in flavor spot, 8 more needed"
	if f = only(t, Diagnose(s)); f.Rule == "KD476" {
		t.Errorf("a flavor that fits later is a wait: %s", f.Cause)
	}
}

func TestClusterQueuesQuotaIsInUse(t *testing.T) {
	s := kueueJob("couldn't assign flavors to pod set main: insufficient unused quota for nvidia.com/gpu in flavor a100, 2 more needed")
	s.ClusterQueues[0].Status.AdmittedWorkloads, s.ClusterQueues[0].Status.PendingWorkloads = 3, 2
	// Two workloads the queue admitted, one of them finished, and one admitted by another queue.
	for _, x := range []struct {
		name, owner, cq string
		finished        bool
	}{{"job-finetune-1", "finetune", "gpus", false}, {"job-eval-2", "eval", "gpus", true}, {"job-etl-3", "etl", "cpus", false}} {
		var w kube.QueuedWorkload
		w.Metadata = kube.ObjectMeta{Name: x.name, Namespace: "shop", OwnerReferences: []kube.OwnerReference{{Kind: "Job", Name: x.owner, Controller: yes()}}}
		if err := json.Unmarshal([]byte(`{"clusterQueue":"`+x.cq+`"}`), &w.Status.Admission); err != nil {
			t.Fatal(err)
		}
		w.Status.Conditions = []kube.Condition{{Type: "Admitted", Status: "True"}}
		if x.finished {
			w.Status.Conditions = append(w.Status.Conditions, kube.Condition{Type: "Finished", Status: "True"})
		}
		s.QueuedWorkloads = append(s.QueuedWorkloads, w)
	}
	f := only(t, Diagnose(s))
	expect(t, f, "KD477", "Job shop/train", "ClusterQueue gpus has no unused quota for it: it needs 2 more nvidia.com/gpu in flavor a100, which workloads admitted earlier hold",
		"the queue has 3 workloads admitted", "of the namespaces read, it has admitted Job finetune (shop)", "2 workloads wait in it")
	if strings.Contains(f.Cause, "eval") || strings.Contains(f.Cause, "etl") {
		t.Errorf("a finished workload and another queue's hold none of this quota: %s", f.Cause)
	}
	if f.Severity != Warning || !strings.Contains(f.Fix, "kueue.x-k8s.io/priority-class") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	// Two flavors tried, both full.
	s.QueuedWorkloads[0].Status.Conditions[0].Message = "couldn't assign flavors to pod set main: insufficient unused quota for cpu in flavor on-demand, 4 more needed, insufficient unused quota for cpu in flavor spot, 1 more needed"
	expect(t, only(t, Diagnose(s)), "KD477", "Job shop/train", "it needs 4 more cpu in flavor on-demand, or 1 more cpu in flavor spot")
}

func TestNoFlavorOfTheClusterQueueFitsTheJobsPods(t *testing.T) {
	s := kueueJob("couldn't assign flavors to pod set main: untolerated taint {nvidia.com/gpu present NoSchedule <nil>} in flavor a100")
	var a100, spot kube.ResourceFlavor
	a100.Metadata.Name, spot.Metadata.Name = "a100", "spot"
	a100.Spec.NodeTaints = []kube.Taint{{Key: "nvidia.com/gpu", Value: "present", Effect: "NoSchedule"}}
	spot.Spec.NodeLabels = map[string]string{"cloud.google.com/gke-spot": "true", "pool": "spot"}
	s.ResourceFlavors = []kube.ResourceFlavor{a100, spot}
	f := only(t, Diagnose(s))
	expect(t, f, "KD478", "Job shop/train", "no flavor of ClusterQueue gpus takes its pods, whatever quota is free: flavor a100 has taint nvidia.com/gpu=present:NoSchedule, which the pods do not tolerate")
	if f.Severity != Critical || !strings.Contains(f.Fix, "{key: nvidia.com/gpu, operator: Exists, effect: NoSchedule}") || !strings.Contains(f.Fix, "spec.tolerations") || !strings.Contains(f.Fix, "delete the Job and create it again") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	if e := f.Evidence[len(f.Evidence)-1]; !strings.Contains(e.Command, "kubectl get resourceflavors.kueue.x-k8s.io a100 -o jsonpath") {
		t.Errorf("evidence %+v", e)
	}
	// A second flavor, ruled out by the pods' node selector.
	s.Jobs[0].Spec.Template.Spec.NodeSelector = map[string]string{"pool": "on-demand", "disk": "ssd"}
	s.QueuedWorkloads[0].Status.Conditions[0].Message += ", flavor spot doesn't match node affinity"
	f = only(t, Diagnose(s))
	expect(t, f, "KD478", "Job shop/train", "which the pods do not tolerate; flavor spot is for other nodes than the pods select: their nodeSelector has pool=on-demand where the flavor's nodes have pool=spot")
	if !strings.Contains(f.Fix, "Kueue adds the flavor's own nodeLabels to the pods it admits") {
		t.Errorf("fix %q", f.Fix)
	}
	// One flavor fits the pods and only lacks quota: the Job waits for it (KD477).
	s.QueuedWorkloads[0].Status.Conditions[0].Message = "couldn't assign flavors to pod set main: untolerated taint {nvidia.com/gpu present NoSchedule <nil>} in flavor a100, insufficient unused quota for cpu in flavor spot, 2 more needed"
	expect(t, only(t, Diagnose(s)), "KD477", "Job shop/train")
}

func TestKueueHasDeactivatedTheJobsWorkload(t *testing.T) {
	s := kueueJob("")
	w := &s.QueuedWorkloads[0]
	inactive := false
	w.Spec.Active = &inactive
	w.Status.Conditions = []kube.Condition{{Type: "Evicted", Status: "True", Reason: "DeactivatedDueToRequeuingLimitExceeded", Message: "The workload is deactivated due to exceeding the maximum number of re-queuing retries"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD479", "Job shop/train", "Job train is suspended and will stay so: Kueue's Workload for it, job-train-0a1b2, is deactivated (spec.active: false)",
		"its pods were not all ready within Kueue's waitForPodsReady timeout", "Kueue says: The workload is deactivated due to exceeding the maximum number of re-queuing retries")
	if f.Severity != Critical || !strings.Contains(f.Fix, "First find why the pods did not become ready in time") ||
		!strings.Contains(f.Fix, `kubectl patch workloads.kueue.x-k8s.io job-train-0a1b2 -n shop --type=merge -p '{"spec":{"active":true}}'`) {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	for reason, want := range map[string]string{
		"DeactivatedDueToMaximumExecutionTimeExceeded": "it ran past its maximum execution time",
		"DeactivatedDueToAdmissionCheck":               "an admission check rejected it",
		"Deactivated":                                  "someone set spec.active: false on it",
	} {
		w.Status.Conditions[0].Reason = reason
		expect(t, only(t, Diagnose(s)), "KD479", "Job shop/train", want)
	}
	// Deactivated by hand before Kueue wrote anything: nothing is quoted.
	w.Status.Conditions = nil
	if f = only(t, Diagnose(s)); f.Rule != "KD479" || strings.Contains(f.Cause, "Kueue says") {
		t.Errorf("%s %q", f.Rule, f.Cause)
	}
	// An active Workload is not this rule's.
	w.Spec.Active = yes()
	expect(t, only(t, Diagnose(s)), "KD187", "Job shop/train")
}

func TestKueueEvictsTheJobBeforeItsPodsAreReady(t *testing.T) {
	s := kueueJob("")
	w := &s.QueuedWorkloads[0]
	w.Status.Conditions = []kube.Condition{
		{Type: "QuotaReserved", Status: "False", Reason: "Pending", Message: "Exceeded the PodsReady timeout shop/job-train-0a1b2"},
		{Type: "Evicted", Status: "True", Reason: "PodsReadyTimeout", Message: "Exceeded the PodsReady timeout shop/job-train-0a1b2"},
		{Type: "Requeued", Status: "False", Reason: "PodsReadyTimeout"}}
	if err := json.Unmarshal([]byte(`{"count":3}`), &w.Status.RequeueState); err != nil {
		t.Fatal(err)
	}
	f := only(t, Diagnose(s))
	expect(t, f, "KD480", "Job shop/train", "Job train is suspended again because Kueue evicted it", "its pods were not all ready within Kueue's waitForPodsReady timeout",
		"this has happened 3 times", "Kueue says: Exceeded the PodsReady timeout shop/job-train-0a1b2")
	if f.Severity != Warning || !strings.Contains(f.Fix, "waitForPodsReady.timeout") || !strings.Contains(f.Evidence[len(f.Evidence)-1].Command, "kubectl get events -n shop") {
		t.Errorf("%s fix %q evidence %+v", f.Severity, f.Fix, f.Evidence)
	}
	// Admitted again since: the old eviction explains nothing.
	w.Status.Conditions = append(w.Status.Conditions, kube.Condition{Type: "Admitted", Status: "True"})
	if f = only(t, Diagnose(s)); f.Rule == "KD480" {
		t.Errorf("an eviction before the last admission: %s", f.Cause)
	}
}

func TestKueuePreemptedTheJob(t *testing.T) {
	said := "Preempted to accommodate a workload (UID: 7f3c, JobUID: 91aa) due to prioritization in the ClusterQueue; preemptor path: /gpus; preemptee path: /gpus"
	s := kueueJob("couldn't assign flavors to pod set main: insufficient unused quota for cpu in flavor default, 1 more needed")
	w := &s.QueuedWorkloads[0]
	w.Status.Conditions = append(w.Status.Conditions,
		kube.Condition{Type: "Evicted", Status: "True", Reason: "Preempted", Message: said},
		kube.Condition{Type: "Preempted", Status: "True", Reason: "InClusterQueue", Message: said})
	var by kube.QueuedWorkload
	by.Metadata = kube.ObjectMeta{Name: "job-serve-9c1d0", Namespace: "prod", UID: "7f3c", OwnerReferences: []kube.OwnerReference{{Kind: "Job", Name: "serve", Controller: yes()}}}
	s.QueuedWorkloads = append(s.QueuedWorkloads, by)
	f := only(t, Diagnose(s))
	expect(t, f, "KD481", "Job shop/train", "Job train had been admitted and Kueue preempted it: a workload of higher priority in the same ClusterQueue needed the quota",
		"it waits in LocalQueue team-a to be admitted again", "the quota went to Job serve in namespace prod", "Kueue now says: couldn't assign flavors to pod set main: insufficient unused quota")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kueue.x-k8s.io/priority-class") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	// Reclaimed by the queue that lent the quota; the preemptor is in a namespace that was not read.
	s.QueuedWorkloads = s.QueuedWorkloads[:1]
	s.QueuedWorkloads[0].Status.Conditions[2].Reason = "InCohortReclamation"
	f = only(t, Diagnose(s))
	expect(t, f, "KD481", "Job shop/train", "ran on quota borrowed from the cohort, and the ClusterQueue that owns the quota took it back")
	if strings.Contains(f.Cause, "the quota went to") {
		t.Errorf("names a preemptor it did not read: %s", f.Cause)
	}
}

func TestAnAdmissionCheckHoldsTheJob(t *testing.T) {
	s := kueueJob("")
	w := &s.QueuedWorkloads[0]
	w.Status.Conditions = []kube.Condition{{Type: "QuotaReserved", Status: "True", Reason: "QuotaReserved"}, {Type: "Admitted", Status: "False", Reason: "UnsatisfiedChecks"}}
	if err := json.Unmarshal([]byte(`[{"name":"scale-up","state":"Pending","message":"Waiting for resources. Additional information: Provisioning Request wasn't provisioned."},{"name":"budget","state":"Ready"}]`), &w.Status.AdmissionChecks); err != nil {
		t.Fatal(err)
	}
	f := only(t, Diagnose(s))
	expect(t, f, "KD482", "Job shop/train", "Job train has its quota: Kueue reserved it in ClusterQueue gpus", "every admission check of the ClusterQueue is Ready, and one is not: scale-up is Pending (Waiting for resources. Additional information: Provisioning Request wasn't provisioned)")
	// With the AdmissionCheck read, the controller that must answer is named.
	var ac kube.AdmissionCheck
	ac.Metadata.Name, ac.Spec.ControllerName = "scale-up", "kueue.x-k8s.io/provisioning-request"
	s.AdmissionChecks = []kube.AdmissionCheck{ac}
	expect(t, only(t, Diagnose(s)), "KD482", "Job shop/train", "scale-up, which controller kueue.x-k8s.io/provisioning-request answers, is Pending")
	if strings.Contains(f.Cause, "budget") || !strings.Contains(f.Fix, "kubectl get provisioningrequests -n shop") {
		t.Errorf("cause %q fix %q", f.Cause, f.Fix)
	}
	// The check asked for a retry: the quota is gone again.
	w.Status.Conditions = []kube.Condition{{Type: "QuotaReserved", Status: "False", Reason: "Pending"},
		{Type: "Evicted", Status: "True", Reason: "AdmissionCheck", Message: "Evicted due to At least one admission check is false"}}
	w.Status.AdmissionChecks[0].State = "Retry"
	f = only(t, Diagnose(s))
	expect(t, f, "KD482", "Job shop/train", "had its quota reserved and lost it again", "Kueue says: Evicted due to At least one admission check is false", "scale-up, which controller kueue.x-k8s.io/provisioning-request answers, is Retry")
	// Every check Ready and the Workload admitted: nothing to say here.
	w.Status.Conditions = []kube.Condition{{Type: "QuotaReserved", Status: "True"}, {Type: "Admitted", Status: "True"}}
	w.Status.AdmissionChecks[0].State = "Ready"
	if f = only(t, Diagnose(s)); f.Rule == "KD482" {
		t.Errorf("an admitted Workload: %s", f.Cause)
	}
}

func TestASuspendedJobQuotesWhatKueueSaidWhenNoRuleKnowsTheReason(t *testing.T) {
	s := kueueJob("Workload no longer fits after processing another workload")
	f := only(t, Diagnose(s))
	expect(t, f, "KD187", "Job shop/train", "has waited 20m0s for Kueue to admit it from LocalQueue team-a", "Kueue says, on Workload job-train-0a1b2: Workload no longer fits after processing another workload")
	last := f.Evidence[len(f.Evidence)-1]
	if last.Object.Name != "job-train-0a1b2" || !strings.Contains(last.Command, "job-train-0a1b2") || last.Detail == "" {
		t.Errorf("evidence should be the Workload itself: %+v", last)
	}
	// Nothing written yet: the general finding stands as it was.
	f = only(t, Diagnose(kueueJob("")))
	if f.Rule != "KD187" || strings.Contains(f.Cause, "Kueue says") {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
}

func TestKueueHasMadeNoWorkloadForTheJob(t *testing.T) {
	s := kueueJob("")
	s.QueuedWorkloads = nil
	s.Namespaces = []string{"shop"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD483", "Job shop/train", "Job train has been suspended for 20m0s with the label that queues it in LocalQueue team-a, and Kueue has made no Workload for it")
	if f.Severity != Critical || strings.Contains(f.Cause, "controller is") || !strings.Contains(f.Fix, "integrations.frameworks") {
		t.Errorf("only namespace shop was read: %s; %s", f.Cause, f.Fix)
	}

	// Every namespace read, and Kueue's controller pod is not ready.
	s.Namespaces = nil
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "kueue-controller-manager-7d9f-x2x", Namespace: "kueue-system", Labels: map[string]string{"control-plane": "controller-manager"}, CreationTimestamp: t0.Add(-time.Hour)}
	p.Status.Phase = "Pending"
	s.Pods = []kube.Pod{p}
	var found bool
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD483" {
			found = true
			expect(t, f, "KD483", "Job shop/train", "Kueue's controller is not running: kueue-controller-manager-7d9f-x2x (Pending, not ready)")
			if !strings.Contains(f.Fix, "Get Kueue's controller running") {
				t.Errorf("fix %q", f.Fix)
			}
		}
	}
	if !found {
		t.Fatal("no KD483 with the controller down")
	}

	// The controller runs and still made no Workload.
	s.Pods[0].Status.Phase = "Running"
	s.Pods[0].Status.Conditions = []kube.Condition{{Type: "Ready", Status: "True"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD483", "Job shop/train", "Kueue's controller is running, so it does not manage this kind")

	// No controller pod at all.
	s.Pods = nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD483", "Job shop/train", "namespace kueue-system has no Kueue controller pod")

	// A snapshot from before Workloads were read has the LocalQueue alone.
	old := kueueJob("")
	old.QueuedWorkloads, old.ClusterQueues = nil, nil
	if f = only(t, Diagnose(old)); f.Rule != "KD187" {
		t.Errorf("a snapshot without Kueue's other objects: %s %s", f.Rule, f.Cause)
	}

	// The Workloads could not be read: their absence is not known.
	s.Gaps = []snapshot.Gap{{Resource: "workloads.kueue.x-k8s.io", Error: "forbidden"}}
	if f = only(t, Diagnose(s)); f.Rule == "KD483" {
		t.Errorf("Workloads were not read: %s", f.Cause)
	}
}

func TestInactiveClusterQueueNamesTheCheckAndItsController(t *testing.T) {
	check := func(js string) kube.AdmissionCheck {
		var ac kube.AdmissionCheck
		if err := json.Unmarshal([]byte(js), &ac); err != nil {
			t.Fatal(err)
		}
		return ac
	}
	// The queue names a check the cluster does not have; one of a near name exists.
	s := kueueJob("ClusterQueue gpus is inactive")
	cq := &s.ClusterQueues[0]
	cq.Spec.AdmissionChecks = []string{"scale-up"}
	cq.Status.Conditions = []kube.Condition{{Type: "Active", Status: "False", Reason: "AdmissionCheckNotFound", Message: "Can't admit new workloads: references missing AdmissionCheck(s): scale-up."}}
	s.AdmissionChecks = []kube.AdmissionCheck{check(`{"metadata":{"name":"scaleup"},"spec":{"controllerName":"kueue.x-k8s.io/provisioning-request"}}`)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD473", "Job shop/train", "it names AdmissionCheck scale-up, which the cluster does not have", "there is an AdmissionCheck scaleup, which is probably the one meant")
	if !strings.Contains(f.Fix, "Name check scaleup in ClusterQueue gpus's admission checks") {
		t.Errorf("fix %q", f.Fix)
	}

	// The check exists and no controller has taken it.
	cq.Status.Conditions[0].Reason, cq.Status.Conditions[0].Message = "AdmissionCheckInactive", "Can't admit new workloads: references inactive AdmissionCheck(s): scale-up."
	s.AdmissionChecks = []kube.AdmissionCheck{check(`{"metadata":{"name":"scale-up"},"spec":{"controllerName":"example.com/budget","parameters":{"kind":"BudgetConfig","name":"team-a"}}}`)}
	f = only(t, Diagnose(s))
	expect(t, f, "KD473", "Job shop/train", "AdmissionCheck scale-up, which controller example.com/budget answers, has no Active condition: no controller has taken it", "its parameters are BudgetConfig team-a")

	// The controller took it and says what is wrong.
	s.AdmissionChecks[0].Status.Conditions = []kube.Condition{{Type: "Active", Status: "False", Reason: "BadParametersRef", Message: "missing parameters reference."}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD473", "Job shop/train", "is not active (BadParametersRef): missing parameters reference")
	if last := f.Evidence[len(f.Evidence)-1]; last.Object.Kind != "AdmissionCheck" || !strings.Contains(last.Command, "kubectl get admissionchecks.kueue.x-k8s.io scale-up") {
		t.Errorf("evidence %+v", last)
	}

	// The checks could not be read: Kueue's own sentence stands.
	s.AdmissionChecks = nil
	s.Gaps = []snapshot.Gap{{Resource: "admissionchecks.kueue.x-k8s.io", Error: "forbidden"}}
	cq.Status.Conditions[0].Reason, cq.Status.Conditions[0].Message = "AdmissionCheckNotFound", "Can't admit new workloads: references missing AdmissionCheck(s): scale-up."
	f = only(t, Diagnose(s))
	expect(t, f, "KD473", "Job shop/train", "it names an AdmissionCheck the cluster does not have (references missing AdmissionCheck(s): scale-up)")
}

// kueuePod is a Deployment's pod that Kueue holds behind its gate, queued in team-a, with its own Workload.
func kueuePod(said string) *snapshot.Snapshot {
	s := kueueJob("")
	s.Jobs = nil
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	p.Spec.NodeName = ""
	p.Spec.SchedulingGates = []kube.SchedulingGate{{Name: "kueue.x-k8s.io/admission"}}
	p.Status.Phase, p.Status.ContainerStatuses = "Pending", nil
	p.Status.Conditions = []kube.Condition{{Type: "PodScheduled", Status: "False", Reason: "SchedulingGated"}}
	p.Metadata.CreationTimestamp = t0.Add(-12 * time.Minute)
	p.Metadata.Labels["kueue.x-k8s.io/queue-name"] = "team-a"
	s.Pods = []kube.Pod{p}
	w := &s.QueuedWorkloads[0]
	w.Metadata.Name = "pod-web-rs-a-51f0c"
	w.Metadata.OwnerReferences = []kube.OwnerReference{{Kind: "Pod", Name: "other"}, {Kind: "Pod", Name: "web-rs-a"}}
	if said != "" {
		w.Status.Conditions = []kube.Condition{{Type: "QuotaReserved", Status: "False", Reason: "Pending", Message: said}}
	}
	return s
}

func TestAGatedPodGetsKueuesReason(t *testing.T) {
	// Quota in use: the pod of a Deployment waits like any Job, and the advice is for a pod.
	s := kueuePod("couldn't assign flavors to pod set main: insufficient unused quota for cpu in flavor default, 1 more needed")
	s.ClusterQueues[0].Status.AdmittedWorkloads = 3
	f := only(t, Diagnose(s))
	expect(t, f, "KD146", "Deployment shop/web", "the pod has waited 12m0s behind Kueue's scheduling gate for Kueue to admit it from LocalQueue team-a",
		"ClusterQueue gpus has no unused quota for it: it needs 1 more cpu in flavor default", "the queue has 3 workloads admitted")
	if !strings.Contains(f.Fix, "The pod starts when admitted workloads finish") || strings.Contains(f.Fix, "Job") {
		t.Errorf("fix should speak of the pod: %s", f.Fix)
	}
	var workload bool
	for _, e := range f.Evidence {
		workload = workload || (e.Object.Kind == "Workload" && e.Object.Name == "pod-web-rs-a-51f0c" && strings.Contains(e.What, "Kueue's Workload for the pod"))
	}
	if !workload {
		t.Errorf("evidence should include the pod's own Workload: %+v", f.Evidence)
	}

	// The queue itself is broken: its ClusterQueue does not exist.
	s = kueuePod("ClusterQueue gpus doesn't exist")
	s.ClusterQueues[0].Metadata.Name = "gpu"
	f = only(t, Diagnose(s))
	expect(t, f, "KD146", "Deployment shop/web", "which feeds ClusterQueue gpus, and the cluster has no ClusterQueue gpus", "there is a ClusterQueue gpu, which is probably the one meant")

	// A flavor taint the pod does not tolerate: the fix is in the owner's template.
	s = kueuePod("couldn't assign flavors to pod set main: untolerated taint {dedicated gpu NoSchedule <nil>} in flavor a100")
	f = only(t, Diagnose(s))
	expect(t, f, "KD146", "Deployment shop/web", "no flavor of ClusterQueue gpus takes it, whatever quota is free")
	if !strings.Contains(f.Fix, "Change the pod template of the pod's owner") {
		t.Errorf("fix %q", f.Fix)
	}

	// Nothing more precise known: the general finding, as before.
	f = only(t, Diagnose(kueuePod("")))
	expect(t, f, "KD146", "Deployment shop/web", "Kueue has not admitted it", "LocalQueue team-a")

	// What holds only for Jobs is not said of a pod: a deactivated Workload falls back to the general finding.
	s = kueuePod("")
	off := false
	s.QueuedWorkloads[0].Spec.Active = &off
	if f = only(t, Diagnose(s)); f.Rule != "KD146" || strings.Contains(f.Cause, "suspended") {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
}

// kueueJobSet is a JobSet, which the collector does not read, known only by the Workload Kueue made for it.
func kueueJobSet(said string) *snapshot.Snapshot {
	s := kueueJob(said)
	s.Jobs = nil
	w := &s.QueuedWorkloads[0]
	w.Metadata.Name = "jobset-sweep-77aa1"
	w.Metadata.CreationTimestamp = t0.Add(-25 * time.Minute)
	w.Metadata.OwnerReferences = []kube.OwnerReference{{Kind: "JobSet", Name: "sweep", Controller: yes()}}
	return s
}

func TestAWorkloadOfAKindNotReadIsReportedOnItsOwner(t *testing.T) {
	// The reason a Job would get, on the JobSet, in the JobSet's name.
	s := kueueJobSet("couldn't assign flavors to pod set main: insufficient unused quota for cpu in flavor default, 1 more needed")
	f := only(t, Diagnose(s))
	expect(t, f, "KD477", "JobSet shop/sweep", "JobSet sweep has waited 25m0s for Kueue to admit it from LocalQueue team-a", "ClusterQueue gpus has no unused quota for it")
	if !strings.Contains(f.Fix, "The JobSet starts when admitted workloads finish") || !strings.Contains(f.Fix, "give the JobSet a WorkloadPriorityClass") {
		t.Errorf("fix should speak of the JobSet: %s", f.Fix)
	}
	if f.Evidence[0].Object.Name != "jobset-sweep-77aa1" || !strings.Contains(f.Evidence[0].What, "which Kueue made for JobSet sweep") {
		t.Errorf("evidence %+v", f.Evidence[0])
	}

	// Preempted: the conditions say so whatever the kind.
	s = kueueJobSet("")
	s.QueuedWorkloads[0].Status.Conditions = []kube.Condition{{Type: "Evicted", Status: "True", Reason: "Preempted"}, {Type: "Preempted", Status: "True", Reason: "InCohortReclamation"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD481", "JobSet shop/sweep", "JobSet sweep had been admitted and Kueue preempted it: this JobSet ran on quota borrowed from the cohort")

	// A reason no rule knows: Kueue's sentence, as KD484.
	s = kueueJobSet("Workload no longer fits after processing another workload")
	f = only(t, Diagnose(s))
	expect(t, f, "KD484", "JobSet shop/sweep", "JobSet sweep has waited 25m0s for Kueue to admit it from LocalQueue team-a", "Kueue says, on Workload jobset-sweep-77aa1: Workload no longer fits after processing another workload")
	// The LocalQueue is not there: Kueue says so, and it is quoted.
	s = kueueJobSet("LocalQueue team-a doesn't exist")
	s.LocalQueues = nil
	expect(t, only(t, Diagnose(s)), "KD484", "JobSet shop/sweep", "Kueue says, on Workload jobset-sweep-77aa1: LocalQueue team-a doesn't exist")

	// Admitted, finished, young, or with nothing said yet: no finding.
	for name, change := range map[string]func(w *kube.QueuedWorkload){
		"admitted": func(w *kube.QueuedWorkload) {
			w.Status.Conditions = append(w.Status.Conditions, kube.Condition{Type: "Admitted", Status: "True"})
		},
		"finished": func(w *kube.QueuedWorkload) {
			w.Status.Conditions = append(w.Status.Conditions, kube.Condition{Type: "Finished", Status: "True"})
		},
		"young":  func(w *kube.QueuedWorkload) { w.Metadata.CreationTimestamp = t0.Add(-30 * time.Second) },
		"silent": func(w *kube.QueuedWorkload) { w.Status.Conditions = nil },
	} {
		s = kueueJobSet("Workload no longer fits after processing another workload")
		change(&s.QueuedWorkloads[0])
		if r := Diagnose(s); len(r.Findings) != 0 {
			t.Errorf("%s: %+v", name, r.Findings)
		}
	}
}

func TestNodeSelectorFromAKueueFlavor(t *testing.T) {
	s := kueueJob("")
	s.Jobs[0].Spec.Suspend = nil
	s.Jobs[0].Status.Conditions = nil
	p := pod("train-x7k2p", "train")
	p.Metadata.OwnerReferences = []kube.OwnerReference{{Kind: "Job", Name: "train", Controller: yes()}}
	p.Spec.NodeName = ""
	p.Spec.NodeSelector = map[string]string{"pool": "spot", "disk": "ssd"}
	p.Status = kube.PodStatus{Phase: "Pending", Conditions: []kube.Condition{{Type: "PodScheduled", Status: "False", Reason: "Unschedulable",
		Message: "0/1 nodes are available: 1 node(s) didn't match Pod's node affinity/selector. preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling."}}}
	s.Pods = []kube.Pod{p}
	w := &s.QueuedWorkloads[0]
	w.Status.Conditions = []kube.Condition{{Type: "QuotaReserved", Status: "True"}, {Type: "Admitted", Status: "True"}}
	if err := json.Unmarshal([]byte(`{"clusterQueue":"gpus","podSetAssignments":[{"name":"main","flavors":{"cpu":"spot","memory":"spot"}}]}`), &w.Status.Admission); err != nil {
		t.Fatal(err)
	}
	var spot, other kube.ResourceFlavor
	spot.Metadata.Name, spot.Spec.NodeLabels = "spot", map[string]string{"pool": "spot"}
	other.Metadata.Name, other.Spec.NodeLabels = "ssd", map[string]string{"disk": "ssd"}
	s.ResourceFlavors = []kube.ResourceFlavor{other, spot}
	f := only(t, Diagnose(s))
	expect(t, f, "KD141", "Job shop/train", "pool=spot comes from Kueue's ResourceFlavor spot, which Kueue assigned when it admitted the workload", "not in the pod's own template")
	if !strings.Contains(f.Fix, "correct ResourceFlavor spot's spec.nodeLabels") || strings.Contains(f.Cause, "ResourceFlavor ssd") {
		t.Errorf("only the assigned flavor is the source: %s; %s", f.Cause, f.Fix)
	}
	if last := f.Evidence[len(f.Evidence)-1]; last.Object.Kind != "ResourceFlavor" || !strings.Contains(last.Command, "resourceflavors.kueue.x-k8s.io spot") {
		t.Errorf("evidence %+v", last)
	}

	// The same selector with no admission by Kueue is the template's own.
	w.Status.Admission = nil
	if f = only(t, Diagnose(s)); f.Rule != "KD141" || strings.Contains(f.Cause, "ResourceFlavor") {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
}

// With rights in one namespace only, the ClusterQueues cannot be read. What Kueue wrote in the namespace still says
// which case it is. The messages are those Kueue v0.20.7 wrote in the fault suite's cluster.
func TestKueueReasonsWithoutReadingClusterQueues(t *testing.T) {
	unread := func(said string) *snapshot.Snapshot {
		s := kueueJob(said)
		s.ClusterQueues, s.ResourceFlavors = nil, nil
		s.Gaps = []snapshot.Gap{{Resource: "clusterqueues.kueue.x-k8s.io", Error: "forbidden"}, {Resource: "resourceflavors.kueue.x-k8s.io", Error: "forbidden"}}
		return s
	}
	// Inactive: said on the Workload, and on the LocalQueue.
	s := unread("ClusterQueue gpus is inactive")
	s.LocalQueues[0].Status.Conditions = []kube.Condition{{Type: "Active", Status: "False", Reason: "ClusterQueueIsInactive", Message: "Can't submit new workloads to clusterQueue"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD473", "Job shop/train", "its ClusterQueue gpus is inactive, so Kueue admits nothing from it", "the reason is on the ClusterQueue's Active condition")
	if !strings.Contains(f.Fix, "This run could not read ClusterQueues") || !strings.Contains(f.Fix, "kubectl get clusterqueues.kueue.x-k8s.io gpus -o yaml") {
		t.Errorf("fix %q", f.Fix)
	}
	// The namespace is not selected.
	f = only(t, Diagnose(unread("workload namespace doesn't match ClusterQueue selector")))
	expect(t, f, "KD474", "Job shop/train", "its ClusterQueue gpus does not admit from namespace shop")
	// Quota in use: the Workload's message has the numbers; the queue's counts are not claimed.
	f = only(t, Diagnose(unread("couldn't assign flavors to pod set main: insufficient unused quota for cpu in flavor default, 200m more needed")))
	expect(t, f, "KD477", "Job shop/train", "ClusterQueue gpus has no unused quota for it: it needs 200m more cpu in flavor default")
	for _, e := range f.Evidence {
		if strings.Contains(e.What, "0 admitted") {
			t.Errorf("counts of a queue that was not read: %+v", e)
		}
	}
	// More than the queue can give, a resource without quota, a taint: each from the message alone.
	f = only(t, Diagnose(unread("couldn't assign flavors to pod set main: insufficient quota for cpu in flavor default, previously considered podsets requests (0) + current podset request (4) > maximum capacity (2)")))
	expect(t, f, "KD476", "Job shop/train", "4 of cpu in flavor default, where the queue can give at most 2")
	f = only(t, Diagnose(unread("couldn't assign flavors to pod set main: resource memory unavailable in ClusterQueue")))
	expect(t, f, "KD475", "Job shop/train", "its pods request memory, which ClusterQueue gpus has no quota for")
	if strings.Contains(f.Cause, "no resource groups") || strings.Contains(f.Evidence[len(f.Evidence)-1].What, "covers: none") {
		t.Errorf("says what an unread queue covers: %s %+v", f.Cause, f.Evidence)
	}
	f = only(t, Diagnose(unread("couldn't assign flavors to pod set main: untolerated taint {dedicated gpu NoSchedule <nil>} in flavor a100")))
	expect(t, f, "KD478", "Job shop/train", "flavor a100 has a taint the pods do not tolerate")
	// The queue does not exist: Kueue says so, and no list of queues is claimed.
	f = only(t, Diagnose(unread("ClusterQueue gpus doesn't exist")))
	expect(t, f, "KD470", "Job shop/train", "the cluster has no ClusterQueue gpus")
	if last := f.Evidence[len(f.Evidence)-1]; !strings.Contains(last.What, "could not be read here") {
		t.Errorf("evidence %+v", last)
	}
}
