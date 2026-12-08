package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// kedaWorker is namespace shop with Deployment worker, one replica, and ScaledObject worker, which scales it on the
// length of a Redis list. KEDA's Ready condition on the ScaledObject has the given reason and message; an empty
// reason is a ScaledObject that KEDA scales as it should.
func kedaWorker(reason, message string) *snapshot.Snapshot {
	s := snap()
	deployment(s, "worker", 1, 1)
	var so kube.ScaledObject
	so.Metadata = kube.ObjectMeta{Name: "worker", Namespace: "shop", CreationTimestamp: t0.Add(-30 * time.Minute)}
	so.Spec.ScaleTargetRef.Name = "worker"
	so.Spec.Triggers = []kube.ScaleTrigger{{Type: "redis", Metadata: map[string]string{"address": "redis.shop.svc.cluster.local:6379", "listName": "jobs", "listLength": "5"}}}
	so.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "True", Reason: "ScaledObjectReady", Message: "ScaledObject is defined correctly and is ready for scaling"},
		{Type: "Active", Status: "True", Reason: "ScalerActive"}, {Type: "Fallback", Status: "False", Reason: "NoFallbackFound"}, {Type: "Paused", Status: "False"}}
	so.Status.HPAName = "keda-hpa-worker"
	if reason != "" {
		so.Status.Conditions[0] = kube.Condition{Type: "Ready", Status: "False", Reason: reason, Message: message}
		so.Status.Conditions[1] = kube.Condition{Type: "Active", Status: "Unknown", Reason: "UnknownState", Message: "ScaledObject check failed"}
		so.Status.HPAName = ""
	}
	s.ScaledObjects = []kube.ScaledObject{so}
	// Service redis is a name for a Redis that runs outside the cluster.
	svc := kube.Service{Metadata: kube.ObjectMeta{Name: "redis", Namespace: "shop"}}
	svc.Spec.Type, svc.Spec.ExternalName = "ExternalName", "redis.internal.example.com"
	s.Services = []kube.Service{svc}
	return s
}

// kedaSaid adds a KEDAScalerFailed event on ScaledObject worker, a minute old.
func kedaSaid(s *snapshot.Snapshot, message string) {
	last := t0.Add(-time.Minute)
	e := kube.Event{Type: "Warning", Reason: "KEDAScalerFailed", Message: message, LastTimestamp: &last}
	e.InvolvedObject.Kind, e.InvolvedObject.Namespace, e.InvolvedObject.Name = "ScaledObject", "shop", "worker"
	s.Events = append(s.Events, e)
}

func TestHealthyScaledObjectHasNoFinding(t *testing.T) {
	s := kedaWorker("", "")
	// An event from a read that failed once, while the source was starting, is no failure now.
	kedaSaid(s, "connection to redis failed: dial tcp 10.96.4.2:6379: connect: connection refused")
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
}

func TestScaledObjectScalesAWorkloadThatDoesNotExist(t *testing.T) {
	// KEDA v2.21.1's words, from the fault suite's cluster.
	s := kedaWorker("ScaledObjectCheckFailed", `ScaledObject doesn't have correct scaleTargetRef specification: deployments.apps "workers" not found`)
	s.ScaledObjects[0].Spec.ScaleTargetRef.Name = "workers"
	f := only(t, Diagnose(s))
	expect(t, f, "KD490", "ScaledObject shop/worker", "ScaledObject worker scales Deployment workers, and namespace shop has no Deployment of that name, so KEDA makes no HPA for it and scales nothing",
		"there is a Deployment worker, which is probably the one meant")
	if f.Severity != Warning || f.Fix != "Set spec.scaleTargetRef.name of ScaledObject worker to worker." {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	if len(f.Evidence) != 2 || !strings.Contains(f.Evidence[0].Detail, `deployments.apps "workers" not found`) || !strings.Contains(f.Evidence[0].Command, "kubectl get scaledobjects.keda.sh worker -n shop") ||
		f.Evidence[1].Command != "kubectl get deployments -n shop" || f.Evidence[1].What != "the namespace's Deployments: worker" {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// No name near it: the namespace's only Deployment is named.
	s.ScaledObjects[0].Spec.ScaleTargetRef.Name = "consumer"
	f = only(t, Diagnose(s))
	expect(t, f, "KD490", "ScaledObject shop/worker", "the namespace's only Deployment is worker")
	if !strings.Contains(f.Fix, "create Deployment consumer") {
		t.Errorf("fix %q", f.Fix)
	}
	// Before KEDA has said anything, the namespace's own list is enough.
	s.ScaledObjects[0].Status.Conditions = nil
	expect(t, only(t, Diagnose(s)), "KD490", "ScaledObject shop/worker", "namespace shop has no Deployment of that name")
	// Deployments that could not be read: no claim that one is missing.
	s.Gaps = []snapshot.Gap{{Resource: "deployments.apps", Error: "forbidden"}}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
	// A kind the snapshot does not hold: KEDA's own word is what there is.
	s = kedaWorker("ScaledObjectCheckFailed", `ScaledObject doesn't have correct scaleTargetRef specification: rollouts.argoproj.io "worker" not found`)
	s.ScaledObjects[0].Spec.ScaleTargetRef.Kind, s.ScaledObjects[0].Spec.ScaleTargetRef.APIVersion = "Rollout", "argoproj.io/v1alpha1"
	f = only(t, Diagnose(s))
	expect(t, f, "KD490", "ScaledObject shop/worker", "ScaledObject worker scales Rollout worker, and namespace shop has no Rollout of that name")
	if len(f.Evidence) != 1 {
		t.Errorf("evidence %+v", f.Evidence)
	}
}

func TestScaledObjectTargetsAKindThatCannotBeScaled(t *testing.T) {
	// A DaemonSet: KEDA v2.21.1's words, from the fault suite's cluster.
	s := kedaWorker("ScaledObjectCheckFailed", "ScaledObject doesn't have correct scaleTargetRef specification: the server could not find the requested resource")
	s.Workloads = []kube.Workload{{Kind: "DaemonSet", Metadata: kube.ObjectMeta{Name: "agent", Namespace: "shop"}}}
	so := &s.ScaledObjects[0]
	so.Spec.ScaleTargetRef.APIVersion, so.Spec.ScaleTargetRef.Kind, so.Spec.ScaleTargetRef.Name = "apps/v1", "DaemonSet", "agent"
	f := only(t, Diagnose(s))
	expect(t, f, "KD491", "ScaledObject shop/worker", "ScaledObject worker scales DaemonSet agent, and a DaemonSet has no scale subresource (it runs one pod on each node, not a number of replicas), so KEDA cannot scale it and makes no HPA")
	if !strings.Contains(f.Fix, "Run the pods as a Deployment") || len(f.Affects) != 1 || f.Affects[0].Kind != "DaemonSet" {
		t.Errorf("fix %q affects %v", f.Fix, f.Affects)
	}
	// A CronJob: a ScaledJob is what was wanted.
	so.Spec.ScaleTargetRef.Kind, so.Spec.ScaleTargetRef.APIVersion = "CronJob", "batch/v1"
	f = only(t, Diagnose(s))
	expect(t, f, "KD491", "ScaledObject shop/worker", "a CronJob has no scale subresource (it starts Jobs on a schedule)")
	if !strings.Contains(f.Fix, "use a ScaledJob") {
		t.Errorf("fix %q", f.Fix)
	}
	// A custom resource without the subresource: KEDA's event says so.
	so.Spec.ScaleTargetRef.Kind, so.Spec.ScaleTargetRef.APIVersion = "Consumer", "queues.example.com/v1"
	last := t0.Add(-time.Minute)
	e := kube.Event{Type: "Warning", Reason: "ScaledObjectCheckFailed", Message: "Target resource doesn't expose /scale subresource", LastTimestamp: &last}
	e.InvolvedObject.Kind, e.InvolvedObject.Namespace, e.InvolvedObject.Name = "ScaledObject", "shop", "worker"
	s.Events = []kube.Event{e}
	f = only(t, Diagnose(s))
	expect(t, f, "KD491", "ScaledObject shop/worker", "ScaledObject worker scales Consumer agent, and that kind has no scale subresource")
	if !strings.Contains(f.Fix, "subresources.scale") {
		t.Errorf("fix %q", f.Fix)
	}
	// A kind the cluster does not serve: a typo, or a CRD that is not installed.
	s = kedaWorker("ScaledObjectCheckFailed", `ScaledObject doesn't have correct scaleTargetRef specification: no matches for kind "Deploymnet" in version "apps/v1"`)
	s.ScaledObjects[0].Spec.ScaleTargetRef.Kind = "Deploymnet"
	f = only(t, Diagnose(s))
	expect(t, f, "KD491", "ScaledObject shop/worker", `ScaledObject worker scales Deploymnet worker of apps/v1, and the cluster serves no such kind`, `no matches for kind "Deploymnet"`)
}
