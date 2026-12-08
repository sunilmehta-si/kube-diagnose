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

// kedaAuth gives ScaledObject worker's trigger the TriggerAuthentication named ref, and the namespace the
// TriggerAuthentication named have, which reads parameter password from key password of Secret redis.
func kedaAuth(s *snapshot.Snapshot, ref, have string) {
	s.ScaledObjects[0].Spec.Triggers[0].AuthenticationRef = &struct {
		Name string `json:"name"`
		Kind string `json:"kind,omitempty"`
	}{Name: ref}
	var ta kube.TriggerAuthentication
	ta.Metadata = kube.ObjectMeta{Name: have, Namespace: "shop"}
	ta.Spec.SecretTargetRef = []kube.AuthTargetRef{{Parameter: "password", Name: "redis", Key: "password"}}
	s.TriggerAuthentications = []kube.TriggerAuthentication{ta}
	s.Secrets = []kube.KeySet{{Namespace: "shop", Name: "redis", Keys: []string{"password"}}}
}

// What Redis answers KEDA v2.21.1 when it logs in without a password, as the fault suite's cluster recorded it.
const kedaNoAuth = "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: NOAUTH Authentication required."

func TestTriggerNamesATriggerAuthenticationThatDoesNotExist(t *testing.T) {
	s := kedaWorker("ScaledObjectCheckFailed", kedaNoAuth)
	kedaAuth(s, "redis-auth", "redis-credentials")
	f := only(t, Diagnose(s))
	expect(t, f, "KD492", "ScaledObject shop/worker", "ScaledObject worker's redis trigger takes its credentials from TriggerAuthentication redis-auth, and namespace shop has no TriggerAuthentication of that name, so KEDA runs the trigger without them; the only TriggerAuthentication of namespace shop is redis-credentials; KEDA says: connection to redis failed: NOAUTH Authentication required")
	if f.Fix != "Create TriggerAuthentication redis-auth, or set the trigger's authenticationRef.name to the one that exists." {
		t.Errorf("fix %q", f.Fix)
	}
	// A name a letter away from one that exists is a typo.
	s.TriggerAuthentications[0].Metadata.Name = "redis-auths"
	f = only(t, Diagnose(s))
	expect(t, f, "KD492", "ScaledObject shop/worker", "there is a TriggerAuthentication redis-auths, which is probably the one meant")
	if f.Fix != "Set authenticationRef.name of the redis trigger of ScaledObject worker to redis-auths." {
		t.Errorf("fix %q", f.Fix)
	}
	s.TriggerAuthentications[0].Metadata.Name = "redis-credentials"
	if len(f.Evidence) != 2 || f.Evidence[1].Command != "kubectl get triggerauthentications.keda.sh -n shop" || f.Evidence[1].What != "the TriggerAuthentications of namespace shop: redis-auths" {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// It is a ClusterTriggerAuthentication, and the reference does not say so.
	s.ClusterTriggerAuthentications = []kube.TriggerAuthentication{{Metadata: kube.ObjectMeta{Name: "redis-auth"}}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD492", "ScaledObject shop/worker", "there is a ClusterTriggerAuthentication redis-auth, and the reference says kind TriggerAuthentication")
	if !strings.Contains(f.Fix, "authenticationRef.kind to ClusterTriggerAuthentication") {
		t.Errorf("fix %q", f.Fix)
	}
	// The other way round: a reference to a ClusterTriggerAuthentication the cluster does not have.
	s.ClusterTriggerAuthentications = nil
	s.ScaledObjects[0].Spec.Triggers[0].AuthenticationRef.Kind = "ClusterTriggerAuthentication"
	s.ScaledObjects[0].Spec.Triggers[0].Name = "backlog"
	f = only(t, Diagnose(s))
	expect(t, f, "KD492", "ScaledObject shop/worker", "ScaledObject worker's redis trigger backlog takes its credentials from ClusterTriggerAuthentication redis-auth, and the cluster has no ClusterTriggerAuthentication of that name")
	if f.Evidence[1].Command != "kubectl get clustertriggerauthentications.keda.sh" || f.Evidence[1].Object.Namespace != "" {
		t.Errorf("evidence %+v", f.Evidence[1])
	}
	// TriggerAuthentications that could not be read: no claim that one is missing. (KEDA's refusal is left to the
	// rules that read it.)
	s = kedaWorker("", "")
	kedaAuth(s, "redis-auth", "redis-credentials")
	s.TriggerAuthentications = nil
	s.Gaps = []snapshot.Gap{{Resource: "triggerauthentications.keda.sh", Error: "forbidden"}}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
	// A ScaledJob's trigger is read the same way.
	s = kedaWorker("", "")
	kedaAuth(s, "queue-auth", "redis-auth")
	var sj kube.ScaledJob
	sj.Metadata = kube.ObjectMeta{Name: "resize", Namespace: "shop"}
	sj.Spec.Triggers = s.ScaledObjects[0].Spec.Triggers
	sj.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "False", Reason: "ScaledJobCheckFailed", Message: "Failed to ensure ScaledJob is correctly created"}}
	s.ScaledObjects, s.ScaledJobs = nil, []kube.ScaledJob{sj}
	last := t0.Add(-time.Minute)
	e := kube.Event{Type: "Warning", Reason: "KEDAScalerFailed", Message: "connection to redis failed: NOAUTH Authentication required.", LastTimestamp: &last}
	e.InvolvedObject.Kind, e.InvolvedObject.Namespace, e.InvolvedObject.Name = "ScaledJob", "shop", "resize"
	s.Events = []kube.Event{e}
	f = only(t, Diagnose(s))
	expect(t, f, "KD492", "ScaledJob shop/resize", "ScaledJob resize's redis trigger takes its credentials from TriggerAuthentication queue-auth", "the only TriggerAuthentication of namespace shop is redis-auth", "KEDA says: connection to redis failed: NOAUTH Authentication required")
	if !strings.Contains(f.Evidence[0].What, "KEDAScalerFailed event on the ScaledJob") {
		t.Errorf("evidence %+v", f.Evidence[0])
	}
}

func TestTriggerAuthenticationReadsASecretThatDoesNotExist(t *testing.T) {
	s := kedaWorker("ScaledObjectCheckFailed", kedaNoAuth)
	kedaAuth(s, "redis-auth", "redis-auth")
	s.TriggerAuthentications[0].Spec.SecretTargetRef[0].Name = "redis-secret"
	f := only(t, Diagnose(s))
	expect(t, f, "KD493", "ScaledObject shop/worker", "TriggerAuthentication redis-auth, which gives ScaledObject worker's redis trigger its credentials, reads parameter password from key password of Secret redis-secret, and namespace shop has no Secret redis-secret, so KEDA runs the trigger without a password",
		"the namespace's Secrets are redis", "KEDA says: connection to redis failed: NOAUTH Authentication required")
	if !strings.Contains(f.Fix, "Create Secret redis-secret with key password") || len(f.Evidence) != 3 || f.Evidence[2].Command != "kubectl get secret redis-secret -n shop" ||
		!strings.Contains(f.Evidence[1].Command, "kubectl get triggerauthentications.keda.sh redis-auth -n shop") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}
	// A name near one that exists.
	s.TriggerAuthentications[0].Spec.SecretTargetRef[0].Name = "redis-secret"
	s.Secrets[0].Name = "redis-secrets"
	f = only(t, Diagnose(s))
	expect(t, f, "KD493", "ScaledObject shop/worker", "there is a Secret redis-secrets, which is probably the one meant")
	if f.Fix != "Set the name of that reference in TriggerAuthentication redis-auth to redis-secrets." {
		t.Errorf("fix %q", f.Fix)
	}
	// The Secret is there and the key is not.
	s.Secrets[0] = kube.KeySet{Namespace: "shop", Name: "redis-secret", Keys: []string{"redis-password"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD493", "ScaledObject shop/worker", "reads parameter password from key password of Secret redis-secret, which has no such key, so KEDA runs the trigger without a password", "its keys are redis-password")
	if !strings.Contains(f.Fix, "Add key password to Secret redis-secret") || !strings.Contains(f.Evidence[2].Command, "kubectl get secret redis-secret -n shop -o go-template=") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence[2])
	}
	// A key that differs only in case.
	s.Secrets[0].Keys = []string{"PASSWORD"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD493", "ScaledObject shop/worker", "it has PASSWORD, which differs only in")
	// A ConfigMap is read the same way.
	s.Secrets[0].Keys = []string{"password"}
	s.TriggerAuthentications[0].Spec.ConfigMapTargetRef = []kube.AuthTargetRef{{Parameter: "address", Name: "redis-config", Key: "address"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD493", "ScaledObject shop/worker", "reads parameter address from key address of ConfigMap redis-config, and namespace shop has no ConfigMap redis-config")
	// Secrets that could not be read: nothing is claimed about them.
	s.TriggerAuthentications[0].Spec.ConfigMapTargetRef = nil
	s.Secrets = nil
	s.Gaps = []snapshot.Gap{{Resource: "secrets", Error: "forbidden"}}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD493" {
			t.Errorf("claimed a missing Secret without reading Secrets: %s", f.Cause)
		}
	}
	// A ClusterTriggerAuthentication reads its Secrets from KEDA's namespace: not judged from this one.
	s = kedaWorker("", "")
	kedaAuth(s, "redis-auth", "other")
	s.ScaledObjects[0].Spec.Triggers[0].AuthenticationRef.Kind = "ClusterTriggerAuthentication"
	var cta kube.TriggerAuthentication
	cta.Metadata.Name = "redis-auth"
	cta.Spec.SecretTargetRef = []kube.AuthTargetRef{{Parameter: "password", Name: "keda-redis", Key: "password"}}
	s.ClusterTriggerAuthentications = []kube.TriggerAuthentication{cta}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
}
