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
	// Before KEDA has said anything, seconds after the object is made, the namespace's own list is enough.
	s.ScaledObjects[0].Status.Conditions = nil
	s.ScaledObjects[0].Metadata.CreationTimestamp = t0.Add(-30 * time.Second)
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
	if !strings.Contains(f.Fix, "Add key password to Secret redis-secret") || !strings.Contains(f.Evidence[2].Command, "kubectl get secret redis-secret -n shop -o 'go-template={{range ") {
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

func TestTriggerReadsAVariableTheContainerDoesNotSet(t *testing.T) {
	s := kedaWorker("ScaledObjectCheckFailed", kedaNoAuth)
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["passwordFromEnv"] = "REDIS_PASSWORD"
	c := kube.Container{Name: "worker", Image: "registry.example.com/shop/worker:2", Env: []kube.EnvVar{{Name: "REDIS_PASS", Value: "x"}, {Name: "QUEUE", Value: "jobs"}}}
	s.Workloads[0].Spec.Template.Spec.Containers = []kube.Container{c}
	f := only(t, Diagnose(s))
	expect(t, f, "KD494", "ScaledObject shop/worker", "ScaledObject worker's redis trigger reads its password from variable REDIS_PASSWORD of container worker of Deployment worker (passwordFromEnv), and the container sets no variable of that name, so KEDA runs the trigger without it",
		"it sets REDIS_PASS, which is probably the one meant", "KEDA says: connection to redis failed: NOAUTH Authentication required")
	if f.Fix != "Set passwordFromEnv to REDIS_PASS, or rename the container's variable to REDIS_PASSWORD." || f.Evidence[1].What != "container worker sets REDIS_PASS, QUEUE" ||
		!strings.Contains(f.Evidence[1].Command, "kubectl get deployment worker -n shop") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}
	// The variable is set: nothing to say here.
	s.Workloads[0].Spec.Template.Spec.Containers[0].Env[0].Name = "REDIS_PASSWORD"
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD494" {
			t.Errorf("KD494 for a variable that is set: %s", f.Cause)
		}
	}
	// It comes from envFrom: the Secret's keys are the variables.
	s.Workloads[0].Spec.Template.Spec.Containers[0].Env = nil
	s.Workloads[0].Spec.Template.Spec.Containers[0].EnvFrom = []kube.EnvFromSource{{Prefix: "REDIS_", SecretRef: &kube.NameRef{Name: "redis"}}}
	s.Secrets = []kube.KeySet{{Namespace: "shop", Name: "redis", Keys: []string{"PASSWORD"}}}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD494" {
			t.Errorf("KD494 for a variable envFrom sets: %s", f.Cause)
		}
	}
	s.Secrets[0].Keys = []string{"PASS"}
	expect(t, only(t, Diagnose(s)), "KD494", "ScaledObject shop/worker", "the container sets no variable of that name", "it sets REDIS_PASS, which is probably the one meant")
	// An envFrom source that could not be read: the variable may be in it.
	s.Secrets = nil
	s.Gaps = []snapshot.Gap{{Resource: "secrets", Error: "forbidden"}}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD494" {
			t.Errorf("KD494 without reading the Secret: %s", f.Cause)
		}
	}
	// Two containers: KEDA reads the first unless told otherwise, and the variable is on the second.
	s = kedaWorker("ScaledObjectCheckFailed", kedaNoAuth)
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["passwordFromEnv"] = "REDIS_PASSWORD"
	s.Workloads[0].Spec.Template.Spec.Containers = []kube.Container{{Name: "proxy"}, {Name: "worker", Env: []kube.EnvVar{{Name: "REDIS_PASSWORD", Value: "x"}}}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD494", "ScaledObject shop/worker", "of container proxy of Deployment worker", "KEDA reads the first container, proxy, unless envSourceContainerName names another")
	// envSourceContainerName names the right one: fine. A name no container has: said so.
	s.ScaledObjects[0].Spec.ScaleTargetRef.EnvSourceContainerName = "worker"
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD494" {
			t.Errorf("KD494 with the right container named: %s", f.Cause)
		}
	}
	s.ScaledObjects[0].Spec.ScaleTargetRef.EnvSourceContainerName = "consumer"
	f = only(t, Diagnose(s))
	expect(t, f, "KD494", "ScaledObject shop/worker", "of container consumer of Deployment worker (envSourceContainerName), and Deployment worker has no container of that name", "its containers are proxy, worker")
	// A TriggerAuthentication's env entry is read from the same container.
	s = kedaWorker("ScaledObjectCheckFailed", kedaNoAuth)
	kedaAuth(s, "redis-auth", "redis-auth")
	s.TriggerAuthentications[0].Spec.SecretTargetRef = nil
	s.TriggerAuthentications[0].Spec.Env = []struct {
		Parameter     string `json:"parameter"`
		Name          string `json:"name"`
		ContainerName string `json:"containerName,omitempty"`
	}{{Parameter: "password", Name: "REDIS_PASSWORD"}}
	s.Workloads[0].Spec.Template.Spec.Containers = []kube.Container{{Name: "worker"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD494", "ScaledObject shop/worker", "reads its password from variable REDIS_PASSWORD of container worker of Deployment worker (an env entry of TriggerAuthentication redis-auth)")
	if f.Evidence[1].What != "container worker sets no variables" {
		t.Errorf("evidence %+v", f.Evidence[1])
	}
}

func TestTriggerSettingsKEDACannotUse(t *testing.T) {
	// A required setting is missing: KEDA v2.21.1's words, from the fault suite's cluster.
	s := kedaWorker("ScaledObjectCheckFailed", `failed to ensure HPA is correctly created for ScaledObject: error parsing redis metadata: error parsing redis metadata: missing required parameter "listName" in [triggerMetadata]`)
	delete(s.ScaledObjects[0].Spec.Triggers[0].Metadata, "listName")
	f := only(t, Diagnose(s))
	expect(t, f, "KD497", "ScaledObject shop/worker", "ScaledObject worker's redis trigger lacks listName, a setting KEDA requires, so KEDA cannot build the trigger and scales nothing on it",
		`KEDA says: error parsing redis metadata: error parsing redis metadata: missing required parameter "listName" in [triggerMetadata]`)
	if f.Fix != "Add listName to the trigger's metadata." || f.Severity != Warning {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	// The setting is there under a name that differs in case.
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["listname"] = "jobs"
	f = only(t, Diagnose(s))
	expect(t, f, "KD497", "ScaledObject shop/worker", "its metadata has listname, which differs only in")
	if !strings.Contains(f.Fix, "Rename listname to listName") {
		t.Errorf("fix %q", f.Fix)
	}
	// One that a TriggerAuthentication may give.
	s = kedaWorker("ScaledObjectCheckFailed", `failed to ensure HPA is correctly created for ScaledObject: error parsing rabbitmq metadata: missing required parameter "host" in [triggerMetadata authParams resolvedEnv]`)
	s.ScaledObjects[0].Spec.Triggers[0] = kube.ScaleTrigger{Type: "rabbitmq", Metadata: map[string]string{"queueName": "orders"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD497", "ScaledObject shop/worker", "ScaledObject worker's rabbitmq trigger lacks host")
	if !strings.Contains(f.Fix, "through the trigger's TriggerAuthentication (a parameter named host)") {
		t.Errorf("fix %q", f.Fix)
	}
	// A time zone that is no zone: here KEDA builds the HPA and fails each read, so the words are in its event.
	s = kedaWorker("", "")
	s.ScaledObjects[0].Status.Conditions[0] = kube.Condition{Type: "Ready", Status: "False", Reason: "TriggerError", Message: "Triggers defined in ScaledObject are not working correctly"}
	s.ScaledObjects[0].Spec.Triggers = []kube.ScaleTrigger{{Type: "cron", Metadata: map[string]string{"timezone": "Asia/Calcuta", "start": "0 8 * * 1-5", "end": "0 20 * * 1-5", "desiredReplicas": "4"}},
		{Type: "cpu", Metadata: map[string]string{"value": "70"}}}
	kedaSaid(s, "unable to load timezone: unknown time zone Asia/Calcuta")
	f = only(t, Diagnose(s))
	expect(t, f, "KD497", "ScaledObject shop/worker", "a trigger of ScaledObject worker names time zone Asia/Calcuta, which is no zone of the time zone database", "KEDA says: unable to load timezone: unknown time zone Asia/Calcuta")
	if !strings.Contains(f.Fix, "Asia/Kolkata") || !strings.Contains(f.Evidence[0].What, "KEDAScalerFailed event") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}
	// A type KEDA has no scaler for.
	s = kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: no scaler found for type: redis-list")
	expect(t, only(t, Diagnose(s)), "KD497", "ScaledObject shop/worker", "ScaledObject worker has a trigger of type redis-list, and KEDA has no scaler of that type")
	// Any other setting KEDA cannot parse is quoted.
	s = kedaWorker("ScaledObjectCheckFailed", `failed to ensure HPA is correctly created for ScaledObject: error parsing redis metadata: unable to set param "listLength" value "five": strconv.ParseInt: parsing "five": invalid syntax`)
	expect(t, only(t, Diagnose(s)), "KD497", "ScaledObject shop/worker", "ScaledObject worker's redis trigger has settings KEDA cannot use", `parsing "five": invalid syntax`)
}

func TestTriggerReadsAServiceThatDoesNotExist(t *testing.T) {
	// KEDA v2.21.1's words, from the fault suite's cluster.
	s := kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: dial tcp: lookup redis-master.shop.svc.cluster.local on 10.96.0.10:53: no such host")
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "redis-master.shop.svc.cluster.local:6379"
	f := only(t, Diagnose(s))
	expect(t, f, "KD495", "ScaledObject shop/worker", "ScaledObject worker's redis trigger reads redis-master.shop.svc.cluster.local:6379 (address), and namespace shop has no Service redis-master, so the name resolves to nothing and KEDA cannot read what it scales on",
		"the namespace's Services are redis", "KEDA says: connection to redis failed: dial tcp: lookup redis-master.shop.svc.cluster.local")
	if len(f.Evidence) != 2 || f.Evidence[1].Command != "kubectl get services -n shop" || f.Evidence[1].What != "the Services of namespace shop: redis" {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// A name a letter away: the address to write is given.
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "rediss.shop.svc:6379"
	f = only(t, Diagnose(s))
	expect(t, f, "KD495", "ScaledObject shop/worker", "there is a Service redis, which is probably the one meant")
	if f.Fix != "Set address to redis.shop.svc:6379." {
		t.Errorf("fix %q", f.Fix)
	}
	// Before KEDA has said anything the list of Services is enough, and a URL is read like an address.
	s = kedaWorker("", "")
	s.ScaledObjects[0].Spec.Triggers[0] = kube.ScaleTrigger{Type: "prometheus", Metadata: map[string]string{"serverAddress": "http://prometheus.shop.svc.cluster.local:9090", "query": `sum(rate(http_requests_total{host="api.shop.svc"}[1m]))`, "threshold": "50"}}
	expect(t, only(t, Diagnose(s)), "KD495", "ScaledObject shop/worker", "reads http://prometheus.shop.svc.cluster.local:9090 (serverAddress), and namespace shop has no Service prometheus")
	// A namespace the cluster does not have.
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["serverAddress"] = "http://prometheus-server.monitoring.svc.cluster.local:9090"
	s.NamespaceObjects = []kube.Namespace{{Metadata: kube.ObjectMeta{Name: "shop"}}, {Metadata: kube.ObjectMeta{Name: "monitor"}}, {Metadata: kube.ObjectMeta{Name: "keda"}}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD495", "ScaledObject shop/worker", "reads http://prometheus-server.monitoring.svc.cluster.local:9090 (serverAddress), and the cluster has no namespace monitoring")
	if f.Evidence[0].Command != "kubectl get namespace monitoring" {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// The namespace exists and was not read: its Services are not known, and nothing is said.
	s.NamespaceObjects = append(s.NamespaceObjects, kube.Namespace{Metadata: kube.ObjectMeta{Name: "monitoring"}})
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
	// An address outside the cluster, an IP address, and a Service that exists are no finding.
	for _, addr := range []string{"https://prometheus.example.com", "http://10.4.0.12:9090", "http://redis.shop.svc.cluster.local:9090", "amqp://user:pw@redis.shop.svc:5672/vhost"} {
		s.ScaledObjects[0].Spec.Triggers[0].Metadata["serverAddress"] = addr
		if r := Diagnose(s); len(r.Findings) != 0 {
			t.Errorf("%s: findings %+v", addr, r.Findings)
		}
	}
}

func TestHostOfAnAddress(t *testing.T) {
	for addr, want := range map[string]string{
		"redis:6379": "redis", "redis.shop.svc.cluster.local:6379": "redis.shop.svc.cluster.local", "http://prometheus.monitoring.svc:9090/prom?x=1": "prometheus.monitoring.svc",
		"amqp://user:p@ss@rabbit.shop.svc:5672/vhost": "rabbit.shop.svc", "10.0.0.5:6379": "", "localhost:9092": "", "Kafka.Shop.svc:9092": "kafka.shop.svc", "/var/run/x.sock": "", "sum(rate(x[1m]))": "",
	} {
		if got := hostOf(addr); got != want {
			t.Errorf("hostOf(%q) = %q; want %q", addr, got, want)
		}
	}
	for host, want := range map[string][2]string{"redis.shop.svc": {"redis", "shop"}, "redis.shop.svc.cluster.local": {"redis", "shop"}, "kafka-0.kafka.shop.svc.cluster.local": {"kafka", "shop"},
		"redis.shop": {"", ""}, "svc.example.com": {"", ""}, "redis": {"", ""}} {
		if svc, ns, _ := clusterName(host); svc != want[0] || ns != want[1] {
			t.Errorf("clusterName(%q) = %q %q; want %v", host, svc, ns, want)
		}
	}
}

func TestTriggerNamesAServiceByItsShortName(t *testing.T) {
	// KEDA v2.21.1's words, from the fault suite's cluster: CoreDNS answers a one-label name it cannot place with
	// SERVFAIL, which Go's resolver reports as "server misbehaving". Other resolvers say "no such host".
	for _, dns := range []string{"server misbehaving", "no such host"} {
		s := kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: dial tcp: lookup redis on 10.96.0.10:53: "+dns)
		s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "redis:6379"
		f := only(t, Diagnose(s))
		expect(t, f, "KD503", "ScaledObject shop/worker", "ScaledObject worker's redis trigger reads redis:6379 (address), the short name of Service redis.", "KEDA's operator, which reads the trigger, runs in its own namespace, not in shop, so its lookup finds nothing",
			"KEDA says: connection to redis failed: dial tcp: lookup redis on 10.96.0.10:53: "+dns)
		if f.Fix != "Write the Service's full name in address: redis.shop.svc.cluster.local:6379." || f.Evidence[1].Command != "kubectl get service redis -n shop" {
			t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
		}
	}
	s := kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: dial tcp: lookup redis on 10.96.0.10:53: server misbehaving")
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "redis:6379"
	// No Service of that name beside the ScaledObject: the short name is not this fault.
	s.Services = nil
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD503" {
			t.Errorf("KD503 without the Service: %s", f.Cause)
		}
	}
	// KEDA reaches the name (a Service of that name is in its own namespace too): nothing to say.
	s = kedaWorker("", "")
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "redis:6379"
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
}

func TestTriggerSourceRefusesKEDAsCredentials(t *testing.T) {
	// A wrong password: KEDA v2.21.1's words, from the fault suite's cluster.
	s := kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: WRONGPASS invalid username-password pair or user is disabled.")
	kedaAuth(s, "redis-auth", "redis-auth")
	f := only(t, Diagnose(s))
	expect(t, f, "KD496", "ScaledObject shop/worker", "The server ScaledObject worker's redis trigger reads refuses the credentials KEDA logs in with, so KEDA cannot read what it scales on; the trigger takes password from key password of Secret redis, through TriggerAuthentication redis-auth",
		"KEDA says: connection to redis failed: WRONGPASS invalid username-password pair or user is disabled")
	if !strings.Contains(f.Fix, "If the password was rotated") || len(f.Evidence) != 2 || !strings.Contains(f.Evidence[1].Command, "kubectl get triggerauthentications.keda.sh redis-auth -n shop") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}
	// No credentials at all, where the server wants some.
	s = kedaWorker("ScaledObjectCheckFailed", kedaNoAuth)
	f = only(t, Diagnose(s))
	expect(t, f, "KD496", "ScaledObject shop/worker", "The server ScaledObject worker's redis trigger reads requires a login, and the trigger gives KEDA no credentials (it has no authenticationRef and no ...FromEnv setting)")
	if !strings.Contains(f.Fix, "a TriggerAuthentication that reads them from a Secret") {
		t.Errorf("fix %q", f.Fix)
	}
	// From a variable of the container, which is set, and the server still refuses.
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["passwordFromEnv"] = "REDIS_PASSWORD"
	s.Workloads[0].Spec.Template.Spec.Containers = []kube.Container{{Name: "worker", Env: []kube.EnvVar{{Name: "REDIS_PASSWORD", Value: "x"}}}}
	expect(t, only(t, Diagnose(s)), "KD496", "ScaledObject shop/worker", "refuses the credentials KEDA logs in with", "the trigger takes password from variable REDIS_PASSWORD of the workload's container")
	// An HTTP source that answers 401, in an event, with two triggers of which the error names one.
	s = kedaWorker("", "")
	s.ScaledObjects[0].Status.Conditions[0] = kube.Condition{Type: "Ready", Status: "False", Reason: "TriggerError", Message: "Triggers defined in ScaledObject are not working correctly"}
	s.ScaledObjects[0].Spec.Triggers = append(s.ScaledObjects[0].Spec.Triggers, kube.ScaleTrigger{Type: "metrics-api", Metadata: map[string]string{"url": "https://stats.example.com/queue", "valueLocation": "length", "targetValue": "10"}})
	kedaSaid(s, "error requesting metrics endpoint: /queue: api returned 401")
	f = only(t, Diagnose(s))
	expect(t, f, "KD496", "ScaledObject shop/worker", "The server a trigger of ScaledObject worker reads refuses KEDA's login", "KEDA says: error requesting metrics endpoint: /queue: api returned 401")
	// Other answers are not refusals: a 404, a port number that has 401 in it.
	for _, said := range []string{"error requesting metrics endpoint: /queue: api returned 404", "dial tcp 10.0.4.1:4010: connect: connection refused"} {
		s.Events[0].Message = said
		for _, f := range Diagnose(s).Findings {
			if f.Rule == "KD496" {
				t.Errorf("%q read as a refused login: %s", said, f.Cause)
			}
		}
	}
}

// kedaFailing is ScaledObject worker with one trigger that KEDA built and that fails each read with the given
// error, which is in KEDA's newest event.
func kedaFailing(t kube.ScaleTrigger, said string) *snapshot.Snapshot {
	s := kedaWorker("", "")
	s.ScaledObjects[0].Status.Conditions[0] = kube.Condition{Type: "Ready", Status: "False", Reason: "TriggerError", Message: "Triggers defined in ScaledObject are not working correctly"}
	s.ScaledObjects[0].Status.Conditions[1] = kube.Condition{Type: "Active", Status: "False", Reason: "ScalerNotActive", Message: "Scaling is not performed because triggers are not active"}
	s.ScaledObjects[0].Spec.Triggers = []kube.ScaleTrigger{t}
	kedaSaid(s, said)
	return s
}

func TestTriggerSourceAnswersWithNothingToScaleOn(t *testing.T) {
	api := kube.ScaleTrigger{Type: "metrics-api", Metadata: map[string]string{"url": "http://stats.example.com/api/queue", "valueLocation": "length", "targetValue": "10"}}
	// A path the server does not serve: KEDA v2.21.1's words, from the fault suite's cluster.
	f := only(t, Diagnose(kedaFailing(api, "error requesting metrics endpoint: /api/queue: api returned 404")))
	expect(t, f, "KD498", "ScaledObject shop/worker", "ScaledObject worker's metrics-api trigger reads http://stats.example.com/api/queue (url), and the server answers 404: it has nothing at that path, so KEDA has no value to scale on",
		"KEDA says: error requesting metrics endpoint: /api/queue: api returned 404")
	if !strings.Contains(f.Fix, "Correct the path") || f.Severity != Warning {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	// A server error.
	expect(t, only(t, Diagnose(kedaFailing(api, "error requesting metrics endpoint: /api/queue: api returned 503"))), "KD498", "ScaledObject shop/worker", "the server answers 503: it fails to answer it")
	// The answer has no number where the trigger looks, and the ScaledObject runs on its fallback.
	api.Metadata["valueLocation"] = "jobs.pending"
	s := kedaFailing(api, `error requesting metrics endpoint: valueLocation "jobs.pending" must point to a numeric value or a string parseable as a Quantity, got Null`)
	so := &s.ScaledObjects[0]
	so.Spec.Fallback = &struct {
		FailureThreshold int32 `json:"failureThreshold"`
		Replicas         int32 `json:"replicas"`
	}{3, 3}
	so.Status.Conditions[0] = kube.Condition{Type: "Ready", Status: "True", Reason: "ScaledObjectReady"}
	so.Status.Conditions[2] = kube.Condition{Type: "Fallback", Status: "True", Reason: "FallbackExists", Message: "At least one trigger is falling back on this scaled object"}
	so.Status.Health = map[string]kube.ScaledHealth{"s0-metric-api-jobs-pending": {NumberOfFailures: 13, Status: "Failing"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD498", "ScaledObject shop/worker", "ScaledObject worker's metrics-api trigger reads http://stats.example.com/api/queue (url), and the answer has no number at jobs.pending (valueLocation), so KEDA has no value to scale on",
		"the ScaledObject runs on its fallback, so KEDA holds Deployment worker at 3 replicas whatever the load", `KEDA says: error requesting metrics endpoint: valueLocation "jobs.pending" must point to`)
	// A Prometheus query that matches no series.
	prom := kube.ScaleTrigger{Type: "prometheus", Metadata: map[string]string{"serverAddress": "http://prometheus.example.com", "query": `sum(rate(http_request_total{app="api"}[1m]))`, "threshold": "50", "ignoreNullValues": "false"}}
	f = only(t, Diagnose(kedaFailing(prom, "prometheus metrics 'prometheus' target may be lost, the result is empty")))
	expect(t, f, "KD498", "ScaledObject shop/worker", `ScaledObject worker's prometheus trigger's query (sum(rate(http_request_total{app="api"}[1m]))) matches no series`, "because the trigger sets ignoreNullValues to false")
	if !strings.Contains(f.Fix, "Run the query in Prometheus") {
		t.Errorf("fix %q", f.Fix)
	}
	// One that returns several series, and one Prometheus does not parse.
	f = only(t, Diagnose(kedaFailing(prom, "prometheus query sum(rate(http_requests_total[1m])) by (pod) returned multiple elements")))
	expect(t, f, "KD498", "ScaledObject shop/worker", "query returns more than one series, and KEDA scales on one number")
	expect(t, only(t, Diagnose(kedaFailing(prom, `prometheus query api returned error. status: 400 response: {"status":"error","errorType":"bad_data","error":"invalid parameter \"query\": 1:5: parse error"}`))),
		"KD498", "ScaledObject shop/worker", "the server answers 400: it rejects the request: for Prometheus, a query that does not parse")
}

func TestTriggerReadsAPortItsServiceDoesNotExpose(t *testing.T) {
	// KEDA v2.21.1's words, from the fault suite's cluster: a cluster IP drops what comes for a port it does not have.
	s := kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: dial tcp 10.96.14.2:6380: i/o timeout")
	s.Services[0].Spec.Type, s.Services[0].Spec.ExternalName, s.Services[0].Spec.ClusterIP = "", "", "10.96.14.2"
	s.Services[0].Spec.Ports = []kube.ServicePort{{Port: 6379, TargetPort: kube.IntOrString{Int: 6380}}}
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "redis.shop.svc.cluster.local:6380"
	var found *Finding
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD504" {
			found = &f
		}
	}
	if found == nil {
		t.Fatalf("no KD504 in %+v", Diagnose(s).Findings)
	}
	expect(t, *found, "KD504", "ScaledObject shop/worker", "ScaledObject worker's redis trigger reads redis.shop.svc.cluster.local:6380 (address), and Service redis exposes port 6379, not 6380, so KEDA's connection reaches nothing",
		"6380 is the port of the pods behind it (the Service's targetPort)", "KEDA says: connection to redis failed: dial tcp 10.96.14.2:6380: i/o timeout")
	if found.Fix != "Set address to redis.shop.svc.cluster.local:6379." || !strings.Contains(found.Evidence[1].Command, "kubectl get service redis -n shop") {
		t.Errorf("fix %q evidence %+v", found.Fix, found.Evidence)
	}
	// The right port, a headless Service (whose pods are reached on their own ports), and a URL on its scheme's port.
	for _, ok := range []func(){
		func() { s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "redis.shop.svc.cluster.local:6379" },
		func() {
			s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "redis.shop.svc.cluster.local:6380"
			s.Services[0].Spec.ClusterIP = "None"
		},
		func() {
			s.Services[0].Spec.ClusterIP = "10.96.14.2"
			s.Services[0].Spec.Ports = []kube.ServicePort{{Port: 80, TargetPort: kube.IntOrString{Int: 9090}}, {Port: 9093, TargetPort: kube.IntOrString{Int: 9093}}}
			s.ScaledObjects[0].Spec.Triggers[0] = kube.ScaleTrigger{Type: "prometheus", Metadata: map[string]string{"serverAddress": "http://redis.shop.svc", "query": "up", "threshold": "1"}}
		},
	} {
		ok()
		for _, f := range Diagnose(s).Findings {
			if f.Rule == "KD504" {
				t.Errorf("KD504 for a port that is right: %s", f.Cause)
			}
		}
	}
	// Several ports, none of them the one asked for.
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["serverAddress"] = "http://redis.shop.svc:9090"
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD504" {
			expect(t, f, "KD504", "ScaledObject shop/worker", "Service redis exposes ports 80, 9093, not 9090")
			if f.Fix != "Set the port in serverAddress to one Service redis exposes (80, 9093)." {
				t.Errorf("fix %q", f.Fix)
			}
			found = nil
		}
	}
	if found != nil {
		t.Errorf("no KD504 for a port of several: %+v", Diagnose(s).Findings)
	}
}

func TestPortOfAnAddress(t *testing.T) {
	for addr, want := range map[string]int32{"redis:6379": 6379, "redis.shop.svc": 0, "http://prometheus.shop.svc/x": 80, "https://prometheus.shop.svc": 443, "http://prometheus.shop.svc:9090/api?x=1:2": 9090,
		"amqp://u:p@rabbit.shop.svc:5672/vhost": 5672, "amqp://u:p@rabbit.shop.svc/vhost": 0, "kafka.shop.svc:port": 0} {
		if got := portOf(addr); got != want {
			t.Errorf("portOf(%q) = %d; want %d", addr, got, want)
		}
	}
}

func TestNetworkPolicyKeepsKEDAFromTheTriggersSource(t *testing.T) {
	// KEDA v2.21.1's words, from the fault suite's cluster: the same timeout as for a port the Service does not have.
	s := kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: dial tcp 10.96.14.2:6379: i/o timeout")
	s.Services[0].Spec.Type, s.Services[0].Spec.ExternalName, s.Services[0].Spec.ClusterIP = "", "", "10.96.14.2"
	s.Services[0].Spec.Selector = map[string]string{"app": "redis"}
	s.Services[0].Spec.Ports = []kube.ServicePort{{Port: 6379, TargetPort: kube.IntOrString{Int: 6379}}}
	redis := pod("redis-0", "")
	redis.Metadata.Labels = map[string]string{"app": "redis"}
	redis.Spec.Containers[0].Ports = []kube.ContainerPort{{ContainerPort: 6379}}
	s.Pods = []kube.Pod{redis}
	var np kube.NetworkPolicy
	np.Metadata = kube.ObjectMeta{Name: "redis-clients", Namespace: "shop"}
	np.Spec.PodSelector = kube.LabelSelector{MatchLabels: map[string]string{"app": "redis"}}
	np.Spec.PolicyTypes = []string{"Ingress"}
	np.Spec.Ingress = []kube.NetworkPolicyRule{{From: []kube.NetworkPolicyPeer{{PodSelector: &kube.LabelSelector{MatchLabels: map[string]string{"app": "worker"}}}}}}
	s.NetworkPolicies = []kube.NetworkPolicy{np}
	s.NamespaceObjects = []kube.Namespace{{Metadata: kube.ObjectMeta{Name: "shop", Labels: map[string]string{"kubernetes.io/metadata.name": "shop"}}},
		{Metadata: kube.ObjectMeta{Name: "keda", Labels: map[string]string{"kubernetes.io/metadata.name": "keda"}}}}
	find := func() *Finding {
		for _, f := range Diagnose(s).Findings {
			if f.Rule == "KD505" {
				return &f
			}
		}
		return nil
	}
	f := find()
	if f == nil {
		t.Fatalf("no KD505 in %+v", Diagnose(s).Findings)
	}
	expect(t, *f, "KD505", "ScaledObject shop/worker", "ScaledObject worker's redis trigger reads redis.shop.svc.cluster.local:6379 (address), and NetworkPolicy redis-clients admits to the pods of Service redis no traffic from another namespace.",
		"KEDA's operator, which does the reading, runs in namespace keda, so its connection is dropped", "KEDA says: connection to redis failed: dial tcp 10.96.14.2:6379: i/o timeout")
	if !strings.Contains(f.Fix, "kubernetes.io/metadata.name: keda") || !strings.Contains(f.Fix, "on port 6379") || !strings.Contains(f.Evidence[1].Command, "kubectl get networkpolicy redis-clients -n shop") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}
	// A rule that admits KEDA's namespace, one that admits every namespace, and an ipBlock, which may cover the
	// operator: no block is claimed.
	for _, peer := range []kube.NetworkPolicyPeer{
		{NamespaceSelector: &kube.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "keda"}}},
		{NamespaceSelector: &kube.LabelSelector{}},
		{IPBlock: &kube.IPBlock{CIDR: "10.0.0.0/8"}},
	} {
		s.NetworkPolicies[0].Spec.Ingress = []kube.NetworkPolicyRule{{From: []kube.NetworkPolicyPeer{peer}}}
		if f := find(); f != nil {
			t.Errorf("KD505 though %+v admits KEDA: %s", peer, f.Cause)
		}
	}
	// A namespace selector that does not match KEDA's namespace, and a deny-all policy, are blocks.
	s.NetworkPolicies[0].Spec.Ingress = []kube.NetworkPolicyRule{{From: []kube.NetworkPolicyPeer{{NamespaceSelector: &kube.LabelSelector{MatchLabels: map[string]string{"team": "shop"}}}}}}
	if find() == nil {
		t.Errorf("no KD505 for a selector that does not match KEDA's namespace")
	}
	s.NetworkPolicies[0].Spec.Ingress = nil
	if find() == nil {
		t.Errorf("no KD505 for a deny-all policy")
	}
	// The rule admits KEDA's namespace on another port only.
	s.NetworkPolicies[0].Spec.Ingress = []kube.NetworkPolicyRule{{From: []kube.NetworkPolicyPeer{{NamespaceSelector: &kube.LabelSelector{}}}, Ports: []kube.NetworkPolicyPort{{Port: &kube.IntOrString{Int: 9121}}}}}
	if find() == nil {
		t.Errorf("no KD505 for a rule on another port")
	}
	// KEDA is refused, not left without an answer: a policy drops, it does not refuse.
	s.ScaledObjects[0].Status.Conditions[0].Message = "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: dial tcp 10.96.14.2:6379: connect: connection refused"
	if f := find(); f != nil {
		t.Errorf("KD505 for a refused connection: %s", f.Cause)
	}
}

// kedaAtZero is namespace shop with Deployment api, which KEDA has scaled to zero through ScaledObject api (its
// queue is empty), Service api in front of it, and Deployment client, whose pod exits because the Service refuses it.
func kedaAtZero() *snapshot.Snapshot {
	s := snap()
	deployment(s, "api", 0, 0)
	s.Workloads[0].Spec.Template.Metadata.Labels = map[string]string{"app": "api"}
	deployment(s, "client", 1, 0)
	p := pod("client-rs-a", "client")
	crashed(&p, 1, "Error", 4)
	s.Pods = []kube.Pod{p}
	api := service("api", map[string]string{"app": "api"}, port(80))
	api.Spec.ClusterIP = "10.96.12.7"
	s.Services = []kube.Service{api}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: []string{"wget: can't connect to remote host (10.96.12.7): Connection refused"}}}
	var so kube.ScaledObject
	so.Metadata = kube.ObjectMeta{Name: "api", Namespace: "shop"}
	so.Spec.ScaleTargetRef.Name = "api"
	zero, five := int32(0), int32(5)
	so.Spec.MinReplicaCount, so.Spec.MaxReplicaCount = &zero, &five
	so.Spec.Triggers = []kube.ScaleTrigger{{Type: "metrics-api", Metadata: map[string]string{"url": "https://stats.example.com/api/queue", "valueLocation": "length", "targetValue": "10"}}}
	// KEDA v2.21.1's conditions on a ScaledObject it has scaled to zero, from the fault suite's cluster.
	so.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "True", Reason: "ScaledObjectReady", Message: "ScaledObject is defined correctly and is ready for scaling"},
		{Type: "Active", Status: "False", Reason: "ScalerNotActive", Message: "Scaling is not performed because triggers are not active"},
		{Type: "Fallback", Status: "False", Reason: "NoFallbackFound"}, {Type: "Paused", Status: "False"},
		{Type: "HPAActive", Status: "True", Reason: "ScalingDisabled", Message: "scaling is disabled since the replica count of the target is zero"}}
	so.Status.HPAName = "keda-hpa-api"
	s.ScaledObjects = []kube.ScaledObject{so}
	return s
}

func TestKEDAHoldsAWorkloadAtZeroWhileSomethingCallsIt(t *testing.T) {
	s := kedaAtZero()
	f := only(t, Diagnose(s))
	expect(t, f, "KD499", "ScaledObject shop/api", "KEDA holds Deployment api at zero replicas: ScaledObject api scales it between 0 and 5 on its metrics-api trigger, which is not active, so Service api has no pods and refuses the calls of Deployment client.",
		"a call to its Service does not wake it")
	if f.Severity != Critical || !strings.Contains(f.Fix, "set minReplicaCount to 1 on ScaledObject api") || !strings.Contains(f.Fix, "HTTP add-on") {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	// What it breaks: the workload, the caller and the caller's pod; the caller's own log line is in the evidence.
	var affects []string
	for _, a := range f.Affects {
		affects = append(affects, a.Kind+"/"+a.Name)
	}
	if strings.Join(affects, " ") != "Deployment/api Deployment/client Pod/client-rs-a" {
		t.Errorf("affects %v", affects)
	}
	logged := false
	for _, e := range f.Evidence {
		logged = logged || strings.Contains(e.Detail, "Connection refused")
	}
	if !logged || !strings.Contains(f.Evidence[0].What, "Active condition is False") {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// Nothing calls it: a workload at zero with an idle trigger is KEDA doing its job.
	s.Pods, s.Logs = nil, nil
	s.Workloads = s.Workloads[:2]
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
	// Two triggers, both idle.
	s = kedaAtZero()
	s.ScaledObjects[0].Spec.Triggers = append(s.ScaledObjects[0].Spec.Triggers, kube.ScaleTrigger{Type: "cron", Metadata: map[string]string{"timezone": "Etc/UTC", "start": "0 8 * * *", "end": "0 18 * * *", "desiredReplicas": "2"}})
	expect(t, only(t, Diagnose(s)), "KD499", "ScaledObject shop/api", "on its triggers, none of which is active")
	// A minimum of one: KEDA did not scale it to zero, someone else did, and the caller's finding stands.
	s = kedaAtZero()
	one := int32(1)
	s.ScaledObjects[0].Spec.MinReplicaCount = &one
	if f := Diagnose(s).Findings[0]; f.Rule != "KD124" {
		t.Errorf("%s %s", f.Rule, f.Cause)
	}
}

// idleReplicaCount: 0 takes the workload to zero while no trigger is active, whatever minReplicaCount says: KEDA
// holds it there all the same, and the way out is another field.
func TestKEDAHoldsAWorkloadAtItsIdleReplicaCount(t *testing.T) {
	s := kedaAtZero()
	zero, two := int32(0), int32(2)
	s.ScaledObjects[0].Spec.MinReplicaCount, s.ScaledObjects[0].Spec.IdleReplicaCount = &two, &zero
	f := only(t, Diagnose(s))
	expect(t, f, "KD499", "ScaledObject shop/api", "KEDA holds Deployment api at zero replicas: ScaledObject api sets idleReplicaCount 0, which takes it to zero while no trigger is active (it scales between 2 and 5 while one is), and its metrics-api trigger is not active, so Service api has no pods and refuses the calls of Deployment client.")
	if !strings.Contains(f.Fix, "remove idleReplicaCount from ScaledObject api") || strings.Contains(f.Fix, "set minReplicaCount to 1") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestScaledObjectPausedWithItsWorkloadAtZero(t *testing.T) {
	s := kedaAtZero()
	so := &s.ScaledObjects[0]
	one := int32(1)
	so.Spec.MinReplicaCount = &one
	so.Metadata.Annotations = map[string]string{"autoscaling.keda.sh/paused-replicas": "0"}
	// KEDA v2.21.1's conditions on a paused ScaledObject, from the fault suite's cluster.
	so.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "True", Reason: "ScaledObjectReady", Message: "ScaledObject is paused"}, {Type: "Active", Status: "Unknown"},
		{Type: "Fallback", Status: "False", Reason: "NoFallbackFound"}, {Type: "Paused", Status: "True", Reason: "ScaledObjectPaused", Message: "ScaledObject is paused"}}
	zero := int32(0)
	so.Status.PausedReplicaCount, so.Status.HPAName = &zero, ""
	f := only(t, Diagnose(s))
	expect(t, f, "KD500", "ScaledObject shop/api", `ScaledObject api is paused: its annotation autoscaling.keda.sh/paused-replicas: "0" holds Deployment api at that many replicas, whatever its triggers count, so Service api has no pods and refuses the calls of Deployment client`)
	if f.Severity != Critical || f.Fix != "Remove the annotation and KEDA scales Deployment api again: kubectl annotate scaledobject api -n shop autoscaling.keda.sh/paused-replicas-" {
		t.Errorf("%s fix %q", f.Severity, f.Fix)
	}
	// Paused where it was, which was zero.
	so.Metadata.Annotations = map[string]string{"autoscaling.keda.sh/paused": "true"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD500", "ScaledObject shop/api", `its annotation autoscaling.keda.sh/paused: "true" holds Deployment api where it was when the pause began, at zero replicas`)
	if !strings.HasSuffix(f.Fix, "autoscaling.keda.sh/paused-") {
		t.Errorf("fix %q", f.Fix)
	}
	// Paused, and nothing calls the workload: someone's decision, and no finding.
	s.Pods, s.Logs = nil, nil
	s.Workloads = s.Workloads[:2]
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
}

func TestScaledObjectsWorkloadIsAlreadyScaledByAnHPA(t *testing.T) {
	// KEDA v2.21.1's words, from the fault suite's cluster.
	s := kedaWorker("ScaledObjectCheckFailed", `failed to update ScaledObject with scaledObjectName label: admission webhook "vscaledobject.kb.io" denied the request: the workload 'worker' of type 'apps/v1.Deployment' is already managed by the hpa 'worker-cpu'`)
	var h kube.HorizontalPodAutoscaler
	h.Metadata = kube.ObjectMeta{Name: "worker-cpu", Namespace: "shop"}
	h.Spec.ScaleTargetRef.Kind, h.Spec.ScaleTargetRef.Name, h.Spec.MaxReplicas = "Deployment", "worker", 6
	s.HPAs = []kube.HorizontalPodAutoscaler{h}
	f := only(t, Diagnose(s))
	expect(t, f, "KD501", "ScaledObject shop/worker", "ScaledObject worker and HPA worker-cpu both scale Deployment worker.", "so KEDA refuses the ScaledObject and scales nothing on its triggers; HPA worker-cpu goes on scaling the Deployment",
		"KEDA says: admission webhook")
	if !strings.Contains(f.Fix, "delete HPA worker-cpu") || !strings.Contains(f.Fix, "transfer-hpa-ownership") || len(f.Evidence) != 2 || !strings.Contains(f.Evidence[1].Command, "kubectl get hpa worker-cpu -n shop") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}
	// The other HPA reads no metrics: then nothing scales the workload, and saying the HPA goes on would be wrong.
	s.HPAs[0].Status.Conditions = []kube.Condition{{Type: "ScalingActive", Status: "False", Reason: "FailedGetResourceMetric", Message: "the server could not find the requested resource (get pods.metrics.k8s.io)"}}
	said := false
	for _, f := range Diagnose(s).Findings {
		said = said || f.Rule == "KD501" && strings.Contains(f.Cause, "HPA worker-cpu cannot read its own metrics, so nothing scales the Deployment")
	}
	if !said {
		t.Errorf("findings %+v", Diagnose(s).Findings)
	}
	// Before KEDA has said so, the two objects are enough.
	s = kedaWorker("", "")
	s.HPAs = []kube.HorizontalPodAutoscaler{h}
	expect(t, only(t, Diagnose(s)), "KD501", "ScaledObject shop/worker", "ScaledObject worker and HPA worker-cpu both scale Deployment worker")
	// KEDA's own HPA for the ScaledObject is no second autoscaler, by the name in the status or by its owner.
	s.HPAs[0].Metadata.Name = "keda-hpa-worker"
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
	s.ScaledObjects[0].Status.HPAName = ""
	s.HPAs[0].Metadata.OwnerReferences = []kube.OwnerReference{{Kind: "ScaledObject", Name: "worker", Controller: yes()}}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
	// An HPA on another workload is none of the ScaledObject's business.
	s.HPAs[0].Metadata.OwnerReferences = nil
	s.HPAs[0].Spec.ScaleTargetRef.Name = "api"
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD501" {
			t.Errorf("KD501 for an HPA on another workload: %s", f.Cause)
		}
	}
}

func TestKEDACannotScaleOnATrigger(t *testing.T) {
	// A connection that reached no server, to a Service whose pods are not ready.
	s := kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: dial tcp 10.96.14.2:6379: connect: connection refused")
	s.Services[0].Spec.Type, s.Services[0].Spec.ExternalName, s.Services[0].Spec.ClusterIP = "", "", "10.96.14.2"
	s.Services[0].Spec.Selector = map[string]string{"app": "redis"}
	s.Services[0].Spec.Ports = []kube.ServicePort{{Port: 6379, TargetPort: kube.IntOrString{Int: 6379}}}
	redis := pod("redis-0", "")
	redis.Metadata.Labels = map[string]string{"app": "redis"}
	redis.Status.Conditions = []kube.Condition{{Type: "PodScheduled", Status: "True"}, {Type: "Ready", Status: "False"}}
	redis.Status.ContainerStatuses[0].Ready = false
	s.Pods = []kube.Pod{redis}
	var found *Finding
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD502" {
			found = &f
		}
	}
	if found == nil {
		t.Fatalf("no KD502 in %+v", Diagnose(s).Findings)
	}
	expect(t, *found, "KD502", "ScaledObject shop/worker", "ScaledObject worker's redis trigger reads redis.shop.svc.cluster.local:6379 (address), and Service redis has no ready pods (it selects 1 pods and none is ready), so KEDA reaches no server and scales nothing on it",
		"KEDA says: connection to redis failed: dial tcp 10.96.14.2:6379: connect: connection refused")
	// A server outside the cluster that cannot be reached.
	s = kedaWorker("ScaledObjectCheckFailed", "failed to ensure HPA is correctly created for ScaledObject: connection to redis failed: dial tcp 203.0.113.9:6379: connect: no route to host")
	s.ScaledObjects[0].Spec.Triggers[0].Metadata["address"] = "redis.internal.example.com:6379"
	f := only(t, Diagnose(s))
	expect(t, f, "KD502", "ScaledObject shop/worker", "KEDA cannot reach the server ScaledObject worker's redis trigger reads, so it scales nothing on it", "no route to host")
	if !strings.Contains(f.Fix, "from a pod of KEDA's namespace") {
		t.Errorf("fix %q", f.Fix)
	}
	// A queue nobody has declared: RabbitMQ answers, and KEDA's error reads like a broker's fault.
	s = kedaFailing(kube.ScaleTrigger{Type: "rabbitmq", Metadata: map[string]string{"protocol": "amqp", "queueName": "incoming", "mode": "QueueLength", "value": "5"}},
		`error inspecting RabbitMQ: Exception (404) Reason: "NOT_FOUND - no queue 'incoming' in vhost 'orders'"`)
	f = only(t, Diagnose(s))
	expect(t, f, "KD502", "ScaledObject shop/worker", "RabbitMQ has no queue incoming in vhost orders, which ScaledObject worker's rabbitmq trigger counts, so KEDA scales nothing on it")
	if !strings.HasPrefix(f.Fix, "Declare the queue before KEDA counts it") {
		t.Errorf("fix %q", f.Fix)
	}
	// Anything else KEDA says is quoted.
	s = kedaFailing(kube.ScaleTrigger{Type: "kafka", Metadata: map[string]string{"bootstrapServers": "kafka.example.com:9092", "consumerGroup": "orders", "topic": "orders", "lagThreshold": "50"}},
		"error listing consumer group offsets: kafka server: The group coordinator is not available")
	f = only(t, Diagnose(s))
	expect(t, f, "KD502", "ScaledObject shop/worker", "KEDA cannot scale on ScaledObject worker's kafka trigger, so it scales nothing on it; KEDA says: error listing consumer group offsets: kafka server: The group coordinator is not available")
	if !strings.Contains(f.Fix, "kubectl logs -n keda deploy/keda-operator") {
		t.Errorf("fix %q", f.Fix)
	}
	// A ScaledJob that KEDA could not set up starts no Jobs.
	var sj kube.ScaledJob
	sj.Metadata = kube.ObjectMeta{Name: "resize", Namespace: "shop"}
	sj.Spec.Triggers = []kube.ScaleTrigger{{Type: "aws-sqs-queue", Metadata: map[string]string{"queueURL": "https://sqs.eu-west-1.amazonaws.com/000000000000/images", "awsRegion": "eu-west-1"}}}
	sj.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "False", Reason: "ScaledJobCheckFailed", Message: "Failed to ensure ScaledJob is correctly created"}}
	s = snap()
	s.ScaledJobs = []kube.ScaledJob{sj}
	f = only(t, Diagnose(s))
	expect(t, f, "KD502", "ScaledJob shop/resize", "KEDA cannot scale on ScaledJob resize's aws-sqs-queue trigger, so it starts no Job for it; KEDA says: Failed to ensure ScaledJob is correctly created")
}

func TestHPAsThatKEDAMadeAreJudgedAsKEDAs(t *testing.T) {
	// KEDA has scaled the workload to zero, and its HPA says ScalingDisabled, as every HPA at zero does: by design.
	s := kedaAtZero()
	s.Pods, s.Logs = nil, nil
	s.Workloads = s.Workloads[:2]
	var h kube.HorizontalPodAutoscaler
	h.Metadata = kube.ObjectMeta{Name: "keda-hpa-api", Namespace: "shop", OwnerReferences: []kube.OwnerReference{{Kind: "ScaledObject", Name: "api", Controller: yes()}}}
	h.Spec.ScaleTargetRef.Kind, h.Spec.ScaleTargetRef.Name, h.Spec.MaxReplicas = "Deployment", "api", 5
	h.Status.Conditions = []kube.Condition{{Type: "AbleToScale", Status: "True", Reason: "SucceededGetScale"},
		{Type: "ScalingActive", Status: "False", Reason: "ScalingDisabled", Message: "scaling is disabled since the replica count of the target is zero"}}
	s.HPAs = []kube.HorizontalPodAutoscaler{h}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
	// The same HPA made by hand is switched off for good.
	s.HPAs[0].Metadata.OwnerReferences, s.HPAs[0].Metadata.Name = nil, "api"
	s.ScaledObjects = nil
	expect(t, only(t, Diagnose(s)), "KD290", "HorizontalPodAutoscaler shop/api", "an HPA leaves a workload at zero alone")
	// A trigger fails, so KEDA's HPA cannot read its metric: one finding, the ScaledObject's, which says why.
	// KEDA v2.21.1's and the HPA controller's words, from the fault suite's cluster.
	s = kedaFailing(kube.ScaleTrigger{Type: "metrics-api", Metadata: map[string]string{"url": "http://stats.example.com/api/queue", "valueLocation": "length", "targetValue": "10"}},
		"error requesting metrics endpoint: /api/queue: api returned 404")
	h.Metadata = kube.ObjectMeta{Name: "keda-hpa-worker", Namespace: "shop"}
	h.Spec.ScaleTargetRef.Name = "worker"
	h.Status.Conditions = []kube.Condition{{Type: "AbleToScale", Status: "True", Reason: "SucceededGetScale"},
		{Type: "ScalingActive", Status: "False", Reason: "FailedGetExternalMetric", Message: "the HPA was unable to compute the replica count: unable to get external metric shop/s0-metric-api-length/&LabelSelector{MatchLabels:map[string]string{scaledobject.keda.sh/name: worker,},MatchExpressions:[]LabelSelectorRequirement{},}: unable to fetch metrics from external metrics API: rpc error: code = Unknown desc = error when getting metric values"}}
	s.HPAs = []kube.HorizontalPodAutoscaler{h}
	expect(t, only(t, Diagnose(s)), "KD498", "ScaledObject shop/worker", "the server answers 404")
	// KEDA says the triggers work and the HPA still cannot read them: KEDA's metrics server is where to look.
	s = kedaWorker("", "")
	s.HPAs = []kube.HorizontalPodAutoscaler{h}
	f := only(t, Diagnose(s))
	expect(t, f, "KD176", "HorizontalPodAutoscaler shop/keda-hpa-worker", "HPA keda-hpa-worker, which KEDA made for ScaledObject worker, cannot read the metrics KEDA serves it, though KEDA reports the ScaledObject's triggers as working")
	if !strings.Contains(f.Fix, "keda-metrics-apiserver") || !strings.Contains(f.Evidence[len(f.Evidence)-1].Command, "v1beta1.external.metrics.k8s.io") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}
	// At its maximum: the limit to raise is the ScaledObject's.
	s.HPAs[0].Status.Conditions = []kube.Condition{{Type: "ScalingActive", Status: "True", Reason: "ValidMetricFound"},
		{Type: "ScalingLimited", Status: "True", Reason: "TooManyReplicas", Message: "the desired replica count is more than the maximum replica count"}}
	s.HPAs[0].Status.CurrentReplicas = 5
	f = only(t, Diagnose(s))
	expect(t, f, "KD177", "HorizontalPodAutoscaler shop/keda-hpa-worker", "the HPA is KEDA's, made for ScaledObject worker, whose maxReplicaCount is the limit")
	if !strings.Contains(f.Fix, "Raise maxReplicaCount on ScaledObject worker") || !strings.Contains(f.Fix, "a change made to the HPA itself is undone") {
		t.Errorf("fix %q", f.Fix)
	}
}

// kedaUntended is ScaledObject worker as the API server holds it when no operator has reconciled it: no status.
func kedaUntended() *snapshot.Snapshot {
	s := kedaWorker("", "")
	s.ScaledObjects[0].Status.Conditions = nil
	s.ScaledObjects[0].Status.HPAName = ""
	return s
}

// kedaOperator adds KEDA's namespace and, when phase is not "", its operator's pod.
func kedaOperator(s *snapshot.Snapshot, phase string, ready bool) {
	s.Namespaces = []string{"shop", "keda"}
	s.NamespaceObjects = append(s.NamespaceObjects, kube.Namespace{Metadata: kube.ObjectMeta{Name: "shop"}}, kube.Namespace{Metadata: kube.ObjectMeta{Name: "keda"}})
	if phase == "" {
		return
	}
	p := kube.Pod{Metadata: kube.ObjectMeta{Name: "keda-operator-7d9c5b6f4-x2x8k", Namespace: "keda", Labels: map[string]string{"app": "keda-operator"}, CreationTimestamp: t0.Add(-time.Hour)}}
	p.Status.Phase = phase
	status := "False"
	if ready {
		status = "True"
	}
	p.Status.Conditions = []kube.Condition{{Type: "Ready", Status: status}}
	s.Pods = append(s.Pods, p)
}

func TestScaledObjectThatKEDAHasNotPickedUp(t *testing.T) {
	s := kedaUntended()
	f := only(t, Diagnose(s))
	if f.Rule != "KD506" || f.Object != (kube.Ref{Kind: "ScaledObject", Namespace: "shop", Name: "worker"}) || f.Severity != Warning {
		t.Errorf("object %v, severity %v", f.Object, f.Severity)
	}
	for _, want := range []string{"created 30m0s ago", "no status", "Deployment worker stays at its 1 replicas"} {
		if !strings.Contains(f.Cause, want) {
			t.Errorf("cause lacks %q: %s", want, f.Cause)
		}
	}
	if !strings.Contains(f.Fix, "WATCH_NAMESPACE") || !strings.Contains(f.Fix, "app=keda-operator") {
		t.Errorf("fix: %s", f.Fix)
	}

	// The operator sets its conditions seconds after the object is made: a new one is not yet a finding.
	s = kedaUntended()
	s.ScaledObjects[0].Metadata.CreationTimestamp = t0.Add(-30 * time.Second)
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("a ScaledObject 30 seconds old: %+v", r.Findings)
	}
}

func TestScaledObjectWithoutAStatusThatKEDAHasSeen(t *testing.T) {
	// The fault suite's cluster: an HPA was added a moment after the ScaledObject, and KEDA's webhook refused every
	// update the operator tried, the status's among them.
	s := kedaUntended()
	var h kube.HorizontalPodAutoscaler
	h.Metadata = kube.ObjectMeta{Name: "worker-cpu", Namespace: "shop"}
	h.Spec.ScaleTargetRef.Kind, h.Spec.ScaleTargetRef.Name, h.Spec.MaxReplicas = "Deployment", "worker", 5
	s.HPAs = []kube.HorizontalPodAutoscaler{h}
	expect(t, only(t, Diagnose(s)), "KD501", "ScaledObject shop/worker", "ScaledObject worker and HPA worker-cpu both scale Deployment worker")
	// An event of the operator's on the object: whatever keeps the status away, the operator has seen it.
	s = kedaUntended()
	s.Events = append(s.Events, event("ScaledObject", "worker", "KEDAScalerInfo", "PollingInterval is configured but is not relevant for scaling.", time.Minute))
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD506" {
			t.Errorf("the operator wrote an event on it: %s", f.Cause)
		}
	}
}

func TestScaledObjectNotPickedUpSaysWhatTheOperatorDoes(t *testing.T) {
	for _, tc := range []struct {
		name, phase string
		ready       bool
		cause, fix  string
	}{
		{"operator watches other namespaces", "Running", true, "does not watch namespace shop", "Add shop to the operator's WATCH_NAMESPACE"},
		{"operator down", "Pending", false, "KEDA's operator is not running: keda-operator-7d9c5b6f4-x2x8k (Pending, not ready)", "Get KEDA's operator running"},
		{"no operator", "", false, "namespace keda has no operator pod", "Install KEDA's operator"},
	} {
		s := kedaUntended()
		kedaOperator(s, tc.phase, tc.ready)
		var f *Finding
		r := Diagnose(s)
		for i := range r.Findings {
			if r.Findings[i].Rule == "KD506" {
				f = &r.Findings[i]
			}
		}
		if f == nil {
			t.Errorf("%s: no KD506 in %+v", tc.name, r.Findings)
			continue
		}
		if !strings.Contains(f.Cause, tc.cause) || !strings.Contains(f.Fix, tc.fix) {
			t.Errorf("%s: cause %q, fix %q", tc.name, f.Cause, f.Fix)
		}
	}
}

func TestScaledJobThatKEDAHasNotPickedUp(t *testing.T) {
	s := snap()
	var sj kube.ScaledJob
	sj.Metadata = kube.ObjectMeta{Name: "resize", Namespace: "shop", CreationTimestamp: t0.Add(-10 * time.Minute)}
	sj.Spec.Triggers = []kube.ScaleTrigger{{Type: "redis", Metadata: map[string]string{"address": "redis.internal.example.com:6379", "listName": "jobs"}}}
	s.ScaledJobs = []kube.ScaledJob{sj}
	f := only(t, Diagnose(s))
	if f.Rule != "KD506" || f.Title != "KEDA has not picked up the ScaledJob" || !strings.Contains(f.Cause, "no Job is started") {
		t.Errorf("title %q, cause %q", f.Title, f.Cause)
	}
}
