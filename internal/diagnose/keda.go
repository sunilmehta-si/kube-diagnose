package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// KEDA's resources, as kubectl names them.
const (
	resScaledObject       = "scaledobjects.keda.sh"
	resScaledJob          = "scaledjobs.keda.sh"
	resTriggerAuth        = "triggerauthentications.keda.sh"
	resClusterTriggerAuth = "clustertriggerauthentications.keda.sh"
)

// scaled is one KEDA ScaledObject or ScaledJob, with what the rules read about it.
type scaled struct {
	ix  *index
	obj kube.Ref
	ns  string
	// so is the ScaledObject; nil for a ScaledJob.
	so       *kube.ScaledObject
	sj       *kube.ScaledJob
	triggers []kube.ScaleTrigger
	conds    []kube.Condition
	// target is the workload a ScaledObject scales, when the snapshot has it.
	target *kube.Workload
	// said is what KEDA last said went wrong, and saidEv where it said so; "" when KEDA reports no failure now.
	said   string
	saidEv Evidence
}

// kedaRules are tried in order on each ScaledObject and ScaledJob; the first that applies is its finding.
var kedaRules = []func(*scaled) *Finding{
	// An HPA on the same workload comes first: KEDA's webhook then refuses the operator's own writes to the ScaledObject,
	// its status with them, which looks as if the operator had not seen it.
	scaleTargetHasHPA,
	untended,
	scaleTargetMissing,
	scaleTargetNotScalable,
	triggerAuthMissing,
	triggerAuthSourceMissing,
	triggerEnvMissing,
	triggerSettingsInvalid,
	triggerSourceMissing,
	triggerSourceShortName,
	triggerSourcePort,
	triggerSourceBehindPolicy,
	triggerCredentialsRefused,
	triggerSourceAnswersNothing,
	triggerFails,
}

// kedaFindings reports the ScaledObjects and ScaledJobs that KEDA cannot scale, and those it holds where their
// workload does no work.
func kedaFindings(ix *index) []Finding {
	var all []*scaled
	for i := range ix.s.ScaledObjects {
		so := &ix.s.ScaledObjects[i]
		k := &scaled{ix: ix, obj: so.Ref(), ns: so.Metadata.Namespace, so: so, triggers: so.Spec.Triggers, conds: so.Status.Conditions}
		k.target = ix.workloads[kube.Ref{Kind: so.TargetKind(), Namespace: k.ns, Name: so.Spec.ScaleTargetRef.Name}]
		all = append(all, k)
	}
	for i := range ix.s.ScaledJobs {
		sj := &ix.s.ScaledJobs[i]
		all = append(all, &scaled{ix: ix, obj: sj.Ref(), ns: sj.Metadata.Namespace, sj: sj, triggers: sj.Spec.Triggers, conds: sj.Status.Conditions})
	}
	var out []Finding
	for _, k := range all {
		k.listen()
		for _, rule := range kedaRules {
			if f := rule(k); f != nil {
				out = append(out, *f)
				break
			}
		}
	}
	return out
}

// kedaPrefixes are what KEDA puts before the error itself in a Ready condition's message.
var kedaPrefixes = []string{
	"failed to ensure HPA is correctly created for ScaledObject: ",
	"ScaledObject doesn't have correct scaleTargetRef specification: ",
	"failed to update ScaledObject with scaledObjectName label: ",
}

// failing reports whether KEDA says, now, that it cannot scale on the object's triggers: its Ready condition is not
// True, a trigger runs on the fallback, or a metric's health is Failing. An event alone is not enough: KEDA sends one
// for a read that failed once, while the source was still starting.
func (k *scaled) failing() bool {
	if c, ok := kube.FindCondition(k.conds, "Ready"); ok && c.Status != "True" && c.Reason != "" {
		return true
	}
	if c, ok := kube.FindCondition(k.conds, "Fallback"); ok && c.Status == "True" {
		return true
	}
	if k.so != nil {
		for _, h := range k.so.Status.Health {
			if h.Status == "Failing" {
				return true
			}
		}
	}
	return false
}

// listen finds what KEDA last said went wrong. The Ready condition carries the error itself when KEDA could not set
// the object up; when a trigger fails later the condition only says that one does, and the error is in the newest
// KEDAScalerFailed event.
func (k *scaled) listen() {
	if !k.failing() {
		return
	}
	res := resScaledObject
	if k.sj != nil {
		res = resScaledJob
	}
	if c, ok := kube.FindCondition(k.conds, "Ready"); ok && c.Status == "False" && strings.HasSuffix(c.Reason, "CheckFailed") {
		msg := c.Message
		for _, p := range kedaPrefixes {
			msg = strings.TrimPrefix(msg, p)
		}
		if msg != c.Message {
			k.said = msg
			k.saidEv = Evidence{Object: k.obj, What: "KEDA's Ready condition is False, reason " + c.Reason, Detail: c.Message,
				Command: cmdGet(res, k.ns, k.obj.Name, `{.status.conditions[?(@.type=="Ready")]}`)}
			return
		}
	}
	if evs := k.ix.eventsFor(k.obj, "KEDAScalerFailed"); len(evs) > 0 {
		k.said = evs[0].Message
		k.saidEv = Evidence{Object: k.obj, What: "KEDA's newest KEDAScalerFailed event on the " + k.obj.Kind, Detail: evs[0].Message, Command: cmdEvents(k.obj)}
		return
	}
	if c, ok := kube.FindCondition(k.conds, "Ready"); ok && c.Status != "True" {
		k.said = c.Message
		k.saidEv = Evidence{Object: k.obj, What: "KEDA's Ready condition is " + c.Status + ", reason " + c.Reason, Detail: c.Message,
			Command: cmdGet(res, k.ns, k.obj.Name, `{.status.conditions[?(@.type=="Ready")]}`)}
	}
}

// name is the object in a sentence: "ScaledObject worker".
func (k *scaled) name() string { return k.obj.Kind + " " + k.obj.Name }

// scales is what the object scales, in a sentence: "Deployment worker", or "its Jobs" for a ScaledJob.
func (k *scaled) scales() string {
	if k.so == nil {
		return "its Jobs"
	}
	return k.so.TargetKind() + " " + k.so.Spec.ScaleTargetRef.Name
}

// finding makes the object's finding, with what KEDA said as its first evidence.
func (k *scaled) finding(rule, title string, sev Severity, cause, fix string, more ...Evidence) *Finding {
	var ev []Evidence
	if k.said != "" {
		ev = append(ev, k.saidEv)
	}
	f := &Finding{Rule: rule, Title: title, Severity: sev, Object: k.obj, Cause: cause, Evidence: append(ev, more...), Fix: fix}
	if k.target != nil {
		f.Affects = []kube.Ref{k.target.Ref()}
	}
	return f
}

// kedaPickedUpAfter is how old a ScaledObject without a status must be before that is a finding. KEDA's operator
// writes its conditions on the first pass, seconds after the object is created.
const kedaPickedUpAfter = 2 * time.Minute

// untended is KD506: KEDA has written no condition on the object, minutes after it was created. The operator sets
// all of them (Ready, Active, Fallback, Paused) on its first pass, whatever it finds, so it has not seen the object:
// it is not running, or it watches other namespaces. Nothing else on the object means anything until it has. An event
// on the object is the operator's, so with one it has seen the object, status or not.
func untended(k *scaled) *Finding {
	created := k.created()
	if len(k.conds) > 0 || created.IsZero() || k.ix.s.CollectedAt.Sub(created) < kedaPickedUpAfter || len(k.ix.eventsFor(k.obj)) > 0 {
		return nil
	}
	age := k.ix.s.CollectedAt.Sub(created).Round(time.Minute)
	res := resScaledObject
	if k.sj != nil {
		res = resScaledJob
	}
	cause := fmt.Sprintf("%s was created %s ago and KEDA has written no status on it. KEDA's operator sets the object's conditions on its first pass, within seconds and whatever it finds, so the operator has not seen the %s and scales nothing for it: %s",
		k.name(), age, k.obj.Kind, k.unscaled())
	fix := "Check that KEDA's operator runs: kubectl get pods -A -l app=keda-operator. If it does, read its WATCH_NAMESPACE variable, which limits it to the namespaces it lists (empty means all), and its log for this " + k.obj.Kind + "."
	ev := []Evidence{{Object: k.obj, What: fmt.Sprintf("%s has no status.conditions, %s after its creation", k.name(), age), Command: cmdGet(res, k.ns, k.obj.Name, `{.status}`)}}
	if ns, _, known := k.kedaNamespace(); known && k.ix.nsRead(ns) {
		var ready, not []string
		for _, p := range k.ix.s.Pods {
			if p.Metadata.Namespace != ns || p.Metadata.Labels["app"] != "keda-operator" {
				continue
			}
			if p.Ready() {
				ready = append(ready, p.Metadata.Name)
			} else {
				not = append(not, p.Metadata.Name+" ("+p.Status.Phase+", not ready)")
			}
		}
		sort.Strings(not)
		podsEv := Evidence{Object: kube.Ref{Kind: "Pod", Namespace: ns, Name: "*"}, Command: kubectl("get", "pods", "-n", ns, "-l", "app=keda-operator")}
		switch {
		case len(ready) > 0:
			cause += "; KEDA's operator is running, so it does not watch namespace " + k.ns
			fix = "Add " + k.ns + " to the operator's WATCH_NAMESPACE (kubectl get deployment keda-operator -n " + ns + " -o jsonpath='{.spec.template.spec.containers[0].env}'), or empty it to watch every namespace; the operator's log says what it watches when it starts."
			podsEv.What = "KEDA's operator is ready: " + strings.Join(ready, ", ")
		case len(not) > 0:
			cause += "; KEDA's operator is not running: " + strings.Join(not, ", ")
			fix = "Get KEDA's operator running: the finding on its pod says what stops it (kubectl describe pod -n " + ns + " -l app=keda-operator). It takes up the " + k.obj.Kind + " once it is back."
			podsEv.What = "KEDA's operator has no ready pod: " + strings.Join(not, ", ")
		default:
			cause += "; namespace " + ns + " has no operator pod, though the cluster serves KEDA's API: the CustomResourceDefinitions are installed and the operator is not"
			fix = "Install KEDA's operator (its manifests put Deployment keda-operator in " + ns + "), or, if it runs in another namespace, check its pods there."
			podsEv.What = "no pod labelled app=keda-operator in " + ns
		}
		ev = append(ev, podsEv)
	}
	return k.finding("KD506", "KEDA has not picked up the "+k.obj.Kind, Warning, cause, fix, ev...)
}

// created is when the object was made.
func (k *scaled) created() time.Time {
	if k.so != nil {
		return k.so.Metadata.CreationTimestamp
	}
	return k.sj.Metadata.CreationTimestamp
}

// unscaled says what follows for the workload when nothing scales it, to end a cause with.
func (k *scaled) unscaled() string {
	if k.so == nil {
		return "no Job is started, whatever its triggers read"
	}
	if k.target != nil {
		return fmt.Sprintf("%s stays at its %d replicas, whatever its triggers read", k.scales(), k.target.Desired())
	}
	return k.scales() + " stays as it is, whatever its triggers read"
}

// workloadResource is the resource kubectl lists a workload kind under, for the kinds the snapshot holds.
var workloadResource = map[string]string{"Deployment": "deployments.apps", "StatefulSet": "statefulsets.apps"}

// reKedaNotFound is the API server's answer KEDA quotes when the workload it should scale is not there.
var reKedaNotFound = regexp.MustCompile(`^\S+ "([^"]+)" not found$`)

// scaleTargetMissing is KD490: the ScaledObject's scaleTargetRef names a workload the namespace does not have, so
// KEDA makes no HPA and scales nothing. KEDA says so itself; where it has not yet, the snapshot's own list of
// Deployments or StatefulSets does.
func scaleTargetMissing(k *scaled) *Finding {
	if k.so == nil || k.target != nil {
		return nil
	}
	kind, name := k.so.TargetKind(), k.so.Spec.ScaleTargetRef.Name
	res, held := workloadResource[kind]
	said := reKedaNotFound.MatchString(k.said)
	listed := held && k.ix.read(res) && k.ix.nsRead(k.ns)
	if name == "" || !said && !listed {
		return nil
	}
	var have []string
	for ref := range k.ix.workloads {
		if ref.Kind == kind && ref.Namespace == k.ns {
			have = append(have, ref.Name)
		}
	}
	sort.Strings(have)
	cause := fmt.Sprintf("%s scales %s %s, and namespace %s has no %s of that name, so KEDA makes no HPA for it and scales nothing", k.name(), kind, name, k.ns, kind)
	fix := fmt.Sprintf("Set spec.scaleTargetRef.name of %s to the %s it should scale, or create %s %s.", k.name(), kind, kind, name)
	what := fmt.Sprintf("namespace %s has no %ss", k.ns, kind)
	if len(have) > 0 {
		what = fmt.Sprintf("the namespace's %ss: %s", kind, strings.Join(have, ", "))
	}
	if near := nearestName(name, have); near != "" {
		cause += fmt.Sprintf("; there is a %s %s, which is probably the one meant", kind, near)
		fix = fmt.Sprintf("Set spec.scaleTargetRef.name of %s to %s.", k.name(), near)
	} else if len(have) == 1 {
		cause += fmt.Sprintf("; the namespace's only %s is %s", kind, have[0])
	}
	list := Evidence{Object: kube.Ref{Kind: kind, Namespace: k.ns, Name: "*"}, What: what, Command: kubectl("get", strings.ToLower(kind)+"s", "-n", k.ns)}
	if !held {
		return k.finding("KD490", "ScaledObject scales a workload that does not exist", Warning, cause, fix)
	}
	return k.finding("KD490", "ScaledObject scales a workload that does not exist", Warning, cause, fix, list)
}

// unscalable are the kinds that have no scale subresource, and why not.
var unscalable = map[string]string{
	"DaemonSet": "it runs one pod on each node, not a number of replicas",
	"Job":       "it runs to completion, with the pods its parallelism and completions say",
	"CronJob":   "it starts Jobs on a schedule",
	"Pod":       "it is one pod",
}

// scaleTargetNotScalable is KD491: the ScaledObject's scaleTargetRef names a kind KEDA cannot scale. KEDA scales
// through the scale subresource, which Deployments, StatefulSets and the custom resources that declare one have; a
// DaemonSet has none, and a kind the cluster does not serve has nothing at all.
func scaleTargetNotScalable(k *scaled) *Finding {
	if k.so == nil {
		return nil
	}
	const title = "ScaledObject's target is of a kind that cannot be scaled"
	kind, name := k.so.TargetKind(), k.so.Spec.ScaleTargetRef.Name
	noScale := false
	for _, e := range k.ix.eventsFor(k.obj, "ScaledObjectCheckFailed") {
		noScale = noScale || strings.Contains(e.Message, "doesn't expose /scale subresource")
	}
	if why, ok := unscalable[kind]; ok {
		cause := fmt.Sprintf("%s scales %s %s, and a %s has no scale subresource (%s), so KEDA cannot scale it and makes no HPA", k.name(), kind, name, kind, why)
		fix := fmt.Sprintf("Run the pods as a Deployment or StatefulSet and point %s at that. For work that should run as Jobs, one for each event, use a ScaledJob in place of the ScaledObject.", k.name())
		if kind == "DaemonSet" {
			fix = fmt.Sprintf("Run the pods as a Deployment (with a topology spread or anti-affinity, if they should stay on separate nodes) and point %s at it; a DaemonSet's size is the number of nodes, which nothing scales.", k.name())
		}
		return k.finding("KD491", title, Warning, cause, fix)
	}
	if strings.Contains(k.said, "no matches for kind") {
		api := k.so.Spec.ScaleTargetRef.APIVersion
		if api == "" {
			api = "apps/v1"
		}
		cause := fmt.Sprintf("%s scales %s %s of %s, and the cluster serves no such kind, so KEDA cannot scale it and makes no HPA: %s", k.name(), kind, name, api, clip(k.said, 200))
		fix := fmt.Sprintf("Correct spec.scaleTargetRef of %s: apiVersion and kind as kubectl api-resources lists them (apps/v1 Deployment, apps/v1 StatefulSet, argoproj.io/v1alpha1 Rollout). If the kind is a custom resource, install its CRD.", k.name())
		return k.finding("KD491", title, Warning, cause, fix)
	}
	if noScale || strings.Contains(k.said, "could not find the requested resource") && k.saidEv.What != "" && strings.Contains(k.saidEv.Detail, "scaleTargetRef") {
		cause := fmt.Sprintf("%s scales %s %s, and that kind has no scale subresource, so KEDA cannot scale it and makes no HPA", k.name(), kind, name)
		fix := fmt.Sprintf("Point %s at a Deployment, a StatefulSet, or a custom resource whose CRD declares the scale subresource (subresources.scale, with the paths of its replica counts).", k.name())
		return k.finding("KD491", title, Warning, cause, fix)
	}
	return nil
}

// triggerName is a trigger in a sentence: "redis trigger", or "redis trigger backlog" when it has a name.
func triggerName(t kube.ScaleTrigger) string {
	if t.Name != "" {
		return t.Type + " trigger " + t.Name
	}
	return t.Type + " trigger"
}

// authOf finds the TriggerAuthentication, or ClusterTriggerAuthentication, a trigger names. known is false when the
// snapshot cannot tell whether it exists: the list was not read.
func (k *scaled) authOf(t kube.ScaleTrigger) (auth *kube.TriggerAuthentication, known bool) {
	list, res, ns := k.ix.s.TriggerAuthentications, resTriggerAuth, k.ns
	if t.AuthKind() == "ClusterTriggerAuthentication" {
		list, res, ns = k.ix.s.ClusterTriggerAuthentications, resClusterTriggerAuth, ""
	}
	for i := range list {
		if list[i].Metadata.Name == t.AuthName() && list[i].Metadata.Namespace == ns {
			return &list[i], true
		}
	}
	return nil, k.ix.read(res) && (ns == "" || k.ix.nsRead(ns))
}

// andSaid ends a cause with the fallback the ScaledObject runs on, when it does, and with KEDA's own error, when it
// has reported one.
func (k *scaled) andSaid(cause string) string {
	if c, ok := kube.FindCondition(k.conds, "Fallback"); ok && c.Status == "True" && k.so != nil && k.so.Spec.Fallback != nil {
		cause += fmt.Sprintf("; the ScaledObject runs on its fallback, so KEDA holds %s at %d replicas whatever the load", k.scales(), k.so.Spec.Fallback.Replicas)
	}
	if k.said == "" {
		return cause
	}
	return cause + "; KEDA says: " + strings.TrimSuffix(clip(k.said, 220), ".")
}

// triggerAuthMissing is KD492: a trigger names a TriggerAuthentication that does not exist. KEDA logs that and
// runs the trigger without credentials, so what it reports is the source's refusal, not the missing object.
func triggerAuthMissing(k *scaled) *Finding {
	for _, t := range k.triggers {
		kind, name := t.AuthKind(), t.AuthName()
		if kind != "TriggerAuthentication" && kind != "ClusterTriggerAuthentication" {
			continue
		}
		if auth, known := k.authOf(t); auth != nil || !known {
			continue
		}
		where := "namespace " + k.ns
		list, other, otherList := k.ix.s.TriggerAuthentications, "ClusterTriggerAuthentication", k.ix.s.ClusterTriggerAuthentications
		res, resNS := resTriggerAuth, k.ns
		if kind == "ClusterTriggerAuthentication" {
			where, list, other, otherList = "the cluster", k.ix.s.ClusterTriggerAuthentications, "TriggerAuthentication", k.ix.s.TriggerAuthentications
			res, resNS = resClusterTriggerAuth, ""
		}
		var have []string
		for _, a := range list {
			if kind == "ClusterTriggerAuthentication" || a.Metadata.Namespace == k.ns {
				have = append(have, a.Metadata.Name)
			}
		}
		sort.Strings(have)
		cause := fmt.Sprintf("%s's %s takes its credentials from %s %s, and %s has no %s of that name, so KEDA runs the trigger without them", k.name(), triggerName(t), kind, name, where, kind)
		fix := fmt.Sprintf("Create %s %s, or set the trigger's authenticationRef.name to the one that exists.", kind, name)
		what := where + " has no " + kind + "s"
		if len(have) > 0 {
			what = fmt.Sprintf("the %ss of %s: %s", kind, where, strings.Join(have, ", "))
		}
		wrongKind := false
		for _, a := range otherList {
			wrongKind = wrongKind || a.Metadata.Name == name && (other == "ClusterTriggerAuthentication" || a.Metadata.Namespace == k.ns)
		}
		switch near := nearestName(name, have); {
		case wrongKind:
			cause += fmt.Sprintf("; there is a %s %s, and the reference says kind %s", other, name, kind)
			fix = fmt.Sprintf("Set the trigger's authenticationRef.kind to %s (without a kind, a reference means a TriggerAuthentication of the namespace).", other)
		case near != "":
			cause += fmt.Sprintf("; there is a %s %s, which is probably the one meant", kind, near)
			fix = fmt.Sprintf("Set authenticationRef.name of the %s of %s to %s.", triggerName(t), k.name(), near)
		case len(have) == 1:
			cause += fmt.Sprintf("; the only %s of %s is %s", kind, where, have[0])
		}
		return k.finding("KD492", "Trigger names a TriggerAuthentication that does not exist", Warning, k.andSaid(cause), fix,
			Evidence{Object: kube.Ref{Kind: kind, Namespace: map[bool]string{true: k.ns}[kind == "TriggerAuthentication"], Name: name}, What: what, Command: kubectl("get", res, "-n", resNS)})
	}
	return nil
}

// triggerAuthSourceMissing is KD493: the trigger's TriggerAuthentication reads a parameter from a Secret or
// ConfigMap the namespace does not have, or from a key the object does not have. KEDA logs that and runs the trigger
// without the parameter, so what it reports is the source's refusal. A ClusterTriggerAuthentication reads from
// KEDA's own namespace, which a scan of this one does not hold, so only a TriggerAuthentication is judged.
func triggerAuthSourceMissing(k *scaled) *Finding {
	for _, t := range k.triggers {
		if t.AuthKind() != "TriggerAuthentication" {
			continue
		}
		auth, _ := k.authOf(t)
		if auth == nil {
			continue
		}
		for _, src := range []struct {
			kind string
			refs []kube.AuthTargetRef
		}{{"secret", auth.Spec.SecretTargetRef}, {"configmap", auth.Spec.ConfigMapTargetRef}} {
			kind := kindName(src.kind)
			for _, ref := range src.refs {
				ks, exists, known := k.ix.keySet(src.kind, k.ns, ref.Name)
				if !known || exists && ks.Has(ref.Key) {
					continue
				}
				lead := fmt.Sprintf("TriggerAuthentication %s, which gives %s's %s its credentials, reads parameter %s from key %s of %s %s", auth.Metadata.Name, k.name(), triggerName(t), ref.Parameter, ref.Key, kind, ref.Name)
				authEv := Evidence{Object: kube.Ref{Kind: "TriggerAuthentication", Namespace: k.ns, Name: auth.Metadata.Name}, What: fmt.Sprintf("the TriggerAuthentication reads %s from %s %s, key %s", ref.Parameter, kind, ref.Name, ref.Key),
					Command: cmdGet(resTriggerAuth, k.ns, auth.Metadata.Name, "{.spec}")}
				if !exists {
					have := k.ix.objectNames(src.kind, k.ns)
					sort.Strings(have)
					cause := fmt.Sprintf("%s, and namespace %s has no %s %s, so KEDA runs the trigger without a %s", lead, k.ns, kind, ref.Name, ref.Parameter)
					fix := fmt.Sprintf("Create %s %s with key %s, or point TriggerAuthentication %s at the %s that holds the %s.", kind, ref.Name, ref.Key, auth.Metadata.Name, kind, ref.Parameter)
					if near := nearestName(ref.Name, have); near != "" {
						cause += fmt.Sprintf("; there is a %s %s, which is probably the one meant", kind, near)
						fix = fmt.Sprintf("Set the name of that reference in TriggerAuthentication %s to %s.", auth.Metadata.Name, near)
					} else if len(have) > 0 && len(have) <= 5 {
						cause += fmt.Sprintf("; the namespace's %ss are %s", kind, strings.Join(have, ", "))
					}
					return k.finding("KD493", "TriggerAuthentication reads a Secret, ConfigMap or key that does not exist", Warning, k.andSaid(cause), fix, authEv,
						Evidence{Object: kube.Ref{Kind: kind, Namespace: k.ns, Name: ref.Name}, What: fmt.Sprintf("namespace %s has no %s %s", k.ns, kind, ref.Name), Command: kubectl("get", src.kind, ref.Name, "-n", k.ns)})
				}
				cause := fmt.Sprintf("%s, which has no such key, so KEDA runs the trigger without a %s", lead, ref.Parameter)
				fix := fmt.Sprintf("Add key %s to %s %s, or set the key of that reference in TriggerAuthentication %s to the one that holds the %s.", ref.Key, kind, ref.Name, auth.Metadata.Name, ref.Parameter)
				keys := append([]string(nil), ks.Keys...)
				sort.Strings(keys)
				if near := closeKey(ref.Key, keys); near != "" {
					cause += fmt.Sprintf("; it has %s, which differs only in %s", near, keyDifference(ref.Key, near))
					fix = fmt.Sprintf("Set the key of that reference in TriggerAuthentication %s to %s, as %s %s spells it.", auth.Metadata.Name, near, kind, ref.Name)
				} else if len(keys) > 0 && len(keys) <= 5 {
					cause += fmt.Sprintf("; its keys are %s", strings.Join(keys, ", "))
				}
				return k.finding("KD493", "TriggerAuthentication reads a Secret, ConfigMap or key that does not exist", Warning, k.andSaid(cause), fix, authEv,
					Evidence{Object: kube.Ref{Kind: kind, Namespace: k.ns, Name: ref.Name}, What: fmt.Sprintf("%s %s has no key %s", kind, ref.Name, ref.Key),
						Command: kubectl("get", src.kind, ref.Name, "-n", k.ns, "-o", dataKeysTemplate)})
			}
		}
	}
	return nil
}

// template is the pod template KEDA reads a trigger's ...FromEnv settings from: the scaled workload's, or the
// ScaledJob's own. owner names its holder in a sentence, and ok is false when the snapshot does not have it.
func (k *scaled) template() (containers []kube.Container, owner string, ok bool) {
	switch {
	case k.sj != nil:
		return k.sj.Spec.JobTargetRef.Template.Spec.Containers, k.name(), true
	case k.target != nil:
		return k.target.Spec.Template.Spec.Containers, k.scales(), true
	}
	return nil, "", false
}

// envSource is the name of the container whose variables the triggers read, when the object names one.
func (k *scaled) envSource() string {
	if k.sj != nil {
		return k.sj.Spec.EnvSourceContainerName
	}
	return k.so.Spec.ScaleTargetRef.EnvSourceContainerName
}

// variables lists the names of the variables a container sets, from env and envFrom. known is false when an
// envFrom source could not be read, so a name's absence proves nothing.
func (k *scaled) variables(c kube.Container) (names []string, known bool) {
	for _, e := range c.Env {
		names = append(names, e.Name)
	}
	for _, from := range c.EnvFrom {
		kind, ref := "configmap", from.ConfigMapRef
		if from.SecretRef != nil {
			kind, ref = "secret", from.SecretRef
		}
		if ref == nil {
			continue
		}
		ks, exists, read := k.ix.keySet(kind, k.ns, ref.Name)
		if !read || !exists {
			return names, false
		}
		for _, key := range ks.Keys {
			names = append(names, from.Prefix+key)
		}
	}
	return names, true
}

// triggerEnvMissing is KD494: a trigger takes a setting from a variable of the scaled workload's container
// (hostFromEnv, passwordFromEnv, or an env entry of its TriggerAuthentication), and the container sets no variable of
// that name, or the workload has no container of the name the ScaledObject reads them from. KEDA runs the trigger
// without the setting.
func triggerEnvMissing(k *scaled) *Finding {
	containers, owner, ok := k.template()
	if !ok || len(containers) == 0 {
		return nil
	}
	const title = "Trigger reads a variable the workload's container does not set"
	var names []string
	for _, c := range containers {
		names = append(names, c.Name)
	}
	pick := func(name string) (kube.Container, bool) {
		if name == "" {
			return containers[0], true
		}
		for _, c := range containers {
			if c.Name == name {
				return c, true
			}
		}
		return kube.Container{}, false
	}
	type read struct {
		trigger             kube.ScaleTrigger
		setting, param, env string
		container, through  string
	}
	var reads []read
	for _, t := range k.triggers {
		keys := make([]string, 0, len(t.Metadata))
		for key := range t.Metadata {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if param, isEnv := strings.CutSuffix(key, "FromEnv"); isEnv && t.Metadata[key] != "" {
				reads = append(reads, read{t, key, param, t.Metadata[key], k.envSource(), ""})
			}
		}
		if auth, _ := k.authOf(t); auth != nil {
			for _, e := range auth.Spec.Env {
				c := e.ContainerName
				if c == "" {
					c = k.envSource()
				}
				reads = append(reads, read{t, "env", e.Parameter, e.Name, c, t.AuthKind() + " " + auth.Metadata.Name})
			}
		}
	}
	for _, r := range reads {
		c, found := pick(r.container)
		if !found {
			field := "envSourceContainerName"
			if r.through != "" && r.container != k.envSource() {
				field = "containerName in " + r.through
			}
			cause := fmt.Sprintf("%s's %s reads its %s from variable %s of container %s of %s (%s), and %s has no container of that name, so KEDA runs the trigger without it; its containers are %s",
				k.name(), triggerName(r.trigger), r.param, r.env, r.container, owner, field, owner, strings.Join(names, ", "))
			fix := fmt.Sprintf("Set %s to the container that sets %s (%s), or leave it out to read the first container.", field, r.env, strings.Join(names, ", "))
			return k.finding("KD494", title, Warning, k.andSaid(cause), fix)
		}
		vars, known := k.variables(c)
		if !known || slices.Contains(vars, r.env) {
			continue
		}
		how := r.setting
		if r.through != "" {
			how = "an env entry of " + r.through
		}
		cause := fmt.Sprintf("%s's %s reads its %s from variable %s of container %s of %s (%s), and the container sets no variable of that name, so KEDA runs the trigger without it",
			k.name(), triggerName(r.trigger), r.param, r.env, c.Name, owner, how)
		fix := fmt.Sprintf("Set variable %s on container %s, or name in %s the variable that holds the %s.", r.env, c.Name, how, r.param)
		if near := nearVariable(r.env, vars); near != "" {
			cause += fmt.Sprintf("; it sets %s, which is probably the one meant", near)
			fix = fmt.Sprintf("Set %s to %s, or rename the container's variable to %s.", how, near, r.env)
		} else if len(containers) > 1 && r.container == "" {
			cause += fmt.Sprintf("; KEDA reads the first container, %s, unless envSourceContainerName names another", c.Name)
		}
		what := fmt.Sprintf("container %s sets no variables", c.Name)
		if len(vars) > 0 {
			what = fmt.Sprintf("container %s sets %s", c.Name, strings.Join(vars, ", "))
		}
		ev := Evidence{Object: k.obj, What: what, Command: cmdGet(resScaledJob, k.ns, k.obj.Name, "{.spec.jobTargetRef.template.spec.containers[*].env[*].name}")}
		if k.target != nil {
			ev.Object, ev.Command = k.target.Ref(), cmdGet(strings.ToLower(k.target.Kind), k.ns, k.target.Metadata.Name, "{.spec.template.spec.containers[*].env[*].name}")
		}
		return k.finding("KD494", title, Warning, k.andSaid(cause), fix, ev)
	}
	return nil
}

// nearVariable is the variable, of those a container sets, that a name it does not set was most likely meant to be:
// one a letter or two away, or one that is the start of the other (REDIS_PASS for REDIS_PASSWORD).
func nearVariable(want string, have []string) string {
	if near := nearestName(want, have); near != "" {
		return near
	}
	sorted := append([]string(nil), have...)
	sort.Strings(sorted)
	for _, h := range sorted {
		if len(h) >= 5 && len(want) >= 5 && (strings.HasPrefix(want, h) || strings.HasPrefix(h, want)) {
			return h
		}
	}
	return ""
}

// What KEDA says when it cannot build a trigger from its settings.
var (
	reKedaMissingParam = regexp.MustCompile(`missing required parameter "([^"]+)" in \[([^\]]*)\]`)
	reKedaTimeZone     = regexp.MustCompile(`unknown time zone (\S+)`)
	reKedaNoScaler     = regexp.MustCompile(`no scaler found for type: (\S+)`)
	reKedaParse        = regexp.MustCompile(`(?i)error parsing ([\w-]+) metadata|unable to parse|error parsing|invalid (?:value|metadata)|no \w+ given`)
)

// blamed is the trigger KEDA's error is about: the only one, or the one whose type the error names. ok is false when
// it cannot be told.
func (k *scaled) blamed() (kube.ScaleTrigger, bool) {
	if len(k.triggers) == 1 {
		return k.triggers[0], true
	}
	var found []kube.ScaleTrigger
	for _, t := range k.triggers {
		if strings.Contains(k.said, t.Type+" ") || t.Name != "" && strings.Contains(k.said, t.Name) {
			found = append(found, t)
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	return kube.ScaleTrigger{}, false
}

// itsTrigger names the trigger KEDA's error is about in a sentence: "ScaledObject worker's redis trigger", or "a
// trigger of ScaledObject worker" when it cannot be told which.
func (k *scaled) itsTrigger() string {
	if t, ok := k.blamed(); ok {
		return k.name() + "'s " + triggerName(t)
	}
	return "a trigger of " + k.name()
}

// triggerSettingsInvalid is KD497: KEDA cannot build a trigger from its settings: one it requires is missing, a
// value does not parse, the time zone is no zone, or the type is no scaler KEDA has. Nothing is scaled on that
// trigger until the ScaledObject is corrected.
func triggerSettingsInvalid(k *scaled) *Finding {
	const title = "Trigger's settings are not ones KEDA can use"
	t, known := k.blamed()
	switch {
	case reKedaMissingParam.MatchString(k.said):
		m := reKedaMissingParam.FindStringSubmatch(k.said)
		cause := fmt.Sprintf("%s lacks %s, a setting KEDA requires, so KEDA cannot build the trigger and scales nothing on it", k.itsTrigger(), m[1])
		fix := fmt.Sprintf("Add %s to the trigger's metadata.", m[1])
		if strings.Contains(m[2], "authParams") {
			fix = fmt.Sprintf("Add %s to the trigger's metadata, or give it through the trigger's TriggerAuthentication (a parameter named %s).", m[1], m[1])
		}
		if known {
			var keys []string
			for key := range t.Metadata {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			if near := closeKey(m[1], keys); near != "" {
				cause += fmt.Sprintf("; its metadata has %s, which differs only in %s", near, keyDifference(m[1], near))
				fix = fmt.Sprintf("Rename %s to %s in the trigger's metadata: KEDA reads the names as its documentation spells them.", near, m[1])
			}
		}
		return k.finding("KD497", title, Warning, k.andSaid(cause), fix)
	case reKedaTimeZone.MatchString(k.said):
		zone := reKedaTimeZone.FindStringSubmatch(k.said)[1]
		cause := fmt.Sprintf("%s names time zone %s, which is no zone of the time zone database, so KEDA cannot tell when the trigger's schedule starts and ends and scales nothing on it", k.itsTrigger(), zone)
		return k.finding("KD497", title, Warning, k.andSaid(cause), "Set the trigger's timezone to a zone of the time zone database, spelled Region/City as the database does: Asia/Kolkata, Europe/Berlin, America/New_York, Etc/UTC.")
	case reKedaNoScaler.MatchString(k.said):
		typ := reKedaNoScaler.FindStringSubmatch(k.said)[1]
		cause := fmt.Sprintf("%s has a trigger of type %s, and KEDA has no scaler of that type, so it scales nothing on it", k.name(), typ)
		return k.finding("KD497", title, Warning, k.andSaid(cause), "Set the trigger's type to one of KEDA's scalers, spelled as its documentation does (redis, kafka, prometheus, rabbitmq, aws-sqs-queue, metrics-api, cron).")
	case reKedaParse.MatchString(k.said):
		cause := fmt.Sprintf("%s has settings KEDA cannot use, so KEDA cannot build the trigger and scales nothing on it", k.itsTrigger())
		return k.finding("KD497", title, Warning, k.andSaid(cause), "Correct the trigger's metadata as KEDA's error says; the scaler's page in KEDA's documentation lists each setting and the form of its value.")
	}
	return nil
}

// triggerHost is a host one of a trigger's settings names: the setting, its whole value, and the host itself.
type triggerHost struct {
	trigger              kube.ScaleTrigger
	setting, value, host string
}

// reAddressSetting is a trigger setting that holds an address: address, host, serverAddress, url, bootstrapServers,
// endpoint, connectionString. Scalers name them differently; a query or a threshold is never one.
var reAddressSetting = regexp.MustCompile(`(?i)address|host|server|url|uri|endpoint|bootstrap|broker|connection`)

// hosts lists the hosts the triggers' settings name, in the triggers' order and each trigger's settings by name.
func (k *scaled) hosts() []triggerHost {
	var out []triggerHost
	for _, t := range k.triggers {
		keys := make([]string, 0, len(t.Metadata))
		for key := range t.Metadata {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if !reAddressSetting.MatchString(key) || strings.HasSuffix(key, "FromEnv") {
				continue
			}
			for _, part := range strings.FieldsFunc(t.Metadata[key], func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
				if h := hostOf(part); h != "" {
					out = append(out, triggerHost{t, key, t.Metadata[key], h})
				}
			}
		}
	}
	return out
}

var reHostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// hostOf takes the host out of an address: redis:6379, http://prometheus.monitoring.svc:9090/path,
// amqp://user:pass@rabbit.shop.svc:5672/vhost. It returns "" for what is no host name: an IP address, a path, a word
// with other characters.
func hostOf(addr string) string {
	if i := strings.Index(addr, "://"); i >= 0 {
		addr = addr[i+3:]
	}
	if i := strings.IndexAny(addr, "/?"); i >= 0 {
		addr = addr[:i]
	}
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		addr = addr[i+1:]
	}
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		addr = addr[:i]
	}
	addr = strings.ToLower(addr)
	if !reHostName.MatchString(addr) || reIPv4Only.MatchString(addr) || addr == "localhost" {
		return ""
	}
	return addr
}

var reIPv4Only = regexp.MustCompile(`^[0-9]+(\.[0-9]+){3}$`)

// clusterName splits a host that is a Service's cluster DNS name (redis.shop.svc, redis.shop.svc.cluster.local, or
// a StatefulSet pod's name under one) into the Service and its namespace.
func clusterName(host string) (svc, ns string, ok bool) {
	labels := strings.Split(host, ".")
	for i, l := range labels {
		if l == "svc" && i >= 2 && (i == len(labels)-1 || strings.Join(labels[i+1:], ".") == "cluster.local") {
			return labels[i-2], labels[i-1], true
		}
	}
	return "", "", false
}

// triggerSourceMissing is KD495: a trigger's address is the cluster DNS name of a Service that does not exist, or
// of one in a namespace the cluster does not have, so KEDA's lookup of it fails and nothing is scaled on the trigger.
func triggerSourceMissing(k *scaled) *Finding {
	const title = "Trigger reads a Service that does not exist"
	for _, h := range k.hosts() {
		svc, ns, ok := clusterName(h.host)
		if !ok {
			continue
		}
		lead := fmt.Sprintf("%s's %s reads %s (%s)", k.name(), triggerName(h.trigger), h.value, h.setting)
		var have []string
		for _, n := range k.ix.s.NamespaceObjects {
			have = append(have, n.Metadata.Name)
		}
		if len(have) > 0 && !slices.Contains(have, ns) && ns != k.ns {
			cause := fmt.Sprintf("%s, and the cluster has no namespace %s, so the name resolves to nothing and KEDA cannot read what it scales on", lead, ns)
			fix := fmt.Sprintf("Set %s to the address of the server the trigger should read: a Service's is <service>.<namespace>.svc.cluster.local.", h.setting)
			if near := nearestName(ns, have); near != "" {
				cause += fmt.Sprintf("; there is a namespace %s, which is probably the one meant", near)
				fix = fmt.Sprintf("Set %s to %s.", h.setting, strings.Replace(h.value, "."+ns+".", "."+near+".", 1))
			}
			return k.finding("KD495", title, Warning, k.andSaid(cause), fix,
				Evidence{Object: kube.Ref{Kind: "Namespace", Name: ns}, What: "the cluster has no namespace " + ns, Command: kubectl("get", "namespace", ns)})
		}
		exists, known := k.ix.serviceExists(ns, svc)
		if !known || exists {
			continue
		}
		have = k.ix.serviceNames(ns)
		sort.Strings(have)
		cause := fmt.Sprintf("%s, and namespace %s has no Service %s, so the name resolves to nothing and KEDA cannot read what it scales on", lead, ns, svc)
		fix := fmt.Sprintf("Set %s to the address of the Service the trigger should read, or create Service %s in namespace %s.", h.setting, svc, ns)
		what := fmt.Sprintf("namespace %s has no Services", ns)
		if len(have) > 0 {
			what = fmt.Sprintf("the Services of namespace %s: %s", ns, strings.Join(have, ", "))
		}
		if near := nearestName(svc, have); near != "" {
			cause += fmt.Sprintf("; there is a Service %s, which is probably the one meant", near)
			fix = fmt.Sprintf("Set %s to %s.", h.setting, strings.Replace(h.value, svc+"."+ns, near+"."+ns, 1))
		} else if len(have) > 0 && len(have) <= 5 {
			cause += fmt.Sprintf("; the namespace's Services are %s", strings.Join(have, ", "))
		}
		return k.finding("KD495", title, Warning, k.andSaid(cause), fix,
			Evidence{Object: kube.Ref{Kind: "Service", Namespace: ns, Name: svc}, What: what, Command: kubectl("get", "services", "-n", ns)})
	}
	return nil
}

// triggerSourceShortName is KD503: a trigger's address is a Service's short name (redis:6379), or its name and
// namespace without the svc suffix's search path in reach. KEDA's operator resolves names from its own namespace,
// so the short name of a Service of the ScaledObject's namespace resolves to nothing, though the workload beside
// the ScaledObject reaches the Service by that very name.
func triggerSourceShortName(k *scaled) *Finding {
	if !strings.Contains(k.said, "no such host") && !strings.Contains(k.said, "server misbehaving") {
		return nil
	}
	for _, h := range k.hosts() {
		if strings.Contains(h.host, ".") || !strings.Contains(k.said, "lookup "+h.host+" ") && !strings.Contains(k.said, "lookup "+h.host+":") {
			continue
		}
		exists, known := k.ix.serviceExists(k.ns, h.host)
		if !known || !exists {
			continue
		}
		full := h.host + "." + k.ns + ".svc.cluster.local"
		cause := fmt.Sprintf("%s's %s reads %s (%s), the short name of Service %s. A short name resolves in the namespace of the pod that looks it up, and KEDA's operator, which reads the trigger, runs in its own namespace, not in %s, so its lookup finds nothing",
			k.name(), triggerName(h.trigger), h.value, h.setting, h.host, k.ns)
		fix := fmt.Sprintf("Write the Service's full name in %s: %s.", h.setting, strings.Replace(h.value, h.host, full, 1))
		return k.finding("KD503", "Trigger names a Service by its short name, which KEDA resolves in its own namespace", Warning, k.andSaid(cause), fix,
			Evidence{Object: kube.Ref{Kind: "Service", Namespace: k.ns, Name: h.host}, What: fmt.Sprintf("Service %s is in namespace %s: its full name is %s", h.host, k.ns, full), Command: kubectl("get", "service", h.host, "-n", k.ns)})
	}
	return nil
}

// What a trigger's source says when it turns KEDA's login away: Redis, PostgreSQL, MySQL, RabbitMQ, Kafka's SASL,
// an HTTP API, a cloud's API.
var (
	reKedaNoLogin = regexp.MustCompile(`NOAUTH|Authentication required|no password supplied|credentials? (?:are |is )?(?:missing|required)|NoCredentialProviders|no valid credential`)
	reKedaRefused = regexp.MustCompile(`WRONGPASS|invalid username-password|(?i:authentication failed|password authentication|access denied|login failed|invalid credentials|not authorized|unauthorized)|ACCESS_REFUSED|SASL|` +
		`AccessDenied|InvalidClientTokenId|SignatureDoesNotMatch|ExpiredToken|\b(?:returned|status(?: code)?:?|code) 40[13]\b|\b401 Unauthorized|\b403 Forbidden`)
)

// credentialSource says where a trigger's credentials come from, for a cause: the keys its TriggerAuthentication
// reads, the variables its ...FromEnv settings name. "" when it gives none.
func (k *scaled) credentialSource(t kube.ScaleTrigger) string {
	var parts []string
	if auth, _ := k.authOf(t); auth != nil {
		for _, ref := range auth.Spec.SecretTargetRef {
			parts = append(parts, fmt.Sprintf("%s from key %s of Secret %s", ref.Parameter, ref.Key, ref.Name))
		}
		for _, e := range auth.Spec.Env {
			parts = append(parts, fmt.Sprintf("%s from variable %s of the workload's container", e.Parameter, e.Name))
		}
		if auth.Spec.PodIdentity != nil && auth.Spec.PodIdentity.Provider != "" && auth.Spec.PodIdentity.Provider != "none" {
			parts = append(parts, fmt.Sprintf("the %s identity of KEDA's own pod", auth.Spec.PodIdentity.Provider))
		}
		if len(parts) > 0 {
			return strings.Join(parts, ", ") + ", through " + t.AuthKind() + " " + auth.Metadata.Name
		}
	}
	keys := make([]string, 0, len(t.Metadata))
	for key := range t.Metadata {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if param, isEnv := strings.CutSuffix(key, "FromEnv"); isEnv {
			parts = append(parts, fmt.Sprintf("%s from variable %s of the workload's container", param, t.Metadata[key]))
		}
	}
	return strings.Join(parts, ", ")
}

// triggerCredentialsRefused is KD496: the trigger's source answers KEDA and turns its login away: the password is
// not the server's, or the trigger gives none where the server requires one. Where the credentials come from is
// said, since that is where the fix goes.
func triggerCredentialsRefused(k *scaled) *Finding {
	none, refused := reKedaNoLogin.MatchString(k.said), reKedaRefused.MatchString(k.said)
	if !none && !refused {
		return nil
	}
	const title = "Trigger's source refuses KEDA's credentials"
	t, known := k.blamed()
	from := ""
	if known {
		from = k.credentialSource(t)
	}
	var ev []Evidence
	if auth, _ := k.authOf(t); known && auth != nil {
		ev = append(ev, Evidence{Object: kube.Ref{Kind: t.AuthKind(), Namespace: auth.Metadata.Namespace, Name: auth.Metadata.Name}, What: "where the trigger's credentials come from",
			Command: cmdGet(map[bool]string{true: resClusterTriggerAuth, false: resTriggerAuth}[t.AuthKind() == "ClusterTriggerAuthentication"], auth.Metadata.Namespace, auth.Metadata.Name, "{.spec}")})
	}
	switch {
	case none && from == "" && known:
		cause := fmt.Sprintf("The server %s reads requires a login, and the trigger gives KEDA no credentials (it has no authenticationRef and no ...FromEnv setting), so KEDA cannot read what it scales on", k.itsTrigger())
		return k.finding("KD496", title, Warning, k.andSaid(cause), "Give the trigger the server's credentials: a TriggerAuthentication that reads them from a Secret, named in the trigger's authenticationRef, or a ...FromEnv setting that names the variable of the workload's container that holds them.", ev...)
	case from != "":
		cause := fmt.Sprintf("The server %s reads refuses the credentials KEDA logs in with, so KEDA cannot read what it scales on; the trigger takes %s", k.itsTrigger(), from)
		return k.finding("KD496", title, Warning, k.andSaid(cause), "Put the credentials the server accepts where the trigger takes them from, or point the trigger at the Secret the server's own clients use; KEDA reads them again at its next poll. If the password was rotated, the copy the trigger reads was left behind.", ev...)
	}
	cause := fmt.Sprintf("The server %s reads refuses KEDA's login, so KEDA cannot read what it scales on", k.itsTrigger())
	return k.finding("KD496", title, Warning, k.andSaid(cause), "Check the credentials each trigger gives (its authenticationRef's TriggerAuthentication, its ...FromEnv settings) against what the server accepts.", ev...)
}

// What KEDA says when a trigger's source answers, and the answer is nothing it can scale on.
var (
	reKedaHTTPStatus    = regexp.MustCompile(`(?:api returned|status(?: code)?:?) ([45][0-9][0-9])\b`)
	reKedaValueLocation = regexp.MustCompile(`valueLocation "([^"]*)" must point to`)
	reKedaEmptyResult   = regexp.MustCompile(`the result is empty`)
	reKedaManySeries    = regexp.MustCompile(`returned multiple elements|result should be a single element`)
)

// settingOf returns the first of the named settings a trigger has, and its value.
func settingOf(t kube.ScaleTrigger, names ...string) (name, value string) {
	for _, n := range names {
		if v := t.Metadata[n]; v != "" {
			return n, v
		}
	}
	return "", ""
}

// triggerSourceAnswersNothing is KD498: the trigger's source is reached and answers, but not with a number KEDA can
// scale on: the path is not there (404), the query matches no series, or more than one, or the answer has no number
// where the trigger looks for it. KEDA counts each such read as a failure.
func triggerSourceAnswersNothing(k *scaled) *Finding {
	const title = "Trigger's source answers with nothing KEDA can scale on"
	t, known := k.blamed()
	reads := ""
	if name, value := settingOf(t, "url", "serverAddress", "address", "host", "endpoint"); known && name != "" {
		reads = fmt.Sprintf(" reads %s (%s), and", value, name)
	}
	switch {
	case reKedaValueLocation.MatchString(k.said):
		loc := reKedaValueLocation.FindStringSubmatch(k.said)[1]
		cause := fmt.Sprintf("%s%s the answer has no number at %s (valueLocation), so KEDA has no value to scale on", k.itsTrigger(), reads, loc)
		fix := "Set valueLocation to the path of the number in the answer: fetch the URL and read its JSON (a.b for nested fields, a.0 for the first element of a list). The value must be a number, or a string that reads as a quantity."
		return k.finding("KD498", title, Warning, k.andSaid(cause), fix)
	case reKedaEmptyResult.MatchString(k.said):
		query := ""
		if _, q := settingOf(t, "query"); known && q != "" {
			query = " (" + clip(q, 120) + ")"
		}
		cause := fmt.Sprintf("%s's query%s matches no series: the server answers with an empty result, which KEDA counts as a failure because the trigger sets ignoreNullValues to false, so it has no value to scale on", k.itsTrigger(), query)
		fix := "Run the query in Prometheus and correct the metric's name and labels until it returns a value; a series that no longer exists (a renamed metric, a label that changed) returns nothing. If an empty answer should count as zero, leave ignoreNullValues at its default of true."
		return k.finding("KD498", title, Warning, k.andSaid(cause), fix)
	case reKedaManySeries.MatchString(k.said):
		cause := fmt.Sprintf("%s's query returns more than one series, and KEDA scales on one number, so it has no value to scale on", k.itsTrigger())
		return k.finding("KD498", title, Warning, k.andSaid(cause), "Aggregate the query to one value: wrap it in sum(...), or max(...) or avg(...), without a by clause.")
	case reKedaHTTPStatus.MatchString(k.said):
		status := reKedaHTTPStatus.FindStringSubmatch(k.said)[1]
		what := "refuses the request"
		switch {
		case status == "404":
			what = "has nothing at that path"
		case status == "400" || status == "422":
			what = "rejects the request: for Prometheus, a query that does not parse"
		case status[0] == '5':
			what = "fails to answer it"
		}
		cause := fmt.Sprintf("%s%s the server answers %s: it %s, so KEDA has no value to scale on", k.itsTrigger(), reads, status, what)
		fix := "Fetch the address from a pod of the cluster and correct the trigger until it returns the value: the path, the query, or the server itself."
		if status == "404" {
			fix = "Correct the path in the trigger's address to one the server serves; fetch it from a pod of the cluster to see the answer KEDA gets."
		}
		return k.finding("KD498", title, Warning, k.andSaid(cause), fix)
	}
	return nil
}

// portOf takes the port out of an address: 6379 of redis:6379, 9090 of http://prometheus.shop.svc:9090/x, and the
// scheme's own for an http or https URL that names none. 0 when the address does not say.
func portOf(addr string) int32 {
	scheme := ""
	if i := strings.Index(addr, "://"); i >= 0 {
		scheme, addr = strings.ToLower(addr[:i]), addr[i+3:]
	}
	if i := strings.IndexAny(addr, "/?"); i >= 0 {
		addr = addr[:i]
	}
	if i := strings.LastIndex(addr, "@"); i >= 0 {
		addr = addr[i+1:]
	}
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		if n, err := strconv.Atoi(addr[i+1:]); err == nil && n > 0 && n < 65536 {
			return int32(n)
		}
		return 0
	}
	switch scheme {
	case "http":
		return 80
	case "https":
		return 443
	}
	return 0
}

// sourceService is a Service of the cluster that one of the triggers' addresses names, with the port the address
// asks for (0 when it names none).
type sourceService struct {
	triggerHost
	svc  kube.Service
	port int32
}

// sourceServices lists the Services the triggers' addresses name by their cluster DNS names, of the namespaces the
// snapshot holds.
func (k *scaled) sourceServices() []sourceService {
	var out []sourceService
	for _, h := range k.hosts() {
		name, ns, ok := clusterName(h.host)
		if !ok {
			continue
		}
		for _, svc := range k.ix.s.Services {
			if svc.Metadata.Namespace != ns || svc.Metadata.Name != name {
				continue
			}
			port := int32(0)
			for _, part := range strings.FieldsFunc(h.value, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
				if hostOf(part) == h.host {
					port = portOf(part)
				}
			}
			out = append(out, sourceService{h, svc, port})
		}
	}
	return out
}

// triggerSourcePort is KD504: a trigger's address names a Service and a port the Service does not expose. A
// connection to a Service's cluster IP on any other port goes nowhere, so KEDA's read times out or is refused.
func triggerSourcePort(k *scaled) *Finding {
	for _, src := range k.sourceServices() {
		svc := src.svc
		if src.port == 0 || len(svc.Spec.Ports) == 0 || svc.Spec.ClusterIP == "None" || svc.Spec.Type == "ExternalName" {
			continue
		}
		var ports []string
		exposed := false
		for _, p := range svc.Spec.Ports {
			exposed = exposed || p.Port == src.port
			ports = append(ports, strconv.Itoa(int(p.Port)))
		}
		if exposed {
			continue
		}
		has := "exposes port " + ports[0]
		if len(ports) > 1 {
			has = "exposes ports " + strings.Join(ports, ", ")
		}
		cause := fmt.Sprintf("%s's %s reads %s (%s), and Service %s %s, not %d, so KEDA's connection reaches nothing and it cannot read what it scales on",
			k.name(), triggerName(src.trigger), src.value, src.setting, svc.Metadata.Name, has, src.port)
		fix := fmt.Sprintf("Set the port in %s to one Service %s exposes (%s).", src.setting, svc.Metadata.Name, strings.Join(ports, ", "))
		if len(ports) == 1 {
			fix = fmt.Sprintf("Set %s to %s.", src.setting, strings.Replace(src.value, ":"+strconv.Itoa(int(src.port)), ":"+ports[0], 1))
			// A targetPort written where the Service's own port belongs is the usual slip.
			if tp := svc.Spec.Ports[0].TargetPort; !tp.IsName && tp.Int == src.port {
				cause += fmt.Sprintf("; %d is the port of the pods behind it (the Service's targetPort)", src.port)
			}
		}
		return k.finding("KD504", "Trigger reads a port its Service does not expose", Warning, k.andSaid(cause), fix,
			Evidence{Object: svc.Ref(), What: fmt.Sprintf("Service %s %s", svc.Metadata.Name, has), Command: cmdGet("service", svc.Metadata.Namespace, svc.Metadata.Name, "{.spec.ports}")})
	}
	return nil
}

// reKedaTimeout is a connection of KEDA's that got no answer: dropped, as a NetworkPolicy drops it.
var reKedaTimeout = regexp.MustCompile(`i/o timeout|context deadline exceeded|Client\.Timeout exceeded|connection timed out|operation timed out`)

// kedaNamespace finds the labels of the namespace KEDA runs in: the one named keda, or labeled as KEDA's by its
// chart. known is false when the cluster's namespaces were not read or none is KEDA's.
func (k *scaled) kedaNamespace() (name string, labels map[string]string, known bool) {
	for _, n := range k.ix.s.NamespaceObjects {
		if n.Metadata.Name == "keda" || n.Metadata.Labels["app.kubernetes.io/name"] == "keda" {
			return n.Metadata.Name, n.Metadata.Labels, true
		}
	}
	return "", nil, false
}

// admitsKEDA says whether an ingress rule's peers can admit KEDA's operator, which runs in another namespace. Only a
// rule that provably cannot counts as a block: an ipBlock may cover the operator's pod, and a namespace selector
// admits it unless KEDA's namespace is known and its labels do not match.
func (k *scaled) admitsKEDA(peers []kube.NetworkPolicyPeer) bool {
	if len(peers) == 0 {
		return true
	}
	_, labels, known := k.kedaNamespace()
	for _, pe := range peers {
		switch {
		case pe.IPBlock != nil:
			return true
		case pe.NamespaceSelector != nil:
			if !known || pe.NamespaceSelector.Matches(labels) {
				return true
			}
		}
		// A pod selector alone admits pods of the policy's own namespace, where KEDA does not run.
	}
	return false
}

// triggerSourceBehindPolicy is KD505: KEDA's read of a trigger's source times out, the source is a Service of the
// namespace, and a NetworkPolicy that selects the Service's pods admits no traffic from KEDA's namespace. The
// workload beside the ScaledObject reaches the server; KEDA's operator, which does the trigger's reading, does not.
func triggerSourceBehindPolicy(k *scaled) *Finding {
	if !reKedaTimeout.MatchString(k.said) || k.ns == "keda" {
		return nil
	}
	for _, src := range k.sourceServices() {
		svc := src.svc
		if len(svc.Spec.Selector) == 0 {
			continue
		}
		var backend *kube.Pod
		for i := range k.ix.s.Pods {
			p := &k.ix.s.Pods[i]
			if p.Metadata.Namespace == svc.Metadata.Namespace && (kube.LabelSelector{MatchLabels: svc.Spec.Selector}).Matches(p.Metadata.Labels) {
				backend = p
				break
			}
		}
		if backend == nil {
			continue
		}
		port, portName := backendPort(svc, src.port, *backend)
		blocker := ""
		admitted := false
		for _, np := range k.ix.s.NetworkPolicies {
			if np.Metadata.Namespace != svc.Metadata.Namespace || !np.AppliesToIngress() || !np.Spec.PodSelector.Matches(backend.Metadata.Labels) {
				continue
			}
			if blocker == "" {
				blocker = np.Metadata.Name
			}
			for _, r := range np.Spec.Ingress {
				portOK := len(r.Ports) == 0
				for _, pp := range r.Ports {
					if pp.Admits(port, portName) {
						portOK = true
					}
				}
				admitted = admitted || portOK && k.admitsKEDA(r.From)
			}
		}
		if blocker == "" || admitted {
			continue
		}
		kedaNS, _, known := k.kedaNamespace()
		if !known {
			kedaNS = "keda"
		}
		cause := fmt.Sprintf("%s's %s reads %s (%s), and NetworkPolicy %s admits to the pods of Service %s no traffic from another namespace. KEDA's operator, which does the reading, runs in namespace %s, so its connection is dropped and it cannot read what it scales on",
			k.name(), triggerName(src.trigger), src.value, src.setting, blocker, svc.Metadata.Name, kedaNS)
		fix := fmt.Sprintf("Add an ingress rule to NetworkPolicy %s (or a policy of its own) that admits KEDA's operator on port %d: from a namespaceSelector with kubernetes.io/metadata.name: %s, and, to admit only the operator, a podSelector with app: keda-operator beside it in the same entry.",
			blocker, port, kedaNS)
		return k.finding("KD505", "NetworkPolicy keeps KEDA from the trigger's source", Warning, k.andSaid(cause), fix,
			Evidence{Object: kube.Ref{Kind: "NetworkPolicy", Namespace: svc.Metadata.Namespace, Name: blocker}, What: fmt.Sprintf("NetworkPolicy %s selects the pods of Service %s and admits no other namespace", blocker, svc.Metadata.Name),
				Command: cmdGet("networkpolicy", svc.Metadata.Namespace, blocker, "{.spec}")})
	}
	return nil
}

// kedaHolds reports the workloads KEDA holds at zero replicas while something calls them, and takes over the
// findings of the callers: a container that exits because the workload's Service refuses it (KD124) is a symptom
// of the ScaledObject, which is where the fix goes. A workload at zero that nothing calls is KEDA doing its job, and
// no finding.
func kedaHolds(ix *index, findings []Finding) []Finding {
	for i := range ix.s.ScaledObjects {
		so := &ix.s.ScaledObjects[i]
		k := &scaled{ix: ix, obj: so.Ref(), ns: so.Metadata.Namespace, so: so, triggers: so.Spec.Triggers, conds: so.Status.Conditions}
		k.target = ix.workloads[kube.Ref{Kind: so.TargetKind(), Namespace: k.ns, Name: so.Spec.ScaleTargetRef.Name}]
		if k.target == nil || k.target.Desired() != 0 || len(k.target.Spec.Template.Metadata.Labels) == 0 {
			continue
		}
		hold := pausedAtZero(k)
		if hold == nil {
			hold = heldAtZero(k)
		}
		if hold == nil {
			continue
		}
		// The Services in front of the workload, and the findings of those they refuse.
		var services, callers []string
		var kept []Finding
		for _, f := range findings {
			refused := ""
			for _, svc := range ix.s.Services {
				if svc.Metadata.Namespace != k.ns || len(svc.Spec.Selector) == 0 || !kube.MatchesMap(svc.Spec.Selector, k.target.Spec.Template.Metadata.Labels) {
					continue
				}
				for _, e := range f.Evidence {
					if f.Rule == "KD124" && e.Object == svc.Ref() {
						refused = svc.Metadata.Name
					}
				}
			}
			if refused == "" {
				kept = append(kept, f)
				continue
			}
			if !slices.Contains(services, refused) {
				services = append(services, refused)
			}
			callers = append(callers, f.Object.Kind+" "+f.Object.Name)
			hold.Affects = append(hold.Affects, f.Object)
			hold.Affects = append(hold.Affects, f.Affects...)
			for _, e := range f.Evidence {
				if e.Object.Kind == "Pod" && len(hold.Evidence) < 4 {
					hold.Evidence = append(hold.Evidence, e)
				}
			}
		}
		if len(callers) == 0 {
			continue
		}
		hold.Cause = strings.Replace(hold.Cause, "{refuses}", fmt.Sprintf("Service %s has no pods and refuses the calls of %s", strings.Join(services, ", "), strings.Join(callers, ", ")), 1)
		findings = append(kept, *hold)
	}
	return findings
}

// heldAtZero is KD499: the ScaledObject's triggers are not active, its minimum is zero, and KEDA has scaled the
// workload to zero, as it should. The finding is made only when something calls the workload meanwhile (kedaHolds
// fills in who): KEDA wakes a workload for what its triggers count, never for a call to its Service. A ScaledObject
// with idleReplicaCount: 0 goes to zero the same way under any minimum, which then holds only while a trigger is
// active.
func heldAtZero(k *scaled) *Finding {
	if k.failing() {
		return nil
	}
	active, _ := kube.FindCondition(k.conds, "Active")
	idle := k.so.Min() != 0 && k.so.Spec.IdleReplicaCount != nil && *k.so.Spec.IdleReplicaCount == 0
	if c, ok := kube.FindCondition(k.conds, "Paused"); ok && c.Status == "True" || active.Status != "False" || k.so.Min() != 0 && !idle {
		return nil
	}
	var types []string
	for _, t := range k.triggers {
		types = append(types, triggerName(t))
	}
	on, inactive := "its triggers, none of which is active", "none of its triggers is active"
	if len(types) == 1 {
		on, inactive = "its "+types[0]+", which is not active", "its "+types[0]+" is not active"
	}
	cause := fmt.Sprintf("KEDA holds %s at zero replicas: %s scales it between 0 and %d on %s, so {refuses}. KEDA wakes a workload for what its triggers count; a call to its Service does not wake it",
		k.scales(), k.name(), k.so.Max(), on)
	fix := fmt.Sprintf("If %s must answer calls at any time, set minReplicaCount to 1 on %s. To scale it from zero on HTTP calls, put KEDA's HTTP add-on in front of it (an HTTPScaledObject), which holds a call while the first pod starts. Otherwise make the callers wait and retry rather than exit.",
		k.scales(), k.name())
	if idle {
		cause = fmt.Sprintf("KEDA holds %s at zero replicas: %s sets idleReplicaCount 0, which takes it to zero while no trigger is active (it scales between %d and %d while one is), and %s, so {refuses}. KEDA wakes a workload for what its triggers count; a call to its Service does not wake it",
			k.scales(), k.name(), k.so.Min(), k.so.Max(), inactive)
		fix = fmt.Sprintf("If %s must answer calls at any time, remove idleReplicaCount from %s: its minReplicaCount, %d, then holds whether a trigger is active or not. To scale it from zero on HTTP calls, put KEDA's HTTP add-on in front of it (an HTTPScaledObject), which holds a call while the first pod starts. Otherwise make the callers wait and retry rather than exit.",
			k.scales(), k.name(), k.so.Min())
	}
	f := k.finding("KD499", "KEDA holds the workload at zero while something calls it", Critical, cause, fix,
		Evidence{Object: k.obj, What: "KEDA's Active condition is False, reason " + active.Reason, Detail: active.Message, Command: cmdGet(resScaledObject, k.ns, k.obj.Name, `{.status.conditions[?(@.type=="Active")]}`)},
		Evidence{Object: k.target.Ref(), What: fmt.Sprintf("%s has 0 replicas", k.scales()), Command: cmdGet(strings.ToLower(k.target.Kind), k.ns, k.target.Metadata.Name, "{.spec.replicas}")})
	return f
}

// KEDA's pause annotations: the first holds the workload at a number of replicas, the second where it is.
const (
	kedaPausedReplicas = "autoscaling.keda.sh/paused-replicas"
	kedaPaused         = "autoscaling.keda.sh/paused"
)

// pausedAtZero is KD500: the ScaledObject is paused by annotation with its workload at zero replicas, so KEDA
// leaves it there whatever its triggers count. Like KD499 the finding is made only when something calls the
// workload meanwhile; a paused ScaledObject that hurts no one is someone's decision.
func pausedAtZero(k *scaled) *Finding {
	c, _ := kube.FindCondition(k.conds, "Paused")
	ann, how := "", ""
	switch a := k.so.Metadata.Annotations; {
	case a[kedaPausedReplicas] != "":
		ann, how = kedaPausedReplicas, fmt.Sprintf("its annotation %s: %q holds %s at that many replicas", kedaPausedReplicas, a[kedaPausedReplicas], k.scales())
	case a[kedaPaused] == "true":
		ann, how = kedaPaused, fmt.Sprintf("its annotation %s: \"true\" holds %s where it was when the pause began, at zero replicas", kedaPaused, k.scales())
	case c.Status == "True":
		how = fmt.Sprintf("KEDA's Paused condition on it is True, and %s stays at zero replicas", k.scales())
	default:
		return nil
	}
	cause := fmt.Sprintf("%s is paused: %s, whatever its triggers count, so {refuses}", k.name(), how)
	fix := fmt.Sprintf("Remove the pause from %s and KEDA scales %s again.", k.name(), k.scales())
	if ann != "" {
		fix = fmt.Sprintf("Remove the annotation and KEDA scales %s again: kubectl annotate scaledobject %s%s %s-", k.scales(), word(k.obj.Name), nsFlag(k.ns), word(ann))
	}
	return k.finding("KD500", "ScaledObject is paused with its workload at zero", Critical, cause, fix,
		Evidence{Object: k.obj, What: "the ScaledObject's pause annotations and KEDA's Paused condition", Detail: c.Message, Command: cmdGet(resScaledObject, k.ns, k.obj.Name, "{.metadata.annotations}")},
		Evidence{Object: k.target.Ref(), What: fmt.Sprintf("%s has 0 replicas", k.scales()), Command: cmdGet(strings.ToLower(k.target.Kind), k.ns, k.target.Metadata.Name, "{.spec.replicas}")})
}

// reKedaManagedByHPA is KEDA's webhook refusing a ScaledObject whose workload an HPA already scales.
var reKedaManagedByHPA = regexp.MustCompile(`is already managed by the hpa '([^']+)'`)

// kedaHPA finds the ScaledObject an HPA was made for by KEDA: the one whose status names it, or that owns it.
func (ix *index) kedaHPA(h kube.HorizontalPodAutoscaler) (so *kube.ScaledObject, ok bool) {
	for i := range ix.s.ScaledObjects {
		o := &ix.s.ScaledObjects[i]
		if o.Metadata.Namespace != h.Metadata.Namespace {
			continue
		}
		if o.Status.HPAName != "" && o.Status.HPAName == h.Metadata.Name {
			return o, true
		}
		for _, ref := range h.Metadata.OwnerReferences {
			if ref.Kind == "ScaledObject" && ref.Name == o.Metadata.Name {
				return o, true
			}
		}
	}
	return nil, false
}

// scaleTargetHasHPA is KD501: an HPA someone made scales the workload the ScaledObject scales. KEDA scales
// through an HPA of its own, and two HPAs on one workload work against each other, so KEDA's webhook refuses the
// ScaledObject (at creation, or at KEDA's first update of it when the HPA came a moment earlier) and KEDA scales
// nothing.
func scaleTargetHasHPA(k *scaled) *Finding {
	if k.so == nil {
		return nil
	}
	kind, name := k.so.TargetKind(), k.so.Spec.ScaleTargetRef.Name
	hpa := ""
	if m := reKedaManagedByHPA.FindStringSubmatch(k.said); m != nil {
		hpa = m[1]
	}
	var ev []Evidence
	blind := false // the other HPA cannot read its own metrics, so nothing scales the workload
	for _, h := range k.ix.s.HPAs {
		if h.Metadata.Namespace != k.ns || h.Spec.ScaleTargetRef.Kind != kind || h.Spec.ScaleTargetRef.Name != name {
			continue
		}
		if _, own := k.ix.kedaHPA(h); own {
			continue
		}
		if hpa == "" || hpa == h.Metadata.Name {
			hpa = h.Metadata.Name
			c, ok := kube.FindCondition(h.Status.Conditions, "ScalingActive")
			blind = ok && c.Status == "False" && strings.HasPrefix(c.Reason, "FailedGet")
			ev = append(ev, Evidence{Object: h.Ref(), What: fmt.Sprintf("HPA %s scales %s %s too", hpa, kind, name), Command: cmdGet("hpa", k.ns, hpa, "{.spec.scaleTargetRef}")})
		}
	}
	if hpa == "" {
		return nil
	}
	rest := fmt.Sprintf("HPA %s goes on scaling the %s", hpa, kind)
	if blind {
		rest = fmt.Sprintf("HPA %s cannot read its own metrics, so nothing scales the %s", hpa, kind)
	}
	cause := fmt.Sprintf("%s and HPA %s both scale %s %s. KEDA scales through an HPA of its own, and two HPAs on one workload work against each other, so KEDA refuses the ScaledObject and scales nothing on its triggers; %s",
		k.name(), hpa, kind, name, rest)
	fix := fmt.Sprintf("Keep one of them. To scale with KEDA, delete HPA %s (a cpu or memory trigger in the ScaledObject does what it did), or have KEDA take it over: name it in spec.advanced.horizontalPodAutoscalerConfig.name of %s and annotate the ScaledObject scaledobject.keda.sh/transfer-hpa-ownership: \"true\". Otherwise delete the ScaledObject.",
		hpa, k.name())
	return k.finding("KD501", "ScaledObject's workload is already scaled by an HPA", Warning, k.andSaid(cause), fix, ev...)
}

// reKedaUnreachable is a connection of KEDA's that reached no server.
var reKedaUnreachable = regexp.MustCompile(`connection refused|no such host|no route to host|network is unreachable|connection reset`)

// reKedaNoQueue is RabbitMQ closing KEDA's channel because the queue it asks for was never declared.
var reKedaNoQueue = regexp.MustCompile(`no queue '([^']+)' in vhost '([^']+)'`)

// triggerFails is KD502, the rule for what the others do not name: KEDA says a trigger fails, or that it could not
// set the object up, and the finding quotes it. Where the error is a connection that reached no server and the
// trigger's address is a Service of the namespace without a ready pod, that is said.
func triggerFails(k *scaled) *Finding {
	if !k.failing() || k.said == "" {
		return nil
	}
	const title = "KEDA cannot scale on a trigger"
	does := "scales nothing on it"
	if k.sj != nil {
		does = "starts no Job for it"
	}
	if reKedaUnreachable.MatchString(k.said) || reKedaTimeout.MatchString(k.said) {
		for _, src := range k.sourceServices() {
			svc := src.svc
			if len(svc.Spec.Selector) == 0 {
				continue
			}
			matching, ready := 0, 0
			for _, p := range k.ix.s.Pods {
				if p.Metadata.Namespace == svc.Metadata.Namespace && kube.MatchesMap(svc.Spec.Selector, p.Metadata.Labels) && p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" {
					matching++
					if p.Ready() {
						ready++
					}
				}
			}
			if ready > 0 || !k.ix.read("pods") {
				continue
			}
			why := fmt.Sprintf("it selects %d pods and none is ready", matching)
			if matching == 0 {
				why = "no pod has its selector's labels " + kube.FormatMap(svc.Spec.Selector)
			}
			cause := fmt.Sprintf("%s's %s reads %s (%s), and Service %s has no ready pods (%s), so KEDA reaches no server and %s", k.name(), triggerName(src.trigger), src.value, src.setting, svc.Metadata.Name, why, does)
			fix := fmt.Sprintf("Bring up the pods of Service %s (their own findings, if any, say why they are not ready); KEDA reads the trigger again at its next poll.", svc.Metadata.Name)
			return k.finding("KD502", title, Warning, k.andSaid(cause), fix,
				Evidence{Object: svc.Ref(), What: fmt.Sprintf("Service %s has no ready pods: %s", svc.Metadata.Name, why), Command: kubectl("get", "endpointslices", "-n", svc.Metadata.Namespace, "-l", "kubernetes.io/service-name="+svc.Metadata.Name)})
		}
		cause := fmt.Sprintf("KEDA cannot reach the server %s reads, so it %s", k.itsTrigger(), does)
		fix := "Check the trigger's address from a pod of KEDA's namespace, where the operator connects from: the name must resolve there, the port must be the server's, and nothing between the two (a NetworkPolicy, a firewall, a mesh) may drop the connection."
		return k.finding("KD502", title, Warning, k.andSaid(cause), fix)
	}
	if m := reKedaNoQueue.FindStringSubmatch(k.said); m != nil {
		cause := fmt.Sprintf("RabbitMQ has no queue %s in vhost %s, which %s counts, so KEDA %s", m[1], m[2], k.itsTrigger(), does)
		fix := fmt.Sprintf("Declare the queue before KEDA counts it: a consumer that declares the queue itself cannot do so while it is at zero replicas, so let the producer, a Job or the broker's definitions make it. If it has another name or vhost, correct queueName and vhostName in %s.", k.name())
		return k.finding("KD502", title, Warning, k.andSaid(cause), fix)
	}
	cause := fmt.Sprintf("KEDA cannot scale on %s, so it %s", k.itsTrigger(), does)
	if _, ok := k.blamed(); !ok && len(k.triggers) > 1 {
		cause = fmt.Sprintf("KEDA cannot scale on a trigger of %s, so it %s", k.name(), does)
	}
	return k.finding("KD502", title, Warning, k.andSaid(cause), "Correct what KEDA's error names; the scaler's page in KEDA's documentation lists each setting, and the operator's log (kubectl logs -n keda deploy/keda-operator) has the error in full.")
}
