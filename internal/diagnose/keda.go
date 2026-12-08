package diagnose

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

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
	scaleTargetMissing,
	scaleTargetNotScalable,
	triggerAuthMissing,
	triggerAuthSourceMissing,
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
	list := Evidence{Object: kube.Ref{Kind: kind, Namespace: k.ns, Name: "*"}, What: what, Command: "kubectl get " + strings.ToLower(kind) + "s" + nsFlag(k.ns)}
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

// andSaid ends a cause with KEDA's own error, when it has reported one.
func (k *scaled) andSaid(cause string) string {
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
		res := resTriggerAuth + nsFlag(k.ns)
		if kind == "ClusterTriggerAuthentication" {
			where, list, other, otherList, res = "the cluster", k.ix.s.ClusterTriggerAuthentications, "TriggerAuthentication", k.ix.s.TriggerAuthentications, resClusterTriggerAuth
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
			Evidence{Object: kube.Ref{Kind: kind, Namespace: map[bool]string{true: k.ns}[kind == "TriggerAuthentication"], Name: name}, What: what, Command: "kubectl get " + res})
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
						Evidence{Object: kube.Ref{Kind: kind, Namespace: k.ns, Name: ref.Name}, What: fmt.Sprintf("namespace %s has no %s %s", k.ns, kind, ref.Name), Command: "kubectl get " + src.kind + " " + ref.Name + nsFlag(k.ns)})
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
						Command: fmt.Sprintf("kubectl get %s %s%s -o go-template='{{range $k, $v := .data}}{{$k}}{{\"\\n\"}}{{end}}'", src.kind, ref.Name, nsFlag(k.ns))})
			}
		}
	}
	return nil
}
