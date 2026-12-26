package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

var reMissingRequest = regexp.MustCompile(`missing request for (\S+) in container (\S+) of Pod (\S+)`)

// hpaFindings reports HorizontalPodAutoscalers that cannot do their job. A workload under such an HPA looks
// healthy; the failure is only in the HPA's conditions.
func hpaFindings(ix *index) []Finding {
	var out []Finding
	for _, h := range ix.s.HPAs {
		// An HPA that KEDA made for a ScaledObject is KEDA's to explain. At zero replicas it is switched off by
		// design: KEDA itself scales between zero and one. When its metrics fail because a trigger does, the
		// ScaledObject's finding says why. What is left is put in terms of the ScaledObject, where the fix goes.
		if so, ok := ix.kedaHPA(h); ok {
			if f := kedaOwnHPA(ix, h, so); f != nil {
				out = append(out, *f)
			}
			continue
		}
		if f := hpaTarget(ix, h); f != nil {
			out = append(out, *f)
		} else if f := hpaTargetKind(h); f != nil {
			out = append(out, *f)
		} else if f, shared := hpaShared(ix, h); shared {
			if f != nil {
				out = append(out, *f)
			}
		} else if f := hpaDisabled(h); f != nil {
			out = append(out, *f)
		} else if f := hpaContainer(ix, h); f != nil {
			out = append(out, *f)
		} else if f := hpaMetrics(h); f != nil {
			out = append(out, *f)
		} else if f := hpaAtMax(h); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

func hpaCondition(h kube.HorizontalPodAutoscaler, typ string) Evidence {
	return Evidence{Object: h.Ref(), What: typ + " condition",
		Command: cmdGet("hpa", h.Metadata.Namespace, h.Metadata.Name, fmt.Sprintf(`{.status.conditions[?(@.type=="%s")]}`, typ))}
}

// hpaMetrics finds an HPA whose ScalingActive condition is False because it cannot read the metrics it scales on.
func hpaMetrics(h kube.HorizontalPodAutoscaler) *Finding {
	c, ok := kube.FindCondition(h.Status.Conditions, "ScalingActive")
	if !ok || c.Status != "False" || !strings.HasPrefix(c.Reason, "FailedGet") {
		return nil
	}
	ev := hpaCondition(h, "ScalingActive")
	ev.What, ev.Detail = "ScalingActive is False, reason "+c.Reason, c.Message
	target := h.Spec.ScaleTargetRef.Kind + " " + h.Spec.ScaleTargetRef.Name
	f := &Finding{Rule: "KD176", Title: "HPA cannot read its metrics", Severity: Warning, Object: h.Ref(), Evidence: []Evidence{ev},
		Affects: []kube.Ref{{Kind: h.Spec.ScaleTargetRef.Kind, Namespace: h.Metadata.Namespace, Name: h.Spec.ScaleTargetRef.Name}}}
	switch m := reMissingRequest.FindStringSubmatch(c.Message); {
	case m != nil:
		f.Cause = fmt.Sprintf("HPA %s scales %s on %s utilization, but container %s sets no %s request, so utilization cannot be computed and the HPA does not scale",
			h.Metadata.Name, target, m[1], m[2], m[1])
		f.Fix = fmt.Sprintf("Set a %s request on container %s (utilization is usage divided by the request), or scale on an absolute target (AverageValue).", m[1], m[2])
	case adapterMissing(c.Message) != "":
		api := adapterMissing(c.Message)
		f.Cause = fmt.Sprintf("HPA %s scales %s on a metric of the %s API, and no adapter serves that API in this cluster, so the HPA does not scale: %s", h.Metadata.Name, target, api, clip(c.Message, 220))
		f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: "APIService", Name: "v1beta1." + api},
			What: "the APIService an adapter registers for " + api, Command: kubectl("get", "apiservices", "v1beta1."+api)})
		f.Fix = "Install an adapter that serves " + api + " and the metric: prometheus-adapter (or the monitoring vendor's) for custom.metrics.k8s.io, KEDA for external.metrics.k8s.io; or scale on cpu or memory, which metrics-server serves."
		if api == "external.metrics.k8s.io" {
			f.Fix = "Install an adapter that serves external.metrics.k8s.io and the metric (KEDA, with a ScaledObject in place of this HPA, makes one), or scale on cpu or memory, which metrics-server serves."
		}
	case reNoSuchMetric.MatchString(c.Message):
		m := reNoSuchMetric.FindStringSubmatch(c.Message)
		f.Cause = fmt.Sprintf("HPA %s scales %s on metric %s, and the adapter that serves custom metrics answers that it has no such metric, so the HPA does not scale: the app does not export it, the name differs, or the adapter has no rule that turns the series into it", h.Metadata.Name, target, m[1])
		f.Fix = fmt.Sprintf("List the metrics the adapter serves (kubectl get --raw /apis/custom.metrics.k8s.io/v1beta1) and compare with %s; for prometheus-adapter, check its rules (seriesQuery, name) and that the series carries namespace and pod labels.", m[1])
	case strings.Contains(c.Message, "metrics.k8s.io") && (strings.Contains(c.Message, "could not find the requested resource") ||
		strings.Contains(c.Message, "no metrics returned") || strings.Contains(c.Message, "unable to fetch metrics")):
		f.Cause = fmt.Sprintf("HPA %s cannot read resource metrics for %s, because the metrics API (metrics-server) is not answering, so the HPA does not scale", h.Metadata.Name, target)
		f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: "APIService", Name: "v1beta1.metrics.k8s.io"},
			What: "the resource metrics API", Command: "kubectl get apiservices v1beta1.metrics.k8s.io"})
		f.Fix = "Install metrics-server (or the cluster's metrics adapter) and check that the v1beta1.metrics.k8s.io APIService is Available."
	default:
		f.Cause = fmt.Sprintf("HPA %s cannot read the metrics it scales %s on, so it does not scale: %s", h.Metadata.Name, target, clip(c.Message, 220))
		f.Fix = "Check that the metric the HPA names exists and that its adapter (metrics-server, prometheus-adapter, KEDA) serves it."
	}
	return f
}

// reNoSuchMetric is a custom metrics adapter that answers but does not have the metric.
var reNoSuchMetric = regexp.MustCompile(`the server could not find the metric (\S+) for`)

// adapterMissing names the metrics API an HPA's message says no one serves: custom.metrics.k8s.io or
// external.metrics.k8s.io, when nothing registers it; "" otherwise.
func adapterMissing(msg string) string {
	for _, api := range []string{"custom.metrics.k8s.io", "external.metrics.k8s.io"} {
		if strings.Contains(msg, "no "+strings.TrimSuffix(api, ".metrics.k8s.io")+" metrics API ("+api+") registered") ||
			strings.Contains(msg, api) && strings.Contains(msg, "could not find the requested resource") {
			return api
		}
	}
	return ""
}

// hpaAtMax finds an HPA that computes more replicas than maxReplicas allows, so the workload runs short.
func hpaAtMax(h kube.HorizontalPodAutoscaler) *Finding {
	c, ok := kube.FindCondition(h.Status.Conditions, "ScalingLimited")
	if !ok || c.Status != "True" || c.Reason != "TooManyReplicas" {
		return nil
	}
	ev := hpaCondition(h, "ScalingLimited")
	ev.What, ev.Detail = "ScalingLimited is True, reason TooManyReplicas", c.Message
	target := h.Spec.ScaleTargetRef.Kind + " " + h.Spec.ScaleTargetRef.Name
	return &Finding{Rule: "KD177", Title: "HPA is held at its maximum", Severity: Warning, Object: h.Ref(),
		Cause: fmt.Sprintf("HPA %s wants more replicas of %s than its maxReplicas of %d, so the workload runs at %d replicas under more load than its target",
			h.Metadata.Name, target, h.Spec.MaxReplicas, h.Status.CurrentReplicas),
		Evidence: []Evidence{ev}, Fix: "Raise maxReplicas if the cluster has room, or lower the per-replica load (a higher target, faster replicas).",
		Affects: []kube.Ref{{Kind: h.Spec.ScaleTargetRef.Kind, Namespace: h.Metadata.Namespace, Name: h.Spec.ScaleTargetRef.Name}}}
}

// hpaTarget finds an HPA whose scaleTargetRef names a workload that does not exist.
func hpaTarget(ix *index, h kube.HorizontalPodAutoscaler) *Finding {
	c, ok := kube.FindCondition(h.Status.Conditions, "AbleToScale")
	if !ok || c.Status != "False" || c.Reason != "FailedGetScale" || !strings.Contains(c.Message, "not found") {
		return nil
	}
	ref := h.Spec.ScaleTargetRef
	ev := hpaCondition(h, "AbleToScale")
	ev.What, ev.Detail = "AbleToScale is False, reason FailedGetScale", c.Message
	evs := []Evidence{ev}
	if ix.read("deployments.apps") {
		evs = append(evs, Evidence{Object: kube.Ref{Kind: ref.Kind, Namespace: h.Metadata.Namespace, Name: ref.Name},
			What:    fmt.Sprintf("there is no %s %s in namespace %s", ref.Kind, ref.Name, h.Metadata.Namespace),
			Command: cmdGet(ref.Kind, h.Metadata.Namespace, ref.Name, "")})
	}
	cause := fmt.Sprintf("HPA %s scales %s %s, which does not exist in namespace %s, so it scales nothing", h.Metadata.Name, ref.Kind, ref.Name, h.Metadata.Namespace)
	fix := "Correct scaleTargetRef to the workload's kind and name, or delete the HPA if the workload is gone."
	var names []string
	for _, w := range ix.s.Workloads {
		if w.Kind == ref.Kind && w.Metadata.Namespace == h.Metadata.Namespace {
			names = append(names, w.Metadata.Name)
		}
	}
	if meant := nearestName(ref.Name, names); meant != "" {
		cause += fmt.Sprintf("; the namespace has %s %s, which differs by a letter or its spelling", ref.Kind, meant)
		fix = fmt.Sprintf("Correct scaleTargetRef's name, %s, to %s, the %s the namespace has.", ref.Name, meant, ref.Kind)
	}
	return &Finding{Rule: "KD178", Title: "HPA targets a workload that does not exist", Severity: Warning, Object: h.Ref(),
		Cause: cause, Evidence: evs, Fix: fix}
}

var reNoKind = regexp.MustCompile(`no matches for kind "([^"]+)" in group "([^"]*)"`)

// workloadGroups holds the API group each scalable workload kind is served in.
var workloadGroups = map[string]string{"Deployment": "apps", "StatefulSet": "apps", "ReplicaSet": "apps", "ReplicationController": ""}

// hpaTargetKind finds an HPA whose scaleTargetRef names a kind the cluster does not serve, in the group its
// apiVersion gives: a Deployment in extensions/v1beta1 or apps/v1beta2, removed in Kubernetes 1.16, or a kind
// written in lower case. The HPA cannot read or set the target's replicas, so it scales nothing.
func hpaTargetKind(h kube.HorizontalPodAutoscaler) *Finding {
	c, ok := kube.FindCondition(h.Status.Conditions, "AbleToScale")
	if !ok || c.Status != "False" || c.Reason != "FailedGetScale" {
		return nil
	}
	m := reNoKind.FindStringSubmatch(c.Message)
	if m == nil {
		return nil
	}
	ref := h.Spec.ScaleTargetRef
	kind, group := m[1], m[2]
	api := ref.APIVersion
	if api == "" {
		api = group
	}
	cause := fmt.Sprintf("HPA %s names its target as kind %s in apiVersion %s, and the cluster serves no %s in API group %q, so the HPA cannot read or set the replicas of %s and scales nothing", h.Metadata.Name, kind, api, kind, group, ref.Name)
	fix := fmt.Sprintf("Correct scaleTargetRef to the kind and apiVersion the workload is served as (kubectl api-resources lists them), and keep name %s.", ref.Name)
	for k, g := range workloadGroups {
		switch {
		case k == kind && g != group:
			want := "v1"
			if g != "" {
				want = g + "/v1"
			}
			fix = fmt.Sprintf("Set scaleTargetRef.apiVersion to %s: %ss are served from %s, and %s is an old version the API no longer serves.", want, kind, want, api)
			cause += fmt.Sprintf(" (%ss are served from %s)", kind, want)
		case k != kind && strings.EqualFold(k, kind):
			fix = fmt.Sprintf("Write the kind as %s, with its capital letters: kinds are case-sensitive.", k)
		}
	}
	ev := hpaCondition(h, "AbleToScale")
	ev.What, ev.Detail = "AbleToScale is False, reason FailedGetScale", c.Message
	return &Finding{Rule: "KD293", Title: "HPA names its target with a kind or apiVersion the cluster does not serve", Severity: Warning, Object: h.Ref(),
		Cause: cause, Evidence: []Evidence{ev, {Object: h.Ref(), What: fmt.Sprintf("scaleTargetRef: apiVersion %s, kind %s, name %s", ref.APIVersion, ref.Kind, ref.Name),
			Command: cmdGet("hpa", h.Metadata.Namespace, h.Metadata.Name, "{.spec.scaleTargetRef}")}},
		Fix: fix, Affects: []kube.Ref{{Kind: workloadKind(kind), Namespace: h.Metadata.Namespace, Name: ref.Name}}}
}

// workloadKind returns the kind as the API writes it, for a kind written in another case.
func workloadKind(kind string) string {
	for k := range workloadGroups {
		if strings.EqualFold(k, kind) {
			return k
		}
	}
	return kind
}

// hpaDisabled finds an HPA that has stopped scaling because its target has 0 replicas. The HPA controller leaves a
// workload at zero alone (ScalingActive is False, reason ScalingDisabled), so one scaled down by hand, or by a
// manifest that says replicas: 0, stays down whatever the load.
func hpaDisabled(h kube.HorizontalPodAutoscaler) *Finding {
	c, ok := kube.FindCondition(h.Status.Conditions, "ScalingActive")
	if !ok || c.Status != "False" || c.Reason != "ScalingDisabled" {
		return nil
	}
	ref, ns := h.Spec.ScaleTargetRef, h.Metadata.Namespace
	ev := hpaCondition(h, "ScalingActive")
	ev.What, ev.Detail = "ScalingActive is False, reason ScalingDisabled", c.Message
	return &Finding{Rule: "KD290", Title: "HPA is switched off: its target is scaled to zero", Severity: Warning, Object: h.Ref(),
		Cause: fmt.Sprintf("HPA %s does not scale %s %s: the %s has 0 replicas, and an HPA leaves a workload at zero alone, so it stays at zero whatever the load",
			h.Metadata.Name, ref.Kind, ref.Name, ref.Kind),
		Evidence: []Evidence{ev, {Object: kube.Ref{Kind: ref.Kind, Namespace: ns, Name: ref.Name}, What: fmt.Sprintf("%s %s asks for 0 replicas", ref.Kind, ref.Name),
			Command: cmdGet(strings.ToLower(ref.Kind), ns, ref.Name, "{.spec.replicas}")}},
		Fix:     fmt.Sprintf("Scale %s %s to 1 or more replicas and the HPA takes over again. If its manifest says replicas: 0, drop the replicas field, so applying the manifest does not undo what the HPA sets.", ref.Kind, ref.Name),
		Affects: []kube.Ref{{Kind: ref.Kind, Namespace: ns, Name: ref.Name}}}
}

// hpaShared finds HPAs that scale the same workload, or whose pods another HPA also controls. The HPA controller
// refuses to act on pods that more than one HPA controls (ScalingActive is False, reason AmbiguousSelector), so none
// of them scales anything. The finding is on the first of them by name; shared is true for every HPA of the group.
func hpaShared(ix *index, h kube.HorizontalPodAutoscaler) (f *Finding, shared bool) {
	ref, ns := h.Spec.ScaleTargetRef, h.Metadata.Namespace
	group := []kube.HorizontalPodAutoscaler{}
	for _, o := range ix.s.HPAs {
		if o.Metadata.Namespace == ns && o.Spec.ScaleTargetRef == ref {
			group = append(group, o)
		}
	}
	c, ok := kube.FindCondition(h.Status.Conditions, "ScalingActive")
	ambiguous := ok && c.Status == "False" && c.Reason == "AmbiguousSelector"
	if len(group) < 2 && !ambiguous {
		return nil, false
	}
	sort.Slice(group, func(i, j int) bool { return group[i].Metadata.Name < group[j].Metadata.Name })
	if len(group) > 1 && group[0].Metadata.Name != h.Metadata.Name {
		return nil, true
	}
	target := ref.Kind + " " + ref.Name
	var names []string
	var ev []Evidence
	for _, o := range group {
		names = append(names, o.Metadata.Name)
		ev = append(ev, Evidence{Object: o.Ref(), What: fmt.Sprintf("HPA %s has scaleTargetRef %s", o.Metadata.Name, target),
			Command: cmdGet("hpa", ns, o.Metadata.Name, "{.spec.scaleTargetRef}")})
	}
	cause := fmt.Sprintf("HPAs %s all scale %s: the HPA controller does not act on pods that more than one HPA controls, so none of them scales it",
		strings.Join(names, " and "), target)
	fix := fmt.Sprintf("Keep one HPA for %s and list every metric in it (an HPA with several metrics scales to the highest answer); delete the others.", target)
	if len(group) < 2 {
		cause = fmt.Sprintf("HPA %s does not scale %s: another HPA controls the same pods, and the HPA controller does not act on pods that more than one HPA controls (%s)",
			h.Metadata.Name, target, clip(c.Message, 200))
		fix = "Give each HPA a workload whose pods no other HPA's target selects: the targets' selectors overlap, so make their pod labels distinct, or delete the extra HPA."
	}
	if ambiguous {
		e := hpaCondition(h, "ScalingActive")
		e.What, e.Detail = "ScalingActive is False, reason AmbiguousSelector", c.Message
		ev = append(ev, e)
	}
	return &Finding{Rule: "KD291", Title: "More than one HPA controls the same pods", Severity: Warning, Object: h.Ref(), Cause: cause, Evidence: ev, Fix: fix,
		Affects: []kube.Ref{{Kind: ref.Kind, Namespace: ns, Name: ref.Name}}}, true
}

// hpaContainer finds an HPA with a ContainerResource metric that names a container its target's pods do not have
// (KD299): the metric is the usage of that one container, so with no such container there is nothing to average and
// the HPA does not scale. Renaming a container, or adding a sidecar and pointing the HPA at the wrong one, does it.
func hpaContainer(ix *index, h kube.HorizontalPodAutoscaler) *Finding {
	ref := kube.Ref{Kind: h.Spec.ScaleTargetRef.Kind, Namespace: h.Metadata.Namespace, Name: h.Spec.ScaleTargetRef.Name}
	w, ok := ix.workloads[ref]
	if !ok {
		return nil
	}
	var have []string
	for _, c := range w.Spec.Template.Spec.Containers {
		have = append(have, c.Name)
	}
	for _, c := range w.Spec.Template.Spec.InitContainers {
		if c.RestartPolicy == "Always" {
			have = append(have, c.Name) // a sidecar runs beside the app and has metrics of its own
		}
	}
	for i, m := range h.Spec.Metrics {
		if m.ContainerResource == nil || m.ContainerResource.Container == "" || slices.Contains(have, m.ContainerResource.Container) {
			continue
		}
		want, res := m.ContainerResource.Container, m.ContainerResource.Name
		target := ref.Kind + " " + ref.Name
		cause := fmt.Sprintf("HPA %s scales %s on the %s of container %s, and the pods of %s have no container of that name (they have %s), so the HPA has nothing to measure and does not scale",
			h.Metadata.Name, target, res, want, target, strings.Join(have, ", "))
		fix := fmt.Sprintf("Set metrics[%d].containerResource.container of HPA %s to the container to scale on (%s), or scale on the whole pod with a Resource metric.", i, h.Metadata.Name, strings.Join(have, ", "))
		if meant := nearestName(want, have); meant != "" {
			cause += fmt.Sprintf("; container %s differs by a letter or its spelling", meant)
			fix = fmt.Sprintf("Set metrics[%d].containerResource.container of HPA %s to %s.", i, h.Metadata.Name, meant)
		}
		return &Finding{Rule: "KD299", Title: "HPA scales on a container its target's pods do not have", Severity: Warning, Object: h.Ref(), Cause: cause, Fix: fix,
			Affects: []kube.Ref{ref},
			Evidence: []Evidence{{Object: h.Ref(), What: fmt.Sprintf("the HPA's metric names container %s", want),
				Command: cmdGet("hpa", h.Metadata.Namespace, h.Metadata.Name, `{.spec.metrics[*].containerResource}`)},
				{Object: ref, What: fmt.Sprintf("%s's containers are %s", target, strings.Join(have, ", ")),
					Command: cmdGet(strings.ToLower(ref.Kind), ref.Namespace, ref.Name, `{.spec.template.spec.containers[*].name}`)}}}
	}
	return nil
}

// kedaOwnHPA judges an HPA that KEDA made for a ScaledObject. Its conditions mean other things than a hand-made
// HPA's, and what is wrong with it is fixed on the ScaledObject: KEDA writes the HPA again from it.
func kedaOwnHPA(ix *index, h kube.HorizontalPodAutoscaler, so *kube.ScaledObject) *Finding {
	k := &scaled{ix: ix, obj: so.Ref(), ns: so.Metadata.Namespace, so: so, triggers: so.Spec.Triggers, conds: so.Status.Conditions}
	if f := hpaAtMax(h); f != nil {
		f.Cause += fmt.Sprintf("; the HPA is KEDA's, made for ScaledObject %s, whose maxReplicaCount is the limit", so.Metadata.Name)
		f.Fix = fmt.Sprintf("Raise maxReplicaCount on ScaledObject %s if the cluster has room (KEDA writes the HPA again from it; a change made to the HPA itself is undone), or lower the load each replica takes: a higher threshold on the trigger, faster replicas.", so.Metadata.Name)
		return f
	}
	if k.failing() {
		return nil
	}
	if f := hpaMetrics(h); f != nil {
		c, _ := kube.FindCondition(h.Status.Conditions, "ScalingActive")
		f.Cause = fmt.Sprintf("HPA %s, which KEDA made for ScaledObject %s, cannot read the metrics KEDA serves it, though KEDA reports the ScaledObject's triggers as working, so the HPA does not scale %s %s: %s",
			h.Metadata.Name, so.Metadata.Name, h.Spec.ScaleTargetRef.Kind, h.Spec.ScaleTargetRef.Name, clip(c.Message, 220))
		f.Fix = "Check KEDA's metrics server, which the HPA reads through the external metrics API: the keda-metrics-apiserver Deployment in KEDA's namespace must be running and reach the operator, and the v1beta1.external.metrics.k8s.io APIService must be Available."
		f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: "APIService", Name: "v1beta1.external.metrics.k8s.io"}, What: "the API KEDA serves its metrics through", Command: "kubectl get apiservices v1beta1.external.metrics.k8s.io"})
		return f
	}
	return nil
}
