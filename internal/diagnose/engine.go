package diagnose

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// Diagnose finds the root causes in a snapshot.
func Diagnose(s *snapshot.Snapshot) Report {
	ix := newIndex(s)
	r := Report{Context: s.Context, ServerVersion: s.ServerVersion, Namespaces: s.Namespaces,
		CollectedAt: s.CollectedAt.UTC().Format("2006-01-02 15:04 MST"), Gaps: s.Gaps,
		Checked: Checked{Pods: len(s.Pods), Services: len(s.Services), PVCs: len(s.PVCs), Nodes: len(s.Nodes)}}

	// Pods: one problem each, grouped by owner and cause.
	type group struct {
		owner kube.Ref
		probs []*problem
	}
	groups := map[string]*group{}
	var order []string
	var bare []*problem                // failed runs of a CronJob whose log could not be read any more
	links := map[kube.Ref][]kube.Ref{} // PVC -> pods waiting for it
	var linked []kube.Pod              // those pods: their owners are explained by the claim's finding
	pods := append([]kube.Pod(nil), s.Pods...)
	sort.Slice(pods, func(i, j int) bool { return pods[i].Ref().String() < pods[j].Ref().String() })
	for _, p := range pods {
		pr := podProblem(ix, p)
		if pr == nil {
			continue
		}
		if pr.linkTo != nil {
			links[*pr.linkTo] = append(links[*pr.linkTo], p.Ref())
			linked = append(linked, p)
			continue
		}
		if exitOnly(ix, pr) {
			bare = append(bare, pr)
			continue
		}
		owner := ix.owner(p)
		k := owner.String() + "|" + pr.key
		if groups[k] == nil {
			groups[k] = &group{owner: owner}
			order = append(order, k)
		}
		groups[k].probs = append(groups[k].probs, pr)
	}
	for _, pr := range bare {
		owner := ix.owner(pr.pod)
		k := owner.String() + "|" + pr.key
		if same := sameExit(pr, owner, order, func(k string) []*problem { return groups[k].probs }); same != "" {
			k = same
		} else if cj, ok := ix.cronJob(owner); ok && ix.jobs[controllerRef(pr.pod)] == nil && cronJobFailuresDeleted(ix, cj) != nil {
			continue // KD297 says why this run's Job, pod and log are gone, and that is the finding
		}
		if groups[k] == nil {
			groups[k] = &group{owner: owner}
			order = append(order, k)
		}
		groups[k].probs = append(groups[k].probs, pr)
	}
	explained := map[kube.Ref]bool{}
	podsTo := map[kube.Ref]int{} // pod -> index of the finding that explains it
	for _, k := range order {
		g := groups[k]
		f := fromProblems(ix, g.owner, g.probs)
		for _, pr := range g.probs {
			podsTo[pr.pod.Ref()] = len(r.Findings)
			// The pod's own controller is explained too: a Job grouped under its CronJob needs no finding of its own.
			if o, ok := pr.pod.Metadata.Controller(); ok {
				explained[kube.Ref{Kind: o.Kind, Namespace: pr.pod.Metadata.Namespace, Name: o.Name}] = true
			}
		}
		// A pod that is slow to go is left over from a run that has ended: it says nothing of how the CronJob does.
		if g.owner.Kind != "CronJob" || slices.ContainsFunc(g.probs, func(pr *problem) bool { return pr.rule != "KD194" }) {
			explained[g.owner] = true
		}
		r.Findings = append(r.Findings, f)
	}

	// A workload whose pods wait for a claim is explained by the claim's finding: its stalled rollout is that, later.
	for _, p := range linked {
		explained[ix.owner(p)] = true
		if o, ok := p.Metadata.Controller(); ok {
			explained[kube.Ref{Kind: o.Kind, Namespace: p.Metadata.Namespace, Name: o.Name}] = true
		}
	}

	// Storage: a pending claim is the root cause for the pods that wait for it.
	for _, f := range storageFindings(ix) {
		f.Affects = append(f.Affects, links[f.Object]...)
		for _, pod := range links[f.Object] {
			podsTo[pod] = len(r.Findings) // a Service left without endpoints by these pods is the claim's, too
		}
		delete(links, f.Object)
		r.Findings = append(r.Findings, f)
	}
	for claim, ps := range links { // a claim that is pending with nothing we can explain
		for _, pod := range ps {
			podsTo[pod] = len(r.Findings)
		}
		r.Findings = append(r.Findings, Finding{Rule: "KD143", Title: "Pod waits for a PersistentVolumeClaim", Severity: Critical,
			Object: claim, Cause: fmt.Sprintf("pods wait for PersistentVolumeClaim %s, which is not bound", claim.Name),
			Evidence: []Evidence{{Object: claim, What: "PersistentVolumeClaim is not bound", Command: cmdGet("pvc", claim.Namespace, claim.Name, "{.status}")},
				{Object: claim, What: "events", Command: cmdEvents(claim)}},
			Fix: "Read the claim's events: its StorageClass's provisioner reports why it has not created a volume.", Affects: ps})
	}

	for _, f := range controllerFindings(ix) {
		explained[f.Object] = true
		r.Findings = append(r.Findings, f)
	}

	// Services: root causes of their own, and Services left without endpoints by a pod problem.
	svcFindings, blocked := serviceFindings(ix)
	r.Findings = append(r.Findings, svcFindings...)
	r.Findings = append(r.Findings, ingressFindings(ix)...)
	r.Findings = append(r.Findings, gatewayFindings(ix)...)
	r.Findings = append(r.Findings, certificateNotRenewed(ix)...)
	r.Findings = append(r.Findings, externalSecretStale(ix)...)
	for _, svc := range sortedRefs(blocked) {
		attached := false
		for _, pod := range blocked[svc] {
			if i, ok := podsTo[pod]; ok {
				addAffect(&r.Findings[i], svc)
				attached = true
			}
		}
		if !attached {
			r.Findings = append(r.Findings, noReadyEndpoints(ix, svc, blocked[svc]))
		}
	}

	r.Findings = append(r.Findings, rolloutFindings(ix, explained)...)
	r.Findings = append(r.Findings, cronJobFindings(ix, explained)...)
	r.Findings = append(r.Findings, hpaFindings(ix)...)
	r.Findings = append(r.Findings, kedaFindings(ix)...)
	r.Findings = kedaHolds(ix, r.Findings)
	r.Findings = append(r.Findings, monitoringFindings(ix)...)
	r.Findings = append(r.Findings, prometheusRuleFindings(ix)...)
	r.Findings = append(r.Findings, prometheusFindings(ix)...)
	r.Findings = append(r.Findings, pdbFindings(ix)...)
	for _, f := range rbacFindings(ix) {
		if !reported(r.Findings, f) {
			r.Findings = append(r.Findings, f)
		}
	}
	for _, f := range networkPolicyFindings(ix) {
		if !reported(r.Findings, f) {
			r.Findings = append(r.Findings, f)
		}
	}
	r.Findings = append(r.Findings, statefulSetFindings(ix)...)
	r.Findings = append(r.Findings, nodeFindings(ix)...)
	r.Findings = append(r.Findings, namespaceFindings(ix)...)
	r.Findings = append(r.Findings, heldByFinalizer(ix)...)
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Object.String() < b.Object.String()
	})
	replacedFirst(r.Findings)
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	return r
}

// replacedFirst puts a CronJob that replaces its own runs (KD280) before the pod it left terminating (KD194): the pod is
// being deleted because its run was replaced, so the schedule is what to change.
func replacedFirst(fs []Finding) {
	for j := range fs {
		if fs[j].Rule != "KD280" {
			continue
		}
		i := slices.IndexFunc(fs[:j], func(f Finding) bool { return f.Rule == "KD194" && f.Object == fs[j].Object })
		if i >= 0 {
			f := fs[j]
			copy(fs[i+1:j+1], fs[i:j])
			fs[i] = f
		}
	}
}

// exitOnly reports whether all that is known of a CronJob's failed run is its exit code: the pod was deleted after the
// pods were read and before its log was. An older run goes when a newer one fails (failedJobsHistoryLimit), so a
// diagnosis made as the schedule turns over meets one now and then.
func exitOnly(ix *index, pr *problem) bool {
	if pr.rule != "KD110" || pr.pod.Status.Phase != "Failed" || ix.owner(pr.pod).Kind != "CronJob" {
		return false
	}
	_, logged := ix.logs[logKey{pr.pod.Metadata.Namespace, pr.pod.Metadata.Name, pr.container}]
	return !logged
}

// sameExit finds the group of the same CronJob whose runs ended in the same container with the same exit code and left
// a log that says why. A run without a log is another of those, not a cause of its own.
func sameExit(pr *problem, owner kube.Ref, order []string, probs func(string) []*problem) string {
	code, ok := exitCode(pr)
	if !ok {
		return ""
	}
	for _, k := range order {
		if !strings.HasPrefix(k, owner.String()+"|") {
			continue
		}
		for _, other := range probs(k) {
			if c, ok := exitCode(other); ok && c == code && other.container == pr.container {
				return k
			}
		}
	}
	return ""
}

func exitCode(pr *problem) (int32, bool) {
	for _, cs := range pr.pod.Status.ContainerStatuses {
		if cs.Name == pr.container && cs.State.Terminated != nil {
			return cs.State.Terminated.ExitCode, true
		}
	}
	return 0, false
}

// controllerRef is the object that controls the pod, or the zero Ref.
func controllerRef(p kube.Pod) kube.Ref {
	o, ok := p.Metadata.Controller()
	if !ok {
		return kube.Ref{}
	}
	return kube.Ref{Kind: o.Kind, Namespace: p.Metadata.Namespace, Name: o.Name}
}

// fromProblems turns the problems of one owner's pods, which share a cause, into one finding on the owner.
func fromProblems(ix *index, owner kube.Ref, probs []*problem) Finding {
	first := probs[0]
	f := Finding{Rule: first.rule, Title: first.title, Severity: first.severity, Object: owner, Cause: first.cause,
		Evidence: first.evidence, Fix: first.fix}
	for _, pr := range probs {
		f.Affects = append(f.Affects, pr.pod.Ref())
	}
	if owner.Kind == "Pod" {
		f.Affects = nil
	}
	if w, ok := ix.workloads[owner]; ok {
		desired, ready := w.Desired(), w.Ready()
		if ready > 0 && f.Severity == Critical {
			f.Severity = Warning
		}
		if owner.Kind != "Pod" {
			f.Cause += fmt.Sprintf("; %s %s has %d of %d replicas ready", owner.Kind, owner.Name, ready, desired)
		}
		if owner.Kind == "StatefulSet" {
			staleRevision(w, probs, &f)
		}
		if owner.Kind == "StatefulSet" && w.Spec.PodManagementPolicy != "Parallel" {
			if missing := uncreatedOrdinals(ix, owner, desired); len(missing) > 0 {
				verb := "are"
				if len(missing) == 1 {
					verb = "is"
				}
				f.Cause += fmt.Sprintf(", and it creates its pods in order, each once the one before is ready, so %s %s not created yet", strings.Join(missing, ", "), verb)
			}
		}
	}
	return f
}

func addAffect(f *Finding, r kube.Ref) {
	for _, x := range f.Affects {
		if x == r {
			return
		}
	}
	f.Affects = append(f.Affects, r)
}

func noReadyEndpoints(ix *index, svc kube.Ref, pods []kube.Ref) Finding {
	names := make([]string, 0, len(pods))
	for _, p := range pods {
		names = append(names, p.Name)
	}
	return Finding{Rule: "KD162", Title: "Service has no ready pods", Severity: Critical, Object: svc,
		Cause: fmt.Sprintf("Service %s selects %d pods and none of them is ready (%s)", svc.Name, len(pods), strings.Join(names, ", ")),
		Evidence: []Evidence{{Object: svc, What: "selected pods are not ready",
			Command: kubectl("get", "pods", "-n", svc.Namespace, "-o", "wide")}},
		Fix:     "Find why the selected pods are not ready (kubectl describe pod) and fix that; the Service recovers on its own.",
		Affects: pods}
}

func sortedRefs[V any](m map[kube.Ref]V) []kube.Ref {
	out := make([]kube.Ref, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// uncreatedOrdinals lists the pods of a StatefulSet, by name, that do not exist yet among its first desired ordinals.
func uncreatedOrdinals(ix *index, sts kube.Ref, desired int32) []string {
	have := map[string]bool{}
	for _, p := range ix.s.Pods {
		if p.Metadata.Namespace == sts.Namespace {
			have[p.Metadata.Name] = true
		}
	}
	var missing []string
	for i := int32(0); i < desired; i++ {
		if name := fmt.Sprintf("%s-%d", sts.Name, i); !have[name] {
			missing = append(missing, name)
		}
	}
	return missing
}

// reported says whether a finding for a pod already rests on the object a finding of the same rule is about: the
// pod's finding names that object as its cause, so saying it again would count one cause twice.
func reported(findings []Finding, f Finding) bool {
	for _, g := range findings {
		if g.Rule != f.Rule {
			continue
		}
		for _, e := range g.Evidence {
			if e.Object == f.Object {
				return true
			}
		}
	}
	return false
}
