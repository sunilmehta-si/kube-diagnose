package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// Why Kueue has not admitted a Job. Kueue keeps a Job it manages suspended until the Job's ClusterQueue has quota
// for it, and writes its reason on the Job's Workload; the Job says only that it is suspended. These rules read the
// Workload, the LocalQueue the Job names, the ClusterQueue behind it and its ResourceFlavors, and name what is in
// the way.

const (
	kueueQueueLabel = "kueue.x-k8s.io/queue-name"
	resWorkload     = "workloads.kueue.x-k8s.io"
	resLocalQueue   = "localqueues.kueue.x-k8s.io"
	resClusterQueue = "clusterqueues.kueue.x-k8s.io"
	resFlavor       = "resourceflavors.kueue.x-k8s.io"
	resCheck        = "admissionchecks.kueue.x-k8s.io"
	// kueueNamespace is where Kueue's manifests install its controller.
	kueueNamespace = "kueue-system"
)

// kueueWait is an object that waits for Kueue to admit it: the object, the queues behind it, and what Kueue wrote on
// its Workload.
type kueueWait struct {
	ix   *index
	obj  kube.Ref
	held time.Duration
	lq   kube.LocalQueue
	// cq is the ClusterQueue the LocalQueue feeds, when the cluster has it.
	cq    kube.ClusterQueue
	hasCQ bool
	// w is the object's Workload, when Kueue has made one.
	w    kube.QueuedWorkload
	hasW bool
	// said is the message of the Workload's QuotaReserved condition while it is False: Kueue's own reason.
	said string
	// ev is the evidence that the object waits.
	ev []Evidence
	// pod is set when the object is a pod Kueue holds behind its scheduling gate, not a suspended Job.
	pod *kube.Pod
	// cqUnread is set when the ClusterQueues could not be read, as for a user with rights in one namespace only: cq
	// then has the queue's name alone, and what Kueue wrote on the Workload and the LocalQueue is all there is.
	cqUnread bool
}

// kueueRules are tried in order: what makes the queue unusable before what makes this Workload not fit.
var kueueRules = []func(*kueueWait) *Finding{
	noWorkload,
	deactivatedWorkload,
	podsReadyTimeout,
	admissionCheckHolds,
	missingClusterQueue,
	stoppedQueue,
	unreadClusterQueue,
	missingFlavor,
	inactiveClusterQueue,
	namespaceNotAdmitted,
	resourceNotCovered,
	exceedsMaxQuota,
	flavorDoesNotFit,
	preemptedWorkload,
	quotaInUse,
}

// kueueHold says why Kueue has not admitted the object that names LocalQueue queue, from the queues and the
// object's Workload; nil when they give no reason more precise than "it waits".
func kueueHold(ix *index, obj kube.Ref, queue string, held time.Duration, ev []Evidence) *Finding {
	return kueueReason(ix, obj, nil, queue, held, ev, kueueRules)
}

// kueuePodRules are the rules that hold for a pod behind Kueue's gate: those about the queue and about what the pod
// asks for. A pod is not suspended and queued again as a Job is, so the rules on eviction do not apply to it.
var kueuePodRules = []func(*kueueWait) *Finding{
	missingClusterQueue,
	stoppedQueue,
	unreadClusterQueue,
	missingFlavor,
	inactiveClusterQueue,
	namespaceNotAdmitted,
	resourceNotCovered,
	exceedsMaxQuota,
	flavorDoesNotFit,
	quotaInUse,
}

// kueueGateHold says why Kueue has not admitted the gated pod that names LocalQueue queue; nil when the queues and
// the pod's Workload give no reason.
func kueueGateHold(ix *index, p kube.Pod, queue string, held time.Duration, ev []Evidence) *Finding {
	return kueueReason(ix, p.Ref(), &p, queue, held, ev, kueuePodRules)
}

func kueueReason(ix *index, obj kube.Ref, pod *kube.Pod, queue string, held time.Duration, ev []Evidence, rules []func(*kueueWait) *Finding) *Finding {
	lq, ok := localQueue(ix, obj.Namespace, queue)
	if !ok {
		return nil
	}
	k := &kueueWait{ix: ix, obj: obj, held: held, lq: lq, ev: ev, pod: pod}
	k.cq, k.hasCQ = clusterQueue(ix, lq.Spec.ClusterQueue)
	if !k.hasCQ && ix.s.KueueAPI == "served" && !ix.read(resClusterQueue) {
		k.cqUnread = true
		k.cq.Metadata.Name = lq.Spec.ClusterQueue
	}
	if k.w, k.hasW = workloadOf(ix, obj); k.hasW {
		if c, ok := kube.FindCondition(k.w.Status.Conditions, "QuotaReserved"); ok && c.Status == "False" {
			k.said = c.Message
		}
	}
	for _, rule := range rules {
		if f := rule(k); f != nil {
			return f
		}
	}
	return nil
}

// waits is how a cause begins: what waits, for how long, and in which queue.
func (k *kueueWait) waits() string {
	if k.pod != nil {
		return fmt.Sprintf("the pod has waited %s behind Kueue's scheduling gate for Kueue to admit it from LocalQueue %s", k.held, k.lq.Metadata.Name)
	}
	return fmt.Sprintf("%s %s has waited %s for Kueue to admit it from LocalQueue %s", k.obj.Kind, k.obj.Name, k.held, k.lq.Metadata.Name)
}

// finding is a finding on the waiting object, with the evidence that it waits, what Kueue said on its Workload,
// and the rule's own evidence.
func (k *kueueWait) finding(rule, title string, sev Severity, cause, fix string, more ...Evidence) *Finding {
	ev := append([]Evidence{}, k.ev...)
	if k.hasW && k.said != "" {
		ev = append(ev, Evidence{Object: k.w.Ref(), What: "Kueue's Workload for " + k.it() + " has no quota reserved", Detail: k.said,
			Command: cmdGet(resWorkload, k.w.Metadata.Namespace, k.w.Metadata.Name, `{.status.conditions[?(@.type=="QuotaReserved")]}`)})
	}
	return &Finding{Rule: rule, Title: title, Severity: sev, Object: k.obj, Cause: cause, Evidence: append(ev, more...), Fix: fix}
}

// it names the waiting object in a sentence: the Job, the pod.
func (k *kueueWait) it() string {
	if k.pod != nil {
		return "the pod"
	}
	return "the " + k.obj.Kind
}

// itsPods names the pods that would run: the Job's pods, or the pod itself.
func (k *kueueWait) itsPods() string {
	if k.pod != nil {
		return "the pod"
	}
	return "the " + k.obj.Kind + "'s pods"
}

// takes is the object of "no flavor takes ...": its pods for a Job, it for a pod.
func (k *kueueWait) takes() string {
	if k.pod != nil {
		return "it"
	}
	return "its pods"
}

// requests is the subject and verb of what is asked for: its pods request, it requests.
func (k *kueueWait) requests() string {
	if k.pod != nil {
		return "it requests"
	}
	return "its pods request"
}

// hasQueue reports whether the ClusterQueue is known at least by name: read, or named by the LocalQueue while the
// ClusterQueues could not be read.
func (k *kueueWait) hasQueue() bool { return k.hasCQ || k.cqUnread }

// unreadOr is what the ClusterQueue shows, or, when it could not be read, that it could not.
func (k *kueueWait) unreadOr(what string) string {
	if k.cqUnread {
		return "ClusterQueue " + k.cq.Metadata.Name + " could not be read here (reading ClusterQueues takes a cluster-wide right); someone who can read it sees"
	}
	return what
}

// lqEvidence is the LocalQueue and the ClusterQueue it names.
func (k *kueueWait) lqEvidence() Evidence {
	return Evidence{Object: kube.Ref{Kind: "LocalQueue", Namespace: k.lq.Metadata.Namespace, Name: k.lq.Metadata.Name},
		What:    "LocalQueue " + k.lq.Metadata.Name + " feeds ClusterQueue " + k.lq.Spec.ClusterQueue,
		Command: cmdGet(resLocalQueue, k.lq.Metadata.Namespace, k.lq.Metadata.Name, `{.spec.clusterQueue}`)}
}

// missingClusterQueue is KD470: the LocalQueue feeds a ClusterQueue the cluster does not have, so nothing holds
// quota for it and Kueue admits nothing from it.
func missingClusterQueue(k *kueueWait) *Finding {
	name := k.lq.Spec.ClusterQueue
	if k.hasCQ {
		return nil
	}
	// The absence is known when the ClusterQueues were read, or when Kueue says so itself.
	said := strings.Contains(k.said, "ClusterQueue "+name+" doesn't exist") || strings.Contains(k.said, "ClusterQueue "+name+" not found")
	listed := k.ix.s.KueueAPI == "served" && k.ix.read(resClusterQueue) && (len(k.ix.s.ClusterQueues) > 0 || k.hasW)
	if !said && !listed {
		return nil
	}
	cause := fmt.Sprintf("%s, which feeds ClusterQueue %s, and the cluster has no ClusterQueue %s: nothing holds quota for the queue, so Kueue admits nothing from it", k.waits(), name, name)
	fix := fmt.Sprintf("Create ClusterQueue %s with the quota the queue should have, or point the LocalQueue at an existing ClusterQueue; a LocalQueue's spec.clusterQueue cannot be changed, so delete LocalQueue %s and create it again (what waits in it is queued again).", name, k.lq.Metadata.Name)
	var have []string
	for _, cq := range k.ix.s.ClusterQueues {
		have = append(have, cq.Metadata.Name)
	}
	sort.Strings(have)
	what := "the cluster has no ClusterQueues"
	if len(have) > 0 {
		what = "the cluster's ClusterQueues: " + strings.Join(have, ", ")
	} else if k.cqUnread {
		what = "the ClusterQueues could not be read here; Kueue itself says the queue does not exist"
	}
	listEv := Evidence{Object: kube.Ref{Kind: "ClusterQueue", Name: "*"}, What: what, Command: kubectl("get", resClusterQueue)}
	if near := nearestName(name, have); near != "" {
		cause += fmt.Sprintf("; there is a ClusterQueue %s, which is probably the one meant", near)
		fix = fmt.Sprintf("Delete LocalQueue %s and create it again with spec.clusterQueue: %s (the field cannot be changed in place; what waits in the queue is queued again), or create ClusterQueue %s.", k.lq.Metadata.Name, near, name)
	} else if len(have) > 0 && k.ix.read(resClusterQueue) {
		cause += "; the cluster's ClusterQueues are " + strings.Join(have, ", ")
	}
	return k.finding("KD470", "LocalQueue feeds a ClusterQueue that does not exist", Critical, cause, fix, k.lqEvidence(), listEv)
}

// stopped reports whether a queue's stopPolicy holds it: Hold admits nothing new, HoldAndDrain also evicts what
// was admitted.
func stopped(policy string) bool { return policy == "Hold" || policy == "HoldAndDrain" }

// stoppedQueue is KD472: the LocalQueue or its ClusterQueue has a stopPolicy that holds it, so Kueue admits
// nothing from it until someone sets the policy back.
func stoppedQueue(k *kueueWait) *Finding {
	kind, res, name, ns, policy := "LocalQueue", resLocalQueue, k.lq.Metadata.Name, k.lq.Metadata.Namespace, k.lq.Spec.StopPolicy
	if !stopped(policy) {
		if !k.hasCQ || !stopped(k.cq.Spec.StopPolicy) {
			return nil
		}
		kind, res, name, ns, policy = "ClusterQueue", resClusterQueue, k.cq.Metadata.Name, "", k.cq.Spec.StopPolicy
	}
	which := "the queue"
	if kind == "ClusterQueue" {
		which = "its ClusterQueue " + name
	}
	cause := fmt.Sprintf("%s, and %s is stopped: its spec.stopPolicy is %s, so Kueue admits nothing from it until the policy is None", k.waits(), which, policy)
	if policy == "HoldAndDrain" {
		cause += "; HoldAndDrain also evicts what the queue had admitted, so Jobs that ran are suspended again"
	}
	if kind == "ClusterQueue" && k.cq.Status.PendingWorkloads > 1 {
		cause += fmt.Sprintf("; %d workloads wait in the ClusterQueue", k.cq.Status.PendingWorkloads)
	}
	fix := fmt.Sprintf("When the queue should admit again, set the policy back: kubectl patch %s %s%s --type=merge -p '{\"spec\":{\"stopPolicy\":\"None\"}}'. A stopPolicy is set by hand (for maintenance, or to drain a queue), so ask who set it before changing it.", word(res), word(name), nsFlag(ns))
	return k.finding("KD472", "Kueue queue is stopped", Warning, cause, fix,
		Evidence{Object: kube.Ref{Kind: kind, Namespace: ns, Name: name}, What: kind + " " + name + " has spec.stopPolicy: " + policy, Command: cmdGet(res, ns, name, `{.spec.stopPolicy}`)})
}

// inactive is the ClusterQueue's Active condition when it says the queue admits nothing.
func (k *kueueWait) inactive() (kube.Condition, bool) {
	if !k.hasCQ {
		return kube.Condition{}, false
	}
	c, ok := kube.FindCondition(k.cq.Status.Conditions, "Active")
	return c, ok && c.Status == "False"
}

// cqEvidence is the ClusterQueue's Active condition.
func (k *kueueWait) cqEvidence(c kube.Condition) Evidence {
	return Evidence{Object: kube.Ref{Kind: "ClusterQueue", Name: k.cq.Metadata.Name}, What: "ClusterQueue " + k.cq.Metadata.Name + " is not active: " + c.Reason, Detail: c.Message,
		Command: cmdGet(resClusterQueue, "", k.cq.Metadata.Name, `{.status.conditions[?(@.type=="Active")]}`)}
}

// missingFlavor is KD471: the ClusterQueue counts its quota in a ResourceFlavor the cluster does not have, which
// makes the whole queue inactive: it admits nothing, whatever quota it lists.
func missingFlavor(k *kueueWait) *Finding {
	if !k.hasCQ {
		return nil
	}
	c, inactive := k.inactive()
	var have, missing []string
	for _, f := range k.ix.s.ResourceFlavors {
		have = append(have, f.Metadata.Name)
	}
	sort.Strings(have)
	if k.ix.read(resFlavor) && (len(have) > 0 || inactive) {
		seen := map[string]bool{}
		for _, g := range k.cq.Spec.ResourceGroups {
			for _, f := range g.Flavors {
				if !seen[f.Name] && !slices.Contains(have, f.Name) {
					missing = append(missing, f.Name)
				}
				seen[f.Name] = true
			}
		}
	}
	// Kueue's own word, when the flavors could not be read: "references missing ResourceFlavor(s): a,b".
	if len(missing) == 0 && inactive && c.Reason == "FlavorNotFound" {
		if _, list, ok := strings.Cut(c.Message, "ResourceFlavor(s): "); ok {
			list, _, _ = strings.Cut(list, " ")
			missing = strings.Split(strings.TrimRight(list, ".,"), ",")
		}
	}
	if len(missing) == 0 || (!inactive && len(k.cq.Status.Conditions) > 0) {
		return nil
	}
	cq, flavors := k.cq.Metadata.Name, "ResourceFlavor"
	if len(missing) > 1 {
		flavors = "ResourceFlavors"
	}
	cause := fmt.Sprintf("%s, and its ClusterQueue %s is inactive: it counts quota in %s %s, which the cluster does not have, and a ClusterQueue with a flavor missing admits nothing", k.waits(), cq,
		flavors, strings.Join(missing, ", "))
	fix := fmt.Sprintf("Create %s %s (an empty spec is a flavor for any node; nodeLabels pin it to a kind of node), or name an existing flavor in ClusterQueue %s's spec.resourceGroups. The queue becomes active, and admits what waits, as soon as every flavor it names exists.",
		flavors, strings.Join(missing, ", "), cq)
	if near := nearestName(missing[0], have); near != "" && len(missing) == 1 {
		cause += fmt.Sprintf("; there is a ResourceFlavor %s, which is probably the one meant", near)
		fix = fmt.Sprintf("Name flavor %s in ClusterQueue %s's spec.resourceGroups in place of %s, or create ResourceFlavor %s. The queue becomes active, and admits what waits, as soon as every flavor it names exists.", near, cq, missing[0], missing[0])
	} else if len(have) > 0 {
		cause += "; the cluster's ResourceFlavors are " + strings.Join(have, ", ")
	}
	ev := []Evidence{k.lqEvidence()}
	if inactive {
		ev = append(ev, k.cqEvidence(c))
	}
	what := "the cluster has no ResourceFlavors"
	if len(have) > 0 {
		what = "the cluster's ResourceFlavors: " + strings.Join(have, ", ")
	}
	ev = append(ev, Evidence{Object: kube.Ref{Kind: "ResourceFlavor", Name: "*"}, What: what, Command: kubectl("get", resFlavor)})
	return k.finding("KD471", "ClusterQueue names a ResourceFlavor that does not exist", Critical, cause, fix, ev...)
}

// inactiveClusterQueue is KD473: the ClusterQueue is inactive for a reason other than a stopPolicy or a missing
// flavor (those have their own rules): an AdmissionCheck it names is missing or not ready, its topology is
// missing, its cohort has a cycle, or it is being deleted. An inactive ClusterQueue admits nothing.
func inactiveClusterQueue(k *kueueWait) *Finding {
	c, ok := k.inactive()
	if !ok {
		return nil
	}
	cq := k.cq.Metadata.Name
	_, detail, _ := strings.Cut(strings.TrimSuffix(c.Message, "."), "Can't admit new workloads: ")
	var why, fix string
	var more []Evidence
	switch c.Reason {
	case "AdmissionCheckNotFound":
		why = "it names an AdmissionCheck the cluster does not have (" + detail + "), and a ClusterQueue whose check is missing admits nothing"
		fix = fmt.Sprintf("Create the AdmissionCheck, or remove it from ClusterQueue %s's admission checks (spec.admissionChecksStrategy, or spec.admissionChecks in older releases): kubectl get admissionchecks.kueue.x-k8s.io lists the checks there are.", cq)
		if missing, have := k.missingChecks(); len(missing) > 0 {
			why = fmt.Sprintf("it names %s %s, which the cluster does not have, and a ClusterQueue whose check is missing admits nothing", pluralWord(len(missing), "AdmissionCheck"), strings.Join(missing, ", "))
			if near := nearestName(missing[0], have); near != "" && len(missing) == 1 {
				why += fmt.Sprintf("; there is an AdmissionCheck %s, which is probably the one meant", near)
				fix = fmt.Sprintf("Name check %s in ClusterQueue %s's admission checks (spec.admissionChecksStrategy, or spec.admissionChecks in older releases) in place of %s, or create AdmissionCheck %s.", near, cq, missing[0], missing[0])
			} else if len(have) > 0 {
				why += "; the cluster's AdmissionChecks are " + strings.Join(have, ", ")
			}
			more = append(more, Evidence{Object: kube.Ref{Kind: "AdmissionCheck", Name: "*"}, What: "the cluster's AdmissionChecks: " + orNone(strings.Join(have, ", ")), Command: kubectl("get", resCheck)})
		}
	case "AdmissionCheckInactive":
		why = "an AdmissionCheck it names is not active (" + detail + "): the check's controller is not running, or the check's parameters object is missing"
		fix = "Read the check's Active condition (kubectl get admissionchecks.kueue.x-k8s.io -o yaml): install or start the controller its spec.controllerName names, and create the object its spec.parameters points at."
		var parts []string
		for _, ac := range k.checks() {
			a, ok := kube.FindCondition(ac.Status.Conditions, "Active")
			if ok && a.Status == "True" {
				continue
			}
			one := fmt.Sprintf("AdmissionCheck %s, which controller %s answers, ", ac.Metadata.Name, orNone(ac.Spec.ControllerName))
			if !ok {
				one += "has no Active condition: no controller has taken it, so that controller is not running or not installed"
			} else {
				one += fmt.Sprintf("is not active (%s): %s", a.Reason, strings.TrimSuffix(a.Message, "."))
			}
			if pr := ac.Spec.Parameters; pr != nil {
				one += fmt.Sprintf("; its parameters are %s %s", pr.Kind, pr.Name)
			}
			parts = append(parts, one)
			more = append(more, Evidence{Object: kube.Ref{Kind: "AdmissionCheck", Name: ac.Metadata.Name}, What: "AdmissionCheck " + ac.Metadata.Name + " is not active", Detail: a.Message,
				Command: cmdGet(resCheck, "", ac.Metadata.Name, `{.spec.controllerName}{" "}{.spec.parameters}{" "}{.status.conditions}`)})
		}
		if len(parts) > 0 {
			why = "a check it names is not active, and Kueue admits nothing through an inactive check: " + strings.Join(parts, ". ")
		}
	case "TopologyNotFound":
		why = "a flavor of it uses topology-aware scheduling with a Topology the cluster does not have (" + detail + ")"
		fix = "Create the Topology the ResourceFlavor's spec.topologyName names, or remove topologyName from the flavor."
	case "CohortCycleDetected":
		why = "its cohort's parents form a cycle (" + detail + "), so Kueue cannot work out what the queue may borrow"
		fix = "Break the cycle: read each Cohort's parent (spec.parentName, or spec.parent in older releases) and remove the one that points back."
	case "Terminating":
		why = "it is being deleted, and stays, inactive, until the workloads it admitted have finished"
		fix = fmt.Sprintf("Point LocalQueue %s at another ClusterQueue (delete and recreate it: spec.clusterQueue cannot be changed), or create ClusterQueue %s again once it is gone.", k.lq.Metadata.Name, cq)
	default:
		why = "Kueue says " + orNone(strings.TrimSuffix(c.Message, "."))
		fix = fmt.Sprintf("Correct what the condition names in ClusterQueue %s; it admits what waits as soon as its Active condition is True.", cq)
	}
	cause := fmt.Sprintf("%s, and its ClusterQueue %s is inactive (%s): %s", k.waits(), cq, c.Reason, why)
	if n := k.cq.Status.PendingWorkloads; n > 1 {
		cause += fmt.Sprintf("; %d workloads wait in it", n)
	}
	return k.finding("KD473", "ClusterQueue is inactive", Critical, cause, fix, append([]Evidence{k.lqEvidence(), k.cqEvidence(c)}, more...)...)
}

// checks are the AdmissionChecks the ClusterQueue names that the cluster has, in the queue's order.
func (k *kueueWait) checks() []kube.AdmissionCheck {
	var out []kube.AdmissionCheck
	for _, name := range k.cq.CheckNames() {
		for _, ac := range k.ix.s.AdmissionChecks {
			if ac.Metadata.Name == name {
				out = append(out, ac)
			}
		}
	}
	return out
}

// missingChecks are the AdmissionChecks the ClusterQueue names and the cluster does not have, with the names of
// those it has; nothing when the checks could not be read.
func (k *kueueWait) missingChecks() (missing, have []string) {
	if !k.ix.read(resCheck) {
		return nil, nil
	}
	for _, ac := range k.ix.s.AdmissionChecks {
		have = append(have, ac.Metadata.Name)
	}
	sort.Strings(have)
	for _, name := range k.cq.CheckNames() {
		if !slices.Contains(have, name) {
			missing = append(missing, name)
		}
	}
	return missing, have
}

// namespaceNotAdmitted is KD474: the ClusterQueue's namespaceSelector does not select the Job's namespace, so the
// queue takes nothing from it; a ClusterQueue with no namespaceSelector at all takes from no namespace.
func namespaceNotAdmitted(k *kueueWait) *Finding {
	if !k.hasCQ {
		return nil
	}
	ns, cq, sel := k.obj.Namespace, k.cq.Metadata.Name, k.cq.Spec.NamespaceSelector
	labels, known := namespaceLabels(k.ix, ns)
	said := strings.Contains(k.said, "namespace doesn't match") || strings.Contains(k.said, "namespaceSelector")
	var cause, fix string
	switch {
	case sel == nil && (said || len(k.cq.Status.Conditions) > 0):
		cause = fmt.Sprintf("%s, and its ClusterQueue %s has no spec.namespaceSelector, which selects no namespace at all: the queue admits nothing from namespace %s, or from any other", k.waits(), cq, ns)
		fix = fmt.Sprintf("Give ClusterQueue %s a namespaceSelector: {} admits from every namespace, and matchLabels admits from the namespaces that carry the labels.", cq)
	case sel != nil && (known && !sel.Matches(labels) || !known && said):
		cause = fmt.Sprintf("%s, and its ClusterQueue %s admits only from namespaces that match its namespaceSelector (%s), which namespace %s does not", k.waits(), cq, selectorString(*sel), ns)
		if known {
			cause += fmt.Sprintf(": its labels are %s", orNone(kube.FormatMap(labels)))
		}
		fix = fmt.Sprintf("Label namespace %s so the selector matches it, or widen ClusterQueue %s's spec.namespaceSelector; Kueue admits what waits once the namespace matches.", ns, cq)
		if len(sel.MatchExpressions) == 0 && len(sel.MatchLabels) > 0 {
			var set []string
			for key, v := range sel.MatchLabels {
				if labels[key] != v {
					set = append(set, key+"="+v)
				}
			}
			sort.Strings(set)
			fix = fmt.Sprintf("If namespace %s should use this queue, label it: kubectl label namespace %s %s. Otherwise point LocalQueue %s at a ClusterQueue that admits from it.", ns, word(ns), words(set), k.lq.Metadata.Name)
		}
	default:
		return nil
	}
	return k.finding("KD474", "ClusterQueue does not admit from the namespace", Critical, cause, fix, k.lqEvidence(),
		Evidence{Object: kube.Ref{Kind: "ClusterQueue", Name: cq}, What: "ClusterQueue " + cq + "'s namespaceSelector", Command: cmdGet(resClusterQueue, "", cq, `{.spec.namespaceSelector}`)},
		Evidence{Object: kube.Ref{Kind: "Namespace", Name: ns}, What: "the labels of namespace " + ns, Command: cmdGet("namespace", "", ns, `{.metadata.labels}`)})
}

// reNotCovered is Kueue finding no resource group of the ClusterQueue for a resource the Workload requests.
var reNotCovered = regexp.MustCompile(`resource (\S+) unavailable in ClusterQueue`)

// covered lists the resources the ClusterQueue has quota for, in the order it lists them.
func covered(cq kube.ClusterQueue) []string {
	var out []string
	for _, g := range cq.Spec.ResourceGroups {
		for _, r := range g.CoveredResources {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// resourceNotCovered is KD475: the Job requests a resource the ClusterQueue gives no quota for. Kueue counts every
// resource a pod requests, so one request outside the queue's coveredResources (memory, most often, in a queue set
// up for cpu or GPUs alone) keeps the Job out for ever, however much of the rest is free.
func resourceNotCovered(k *kueueWait) *Finding {
	m := reNotCovered.FindStringSubmatch(k.said)
	if m == nil || !k.hasQueue() {
		return nil
	}
	res, cq, have := m[1], k.cq.Metadata.Name, covered(k.cq)
	if slices.Contains(have, res) {
		return nil // the queue was changed since Kueue last looked
	}
	cause := fmt.Sprintf("%s, and %s %s, which ClusterQueue %s has no quota for: Kueue counts every resource a pod requests, and admits a workload only when each is covered", k.waits(), k.requests(), res, cq)
	if len(have) > 0 {
		cause += fmt.Sprintf("; the queue covers %s", strings.Join(have, ", "))
	} else if k.ix.read(resClusterQueue) {
		cause += "; the queue has no resource groups at all"
	}
	fix := fmt.Sprintf("Add %s to a resource group of ClusterQueue %s: to spec.resourceGroups[].coveredResources, with a nominalQuota for it in every flavor of that group. Or drop the request from %s if it is not meant. A resource Kueue should never count (a device plugin's by-product, say) goes in the Kueue configuration's resources.excludeResourcePrefixes.", res, cq, k.itsPods())
	return k.finding("KD475", "Job requests a resource its ClusterQueue has no quota for", Critical, cause, fix, k.lqEvidence(),
		Evidence{Object: kube.Ref{Kind: "ClusterQueue", Name: cq}, What: k.unreadOr("the resources ClusterQueue " + cq + " covers: " + orNone(strings.Join(have, ", "))),
			Command: cmdGet(resClusterQueue, "", cq, `{.spec.resourceGroups[*].coveredResources}`)})
}

// reExceedsMax is Kueue finding that a Workload asks for more of a resource than the ClusterQueue can ever give it
// in a flavor: its own quota and all it may borrow.
var reExceedsMax = regexp.MustCompile(`insufficient quota for (\S+) in flavor (\S+), previously considered podsets requests \(([^)]*)\) \+ current podset request \(([^)]*)\) > maximum capacity \(([^)]*)\)`)

// nominal is the ClusterQueue's own quota for a resource in a flavor, as written.
func nominal(cq kube.ClusterQueue, flavor, resource string) (string, bool) {
	for _, g := range cq.Spec.ResourceGroups {
		for _, f := range g.Flavors {
			for _, r := range f.Resources {
				if f.Name == flavor && r.Name == resource {
					return r.NominalQuota, true
				}
			}
		}
	}
	return "", false
}

// cohort is the cohort the ClusterQueue borrows from, if any.
func cohort(cq kube.ClusterQueue) string {
	if cq.Spec.CohortName != "" {
		return cq.Spec.CohortName
	}
	return cq.Spec.Cohort
}

// exceedsMaxQuota is KD476: the Job asks for more of a resource than its ClusterQueue could give it with nothing
// else running, its own quota and what it may borrow together, in every flavor. No waiting helps: it never fits.
func exceedsMaxQuota(k *kueueWait) *Finding {
	all := reExceedsMax.FindAllStringSubmatch(k.said, -1)
	if len(all) == 0 || !k.hasQueue() || strings.Contains(k.said, "insufficient unused quota") {
		return nil // an "unused quota" part means some flavor could fit once others finish
	}
	cq := k.cq.Metadata.Name
	var parts []string
	for _, m := range all {
		res, flavor, earlier, request, max := m[1], m[2], m[3], m[4], m[5]
		part := fmt.Sprintf("%s of %s in flavor %s, where the queue can give at most %s", request, res, flavor, max)
		if earlier != "0" && earlier != "" {
			part = fmt.Sprintf("%s of %s in flavor %s on top of %s for its other pod sets, where the queue can give at most %s", request, res, flavor, earlier, max)
		}
		if q, ok := nominal(k.cq, flavor, res); ok {
			part += fmt.Sprintf(" (nominalQuota %s", q)
			if c := cohort(k.cq); c != "" {
				part += ", and what it may borrow from cohort " + c
			}
			part += ")"
		}
		parts = append(parts, part)
	}
	cause := fmt.Sprintf("%s, and it asks for more than ClusterQueue %s can ever give: %s. This is not a wait for others to finish: %s would not fit in an empty queue", k.waits(), cq, strings.Join(parts, "; "), k.it())
	fix := fmt.Sprintf("Make the Job smaller (its pods' requests times its parallelism is what Kueue counts), or raise ClusterQueue %s's nominalQuota for the resource", cq)
	if k.pod != nil {
		fix = fmt.Sprintf("Lower the pod's requests in its owner's pod template, or raise ClusterQueue %s's nominalQuota for the resource", cq)
	}
	if cohort(k.cq) != "" {
		fix += ", or its borrowingLimit"
	} else {
		fix += "; a queue in a cohort can also borrow what the cohort's other queues leave unused"
	}
	if k.pod != nil {
		fix += "."
	} else {
		fix += ". For a Job that may run with fewer pods, partial admission (the kueue.x-k8s.io/job-min-parallelism annotation) lets Kueue admit it at a lower parallelism."
	}
	return k.finding("KD476", "Job asks for more than its ClusterQueue can ever give", Critical, cause, fix, k.lqEvidence(),
		Evidence{Object: kube.Ref{Kind: "ClusterQueue", Name: cq}, What: "ClusterQueue " + cq + "'s quota per flavor and resource",
			Command: cmdGet(resClusterQueue, "", cq, `{range .spec.resourceGroups[*].flavors[*]}{.name}{": "}{.resources}{"\n"}{end}`)})
}

// reQuotaInUse is Kueue finding a flavor's quota taken by workloads it admitted earlier.
var reQuotaInUse = regexp.MustCompile(`insufficient unused quota for (\S+) in flavor (\S+), (\S+) more needed`)

// holders names the objects of the namespaces read whose Workloads the ClusterQueue has admitted and not finished:
// what holds its quota, as far as the snapshot sees.
func holders(ix *index, cq string) []string {
	var out []string
	for _, w := range ix.s.QueuedWorkloads {
		if w.Status.Admission == nil || w.Status.Admission.ClusterQueue != cq {
			continue
		}
		if c, ok := kube.FindCondition(w.Status.Conditions, "Finished"); ok && c.Status == "True" {
			continue
		}
		name := "Workload " + w.Metadata.Name
		if o, ok := w.Owner(); ok {
			name = o.Kind + " " + o.Name
		}
		out = append(out, name+" ("+w.Metadata.Namespace+")")
	}
	sort.Strings(out)
	return out
}

// quotaInUse is KD477: the queue is in order and the Job fits it, but workloads admitted earlier hold the quota. It
// is the ordinary wait, said with what is short and what holds it.
func quotaInUse(k *kueueWait) *Finding {
	all := reQuotaInUse.FindAllStringSubmatch(k.said, -1)
	if len(all) == 0 || !k.hasQueue() {
		return nil
	}
	cq := k.cq.Metadata.Name
	var short []string
	for _, m := range all {
		short = append(short, fmt.Sprintf("%s more %s in flavor %s", strings.TrimRight(m[3], ",."), m[1], m[2]))
	}
	cause := fmt.Sprintf("%s, and ClusterQueue %s has no unused quota for it: it needs %s, which workloads admitted earlier hold", k.waits(), cq, strings.Join(short, ", or "))
	held := holders(k.ix, cq)
	if n := int(k.cq.Status.AdmittedWorkloads); n > 0 {
		cause += fmt.Sprintf("; the queue has %s admitted", plural(n, "workload"))
	}
	if len(held) > 0 {
		cause += "; of the namespaces read, it has admitted " + strings.Join(held[:min(len(held), 5)], ", ")
		if len(held) > 5 {
			cause += fmt.Sprintf(" and %d more", len(held)-5)
		}
	}
	if n := int(k.cq.Status.PendingWorkloads); n > 1 {
		cause += fmt.Sprintf("; %d workloads wait in it", n)
	}
	fix := fmt.Sprintf("The Job starts when admitted workloads finish and free the quota. To run it sooner: delete Jobs that hold quota and are done with their work or stuck, raise ClusterQueue %s's nominalQuota if the nodes have room, or give the Job a WorkloadPriorityClass (label kueue.x-k8s.io/priority-class) in a queue whose spec.preemption lets higher priority preempt.", cq)
	if k.pod != nil {
		fix = fmt.Sprintf("The pod starts when admitted workloads finish and free the quota. To run it sooner: delete workloads that hold quota and are done or stuck, raise ClusterQueue %s's nominalQuota if the nodes have room, or give the pod a WorkloadPriorityClass (label kueue.x-k8s.io/priority-class on its template) in a queue whose spec.preemption lets higher priority preempt. A Deployment or StatefulSet that should always run belongs in a queue with quota set aside for it.", cq)
	}
	return k.finding("KD477", "ClusterQueue's quota is in use", Warning, cause, fix, k.lqEvidence(),
		Evidence{Object: kube.Ref{Kind: "ClusterQueue", Name: cq}, What: k.unreadOr(fmt.Sprintf("ClusterQueue %s: %d admitted, %d pending", cq, k.cq.Status.AdmittedWorkloads, k.cq.Status.PendingWorkloads)),
			Command: cmdGet(resClusterQueue, "", cq, `{.status.admittedWorkloads}{" admitted, "}{.status.pendingWorkloads}{" pending; usage: "}{.status.flavorsUsage}`)},
		Evidence{Object: kube.Ref{Kind: "Workload", Namespace: k.obj.Namespace, Name: "*"}, What: "the namespace's Workloads, with the ClusterQueue that admitted each",
			Command: kubectl("get", resWorkload, "-n", k.obj.Namespace)})
}

// reFlavorTaint and reFlavorAffinity are Kueue passing over a flavor for the pods themselves, whatever quota it
// has: they do not tolerate a taint of the flavor, or their node selector or affinity contradicts its labels.
var (
	reFlavorTaint    = regexp.MustCompile(`untolerated taint .*? in flavor (\S+?)[,.]?(?: |$)`)
	reFlavorAffinity = regexp.MustCompile(`flavor (\S+) doesn't match node affinity`)
)

func resourceFlavor(ix *index, name string) (kube.ResourceFlavor, bool) {
	for _, f := range ix.s.ResourceFlavors {
		if f.Metadata.Name == name {
			return f, true
		}
	}
	return kube.ResourceFlavor{}, false
}

// podTemplateOf is the pod template of the waiting object, when it is a Job that was read.
func (k *kueueWait) podTemplateOf() (kube.PodSpec, bool) {
	if k.pod != nil {
		return k.pod.Spec, true
	}
	for _, j := range k.ix.s.Jobs {
		if k.obj.Kind == "Job" && j.Metadata.Namespace == k.obj.Namespace && j.Metadata.Name == k.obj.Name {
			return j.Spec.Template.Spec, true
		}
	}
	return kube.PodSpec{}, false
}

// flavorDoesNotFit is KD478: no flavor of the ClusterQueue takes the Job's pods, and not for lack of quota: the
// pods do not tolerate a flavor's taint, or select nodes its labels rule out. Waiting changes nothing.
func flavorDoesNotFit(k *kueueWait) *Finding {
	taints, affinity := reFlavorTaint.FindAllStringSubmatch(k.said, -1), reFlavorAffinity.FindAllStringSubmatch(k.said, -1)
	if len(taints)+len(affinity) == 0 || !k.hasQueue() || strings.Contains(k.said, "insufficient unused quota") {
		return nil // a flavor that only lacks quota will take the Job later
	}
	cq := k.cq.Metadata.Name
	pod, hasPod := k.podTemplateOf()
	var parts, fixes []string
	ev := []Evidence{k.lqEvidence()}
	for _, m := range taints {
		name := m[1]
		part := "flavor " + name + " has a taint the pods do not tolerate"
		if f, ok := resourceFlavor(k.ix, name); ok && len(f.Spec.NodeTaints) > 0 {
			var ts, tol []string
			for _, t := range f.Spec.NodeTaints {
				ts = append(ts, taintString(t))
				tol = append(tol, fmt.Sprintf("{key: %s, operator: Exists, effect: %s}", t.Key, t.Effect))
			}
			part = fmt.Sprintf("flavor %s has %s %s, which the pods do not tolerate", name, pluralWord(len(ts), "taint"), strings.Join(ts, ", "))
			fixes = append(fixes, fmt.Sprintf("to use flavor %s, add to the pod template's tolerations %s (or put the toleration in the flavor's spec.tolerations, and Kueue adds it to what it admits)", name, strings.Join(tol, ", ")))
		}
		parts = append(parts, part)
		ev = append(ev, Evidence{Object: kube.Ref{Kind: "ResourceFlavor", Name: name}, What: "ResourceFlavor " + name + "'s node taints", Command: cmdGet(resFlavor, "", name, `{.spec.nodeTaints}`)})
	}
	for _, m := range affinity {
		name := m[1]
		part := "flavor " + name + "'s node labels contradict the pods' node selector or affinity"
		if f, ok := resourceFlavor(k.ix, name); ok && hasPod {
			var clash []string
			for key, v := range pod.NodeSelector {
				if fv, set := f.Spec.NodeLabels[key]; set && fv != v {
					clash = append(clash, fmt.Sprintf("%s=%s where the flavor's nodes have %s=%s", key, v, key, fv))
				}
			}
			sort.Strings(clash)
			if len(clash) > 0 {
				part = fmt.Sprintf("flavor %s is for other nodes than the pods select: their nodeSelector has %s", name, strings.Join(clash, ", "))
			}
		}
		parts = append(parts, part)
		fixes = append(fixes, fmt.Sprintf("to use flavor %s, drop the node selector or affinity on the labels the flavor sets: Kueue adds the flavor's own nodeLabels to the pods it admits", name))
		ev = append(ev, Evidence{Object: kube.Ref{Kind: "ResourceFlavor", Name: name}, What: "ResourceFlavor " + name + "'s node labels", Command: cmdGet(resFlavor, "", name, `{.spec.nodeLabels}`)})
	}
	cause := fmt.Sprintf("%s, and no flavor of ClusterQueue %s takes %s, whatever quota is free: %s", k.waits(), cq, k.takes(), strings.Join(parts, "; "))
	fix := "Kueue admits the Job once a flavor fits its pods: " + strings.Join(fixes, "; ") + ". The Job's pod template cannot be changed while it waits, so delete the Job and create it again."
	if k.pod != nil {
		fix = "Kueue admits the pod once a flavor fits it: " + strings.Join(fixes, "; ") + ". Change the pod template of the pod's owner (its Deployment or StatefulSet); a pod made on its own must be deleted and created again."
	}
	return k.finding("KD478", "No flavor of the ClusterQueue fits the Job's pods", Critical, cause, fix, ev...)
}

// taintString writes a taint as kubectl does: key=value:effect.
func taintString(t kube.Taint) string {
	if t.Value == "" {
		return t.Key + ":" + t.Effect
	}
	return t.Key + "=" + t.Value + ":" + t.Effect
}

// pluralWord is the word, with an s for more than one.
func pluralWord(n int, word string) string {
	if n == 1 {
		return word
	}
	return word + "s"
}

// deactivatedWorkload is KD479: the Job's Workload has spec.active: false, so Kueue has evicted it and will not
// admit it again until someone activates it. Kueue deactivates a Workload itself when it gives up on it; the
// Evicted condition says for what.
func deactivatedWorkload(k *kueueWait) *Finding {
	if !k.hasW || k.w.Spec.Active == nil || *k.w.Spec.Active {
		return nil
	}
	ns, name := k.w.Metadata.Namespace, k.w.Metadata.Name
	c, _ := kube.FindCondition(k.w.Status.Conditions, "Evicted")
	why := "someone set spec.active: false on it (Kueue gives no cause of its own)"
	fix := "Activate it when the Job should queue again"
	switch {
	case strings.Contains(c.Reason, "RequeuingLimitExceeded"):
		why = "Kueue gave up on it: each time it was admitted its pods were not all ready within Kueue's waitForPodsReady timeout, and it has used up the retries the configuration allows (requeuingStrategy.backoffLimitCount)"
		fix = "First find why the pods did not become ready in time (an image that pulls slowly, pods that stay Pending, a failing start): running the Job outside Kueue once shows it. Then activate the Workload"
	case strings.Contains(c.Reason, "MaximumExecutionTimeExceeded"):
		why = "it ran past its maximum execution time (the Job's kueue.x-k8s.io/max-exec-time-seconds label), so Kueue stopped it"
		fix = "Raise the label's value on a new Job if the work needs longer, or find why it ran long. To let this one queue again, activate the Workload"
	case strings.Contains(c.Reason, "AdmissionCheck"):
		why = "an admission check rejected it"
		fix = "Read the check's message on the Workload (status.admissionChecks) and correct what it names. Then activate the Workload"
	}
	cause := fmt.Sprintf("%s %s is suspended and will stay so: Kueue's Workload for it, %s, is deactivated (spec.active: false), and Kueue admits no deactivated Workload; %s", k.obj.Kind, k.obj.Name, name, why)
	if c.Message != "" && c.Reason != "" {
		cause += fmt.Sprintf(". Kueue says: %s", strings.TrimSuffix(c.Message, "."))
	}
	fix += fmt.Sprintf(": kubectl patch %s %s%s --type=merge -p '{\"spec\":{\"active\":true}}'.", resWorkload, word(name), nsFlag(ns))
	ev := append([]Evidence{}, k.ev...)
	ev = append(ev, Evidence{Object: k.w.Ref(), What: "Workload " + name + " has spec.active: false", Detail: c.Message,
		Command: cmdGet(resWorkload, ns, name, `{.spec.active}{" "}{.status.conditions[?(@.type=="Evicted")]}`)})
	return &Finding{Rule: "KD479", Title: "Kueue has deactivated the Job's Workload", Severity: Critical, Object: k.obj, Cause: cause, Evidence: ev, Fix: fix}
}

// evicted is the Workload's Evicted condition when it is True and the Workload has not been admitted since.
func (k *kueueWait) evicted() (kube.Condition, bool) {
	if !k.hasW {
		return kube.Condition{}, false
	}
	c, ok := kube.FindCondition(k.w.Status.Conditions, "Evicted")
	if !ok || c.Status != "True" {
		return c, false
	}
	if a, ok := kube.FindCondition(k.w.Status.Conditions, "Admitted"); ok && a.Status == "True" {
		return c, false
	}
	return c, true
}

// podsReadyTimeout is KD480: Kueue admitted the Job, its pods were not all ready within the waitForPodsReady
// timeout, and Kueue evicted it and queued it again, with a growing wait between tries. The Job looks suspended;
// in fact it starts and is stopped, over and over, until Kueue deactivates it.
func podsReadyTimeout(k *kueueWait) *Finding {
	c, ok := k.evicted()
	if !ok || c.Reason != "PodsReadyTimeout" {
		return nil
	}
	ns, name := k.w.Metadata.Namespace, k.w.Metadata.Name
	cause := fmt.Sprintf("%s %s is suspended again because Kueue evicted it: after Kueue admitted it, its pods were not all ready within Kueue's waitForPodsReady timeout, so Kueue took the quota back and queued it again", k.obj.Kind, k.obj.Name)
	if rs := k.w.Status.RequeueState; rs != nil && rs.Count != nil && *rs.Count > 0 {
		cause += fmt.Sprintf("; this has happened %s, each with a longer wait before the next try, and once the configured limit is reached Kueue deactivates the Workload", times(int(*rs.Count)))
	}
	if c.Message != "" {
		cause += ". Kueue says: " + strings.TrimSuffix(c.Message, ".")
	}
	fix := "Find why the pods are not ready in time, which the Job's pods showed while they ran: an image that takes long to pull, pods Pending for nodes that are not there (a flavor whose nodeLabels match no node, an autoscaler that is slow to add one), or a container that fails its readiness probe. If the pods are only slow, raise waitForPodsReady.timeout in Kueue's configuration."
	ev := append([]Evidence{}, k.ev...)
	ev = append(ev, Evidence{Object: k.w.Ref(), What: "Workload " + name + " was evicted: " + c.Reason, Detail: c.Message,
		Command: cmdGet(resWorkload, ns, name, `{.status.requeueState}{" "}{.status.conditions[?(@.type=="Evicted")]}`)},
		Evidence{Object: kube.Ref{Kind: "Event", Namespace: ns, Name: "*"}, What: "the events of the Job's pods from its last try", Command: kubectl("get", "events", "-n", ns, "--sort-by=.lastTimestamp")})
	return &Finding{Rule: "KD480", Title: "Kueue evicts the Job before its pods are ready", Severity: Warning, Object: k.obj, Cause: cause, Evidence: ev, Fix: fix}
}

var rePreemptor = regexp.MustCompile(`Preempted to accommodate a workload \(UID: ([^,)]+)(?:, JobUID: ([^)]+))?\) due to ([^;]+)`)

// preemptionWhy puts the reason of the Workload's Preempted condition in words.
var preemptionWhy = map[string]string{
	"InClusterQueue":                "a workload of higher priority in the same ClusterQueue needed the quota",
	"InCohortReclamation":           "this Job ran on quota borrowed from the cohort, and the ClusterQueue that owns the quota took it back for a workload of its own",
	"InCohortFairSharing":           "the cohort uses fair sharing, and this Job's ClusterQueue held more than its share when another queue's workload needed quota",
	"InCohortReclaimWhileBorrowing": "this Job ran on quota borrowed from the cohort, and a workload of higher priority in another ClusterQueue of the cohort needed it",
}

// preemptedWorkload is KD481: the Job had started, and Kueue stopped it to give its quota to another workload. It
// waits to be admitted again; nothing is wrong with it or its queue.
func preemptedWorkload(k *kueueWait) *Finding {
	c, ok := k.evicted()
	if !ok || c.Reason != "Preempted" {
		return nil
	}
	ns, name := k.w.Metadata.Namespace, k.w.Metadata.Name
	why := "another workload needed the quota"
	if p, ok := kube.FindCondition(k.w.Status.Conditions, "Preempted"); ok && preemptionWhy[p.Reason] != "" {
		why = preemptionWhy[p.Reason]
	}
	cause := fmt.Sprintf("%s %s had been admitted and Kueue preempted it: %s. Kueue suspended it, which deleted its pods, and it waits in LocalQueue %s to be admitted again", k.obj.Kind, k.obj.Name, why, k.lq.Metadata.Name)
	if m := rePreemptor.FindStringSubmatch(c.Message); m != nil {
		for _, o := range k.ix.s.QueuedWorkloads {
			if o.Metadata.UID == "" || o.Metadata.UID != m[1] {
				continue
			}
			who := "Workload " + o.Metadata.Name
			if owner, ok := o.Owner(); ok {
				who = owner.Kind + " " + owner.Name
			}
			cause += fmt.Sprintf("; the quota went to %s in namespace %s", who, o.Metadata.Namespace)
			break
		}
	}
	if k.said != "" && k.said != c.Message {
		cause += ". Kueue now says: " + strings.TrimSuffix(k.said, ".")
	}
	fix := "Nothing is broken: the Job starts again, from the beginning unless it checkpoints, when quota is free. If it should not have been preempted, give it a WorkloadPriorityClass at least as high as the workloads that displace it (label kueue.x-k8s.io/priority-class), keep its requests within its own ClusterQueue's nominalQuota so that it does not run on borrowed quota, or change the ClusterQueue's spec.preemption policy."
	ev := append([]Evidence{}, k.ev...)
	ev = append(ev, Evidence{Object: k.w.Ref(), What: "Workload " + name + " was preempted", Detail: c.Message,
		Command: cmdGet(resWorkload, ns, name, `{.status.conditions[?(@.type=="Preempted")]}{" "}{.status.conditions[?(@.type=="Evicted")].message}`)},
		k.lqEvidence())
	return &Finding{Rule: "KD481", Title: "Kueue preempted the Job", Severity: Warning, Object: k.obj, Cause: cause, Evidence: ev, Fix: fix}
}

// admissionCheckHolds is KD482: Kueue has reserved quota for the Job and still does not start it, because an
// admission check of the ClusterQueue has not said Ready. The check's controller (a ProvisioningRequest waiting for
// the cluster autoscaler, MultiKueue waiting for a worker cluster) is where the Job is held, not the quota.
func admissionCheckHolds(k *kueueWait) *Finding {
	if !k.hasW {
		return nil
	}
	ns, name := k.w.Metadata.Namespace, k.w.Metadata.Name
	if a, ok := kube.FindCondition(k.w.Status.Conditions, "Admitted"); ok && a.Status == "True" {
		return nil
	}
	var waiting []string
	for _, c := range k.w.Status.AdmissionChecks {
		if c.State == "Ready" || c.State == "" {
			continue
		}
		one := fmt.Sprintf("%s is %s", c.Name, c.State)
		for _, ac := range k.ix.s.AdmissionChecks {
			if ac.Metadata.Name == c.Name && ac.Spec.ControllerName != "" {
				one = fmt.Sprintf("%s, which controller %s answers, is %s", c.Name, ac.Spec.ControllerName, c.State)
			}
		}
		if c.Message != "" {
			one += " (" + strings.TrimSuffix(c.Message, ".") + ")"
		}
		waiting = append(waiting, one)
	}
	sort.Strings(waiting)
	q, reserved := kube.FindCondition(k.w.Status.Conditions, "QuotaReserved")
	reserved = reserved && q.Status == "True"
	ev, retried := k.evicted()
	retried = retried && ev.Reason == "AdmissionCheck"
	var cause string
	switch {
	case reserved && len(waiting) > 0:
		cause = fmt.Sprintf("%s %s has its quota: Kueue reserved it in ClusterQueue %s. It stays suspended because Kueue admits a workload only when every admission check of the ClusterQueue is Ready, and %s: %s", k.obj.Kind, k.obj.Name, k.lq.Spec.ClusterQueue,
			checksNotReady(len(waiting)), strings.Join(waiting, "; "))
	case retried:
		cause = fmt.Sprintf("%s %s had its quota reserved and lost it again: an admission check of ClusterQueue %s asked Kueue to retry, so Kueue evicted the Workload and queued it again", k.obj.Kind, k.obj.Name, k.lq.Spec.ClusterQueue)
		if ev.Message != "" {
			cause += ". Kueue says: " + strings.TrimSuffix(ev.Message, ".")
		}
		if len(waiting) > 0 {
			cause += "; " + strings.Join(waiting, "; ")
		}
	default:
		return nil
	}
	fix := fmt.Sprintf("The quota is not what holds the Job; the check is. Read the check's message above and the check's own objects: for a ProvisioningRequest check, kubectl get provisioningrequests%s shows whether the cluster autoscaler can add the nodes (a Failed request names why: no node group fits, a cloud quota); for MultiKueue, the worker cluster must be reachable and have the same queue. The AdmissionCheck names its controller: kubectl get admissionchecks.kueue.x-k8s.io.", nsFlag(ns))
	out := append([]Evidence{}, k.ev...)
	out = append(out, Evidence{Object: k.w.Ref(), What: "Workload " + name + ": " + strings.Join(waiting, "; "), Detail: ev.Message,
		Command: cmdGet(resWorkload, ns, name, `{range .status.admissionChecks[*]}{.name}{" "}{.state}{" "}{.message}{"\n"}{end}`)},
		k.lqEvidence())
	return &Finding{Rule: "KD482", Title: "An admission check holds the Job", Severity: Warning, Object: k.obj, Cause: cause, Evidence: out, Fix: fix}
}

// checksNotReady counts the checks that hold a workload: "one is not", "2 are not".
func checksNotReady(n int) string {
	if n == 1 {
		return "one is not"
	}
	return fmt.Sprintf("%d are not", n)
}

// kueueSaid adds to a finding on a waiting object what Kueue wrote on its Workload, when no rule here knew the
// reason: Kueue's own sentence is better than "read the Workload".
func kueueSaid(ix *index, obj kube.Ref, f *Finding) {
	w, ok := workloadOf(ix, obj)
	if !ok {
		return
	}
	c, ok := kube.FindCondition(w.Status.Conditions, "QuotaReserved")
	if !ok || c.Status != "False" || c.Message == "" {
		return
	}
	f.Cause += fmt.Sprintf(". Kueue says, on Workload %s: %s", w.Metadata.Name, strings.TrimSuffix(c.Message, "."))
	for i, e := range f.Evidence {
		if e.Object.Kind == "Workload" && e.Object.Name == "*" {
			f.Evidence[i] = Evidence{Object: w.Ref(), What: "Workload " + w.Metadata.Name + " has no quota reserved: " + c.Reason, Detail: c.Message,
				Command: cmdGet(resWorkload, w.Metadata.Namespace, w.Metadata.Name, `{.status.conditions}`)}
		}
	}
}

// noWorkload is KD483: the Job names a LocalQueue that exists and Kueue has made no Workload for it. Kueue's
// controller makes one within seconds, so after minutes the controller is not running or does not manage the kind.
// Until there is a Workload nothing is queued, whatever quota the queue has.
func noWorkload(k *kueueWait) *Finding {
	if k.hasW || k.ix.s.KueueAPI != "served" || !k.ix.read(resWorkload) || !k.ix.nsRead(k.obj.Namespace) {
		return nil
	}
	// A snapshot taken before 0.25.0 has LocalQueues and never read Workloads. The ClusterQueue the LocalQueue
	// feeds, or any Workload, shows that this one did.
	if !k.hasCQ && len(k.ix.s.QueuedWorkloads) == 0 {
		return nil
	}
	cause := fmt.Sprintf("%s %s has been suspended for %s with the label that queues it in LocalQueue %s, and Kueue has made no Workload for it. Kueue queues and admits Workloads, and its controller makes one within seconds of the %s's creation, so the %s is not in the queue at all",
		k.obj.Kind, k.obj.Name, k.held, k.lq.Metadata.Name, k.obj.Kind, k.obj.Kind)
	fix := "Check that Kueue's controller runs: kubectl get pods -n " + kueueNamespace + ". If it does, read its log for this " + k.obj.Kind + ", and its configuration (ConfigMap kueue-manager-config in " + kueueNamespace + "): the kind must be listed under integrations.frameworks (batch/job for a Job)."
	ev := append([]Evidence{}, k.ev...)
	ev = append(ev, Evidence{Object: kube.Ref{Kind: "Workload", Namespace: k.obj.Namespace, Name: "*"}, What: "no Workload in the namespace is owned by " + k.obj.Kind + " " + k.obj.Name,
		Command: kubectl("get", resWorkload, "-n", k.obj.Namespace)})
	if k.ix.nsRead(kueueNamespace) {
		var ready, not []string
		for _, p := range k.ix.s.Pods {
			if p.Metadata.Namespace != kueueNamespace || p.Metadata.Labels["control-plane"] != "controller-manager" {
				continue
			}
			if p.Ready() {
				ready = append(ready, p.Metadata.Name)
			} else {
				not = append(not, p.Metadata.Name+" ("+p.Status.Phase+", not ready)")
			}
		}
		sort.Strings(not)
		podsEv := Evidence{Object: kube.Ref{Kind: "Pod", Namespace: kueueNamespace, Name: "*"}, Command: kubectl("get", "pods", "-n", kueueNamespace, "-l", "control-plane=controller-manager")}
		switch {
		case len(ready) > 0:
			cause += "; Kueue's controller is running, so it does not manage this kind: its integrations.frameworks does not list it, or its log says why it skips the " + k.obj.Kind
			podsEv.What = "Kueue's controller is ready: " + strings.Join(ready, ", ")
		case len(not) > 0:
			cause += "; Kueue's controller is not running: " + strings.Join(not, ", ")
			fix = "Get Kueue's controller running: the finding on its pod says what stops it (kubectl describe pod -n " + kueueNamespace + " -l control-plane=controller-manager). Kueue makes the Workload, and admits the " + k.obj.Kind + ", once it is back."
			podsEv.What = "Kueue's controller has no ready pod: " + strings.Join(not, ", ")
		default:
			cause += "; namespace " + kueueNamespace + " has no Kueue controller pod, though the cluster serves Kueue's API: the CustomResourceDefinitions are installed and the controller is not"
			fix = "Install Kueue's controller (its manifests put Deployment kueue-controller-manager in " + kueueNamespace + "), or, if it runs in another namespace, check its pods there."
			podsEv.What = "no pod labelled control-plane=controller-manager in " + kueueNamespace
		}
		ev = append(ev, podsEv)
	}
	return &Finding{Rule: "KD483", Title: "Kueue has made no Workload for the Job", Severity: Critical, Object: k.obj, Cause: cause, Evidence: ev, Fix: fix}
}

// reTheJob finds the Job a sentence speaks of, to name another kind in its place.
var reTheJob = regexp.MustCompile(`\b(the|The|this|a new) Job\b`)

// waitingWorkload is a Workload Kueue has not admitted whose owner is of a kind this tool does not read: a JobSet,
// a RayJob, a Kubeflow job. The owner is suspended as a Job would be, and nothing else here sees it wait, so the
// finding is made from the Workload and put on the owner: the reason a Job would get, or, as KD484, Kueue's own
// sentence.
func waitingWorkload(ix *index, w kube.QueuedWorkload) *Finding {
	owner, ok := w.Owner()
	if !ok || owner.Kind == "Job" || owner.Kind == "Pod" || w.Metadata.CreationTimestamp.IsZero() {
		return nil // a Job and a gated pod are found from their own side
	}
	for _, t := range []string{"Finished", "Admitted"} {
		if c, ok := kube.FindCondition(w.Status.Conditions, t); ok && c.Status == "True" {
			return nil
		}
	}
	held := ix.s.CollectedAt.Sub(w.Metadata.CreationTimestamp)
	if held < suspendedAfter {
		return nil
	}
	held = held.Round(time.Minute)
	ns, name := w.Metadata.Namespace, w.Metadata.Name
	obj := kube.Ref{Kind: owner.Kind, Namespace: ns, Name: owner.Name}
	ev := []Evidence{{Object: w.Ref(), What: fmt.Sprintf("Workload %s, which Kueue made for %s %s, is not admitted", name, owner.Kind, owner.Name),
		Command: cmdGet(resWorkload, ns, name, `{.status.conditions}`)}}
	if f := kueueReason(ix, obj, nil, w.Spec.QueueName, held, ev, kueueRules); f != nil {
		f.Cause = reTheJob.ReplaceAllString(f.Cause, "$1 "+owner.Kind)
		f.Fix = reTheJob.ReplaceAllString(f.Fix, "$1 "+owner.Kind)
		return f
	}
	c, ok := kube.FindCondition(w.Status.Conditions, "QuotaReserved")
	if !ok || c.Status != "False" || c.Message == "" {
		return nil
	}
	ev[0].Detail = c.Message
	return &Finding{Rule: "KD484", Title: "Kueue has not admitted the workload", Severity: Warning, Object: obj, Evidence: ev,
		Cause: fmt.Sprintf("%s %s has waited %s for Kueue to admit it from LocalQueue %s, and stays suspended until then. Kueue says, on Workload %s: %s", owner.Kind, owner.Name, held, w.Spec.QueueName, name, strings.TrimSuffix(c.Message, ".")),
		Fix:   fmt.Sprintf("Correct what Kueue's message names. kubectl describe %s %s%s shows the Workload's events, and the LocalQueue and its ClusterQueue (kubectl get %s%s, kubectl get %s) show whether the queue is active and has quota.", resWorkload, word(name), nsFlag(ns), resLocalQueue, nsFlag(ns), resClusterQueue)}
}

// unreadClusterQueue covers the two states of a ClusterQueue that only the ClusterQueue explains, for a run that
// could not read ClusterQueues: Kueue says on the Workload and the LocalQueue that the queue is inactive, or that it
// does not take the namespace, and the finding says who can see why.
func unreadClusterQueue(k *kueueWait) *Finding {
	if !k.cqUnread {
		return nil
	}
	cq, lq := k.cq.Metadata.Name, k.lq.Metadata.Name
	lqActive, _ := kube.FindCondition(k.lq.Status.Conditions, "Active")
	ask := fmt.Sprintf("This run could not read ClusterQueues, which are cluster-wide. Someone who can should run: kubectl get %s %s -o yaml.", resClusterQueue, word(cq))
	switch {
	case strings.Contains(k.said, "namespace doesn't match"):
		cause := fmt.Sprintf("%s, and its ClusterQueue %s does not admit from namespace %s: the queue's namespaceSelector does not match the namespace's labels", k.waits(), cq, k.obj.Namespace)
		fix := fmt.Sprintf("%s Its spec.namespaceSelector says which labels namespace %s needs; label the namespace to match, or point LocalQueue %s at a ClusterQueue that admits from it.", ask, k.obj.Namespace, lq)
		return k.finding("KD474", "ClusterQueue does not admit from the namespace", Critical, cause, fix, k.lqEvidence(),
			Evidence{Object: kube.Ref{Kind: "Namespace", Name: k.obj.Namespace}, What: "the labels of namespace " + k.obj.Namespace, Command: cmdGet("namespace", "", k.obj.Namespace, `{.metadata.labels}`)})
	case strings.Contains(k.said, "ClusterQueue "+cq+" is inactive") || lqActive.Status == "False" && lqActive.Reason == "ClusterQueueIsInactive":
		cause := fmt.Sprintf("%s, and its ClusterQueue %s is inactive, so Kueue admits nothing from it; the reason is on the ClusterQueue's Active condition (a ResourceFlavor or AdmissionCheck it names is missing, or it is stopped)", k.waits(), cq)
		fix := ask + " Its Active condition names what to correct; the queue admits what waits as soon as the condition is True."
		ev := []Evidence{k.lqEvidence()}
		if lqActive.Status == "False" {
			ev = append(ev, Evidence{Object: kube.Ref{Kind: "LocalQueue", Namespace: k.lq.Metadata.Namespace, Name: lq}, What: "LocalQueue " + lq + " is not active: " + lqActive.Reason, Detail: lqActive.Message,
				Command: cmdGet(resLocalQueue, k.lq.Metadata.Namespace, lq, `{.status.conditions[?(@.type=="Active")]}`)})
		}
		return k.finding("KD473", "ClusterQueue is inactive", Critical, cause, fix, ev...)
	}
	return nil
}

// times writes a count of occurrences: once, twice, 3 times.
func times(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return fmt.Sprintf("%d times", n)
}

func localQueue(ix *index, ns, name string) (kube.LocalQueue, bool) {
	for _, q := range ix.s.LocalQueues {
		if q.Metadata.Namespace == ns && q.Metadata.Name == name {
			return q, true
		}
	}
	return kube.LocalQueue{}, false
}

func clusterQueue(ix *index, name string) (kube.ClusterQueue, bool) {
	for _, q := range ix.s.ClusterQueues {
		if q.Metadata.Name == name {
			return q, true
		}
	}
	return kube.ClusterQueue{}, false
}

// workloadOf is Kueue's Workload for the object: the one it owns that has not finished.
func workloadOf(ix *index, obj kube.Ref) (kube.QueuedWorkload, bool) {
	for _, w := range ix.s.QueuedWorkloads {
		if w.Metadata.Namespace != obj.Namespace {
			continue
		}
		// A pod group's Workload is owned by each of its pods, so any owner counts.
		if !slices.ContainsFunc(w.Metadata.OwnerReferences, func(o kube.OwnerReference) bool { return o.Kind == obj.Kind && o.Name == obj.Name }) {
			continue
		}
		if c, ok := kube.FindCondition(w.Status.Conditions, "Finished"); ok && c.Status == "True" {
			continue
		}
		return w, true
	}
	return kube.QueuedWorkload{}, false
}
