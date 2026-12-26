package diagnose

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// autoscalerLimits are the reasons the cluster autoscaler gives for not adding a node that lie with the node groups
// or the cluster, not with the pod: a node of some group would fit the pod, and the autoscaler may not make one.
var autoscalerLimits = []struct{ phrase, means, fix string }{
	{"max node group size reached", "at their maximum size", "raise the maximum size of the node group that fits the pod"},
	{"in backoff after failed scale-up", "in backoff after a scale-up that failed (cloud quota, no capacity of the machine type in the zone, or a node that never joined)", "read the autoscaler's status (kubectl get configmap cluster-autoscaler-status -n kube-system -o yaml) for the failed scale-up and fix its cause"},
	{"max cluster cpu", "limited by the autoscaler's cluster-wide resource limits (--cores-total, --memory-total, or the cluster's autoprovisioning limits)", "raise the cluster-wide resource limit"},
	{"max cluster memory", "limited by the autoscaler's cluster-wide resource limits (--cores-total, --memory-total, or the cluster's autoprovisioning limits)", "raise the cluster-wide resource limit"},
	{"max limit reached", "limited by the autoscaler's cluster-wide resource limits", "raise the cluster-wide resource limit"},
	{"not ready for scale-up", "not ready for scale-up (the autoscaler is still waiting on nodes it added earlier)", "wait for the nodes it added to join, or find why they do not"},
}

// autoscalerDeclined reads the cluster autoscaler's NotTriggerScaleUp event on a pod the scheduler places nowhere.
// When the autoscaler would add a node but its node groups or the cluster are at a limit, that limit is the cause
// the user must change, and the scheduler's reasons become part of it. When it says no node group's nodes would fit
// the pod either, the pod is the cause as the scheduler said, and the autoscaler's words are added as evidence.
func autoscalerDeclined(ix *index, p kube.Pod, pr *problem) *problem {
	var newest *kube.Event
	for _, e := range ix.eventsFor(p.Ref(), "NotTriggerScaleUp") {
		if newest == nil || e.Last().After(newest.Last()) {
			newest = &e
		}
	}
	if newest == nil {
		return karpenterDeclined(ix, p, pr)
	}
	ev := eventEvidence(p.Ref(), *newest)
	_, body, ok := strings.Cut(newest.Message, "scale-up")
	body = strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), ":")), "()")
	var limits, fixes []string
	if ok {
		for _, clause := range splitClauses(body) {
			n, text := 0, strings.TrimSpace(clause)
			if m := reSchedClause.FindStringSubmatch(text); m != nil {
				n, _ = strconv.Atoi(m[1])
				text = m[2]
			}
			for _, l := range autoscalerLimits {
				if strings.Contains(text, l.phrase) {
					groups := "its node groups are"
					if n > 0 {
						groups = plural(n, "node group") + " " + map[bool]string{true: "is", false: "are"}[n == 1]
					}
					limits = append(limits, groups+" "+l.means)
					fixes = append(fixes, l.fix)
					break
				}
			}
		}
	}
	if len(limits) == 0 {
		pr.evidence = append(pr.evidence, ev)
		pr.cause += "; the cluster autoscaler adds no node for it either, because no node group's nodes would fit it: " + clip(body, 200)
		return pr
	}
	np := newProblem(p, "", "KD390", "Cluster autoscaler will not add a node for the pod", Critical,
		fmt.Sprintf("%s, and the cluster autoscaler will not add a node: %s", pr.cause, strings.Join(limits, "; ")),
		"ca|"+strings.Join(limits, "|"),
		strings.ToUpper(fixes[0][:1])+fixes[0][1:]+"; or lower what the pod requests so that it fits a node that exists.",
		append(pr.evidence, ev)...)
	return np
}

// reKarpenterLimit is Karpenter's word on a pod it will not launch a node for because its NodePool's limits are used
// up; reKarpenterNoFit the word when no NodePool's nodes would fit the pod. Karpenter posts both as FailedScheduling
// events on the pod, beside the scheduler's own.
var (
	reKarpenterLimit = regexp.MustCompile(`(?:all available instance types exceed limits for nodepool|exceed(?:s|ed)? limits for nodepool):? "?([A-Za-z0-9.-]+)`)
	reKarpenterNoFit = regexp.MustCompile(`incompatible with nodepool "([^"]+)"`)
)

// karpenterDeclined does for Karpenter what autoscalerDeclined does for the cluster autoscaler.
func karpenterDeclined(ix *index, p kube.Pod, pr *problem) *problem {
	for _, e := range ix.eventsFor(p.Ref(), "FailedScheduling") {
		if !strings.HasPrefix(e.Message, "Failed to schedule pod") {
			continue // the scheduler's own, already read
		}
		ev := eventEvidence(p.Ref(), e)
		if m := reKarpenterLimit.FindStringSubmatch(e.Message); m != nil {
			pool := m[1]
			return newProblem(p, "", "KD390", "Cluster autoscaler will not add a node for the pod", Critical,
				fmt.Sprintf("%s, and Karpenter will not launch a node: every instance type that fits would take NodePool %s past its limits (spec.limits)", pr.cause, pool),
				"karpenter|"+pool,
				fmt.Sprintf("Raise NodePool %s's spec.limits (kubectl get nodepool %s -o jsonpath='{.spec.limits}' against its status.resources), or let the pod use another NodePool with room; or lower what the pod requests.", pool, word(pool)),
				append(pr.evidence, ev)...)
		}
		if m := reKarpenterNoFit.FindStringSubmatch(e.Message); m != nil {
			pr.evidence = append(pr.evidence, ev)
			pr.cause += fmt.Sprintf("; Karpenter launches no node for it either: NodePool %s cannot make a node that fits it: %s", m[1], clip(e.Message, 240))
			return pr
		}
	}
	return pr
}
