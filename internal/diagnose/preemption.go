package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// rePreempted reads the scheduler's event on a pod it removed: "Preempted by pod 5f1c…-… on node worker-2" (older
// releases name the pod as namespace/name).
var rePreempted = regexp.MustCompile(`Preempted by (?:pod )?(\S+) on node (\S+)`)

// preempted explains a pod that waits for room after the scheduler removed one of its siblings (or itself, for a
// StatefulSet) to make room for a pod of higher priority: the pod that took the room is the cause, not the request
// of the one that waits. Only a pod short of a resource is considered: that is what preemption leaves behind.
func preempted(ix *index, p kube.Pod, pr *problem) *problem {
	if pr.rule != "KD140" {
		return pr
	}
	owner := ""
	if len(p.Metadata.OwnerReferences) > 0 {
		owner = p.Metadata.OwnerReferences[0].Name
	}
	var victim *kube.Event
	for _, e := range ix.s.Events {
		if e.Reason != "Preempted" || e.InvolvedObject.Kind != "Pod" || e.InvolvedObject.Namespace != p.Metadata.Namespace {
			continue
		}
		name := e.InvolvedObject.Name
		if name != p.Metadata.Name && (owner == "" || !strings.HasPrefix(name, owner+"-")) {
			continue
		}
		if victim == nil || e.Last().After(victim.Last()) {
			victim = &e
		}
	}
	if victim == nil {
		return pr
	}
	m := rePreempted.FindStringSubmatch(victim.Message)
	if m == nil {
		return pr
	}
	by, node := m[1], m[2]
	who := "a pod of higher priority"
	if hp := podByUIDOrName(ix, by); hp != nil {
		who = fmt.Sprintf("pod %s/%s%s", hp.Metadata.Namespace, hp.Metadata.Name, priorityOf(ix, *hp))
	}
	victimRef := kube.Ref{Kind: "Pod", Namespace: p.Metadata.Namespace, Name: victim.InvolvedObject.Name}
	cause := fmt.Sprintf("the scheduler removed pod %s from node %s to make room for %s, and its replacement waits: %s; "+
		"this pod's priority%s is lower, so it cannot take the room back",
		victimRef.Name, node, who, pr.cause, priorityOf(ix, p))
	ev := append(pr.evidence, Evidence{Object: victimRef, What: "event Preempted", Detail: victim.Message, Command: cmdEvents(victimRef)})
	return newProblem(p, "", "KD391", "Pod's room was taken by a pod of higher priority", Critical, cause, "preempted|"+node,
		"Give this workload a PriorityClass at least as high as the one that preempted it, if it matters as much; or add "+
			"capacity (a node, or a larger node group) so both fit; or lower the requests so both fit on the nodes there are.", ev...)
}

func podByUIDOrName(ix *index, id string) *kube.Pod {
	ns, name, named := strings.Cut(id, "/")
	for i, p := range ix.s.Pods {
		if p.Metadata.UID == id || named && p.Metadata.Namespace == ns && p.Metadata.Name == name {
			return &ix.s.Pods[i]
		}
	}
	return nil
}

// priorityOf names a pod's PriorityClass and its value, when the cluster's classes were read.
func priorityOf(ix *index, p kube.Pod) string {
	pc := p.Spec.PriorityClassName
	if pc == "" {
		return " (no PriorityClass: 0, unless a global default class is set)"
	}
	for _, c := range ix.s.PriorityClasses {
		if c.Metadata.Name == pc {
			return fmt.Sprintf(" (PriorityClass %s, %d)", pc, c.Value)
		}
	}
	return fmt.Sprintf(" (PriorityClass %s)", pc)
}
