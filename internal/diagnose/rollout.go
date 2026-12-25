package diagnose

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// maxUnavailable is how many of a Deployment's pods a rolling update may take down at once: the field as a count,
// or as a percentage of the replicas rounded down (the default is 25%, which is 0 for up to three replicas).
func maxUnavailable(w *kube.Workload) (int32, string) {
	written := "25%"
	if ru := w.Spec.Strategy.RollingUpdate; ru != nil && ru.MaxUnavailable != nil {
		written = ru.MaxUnavailable.String()
	}
	if pct, ok := strings.CutSuffix(written, "%"); ok {
		n, _ := strconv.Atoi(pct)
		return w.Desired() * int32(n) / 100, written
	}
	n, _ := strconv.Atoi(written)
	return int32(n), written
}

// rolloutBlockedByOwnPod turns the finding for a pod no node can take into KD248 when what is in its way is a pod of
// the same Deployment's earlier revision: the old pod holds the host port the new one needs, the new one's own
// anti-affinity rule keeps it off the node the old one is on, or the old one has the claim or volume both mount. A rolling update that may take no pod down
// (maxUnavailable rounds to 0) waits for the new pod to be ready before it removes the old one, and the new pod
// cannot be placed until the old one is gone: neither moves, and the rollout hangs with the old version serving.
func rolloutBlockedByOwnPod(ix *index, p kube.Pod, pr *problem) *problem {
	if pr == nil || (pr.rule != "KD144" && pr.rule != "KD145" && pr.rule != "KD147" && pr.rule != "KD155") {
		return pr
	}
	owner := ix.owner(p)
	w, ok := ix.workloads[owner]
	if !ok || owner.Kind != "Deployment" || w.Spec.Strategy.Type == "Recreate" {
		return pr
	}
	rs, _ := p.Metadata.Controller()
	anti := affinityOf(p).PodAntiAffinity
	var holder *kube.Pod
	what, verb := "", "cannot be placed"
	for i := range ix.s.Pods {
		q := &ix.s.Pods[i]
		qrs, _ := q.Metadata.Controller()
		if q.Metadata.Namespace != p.Metadata.Namespace || ix.owner(*q) != owner || qrs.Name == rs.Name || q.Spec.NodeName == "" || q.Metadata.DeletionTimestamp != nil {
			continue
		}
		switch pr.rule {
		case "KD145":
			for _, port := range hostPorts(p) {
				for _, held := range hostPorts(*q) {
					if port == held && what == "" {
						what = "host port " + port
					}
				}
			}
		case "KD144":
			if anti == nil || !strings.Contains(pr.cause, "anti-affinity") {
				return pr
			}
			for _, term := range anti.Required {
				if term.LabelSelector != nil && term.LabelSelector.Matches(q.Metadata.Labels) && what == "" {
					what = fmt.Sprintf("a node without pods labelled %s (its own required podAntiAffinity, over %s)", formatSelector(*term.LabelSelector), term.TopologyKey)
				}
			}
		case "KD147", "KD155":
			// A claim both mount: one that only one pod may use, or a volume that one node at a time may attach.
			for _, v := range p.Spec.Volumes {
				for _, qv := range q.Spec.Volumes {
					if v.PersistentVolumeClaim == nil || qv.PersistentVolumeClaim == nil || v.PersistentVolumeClaim.ClaimName != qv.PersistentVolumeClaim.ClaimName || what != "" {
						continue
					}
					claim := v.PersistentVolumeClaim.ClaimName
					pvc := ix.pvcs[nsName{p.Metadata.Namespace, claim}]
					switch {
					case pr.rule == "KD147" && pvc != nil && slices.Contains(pvc.Spec.AccessModes, "ReadWriteOncePod"):
						what = fmt.Sprintf("PersistentVolumeClaim %s, which one pod at a time may use (ReadWriteOncePod)", claim)
					case pr.rule == "KD155" && q.Spec.NodeName != p.Spec.NodeName:
						what = fmt.Sprintf("the volume of PersistentVolumeClaim %s, which one node at a time may attach", claim)
						verb = "cannot start"
					}
				}
			}
		}
		if what != "" {
			holder = q
			break
		}
	}
	if holder == nil {
		return pr
	}
	n, written := maxUnavailable(w)
	if n > 0 {
		return pr // the rollout may take an old pod down first; what blocks it is something else
	}
	name := owner.Name
	pr.rule, pr.title = "KD248", "Rollout waits on its own old pod"
	pr.key = "rollout-own|" + pr.key
	pr.cause = fmt.Sprintf("the new pod of Deployment %s's rollout %s: it needs %s, and pod %s of the same Deployment's earlier revision has it on %s. The rollout removes no old pod until a new one is ready (maxUnavailable %s of %d replica%s is 0), and the new one cannot start until the old one is gone, so neither moves",
		name, verb, what, holder.Metadata.Name, orNode(holder.Spec.NodeName), written, w.Desired(), oneOrMany(int(w.Desired()), "", "s"))
	pr.fix = fmt.Sprintf("Let an old pod go first: set strategy.type: Recreate on Deployment %s, or rollingUpdate with maxSurge: 0 and maxUnavailable: 1. The rollout that is stuck moves on once the old pod is deleted (kubectl delete pod %s%s).", name, word(holder.Metadata.Name), nsFlag(p.Metadata.Namespace))
	pr.evidence = append(pr.evidence, Evidence{Object: holder.Ref(), What: fmt.Sprintf("pod %s, of ReplicaSet %s, runs on %s", holder.Metadata.Name, controllerName(*holder), orNode(holder.Spec.NodeName)),
		Command: cmdGet("pod", holder.Metadata.Namespace, holder.Metadata.Name, `{.spec.nodeName}{" "}{.metadata.ownerReferences[0].name}`)},
		Evidence{Object: owner, What: fmt.Sprintf("Deployment %s's update strategy", name), Command: cmdGet("deployment", owner.Namespace, name, "{.spec.strategy}")})
	return pr
}

// controllerName is the name of the object that controls a pod, or "" when none does.
func controllerName(p kube.Pod) string {
	o, _ := p.Metadata.Controller()
	return o.Name
}
