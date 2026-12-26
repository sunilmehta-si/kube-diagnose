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

// A namespace is deleted by deleting everything in it first. These say how long that may take before it is
// reported: content held by finalizers or an API that cannot be listed will not clear on its own, while pods in
// their grace period will.
const (
	namespaceStuckAfter   = time.Minute
	namespaceContentAfter = 5 * time.Minute
)

// The namespace controller's own account of what is left: "configmaps. has 1 resource instances" and
// "example.com/hold in 1 resource instances".
var (
	reRemaining = regexp.MustCompile(`([a-z0-9.-]+?)\.? has (\d+) resource instances`)
	reFinalizer = regexp.MustCompile(`(\S+) in (\d+) resource instances`)
	reStaleAPI  = regexp.MustCompile(`([a-z0-9.-]+/v[a-z0-9]+): (?:stale GroupVersion discovery|the server is currently unable to handle the request)`)
)

// namespaceFindings reports each namespace of the snapshot's scope that was deleted and is still there (KD197).
func namespaceFindings(ix *index) []Finding {
	var out []Finding
	for _, n := range ix.s.NamespaceObjects {
		name := n.Metadata.Name
		if n.Metadata.DeletionTimestamp == nil || n.Status == nil || (len(ix.s.Namespaces) > 0 && !slices.Contains(ix.s.Namespaces, name)) {
			continue
		}
		since := ix.s.CollectedAt.Sub(*n.Metadata.DeletionTimestamp)
		ref := kube.Ref{Kind: "Namespace", Name: name}
		cond := func(t string) (kube.Condition, bool) {
			c, ok := kube.FindCondition(n.Status.Conditions, t)
			return c, ok && c.Status == "True"
		}
		head := fmt.Sprintf("namespace %s was deleted %s ago and is still Terminating", name, since.Round(time.Minute))
		ev := []Evidence{{Object: ref, What: fmt.Sprintf("namespace was deleted at %s and its phase is Terminating", n.Metadata.DeletionTimestamp.UTC().Format(time.RFC3339)),
			Command: cmdGet("namespace", "", name, `{.metadata.deletionTimestamp}{"\n"}{range .status.conditions[*]}{.type}={.status}: {.message}{"\n"}{end}`)}}
		left := ""
		if c, ok := cond("NamespaceContentRemaining"); ok {
			var kinds []string
			for _, m := range reRemaining.FindAllStringSubmatch(c.Message, -1) {
				kinds = append(kinds, fmt.Sprintf("%s %s", m[2], m[1]))
			}
			sort.Strings(kinds)
			left = strings.Join(kinds, ", ")
		}
		f := Finding{Rule: "KD197", Title: "Namespace is stuck terminating", Severity: Warning, Object: ref}
		if c, ok := cond("NamespaceDeletionDiscoveryFailure"); ok && since >= namespaceStuckAfter {
			api := "an aggregated API"
			if m := reStaleAPI.FindStringSubmatch(c.Message); m != nil {
				api = "the aggregated API " + m[1]
			}
			f.Cause = fmt.Sprintf("%s: %s does not answer, so the namespace controller cannot list what is left in the namespace and will not finish the deletion", head, api)
			f.Fix = "Find the APIService that is not available (kubectl get apiservices | grep False) and bring back the Service behind it, or delete that APIService if what served it is gone; the namespace then finishes by itself. Do not remove the namespace's own finalizer: that leaves its content behind in etcd."
			f.Evidence = append(ev, Evidence{Object: ref, What: "condition NamespaceDeletionDiscoveryFailure", Detail: c.Message, Command: "kubectl get apiservices"})
			out = append(out, f)
			continue
		}
		if c, ok := cond("NamespaceFinalizersRemaining"); ok && since >= namespaceStuckAfter {
			var fins []string
			for _, m := range reFinalizer.FindAllStringSubmatch(c.Message, -1) {
				fins = append(fins, m[1])
			}
			sort.Strings(fins)
			what := "what is left in it"
			if left != "" {
				what = left
			}
			which := "a finalizer"
			if len(fins) > 0 {
				which = "finalizer " + strings.Join(fins, ", ")
			}
			f.Cause = fmt.Sprintf("%s: %s cannot be deleted until %s is removed, and nothing has removed it", head, what, which)
			f.Fix = fmt.Sprintf("Find the controller that owns %s and why it has not finished: it may have been uninstalled before the objects it guards, or deleted with this namespace. Bring it back so it can clean up, or, when it is gone for good, list what is left (kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n %s) and remove the finalizer from each object (kubectl patch <object> -n %s --type=merge -p '{\"metadata\":{\"finalizers\":null}}'). Do not remove the namespace's own finalizer: that leaves its content behind in etcd.", which, word(name), word(name))
			f.Evidence = append(ev, Evidence{Object: ref, What: "condition NamespaceFinalizersRemaining", Detail: c.Message,
				Command: cmdGet("namespace", "", name, `{.status.conditions[?(@.type=="NamespaceFinalizersRemaining")].message}`)})
			out = append(out, f)
			continue
		}
		if left != "" && since >= namespaceContentAfter {
			f.Cause = fmt.Sprintf("%s: %s remain, and the namespace goes only when they are gone", head, left)
			f.Fix = "See why what is left is not going: a pod that will not stop holds its namespace (its own finding says why), and so does an object whose controller is not running."
			c, _ := cond("NamespaceContentRemaining")
			f.Evidence = append(ev, Evidence{Object: ref, What: "condition NamespaceContentRemaining", Detail: c.Message,
				Command: cmdGet("namespace", "", name, `{.status.conditions[?(@.type=="NamespaceContentRemaining")].message}`)})
			out = append(out, f)
		}
	}
	return out
}

// deleting is one object of the snapshot that carries a deletionTimestamp.
type deleting struct {
	ref      kube.Ref
	resource string // as kubectl names the kind
	meta     kube.ObjectMeta
}

// deletedObjects lists the snapshot's objects, other than pods, that were deleted and are still there.
func deletedObjects(ix *index) []deleting {
	var out []deleting
	add := func(ref kube.Ref, resource string, m kube.ObjectMeta) {
		if m.DeletionTimestamp != nil && len(m.Finalizers) > 0 {
			out = append(out, deleting{ref, resource, m})
		}
	}
	for _, w := range ix.s.Workloads {
		add(w.Ref(), strings.ToLower(w.Kind), w.Metadata)
	}
	for _, x := range ix.s.Jobs {
		add(x.Ref(), "job", x.Metadata)
	}
	for _, x := range ix.s.CronJobs {
		add(x.Ref(), "cronjob", x.Metadata)
	}
	for _, x := range ix.s.Services {
		add(x.Ref(), "service", x.Metadata)
	}
	for _, x := range ix.s.Ingresses {
		add(x.Ref(), "ingress", x.Metadata)
	}
	for _, x := range ix.s.PVCs {
		add(x.Ref(), "pvc", x.Metadata)
	}
	for _, x := range ix.s.HPAs {
		add(x.Ref(), "hpa", x.Metadata)
	}
	for _, x := range ix.s.PDBs {
		add(x.Ref(), "pdb", x.Metadata)
	}
	for _, x := range ix.s.NetworkPolicies {
		add(x.Ref(), "networkpolicy", x.Metadata)
	}
	for _, x := range ix.s.Gateways {
		add(x.Ref(), "gateway.gateway.networking.k8s.io", x.Metadata)
	}
	return out
}

// heldByFinalizer reports each object that was deleted more than a minute ago and is still there because a
// finalizer has not been removed (KD198): a controller that runs removes its finalizer in seconds, and an object,
// unlike a pod, has no grace period to wait out. A deleted object stays, with a deletionTimestamp, until every finalizer is
// gone; kubectl delete waits on it, and the object's own controller has stopped managing it. Objects of a namespace
// that is itself being deleted are that namespace's finding.
func heldByFinalizer(ix *index) []Finding {
	goingNS := map[string]bool{}
	for _, n := range ix.s.NamespaceObjects {
		if n.Metadata.DeletionTimestamp != nil {
			goingNS[n.Metadata.Name] = true
		}
	}
	var out []Finding
	for _, d := range deletedObjects(ix) {
		since := ix.s.CollectedAt.Sub(*d.meta.DeletionTimestamp)
		if since < namespaceStuckAfter || goingNS[d.ref.Namespace] {
			continue
		}
		fins := strings.Join(d.meta.Finalizers, ", ")
		what := fmt.Sprintf("%s %s", d.ref.Kind, d.ref.Name)
		head := fmt.Sprintf("%s was deleted %s ago and is still there", what, since.Round(time.Minute))
		ev := []Evidence{{Object: d.ref, What: fmt.Sprintf("%s has a deletionTimestamp (%s) and finalizers %s", what, d.meta.DeletionTimestamp.UTC().Format(time.RFC3339), fins),
			Command: cmdGet(d.resource, d.ref.Namespace, d.ref.Name, `{.metadata.deletionTimestamp}{" "}{.metadata.finalizers}`)}}
		f := Finding{Rule: "KD198", Title: "Deleted object is held by a finalizer", Severity: Warning, Object: d.ref, Evidence: ev}
		var users []kube.Ref
		waiting := false
		switch {
		case d.ref.Kind == "PersistentVolumeClaim" && slices.Contains(d.meta.Finalizers, "kubernetes.io/pvc-protection"):
			for _, p := range ix.s.Pods {
				if p.Metadata.Namespace != d.ref.Namespace || p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
					continue
				}
				for _, v := range p.Spec.Volumes {
					if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == d.ref.Name {
						users = append(users, p.Ref())
						waiting = waiting || p.Spec.NodeName == ""
					}
				}
			}
			if len(users) == 0 || waiting {
				continue // unused, it goes by itself; a new pod that waits for it has its own finding (KD254)
			}
			f.Cause = fmt.Sprintf("%s: %s still mount%s it, and a claim in use is kept (finalizer kubernetes.io/pvc-protection) until the last pod that mounts it is gone", head, podList(users), oneOrMany(len(users), "s", ""))
			f.Fix = "Delete or scale down the workload whose pods mount the claim; the claim, and with a Delete reclaim policy its volume and data, goes as soon as they do. If the deletion was a mistake, nothing brings the claim back: copy the data off while the pods still run."
			f.Affects = users
		case slices.Contains(d.meta.Finalizers, "foregroundDeletion"):
			n := 0
			for _, p := range ix.s.Pods {
				if ix.owner(p) == d.ref {
					n++
				}
			}
			f.Cause = fmt.Sprintf("%s: it was deleted in the foreground (finalizer foregroundDeletion), so it goes only after everything it owns is gone", head)
			if n > 0 {
				f.Cause += fmt.Sprintf(", and %d of its pods %s still there", n, oneOrMany(n, "is", "are"))
			}
			f.Fix = "See why what it owns is not going: a pod that will not stop (its own finding says why), or a ReplicaSet or Job with a finalizer of its own."
		case slices.Contains(d.meta.Finalizers, "service.kubernetes.io/load-balancer-cleanup"):
			f.Cause = fmt.Sprintf("%s: finalizer service.kubernetes.io/load-balancer-cleanup waits for the cloud controller manager to delete the cloud load balancer, and it has not", head)
			f.Fix = "Check that the cloud controller manager runs and read its log and the Service's events: the cloud refused the deletion, or the controller has no credentials. Removing the finalizer by hand leaves the load balancer running, and billed, in the cloud."
			ev = append(ev, Evidence{Object: d.ref, What: "the Service's events", Command: cmdEvents(d.ref)})
			f.Evidence = ev
		default:
			f.Cause = fmt.Sprintf("%s: finalizer %s has not been removed, and an object with a finalizer is not deleted until it is", head, fins)
			f.Fix = fmt.Sprintf("Find the controller that owns finalizer %s and why it has not finished: it may not be running, or was uninstalled. Only when it is gone for good, remove the finalizer by hand (kubectl patch %s %s%s --type=merge -p '{\"metadata\":{\"finalizers\":null}}'), which skips whatever cleanup it stood for.", fins, d.resource, word(d.ref.Name), nsFlag(d.ref.Namespace))
		}
		if w, ok := ix.workloads[d.ref]; ok && w.Status.Replicas > 0 && !slices.Contains(d.meta.Finalizers, "foregroundDeletion") {
			f.Cause += fmt.Sprintf("; its %d pod%s keep running, but nothing manages them now: a deleted %s is not scaled, rolled out or repaired", w.Status.Replicas, oneOrMany(int(w.Status.Replicas), "", "s"), d.ref.Kind)
		}
		out = append(out, f)
	}
	return out
}

// oneOrMany picks the word for a count.
func oneOrMany(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// podList names up to three pods, and counts the rest.
func podList(refs []kube.Ref) string {
	var names []string
	for i, r := range refs {
		if i == 3 {
			names = append(names, fmt.Sprintf("%d more", len(refs)-3))
			break
		}
		names = append(names, r.Name)
	}
	return "pod" + oneOrMany(len(refs), " ", "s ") + strings.Join(names, ", ")
}
