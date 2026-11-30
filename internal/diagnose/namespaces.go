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
			f.Fix = fmt.Sprintf("Find the controller that owns %s and why it has not finished: it may have been uninstalled before the objects it guards, or deleted with this namespace. Bring it back so it can clean up, or, when it is gone for good, list what is left (kubectl api-resources --verbs=list --namespaced -o name | xargs -n 1 kubectl get --show-kind --ignore-not-found -n %s) and remove the finalizer from each object (kubectl patch <object> -n %s --type=merge -p '{\"metadata\":{\"finalizers\":null}}'). Do not remove the namespace's own finalizer: that leaves its content behind in etcd.", which, name, name)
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
