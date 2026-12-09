package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// The Prometheus objects of the namespaces read: what keeps the operator from running one, and what one is told to
// do that cannot work. Those of other namespaces are read too, but only to judge the monitors and rules against;
// their own state is for whoever diagnoses their namespace.

// prometheusRules are tried in order on each Prometheus; the first that applies is its finding.
var prometheusRules = []func(*index, *kube.Prometheus) *Finding{
	prometheusNotReconciled,
}

func prometheusFindings(ix *index) []Finding {
	var out []Finding
	for i := range ix.s.Prometheuses {
		p := &ix.s.Prometheuses[i]
		if !ix.nsRead(p.Metadata.Namespace) {
			continue
		}
		for _, rule := range prometheusRules {
			if f := rule(ix, p); f != nil {
				out = append(out, *f)
				break
			}
		}
	}
	return out
}

// reSecretNotFound is the API server's word, in the operator's message, that a Secret or ConfigMap is not there.
var reSecretNotFound = regexp.MustCompile(`(secrets|configmaps) "([^"]+)" not found`)

// prometheusNotReconciled is KD523: the operator cannot build the Prometheus's configuration, and says so in the
// object's Reconciled condition. A new Prometheus then has no StatefulSet and no pods at all; one that ran before
// keeps the configuration it last had, and every change since, to it or to a monitor or rule, is not applied.
func prometheusNotReconciled(ix *index, p *kube.Prometheus) *Finding {
	c, ok := kube.FindCondition(p.Status.Conditions, "Reconciled")
	if !ok || c.Status != "False" {
		return nil
	}
	name, ns := p.Metadata.Name, p.Metadata.Namespace
	f := &Finding{Rule: "KD523", Title: ruleTitle("KD523"), Severity: Warning, Object: p.Ref()}
	effect := "It keeps running on the configuration it last had: no change since, to the Prometheus or to any monitor or rule it selects, is applied"
	if p.Status.AvailableReplicas == 0 {
		f.Severity = Critical
		effect = "It has no pods: the operator creates a Prometheus's StatefulSet only once it can build the configuration, so nothing this Prometheus selects is scraped and none of its alerts is evaluated"
	}
	f.Cause = fmt.Sprintf("the operator cannot build the configuration of Prometheus %s: %s. %s", name, clip(strings.TrimSpace(c.Message), 300), effect)
	f.Evidence = []Evidence{{Object: p.Ref(), What: fmt.Sprintf("Reconciled is False (%s): %s", c.Reason, clip(strings.TrimSpace(c.Message), 300)),
		Command: cmdGet("prometheus", ns, name, `{range .status.conditions[*]}{.type}={.status} {.message}{"\n"}{end}`)}}
	f.Fix = fmt.Sprintf("Correct what the operator names in the spec of Prometheus %s; it reconciles again by itself.", name)
	// The usual case: a Secret or ConfigMap the spec names is not there.
	m := reSecretNotFound.FindStringSubmatch(c.Message)
	if m == nil {
		return f
	}
	kind, kindName, missing := "secret", "Secret", m[2]
	if m[1] == "configmaps" {
		kind, kindName = "configmap", "ConfigMap"
	}
	field := ""
	if ref := p.Spec.AdditionalScrapeConfigs; ref != nil && ref.Name == missing && kind == "secret" {
		field = "spec.additionalScrapeConfigs"
		f.Cause = fmt.Sprintf("Prometheus %s appends hand-written scrape configuration from key %s of Secret %s (spec.additionalScrapeConfigs), and namespace %s has no Secret of that name, so the operator cannot build its configuration. %s", name, ref.Key, missing, ns, effect)
	}
	if _, exists, known := ix.keySet(kind, ns, missing); !known || exists {
		return f
	}
	f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: kindName, Namespace: ns, Name: missing}, What: fmt.Sprintf("%s %s does not exist in namespace %s", kindName, missing, ns), Command: fmt.Sprintf("kubectl get %ss -n %s", kind, ns)})
	f.Fix = fmt.Sprintf("Create %s %s in namespace %s, or remove the reference to it from the spec of Prometheus %s; the operator reconciles again by itself.", kindName, missing, ns, name)
	if field != "" {
		f.Fix = fmt.Sprintf("Create Secret %s in namespace %s with the scrape configuration under key %s, or remove %s from Prometheus %s; the operator reconciles again by itself.", missing, ns, p.Spec.AdditionalScrapeConfigs.Key, field, name)
	}
	if meant := nearestName(missing, ix.objectNames(kind, ns)); meant != "" {
		f.Cause += fmt.Sprintf("; the namespace does have %s %s", kindName, meant)
		f.Fix = fmt.Sprintf("Name the %s that exists (%s) in the spec of Prometheus %s, or create %s %s.", kindName, meant, name, kindName, missing)
	}
	return f
}
