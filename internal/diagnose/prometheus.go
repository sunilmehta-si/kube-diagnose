package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// The Prometheus objects of the namespaces read: what keeps the operator from running one, and what one is told to
// do that cannot work. Those of other namespaces are read too, but only to judge the monitors and rules against;
// their own state is for whoever diagnoses their namespace.

// prometheusRules are tried in order on each Prometheus; the first that applies is its finding.
var prometheusRules = []func(*index, *kube.Prometheus) *Finding{
	prometheusNotReconciled,
	alertmanagerMissing,
}

func prometheusFindings(ix *index) []Finding {
	var out []Finding
	out = append(out, annotationsUnread(ix)...)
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

// alertmanagerMissing is KD524: the Prometheus is told to send its alerts to an Alertmanager behind a Service that
// does not exist, or through a port the Service does not have. Prometheus finds Alertmanagers as it finds scrape
// targets, by watching the Service's endpoints, and a Service that is not there is no error to it: it has no
// Alertmanager, evaluates its rules, shows the alerts as firing, and notifies nobody.
func alertmanagerMissing(ix *index, p *kube.Prometheus) *Finding {
	if p.Spec.Alerting == nil {
		return nil
	}
	name, ns := p.Metadata.Name, p.Metadata.Namespace
	for i, am := range p.Spec.Alerting.Alertmanagers {
		amNS := am.Namespace
		if amNS == "" {
			amNS = ns
		}
		exists, known := ix.serviceExists(amNS, am.Name)
		if !known {
			continue
		}
		// The alerts this Prometheus evaluates, of the rules read.
		var alerts []string
		for j := range ix.s.PrometheusRules {
			pr := &ix.s.PrometheusRules[j]
			nsLabels, _ := ix.namespaceLabels(pr.Metadata.Namespace)
			if !p.SelectsRule(pr.Metadata.Labels, pr.Metadata.Namespace, nsLabels) {
				continue
			}
			for _, g := range pr.Spec.Groups {
				for _, r := range g.Rules {
					if r.Alert != "" {
						alerts = append(alerts, r.Alert)
					}
				}
			}
		}
		effect := "Prometheus finds no Alertmanager there, which is no error to it: its alerts fire in Prometheus and are sent to nobody"
		switch {
		case len(alerts) == 1:
			effect = fmt.Sprintf("Prometheus finds no Alertmanager there, which is no error to it: alert %s fires in Prometheus and is sent to nobody, so no one is paged", alerts[0])
		case len(alerts) > 1:
			effect = fmt.Sprintf("Prometheus finds no Alertmanager there, which is no error to it: its %d alerts (%s) fire in Prometheus and are sent to nobody, so no one is paged", len(alerts), clip(strings.Join(alerts, ", "), 120))
		}
		f := &Finding{Rule: "KD524", Title: ruleTitle("KD524"), Severity: Warning, Object: p.Ref()}
		where := "its own namespace"
		if amNS != ns {
			where = "namespace " + amNS
		}
		spec := Evidence{Object: p.Ref(), What: fmt.Sprintf("spec.alerting.alertmanagers[%d] names Service %s of namespace %s, port %s", i, am.Name, amNS, am.Port.String()), Command: cmdGet("prometheus", ns, name, "{.spec.alerting.alertmanagers}")}
		if !exists {
			f.Cause = fmt.Sprintf("Prometheus %s is told to send its alerts to the Alertmanager behind Service %s of %s (spec.alerting.alertmanagers), and namespace %s has no Service of that name. %s", name, am.Name, where, amNS, effect)
			f.Evidence = []Evidence{spec, {Object: kube.Ref{Kind: "Service", Namespace: amNS, Name: am.Name}, What: fmt.Sprintf("Service %s does not exist in namespace %s", am.Name, amNS), Command: fmt.Sprintf("kubectl get services -n %s", amNS)}}
			f.Fix = fmt.Sprintf("Name the Service of a running Alertmanager in spec.alerting.alertmanagers of Prometheus %s (the operator gives every Alertmanager object the Service alertmanager-operated in its namespace; kubectl get alertmanagers,services -A finds them), or create the Alertmanager.", name)
			if meant := nearestName(am.Name, ix.serviceNames(amNS)); meant != "" {
				f.Cause += fmt.Sprintf("; the namespace does have Service %s", meant)
				f.Fix = fmt.Sprintf("Name the Service that exists (%s) in spec.alerting.alertmanagers of Prometheus %s.", meant, name)
			} else if other := ix.elsewhere("service", amNS, am.Name); len(other) > 0 {
				f.Cause += fmt.Sprintf("; a Service of that name is in namespace %s", strings.Join(other, ", "))
				f.Fix = fmt.Sprintf("Set namespace: %s for the Alertmanager in spec.alerting.alertmanagers of Prometheus %s, if that is the one meant.", other[0], name)
			}
			return f
		}
		for _, svc := range ix.s.Services {
			if svc.Metadata.Namespace != amNS || svc.Metadata.Name != am.Name {
				continue
			}
			if slices.ContainsFunc(svc.Spec.Ports, func(sp kube.ServicePort) bool {
				return am.Port.IsName && sp.Name == am.Port.Str || !am.Port.IsName && (sp.Port == am.Port.Int || sp.TargetPort.Int == am.Port.Int)
			}) {
				continue
			}
			f.Cause = fmt.Sprintf("Prometheus %s is told to send its alerts to port %s of Service %s of %s (spec.alerting.alertmanagers), and the Service has no such port (its ports: %s). %s", name, am.Port.String(), am.Name, where, servicePorts(svc), effect)
			f.Evidence = []Evidence{spec, {Object: svc.Ref(), What: fmt.Sprintf("Service %s's ports: %s", am.Name, servicePorts(svc)), Command: cmdGet("service", amNS, am.Name, "{.spec.ports}")}}
			f.Fix = fmt.Sprintf("Name a port Service %s has in spec.alerting.alertmanagers of Prometheus %s (an Alertmanager the operator runs serves on the port named web).", am.Name, name)
			return f
		}
	}
	return nil
}

// scrapeAnnotation is the annotation by which a pod asks to be scraped: a convention of Prometheus's example
// configuration, which a Prometheus honours only if its configuration has a job written for it.
const scrapeAnnotation = "prometheus.io/scrape"

// annotationsUnread is KD526: pods ask to be scraped by annotation, and every Prometheus of the cluster is run by
// the operator from ServiceMonitors and PodMonitors alone, none of which selects them. The annotations work on a
// Prometheus installed with the community chart, whose configuration has a job that reads them, and do nothing
// here; a chart that sets them (podAnnotations) looks as if it had set up monitoring.
func annotationsUnread(ix *index) []Finding {
	s := ix.s
	if len(s.Prometheuses) == 0 || !s.MonitoringWide || !ix.read(resServiceMonitor) || !ix.read(resPodMonitor) || !ix.read("services") {
		return nil
	}
	// Monitors of namespaces not read may look in; without them nothing can be said.
	if len(s.Namespaces) > 0 && !s.OutsideMonitorsRead {
		return nil
	}
	// A Prometheus with scrape jobs written by hand, or with ScrapeConfig objects, may read the annotations: what
	// those jobs hold is not read. But a job finds pods only by listing them, so such a Prometheus is ruled out for
	// a namespace where its ServiceAccount may list neither pods nor Services nor their endpoints, as a team's own
	// Prometheus elsewhere may not.
	mayRead := func(ns string) bool {
		for i := range s.Prometheuses {
			p := &s.Prometheuses[i]
			if p.Spec.AdditionalScrapeConfigs == nil && p.Spec.ScrapeConfigSelector == nil {
				continue
			}
			grants, ok := ix.promGrants(p, ns)
			if !ok {
				return true
			}
			for _, g := range grants {
				if !g.known {
					return true
				}
				for _, need := range [][2]string{{"", "pods"}, {"", "services"}, {"", "endpoints"}, {"discovery.k8s.io", "endpointslices"}} {
					if slices.ContainsFunc(g.rules, func(r kube.PolicyRule) bool { return ruleGrants(r, need[0], need[1], "list") }) {
						return true
					}
				}
			}
		}
		return false
	}
	selected := func(p kube.Pod) bool {
		ns := p.Metadata.Namespace
		for _, list := range [][]kube.PodMonitor{s.PodMonitors, s.OutsidePodMonitors} {
			for _, m := range list {
				if m.Spec.NamespaceSelector.LooksInNamespace(m.Metadata.Namespace, ns) && m.Spec.Selector.Matches(p.Metadata.Labels) {
					return true
				}
			}
		}
		for _, svc := range s.Services {
			if svc.Metadata.Namespace != ns || len(svc.Spec.Selector) == 0 || !kube.MatchesMap(svc.Spec.Selector, p.Metadata.Labels) {
				continue
			}
			for _, list := range [][]kube.ServiceMonitor{s.ServiceMonitors, s.OutsideServiceMonitors} {
				for _, m := range list {
					if m.Spec.NamespaceSelector.LooksInNamespace(m.Metadata.Namespace, ns) && m.Spec.Selector.Matches(svc.Metadata.Labels) {
						return true
					}
				}
			}
		}
		return false
	}
	var out []Finding
	done := map[kube.Ref]bool{}
	for _, p := range s.Pods {
		if p.Metadata.Annotations[scrapeAnnotation] != "true" || !ix.nsRead(p.Metadata.Namespace) || selected(p) || mayRead(p.Metadata.Namespace) {
			continue
		}
		owner := ix.owner(p)
		if done[owner] {
			continue
		}
		done[owner] = true
		ns := p.Metadata.Namespace
		// The Prometheus to name: one that takes PodMonitors from this namespace, else one that takes them at all.
		prom := &s.Prometheuses[0]
		nsLabels, _ := ix.namespaceLabels(ns)
		for pass := 0; pass < 2; pass++ {
			found := false
			for i := range s.Prometheuses {
				c := &s.Prometheuses[i]
				if c.Spec.PodMonitorSelector != nil && (pass == 1 || c.LooksIn(c.Spec.PodMonitorNamespaceSelector, ns, nsLabels)) {
					prom, found = c, true
					break
				}
			}
			if found {
				break
			}
		}
		asks := scrapeAnnotation + `: "true"`
		if port := p.Metadata.Annotations["prometheus.io/port"]; port != "" {
			asks += ", port " + port
		}
		which, is := promName(prom), "is"
		if len(s.Prometheuses) > 1 {
			which, is = fmt.Sprintf("the cluster's %d Prometheus objects (%s among them)", len(s.Prometheuses), promName(prom)), "are"
		}
		f := Finding{Rule: "KD526", Title: ruleTitle("KD526"), Severity: Info, Object: owner}
		f.Cause = fmt.Sprintf("the pods of %s %s ask to be scraped by annotation (%s), which a Prometheus reads only if its configuration has a job written for the annotations. %s %s run by the Prometheus Operator, which builds the scrape configuration from ServiceMonitors and PodMonitors and reads no annotations, and no ServiceMonitor or PodMonitor selects these pods, so unless another collector reads the annotations, their metrics are not collected",
			owner.Kind, owner.Name, asks, strings.ToUpper(which[:1])+which[1:], is)
		f.Evidence = []Evidence{
			{Object: p.Ref(), What: fmt.Sprintf("pod %s is annotated %s", p.Metadata.Name, asks), Command: cmdGet("pod", ns, p.Metadata.Name, "{.metadata.annotations}")},
			{Object: prom.Ref(), What: fmt.Sprintf("%s is run by the operator and scrapes what the monitors it selects name", promName(prom)), Command: cmdGet("prometheus", prom.Metadata.Namespace, prom.Metadata.Name, "{.spec.additionalScrapeConfigs}{.spec.scrapeConfigSelector}")},
		}
		labels := ""
		if sel := prom.Spec.PodMonitorSelector; sel != nil && len(sel.MatchLabels) > 0 {
			labels = fmt.Sprintf(", labelled %s as Prometheus %s asks", kube.FormatMap(sel.MatchLabels), prom.Metadata.Name)
		}
		podLabels := map[string]string{}
		for k, v := range p.Metadata.Labels {
			if k != "pod-template-hash" && k != "controller-revision-hash" && k != "statefulset.kubernetes.io/pod-name" && k != "apps.kubernetes.io/pod-index" {
				podLabels[k] = v
			}
		}
		portHint := "the metrics port by the name the container gives it (the port must be declared with a name in the pod template)"
		if ports := containerPorts(p); ports != "" {
			portHint = "the metrics port by the name the container gives it (the containers declare " + ports + ")"
		}
		f.Fix = fmt.Sprintf("Create a PodMonitor in namespace %s%s, that selects the pods (matchLabels: %s) and names %s. Where a chart made the workload, it usually has a value that creates the monitor (serviceMonitor.enabled or podMonitor.enabled). The annotations can stay; this Prometheus ignores them.",
			ns, labels, kube.FormatMap(podLabels), portHint)
		out = append(out, f)
	}
	return out
}
