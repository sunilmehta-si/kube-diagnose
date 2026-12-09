package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// Why an app is not scraped, or a rule not loaded, on a cluster where the Prometheus Operator runs. Nothing there
// fails loudly: a Prometheus object picks up ServiceMonitors, PodMonitors and PrometheusRules by label and by
// namespace, a monitor picks Services or pods by label and a port by name, and a link that does not match leaves
// the app out of Prometheus's configuration without an error on any object. KD510 and on follow the links from the
// monitor or rule and name the one that breaks.

// The Prometheus Operator's resources, as kubectl names them.
const (
	resPrometheus     = "prometheuses.monitoring.coreos.com"
	resServiceMonitor = "servicemonitors.monitoring.coreos.com"
	resPodMonitor     = "podmonitors.monitoring.coreos.com"
	resPrometheusRule = "prometheusrules.monitoring.coreos.com"
)

// pickKind is one of the kinds a Prometheus picks up by label: how the Prometheus's spec selects it, and the rules
// that say it is not selected.
type pickKind struct {
	kind, plural   string
	field, nsField string // the Prometheus's selector fields, as its spec names them
	sel, nsSel     func(*kube.Prometheus) *kube.LabelSelector
	labelRule      string // its labels match no Prometheus
	nsRule         string // no Prometheus takes the kind from its namespace
	// verb is what a Prometheus does with the kind ("picks up", "loads"), and lost what follows when none does.
	verb string
}

var (
	pickServiceMonitor = pickKind{kind: "ServiceMonitor", plural: "ServiceMonitors", field: "serviceMonitorSelector", nsField: "serviceMonitorNamespaceSelector",
		sel:       func(p *kube.Prometheus) *kube.LabelSelector { return p.Spec.ServiceMonitorSelector },
		nsSel:     func(p *kube.Prometheus) *kube.LabelSelector { return p.Spec.ServiceMonitorNamespaceSelector },
		labelRule: "KD510", nsRule: "KD511", verb: "picks up"}
	pickPodMonitor = pickKind{kind: "PodMonitor", plural: "PodMonitors", field: "podMonitorSelector", nsField: "podMonitorNamespaceSelector",
		sel:       func(p *kube.Prometheus) *kube.LabelSelector { return p.Spec.PodMonitorSelector },
		nsSel:     func(p *kube.Prometheus) *kube.LabelSelector { return p.Spec.PodMonitorNamespaceSelector },
		labelRule: "KD510", nsRule: "KD511", verb: "picks up"}
)

var pickRule = pickKind{kind: "PrometheusRule", plural: "PrometheusRules", field: "ruleSelector", nsField: "ruleNamespaceSelector",
	sel:       func(p *kube.Prometheus) *kube.LabelSelector { return p.Spec.RuleSelector },
	nsSel:     func(p *kube.Prometheus) *kube.LabelSelector { return p.Spec.RuleNamespaceSelector },
	labelRule: "KD520", nsRule: "KD521", verb: "loads"}

// picked is one ServiceMonitor, PodMonitor or PrometheusRule of a namespace that was read, with what the
// Prometheus objects make of it.
type picked struct {
	ix     *index
	k      pickKind
	obj    kube.Ref
	labels map[string]string
	// nsLabels are the labels of its namespace; nsKnown is false when the cluster's namespaces were not read.
	nsLabels map[string]string
	nsKnown  bool
	// by are the Prometheus objects that select it.
	by []*kube.Prometheus
	// lost is what does not happen when no Prometheus selects it, as a clause after "so".
	lost string
	// bindings is what the operator wrote on the object for each Prometheus that selects it, where it does.
	bindings []kube.MonitorBinding
}

// newPicked works out which Prometheus objects select an object of the kind.
func newPicked(ix *index, k pickKind, obj kube.Ref, labels map[string]string, status kube.MonitorStatus, lost string) *picked {
	m := &picked{ix: ix, k: k, obj: obj, labels: labels, lost: lost, bindings: status.Bindings}
	m.nsLabels, m.nsKnown = ix.namespaceLabels(obj.Namespace)
	for i := range ix.s.Prometheuses {
		p := &ix.s.Prometheuses[i]
		if sel := k.sel(p); sel != nil && sel.Matches(labels) && m.looks(p) {
			m.by = append(m.by, p)
		}
	}
	return m
}

// looks reports whether a Prometheus takes objects of the kind from the object's namespace. When the namespaces'
// labels are not known, a selector that asks for labels is taken to match: nothing says it does not.
func (m *picked) looks(p *kube.Prometheus) bool {
	nsSel := m.k.nsSel(p)
	if nsSel == nil {
		return p.Metadata.Namespace == m.obj.Namespace
	}
	return !m.nsKnown || nsSel.Matches(m.nsLabels)
}

// unselected reports whether it is known that no Prometheus selects the object: there are Prometheus objects, those
// of every namespace were read, and none takes it. A cluster with none may feed its monitors to something else
// that reads the same objects (an agent, another vendor's collector), which the snapshot does not show.
func (m *picked) unselected() bool {
	return len(m.by) == 0 && len(m.ix.s.Prometheuses) > 0 && m.ix.s.MonitoringWide && m.ix.read(resPrometheus)
}

// ruleTitle is a rule's title in the catalogue.
func ruleTitle(id string) string {
	r, _ := RuleByID(id)
	return r.Title
}

// promName names a Prometheus with its namespace, which is rarely the one being diagnosed.
func promName(p *kube.Prometheus) string {
	return fmt.Sprintf("Prometheus %s of namespace %s", p.Metadata.Name, p.Metadata.Namespace)
}

// selectorGap says what of a selector an object's labels do not satisfy, and the labels that would satisfy it when
// labels alone can ("" when an expression is among what fails).
func selectorGap(sel kube.LabelSelector, labels map[string]string) (gap string, add map[string]string) {
	add = map[string]string{}
	var parts []string
	for _, key := range sortedKeys(sel.MatchLabels) {
		want := sel.MatchLabels[key]
		switch got, has := labels[key]; {
		case !has:
			parts = append(parts, fmt.Sprintf("it has no label %s", key))
			add[key] = want
		case got != want:
			parts = append(parts, fmt.Sprintf("its label %s is %s", key, got))
			add[key] = want
		}
	}
	for _, e := range sel.MatchExpressions {
		if !(kube.LabelSelector{MatchExpressions: []kube.LabelSelectorRequirement{e}}).Matches(labels) {
			parts = append(parts, fmt.Sprintf("its labels do not satisfy %s %s (%s)", e.Key, e.Operator, strings.Join(e.Values, ",")))
			add = nil
		}
	}
	return strings.Join(parts, " and "), add
}

// labelsOrNone prints an object's labels, or says that it has none.
func labelsOrNone(labels map[string]string) string {
	if len(labels) == 0 {
		return "none"
	}
	return kube.FormatMap(labels)
}

// labelMismatch is KD510 for a monitor (KD520 for a rule): Prometheus objects take the kind from the object's
// namespace, but none of them by the labels the object carries. The usual case is the label a Helm release of
// kube-prometheus-stack asks for (release: <name>), which a monitor written by hand or by another chart lacks.
func (m *picked) labelMismatch() *Finding {
	if !m.unselected() {
		return nil
	}
	// Of the Prometheus objects that look in this namespace, the one whose selector the labels come nearest to.
	var best *kube.Prometheus
	var bestGap string
	var bestAdd map[string]string
	others := 0
	for i := range m.ix.s.Prometheuses {
		p := &m.ix.s.Prometheuses[i]
		if !m.looks(p) {
			continue
		}
		others++
		sel := m.k.sel(p)
		if sel == nil {
			if best == nil {
				best, bestGap, bestAdd = p, "", nil
			}
			continue
		}
		gap, add := selectorGap(*sel, m.labels)
		if best == nil || m.k.sel(best) == nil || len(add) > 0 && (bestAdd == nil || len(add) < len(bestAdd)) {
			best, bestGap, bestAdd = p, gap, add
		}
	}
	if best == nil {
		return nil // no Prometheus looks in this namespace at all: the namespace is what to fix
	}
	name, ns := m.obj.Name, m.obj.Namespace
	lower := strings.ToLower(m.k.kind)
	f := &Finding{Rule: m.k.labelRule, Severity: Warning, Object: m.obj}
	f.Title = ruleTitle(f.Rule)
	sel := m.k.sel(best)
	if sel == nil {
		f.Cause = fmt.Sprintf("%s %s is selected by no Prometheus: %s takes %s from this namespace but has no %s at all, and a Prometheus without one %s none, so %s",
			m.k.kind, name, promName(best), m.k.plural, m.k.field, m.k.verb, m.lost)
		f.Fix = fmt.Sprintf("Give the Prometheus a selector: %s: {} in the spec of Prometheus %s takes every %s of the namespaces it looks in; matchLabels under it takes those that carry the labels.",
			m.k.field, best.Metadata.Name, m.k.kind)
	} else {
		f.Cause = fmt.Sprintf("%s %s is selected by no Prometheus: %s takes %s from this namespace, but only those labelled %s (its %s), and %s (its labels: %s), so %s",
			m.k.kind, name, promName(best), m.k.plural, selectorString(*sel), m.k.field, bestGap, labelsOrNone(m.labels), m.lost)
		if len(bestAdd) > 0 {
			f.Fix = fmt.Sprintf("Label the %s as the Prometheus asks: kubectl label %s %s -n %s %s --overwrite. Where a Helm chart makes it, set the label through the chart's value for the monitor's labels, or the next upgrade removes it. Or widen %s on Prometheus %s.",
				m.k.kind, lower, name, ns, strings.ReplaceAll(kube.FormatMap(bestAdd), ",", " "), m.k.field, best.Metadata.Name)
		} else {
			f.Fix = fmt.Sprintf("Change the %s's labels so that they satisfy %s of Prometheus %s (%s), or widen that selector.", m.k.kind, m.k.field, best.Metadata.Name, selectorString(*sel))
		}
	}
	if others > 1 {
		f.Cause += fmt.Sprintf("; the %d other Prometheus objects that look in this namespace do not select it either", others-1)
	}
	f.Evidence = []Evidence{
		{Object: m.obj, What: fmt.Sprintf("%s %s has labels: %s", m.k.kind, name, labelsOrNone(m.labels)), Command: fmt.Sprintf("kubectl get %s %s -n %s --show-labels", lower, name, ns)},
		{Object: best.Ref(), What: fmt.Sprintf("%s selects %s by %s", promName(best), m.k.plural, m.k.field),
			Command: cmdGet("prometheus", best.Metadata.Namespace, best.Metadata.Name, fmt.Sprintf("{.spec.%s}{\"\\n\"}{.spec.%s}", m.k.field, m.k.nsField))},
	}
	return f
}

// namespaceUnselected is KD511 for a monitor (KD521 for a rule): no Prometheus takes the kind from the object's
// namespace. A Prometheus without a namespace selector for the kind looks only in its own namespace, and one with
// a selector only in namespaces that carry its labels, which a new namespace does not until someone adds them.
func (m *picked) namespaceUnselected() *Finding {
	if !m.unselected() || !m.nsKnown {
		return nil
	}
	// The Prometheus whose label selector takes the object, if one does: its namespace selector is then the one
	// thing in the way. Of several, one that takes the kind from other namespaces by label, where a label on this
	// namespace is all it needs, before one that looks only at home, which a team's own Prometheus is. Else the
	// first that selects the kind at all.
	var best *kube.Prometheus
	labelsFit, bestScore := false, -1
	for i := range m.ix.s.Prometheuses {
		p := &m.ix.s.Prometheuses[i]
		if m.looks(p) {
			return nil // one looks here: the labels are what to fix
		}
		sel := m.k.sel(p)
		if sel == nil {
			continue
		}
		fit, score := sel.Matches(m.labels), 0
		if fit {
			score += 2
		}
		if m.k.nsSel(p) != nil {
			score++
		}
		if score > bestScore {
			best, labelsFit, bestScore = p, fit, score
		}
	}
	if best == nil {
		return nil
	}
	name, ns := m.obj.Name, m.obj.Namespace
	f := &Finding{Rule: m.k.nsRule, Severity: Warning, Object: m.obj}
	f.Title = ruleTitle(f.Rule)
	nsSel := m.k.nsSel(best)
	ev := Evidence{Object: best.Ref(), What: fmt.Sprintf("%s selects the namespaces it takes %s from by %s", promName(best), m.k.plural, m.k.nsField),
		Command: cmdGet("prometheus", best.Metadata.Namespace, best.Metadata.Name, fmt.Sprintf("{.spec.%s}{\"\\n\"}{.spec.%s}", m.k.nsField, m.k.field))}
	if nsSel == nil {
		f.Cause = fmt.Sprintf("%s %s is in a namespace no Prometheus takes %s from: %s has no %s, and without one it looks only in its own namespace, so %s",
			m.k.kind, name, m.k.plural, promName(best), m.k.nsField, m.lost)
		f.Fix = fmt.Sprintf("Let the Prometheus look beyond its namespace: %s: {} in the spec of Prometheus %s takes %s from every namespace, and matchLabels under it from the namespaces that carry the labels. Or keep the %s in namespace %s.",
			m.k.nsField, best.Metadata.Name, m.k.plural, m.k.kind, best.Metadata.Namespace)
		f.Evidence = []Evidence{ev}
	} else {
		gap, add := selectorGap(*nsSel, m.nsLabels)
		gap = strings.ReplaceAll(strings.ReplaceAll(gap, "its labels", "the namespace's labels"), "its label", "the namespace's label")
		gap = strings.ReplaceAll(gap, "it has no label", "the namespace has no label")
		f.Cause = fmt.Sprintf("%s %s is in a namespace no Prometheus takes %s from: %s looks only in namespaces labelled %s (its %s), and %s (namespace %s's labels: %s), so %s",
			m.k.kind, name, m.k.plural, promName(best), selectorString(*nsSel), m.k.nsField, gap, ns, labelsOrNone(m.nsLabels), m.lost)
		if len(add) > 0 {
			f.Fix = fmt.Sprintf("Label the namespace as the Prometheus asks: kubectl label namespace %s %s --overwrite. Where the namespace comes from a manifest or a chart, add the label there too.", ns, strings.ReplaceAll(kube.FormatMap(add), ",", " "))
		} else {
			f.Fix = fmt.Sprintf("Change namespace %s's labels so that they satisfy %s of Prometheus %s (%s), or widen that selector.", ns, m.k.nsField, best.Metadata.Name, selectorString(*nsSel))
		}
		f.Evidence = []Evidence{{Object: kube.Ref{Kind: "Namespace", Name: ns}, What: fmt.Sprintf("namespace %s has labels: %s", ns, labelsOrNone(m.nsLabels)), Command: "kubectl get namespace " + ns + " --show-labels"}, ev}
	}
	if !labelsFit {
		if sel := m.k.sel(best); sel != nil {
			if gap, _ := selectorGap(*sel, m.labels); gap != "" {
				f.Cause += fmt.Sprintf("; nor would that Prometheus select the %s once it looked here: it takes those labelled %s, and %s", m.k.kind, selectorString(*sel), gap)
				f.Fix += fmt.Sprintf(" The %s's own labels need %s as well.", m.k.kind, selectorString(*sel))
			}
		}
	}
	return f
}

// monitored is one ServiceMonitor or PodMonitor with what the rules read about it.
type monitored struct {
	*picked
	sm *kube.ServiceMonitor // nil for a PodMonitor
	pm *kube.PodMonitor
}

// spec returns what the monitor selects by, where it looks, and its endpoints.
func (m *monitored) spec() (kube.LabelSelector, kube.MonitorNamespaces, []kube.ScrapeEndpoint) {
	if m.sm != nil {
		return m.sm.Spec.Selector, m.sm.Spec.NamespaceSelector, m.sm.Spec.Endpoints
	}
	return m.pm.Spec.Selector, m.pm.Spec.NamespaceSelector, m.pm.Spec.PodMetricsEndpoints
}

// lookedIn is where the monitor looks for what it selects, and whether all of that was read. Prometheus objects
// with ignoreNamespaceSelectors keep every monitor to its own namespace, whatever it says.
func (m *monitored) lookedIn() (in kube.MonitorNamespaces, read bool) {
	_, in, _ = m.spec()
	ignored := len(m.by) > 0
	for _, p := range m.by {
		ignored = ignored && p.Spec.IgnoreNamespaceSelectors
	}
	if ignored {
		in = kube.MonitorNamespaces{}
	}
	switch {
	case in.Any:
		return in, len(m.ix.s.Namespaces) == 0
	case len(in.MatchNames) == 0:
		return in, true
	}
	for _, ns := range in.MatchNames {
		if !m.ix.nsRead(ns) {
			return in, false
		}
	}
	return in, true
}

// services are the Services, of those read, that a ServiceMonitor selects.
func (m *monitored) services() []kube.Service {
	sel, _, _ := m.spec()
	in, _ := m.lookedIn()
	var out []kube.Service
	for _, svc := range m.ix.s.Services {
		if in.LooksInNamespace(m.obj.Namespace, svc.Metadata.Namespace) && sel.Matches(svc.Metadata.Labels) {
			out = append(out, svc)
		}
	}
	return out
}

// podsBehind are the pods a Service selects.
func podsBehind(ix *index, svc kube.Service) []kube.Pod {
	var out []kube.Pod
	if len(svc.Spec.Selector) == 0 {
		return nil
	}
	for _, p := range ix.s.Pods {
		if p.Metadata.Namespace == svc.Metadata.Namespace && kube.MatchesMap(svc.Spec.Selector, p.Metadata.Labels) {
			out = append(out, p)
		}
	}
	return out
}

// specCmd prints a monitor's selector and where it looks.
func (m *monitored) specCmd() string {
	return cmdGet(m.k.kind, m.obj.Namespace, m.obj.Name, `{.spec.selector}{"\n"}{.spec.namespaceSelector}`)
}

// selectsNoService is KD512: a ServiceMonitor whose selector matches no Service where it looks. A ServiceMonitor
// selects Services by the labels on the Service object itself, not by the Service's selector and not by the pods'
// labels, and a Service made by hand often has none.
func selectsNoService(m *monitored) *Finding {
	if m.sm == nil || !m.ix.read("services") || len(m.services()) > 0 {
		return nil
	}
	in, read := m.lookedIn()
	if !read {
		return nil
	}
	sel, _, _ := m.spec()
	name, ns := m.obj.Name, m.obj.Namespace
	where := "namespace " + ns + ", the only one it looks in (a monitor looks in its own namespace unless its namespaceSelector says otherwise)"
	switch {
	case in.Any:
		where = "any namespace"
	case len(in.MatchNames) > 0:
		where = "the namespaces its namespaceSelector names (" + strings.Join(in.MatchNames, ", ") + ")"
	}
	f := &Finding{Rule: "KD512", Title: ruleTitle("KD512"), Severity: Warning, Object: m.obj}
	f.Cause = fmt.Sprintf("ServiceMonitor %s selects Services labelled %s, and no Service of %s carries those labels, so it gives Prometheus nothing to scrape", name, selectorString(sel), where)
	f.Evidence = []Evidence{{Object: m.obj, What: fmt.Sprintf("ServiceMonitor %s selects Services by %s", name, selectorString(sel)), Command: m.specCmd()}}
	f.Fix = fmt.Sprintf("Make the ServiceMonitor's selector and a Service's own labels agree (kubectl get services -n %s --show-labels).", ns)
	// The Service that was most likely meant: the one in front of the pods the selector's labels are on, else the
	// one whose labels come nearest.
	var meant *kube.Service
	viaPods := false
	var candidates []kube.Service
	for _, svc := range m.ix.s.Services {
		if in.LooksInNamespace(ns, svc.Metadata.Namespace) {
			candidates = append(candidates, svc)
		}
	}
	for i, svc := range candidates {
		for _, p := range podsBehind(m.ix, svc) {
			if sel.Matches(p.Metadata.Labels) && len(sel.MatchLabels)+len(sel.MatchExpressions) > 0 {
				meant, viaPods = &candidates[i], true
				break
			}
		}
		if meant != nil {
			break
		}
	}
	if meant == nil {
		most := 0
		for i, svc := range candidates {
			n := 0
			for k, v := range sel.MatchLabels {
				if svc.Metadata.Labels[k] == v {
					n++
				}
			}
			if n > most {
				meant, most = &candidates[i], n
			}
		}
	}
	switch {
	case len(candidates) == 0:
		f.Cause += "; there is no Service there at all, and a ServiceMonitor scrapes pods only through a Service"
		f.Fix = "Put a Service in front of the pods, with a named port for the metrics and labels the monitor selects, or scrape the pods directly with a PodMonitor."
	case meant != nil:
		gap, add := selectorGap(sel, meant.Metadata.Labels)
		gap = strings.ReplaceAll(strings.ReplaceAll(gap, "its labels", "the Service's labels"), "its label", "the Service's label")
		gap = strings.ReplaceAll(gap, "it has no label", "the Service has no label")
		svc := meant.Metadata.Name
		if viaPods {
			f.Cause += fmt.Sprintf("; those are the labels of the pods behind Service %s, but a ServiceMonitor selects Services by the Service's own labels (metadata.labels), not by the labels of its pods or by its selector, and %s (Service %s's own labels: %s)",
				svc, gap, svc, labelsOrNone(meant.Metadata.Labels))
		} else {
			f.Cause += fmt.Sprintf("; Service %s comes nearest, and %s (Service %s's own labels: %s)", svc, gap, svc, labelsOrNone(meant.Metadata.Labels))
		}
		f.Evidence = append(f.Evidence, Evidence{Object: meant.Ref(), What: fmt.Sprintf("Service %s has labels: %s", svc, labelsOrNone(meant.Metadata.Labels)),
			Command: fmt.Sprintf("kubectl get service %s -n %s --show-labels", svc, meant.Metadata.Namespace)})
		if len(add) > 0 {
			f.Fix = fmt.Sprintf("Label the Service: kubectl label service %s -n %s %s --overwrite (and in its manifest or chart, so the label stays). Or change the ServiceMonitor's selector to labels the Service has.",
				svc, meant.Metadata.Namespace, strings.ReplaceAll(kube.FormatMap(add), ",", " "))
		}
	}
	return f
}

// matchNamesLeavesHomeOut is KD513: a monitor whose namespaceSelector lists namespaces, its own not among them,
// while what its selector matches sits beside it. A monitor without a namespaceSelector looks in its own namespace;
// one with matchNames looks in those namespaces only, which surprises whoever copied the monitor from another
// namespace, or added a second namespace to the list and lost the first.
func matchNamesLeavesHomeOut(m *monitored) *Finding {
	sel, in, _ := m.spec()
	name, ns := m.obj.Name, m.obj.Namespace
	if in.Any || len(in.MatchNames) == 0 || in.LooksInNamespace(ns, ns) {
		return nil
	}
	if effective, _ := m.lookedIn(); len(effective.MatchNames) == 0 {
		return nil // a Prometheus that ignores namespace selectors keeps the monitor home
	}
	// What its selector matches in its own namespace, where it does not look.
	what, beside, is := "Services", "", "is"
	var besideRef kube.Ref
	if m.sm != nil {
		if len(m.services()) > 0 {
			return nil
		}
		for _, svc := range m.ix.s.Services {
			if svc.Metadata.Namespace == ns && sel.Matches(svc.Metadata.Labels) {
				beside, besideRef = "Service "+svc.Metadata.Name, svc.Ref()
				break
			}
		}
	} else {
		what, is = "pods", "are"
		if len(m.pods()) > 0 {
			return nil
		}
		for _, p := range m.ix.s.Pods {
			if p.Metadata.Namespace == ns && sel.Matches(p.Metadata.Labels) {
				besideRef = m.ix.owner(p)
				beside = "the pods of " + besideRef.Kind + " " + besideRef.Name
				break
			}
		}
	}
	if beside == "" {
		return nil
	}
	var gone []string
	if len(m.ix.s.NamespaceObjects) > 0 {
		for _, n := range in.MatchNames {
			if !slices.ContainsFunc(m.ix.s.NamespaceObjects, func(o kube.Namespace) bool { return o.Metadata.Name == n }) {
				gone = append(gone, n)
			}
		}
	}
	f := &Finding{Rule: "KD513", Title: ruleTitle("KD513"), Severity: Warning, Object: m.obj}
	f.Cause = fmt.Sprintf("%s %s looks for %s only in the namespaces its namespaceSelector names (matchNames: %s), and its own namespace %s is not among them: a monitor with matchNames no longer looks in its own namespace. %s, which its selector (%s) matches, %s beside it in %s, and so not selected and not scraped",
		m.k.kind, name, what, strings.Join(in.MatchNames, ", "), ns, strings.ToUpper(beside[:1])+beside[1:], selectorString(sel), is, ns)
	switch len(gone) {
	case 0:
	case 1:
		f.Cause += fmt.Sprintf("; the cluster has no namespace %s", gone[0])
	default:
		f.Cause += fmt.Sprintf("; the cluster has no namespaces %s", strings.Join(gone, ", "))
	}
	f.Evidence = []Evidence{
		{Object: m.obj, What: fmt.Sprintf("%s %s's namespaceSelector names %s", m.k.kind, name, strings.Join(in.MatchNames, ", ")), Command: m.specCmd()},
		{Object: besideRef, What: fmt.Sprintf("%s is in namespace %s and carries the labels the monitor selects", beside, ns), Command: fmt.Sprintf("kubectl get %s -n %s --show-labels", strings.ToLower(what), ns)},
	}
	f.Fix = fmt.Sprintf("Remove namespaceSelector from %s %s to have it look in its own namespace, or add %s to its matchNames.", m.k.kind, name, ns)
	return f
}

// pods are the pods, of those read, that a PodMonitor selects.
func (m *monitored) pods() []kube.Pod {
	sel, _, _ := m.spec()
	in, _ := m.lookedIn()
	var out []kube.Pod
	for _, p := range m.ix.s.Pods {
		if in.LooksInNamespace(m.obj.Namespace, p.Metadata.Namespace) && sel.Matches(p.Metadata.Labels) {
			out = append(out, p)
		}
	}
	return out
}

// servicePorts lists a Service's ports as name (number), the unnamed ones as such.
func servicePorts(svc kube.Service) string {
	var parts []string
	for _, sp := range svc.Spec.Ports {
		if sp.Name == "" {
			parts = append(parts, fmt.Sprintf("%d (no name)", sp.Port))
		} else {
			parts = append(parts, fmt.Sprintf("%s (%d)", sp.Name, sp.Port))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

// portNotOnService is KD514: an endpoint of a ServiceMonitor names a port that no Service it selects has. The
// field is the name of the Service's port: not its number, and not the name the container gives the port. Prometheus
// finds the Service's endpoints and keeps those whose port has that name, so a name nothing has keeps none.
func portNotOnService(m *monitored) *Finding {
	if m.sm == nil {
		return nil
	}
	svcs := m.services()
	if len(svcs) == 0 {
		return nil
	}
	_, _, eps := m.spec()
	for _, e := range eps {
		if e.Port == "" || slices.ContainsFunc(svcs, func(svc kube.Service) bool {
			return slices.ContainsFunc(svc.Spec.Ports, func(sp kube.ServicePort) bool { return sp.Name == e.Port })
		}) {
			continue
		}
		svc := svcs[0]
		name, ns, sn := m.obj.Name, m.obj.Namespace, svc.Metadata.Name
		whose := fmt.Sprintf("Service %s, which it selects, has no port of that name", sn)
		if len(svcs) > 1 {
			whose = fmt.Sprintf("none of the %d Services it selects has a port of that name; of Service %s", len(svcs), sn)
		}
		f := &Finding{Rule: "KD514", Title: ruleTitle("KD514"), Severity: Warning, Object: m.obj}
		f.Cause = fmt.Sprintf("ServiceMonitor %s's endpoint scrapes port %q, and %s, so Prometheus keeps none of the Service's endpoints and scrapes nothing", name, e.Port, whose)
		f.Evidence = []Evidence{
			{Object: m.obj, What: fmt.Sprintf("ServiceMonitor %s's endpoint names port %q", name, e.Port), Command: cmdGet("servicemonitor", ns, name, "{.spec.endpoints[*].port}")},
			{Object: svc.Ref(), What: fmt.Sprintf("Service %s's ports: %s", sn, servicePorts(svc)), Command: cmdGet("service", svc.Metadata.Namespace, sn, `{range .spec.ports[*]}{.name}={.port} to {.targetPort}{"\n"}{end}`)},
		}
		nameIt := func(i int) string {
			return fmt.Sprintf(`kubectl patch service %s -n %s --type=json -p='[{"op":"add","path":"/spec/ports/%d/name","value":"metrics"}]'`, sn, svc.Metadata.Namespace, i)
		}
		// A number where the name goes.
		if n, err := strconv.Atoi(e.Port); err == nil {
			for i, sp := range svc.Spec.Ports {
				if int(sp.Port) != n && !(sp.TargetPort.Str == "" && int(sp.TargetPort.Int) == n) {
					continue
				}
				if sp.Name != "" {
					f.Cause += fmt.Sprintf(": %q is the port's number, and the field takes the name of the Service's port, which is %s for port %d", e.Port, sp.Name, sp.Port)
					f.Fix = fmt.Sprintf("Write the port's name in the endpoint: port: %s.", sp.Name)
				} else {
					f.Cause += fmt.Sprintf(": %q is the port's number, and the field takes the name of the Service's port; port %d of Service %s has no name to give", e.Port, sp.Port, sn)
					f.Fix = fmt.Sprintf("Name the Service's port and use the name in the endpoint (port: metrics): %s.", nameIt(i))
				}
				return f
			}
		}
		// The container's name for the port, where the Service calls it something else.
		for _, p := range podsBehind(m.ix, svc) {
			for _, c := range p.Spec.Containers {
				for _, cp := range c.Ports {
					if cp.Name != e.Port {
						continue
					}
					for i, sp := range svc.Spec.Ports {
						if sp.TargetPort.Str != cp.Name && !(sp.TargetPort.Str == "" && sp.TargetPort.Int == cp.ContainerPort) {
							continue
						}
						if sp.Name == "" {
							f.Cause += fmt.Sprintf(": %s is the name container %s gives its port %d; the field takes the name of the Service's port, and the port of Service %s that leads there (%d) has no name", e.Port, c.Name, cp.ContainerPort, sn, sp.Port)
							f.Fix = fmt.Sprintf("Name the Service's port and use the name in the endpoint (port: metrics): %s.", nameIt(i))
						} else {
							f.Cause += fmt.Sprintf(": %s is the name container %s gives its port %d; the field takes the name of the Service's port, and the port of Service %s that leads there is named %s", e.Port, c.Name, cp.ContainerPort, sn, sp.Name)
							f.Fix = fmt.Sprintf("Write the Service port's name in the endpoint: port: %s. Or rename the Service's port to %s.", sp.Name, e.Port)
						}
						return f
					}
				}
			}
		}
		var names []string
		unnamed := -1
		for i, sp := range svc.Spec.Ports {
			if sp.Name == "" {
				unnamed = i
			} else {
				names = append(names, sp.Name)
			}
		}
		switch {
		case len(names) == 0 && unnamed >= 0:
			f.Cause += fmt.Sprintf(": Service %s's ports (%s) have no name at all, so no endpoint can name one", sn, servicePorts(svc))
			f.Fix = fmt.Sprintf("Name the Service's port after the endpoint: %s.", strings.Replace(nameIt(unnamed), `"value":"metrics"`, fmt.Sprintf(`"value":%q`, e.Port), 1))
		default:
			f.Cause += fmt.Sprintf(": its ports are %s", servicePorts(svc))
			f.Fix = fmt.Sprintf("Write the name of one of Service %s's ports in the endpoint, or add a port named %s to the Service.", sn, e.Port)
			if meant := nearestName(e.Port, names); meant != "" {
				f.Cause += fmt.Sprintf("; %s differs from %s by a letter or its spelling", meant, e.Port)
				f.Fix = fmt.Sprintf("Write the port's name as the Service has it: port: %s.", meant)
			}
		}
		return f
	}
	return nil
}

// lookedInText says where a monitor looks, for a cause.
func (m *monitored) lookedInText() string {
	switch in, _ := m.lookedIn(); {
	case in.Any:
		return "any namespace"
	case len(in.MatchNames) > 0:
		return "the namespaces its namespaceSelector names (" + strings.Join(in.MatchNames, ", ") + ")"
	}
	return "namespace " + m.obj.Namespace + " (the only one it looks in)"
}

// selectsNoPod is KD515: a PodMonitor whose selector matches no pod where it looks. A PodMonitor selects pods by
// the pods' own labels: those of the workload's pod template, not those on the Deployment object or its Service.
func selectsNoPod(m *monitored) *Finding {
	if m.pm == nil || !m.ix.read("pods") || len(m.pods()) > 0 {
		return nil
	}
	in, read := m.lookedIn()
	if !read {
		return nil
	}
	sel, _, _ := m.spec()
	name, ns := m.obj.Name, m.obj.Namespace
	f := &Finding{Rule: "KD515", Title: ruleTitle("KD515"), Severity: Warning, Object: m.obj}
	f.Cause = fmt.Sprintf("PodMonitor %s selects pods labelled %s, and no pod of %s carries those labels, so it gives Prometheus nothing to scrape", name, selectorString(sel), m.lookedInText())
	f.Evidence = []Evidence{{Object: m.obj, What: fmt.Sprintf("PodMonitor %s selects pods by %s", name, selectorString(sel)), Command: m.specCmd()}}
	f.Fix = fmt.Sprintf("Make the PodMonitor's selector and the pods' labels agree (kubectl get pods -n %s --show-labels).", ns)
	// The pods that were most likely meant: those of the workload whose own labels the selector matches, else
	// those that share most of the selector's keys or values.
	var meant *kube.Pod
	how := ""
	for _, w := range m.ix.s.Workloads {
		if !in.LooksInNamespace(ns, w.Metadata.Namespace) || len(sel.MatchLabels)+len(sel.MatchExpressions) == 0 || !sel.Matches(w.Metadata.Labels) {
			continue
		}
		for i, p := range m.ix.s.Pods {
			if p.Metadata.Namespace == w.Metadata.Namespace && m.ix.owner(p) == w.Ref() {
				meant = &m.ix.s.Pods[i]
				how = fmt.Sprintf("those are the labels of %s %s itself, but a PodMonitor selects pods by the labels of the pods (the workload's spec.template.metadata.labels)", w.Kind, w.Metadata.Name)
				break
			}
		}
		if meant != nil {
			break
		}
	}
	if meant == nil {
		most := 0
		for i, p := range m.ix.s.Pods {
			if !in.LooksInNamespace(ns, p.Metadata.Namespace) {
				continue
			}
			n := 0
			for k, v := range sel.MatchLabels {
				for pk, pv := range p.Metadata.Labels {
					if pk == k || pv == v {
						n++
					}
				}
			}
			if n > most {
				meant, most = &m.ix.s.Pods[i], n
			}
		}
		if meant != nil {
			o := m.ix.owner(*meant)
			how = fmt.Sprintf("the pods of %s %s come nearest", o.Kind, o.Name)
		}
	}
	if meant == nil {
		return f
	}
	labels := map[string]string{}
	for k, v := range meant.Metadata.Labels {
		if k != "pod-template-hash" && k != "controller-revision-hash" && k != "statefulset.kubernetes.io/pod-name" && k != "apps.kubernetes.io/pod-index" {
			labels[k] = v
		}
	}
	gap, _ := selectorGap(sel, labels)
	gap = strings.ReplaceAll(strings.ReplaceAll(gap, "its labels", "their labels"), "its label", "their label")
	gap = strings.ReplaceAll(gap, "it has no label", "they have no label")
	f.Cause += fmt.Sprintf("; %s, and %s (their labels: %s)", how, gap, labelsOrNone(labels))
	f.Evidence = append(f.Evidence, Evidence{Object: meant.Ref(), What: fmt.Sprintf("pod %s has labels: %s", meant.Metadata.Name, labelsOrNone(labels)),
		Command: fmt.Sprintf("kubectl get pod %s -n %s --show-labels", meant.Metadata.Name, meant.Metadata.Namespace)})
	f.Fix = fmt.Sprintf("Select the pods by labels they carry: selector: {matchLabels: {%s}} in PodMonitor %s. Or add the monitor's labels to the pod template of the workload.", strings.ReplaceAll(kube.FormatMap(labels), "=", ": "), name)
	return f
}

// containerPorts lists the ports a pod's containers declare, as name (number).
func containerPorts(p kube.Pod) string {
	var parts []string
	for _, c := range p.Spec.Containers {
		for _, cp := range c.Ports {
			if cp.Name == "" {
				parts = append(parts, fmt.Sprintf("%d (no name)", cp.ContainerPort))
			} else {
				parts = append(parts, fmt.Sprintf("%s (%d)", cp.Name, cp.ContainerPort))
			}
		}
	}
	return strings.Join(parts, ", ")
}

// portNotOnPods is KD516: an endpoint of a PodMonitor names a port no container of the pods it selects declares.
// Prometheus learns a pod's ports from what its containers declare (spec.containers[].ports), not from what the
// process listens on, and keeps the ports whose name is the endpoint's. An app that listens on a port it never
// declared works for every client but this one.
func portNotOnPods(m *monitored) *Finding {
	if m.pm == nil {
		return nil
	}
	pods := m.pods()
	if len(pods) == 0 {
		return nil
	}
	_, _, eps := m.spec()
	for _, e := range eps {
		want, byNumber := e.Port, false
		if want == "" && e.TargetPort != nil && e.TargetPort.Str != "" {
			want = e.TargetPort.Str
		}
		number := e.PortNumber
		if want == "" && number == 0 && e.TargetPort != nil {
			number = e.TargetPort.Int
		}
		if want == "" {
			if number == 0 {
				continue
			}
			want, byNumber = strconv.Itoa(int(number)), true
		}
		declared := slices.ContainsFunc(pods, func(p kube.Pod) bool {
			return slices.ContainsFunc(p.Spec.Containers, func(c kube.Container) bool {
				return slices.ContainsFunc(c.Ports, func(cp kube.ContainerPort) bool {
					if byNumber {
						return cp.ContainerPort == number
					}
					return cp.Name == want
				})
			})
		})
		if declared {
			continue
		}
		p := pods[0]
		owner := m.ix.owner(p)
		name, ns := m.obj.Name, m.obj.Namespace
		what := fmt.Sprintf("the port named %s", want)
		if byNumber {
			what = "port " + want
		}
		f := &Finding{Rule: "KD516", Title: ruleTitle("KD516"), Severity: Warning, Object: m.obj}
		f.Cause = fmt.Sprintf("PodMonitor %s scrapes %s, and no container of the pods it selects (%s %s) declares it: Prometheus learns a pod's ports from what its containers declare, not from what the app listens on, so it keeps no target and scrapes nothing",
			name, what, owner.Kind, owner.Name)
		ports := containerPorts(p)
		f.Evidence = []Evidence{
			{Object: m.obj, What: fmt.Sprintf("PodMonitor %s's endpoint scrapes %s", name, what), Command: cmdGet("podmonitor", ns, name, "{.spec.podMetricsEndpoints}")},
			{Object: p.Ref(), What: "the pod's containers declare ports: " + ports, Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, `{range .spec.containers[*]}{.name}: {.ports}{"\n"}{end}`)},
		}
		c := p.Spec.Containers[0].Name
		switch {
		case ports == "":
			f.Evidence[1].What = "the pod's containers declare no ports at all"
			f.Cause += "; the containers declare no ports at all"
			f.Fix = fmt.Sprintf("Declare the port the app serves its metrics on in the pod template of %s %s, with the name the monitor uses: ports: [{name: %s, containerPort: <the port>}] under container %s.", owner.Kind, owner.Name, want, c)
			if byNumber {
				f.Fix = fmt.Sprintf("Declare the port in the pod template of %s %s: ports: [{name: metrics, containerPort: %s}] under container %s.", owner.Kind, owner.Name, want, c)
			}
		case byNumber:
			f.Cause += "; they declare " + ports
			f.Fix = fmt.Sprintf("Declare containerPort %s in the pod template of %s %s, or scrape a port the containers do declare.", want, owner.Kind, owner.Name)
		default:
			f.Cause += "; they declare " + ports
			f.Fix = fmt.Sprintf("Write the port's name as the containers declare it, or give the metrics port the name %s in the pod template of %s %s.", want, owner.Kind, owner.Name)
			var names []string
			unnamed := int32(0)
			for _, ct := range p.Spec.Containers {
				for _, cp := range ct.Ports {
					if cp.Name != "" {
						names = append(names, cp.Name)
					} else {
						unnamed = cp.ContainerPort
					}
				}
			}
			if n, err := strconv.Atoi(want); err == nil && strings.Contains(ports, fmt.Sprintf("(%d)", n)) || err == nil && int32(n) == unnamed {
				f.Cause += fmt.Sprintf("; %q is a port's number, and port takes the name a container gives the port (portNumber takes the number)", want)
				f.Fix = fmt.Sprintf("Use the port's name in the endpoint, or write the number as portNumber: %s.", want)
			} else if meant := nearestName(want, names); meant != "" {
				f.Fix = fmt.Sprintf("Write the port's name as the containers declare it: port: %s.", meant)
			} else if len(names) == 0 {
				f.Fix = fmt.Sprintf("Name the containers' metrics port %s in the pod template of %s %s (ports: [{name: %s, containerPort: %d}]), or scrape it by number with portNumber: %d.", want, owner.Kind, owner.Name, want, unnamed, unnamed)
			}
		}
		return f
	}
	return nil
}

// credential is one value an endpoint reads from a Secret or ConfigMap of the monitor's namespace.
type credential struct {
	field string // as the monitor's spec names it
	what  string // what it is for
	kind  string // "secret" or "configmap"
	ref   kube.KeyRef
}

// credentials lists what an endpoint reads from Secrets and ConfigMaps.
func credentials(e kube.ScrapeEndpoint) []credential {
	var out []credential
	add := func(field, what, kind string, r *kube.KeyRef) {
		if r != nil && r.Name != "" {
			out = append(out, credential{field, what, kind, *r})
		}
	}
	either := func(field, what string, r kube.SecretOrConfigMap) {
		add(field+".secret", what, "secret", r.Secret)
		add(field+".configMap", what, "configmap", r.ConfigMap)
	}
	if e.BasicAuth != nil {
		add("basicAuth.username", "its basic-auth username", "secret", e.BasicAuth.Username)
		add("basicAuth.password", "its basic-auth password", "secret", e.BasicAuth.Password)
	}
	if e.Authorization != nil {
		add("authorization.credentials", "its bearer token", "secret", e.Authorization.Credentials)
	}
	add("bearerTokenSecret", "its bearer token", "secret", e.BearerTokenSecret)
	if e.OAuth2 != nil {
		either("oauth2.clientId", "its OAuth2 client ID", e.OAuth2.ClientID)
		add("oauth2.clientSecret", "its OAuth2 client secret", "secret", e.OAuth2.ClientSecret)
	}
	if e.TLSConfig != nil {
		either("tlsConfig.ca", "the CA it checks the target's certificate against", e.TLSConfig.CA)
		either("tlsConfig.cert", "its client certificate", e.TLSConfig.Cert)
		add("tlsConfig.keySecret", "its client key", "secret", e.TLSConfig.KeySecret)
	}
	return out
}

// rejection is the operator's own word that it left a monitor or rule out.
type rejection struct {
	message string
	// what and command say where the word was read, for the evidence.
	what, command string
}

// rejection finds the operator's word in what it wrote on the object for a Prometheus that selects it (operators
// that keep this status: it stays as long as the fault does) or else in its event, which ages out within the hour.
func (m *picked) rejection() (rejection, bool) {
	for _, b := range m.bindings {
		c, ok := kube.FindCondition(b.Conditions, "Accepted")
		if !ok || c.Status != "False" {
			continue
		}
		msg := strings.TrimSpace(c.Message)
		if msg == "" {
			msg = c.Reason
		}
		return rejection{message: msg, what: fmt.Sprintf("the object's status, for Prometheus %s of namespace %s: Accepted is False (%s)", b.Name, b.Namespace, clip(msg, 300)),
			command: cmdGet(m.k.kind, m.obj.Namespace, m.obj.Name, `{range .status.bindings[*]}{.namespace}/{.name}: {.conditions[*].status} {.conditions[*].message}{"\n"}{end}`)}, true
	}
	if evs := m.ix.eventsFor(m.obj, "InvalidConfiguration"); len(evs) > 0 {
		return rejection{message: evs[0].Message, what: "the operator's event: " + clip(evs[0].Message, 300),
			command: fmt.Sprintf("kubectl get events -n %s --field-selector involvedObject.name=%s,reason=InvalidConfiguration", m.obj.Namespace, m.obj.Name)}, true
	}
	return rejection{}, false
}

// rejectionEvidence is the operator's word, as evidence.
func (m *picked) rejectionEvidence() []Evidence {
	r, ok := m.rejection()
	if !ok {
		return nil
	}
	return []Evidence{{Object: m.obj, What: r.what, Command: r.command}}
}

// holderOfKey finds the object a reference most likely meant when no name is near: one of the namespace that has
// the key asked for and shares a word of the name (metrics-auth for metrics-basic-auth). Only when one does.
func holderOfKey(ix *index, c credential, ns string) string {
	words := strings.FieldsFunc(c.ref.Name, func(r rune) bool { return r == '-' || r == '.' || r == '_' })
	found := ""
	for _, name := range ix.objectNames(c.kind, ns) {
		keys, _, _ := ix.keySet(c.kind, ns, name)
		if !keys.Has(c.ref.Key) || !slices.ContainsFunc(words, func(w string) bool {
			return slices.Contains(strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '.' || r == '_' }), w)
		}) {
			continue
		}
		if found != "" {
			return ""
		}
		found = name
	}
	return found
}

// credentialMissing is KD517: an endpoint signs in with a Secret (or reads a CA from a ConfigMap) that the
// monitor's namespace does not have, or that lacks the key. The operator resolves these when it builds the
// configuration, and one it cannot resolve makes it leave the whole monitor out: every endpoint, not only that one.
func credentialMissing(m *monitored) *Finding {
	_, _, eps := m.spec()
	name, ns := m.obj.Name, m.obj.Namespace
	for i, e := range eps {
		for _, c := range credentials(e) {
			keys, exists, known := m.ix.keySet(c.kind, ns, c.ref.Name)
			if !known || exists && keys.Has(c.ref.Key) {
				continue
			}
			kindName := map[string]string{"secret": "Secret", "configmap": "ConfigMap"}[c.kind]
			f := &Finding{Rule: "KD517", Title: ruleTitle("KD517"), Severity: Warning, Object: m.obj}
			tail := fmt.Sprintf("The operator cannot build the scrape configuration without it and leaves the whole %s out, so nothing it selects is scraped", m.k.kind)
			f.Evidence = []Evidence{{Object: m.obj, What: fmt.Sprintf("endpoints[%d].%s names %s %s, key %s", i, c.field, kindName, c.ref.Name, c.ref.Key),
				Command: cmdGet(m.k.kind, ns, name, fmt.Sprintf("{.spec.%s[%d]}", map[bool]string{true: "endpoints", false: "podMetricsEndpoints"}[m.sm != nil], i))}}
			if !exists {
				f.Cause = fmt.Sprintf("%s %s's endpoint reads %s from %s %s, and namespace %s has no %s of that name. %s", m.k.kind, name, c.what, kindName, c.ref.Name, ns, kindName, tail)
				f.Fix = fmt.Sprintf("Create %s %s in namespace %s with key %s (a monitor reads only from its own namespace), or name the %s that holds the value.", kindName, c.ref.Name, ns, c.ref.Key, kindName)
				meant := nearestName(c.ref.Name, m.ix.objectNames(c.kind, ns))
				if meant == "" {
					meant = holderOfKey(m.ix, c, ns)
				}
				if meant != "" {
					f.Cause += fmt.Sprintf("; the namespace does have %s %s", kindName, meant)
					f.Fix = fmt.Sprintf("Name the %s that exists (%s) in the endpoint's %s, or create %s %s with key %s.", kindName, meant, c.field, kindName, c.ref.Name, c.ref.Key)
				} else if other := m.ix.elsewhere(c.kind, ns, c.ref.Name); len(other) > 0 {
					f.Cause += fmt.Sprintf("; a %s of that name is in namespace %s, and a monitor reads only from its own", kindName, strings.Join(other, ", "))
				}
				f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: kindName, Namespace: ns, Name: c.ref.Name}, What: fmt.Sprintf("%s %s does not exist in namespace %s", kindName, c.ref.Name, ns), Command: fmt.Sprintf("kubectl get %ss -n %s", c.kind, ns)})
			} else {
				f.Cause = fmt.Sprintf("%s %s's endpoint reads %s from key %s of %s %s, and the %s has no such key (its keys: %s). %s", m.k.kind, name, c.what, c.ref.Key, kindName, c.ref.Name, kindName, strings.Join(keys.Keys, ", "), tail)
				f.Fix = fmt.Sprintf("Name a key the %s has in the endpoint's %s, or add key %s to %s %s.", kindName, c.field, c.ref.Key, kindName, c.ref.Name)
				if len(keys.Keys) == 1 {
					f.Fix = fmt.Sprintf("Name the key the %s has in the endpoint's %s (key: %s), or add key %s to %s %s.", kindName, c.field, keys.Keys[0], c.ref.Key, kindName, c.ref.Name)
				}
				f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: kindName, Namespace: ns, Name: c.ref.Name}, What: fmt.Sprintf("%s %s has keys: %s", kindName, c.ref.Name, strings.Join(keys.Keys, ", ")), Command: cmdGet(c.kind, ns, c.ref.Name, "{.data}")})
			}
			f.Evidence = append(f.Evidence, m.rejectionEvidence()...)
			return f
		}
	}
	return nil
}

// scrapeClassUnknown is KD525: a monitor names a scrape class that a Prometheus which selects it does not define.
// Scrape classes are defined on the Prometheus object (spec.scrapeClasses) and carry TLS, authorization and
// relabelling shared by many monitors; a monitor that names one the Prometheus lacks is rejected by that
// Prometheus. It happens to monitors written for another cluster, and when a class is renamed.
func scrapeClassUnknown(m *monitored) *Finding {
	class := ""
	if m.sm != nil {
		class = m.sm.Spec.ScrapeClass
	} else {
		class = m.pm.Spec.ScrapeClass
	}
	if class == "" {
		return nil
	}
	var without []*kube.Prometheus
	for _, p := range m.by {
		if !slices.ContainsFunc(p.Spec.ScrapeClasses, func(c kube.ScrapeClass) bool { return c.Name == class }) {
			without = append(without, p)
		}
	}
	if len(without) == 0 {
		return nil
	}
	p := without[0]
	var have []string
	for _, c := range p.Spec.ScrapeClasses {
		have = append(have, c.Name)
	}
	name, ns := m.obj.Name, m.obj.Namespace
	f := &Finding{Rule: "KD525", Title: ruleTitle("KD525"), Severity: Warning, Object: m.obj}
	defined := "defines no scrape classes at all"
	if len(have) > 0 {
		defined = "defines only " + strings.Join(have, ", ")
	}
	f.Cause = fmt.Sprintf("%s %s names the scrape class %s (spec.scrapeClass), and %s, which selects it, %s (its spec.scrapeClasses). The operator rejects a monitor whose scrape class the Prometheus does not have and leaves it out of the configuration, so nothing it selects is scraped",
		m.k.kind, name, class, promName(p), defined)
	if len(without) < len(m.by) {
		f.Cause += fmt.Sprintf("; %d of the %d Prometheus objects that select it do define the class and scrape it", len(m.by)-len(without), len(m.by))
	}
	f.Fix = fmt.Sprintf("Remove scrapeClass from %s %s to scrape with the Prometheus's defaults, or define a scrape class named %s under spec.scrapeClasses of Prometheus %s (namespace %s) with the TLS or authorization settings the monitor relies on.",
		m.k.kind, name, class, p.Metadata.Name, p.Metadata.Namespace)
	if meant := nearestName(class, have); meant != "" {
		f.Fix = fmt.Sprintf("Name the scrape class as the Prometheus defines it: scrapeClass: %s.", meant)
	}
	f.Evidence = append([]Evidence{
		{Object: m.obj, What: fmt.Sprintf("%s %s names scrape class %s", m.k.kind, name, class), Command: cmdGet(m.k.kind, ns, name, "{.spec.scrapeClass}")},
		{Object: p.Ref(), What: fmt.Sprintf("%s %s", promName(p), defined), Command: cmdGet("prometheus", p.Metadata.Namespace, p.Metadata.Name, "{.spec.scrapeClasses[*].name}")},
	}, m.rejectionEvidence()...)
	return f
}

// badRelabelRegex finds the first relabelling step of a monitor whose regex Prometheus cannot compile. Prometheus
// anchors the regex and compiles it with RE2, as Go's regexp does, so the error here is the one it gives.
func badRelabelRegex(eps []kube.ScrapeEndpoint) (field, regex, problem string, ok bool) {
	for i, e := range eps {
		for _, list := range []struct {
			name  string
			steps []kube.RelabelConfig
		}{{"relabelings", e.Relabelings}, {"metricRelabelings", e.MetricRelabelings}} {
			for j, step := range list.steps {
				if step.Regex == "" {
					continue
				}
				if _, err := regexp.Compile("^(?s:" + step.Regex + ")$"); err != nil {
					problem = err.Error()
					if k := strings.Index(problem, ": "); k >= 0 {
						problem = problem[k+2:]
					}
					if k := strings.Index(problem, ": `"); k >= 0 {
						problem = problem[:k]
					}
					return fmt.Sprintf("endpoints[%d].%s[%d]", i, list.name, j), step.Regex, problem, true
				}
			}
		}
	}
	return "", "", "", false
}

// rejected is KD527: the operator left the monitor out of the configuration for a reason the rules above do not
// name. It says so only in an event on the monitor and in its own log; the monitor looks like any other. A
// relabelling regex that does not compile is found from the monitor itself, event or not.
func rejected(m *monitored) *Finding {
	_, _, eps := m.spec()
	name, ns := m.obj.Name, m.obj.Namespace
	f := &Finding{Rule: "KD527", Title: ruleTitle("KD527"), Severity: Warning, Object: m.obj}
	tail := fmt.Sprintf("The operator rejects a %s it cannot turn into valid configuration and leaves all of it out, so nothing it selects is scraped", m.k.kind)
	if field, regex, problem, ok := badRelabelRegex(eps); ok {
		f.Cause = fmt.Sprintf("%s %s has a relabelling step whose regex does not compile: %s is %s, and Prometheus's regex engine says %s. %s", m.k.kind, name, field, regex, problem, tail)
		f.Evidence = append([]Evidence{{Object: m.obj, What: fmt.Sprintf("%s.regex is %s", field, regex), Command: cmdGet(m.k.kind, ns, name, "{.spec."+map[bool]string{true: "endpoints", false: "podMetricsEndpoints"}[m.sm != nil]+"[*]}")}}, m.rejectionEvidence()...)
		f.Fix = fmt.Sprintf("Correct the regex at %s. Prometheus uses RE2 syntax and anchors the expression at both ends: close every group, escape a literal ( or [ with a backslash, and do not use lookaheads or backreferences, which RE2 does not have.", field)
		if strings.Contains(problem, "missing closing )") {
			f.Fix = fmt.Sprintf("Close the group in the regex at %s (a ) is missing), or escape the ( with a backslash if it is meant literally.", field)
		}
		return f
	}
	e, ok := m.rejection()
	if !ok || len(m.by) == 0 {
		return nil
	}
	reason := e.message
	if i := strings.Index(reason, "invalid configuration: "); i >= 0 {
		reason = reason[i+len("invalid configuration: "):]
	}
	f.Cause = fmt.Sprintf("the operator rejected %s %s: %s. %s", m.k.kind, name, clip(reason, 300), tail)
	f.Evidence = m.rejectionEvidence()
	f.Fix = fmt.Sprintf("Correct what the operator names in %s %s; it takes the monitor up again by itself within seconds. Its log has the same message for each Prometheus that selects the monitor (kubectl logs deployment/prometheus-operator, in the operator's namespace).", m.k.kind, name)
	return f
}

// ruleGrants reports whether one RBAC rule grants a verb on a resource of an API group, for every object of it.
func ruleGrants(r kube.PolicyRule, group, resource, verb string) bool {
	return len(r.ResourceNames) == 0 && allows(r.APIGroups, group) && allowsResource(r.Resources, resource) && allows(r.Verbs, verb)
}

// promGrant is one binding that grants a Prometheus's ServiceAccount something in a namespace, with the rules it
// grants. known is false for a ClusterRole whose rules were not read.
type promGrant struct {
	binding, role string
	cluster       bool // a ClusterRoleBinding, which grants in every namespace
	rules         []kube.PolicyRule
	known         bool
}

// promGrants lists what RBAC grants a Prometheus's ServiceAccount in a namespace: its ClusterRoleBindings, and
// the namespace's RoleBindings that name it. ok is false when that was not read.
func (ix *index) promGrants(p *kube.Prometheus, ns string) (grants []promGrant, ok bool) {
	a := ix.s.PrometheusAccess
	if a == nil || !ix.read("roles.rbac.authorization.k8s.io") || !ix.read("rolebindings.rbac.authorization.k8s.io") || !ix.nsRead(ns) {
		return nil, false
	}
	clusterRole := func(name string) ([]kube.PolicyRule, bool) {
		for _, r := range a.Roles {
			if r.Metadata.Name == name {
				return r.Rules, true
			}
		}
		// Asked for and not returned: the role does not exist, and a binding to it grants nothing.
		return nil, !slices.Contains(ix.s.ClusterRoles, name) && ix.read("clusterroles.rbac.authorization.k8s.io")
	}
	pns, sa := p.Metadata.Namespace, p.ServiceAccount()
	for _, g := range a.Grants {
		if g.Subject.NamesAccount("", pns, sa) {
			rules, known := clusterRole(g.ClusterRole)
			grants = append(grants, promGrant{binding: g.Binding, role: g.ClusterRole, cluster: true, rules: rules, known: known})
		}
	}
	for _, b := range ix.s.RoleBindings {
		if b.Metadata.Namespace != ns || !slices.ContainsFunc(b.Subjects, func(s kube.Subject) bool { return s.NamesAccount(ns, pns, sa) }) {
			continue
		}
		g := promGrant{binding: b.Metadata.Name, role: b.RoleRef.Name}
		if b.RoleRef.Kind == "ClusterRole" {
			g.rules, g.known = clusterRole(b.RoleRef.Name)
		} else {
			g.known = true
			for _, r := range ix.s.Roles {
				if r.Metadata.Namespace == ns && r.Metadata.Name == b.RoleRef.Name {
					g.rules = r.Rules
				}
			}
		}
		grants = append(grants, g)
	}
	return grants, true
}

// discoveryNeeds is what a Prometheus lists and watches in a namespace to find a monitor's targets, as API group
// and resource: the Services, their Endpoints (or EndpointSlices, by the Prometheus's serviceDiscoveryRole) and
// the pods behind them for a ServiceMonitor, the pods alone for a PodMonitor.
func (m *monitored) discoveryNeeds(p *kube.Prometheus) [][2]string {
	if m.pm != nil {
		return [][2]string{{"", "pods"}}
	}
	if p.Spec.ServiceDiscoveryRole == "EndpointSlice" {
		return [][2]string{{"", "services"}, {"discovery.k8s.io", "endpointslices"}, {"", "pods"}}
	}
	return [][2]string{{"", "services"}, {"", "endpoints"}, {"", "pods"}}
}

// discoveryRefused is KD518: a Prometheus picked the monitor up, and its ServiceAccount may not list what it needs
// in the namespace where the monitor's targets are. Prometheus then logs "is forbidden" for that namespace, in a
// pod nobody watching the app looks at, and scrapes nothing there. The usual case is a Prometheus that is granted
// namespace by namespace (kube-prometheus does this) and a namespace nobody added.
func discoveryRefused(m *monitored) *Finding {
	var targets []string // the namespaces its targets are in, of those read
	seen := map[string]bool{}
	note := func(ns string) {
		if !seen[ns] {
			seen[ns] = true
			targets = append(targets, ns)
		}
	}
	if m.sm != nil {
		for _, svc := range m.services() {
			note(svc.Metadata.Namespace)
		}
	} else {
		for _, p := range m.pods() {
			note(p.Metadata.Namespace)
		}
	}
	sort.Strings(targets)
	for _, p := range m.by {
		for _, ns := range targets {
			grants, ok := m.ix.promGrants(p, ns)
			if !ok {
				return nil
			}
			var missing []string
			unknown := false
			for _, need := range m.discoveryNeeds(p) {
				for _, verb := range []string{"list", "watch"} {
					granted := false
					for _, g := range grants {
						if !g.known {
							unknown = true
						}
						granted = granted || slices.ContainsFunc(g.rules, func(r kube.PolicyRule) bool { return ruleGrants(r, need[0], need[1], verb) })
					}
					if !granted && !slices.Contains(missing, need[1]) {
						missing = append(missing, need[1])
					}
				}
			}
			if len(missing) == 0 || unknown {
				continue
			}
			name := m.obj.Name
			sa, pns := p.ServiceAccount(), p.Metadata.Namespace
			f := &Finding{Rule: "KD518", Title: ruleTitle("KD518"), Severity: Warning, Object: m.obj}
			f.Cause = fmt.Sprintf("%s %s is picked up by %s, but that Prometheus runs as ServiceAccount %s of namespace %s, which may not list and watch %s in namespace %s",
				m.k.kind, name, promName(p), sa, pns, strings.Join(missing, ", "), ns)
			var here []promGrant
			for _, g := range grants {
				if !g.cluster {
					here = append(here, g)
				}
			}
			needs := m.discoveryNeeds(p)
			resources := make([]string, len(needs))
			for i, n := range needs {
				resources[i] = n[1]
				if n[0] != "" {
					resources[i] += "." + n[0]
				}
			}
			create := fmt.Sprintf("kubectl create role prometheus-discovery -n %s --verb=get,list,watch --resource=%s && kubectl create rolebinding prometheus-discovery -n %s --role=prometheus-discovery --serviceaccount=%s:%s",
				ns, strings.Join(resources, ","), ns, pns, sa)
			if len(here) == 0 {
				f.Cause += fmt.Sprintf(": no RoleBinding of namespace %s names the account, and none of its ClusterRoleBindings grants that across the cluster", ns)
				f.Fix = fmt.Sprintf("Grant the Prometheus's ServiceAccount the namespace: %s. Where the Prometheus comes from kube-prometheus or a chart, add the namespace to its list of namespaces instead, so the grant is kept.", create)
			} else {
				g := here[0]
				var has []string
				for _, need := range needs {
					if slices.ContainsFunc(g.rules, func(r kube.PolicyRule) bool { return ruleGrants(r, need[0], need[1], "list") }) {
						has = append(has, need[1])
					}
				}
				covers := "grants none of them"
				if len(has) > 0 {
					covers = "lets it list " + strings.Join(has, ", ") + " and not " + strings.Join(missing, ", ")
				}
				f.Cause += fmt.Sprintf(": Role %s, which RoleBinding %s gives the account there, %s", g.role, g.binding, covers)
				f.Fix = fmt.Sprintf("Add %s to the resources of Role %s in namespace %s, with verbs get, list and watch.", strings.Join(missing, ", "), g.role, ns)
				f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: "Role", Namespace: ns, Name: g.role}, What: fmt.Sprintf("Role %s %s", g.role, covers), Command: cmdGet("role", ns, g.role, "{.rules}")})
			}
			what := "the Services' pods"
			if m.pm != nil {
				what = "the pods"
			}
			if slices.Contains(missing, "endpoints") && !slices.Contains(missing, "services") {
				f.Cause += "; Endpoints are what Prometheus reads to find the pods behind a Service"
			}
			f.Cause += fmt.Sprintf(". The API server refuses Prometheus's discovery there (its log says: is forbidden), so it never learns of %s and scrapes nothing the monitor selects", what)
			f.Evidence = append([]Evidence{{Object: p.Ref(), What: fmt.Sprintf("%s runs as ServiceAccount %s", promName(p), sa), Command: cmdGet("prometheus", pns, p.Metadata.Name, "{.spec.serviceAccountName}")}}, f.Evidence...)
			f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: "RoleBinding", Namespace: ns, Name: "*"}, What: fmt.Sprintf("the RoleBindings of namespace %s and the subjects they name", ns), Command: fmt.Sprintf("kubectl get rolebindings -n %s -o wide", ns)})
			return f
		}
	}
	return nil
}

// scrapeTarget is one pod a monitor has Prometheus scrape, and the port on it.
type scrapeTarget struct {
	pod      kube.Pod
	port     int32
	portName string
	via      string // "the pods behind Service web" or "the pods of Deployment worker"
}

// scrapeTargets resolves a monitor's endpoints to pods and port numbers, as far as the objects say.
func (m *monitored) scrapeTargets() []scrapeTarget {
	var out []scrapeTarget
	_, _, eps := m.spec()
	if m.sm != nil {
		for _, svc := range m.services() {
			pods := podsBehind(m.ix, svc)
			if len(pods) == 0 {
				continue
			}
			for _, e := range eps {
				for _, sp := range svc.Spec.Ports {
					if e.Port != "" && sp.Name == e.Port {
						port, name := backendPort(svc, sp.Port, pods[0])
						out = append(out, scrapeTarget{pods[0], port, name, "the pods behind Service " + svc.Metadata.Name})
					}
				}
			}
		}
		return out
	}
	for _, p := range m.pods() {
		for _, e := range eps {
			for _, c := range p.Spec.Containers {
				for _, cp := range c.Ports {
					if e.Port != "" && cp.Name == e.Port || e.Port == "" && e.PortNumber != 0 && cp.ContainerPort == e.PortNumber {
						o := m.ix.owner(p)
						out = append(out, scrapeTarget{p, cp.ContainerPort, cp.Name, fmt.Sprintf("the pods of %s %s", o.Kind, o.Name)})
					}
				}
			}
		}
		if len(out) > 0 {
			break // one pod of the monitor stands for the rest
		}
	}
	return out
}

// policyAdmitsFrom reports whether an ingress rule lets in traffic on the port from a namespace other than the
// policy's. Only a rule that provably cannot counts as a block: an IP block may cover the caller, and a namespace
// selector admits it unless the namespace's labels are known and do not match.
func policyAdmitsFrom(r kube.NetworkPolicyRule, port int32, portName string, fromLabels map[string]string, known bool) bool {
	portOK := len(r.Ports) == 0
	for _, pp := range r.Ports {
		switch {
		case pp.Port == nil:
			portOK = true
		case pp.Port.IsName:
			portOK = portOK || pp.Port.Str == portName && portName != ""
		case pp.EndPort != nil:
			portOK = portOK || port >= pp.Port.Int && port <= *pp.EndPort
		default:
			portOK = portOK || pp.Port.Int == port
		}
	}
	if !portOK {
		return false
	}
	if len(r.From) == 0 {
		return true
	}
	for _, pe := range r.From {
		if pe.IPBlock != nil || pe.NamespaceSelector != nil && (!known || pe.NamespaceSelector.Matches(fromLabels)) {
			return true
		}
		// A pod selector alone admits pods of the policy's own namespace.
	}
	return false
}

// scrapeBehindPolicy is KD519: everything matches, and a NetworkPolicy that selects the target pods admits no
// traffic from the namespace Prometheus scrapes from. The app's own clients get through, the scrape is dropped,
// and the target shows as down with a timeout, in a UI the app's owner may never open. The usual policy is one
// that admits the namespace's own pods and the ingress controller, written before anyone thought of metrics.
func scrapeBehindPolicy(m *monitored) *Finding {
	if !m.ix.read("networkpolicies.networking.k8s.io") {
		return nil
	}
	for _, p := range m.by {
		pns := p.Metadata.Namespace
		fromLabels, known := m.ix.namespaceLabels(pns)
		for _, tg := range m.scrapeTargets() {
			ns := tg.pod.Metadata.Namespace
			if ns == pns {
				continue // a pod selector may admit Prometheus's pods, whose labels the snapshot need not hold
			}
			blocker := ""
			admitted, rules := false, 0
			for _, np := range m.ix.s.NetworkPolicies {
				if np.Metadata.Namespace != ns || !np.AppliesToIngress() || !np.Spec.PodSelector.Matches(tg.pod.Metadata.Labels) {
					continue
				}
				if blocker == "" {
					blocker = np.Metadata.Name
				}
				rules += len(np.Spec.Ingress)
				for _, r := range np.Spec.Ingress {
					admitted = admitted || policyAdmitsFrom(r, tg.port, tg.portName, fromLabels, known)
				}
			}
			if blocker == "" || admitted {
				continue
			}
			if rules == 0 && m.sm != nil {
				continue // nothing at all reaches the Service's pods, which KD163 reports on the policy
			}
			name := m.obj.Name
			f := &Finding{Rule: "KD519", Title: ruleTitle("KD519"), Severity: Warning, Object: m.obj}
			f.Cause = fmt.Sprintf("%s %s is picked up by %s and matches its targets, but NetworkPolicy %s, which selects %s, admits no traffic from namespace %s on port %d. Prometheus scrapes from there, so its scrapes are dropped: the targets show as down with a timeout (context deadline exceeded) in Prometheus, while callers the policy admits get through",
				m.k.kind, name, promName(p), blocker, tg.via, pns, tg.port)
			f.Evidence = []Evidence{
				{Object: kube.Ref{Kind: "NetworkPolicy", Namespace: ns, Name: blocker}, What: fmt.Sprintf("NetworkPolicy %s selects %s and admits nothing from namespace %s on port %d", blocker, tg.via, pns, tg.port), Command: cmdGet("networkpolicy", ns, blocker, "{.spec}")},
				{Object: p.Ref(), What: fmt.Sprintf("%s scrapes from namespace %s", promName(p), pns), Command: fmt.Sprintf("kubectl get pods -n %s -l app.kubernetes.io/name=prometheus -o wide", pns)},
			}
			f.Fix = fmt.Sprintf("Add an ingress rule to NetworkPolicy %s (or a policy of its own for the same pods) that admits Prometheus on port %d: from a namespaceSelector with kubernetes.io/metadata.name: %s and, to admit only Prometheus, a podSelector with app.kubernetes.io/name: prometheus in the same from entry.",
				blocker, tg.port, pns)
			return f
		}
	}
	return nil
}

// monitorRules are tried in order on each ServiceMonitor and PodMonitor; the first that applies is its finding.
var monitorRules = []func(*monitored) *Finding{
	func(m *monitored) *Finding { return m.namespaceUnselected() },
	func(m *monitored) *Finding { return m.labelMismatch() },
	credentialMissing,
	scrapeClassUnknown,
	matchNamesLeavesHomeOut,
	selectsNoService,
	portNotOnService,
	selectsNoPod,
	portNotOnPods,
	rejected,
	discoveryRefused,
	scrapeBehindPolicy,
}

// monitoringFindings reports the ServiceMonitors and PodMonitors of the namespaces read that scrape nothing, with
// the link that breaks.
func monitoringFindings(ix *index) []Finding {
	var all []*monitored
	for i := range ix.s.ServiceMonitors {
		sm := &ix.s.ServiceMonitors[i]
		if ix.nsRead(sm.Metadata.Namespace) {
			all = append(all, &monitored{sm: sm, picked: newPicked(ix, pickServiceMonitor, sm.Ref(), sm.Metadata.Labels, sm.Status,
				"the operator leaves it out of every Prometheus's configuration and the Services it selects are not scraped")})
		}
	}
	for i := range ix.s.PodMonitors {
		pm := &ix.s.PodMonitors[i]
		if ix.nsRead(pm.Metadata.Namespace) {
			all = append(all, &monitored{pm: pm, picked: newPicked(ix, pickPodMonitor, pm.Ref(), pm.Metadata.Labels, pm.Status,
				"the operator leaves it out of every Prometheus's configuration and the pods it selects are not scraped")})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].obj.String() < all[j].obj.String() })
	var out []Finding
	for _, m := range all {
		for _, rule := range monitorRules {
			if f := rule(m); f != nil {
				out = append(out, *f)
				break
			}
		}
	}
	return out
}

// ruleNames lists the alerts and recorded series of a PrometheusRule for a cause, alerts first ("its alert WebDown",
// "its 3 alerts (A, B, C)"), and counts them.
func ruleNames(pr *kube.PrometheusRule) (string, int) {
	var alerts, records []string
	for _, g := range pr.Spec.Groups {
		for _, r := range g.Rules {
			if r.Alert != "" {
				alerts = append(alerts, r.Alert)
			} else if r.Record != "" {
				records = append(records, r.Record)
			}
		}
	}
	list := func(names []string, one, many string) string {
		switch {
		case len(names) == 1:
			return one + " " + names[0]
		case len(names) <= 4:
			return fmt.Sprintf("%d %s (%s)", len(names), many, strings.Join(names, ", "))
		}
		return fmt.Sprintf("%d %s (%s and %d more)", len(names), many, strings.Join(names[:3], ", "), len(names)-3)
	}
	n := len(alerts) + len(records)
	switch {
	case len(alerts) > 0 && len(records) > 0:
		return "its " + list(alerts, "alert", "alerts") + " and " + list(records, "recording rule", "recording rules"), n
	case len(alerts) > 0:
		return "its " + list(alerts, "alert", "alerts"), n
	case len(records) > 0:
		return "its " + list(records, "recording rule", "recording rules"), n
	}
	return "its rules", 0
}

// ruled is one PrometheusRule with what the rules read about it.
type ruled struct {
	*picked
	pr *kube.PrometheusRule
}

// ruleRules are tried in order on each PrometheusRule; the first that applies is its finding.
var ruleRules = []func(*ruled) *Finding{
	func(m *ruled) *Finding { return m.namespaceUnselected() },
	func(m *ruled) *Finding { return m.labelMismatch() },
	invalidRule,
}

// prometheusRuleFindings reports the PrometheusRules of the namespaces read that no Prometheus evaluates, with the
// reason: an alert that is never evaluated never fires, and nothing says so until the day it was needed.
func prometheusRuleFindings(ix *index) []Finding {
	var out []Finding
	for i := range ix.s.PrometheusRules {
		pr := &ix.s.PrometheusRules[i]
		if !ix.nsRead(pr.Metadata.Namespace) {
			continue
		}
		names, n := ruleNames(pr)
		lost := "no Prometheus loads it and " + names + " are never evaluated"
		if n == 1 {
			lost = "no Prometheus loads it and " + names + " is never evaluated"
		}
		m := &ruled{pr: pr, picked: newPicked(ix, pickRule, pr.Ref(), pr.Metadata.Labels, pr.Status, lost)}
		for _, rule := range ruleRules {
			if f := rule(m); f != nil {
				out = append(out, *f)
				break
			}
		}
	}
	return out
}
