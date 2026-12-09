package diagnose

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// parse reads an object as the API prints it: the monitoring objects are easier to read whole than field by field.
func parse[T any](t *testing.T, doc string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal([]byte(doc), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// scraped is namespace shop with Deployment web, one ready pod that serves metrics on its port named http (8080),
// Service web in front of it with port http, and ServiceMonitor web that selects the Service and scrapes that port.
// Prometheus k8s of namespace monitoring takes monitors and rules labelled release=prom from namespaces labelled
// monitoring=enabled, and both carry their label: everything is in order.
func scraped(t *testing.T) *snapshot.Snapshot {
	t.Helper()
	s := snap()
	deployment(s, "web", 1, 1)
	s.Pods = []kube.Pod{pod("web-1", "web")}
	svc := service("web", map[string]string{"app": "web"}, kube.IntOrString{Int: 8080})
	svc.Metadata.Labels = map[string]string{"app": "web"}
	svc.Spec.Ports[0].Name, svc.Spec.Ports[0].Port = "http", 8080
	s.Services = []kube.Service{svc}
	s.EndpointSlices = []kube.EndpointSlice{slice("web", 1)}
	s.NamespaceObjects = []kube.Namespace{
		{Metadata: kube.ObjectMeta{Name: "shop", Labels: map[string]string{"kubernetes.io/metadata.name": "shop", "monitoring": "enabled"}}},
		{Metadata: kube.ObjectMeta{Name: "monitoring", Labels: map[string]string{"kubernetes.io/metadata.name": "monitoring"}}},
	}
	s.MonitoringAPI, s.MonitoringWide = "served", true
	s.Prometheuses = []kube.Prometheus{parse[kube.Prometheus](t, `{"metadata":{"name":"k8s","namespace":"monitoring"},"spec":{"serviceAccountName":"prometheus-k8s",
		"serviceMonitorSelector":{"matchLabels":{"release":"prom"}},"serviceMonitorNamespaceSelector":{"matchLabels":{"monitoring":"enabled"}},
		"podMonitorSelector":{"matchLabels":{"release":"prom"}},"podMonitorNamespaceSelector":{"matchLabels":{"monitoring":"enabled"}},
		"ruleSelector":{"matchLabels":{"release":"prom"}},"ruleNamespaceSelector":{"matchLabels":{"monitoring":"enabled"}}},
		"status":{"availableReplicas":1,"conditions":[{"type":"Available","status":"True"},{"type":"Reconciled","status":"True"}]}}`)}
	s.ServiceMonitors = []kube.ServiceMonitor{parse[kube.ServiceMonitor](t, `{"metadata":{"name":"web","namespace":"shop","labels":{"release":"prom"}},
		"spec":{"selector":{"matchLabels":{"app":"web"}},"endpoints":[{"port":"http","interval":"30s"}]}}`)}
	// The Prometheus's account is let into the namespace by a Role, as kube-prometheus does it; across the cluster
	// it may read only the nodes' metrics.
	s.Roles = []kube.Role{{Metadata: kube.ObjectMeta{Name: "prometheus-k8s", Namespace: "shop"}, Rules: []kube.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"services", "endpoints", "pods"}, Verbs: []string{"get", "list", "watch"}},
		{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"get", "list", "watch"}}}}}
	s.RoleBindings = []kube.RoleBinding{parse[kube.RoleBinding](t, `{"metadata":{"name":"prometheus-k8s","namespace":"shop"},"roleRef":{"kind":"Role","name":"prometheus-k8s"},
		"subjects":[{"kind":"ServiceAccount","name":"prometheus-k8s","namespace":"monitoring"}]}`)}
	s.ClusterRoles = []string{"prometheus-k8s", "view"}
	s.PrometheusAccess = &kube.ClusterAccess{
		Grants: []kube.ClusterGrant{{Binding: "prometheus-k8s", ClusterRole: "prometheus-k8s", Subject: kube.Subject{Kind: "ServiceAccount", Namespace: "monitoring", Name: "prometheus-k8s"}}},
		Roles:  []kube.Role{{Metadata: kube.ObjectMeta{Name: "prometheus-k8s"}, Rules: []kube.PolicyRule{{APIGroups: []string{""}, Resources: []string{"nodes/metrics"}, Verbs: []string{"get"}}}}},
	}
	return s
}

// podMonitored is scraped with PodMonitor web in place of the ServiceMonitor.
func podMonitored(t *testing.T) *snapshot.Snapshot {
	t.Helper()
	s := scraped(t)
	s.ServiceMonitors = nil
	s.PodMonitors = []kube.PodMonitor{parse[kube.PodMonitor](t, `{"metadata":{"name":"web","namespace":"shop","labels":{"release":"prom"}},
		"spec":{"selector":{"matchLabels":{"app":"web"}},"podMetricsEndpoints":[{"port":"http"}]}}`)}
	return s
}

func TestScrapedAppHasNoFinding(t *testing.T) {
	for name, s := range map[string]*snapshot.Snapshot{"ServiceMonitor": scraped(t), "PodMonitor": podMonitored(t)} {
		if r := Diagnose(s); len(r.Findings) != 0 {
			t.Errorf("%s: findings %+v", name, r.Findings)
		}
	}
}

func TestMonitorWithoutTheLabelThePrometheusAsksFor(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0].Metadata.Labels = map[string]string{"app": "web"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD510", "ServiceMonitor shop/web", "ServiceMonitor web is selected by no Prometheus: Prometheus k8s of namespace monitoring takes ServiceMonitors from this namespace, but only those labelled release=prom (its serviceMonitorSelector)",
		"it has no label release (its labels: app=web)", "the Services it selects are not scraped")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kubectl label servicemonitor web -n shop release=prom --overwrite") {
		t.Errorf("%v %s", f.Severity, f.Fix)
	}
	if f.Evidence[1].Object.String() != "Prometheus monitoring/k8s" || !strings.Contains(f.Evidence[1].Command, "kubectl get prometheus k8s -n monitoring") || !strings.Contains(f.Evidence[1].Command, ".spec.serviceMonitorSelector") {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// A monitor with no labels at all says so.
	s.ServiceMonitors[0].Metadata.Labels = nil
	if f = only(t, Diagnose(s)); !strings.Contains(f.Cause, "(its labels: none)") {
		t.Error(f.Cause)
	}
}

func TestMonitorWithAnotherReleasesLabel(t *testing.T) {
	// A PodMonitor copied from a chart of another release: the key is right and the value is not.
	s := podMonitored(t)
	s.PodMonitors[0].Metadata.Labels = map[string]string{"release": "kube-prometheus-stack"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD510", "PodMonitor shop/web", "PodMonitor web is selected by no Prometheus", "only those labelled release=prom (its podMonitorSelector)", "its label release is kube-prometheus-stack",
		"the pods it selects are not scraped")
	if !strings.Contains(f.Fix, "kubectl label podmonitor web -n shop release=prom --overwrite") {
		t.Error(f.Fix)
	}
}

func TestMonitorThatAnExpressionLeavesOut(t *testing.T) {
	s := scraped(t)
	s.Prometheuses[0].Spec.ServiceMonitorSelector = &kube.LabelSelector{MatchExpressions: []kube.LabelSelectorRequirement{{Key: "team", Operator: "In", Values: []string{"shop", "pay"}}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD510", "ServiceMonitor shop/web", "only those labelled team In (shop,pay)", "its labels do not satisfy team In (shop,pay)")
	// No one label to add is known for sure, so no command pretends to be.
	if strings.Contains(f.Fix, "kubectl label") || !strings.Contains(f.Fix, "serviceMonitorSelector of Prometheus k8s") {
		t.Error(f.Fix)
	}
}

func TestPrometheusWithNoSelectorForTheKind(t *testing.T) {
	// A Prometheus that selects ServiceMonitors and has no podMonitorSelector takes no PodMonitor, whatever its labels.
	s := podMonitored(t)
	s.Prometheuses[0].Spec.PodMonitorSelector = nil
	f := only(t, Diagnose(s))
	expect(t, f, "KD510", "PodMonitor shop/web", "Prometheus k8s of namespace monitoring takes PodMonitors from this namespace but has no podMonitorSelector at all, and a Prometheus without one picks up none")
	if !strings.Contains(f.Fix, "podMonitorSelector: {}") {
		t.Error(f.Fix)
	}
}

func TestMonitorIsJudgedAgainstTheNearestOfSeveralPrometheusObjects(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0].Metadata.Labels = map[string]string{"team": "shop"}
	far := s.Prometheuses[0]
	far.Metadata.Name = "long-term"
	far.Spec.ServiceMonitorSelector = &kube.LabelSelector{MatchLabels: map[string]string{"release": "prom", "tier": "platform", "retention": "long"}}
	s.Prometheuses = append([]kube.Prometheus{far}, s.Prometheuses...)
	f := only(t, Diagnose(s))
	expect(t, f, "KD510", "ServiceMonitor shop/web", "Prometheus k8s of namespace monitoring", "the 1 other Prometheus objects that look in this namespace do not select it either")
	// One Prometheus that selects it is enough.
	s.Prometheuses[1].Spec.ServiceMonitorSelector = &kube.LabelSelector{}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestUnselectedMonitorIsNotReportedOnWhatWasNotRead(t *testing.T) {
	unlabelled := func() *snapshot.Snapshot {
		s := scraped(t)
		s.ServiceMonitors[0].Metadata.Labels = nil
		return s
	}
	// The Prometheus objects of other namespaces were not read: the one that selects it may be among them.
	s := unlabelled()
	s.MonitoringWide = false
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("not read cluster-wide: %+v", r.Findings)
	}
	// A cluster with the operator's API and no Prometheus object: something else may read the monitors.
	s = unlabelled()
	s.Prometheuses = nil
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("no Prometheus: %+v", r.Findings)
	}
	// A monitor of a namespace that was not asked for is not this diagnosis's to judge.
	s = unlabelled()
	s.ServiceMonitors[0].Metadata.Namespace = "pay"
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("another namespace: %+v", r.Findings)
	}
}

func TestMonitorInANamespaceThePrometheusDoesNotLookIn(t *testing.T) {
	s := scraped(t)
	s.NamespaceObjects[0].Metadata.Labels = map[string]string{"kubernetes.io/metadata.name": "shop", "team": "shop"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD511", "ServiceMonitor shop/web", "ServiceMonitor web is in a namespace no Prometheus takes ServiceMonitors from: Prometheus k8s of namespace monitoring looks only in namespaces labelled monitoring=enabled (its serviceMonitorNamespaceSelector)",
		"the namespace has no label monitoring (namespace shop's labels: kubernetes.io/metadata.name=shop,team=shop)", "the Services it selects are not scraped")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kubectl label namespace shop monitoring=enabled --overwrite") || strings.Contains(f.Cause, "nor would") {
		t.Errorf("%v %s %s", f.Severity, f.Fix, f.Cause)
	}
	if f.Evidence[0].Object.String() != "Namespace shop" || !strings.Contains(f.Evidence[1].Command, ".spec.serviceMonitorNamespaceSelector") {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// The label is there with another value.
	s.NamespaceObjects[0].Metadata.Labels["monitoring"] = "disabled"
	if f = only(t, Diagnose(s)); !strings.Contains(f.Cause, "the namespace's label monitoring is disabled") {
		t.Error(f.Cause)
	}
}

func TestPrometheusWithoutANamespaceSelectorLooksOnlyAtHome(t *testing.T) {
	s := podMonitored(t)
	s.Prometheuses[0].Spec.PodMonitorNamespaceSelector = nil
	f := only(t, Diagnose(s))
	expect(t, f, "KD511", "PodMonitor shop/web", "PodMonitor web is in a namespace no Prometheus takes PodMonitors from: Prometheus k8s of namespace monitoring has no podMonitorNamespaceSelector, and without one it looks only in its own namespace")
	if !strings.Contains(f.Fix, "podMonitorNamespaceSelector: {}") || !strings.Contains(f.Fix, "keep the PodMonitor in namespace monitoring") {
		t.Error(f.Fix)
	}
	// A monitor beside its Prometheus is in the one namespace such a Prometheus looks in.
	s.Namespaces = []string{"monitoring"}
	s.PodMonitors[0].Metadata.Namespace = "monitoring"
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD511" || f.Rule == "KD510" {
			t.Errorf("%s: %s", f.Rule, f.Cause)
		}
	}
}

func TestMonitorThatNeitherNamespaceNorLabelsLetIn(t *testing.T) {
	// The namespace is the first gate, and the finding says the labels are the second.
	s := scraped(t)
	s.NamespaceObjects[0].Metadata.Labels = nil
	s.ServiceMonitors[0].Metadata.Labels = map[string]string{"app": "web"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD511", "ServiceMonitor shop/web", "(namespace shop's labels: none)", "nor would that Prometheus select the ServiceMonitor once it looked here: it takes those labelled release=prom, and it has no label release")
	if !strings.Contains(f.Fix, "kubectl label namespace shop monitoring=enabled") || !strings.Contains(f.Fix, "The ServiceMonitor's own labels need release=prom as well") {
		t.Error(f.Fix)
	}
}

func TestNamespaceSelectorIsNotJudgedWithoutTheNamespaces(t *testing.T) {
	// A user who may not list namespaces: their labels are not known, so nothing is said about them, and a
	// selector that asks for labels is taken to match.
	s := scraped(t)
	s.NamespaceObjects = nil
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	s.ServiceMonitors[0].Metadata.Labels = nil
	if f := only(t, Diagnose(s)); f.Rule != "KD510" {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
}

func TestServiceMonitorSelectsByThePodsLabels(t *testing.T) {
	// The classic: the selector is the pods' label, and the Service object itself carries none.
	s := scraped(t)
	s.Services[0].Metadata.Labels = nil
	f := only(t, Diagnose(s))
	expect(t, f, "KD512", "ServiceMonitor shop/web", "ServiceMonitor web selects Services labelled app=web, and no Service of namespace shop, the only one it looks in",
		"those are the labels of the pods behind Service web, but a ServiceMonitor selects Services by the Service's own labels (metadata.labels)",
		"the Service has no label app (Service web's own labels: none)", "gives Prometheus nothing to scrape")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kubectl label service web -n shop app=web --overwrite") || f.Evidence[1].Object.String() != "Service shop/web" {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
}

func TestServiceMonitorAsksForALabelTheServiceLacks(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0].Spec.Selector.MatchLabels = map[string]string{"app": "web", "tier": "frontend"}
	// The pods do not carry tier either, so the Service is found by its own labels.
	f := only(t, Diagnose(s))
	expect(t, f, "KD512", "ServiceMonitor shop/web", "selects Services labelled app=web,tier=frontend", "Service web comes nearest, and the Service has no label tier (Service web's own labels: app=web)")
	if !strings.Contains(f.Fix, "kubectl label service web -n shop tier=frontend --overwrite") {
		t.Error(f.Fix)
	}
}

func TestServiceMonitorInANamespaceWithoutServices(t *testing.T) {
	s := scraped(t)
	s.Services, s.EndpointSlices = nil, nil
	f := only(t, Diagnose(s))
	expect(t, f, "KD512", "ServiceMonitor shop/web", "there is no Service there at all, and a ServiceMonitor scrapes pods only through a Service")
	if !strings.Contains(f.Fix, "PodMonitor") {
		t.Error(f.Fix)
	}
}

func TestServiceMonitorIsNotJudgedOnNamespacesNotRead(t *testing.T) {
	// The Services it selects are in a namespace this diagnosis did not read.
	s := scraped(t)
	s.Services[0].Metadata.Labels = nil
	s.ServiceMonitors[0].Spec.NamespaceSelector.MatchNames = []string{"pay"}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD512" {
			t.Errorf("another namespace: %s", f.Cause)
		}
	}
	s.ServiceMonitors[0].Spec.NamespaceSelector = kube.MonitorNamespaces{Any: true}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("any namespace, one read: %+v", r.Findings)
	}
	// Services that could not be read are not known to be absent.
	s = scraped(t)
	s.Services = nil
	s.Gaps = []snapshot.Gap{{Resource: "services", Error: "forbidden"}}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD512" {
			t.Errorf("services not read: %s", f.Cause)
		}
	}
	// A Prometheus that ignores namespace selectors keeps the monitor to its own namespace, where the Service is.
	s = scraped(t)
	s.ServiceMonitors[0].Spec.NamespaceSelector.MatchNames = []string{"pay"}
	s.Prometheuses[0].Spec.IgnoreNamespaceSelectors = true
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("ignoreNamespaceSelectors: %+v", r.Findings)
	}
}

func TestMonitorCopiedWithAnotherNamespacesMatchNames(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0].Spec.NamespaceSelector.MatchNames = []string{"staging"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD513", "ServiceMonitor shop/web", "ServiceMonitor web looks for Services only in the namespaces its namespaceSelector names (matchNames: staging), and its own namespace shop is not among them",
		"a monitor with matchNames no longer looks in its own namespace", "Service web, which its selector (app=web) matches, is beside it in shop", "the cluster has no namespace staging")
	if f.Severity != Warning || !strings.Contains(f.Fix, "Remove namespaceSelector from ServiceMonitor web") || !strings.Contains(f.Fix, "add shop to its matchNames") {
		t.Errorf("%v %s", f.Severity, f.Fix)
	}
	// A namespace that exists is not said to be missing.
	s.ServiceMonitors[0].Spec.NamespaceSelector.MatchNames = []string{"monitoring"}
	if f = only(t, Diagnose(s)); f.Rule != "KD513" || strings.Contains(f.Cause, "the cluster has no namespace") {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
	// Its own namespace in the list, or any: true, looks at home too.
	s.ServiceMonitors[0].Spec.NamespaceSelector.MatchNames = []string{"monitoring", "shop"}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	// A list that leaves home out for a reason: nothing the selector matches is there.
	s.ServiceMonitors[0].Spec.NamespaceSelector.MatchNames = []string{"monitoring"}
	s.Services[0].Metadata.Labels = map[string]string{"app": "other"}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD513" {
			t.Errorf("nothing at home: %s", f.Cause)
		}
	}
}

func TestPodMonitorCopiedWithAnotherNamespacesMatchNames(t *testing.T) {
	s := podMonitored(t)
	s.PodMonitors[0].Spec.NamespaceSelector.MatchNames = []string{"pay", "staging"}
	s.NamespaceObjects = append(s.NamespaceObjects, kube.Namespace{Metadata: kube.ObjectMeta{Name: "pay"}})
	f := only(t, Diagnose(s))
	expect(t, f, "KD513", "PodMonitor shop/web", "PodMonitor web looks for pods only in the namespaces its namespaceSelector names (matchNames: pay, staging)",
		"The pods of Deployment web, which its selector (app=web) matches, are beside it in shop, and so not selected and not scraped", "the cluster has no namespace staging")
}

func TestEndpointGivesThePortsNumber(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0].Spec.Endpoints[0].Port = "8080"
	f := only(t, Diagnose(s))
	expect(t, f, "KD514", "ServiceMonitor shop/web", `ServiceMonitor web's endpoint scrapes port "8080", and Service web, which it selects, has no port of that name, so Prometheus keeps none of the Service's endpoints and scrapes nothing`,
		`"8080" is the port's number, and the field takes the name of the Service's port, which is http for port 8080`)
	if f.Severity != Warning || !strings.Contains(f.Fix, "port: http.") || !strings.Contains(f.Evidence[1].What, "Service web's ports: http (8080)") {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
	// The number of a port that has no name: the Service is what to change.
	s.Services[0].Spec.Ports[0].Name = ""
	f = only(t, Diagnose(s))
	expect(t, f, "KD514", "ServiceMonitor shop/web", "port 8080 of Service web has no name to give")
	if !strings.Contains(f.Fix, `kubectl patch service web -n shop --type=json -p='[{"op":"add","path":"/spec/ports/0/name","value":"metrics"}]'`) {
		t.Error(f.Fix)
	}
}

func TestEndpointGivesTheContainersNameForThePort(t *testing.T) {
	s := scraped(t)
	s.Pods[0].Spec.Containers[0].Ports[0].Name = "metrics"
	s.Services[0].Spec.Ports[0].TargetPort = kube.IntOrString{Str: "metrics", IsName: true}
	s.ServiceMonitors[0].Spec.Endpoints[0].Port = "metrics"
	f := only(t, Diagnose(s))
	expect(t, f, "KD514", "ServiceMonitor shop/web", `scrapes port "metrics"`, "metrics is the name container web gives its port 8080; the field takes the name of the Service's port, and the port of Service web that leads there is named http")
	if !strings.Contains(f.Fix, "port: http.") {
		t.Error(f.Fix)
	}
}

func TestEndpointNamesAPortOfAServiceWithoutPortNames(t *testing.T) {
	s := scraped(t)
	s.Services[0].Spec.Ports[0].Name = ""
	s.ServiceMonitors[0].Spec.Endpoints[0].Port = "metrics"
	f := only(t, Diagnose(s))
	expect(t, f, "KD514", "ServiceMonitor shop/web", "Service web's ports (8080 (no name)) have no name at all, so no endpoint can name one")
	if !strings.Contains(f.Fix, `"path":"/spec/ports/0/name","value":"metrics"`) {
		t.Error(f.Fix)
	}
}

func TestEndpointMisspellsThePortsName(t *testing.T) {
	s := scraped(t)
	s.Services[0].Spec.Ports = append(s.Services[0].Spec.Ports, kube.ServicePort{Name: "http-metrics", Port: 9100, TargetPort: kube.IntOrString{Int: 8080}})
	s.ServiceMonitors[0].Spec.Endpoints[0].Port = "http_metrics"
	f := only(t, Diagnose(s))
	expect(t, f, "KD514", "ServiceMonitor shop/web", "its ports are http (8080), http-metrics (9100)", "http-metrics differs from http_metrics by a letter or its spelling")
	if !strings.Contains(f.Fix, "port: http-metrics.") {
		t.Error(f.Fix)
	}
}

func TestEndpointPortThatOneSelectedServiceHas(t *testing.T) {
	// A monitor that selects several Services scrapes those that have the port; only a port none has is a fault.
	s := scraped(t)
	other := service("admin", map[string]string{"app": "web"}, kube.IntOrString{Int: 8080})
	other.Metadata.Labels = map[string]string{"app": "web"}
	other.Spec.Ports[0].Name = "admin"
	s.Services = append([]kube.Service{other}, s.Services...)
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	s.ServiceMonitors[0].Spec.Endpoints[0].Port = "metrics"
	f := only(t, Diagnose(s))
	expect(t, f, "KD514", "ServiceMonitor shop/web", "none of the 2 Services it selects has a port of that name; of Service admin")
	// An endpoint that goes by targetPort names no Service port, and is not judged here.
	s.ServiceMonitors[0].Spec.Endpoints[0].Port = ""
	s.ServiceMonitors[0].Spec.Endpoints[0].TargetPort = &kube.IntOrString{Int: 8080}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestPodMonitorSelectsLabelsThePodsDoNotCarry(t *testing.T) {
	s := podMonitored(t)
	s.PodMonitors[0].Spec.Selector.MatchLabels = map[string]string{"app.kubernetes.io/name": "web"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD515", "PodMonitor shop/web", "PodMonitor web selects pods labelled app.kubernetes.io/name=web, and no pod of namespace shop (the only one it looks in) carries those labels, so it gives Prometheus nothing to scrape",
		"the pods of Deployment web come nearest, and they have no label app.kubernetes.io/name (their labels: app=web)")
	if f.Severity != Warning || !strings.Contains(f.Fix, "selector: {matchLabels: {app: web}} in PodMonitor web") || f.Evidence[1].Object.String() != "Pod shop/web-1" {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
}

func TestPodMonitorSelectsByTheDeploymentsOwnLabels(t *testing.T) {
	// The Deployment object carries a label its pod template does not.
	s := podMonitored(t)
	s.Workloads[0].Metadata.Labels = map[string]string{"team": "shop"}
	s.PodMonitors[0].Spec.Selector.MatchLabels = map[string]string{"team": "shop"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD515", "PodMonitor shop/web", "those are the labels of Deployment web itself, but a PodMonitor selects pods by the labels of the pods (the workload's spec.template.metadata.labels)", "they have no label team")
}

func TestPodMonitorWithNoPodsToJudge(t *testing.T) {
	// No pods at all: nothing was meant that can be named, and the finding stays short.
	s := podMonitored(t)
	s.Pods, s.Workloads, s.Services, s.EndpointSlices = nil, nil, nil, nil
	f := only(t, Diagnose(s))
	expect(t, f, "KD515", "PodMonitor shop/web", "no pod of namespace shop")
	if len(f.Evidence) != 1 {
		t.Errorf("%+v", f.Evidence)
	}
	// Pods of a namespace that was not read are not known to be absent.
	s.PodMonitors[0].Spec.NamespaceSelector.MatchNames = []string{"pay"}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestPodMonitorScrapesAPortTheContainersDoNotDeclare(t *testing.T) {
	s := podMonitored(t)
	s.Pods[0].Spec.Containers[0].Ports = nil
	s.Services, s.EndpointSlices = nil, nil
	f := only(t, Diagnose(s))
	expect(t, f, "KD516", "PodMonitor shop/web", "PodMonitor web scrapes the port named http, and no container of the pods it selects (Deployment web) declares it",
		"Prometheus learns a pod's ports from what its containers declare, not from what the app listens on", "the containers declare no ports at all")
	if f.Severity != Warning || !strings.Contains(f.Fix, "ports: [{name: http, containerPort: <the port>}] under container web") {
		t.Errorf("%v %s", f.Severity, f.Fix)
	}
}

func TestPodMonitorNamesThePortOtherwiseThanTheContainers(t *testing.T) {
	s := podMonitored(t)
	s.PodMonitors[0].Spec.PodMetricsEndpoints[0].Port = "metrics"
	f := only(t, Diagnose(s))
	expect(t, f, "KD516", "PodMonitor shop/web", "scrapes the port named metrics", "they declare http (8080)")
	// The number where the name goes.
	s.PodMonitors[0].Spec.PodMetricsEndpoints[0].Port = "8080"
	f = only(t, Diagnose(s))
	expect(t, f, "KD516", "PodMonitor shop/web", `"8080" is a port's number, and port takes the name a container gives the port (portNumber takes the number)`)
	if !strings.Contains(f.Fix, "portNumber: 8080") {
		t.Error(f.Fix)
	}
	// A misspelling.
	s.PodMonitors[0].Spec.PodMetricsEndpoints[0].Port = "htpp"
	if f = only(t, Diagnose(s)); !strings.Contains(f.Fix, "port: http.") {
		t.Error(f.Fix)
	}
	// By number: one the containers declare is fine, another is not.
	s.PodMonitors[0].Spec.PodMetricsEndpoints[0].Port = ""
	s.PodMonitors[0].Spec.PodMetricsEndpoints[0].PortNumber = 8080
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	s.PodMonitors[0].Spec.PodMetricsEndpoints[0].PortNumber = 9102
	f = only(t, Diagnose(s))
	expect(t, f, "KD516", "PodMonitor shop/web", "PodMonitor web scrapes port 9102", "they declare http (8080)")
}

func TestEndpointSignsInWithASecretThatDoesNotExist(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0] = parse[kube.ServiceMonitor](t, `{"metadata":{"name":"web","namespace":"shop","labels":{"release":"prom"}},"spec":{"selector":{"matchLabels":{"app":"web"}},
		"endpoints":[{"port":"http","basicAuth":{"username":{"name":"metrics-auth","key":"username"},"password":{"name":"metrics-auth","key":"password"}}}]}}`)
	s.Secrets = []kube.KeySet{{Namespace: "shop", Name: "metrics-basic-auth", Keys: []string{"password", "username"}}}
	s.Events = []kube.Event{event("ServiceMonitor", "web", "InvalidConfiguration", `"shop/web" was rejected due to invalid configuration: endpoints[0]: basicAuth: failed to get basic auth username: unable to get secret "metrics-auth": secrets "metrics-auth" not found`, 60)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD517", "ServiceMonitor shop/web", "ServiceMonitor web's endpoint reads its basic-auth username from Secret metrics-auth, and namespace shop has no Secret of that name",
		"leaves the whole ServiceMonitor out, so nothing it selects is scraped", "the namespace does have Secret metrics-basic-auth")
	if f.Severity != Warning || !strings.Contains(f.Fix, "Name the Secret that exists (metrics-basic-auth) in the endpoint's basicAuth.username") {
		t.Errorf("%v %s", f.Severity, f.Fix)
	}
	if len(f.Evidence) != 3 || !strings.Contains(f.Evidence[2].What, `the operator's event: "shop/web" was rejected`) || !strings.Contains(f.Evidence[0].Command, "{.spec.endpoints[0]}") {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// Without the event the objects still say it.
	s.Events = nil
	if f = only(t, Diagnose(s)); f.Rule != "KD517" || len(f.Evidence) != 2 {
		t.Errorf("%s %+v", f.Rule, f.Evidence)
	}
}

func TestEndpointReadsAKeyTheSecretLacks(t *testing.T) {
	s := podMonitored(t)
	s.PodMonitors[0] = parse[kube.PodMonitor](t, `{"metadata":{"name":"web","namespace":"shop","labels":{"release":"prom"}},"spec":{"selector":{"matchLabels":{"app":"web"}},
		"podMetricsEndpoints":[{"port":"http"},{"port":"http","path":"/federate","authorization":{"credentials":{"name":"metrics-token","key":"token"}}}]}}`)
	s.Secrets = []kube.KeySet{{Namespace: "shop", Name: "metrics-token", Keys: []string{"bearer"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD517", "PodMonitor shop/web", "PodMonitor web's endpoint reads its bearer token from key token of Secret metrics-token, and the Secret has no such key (its keys: bearer)", "leaves the whole PodMonitor out")
	if !strings.Contains(f.Fix, "(key: bearer)") || !strings.Contains(f.Evidence[0].What, "endpoints[1].authorization.credentials") || !strings.Contains(f.Evidence[0].Command, "{.spec.podMetricsEndpoints[1]}") {
		t.Errorf("%s %+v", f.Fix, f.Evidence)
	}
}

func TestEndpointCAFromAConfigMapOfAnotherNamespace(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0] = parse[kube.ServiceMonitor](t, `{"metadata":{"name":"web","namespace":"shop","labels":{"release":"prom"}},"spec":{"selector":{"matchLabels":{"app":"web"}},
		"endpoints":[{"port":"http","scheme":"https","tlsConfig":{"ca":{"configMap":{"name":"internal-ca","key":"ca.crt"}}}}]}}`)
	s.ConfigMaps = []kube.KeySet{{Namespace: "pay", Name: "internal-ca", Keys: []string{"ca.crt"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD517", "ServiceMonitor shop/web", "reads the CA it checks the target's certificate against from ConfigMap internal-ca, and namespace shop has no ConfigMap of that name",
		"a ConfigMap of that name is in namespace pay, and a monitor reads only from its own")
	// What it names is there: no finding. Secrets that could not be read are not known to be missing.
	s.ConfigMaps[0].Namespace = "shop"
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	s.ConfigMaps = nil
	s.Gaps = []snapshot.Gap{{Resource: "configmaps", Error: "forbidden"}}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("not read: %+v", r.Findings)
	}
}

func TestMonitorNamesAScrapeClassThePrometheusLacks(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0].Spec.ScrapeClass = "istio-mtls"
	s.Events = []kube.Event{event("ServiceMonitor", "web", "InvalidConfiguration", `"shop/web" was rejected due to invalid configuration: scrapeClassName: scrapeClass "istio-mtls" not found in Prometheus scrapeClasses`, 60)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD525", "ServiceMonitor shop/web", "ServiceMonitor web names the scrape class istio-mtls (spec.scrapeClass), and Prometheus k8s of namespace monitoring, which selects it, defines no scrape classes at all",
		"leaves it out of the configuration, so nothing it selects is scraped")
	if f.Severity != Warning || !strings.Contains(f.Fix, "Remove scrapeClass from ServiceMonitor web") || !strings.Contains(f.Fix, "spec.scrapeClasses of Prometheus k8s (namespace monitoring)") || len(f.Evidence) != 3 {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
	// A class the Prometheus spells otherwise.
	s.Prometheuses[0].Spec.ScrapeClasses = []kube.ScrapeClass{{Name: "plain", Default: true}, {Name: "istio_mtls"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD525", "ServiceMonitor shop/web", "defines only plain, istio_mtls")
	if !strings.Contains(f.Fix, "scrapeClass: istio_mtls.") {
		t.Error(f.Fix)
	}
	// The class is there: nothing to say.
	s.Prometheuses[0].Spec.ScrapeClasses[1].Name = "istio-mtls"
	s.Events = nil
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestScrapeClassOnAPodMonitorThatOneOfTwoPrometheusObjectsDefines(t *testing.T) {
	s := podMonitored(t)
	s.PodMonitors[0].Spec.ScrapeClass = "mtls"
	second := s.Prometheuses[0]
	second.Metadata.Name = "edge"
	second.Spec.ScrapeClasses = []kube.ScrapeClass{{Name: "mtls"}}
	s.Prometheuses = append(s.Prometheuses, second)
	f := only(t, Diagnose(s))
	expect(t, f, "KD525", "PodMonitor shop/web", "Prometheus k8s of namespace monitoring, which selects it, defines no scrape classes at all", "1 of the 2 Prometheus objects that select it do define the class and scrape it")
}

func TestMonitorWithARelabelRegexThatDoesNotCompile(t *testing.T) {
	s := scraped(t)
	s.ServiceMonitors[0] = parse[kube.ServiceMonitor](t, `{"metadata":{"name":"web","namespace":"shop","labels":{"release":"prom"}},"spec":{"selector":{"matchLabels":{"app":"web"}},
		"endpoints":[{"port":"http","metricRelabelings":[{"sourceLabels":["__name__"],"regex":"web_(debug|trace_.*","action":"drop"}]}]}}`)
	s.Events = []kube.Event{event("ServiceMonitor", "web", "InvalidConfiguration", "\"shop/web\" was rejected due to invalid configuration: endpoints[0]: metricRelabelConfigs: [0]: invalid regex web_(debug|trace_.* for relabel configuration: error parsing regexp: missing closing ): `^(?s:web_(debug|trace_.*)$`", 60)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD527", "ServiceMonitor shop/web", "ServiceMonitor web has a relabelling step whose regex does not compile: endpoints[0].metricRelabelings[0] is web_(debug|trace_.*, and Prometheus's regex engine says missing closing )",
		"leaves all of it out, so nothing it selects is scraped")
	if f.Severity != Warning || !strings.Contains(f.Fix, "Close the group in the regex at endpoints[0].metricRelabelings[0]") || len(f.Evidence) != 2 {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
	// The monitor alone says it, when the event has aged out.
	s.Events = nil
	if f = only(t, Diagnose(s)); f.Rule != "KD527" || len(f.Evidence) != 1 {
		t.Errorf("%s %+v", f.Rule, f.Evidence)
	}
	// A lookahead is valid in other engines and not in Prometheus's.
	s.ServiceMonitors[0].Spec.Endpoints[0].MetricRelabelings[0].Regex = "web_(?!debug).*"
	f = only(t, Diagnose(s))
	expect(t, f, "KD527", "ServiceMonitor shop/web", "invalid or unsupported Perl syntax")
	if !strings.Contains(f.Fix, "lookaheads") {
		t.Error(f.Fix)
	}
	// A regex that compiles is no one's business.
	s.ServiceMonitors[0].Spec.Endpoints[0].MetricRelabelings[0].Regex = "web_(debug|trace)_.*"
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestMonitorTheOperatorRejectedForAnotherReason(t *testing.T) {
	// A reason no rule knows: the operator's own words are the finding.
	s := podMonitored(t)
	s.Events = []kube.Event{event("PodMonitor", "web", "InvalidConfiguration", `"shop/web" was rejected due to invalid configuration: endpoints[0]: proxyURL: parse "http://proxy:80:80": invalid port`, 60)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD527", "PodMonitor shop/web", `the operator rejected PodMonitor web: endpoints[0]: proxyURL: parse "http://proxy:80:80": invalid port`, "leaves all of it out")
	if !strings.Contains(f.Evidence[0].Command, "reason=InvalidConfiguration") {
		t.Errorf("%+v", f.Evidence)
	}
}

func TestPrometheusMayNotListTheNamespace(t *testing.T) {
	s := scraped(t)
	s.Roles, s.RoleBindings = nil, nil
	f := only(t, Diagnose(s))
	expect(t, f, "KD518", "ServiceMonitor shop/web", "ServiceMonitor web is picked up by Prometheus k8s of namespace monitoring, but that Prometheus runs as ServiceAccount prometheus-k8s of namespace monitoring, which may not list and watch services, endpoints, pods in namespace shop",
		"no RoleBinding of namespace shop names the account, and none of its ClusterRoleBindings grants that across the cluster", "its log says: is forbidden", "scrapes nothing the monitor selects")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kubectl create role prometheus-discovery -n shop --verb=get,list,watch --resource=services,endpoints,pods && kubectl create rolebinding prometheus-discovery -n shop --role=prometheus-discovery --serviceaccount=monitoring:prometheus-k8s") {
		t.Errorf("%v %s", f.Severity, f.Fix)
	}
}

func TestPrometheusRoleLeavesOutEndpoints(t *testing.T) {
	s := scraped(t)
	s.Roles[0].Rules = []kube.PolicyRule{{APIGroups: []string{""}, Resources: []string{"services", "pods"}, Verbs: []string{"get", "list", "watch"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD518", "ServiceMonitor shop/web", "which may not list and watch endpoints in namespace shop: Role prometheus-k8s, which RoleBinding prometheus-k8s gives the account there, lets it list services, pods and not endpoints",
		"Endpoints are what Prometheus reads to find the pods behind a Service")
	if !strings.Contains(f.Fix, "Add endpoints to the resources of Role prometheus-k8s in namespace shop") || f.Evidence[1].Object.String() != "Role shop/prometheus-k8s" {
		t.Errorf("%s %+v", f.Fix, f.Evidence)
	}
	// A Prometheus that discovers by EndpointSlice needs those instead, in their own API group.
	s.Prometheuses[0].Spec.ServiceDiscoveryRole = "EndpointSlice"
	f = only(t, Diagnose(s))
	expect(t, f, "KD518", "ServiceMonitor shop/web", "may not list and watch endpointslices in namespace shop")
	s.Roles[0].Rules = append(s.Roles[0].Rules, kube.PolicyRule{APIGroups: []string{"discovery.k8s.io"}, Resources: []string{"endpointslices"}, Verbs: []string{"list", "watch"}})
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestPodMonitorNeedsOnlyThePods(t *testing.T) {
	s := podMonitored(t)
	s.Roles[0].Rules = []kube.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"list", "watch"}}}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	s.Roles[0].Rules[0].Verbs = []string{"get"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD518", "PodMonitor shop/web", "may not list and watch pods in namespace shop", "Role prometheus-k8s, which RoleBinding prometheus-k8s gives the account there, grants none of them", "never learns of the pods")
}

func TestPrometheusGrantedAcrossTheCluster(t *testing.T) {
	// A ClusterRoleBinding that lets the account list everywhere needs no Role in the namespace.
	s := scraped(t)
	s.Roles, s.RoleBindings = nil, nil
	s.PrometheusAccess.Roles[0].Rules = append(s.PrometheusAccess.Roles[0].Rules, kube.PolicyRule{APIGroups: []string{""}, Resources: []string{"services", "endpoints", "pods"}, Verbs: []string{"get", "list", "watch"}})
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	// So does a RoleBinding of the namespace to a ClusterRole, and one to every ServiceAccount of the namespace.
	s = scraped(t)
	s.Roles = nil
	s.RoleBindings = []kube.RoleBinding{parse[kube.RoleBinding](t, `{"metadata":{"name":"monitoring-view","namespace":"shop"},"roleRef":{"kind":"ClusterRole","name":"view"},
		"subjects":[{"kind":"Group","name":"system:serviceaccounts:monitoring"}]}`)}
	s.PrometheusAccess.Roles = append(s.PrometheusAccess.Roles, kube.Role{Metadata: kube.ObjectMeta{Name: "view"}, Rules: []kube.PolicyRule{{APIGroups: []string{""}, Resources: []string{"*"}, Verbs: []string{"get", "list", "watch"}}}})
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestDiscoveryIsNotJudgedWithoutTheGrants(t *testing.T) {
	// The ClusterRoleBindings could not be read: what the account may do is not known.
	s := scraped(t)
	s.Roles, s.RoleBindings, s.PrometheusAccess = nil, nil, nil
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	// Nor is it when the namespace's RoleBindings could not be.
	s = scraped(t)
	s.Roles, s.RoleBindings = nil, nil
	s.Gaps = []snapshot.Gap{{Resource: "rolebindings.rbac.authorization.k8s.io", Error: "forbidden"}}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestPolicyAdmitsTheNamespacesOwnPodsAndNotPrometheus(t *testing.T) {
	s := scraped(t)
	s.NetworkPolicies = []kube.NetworkPolicy{parse[kube.NetworkPolicy](t, `{"metadata":{"name":"web-clients","namespace":"shop"},
		"spec":{"podSelector":{"matchLabels":{"app":"web"}},"policyTypes":["Ingress"],"ingress":[{"from":[{"podSelector":{}}]}]}}`)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD519", "ServiceMonitor shop/web", "ServiceMonitor web is picked up by Prometheus k8s of namespace monitoring and matches its targets, but NetworkPolicy web-clients, which selects the pods behind Service web, admits no traffic from namespace monitoring on port 8080",
		"the targets show as down with a timeout (context deadline exceeded)")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kubernetes.io/metadata.name: monitoring") || !strings.Contains(f.Fix, "on port 8080") || f.Evidence[0].Object.String() != "NetworkPolicy shop/web-clients" {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
	// A rule that admits the monitoring namespace on the port lets the scrape in; on another port it does not.
	admit := func(ports string) {
		s.NetworkPolicies[0] = parse[kube.NetworkPolicy](t, `{"metadata":{"name":"web-clients","namespace":"shop"},"spec":{"podSelector":{"matchLabels":{"app":"web"}},"policyTypes":["Ingress"],
			"ingress":[{"from":[{"podSelector":{}}]},{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}}]`+ports+`}]}}`)
	}
	for _, ports := range []string{``, `,"ports":[{"port":8080}]`, `,"ports":[{"port":"http"}]`, `,"ports":[{"port":8000,"endPort":8100}]`} {
		admit(ports)
		if r := Diagnose(s); len(r.Findings) != 0 {
			t.Errorf("ports %q: %+v", ports, r.Findings)
		}
	}
	admit(`,"ports":[{"port":9090}]`)
	if f = only(t, Diagnose(s)); f.Rule != "KD519" {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
}

func TestPolicyOverAPodMonitorsPods(t *testing.T) {
	s := podMonitored(t)
	s.Services, s.EndpointSlices = nil, nil
	s.NetworkPolicies = []kube.NetworkPolicy{parse[kube.NetworkPolicy](t, `{"metadata":{"name":"default-deny","namespace":"shop"},"spec":{"podSelector":{},"policyTypes":["Ingress"]}}`)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD519", "PodMonitor shop/web", "NetworkPolicy default-deny, which selects the pods of Deployment web, admits no traffic from namespace monitoring on port 8080")
	// Behind a Service, a policy that lets nothing in at all is the policy's own finding, and is not said twice.
	s = scraped(t)
	s.NetworkPolicies = []kube.NetworkPolicy{parse[kube.NetworkPolicy](t, `{"metadata":{"name":"default-deny","namespace":"shop"},"spec":{"podSelector":{},"policyTypes":["Ingress"]}}`)}
	if f = only(t, Diagnose(s)); f.Rule != "KD163" {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
}

func TestPolicyIsNotABlockItCannotProve(t *testing.T) {
	// An IP block may cover Prometheus's pod; a namespace selector may match when the namespaces were not read;
	// and a policy that selects other pods, or only egress, is not in the way.
	for name, doc := range map[string]string{
		"ipBlock":    `{"metadata":{"name":"p","namespace":"shop"},"spec":{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"from":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]}}`,
		"other pods": `{"metadata":{"name":"p","namespace":"shop"},"spec":{"podSelector":{"matchLabels":{"app":"db"}},"policyTypes":["Ingress"]}}`,
		"egress":     `{"metadata":{"name":"p","namespace":"shop"},"spec":{"podSelector":{},"policyTypes":["Egress"]}}`,
	} {
		s := scraped(t)
		s.NetworkPolicies = []kube.NetworkPolicy{parse[kube.NetworkPolicy](t, doc)}
		for _, f := range Diagnose(s).Findings {
			if f.Rule == "KD519" {
				t.Errorf("%s: %s", name, f.Cause)
			}
		}
	}
	s := scraped(t)
	s.NetworkPolicies = []kube.NetworkPolicy{parse[kube.NetworkPolicy](t, `{"metadata":{"name":"p","namespace":"shop"},"spec":{"podSelector":{},"policyTypes":["Ingress"],"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"team":"platform"}}}]}]}}`)}
	s.NamespaceObjects = append(s.NamespaceObjects, kube.Namespace{Metadata: kube.ObjectMeta{Name: "platform", Labels: map[string]string{"team": "platform"}}})
	if f := only(t, Diagnose(s)); f.Rule != "KD519" {
		t.Errorf("labels known and not matching: %s", f.Rule)
	}
	s.NamespaceObjects = nil
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD519" {
			t.Errorf("namespaces not read: %s", f.Cause)
		}
	}
}

// alerting is scraped with PrometheusRule web-alerts, which carries the label the Prometheus asks for.
func alerting(t *testing.T) *snapshot.Snapshot {
	t.Helper()
	s := scraped(t)
	s.PrometheusRules = []kube.PrometheusRule{parse[kube.PrometheusRule](t, `{"metadata":{"name":"web-alerts","namespace":"shop","labels":{"release":"prom"}},"spec":{"groups":[{"name":"web","rules":[
		{"alert":"WebDown","expr":"up{job=\"web\"} == 0","for":"5m","labels":{"severity":"page"},"annotations":{"summary":"web has been down for {{ $value | humanizeDuration }}"}}]}]}}`)}
	return s
}

func TestRuleThatIsLoadedHasNoFinding(t *testing.T) {
	if r := Diagnose(alerting(t)); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestRuleWithoutTheLabelThePrometheusAsksFor(t *testing.T) {
	s := alerting(t)
	s.PrometheusRules[0].Metadata.Labels = map[string]string{"app": "web"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD520", "PrometheusRule shop/web-alerts", "PrometheusRule web-alerts is selected by no Prometheus: Prometheus k8s of namespace monitoring takes PrometheusRules from this namespace, but only those labelled release=prom (its ruleSelector)",
		"it has no label release (its labels: app=web)", "so no Prometheus loads it and its alert WebDown is never evaluated")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kubectl label prometheusrule web-alerts -n shop release=prom --overwrite") || !strings.Contains(f.Evidence[1].Command, ".spec.ruleSelector") {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
	// Several alerts and a recording rule are counted, not listed without end.
	s.PrometheusRules[0].Spec.Groups[0].Rules = append(s.PrometheusRules[0].Spec.Groups[0].Rules,
		kube.MetricsRule{Alert: "WebErrors"}, kube.MetricsRule{Alert: "WebSlow"}, kube.MetricsRule{Record: "web:requests:rate5m"})
	if f = only(t, Diagnose(s)); !strings.Contains(f.Cause, "its 3 alerts (WebDown, WebErrors, WebSlow) and recording rule web:requests:rate5m are never evaluated") {
		t.Error(f.Cause)
	}
	// A Prometheus that loads no rules at all.
	s.Prometheuses[0].Spec.RuleSelector = nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD520", "PrometheusRule shop/web-alerts", "has no ruleSelector at all, and a Prometheus without one loads none")
}

func TestRuleInANamespaceThePrometheusLoadsNoRulesFrom(t *testing.T) {
	s := alerting(t)
	// The namespace carries the label the monitors need and not the one the rules need.
	s.Prometheuses[0].Spec.RuleNamespaceSelector = &kube.LabelSelector{MatchLabels: map[string]string{"alerts": "enabled"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD521", "PrometheusRule shop/web-alerts", "PrometheusRule web-alerts is in a namespace no Prometheus takes PrometheusRules from: Prometheus k8s of namespace monitoring looks only in namespaces labelled alerts=enabled (its ruleNamespaceSelector)",
		"the namespace has no label alerts", "so no Prometheus loads it and its alert WebDown is never evaluated")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kubectl label namespace shop alerts=enabled --overwrite") {
		t.Errorf("%v %s", f.Severity, f.Fix)
	}
	// A Prometheus that loads rules from its own namespace only.
	s.Prometheuses[0].Spec.RuleNamespaceSelector = nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD521", "PrometheusRule shop/web-alerts", "has no ruleNamespaceSelector, and without one it looks only in its own namespace")
	if !strings.Contains(f.Fix, "ruleNamespaceSelector: {}") {
		t.Error(f.Fix)
	}
}

func TestRuleWithAnUnclosedParenthesis(t *testing.T) {
	s := alerting(t)
	s.PrometheusRules[0].Spec.Groups[0].Rules = append(s.PrometheusRules[0].Spec.Groups[0].Rules, parse[kube.MetricsRule](t,
		`{"alert":"WebErrors","expr":"(sum(rate(web_requests_total{code=~\"5..\"}[5m])) / sum(rate(web_requests_total[5m])) > 0.05","for":"10m"}`))
	s.Events = []kube.Event{event("PrometheusRule", "web-alerts", "InvalidConfiguration", "PrometheusRule web-alerts was rejected due to invalid configuration: invalid rule", 60)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD522", "PrometheusRule shop/web-alerts", "PrometheusRule web-alerts holds a rule Prometheus cannot load: alert WebErrors of group web has an expression with an opening ( that is never closed",
		"the operator then rejects the whole PrometheusRule, so its 2 alerts (WebDown, WebErrors) are not evaluated, the valid ones included")
	if f.Severity != Warning || !strings.Contains(f.Evidence[0].Command, "{.spec.groups[0].rules[1]}") || len(f.Evidence) != 2 || !strings.Contains(f.Fix, "Correct alert WebErrors of group web") {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
	// The object says it without the event, as long as a Prometheus would load it.
	s.Events = nil
	if f = only(t, Diagnose(s)); f.Rule != "KD522" || len(f.Evidence) != 1 {
		t.Errorf("%s %+v", f.Rule, f.Evidence)
	}
}

func TestRuleWithATemplateFunctionThatDoesNotExist(t *testing.T) {
	s := alerting(t)
	s.PrometheusRules[0].Spec.Groups[0].Rules[0].Annotations = map[string]string{"summary": "{{ $value | humanizePercent }} of web's requests fail"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD522", "PrometheusRule shop/web-alerts", "alert WebDown of group web has a summary annotation that calls the template function humanizePercent, which does not exist (the function is humanizePercentage)",
		"the operator then rejects the PrometheusRule, so its alert WebDown is not evaluated")
	// A template left open, and one in a label.
	s.PrometheusRules[0].Spec.Groups[0].Rules[0].Annotations = map[string]string{"summary": "{{ $labels.instance } is down"}
	if f = only(t, Diagnose(s)); !strings.Contains(f.Cause, "has a summary annotation that has a template that does not parse") {
		t.Error(f.Cause)
	}
	s.PrometheusRules[0].Spec.Groups[0].Rules[0].Annotations = nil
	s.PrometheusRules[0].Spec.Groups[0].Rules[0].Labels = map[string]string{"team": "{{ $labels.team | upper }}"}
	if f = only(t, Diagnose(s)); !strings.Contains(f.Cause, "has a team label that calls the template function upper, which does not exist (the function is toUpper)") {
		t.Error(f.Cause)
	}
}

func TestExpressionBrackets(t *testing.T) {
	for expr, want := range map[string]string{
		`up{job="web"} == 0`:                             "",
		`sum by (job) (rate(http_requests_total[5m]))`:   "",
		`up{job="a(b", note='[x'} # trailing ( comment`:  "",
		"label_replace(up, \"a\", \"$1\", \"b\", `(.*`)": "",
		`sum(rate(x[5m])`:                                "an opening ( that is never closed",
		`sum(rate(x[5m)))`:                               "a ) where a ] should close the [ before it",
		`up == 0)`:                                       "a ) that nothing opens",
		`up{job="web} == 0`:                              `a string opened with " that is never closed`,
	} {
		if got := exprProblem(expr); got != want {
			t.Errorf("%s: %q, want %q", expr, got, want)
		}
	}
}

func TestRuleShapesPrometheusRefuses(t *testing.T) {
	for doc, want := range map[string]string{
		`{"alert":"A","record":"a:b","expr":"up"}`: "alert A of group web has both alert and record",
		`{"expr":"up"}`:                                                 "rule 2 of group web has neither alert nor record",
		`{"alert":"A","expr":""}`:                                       "alert A of group web has no expression",
		`{"record":"web-requests:rate5m","expr":"up"}`:                  "recording rule web-requests:rate5m of group web records under a name that is not a valid series name",
		`{"record":"web:up","expr":"up","for":"5m"}`:                    "recording rule web:up of group web has for, which only an alerting rule takes",
		`{"record":"web:up","expr":"up","annotations":{"summary":"x"}}`: "recording rule web:up of group web has annotations, which only an alerting rule takes",
	} {
		s := alerting(t)
		s.PrometheusRules[0].Spec.Groups[0].Rules = append(s.PrometheusRules[0].Spec.Groups[0].Rules, parse[kube.MetricsRule](t, doc))
		if f := only(t, Diagnose(s)); f.Rule != "KD522" || !strings.Contains(f.Cause, want) {
			t.Errorf("%s: %s %s", doc, f.Rule, f.Cause)
		}
	}
	// A recording rule with a bare number, and one with a valid name, are fine.
	s := alerting(t)
	s.PrometheusRules[0].Spec.Groups[0].Rules = append(s.PrometheusRules[0].Spec.Groups[0].Rules, parse[kube.MetricsRule](t, `{"record":"web:one","expr":1}`), parse[kube.MetricsRule](t, `{"record":"web:zero","expr":0}`))
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestRuleTheOperatorRejectedForAReasonNotFound(t *testing.T) {
	// The brackets balance and the PromQL is still wrong: only a parser would know. The operator's word stands.
	s := alerting(t)
	s.PrometheusRules[0].Spec.Groups[0].Rules[0].Expr = kube.IntOrString{Str: "up{job=\"web\"} === 0", IsName: true}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("without the event nothing is known: %+v", r.Findings)
	}
	s.Events = []kube.Event{event("PrometheusRule", "web-alerts", "InvalidConfiguration", "PrometheusRule web-alerts was rejected due to invalid configuration: invalid rule", 60)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD522", "PrometheusRule shop/web-alerts", "the operator rejected PrometheusRule web-alerts as invalid and does not say which of its rules is at fault or why")
	if !strings.Contains(f.Fix, "promtool check rules") {
		t.Error(f.Fix)
	}
}

// ownPrometheus is scraped with a second Prometheus, team, in namespace shop itself, which takes every monitor
// and rule of its own namespace.
func ownPrometheus(t *testing.T, spec, status string) *snapshot.Snapshot {
	t.Helper()
	s := alerting(t)
	if status == "" {
		status = `"availableReplicas":1,"conditions":[{"type":"Available","status":"True"},{"type":"Reconciled","status":"True"}]`
	}
	s.Prometheuses = append(s.Prometheuses, parse[kube.Prometheus](t, `{"metadata":{"name":"team","namespace":"shop"},"spec":{"serviceMonitorSelector":{},"ruleSelector":{}`+spec+`},"status":{`+status+`}}`))
	s.RoleBindings = append(s.RoleBindings, parse[kube.RoleBinding](t, `{"metadata":{"name":"prometheus-team","namespace":"shop"},"roleRef":{"kind":"Role","name":"prometheus-k8s"},"subjects":[{"kind":"ServiceAccount","name":"default"}]}`))
	return s
}

func TestPrometheusOfTheNamespaceInOrderHasNoFinding(t *testing.T) {
	if r := Diagnose(ownPrometheus(t, "", "")); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestPrometheusWhoseExtraScrapeConfigSecretIsMissing(t *testing.T) {
	s := ownPrometheus(t, `,"additionalScrapeConfigs":{"name":"extra-scrape-configs","key":"jobs.yaml"}`,
		`"availableReplicas":0,"conditions":[{"type":"Available","status":"False","reason":"StatefulSetNotFound","message":"shard 0: statefulset shop/prometheus-team not found"},
		 {"type":"Reconciled","status":"False","reason":"ReconciliationFailed","message":"creating config failed: loading additional scrape configs from Secret failed: secrets \"extra-scrape-configs\" not found"}]`)
	s.Secrets = []kube.KeySet{{Namespace: "shop", Name: "extra-scrape-config", Keys: []string{"jobs.yaml"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD523", "Prometheus shop/team", "Prometheus team appends hand-written scrape configuration from key jobs.yaml of Secret extra-scrape-configs (spec.additionalScrapeConfigs), and namespace shop has no Secret of that name, so the operator cannot build its configuration",
		"It has no pods: the operator creates a Prometheus's StatefulSet only once it can build the configuration", "the namespace does have Secret extra-scrape-config")
	if f.Severity != Critical || !strings.Contains(f.Fix, "Name the Secret that exists (extra-scrape-config)") || !strings.Contains(f.Evidence[0].What, "Reconciled is False (ReconciliationFailed)") {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
	// With no near name, the Secret is to be created.
	s.Secrets = nil
	if f = only(t, Diagnose(s)); !strings.Contains(f.Fix, "Create Secret extra-scrape-configs in namespace shop with the scrape configuration under key jobs.yaml") {
		t.Error(f.Fix)
	}
}

func TestPrometheusThatRanBeforeKeepsItsOldConfiguration(t *testing.T) {
	s := ownPrometheus(t, "", `"availableReplicas":1,"conditions":[{"type":"Available","status":"True"},
		{"type":"Reconciled","status":"False","reason":"ReconciliationFailed","message":"creating config failed: generating config failed: remoteWrite[0]: url: parse \"htp//mimir\": invalid URI"}]`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD523", "Prometheus shop/team", `the operator cannot build the configuration of Prometheus team: creating config failed: generating config failed: remoteWrite[0]: url: parse "htp//mimir": invalid URI`,
		"It keeps running on the configuration it last had: no change since, to the Prometheus or to any monitor or rule it selects, is applied")
	if f.Severity != Warning {
		t.Error(f.Severity)
	}
}

func TestPrometheusOfAnotherNamespaceIsNotThisDiagnosis(t *testing.T) {
	s := alerting(t)
	s.Prometheuses[0].Status.Conditions = []kube.Condition{{Type: "Reconciled", Status: "False", Reason: "ReconciliationFailed", Message: "creating config failed"}}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestPrometheusSendsAlertsToAServiceThatDoesNotExist(t *testing.T) {
	s := ownPrometheus(t, `,"alerting":{"alertmanagers":[{"namespace":"shop","name":"alertmanager-main","port":"web"}]}`, "")
	f := only(t, Diagnose(s))
	expect(t, f, "KD524", "Prometheus shop/team", "Prometheus team is told to send its alerts to the Alertmanager behind Service alertmanager-main of its own namespace (spec.alerting.alertmanagers), and namespace shop has no Service of that name",
		"which is no error to it: alert WebDown fires in Prometheus and is sent to nobody, so no one is paged")
	if f.Severity != Warning || !strings.Contains(f.Fix, "alertmanager-operated") || f.Evidence[1].Object.String() != "Service shop/alertmanager-main" {
		t.Errorf("%v %s %+v", f.Severity, f.Fix, f.Evidence)
	}
	// A Service of a near name is the one meant.
	am := service("alertmanager-operated", map[string]string{"app.kubernetes.io/name": "alertmanager"}, kube.IntOrString{Int: 9093})
	am.Spec.ClusterIP = "None"
	am.Spec.Ports[0].Name, am.Spec.Ports[0].Port = "web", 9093
	s.Services = append(s.Services, am)
	amPod := pod("alertmanager-main-0", "")
	amPod.Metadata.Labels = map[string]string{"app.kubernetes.io/name": "alertmanager"}
	amPod.Spec.Containers[0].Ports = []kube.ContainerPort{{Name: "web", ContainerPort: 9093}}
	s.Pods = append(s.Pods, amPod)
	s.EndpointSlices = append(s.EndpointSlices, slice("alertmanager-operated", 1))
	s.Prometheuses[1].Spec.Alerting.Alertmanagers[0].Name = "alertmanager-operate"
	f = only(t, Diagnose(s))
	expect(t, f, "KD524", "Prometheus shop/team", "the namespace does have Service alertmanager-operated")
	// The Service is there, and the port is not.
	s.Prometheuses[1].Spec.Alerting.Alertmanagers[0].Name = "alertmanager-operated"
	s.Prometheuses[1].Spec.Alerting.Alertmanagers[0].Port = kube.IntOrString{Str: "http", IsName: true}
	f = only(t, Diagnose(s))
	expect(t, f, "KD524", "Prometheus shop/team", "is told to send its alerts to port http of Service alertmanager-operated of its own namespace", "the Service has no such port (its ports: web (9093))")
	// By the right name, or by number, it is in order.
	for _, port := range []kube.IntOrString{{Str: "web", IsName: true}, {Int: 9093}} {
		s.Prometheuses[1].Spec.Alerting.Alertmanagers[0].Port = port
		for _, f := range Diagnose(s).Findings {
			if f.Rule == "KD524" {
				t.Errorf("port %v: %s", port, f.Cause)
			}
		}
	}
}

func TestAlertmanagerOfANamespaceNotReadIsNotJudged(t *testing.T) {
	s := ownPrometheus(t, `,"alerting":{"alertmanagers":[{"namespace":"monitoring","name":"alertmanager-main","port":"web"}]}`, "")
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
}

// annotated is scraped without its ServiceMonitor: the pods ask by annotation instead.
func annotated(t *testing.T) *snapshot.Snapshot {
	t.Helper()
	s := scraped(t)
	s.ServiceMonitors = nil
	s.Pods[0].Metadata.Annotations = map[string]string{"prometheus.io/scrape": "true", "prometheus.io/port": "8080", "prometheus.io/path": "/metrics"}
	s.OutsideMonitorsRead = true
	return s
}

func TestPodsAskByAnnotationAndTheOperatorsPrometheusReadsNone(t *testing.T) {
	s := annotated(t)
	f := only(t, Diagnose(s))
	expect(t, f, "KD526", "Deployment shop/web", `the pods of Deployment web ask to be scraped by annotation (prometheus.io/scrape: "true", port 8080)`,
		"Prometheus k8s of namespace monitoring is run by the Prometheus Operator, which builds the scrape configuration from ServiceMonitors and PodMonitors and reads no annotations",
		"no ServiceMonitor or PodMonitor selects these pods, so unless another collector reads the annotations, their metrics are not collected")
	if f.Severity != Info || !strings.Contains(f.Fix, "Create a PodMonitor in namespace shop, labelled release=prom as Prometheus k8s asks, that selects the pods (matchLabels: app=web)") || !strings.Contains(f.Fix, "the containers declare http (8080)") {
		t.Errorf("%v %s", f.Severity, f.Fix)
	}
	// Two pods of one Deployment are one finding.
	s.Pods = append(s.Pods, s.Pods[0])
	s.Pods[1].Metadata.Name = "web-2"
	if r := Diagnose(s); len(r.Findings) != 1 {
		t.Errorf("%+v", r.Findings)
	}
}

func TestAnnotatedPodsThatAMonitorSelects(t *testing.T) {
	// A ServiceMonitor through their Service, a PodMonitor, or a monitor of another namespace that looks in.
	s := annotated(t)
	s.ServiceMonitors = scraped(t).ServiceMonitors
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("service monitor: %+v", r.Findings)
	}
	s = annotated(t)
	s.PodMonitors = podMonitored(t).PodMonitors
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("pod monitor: %+v", r.Findings)
	}
	s = annotated(t)
	s.OutsidePodMonitors = []kube.PodMonitor{parse[kube.PodMonitor](t, `{"metadata":{"name":"all-apps","namespace":"monitoring"},"spec":{"selector":{"matchLabels":{"app":"web"}},"namespaceSelector":{"any":true}}}`)}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("outside pod monitor: %+v", r.Findings)
	}
	s = annotated(t)
	s.OutsideServiceMonitors = []kube.ServiceMonitor{parse[kube.ServiceMonitor](t, `{"metadata":{"name":"shop-apps","namespace":"monitoring"},"spec":{"selector":{"matchLabels":{"app":"web"}},"namespaceSelector":{"matchNames":["shop"]}}}`)}
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("outside service monitor: %+v", r.Findings)
	}
}

func TestAnnotationsAreNotJudgedWhereTheyMayBeRead(t *testing.T) {
	for name, change := range map[string]func(*snapshot.Snapshot){
		// Scrape jobs written by hand are how the annotations are honoured, and what they hold is not read.
		"additional scrape configs": func(s *snapshot.Snapshot) {
			s.Prometheuses[0].Spec.AdditionalScrapeConfigs = &kube.KeyRef{Name: "extra", Key: "jobs.yaml"}
		},
		"scrape config objects":                    func(s *snapshot.Snapshot) { s.Prometheuses[0].Spec.ScrapeConfigSelector = &kube.LabelSelector{} },
		"no operator-run prometheus":               func(s *snapshot.Snapshot) { s.Prometheuses = nil },
		"outside monitors not read":                func(s *snapshot.Snapshot) { s.OutsideMonitorsRead = false },
		"scrape set to false":                      func(s *snapshot.Snapshot) { s.Pods[0].Metadata.Annotations["prometheus.io/scrape"] = "false" },
		"prometheus objects of one namespace only": func(s *snapshot.Snapshot) { s.MonitoringWide = false },
	} {
		s := annotated(t)
		change(s)
		if r := Diagnose(s); len(r.Findings) != 0 {
			t.Errorf("%s: %+v", name, r.Findings)
		}
	}
	// A Prometheus with hand-written jobs that may not list this namespace's pods cannot be the one that reads
	// them: a team's own, elsewhere, granted only its own namespace.
	s := annotated(t)
	s.Prometheuses = append(s.Prometheuses, parse[kube.Prometheus](t, `{"metadata":{"name":"team","namespace":"pay"},"spec":{"additionalScrapeConfigs":{"name":"extra","key":"jobs.yaml"}}}`))
	f := only(t, Diagnose(s))
	expect(t, f, "KD526", "Deployment shop/web", "The cluster's 2 Prometheus objects (Prometheus k8s of namespace monitoring among them) are run by the Prometheus Operator")
	// Once something lets that Prometheus list the pods, it may, and nothing is said.
	s.RoleBindings = append(s.RoleBindings, parse[kube.RoleBinding](t, `{"metadata":{"name":"team-prom","namespace":"shop"},"roleRef":{"kind":"Role","name":"prometheus-k8s"},"subjects":[{"kind":"ServiceAccount","name":"default","namespace":"pay"}]}`))
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("granted: %+v", r.Findings)
	}
	// With every namespace read, no monitor is outside.
	s = annotated(t)
	s.OutsideMonitorsRead, s.Namespaces = false, nil
	if f := only(t, Diagnose(s)); f.Rule != "KD526" {
		t.Errorf("%s", f.Rule)
	}
}

// TestReadmeDescribesThePrometheusOperatorRules ties each thing the README says is found on a cluster with the
// Prometheus Operator to the rule that finds it, and each of those rules to a scenario of the fault suite.
func TestReadmeDescribesThePrometheusOperatorRules(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := strings.Join(strings.Fields(string(b)), " ")
	expects, _ := filepath.Glob("../../faults/prom-*/expect.json")
	said := map[string]bool{}
	for phrase, rules := range map[string][]string{
		"a ServiceMonitor or PodMonitor whose labels no Prometheus selects":                {"KD510"},
		"or whose namespace none looks in":                                                 {"KD511"},
		"a monitor that selects no Service or no pod":                                      {"KD512", "KD515"},
		"by the pods' labels where the Service's own count":                                {"KD512"},
		"with a namespace list that leaves out its own namespace":                          {"KD513"},
		"an endpoint that names a port the Service or the container does not have":         {"KD514", "KD516"},
		"the port's number where its name goes above all":                                  {"KD514"},
		"a Secret or key the endpoint signs in with that is not there":                     {"KD517"},
		"a scrape class the Prometheus does not define":                                    {"KD525"},
		"a relabelling regex that does not compile":                                        {"KD527"},
		"a Prometheus whose ServiceAccount may not list the namespace's Services":          {"KD518"},
		"a NetworkPolicy that admits the app's callers and not Prometheus":                 {"KD519"},
		"a PrometheusRule no Prometheus loads":                                             {"KD520", "KD521"},
		"one the operator rejects whole for a single rule":                                 {"KD522"},
		"A Prometheus the operator cannot build the configuration of":                      {"KD523"},
		"one that sends its alerts to an Alertmanager that is not there":                   {"KD524"},
		"pods that ask by annotation for a scrape the operator's Prometheus does not make": {"KD526"},
	} {
		if !strings.Contains(readme, phrase) {
			t.Errorf("README lacks %q (%v)", phrase, rules)
		}
		for _, rule := range rules {
			said[rule] = true
			if _, ok := RuleByID(rule); !ok {
				t.Errorf("%s is not in the catalogue", rule)
			}
			found := false
			for _, e := range expects {
				if doc, _ := os.ReadFile(e); strings.Contains(string(doc), `"rule": "`+rule+`"`) {
					found = true
				}
			}
			if !found {
				t.Errorf("no scenario of the fault suite expects %s", rule)
			}
		}
	}
	// And every rule of the range is one the paragraph speaks of.
	for _, r := range Rules {
		if r.ID >= "KD510" && r.ID <= "KD527" && !said[r.ID] {
			t.Errorf("the README's paragraph has no clause for %s (%s)", r.ID, r.Title)
		}
	}
}

func TestRejectionWrittenOnTheObjectItself(t *testing.T) {
	// An operator that keeps status on monitors and rules says there, for each Prometheus, whether it accepted the
	// object. That stays when the event has aged out.
	s := podMonitored(t)
	s.PodMonitors[0].Status = parse[kube.MonitorStatus](t, `{"bindings":[{"group":"monitoring.coreos.com","resource":"prometheuses","namespace":"monitoring","name":"k8s",
		"conditions":[{"type":"Accepted","status":"False","reason":"InvalidConfiguration","message":"endpoints[0]: proxyURL: parse \"http://proxy:80:80\": invalid port"}]}]}`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD527", "PodMonitor shop/web", `the operator rejected PodMonitor web: endpoints[0]: proxyURL: parse "http://proxy:80:80": invalid port`)
	if !strings.Contains(f.Evidence[0].What, "the object's status, for Prometheus k8s of namespace monitoring: Accepted is False") || !strings.Contains(f.Evidence[0].Command, ".status.bindings") {
		t.Errorf("%+v", f.Evidence)
	}
	// An accepted binding is no rejection.
	s.PodMonitors[0].Status.Bindings[0].Conditions[0].Status = "True"
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("%+v", r.Findings)
	}
	// On a rule, the status is the operator's word as its event would be.
	s = alerting(t)
	s.PrometheusRules[0].Spec.Groups[0].Rules[0].Expr = kube.IntOrString{Str: "up === 0", IsName: true}
	s.PrometheusRules[0].Status = parse[kube.MonitorStatus](t, `{"bindings":[{"resource":"prometheuses","namespace":"monitoring","name":"k8s","conditions":[{"type":"Accepted","status":"False","reason":"InvalidConfiguration","message":"invalid rule"}]}]}`)
	f = only(t, Diagnose(s))
	expect(t, f, "KD522", "PrometheusRule shop/web-alerts", "the operator rejected PrometheusRule web-alerts as invalid")
}

func TestNamespaceFindingNamesThePrometheusThatLooksAbroad(t *testing.T) {
	// Beside the cluster's Prometheus there is a team's own in another namespace, which takes every monitor and
	// rule of its own namespace and none from elsewhere. The namespace's missing label is the cluster Prometheus's
	// to name: the team's would never look here.
	for _, first := range []bool{true, false} {
		s := alerting(t)
		team := parse[kube.Prometheus](t, `{"metadata":{"name":"team","namespace":"billing"},"spec":{"serviceMonitorSelector":{},"ruleSelector":{}}}`)
		if first {
			s.Prometheuses = append([]kube.Prometheus{team}, s.Prometheuses...)
		} else {
			s.Prometheuses = append(s.Prometheuses, team)
		}
		s.NamespaceObjects[0].Metadata.Labels = map[string]string{"team": "shop"}
		r := Diagnose(s)
		if len(r.Findings) != 2 {
			t.Fatalf("%+v", r.Findings)
		}
		for _, f := range r.Findings {
			if (f.Rule != "KD511" && f.Rule != "KD521") || !strings.Contains(f.Cause, "Prometheus k8s of namespace monitoring looks only in namespaces labelled monitoring=enabled") || !strings.Contains(f.Fix, "kubectl label namespace shop monitoring=enabled") {
				t.Errorf("team first %v: %s %s", first, f.Rule, f.Cause)
			}
		}
	}
}
