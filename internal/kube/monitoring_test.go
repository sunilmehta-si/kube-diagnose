package kube

import (
	"encoding/json"
	"testing"
)

func TestPrometheusSelectsByLabelsAndNamespace(t *testing.T) {
	var p Prometheus
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"k8s","namespace":"monitoring"},"spec":{
		"serviceMonitorSelector":{"matchLabels":{"release":"prom"}},
		"serviceMonitorNamespaceSelector":{"matchLabels":{"monitoring":"enabled"}},
		"podMonitorSelector":{},
		"ruleNamespaceSelector":{}}}`), &p); err != nil {
		t.Fatal(err)
	}
	on, off := map[string]string{"monitoring": "enabled"}, map[string]string{"team": "shop"}
	for _, c := range []struct {
		what string
		got  bool
		want bool
	}{
		{"labels and namespace match", p.SelectsServiceMonitor(map[string]string{"release": "prom"}, "shop", on), true},
		{"the monitor lacks the label", p.SelectsServiceMonitor(map[string]string{"app": "web"}, "shop", on), false},
		{"the namespace lacks the label", p.SelectsServiceMonitor(map[string]string{"release": "prom"}, "shop", off), false},
		{"an empty selector takes every PodMonitor, a nil namespace selector only the Prometheus's namespace", p.SelectsPodMonitor(nil, "shop", on), false},
		{"its own namespace", p.SelectsPodMonitor(nil, "monitoring", nil), true},
		{"a nil rule selector takes no rule, wherever", p.SelectsRule(map[string]string{"release": "prom"}, "monitoring", on), false},
	} {
		if c.got != c.want {
			t.Errorf("%s: got %v", c.what, c.got)
		}
	}
	if p.ServiceAccount() != "default" {
		t.Errorf("a Prometheus that names no ServiceAccount runs as default, got %q", p.ServiceAccount())
	}
}

func TestMonitorLooksInItsOwnNamespaceUnlessItSaysOtherwise(t *testing.T) {
	var own, named, any MonitorNamespaces
	named.MatchNames, any.Any = []string{"db"}, true
	if !own.LooksInNamespace("shop", "shop") || own.LooksInNamespace("shop", "db") {
		t.Error("a monitor with no namespaceSelector looks in its own namespace only")
	}
	if !named.LooksInNamespace("shop", "db") || named.LooksInNamespace("shop", "shop") {
		t.Error("matchNames replaces the monitor's own namespace: it must be named too to be looked in")
	}
	if !any.LooksInNamespace("shop", "db") {
		t.Error("any: true looks everywhere")
	}
}

func TestScrapeEndpointReadsWhereItsCredentialsAre(t *testing.T) {
	var m ServiceMonitor
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"web","namespace":"shop"},"spec":{"selector":{"matchLabels":{"app":"web"}},
		"endpoints":[{"port":"metrics","basicAuth":{"username":{"name":"scrape","key":"user"},"password":{"name":"scrape","key":"pass"}},
		"tlsConfig":{"ca":{"configMap":{"name":"ca","key":"ca.crt"}}}},{"targetPort":9100}]},
		"status":{"bindings":[{"resource":"prometheuses","namespace":"monitoring","name":"k8s","conditions":[{"type":"Accepted","status":"False","reason":"InvalidConfiguration","message":"x"}]}]}}`), &m); err != nil {
		t.Fatal(err)
	}
	e := m.Spec.Endpoints
	if len(e) != 2 || e[0].BasicAuth.Password.Name != "scrape" || e[0].TLSConfig.CA.ConfigMap.Key != "ca.crt" || e[1].TargetPort.Int != 9100 {
		t.Errorf("endpoints: %+v", e)
	}
	if b := m.Status.Bindings; len(b) != 1 || b[0].Conditions[0].Reason != "InvalidConfiguration" {
		t.Errorf("bindings: %+v", b)
	}
}
