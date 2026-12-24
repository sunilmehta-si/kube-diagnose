package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// TestEvidenceCommandsQuoteNamesForTheShell: the API server checks the name of a Role or RoleBinding as a path
// segment only, so it may hold spaces and anything a shell reads, and a snapshot file may hold any name at all. An
// evidence command is there to be pasted into a shell.
func TestEvidenceCommandsQuoteNamesForTheShell(t *testing.T) {
	const odd = "ci deploy; touch /tmp/owned"
	if got, want := cmdGet("rolebinding", "shop", odd, "{.roleRef.name}"), `kubectl get rolebinding 'ci deploy; touch /tmp/owned' -n shop -o jsonpath='{.roleRef.name}'`; got != want {
		t.Errorf("cmdGet\n got %s\nwant %s", got, want)
	}
	if got, want := cmdEvents(kube.Ref{Kind: "Role", Namespace: "shop", Name: "a$(id)"}), `kubectl get events -n shop --field-selector 'involvedObject.kind=Role,involvedObject.name=a$(id)'`; got != want {
		t.Errorf("cmdEvents\n got %s\nwant %s", got, want)
	}
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web`id`", Namespace: "shop|sh"}
	if got, want := cmdLogs(p, "app&", true), "kubectl logs 'web`id`' -n 'shop|sh' -c 'app&' --tail=20 --previous"; got != want {
		t.Errorf("cmdLogs\n got %s\nwant %s", got, want)
	}
	if got := cmdContainerState(p, "app", "state"); !strings.HasPrefix(got, "kubectl get pod 'web`id`' -n 'shop|sh' -o jsonpath='") {
		t.Errorf("cmdContainerState %s", got)
	}
	// The names the API server gives everything else need no quotes, and get none.
	p.Metadata = kube.ObjectMeta{Name: "web-7d9c-a", Namespace: "shop"}
	for got, want := range map[string]string{
		cmdGet("pod", "shop", "web-7d9c-a", ""):                                 "kubectl get pod web-7d9c-a -n shop",
		cmdGet("clusterrole", "", "system:controller:job-controller", ""):       "kubectl get clusterrole system:controller:job-controller",
		cmdEvents(kube.Ref{Kind: "Pod", Namespace: "shop", Name: "web-7d9c-a"}): "kubectl get events -n shop --field-selector involvedObject.kind=Pod,involvedObject.name=web-7d9c-a",
		cmdLogs(p, "web", false):                                                "kubectl logs web-7d9c-a -n shop -c web --tail=20",
	} {
		if got != want {
			t.Errorf("got %s\nwant %s", got, want)
		}
	}
	// As a finding shows it: a RoleBinding that grants a Role that does not exist.
	var b kube.RoleBinding
	b.Metadata = kube.ObjectMeta{Name: odd, Namespace: "shop"}
	b.RoleRef.Kind, b.RoleRef.Name = "Role", "reader"
	b.Subjects = []kube.Subject{{Kind: "ServiceAccount", Name: "default", Namespace: "shop"}}
	r := Diagnose(&snapshot.Snapshot{SchemaVersion: snapshot.SchemaVersion, Namespaces: []string{"shop"}, RoleBindings: []kube.RoleBinding{b}})
	found := false
	for _, f := range r.Findings {
		for _, e := range f.Evidence {
			if strings.Contains(e.Command, "touch") {
				found = true
				if !strings.Contains(e.Command, "'"+odd+"'") {
					t.Errorf("%s: the binding's name is not quoted: %s", f.Rule, e.Command)
				}
			}
		}
	}
	if !found {
		t.Errorf("no finding names the binding: %+v", r.Findings)
	}
}
