package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/diagnose"
	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// mcpSession runs `kube-diagnose mcp` with the lines on stdin and returns its answers by id.
func mcpSession(t *testing.T, env Env, args []string, lines ...string) map[float64]map[string]any {
	t.Helper()
	env.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	out := env.Stdout.(interface{ String() string })
	if code := Run(append([]string{"mcp"}, args...), env); code != 0 {
		t.Fatalf("exit %d", code)
	}
	answers := map[float64]map[string]any{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("stdout carries something other than protocol messages: %q", l)
		}
		id, ok := m["id"].(float64)
		if !ok {
			id = -float64(len(answers) + 1) // a notification: kept under a negative key, in order
		}
		answers[id] = m
	}
	return answers
}

func call(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

// toolText returns a tool result's text and whether it is an error.
func toolText(t *testing.T, m map[string]any) (string, bool) {
	t.Helper()
	r, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("not a result: %v", m)
	}
	isErr, _ := r["isError"].(bool)
	return r["content"].([]any)[0].(map[string]any)["text"].(string), isErr
}

func TestMCPRuleTools(t *testing.T) {
	env, _, _, _ := testEnv(broken())
	a := mcpSession(t, env, nil,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		call(3, "list_rules", `{"query":"KD10"}`),
		call(4, "list_rules", `{"query":"liveness port"}`),
		call(5, "explain_rule", `{"id":"kd101"}`),
		call(6, "explain_rule", `{"id":"KD999"}`),
		call(7, "list_rules", `{"query":"no such words anywhere"}`))
	info := a[1]["result"].(map[string]any)["serverInfo"].(map[string]any)
	if info["name"] != "kube-diagnose" || info["version"] != version {
		t.Errorf("serverInfo %v", info)
	}
	for _, tool := range a[2]["result"].(map[string]any)["tools"].([]any) {
		ann := tool.(map[string]any)["annotations"].(map[string]any)
		if ann["readOnlyHint"] != true || ann["destructiveHint"] != false {
			t.Errorf("%v is not marked read-only", tool.(map[string]any)["name"])
		}
	}
	if got, _ := toolText(t, a[3]); !strings.HasPrefix(got, "KD100  critical  Image cannot be pulled\nKD101") {
		t.Errorf("range:\n%s", got)
	}
	if got, _ := toolText(t, a[4]); !strings.HasPrefix(got, "KD112  critical  Liveness probe kills the container") {
		t.Errorf("words:\n%s", got)
	}
	if got, isErr := toolText(t, a[5]); isErr || !strings.HasPrefix(got, "KD101 Image does not exist (critical)\n\nDetects: ") {
		t.Errorf("explain:\n%s", got)
	}
	if got, isErr := toolText(t, a[6]); !isErr || !strings.Contains(got, "list_rules") {
		t.Errorf("unknown rule: %q", got)
	}
	if got, isErr := toolText(t, a[7]); !isErr || !strings.Contains(got, "empty query lists all") {
		t.Errorf("no match: %q", got)
	}
}

func TestMCPDiagnoseReadsTheClusterReadOnly(t *testing.T) {
	env, _, _, calls := testEnv(broken())
	a := mcpSession(t, env, []string{"--context", "staging"},
		call(1, "diagnose", `{}`),
		call(2, "diagnose", `{"namespace":"Shop!"}`),
		call(3, "diagnose", `{"namespace":"shop","all_namespaces":true}`),
		call(4, "diagnose", `{"ignore":["KD101"]}`),
		call(5, "diagnose", `{"ignore":["KD9999"]}`))
	got, isErr := toolText(t, a[1])
	for _, want := range []string{"namespace shop", "Image does not exist", "KD101", "Pod shop/web-1", "$ kubectl get events -n shop"} {
		if isErr || !strings.Contains(got, want) {
			t.Errorf("report lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[") {
		t.Error("colour codes in a report for a model")
	}
	if got, isErr := toolText(t, a[2]); !isErr || !strings.Contains(got, "not a namespace name") {
		t.Errorf("bad namespace: %q", got)
	}
	if _, isErr := toolText(t, a[3]); !isErr {
		t.Error("namespace with all_namespaces accepted")
	}
	if got, _ := toolText(t, a[4]); strings.Contains(got, "KD101") {
		t.Errorf("ignored rule reported:\n%s", got)
	}
	if got, isErr := toolText(t, a[5]); !isErr || !strings.Contains(got, "no rule KD9999") {
		t.Errorf("unknown ignored rule: %q", got)
	}
	// Every call went through the fake, which refuses anything outside the read-only allowlist; the server flag
	// --context reached each one.
	if len(*calls) == 0 {
		t.Fatal("the cluster was not read")
	}
	for _, c := range *calls {
		if c[0] != "@staging" {
			t.Errorf("--context not passed through: %v", c)
		}
	}
}

func TestMCPDiagnoseNamesTheNamespaceAsked(t *testing.T) {
	env, _, _, calls := testEnv(broken())
	mcpSession(t, env, []string{"-n", "shop"}, call(1, "diagnose", `{"namespace":"payments"}`))
	for _, c := range *calls {
		if c[1] == "get" && c[2] == "pods" && strings.Join(c[len(c)-2:], " ") != "-n payments" {
			t.Errorf("the call's namespace did not win over -n: %v", c)
		}
	}
}

func TestMCPServesASnapshot(t *testing.T) {
	env, _, _, calls := testEnv(nil)
	snap := "../../testdata/faults/kd-liveness-wrong-port.snapshot.json.gz"
	a := mcpSession(t, env, []string{"--snapshot", snap},
		call(1, "diagnose", `{}`),
		call(2, "diagnose", `{"namespace":"kd-liveness-wrong-port"}`),
		call(3, "diagnose", `{"namespace":"shop"}`))
	if len(*calls) != 0 {
		t.Errorf("a snapshot server ran kubectl: %v", *calls)
	}
	for _, id := range []float64{1, 2} {
		if got, isErr := toolText(t, a[id]); isErr || !strings.Contains(got, "KD112") {
			t.Errorf("call %v:\n%s", id, got)
		}
	}
	if got, isErr := toolText(t, a[3]); !isErr || got != "the snapshot holds namespaces kd-liveness-wrong-port, not shop" {
		t.Errorf("other namespace: %q", got)
	}
}

func TestMCPSnapshotFlags(t *testing.T) {
	env, _, errb, _ := testEnv(nil)
	env.Stdin = strings.NewReader("")
	if code := Run([]string{"mcp", "--snapshot", "x.json", "-n", "shop"}, env); code != 2 || !strings.Contains(errb.String(), "do not apply") {
		t.Errorf("exit %d: %s", code, errb)
	}
	if code := Run([]string{"mcp", "--snapshot", "/nonexistent.json"}, env); code != 2 {
		t.Errorf("unreadable snapshot: exit %d", code)
	}
}

func TestKeepNamespace(t *testing.T) {
	r := diagnose.Report{Findings: []diagnose.Finding{
		{Rule: "KD101", Object: kube.Ref{Kind: "Deployment", Namespace: "shop", Name: "web"}},
		{Rule: "KD101", Object: kube.Ref{Kind: "Deployment", Namespace: "db", Name: "pg"}},
		{Rule: "KD142", Object: kube.Ref{Kind: "Node", Name: "n1"}, Affects: []kube.Ref{{Kind: "Pod", Namespace: "shop", Name: "web-1"}}},
		{Rule: "KD142", Object: kube.Ref{Kind: "Node", Name: "n2"}, Affects: []kube.Ref{{Kind: "Pod", Namespace: "db", Name: "pg-0"}}},
	}}
	keepNamespace(&r, "shop")
	if len(r.Findings) != 2 || r.Findings[0].Object.Name != "web" || r.Findings[1].Object.Name != "n1" {
		t.Errorf("kept %v", r.Findings)
	}
}

func TestMCPAllowNamespaces(t *testing.T) {
	env, _, _, calls := testEnv(broken())
	a := mcpSession(t, env, []string{"--allow-namespaces", "payments, shop"},
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "diagnose", `{}`),
		call(3, "diagnose", `{"namespace":"kube-system"}`),
		call(4, "diagnose", `{"all_namespaces":true}`),
		call(5, "diagnose", `{"namespace":"shop"}`))
	desc := a[1]["result"].(map[string]any)["tools"].([]any)[0].(map[string]any)["description"].(string)
	if !strings.HasPrefix(desc, "Only these namespaces may be read: payments, shop. ") {
		t.Errorf("the model is not told the list: %q", desc)
	}
	for _, id := range []float64{3, 4} {
		if got, isErr := toolText(t, a[id]); !isErr || !strings.HasPrefix(got, "this server may read only payments, shop, not ") {
			t.Errorf("call %v: %q", id, got)
		}
	}
	read := map[string]bool{}
	for _, c := range *calls {
		if c[1] == "config" && c[2] == "view" {
			t.Errorf("with a list, the kubectl context's namespace is not used: %v", c)
		}
		if c[1] == "get" && c[2] == "pods" {
			read[strings.Join(c[len(c)-2:], " ")] = true
		}
	}
	if len(read) != 2 || !read["-n payments"] || !read["-n shop"] {
		t.Errorf("read %v; want the first listed by default and shop when asked", read)
	}
}

func TestMCPAllowNamespacesFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--allow-namespaces", "shop", "-A"},
		{"--allow-namespaces", "shop", "-n", "db"},
		{"--allow-namespaces", "Shop"},
	} {
		env, _, errb, _ := testEnv(nil)
		env.Stdin = strings.NewReader("")
		if code := Run(append([]string{"mcp"}, args...), env); code != 2 {
			t.Errorf("%v: exit %d (%s)", args, code, errb)
		}
	}
}

func TestMCPRedact(t *testing.T) {
	snap := "../../testdata/faults/kd-liveness-wrong-port.snapshot.json.gz"
	env, _, _, _ := testEnv(broken())
	a := mcpSession(t, env, []string{"--redact"},
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		call(2, "diagnose", `{"namespace":"shop"}`))
	desc := a[1]["result"].(map[string]any)["tools"].([]any)[0].(map[string]any)["description"].(string)
	if !strings.Contains(desc, "pseudonyms") {
		t.Errorf("the model is not told: %q", desc)
	}
	got, isErr := toolText(t, a[2])
	if isErr || !strings.Contains(got, "KD101") {
		t.Fatalf("redacted cluster report:\n%s", got)
	}
	for _, name := range []string{"shop", "web-1", "registry.example.com"} {
		if strings.Contains(got, name) {
			t.Errorf("%q left in the redacted report:\n%s", name, got)
		}
	}

	env, _, _, _ = testEnv(nil)
	a = mcpSession(t, env, []string{"--redact", "--snapshot", snap},
		call(1, "diagnose", `{}`), call(2, "diagnose", `{"namespace":"kd-liveness-wrong-port"}`))
	for _, id := range []float64{1, 2} {
		got, isErr := toolText(t, a[id])
		if isErr || !strings.Contains(got, "KD112") || strings.Contains(got, "liveness-wrong-port") {
			t.Errorf("redacted snapshot, call %v:\n%s", id, got)
		}
	}
}

func TestMCPDiagnoseReturnsTheReportAsData(t *testing.T) {
	env, _, _, _ := testEnv(broken())
	a := mcpSession(t, env, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, call(2, "diagnose", `{}`),
		call(3, "diagnose", `{"ignore":["KD101"]}`))
	tool := a[1]["result"].(map[string]any)["tools"].([]any)[0].(map[string]any)
	if tool["outputSchema"].(map[string]any)["type"] != "object" {
		t.Errorf("no output schema: %v", tool)
	}
	var r struct {
		Findings []diagnose.Finding `json:"findings"`
	}
	b, _ := json.Marshal(a[2]["result"].(map[string]any)["structuredContent"])
	if err := json.Unmarshal(b, &r); err != nil || len(r.Findings) != 1 || r.Findings[0].Rule != "KD101" || r.Findings[0].Severity != diagnose.Critical {
		t.Errorf("structuredContent %s (%v)", b, err)
	}
	if f := a[3]["result"].(map[string]any)["structuredContent"].(map[string]any)["findings"]; f == nil {
		t.Error("no findings is an empty array, not null")
	}
}

func TestTrimFindings(t *testing.T) {
	r := diagnose.Report{Findings: []diagnose.Finding{
		{Rule: "KD101", Severity: diagnose.Critical}, {Rule: "KD102", Severity: diagnose.Critical},
		{Rule: "KD160", Severity: diagnose.Warning}, {Rule: "KD187", Severity: diagnose.Info}}}
	if more := trimFindings(&r, diagnose.Warning, 25); more != 0 || len(r.Findings) != 3 {
		t.Errorf("min warning: %v, %d more", r.Findings, more)
	}
	if more := trimFindings(&r, diagnose.Info, 1); more != 2 || len(r.Findings) != 1 || r.Findings[0].Rule != "KD101" {
		t.Errorf("max 1: %v, %d more", r.Findings, more)
	}
}

func TestMCPDiagnoseCapsTheReport(t *testing.T) {
	var pods []string
	for i := range 30 {
		pods = append(pods, fmt.Sprintf(`{"metadata":{"name":"web-%d","namespace":"shop"},
		 "spec":{"containers":[{"name":"web","image":"web:%d"}]},
		 "status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"True"}],
		  "containerStatuses":[{"name":"web","ready":false,"state":{"waiting":{"reason":"ImagePullBackOff"}}}]}}`, i, i))
	}
	answers := broken()
	answers["get pods"] = `{"items":[` + strings.Join(pods, ",") + `]}`
	answers["get events"] = `{"items":[]}`
	env, _, _, _ := testEnv(answers)
	a := mcpSession(t, env, nil, call(1, "diagnose", `{}`), call(2, "diagnose", `{"max_findings":40}`),
		call(3, "diagnose", `{"min_severity":"severe"}`), call(4, "diagnose", `{"max_findings":-1}`))
	count := func(id float64) int {
		return len(a[id]["result"].(map[string]any)["structuredContent"].(map[string]any)["findings"].([]any))
	}
	if got, _ := toolText(t, a[1]); count(1) != 25 || !strings.Contains(got, "5 less severe findings were left out") {
		t.Errorf("default cap: %d findings\n%s", count(1), got)
	}
	if got, _ := toolText(t, a[2]); count(2) != 30 || strings.Contains(got, "left out") {
		t.Errorf("max 40: %d findings", count(2))
	}
	for _, id := range []float64{3, 4} {
		if _, isErr := toolText(t, a[id]); !isErr {
			t.Errorf("call %v accepted", id)
		}
	}
}

func TestMCPDiagnoseReportsProgress(t *testing.T) {
	env, _, _, _ := testEnv(broken())
	a := mcpSession(t, env, nil,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"diagnose","arguments":{},"_meta":{"progressToken":7}}}`)
	var got []string
	for id, m := range a {
		if id < 0 && m["method"] == "notifications/progress" {
			got = append(got, m["params"].(map[string]any)["message"].(string))
		}
	}
	slices.Sort(got)
	if strings.Join(got, "|") != "diagnosing 1 pod and 1 event|reading the cluster" {
		t.Errorf("progress %q", got)
	}
}

func TestMCPKubectlPath(t *testing.T) {
	for _, path := range []string{"kubectl", "/nonexistent/kubectl", t.TempDir()} {
		env, _, errb, _ := testEnv(nil)
		env.Stdin = strings.NewReader("")
		if code := Run([]string{"mcp", "--kubectl", path}, env); code != 2 || !strings.Contains(errb.String(), "not the absolute path of a file") {
			t.Errorf("--kubectl %s: exit %d %s", path, code, errb)
		}
	}
	// A real file: the server starts, and its diagnose runs that file (here a script that fails like a missing
	// cluster), not the fake.
	kubectl := filepath.Join(t.TempDir(), "kubectl")
	os.WriteFile(kubectl, []byte("#!/bin/sh\necho 'no cluster here' >&2\nexit 1\n"), 0o755)
	env, _, _, calls := testEnv(broken())
	a := mcpSession(t, env, []string{"--kubectl", kubectl, "-n", "shop"}, call(1, "diagnose", `{}`))
	if len(*calls) != 0 {
		t.Errorf("the fake ran instead of --kubectl: %v", *calls)
	}
	if got, isErr := toolText(t, a[1]); !isErr || !strings.Contains(got, "no cluster here") {
		t.Errorf("diagnose with --kubectl: %q", got)
	}
}

func TestMCPTriagePrompt(t *testing.T) {
	env, _, _, calls := testEnv(broken())
	a := mcpSession(t, env, []string{"--allow-namespaces", "shop"},
		`{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"triage","arguments":{"namespace":"shop"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"triage"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"triage","arguments":{"namespace":"payments"}}}`)
	if p := a[1]["result"].(map[string]any)["prompts"].([]any)[0].(map[string]any); p["name"] != "triage" {
		t.Errorf("prompts %v", p)
	}
	text := func(id float64) string {
		return a[id]["result"].(map[string]any)["messages"].([]any)[0].(map[string]any)["content"].(map[string]any)["text"].(string)
	}
	if got := text(2); !strings.HasPrefix(got, `Call the kube-diagnose diagnose tool with namespace "shop".`) || !strings.Contains(got, "Do not change the cluster") {
		t.Errorf("triage shop:\n%s", got)
	}
	if got := text(3); !strings.HasPrefix(got, "Call the kube-diagnose diagnose tool with no arguments.") {
		t.Errorf("triage:\n%s", got)
	}
	if e, ok := a[4]["error"].(map[string]any); !ok || !strings.Contains(e["message"].(string), "may read only shop") {
		t.Errorf("namespace outside the list: %v", a[4])
	}
	if len(*calls) != 0 {
		t.Errorf("a prompt read the cluster: %v", *calls)
	}
}

func TestMCPRuleResources(t *testing.T) {
	env, _, _, _ := testEnv(nil)
	a := mcpSession(t, env, nil,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"kube-diagnose://rules"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"kube-diagnose://rules/kd112"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"kube-diagnose://rules/KD999"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/templates/list"}`)
	content := func(id float64) string {
		return a[id]["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)["text"].(string)
	}
	table := content(1)
	if rows := strings.Count(table, "\n| KD"); rows != len(diagnose.Rules) {
		t.Errorf("%d rows for %d rules", rows, len(diagnose.Rules))
	}
	if !strings.Contains(table, "| KD112 | critical | Liveness probe kills the container |") {
		t.Errorf("table lacks KD112")
	}
	if got := content(2); !strings.HasPrefix(got, "KD112 Liveness probe kills the container (critical)") {
		t.Errorf("one rule: %q", got)
	}
	if e, ok := a[3]["error"].(map[string]any); !ok || e["code"] != float64(-32002) {
		t.Errorf("unknown rule: %v", a[3])
	}
	tpl := a[4]["result"].(map[string]any)["resourceTemplates"].([]any)[0].(map[string]any)
	if tpl["uriTemplate"] != "kube-diagnose://rules/{id}" {
		t.Errorf("template %v", tpl)
	}
}
