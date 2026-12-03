package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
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
		answers[m["id"].(float64)] = m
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
