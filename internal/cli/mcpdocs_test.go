package cli

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/mcp"
)

// mcpFlags returns the flags `kube-diagnose mcp -h` prints.
func mcpFlags(t *testing.T) []string {
	env, _, errb, _ := testEnv(nil)
	env.Stdin = strings.NewReader("")
	Run([]string{"mcp", "-h"}, env)
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^  -([a-z-]+|[A-Za-z])`).FindAllStringSubmatch(errb.String(), -1) {
		names = append(names, m[1])
	}
	if len(names) < 5 {
		t.Fatalf("no flags in the help:\n%s", errb)
	}
	return names
}

func TestMCPDocsFlagTableIsTheFlags(t *testing.T) {
	doc, err := os.ReadFile("../../docs/mcp.md")
	if err != nil {
		t.Fatal(err)
	}
	table := strings.Split(strings.Split(string(doc), "## Flags")[1], "\n## ")[0]
	var documented []string
	for _, m := range regexp.MustCompile("`--?([a-zA-Z-]+)`").FindAllStringSubmatch(table, -1) {
		documented = append(documented, m[1])
	}
	flags := mcpFlags(t)
	for _, f := range flags {
		if !slices.Contains(documented, f) {
			t.Errorf("flag -%s is not in docs/mcp.md", f)
		}
	}
	for _, f := range documented {
		if !slices.Contains(flags, f) {
			t.Errorf("docs/mcp.md documents -%s, which is no flag", f)
		}
	}
	for _, v := range mcp.Versions {
		if !strings.Contains(string(doc), v) {
			t.Errorf("docs/mcp.md does not name protocol revision %s", v)
		}
	}
}

// TestMCPDocsExamplesUseRealFlags checks every `kube-diagnose mcp` command line and the client configuration in
// the README and docs/mcp.md.
func TestMCPDocsExamplesUseRealFlags(t *testing.T) {
	flags := mcpFlags(t)
	for _, file := range []string{"../../README.md", "../../docs/mcp.md"} {
		b, _ := os.ReadFile(file)
		text, n := string(b), 0
		for _, m := range regexp.MustCompile(`kube-diagnose mcp((?: -[^ #\x60\n]+(?: [a-z0-9,/.-]+)?)*)`).FindAllStringSubmatch(text, -1) {
			n++
			for _, tok := range strings.Fields(m[1]) {
				if !strings.HasPrefix(tok, "-") {
					continue // a flag's value
				}
				if f := strings.TrimLeft(tok, "-"); !slices.Contains(flags, f) {
					t.Errorf("%s: %q uses -%s, which is no flag", file, m[0], f)
				}
			}
		}
		if n == 0 {
			t.Errorf("%s has no kube-diagnose mcp example", file)
		}
		if blocks := strings.Split(text, "```json\n"); len(blocks) > 1 {
			var cfg struct {
				MCPServers map[string]struct {
					Args []string `json:"args"`
				} `json:"mcpServers"`
			}
			if err := json.Unmarshal([]byte(strings.Split(blocks[1], "```")[0]), &cfg); err != nil {
				t.Fatalf("%s: client configuration: %v", file, err)
			}
			args := cfg.MCPServers["kube-diagnose"].Args
			if len(args) == 0 || args[0] != "mcp" {
				t.Errorf("%s: args %v", file, args)
			}
			for _, a := range args[1:] {
				if strings.HasPrefix(a, "-") && !slices.Contains(flags, strings.TrimLeft(a, "-")) {
					t.Errorf("%s: configuration uses %s, which is no flag", file, a)
				}
			}
		}
	}
}

func TestMCPToolsAreAllReadOnlyAndIdempotent(t *testing.T) {
	for _, tool := range newMCPServer(&source{}).Tools {
		if a := tool.Annotations; a == nil || !a.ReadOnly || !a.Idempotent || a.Destructive {
			t.Errorf("%s: %+v", tool.Name, tool.Annotations)
		}
	}
}

func TestMCPDocsNameThePrompts(t *testing.T) {
	doc, _ := os.ReadFile("../../docs/mcp.md")
	for _, p := range newMCPServer(&source{}).Prompts {
		if !strings.Contains(string(doc), "`"+p.Name+"`") || !strings.Contains(string(doc), "/mcp__kube-diagnose__"+p.Name) {
			t.Errorf("docs/mcp.md does not describe prompt %s", p.Name)
		}
	}
}

func TestMCPDocsNameTheResources(t *testing.T) {
	doc, _ := os.ReadFile("../../docs/mcp.md")
	r := newMCPServer(&source{}).Resources
	for _, res := range r.List {
		if !strings.Contains(string(doc), "`"+res.URI+"`") {
			t.Errorf("docs/mcp.md does not name resource %s", res.URI)
		}
	}
	if _, ok := r.Read("kube-diagnose://rules/KD101"); !ok || !strings.Contains(string(doc), "`kube-diagnose://rules/KD101`") {
		t.Error("the documented one-rule resource does not read")
	}
}

// TestSecurityPolicyCoversMCP holds SECURITY.md to what the server does: the flags it names exist, and no tool takes
// a file path.
func TestSecurityPolicyCoversMCP(t *testing.T) {
	doc, _ := os.ReadFile("../../SECURITY.md")
	section := strings.Split(string(doc), "## kube-diagnose mcp")
	if len(section) < 2 {
		t.Fatal("SECURITY.md has no kube-diagnose mcp section")
	}
	flags := mcpFlags(t)
	for _, m := range regexp.MustCompile("`--([a-z-]+)`").FindAllStringSubmatch(strings.Split(section[1], "\n## ")[0], -1) {
		if !slices.Contains(flags, m[1]) {
			t.Errorf("SECURITY.md names --%s, which is no flag", m[1])
		}
	}
	for _, tool := range newMCPServer(&source{}).Tools {
		schema := strings.ToLower(string(tool.InputSchema))
		for _, word := range []string{"path", "file", "kubeconfig", "context", "flag"} {
			if strings.Contains(schema, `"`+word) {
				t.Errorf("tool %s takes %q from the model", tool.Name, word)
			}
		}
	}
}
