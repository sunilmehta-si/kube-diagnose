package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/diagnose"
	"github.com/sunilmehta-si/kube-diagnose/internal/mcp"
	"github.com/sunilmehta-si/kube-diagnose/internal/report"
)

const mcpUsage = `Usage: kube-diagnose mcp [flags]

Serves kube-diagnose to an AI client (Claude Code, Claude Desktop, any MCP client) over stdio, as Model Context
Protocol tools. The tools only read: the cluster through the same read-only kubectl allowlist as the command line.

Flags:
`

const mcpInstructions = `kube-diagnose finds why Kubernetes workloads are broken and shows the evidence for each cause. It only reads
the cluster. Rules have IDs like KD101; list_rules finds them and explain_rule says what one detects.`

// readOnly describes every kube-diagnose tool: nothing is changed, and the same call gives the same answer while
// the cluster stays as it is.
var readOnly = &mcp.Annotations{ReadOnly: true, Idempotent: true}

func serveMCP(args []string, env Env) int {
	var sf scopeFlags
	fs := newFlagSet("kube-diagnose mcp", env, mcpUsage)
	sf.register(fs)
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "kube-diagnose mcp: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	s := newMCPServer(&sf, env)
	ctx, stop := interruptible()
	defer stop()
	if err := s.Serve(ctx, env.Stdin, env.Stdout); err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose mcp: %v\n", err)
		return 2
	}
	return 0
}

func newMCPServer(sf *scopeFlags, env Env) *mcp.Server {
	return &mcp.Server{
		Info:         mcp.Info{Name: "kube-diagnose", Title: "kube-diagnose", Version: version},
		Instructions: mcpInstructions,
		Tools:        []mcp.Tool{diagnoseTool(sf, env), listRulesTool(), explainRuleTool()},
	}
}

func diagnoseTool(sf *scopeFlags, env Env) mcp.Tool {
	return mcp.Tool{
		Name:  "diagnose",
		Title: "Diagnose Kubernetes workloads",
		Description: "Reads a namespace (or every namespace) through kubectl, read-only, and reports each root cause " +
			"of a broken workload: the rule, the object to change, the evidence with the kubectl command that shows " +
			"it, and the fix. Without arguments it reads the namespace the server was started for, or the kubectl " +
			"context's.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"namespace":{"type":"string","description":"namespace to read"},` +
			`"all_namespaces":{"type":"boolean","description":"read every namespace"},` +
			`"ignore":{"type":"array","items":{"type":"string"},"description":"rule IDs whose findings to leave out"}},` +
			`"additionalProperties":false}`),
		Annotations: &mcp.Annotations{ReadOnly: true, Idempotent: true, OpenWorld: true},
		Call: func(ctx context.Context, args json.RawMessage) (mcp.Result, error) {
			var a struct {
				Namespace     string   `json:"namespace"`
				AllNamespaces bool     `json:"all_namespaces"`
				Ignore        []string `json:"ignore"`
			}
			if err := mcp.Decode(args, &a); err != nil {
				return mcp.Result{}, err
			}
			if a.Namespace != "" && a.AllNamespaces {
				return mcp.Result{}, fmt.Errorf("give namespace or all_namespaces, not both")
			}
			if a.Namespace != "" && !validNamespace.MatchString(a.Namespace) {
				return mcp.Result{}, fmt.Errorf("%q is not a namespace name", a.Namespace)
			}
			ignored, err := ruleSet(a.Ignore)
			if err != nil {
				return mcp.Result{}, fmt.Errorf("ignore: %v; list_rules lists them", err)
			}
			scope := *sf
			if a.Namespace != "" || a.AllNamespaces {
				scope.namespace, scope.allNamespaces = a.Namespace, a.AllNamespaces
			}
			s, err := scope.collect(ctx, env)
			if err != nil {
				return mcp.Result{}, err
			}
			r := diagnose.Diagnose(s)
			dropRules(&r, ignored)
			var b strings.Builder
			if err := report.Text(&b, r, report.Style{}); err != nil {
				return mcp.Result{}, err
			}
			return mcp.Text(b.String()), nil
		},
	}
}

func listRulesTool() mcp.Tool {
	return mcp.Tool{
		Name:  "list_rules",
		Title: "List kube-diagnose rules",
		Description: "Lists the rules kube-diagnose checks, one per line: ID, severity, title. With query, only the " +
			"rules whose title or description mention every word, or, for a query like KD14, the rules in that range.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string",` +
			`"description":"words such as \"probe port\", or an ID prefix such as KD14"}},"additionalProperties":false}`),
		Annotations: readOnly,
		Call: func(_ context.Context, args json.RawMessage) (mcp.Result, error) {
			var a struct {
				Query string `json:"query"`
			}
			if err := mcp.Decode(args, &a); err != nil {
				return mcp.Result{}, err
			}
			found := findRules(strings.Fields(a.Query))
			if len(found) == 0 {
				return mcp.Result{}, fmt.Errorf("no rule matches %q; an empty query lists all %d", a.Query, len(diagnose.Rules))
			}
			lines := make([]string, len(found))
			for i, r := range found {
				lines[i] = ruleLine(r)
			}
			return mcp.Text(strings.Join(lines, "\n")), nil
		},
	}
}

func explainRuleTool() mcp.Tool {
	return mcp.Tool{
		Name:        "explain_rule",
		Title:       "Explain a kube-diagnose rule",
		Description: "Says what one rule detects and the evidence it rests on, by ID (such as KD101).",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","pattern":"^[Kk][Dd][0-9]{3}$"}},` +
			`"required":["id"],"additionalProperties":false}`),
		Annotations: readOnly,
		Call: func(_ context.Context, args json.RawMessage) (mcp.Result, error) {
			var a struct {
				ID string `json:"id"`
			}
			if err := mcp.Decode(args, &a); err != nil {
				return mcp.Result{}, err
			}
			r, ok := diagnose.RuleByID(strings.ToUpper(strings.TrimSpace(a.ID)))
			if !ok {
				return mcp.Result{}, fmt.Errorf("no rule %q; list_rules lists them", a.ID)
			}
			return mcp.Text(explainRule(r)), nil
		},
	}
}
