package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/collect"
	"github.com/sunilmehta-si/kube-diagnose/internal/diagnose"
	"github.com/sunilmehta-si/kube-diagnose/internal/mcp"
	"github.com/sunilmehta-si/kube-diagnose/internal/report"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

const mcpUsage = `Usage: kube-diagnose mcp [flags]

Serves kube-diagnose to an AI client (Claude Code, Claude Desktop, any MCP client) over stdio, as Model Context
Protocol tools. The tools only read: the cluster through the same read-only kubectl allowlist as the command line.

Flags:
`

const mcpInstructions = `kube-diagnose finds why Kubernetes workloads are broken and shows the evidence for each cause. It only reads
the cluster (or, when the server was started with --snapshot, a recording of it). Rules have IDs like KD101; list_rules finds them and explain_rule says what one detects.`

// defaultMaxFindings keeps a report for a whole cluster from filling the model's context. Findings come most severe
// first, so the ones left out are the least severe.
const defaultMaxFindings = 25

// readOnly describes every kube-diagnose tool: nothing is changed, and the same call gives the same answer while
// the cluster stays as it is.
var readOnly = &mcp.Annotations{ReadOnly: true, Idempotent: true}

func serveMCP(args []string, env Env) int {
	var sf scopeFlags
	fs := newFlagSet("kube-diagnose mcp", env, mcpUsage)
	sf.register(fs)
	snap := fs.String("snapshot", "", "serve this snapshot file (from kube-diagnose record) instead of a cluster")
	redact := fs.Bool("redact", false, "replace names, images and IP addresses with pseudonyms and drop logs before the client sees them")
	kubectl := fs.String("kubectl", "", "absolute path of kubectl, for a client that starts servers without your shell's PATH")
	allow := fs.String("allow-namespaces", "", "comma-separated namespaces the client may read; no others, and not -A")
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "kube-diagnose mcp: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if err := sf.check(); err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose mcp: %v\n", err)
		return 2
	}
	if *kubectl != "" {
		if fi, err := os.Stat(*kubectl); err != nil || !filepath.IsAbs(*kubectl) || fi.IsDir() {
			fmt.Fprintf(env.Stderr, "kube-diagnose mcp: --kubectl %s is not the absolute path of a file\n", *kubectl)
			return 2
		}
		path := *kubectl
		env.Kubectl = func(c string) collect.Runner { return collect.Kubectl{Path: path, Context: c} }
	}
	src := source{scope: sf, env: env, redact: *redact}
	for _, ns := range strings.Split(*allow, ",") {
		if ns = strings.TrimSpace(ns); ns == "" {
			continue
		}
		if !validNamespace.MatchString(ns) {
			fmt.Fprintf(env.Stderr, "kube-diagnose mcp: --allow-namespaces: %q is not a namespace name\n", ns)
			return 2
		}
		src.allowed = append(src.allowed, ns)
	}
	if len(src.allowed) > 0 {
		switch {
		case sf.allNamespaces:
			fmt.Fprintln(env.Stderr, "kube-diagnose mcp: -A reads every namespace; --allow-namespaces limits them")
			return 2
		case sf.namespace == "":
			src.scope.namespace = src.allowed[0] // not the kubectl context's, which may be outside the list
		case !slices.Contains(src.allowed, sf.namespace):
			fmt.Fprintf(env.Stderr, "kube-diagnose mcp: -n %s is not in --allow-namespaces\n", sf.namespace)
			return 2
		}
	}
	if *snap != "" {
		if sf.namespace != "" || sf.allNamespaces || sf.context != "" {
			fmt.Fprintln(env.Stderr, "kube-diagnose mcp: --snapshot reads a file; -n, -A and --context do not apply")
			return 2
		}
		var err error
		if src.orig, err = snapshot.Read(*snap); err == nil {
			src.snap = src.orig
			if *redact {
				src.snap, err = snapshot.Redact(src.orig)
			}
		}
		if err != nil {
			fmt.Fprintf(env.Stderr, "kube-diagnose mcp: %v\n", err)
			return 2
		}
	}
	s := newMCPServer(&src)
	s.Log = env.Stderr
	ctx, stop := interruptible()
	defer stop()
	if err := s.Serve(ctx, env.Stdin, env.Stdout); err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose mcp: %v\n", err)
		return 2
	}
	return 0
}

// source is where the diagnose tool reads from: the cluster, or a snapshot read once at start.
type source struct {
	scope scopeFlags
	env   Env
	snap  *snapshot.Snapshot
	orig  *snapshot.Snapshot // the snapshot as read, when snap is its redacted copy
	// redact replaces names before a report leaves the server.
	redact bool
	// allowed, when set, are the only namespaces a call may read.
	allowed []string
}

// read returns the snapshot to diagnose for a call, and the namespace whose findings to keep ("" for all).
func (src *source) read(ctx context.Context, namespace string, all bool) (*snapshot.Snapshot, string, error) {
	if len(src.allowed) > 0 {
		if all {
			return nil, "", fmt.Errorf("this server may read only %s, not every namespace", strings.Join(src.allowed, ", "))
		}
		if namespace != "" && !slices.Contains(src.allowed, namespace) {
			return nil, "", fmt.Errorf("this server may read only %s, not %s", strings.Join(src.allowed, ", "), namespace)
		}
		if namespace == "" && src.snap != nil {
			namespace = src.scope.namespace
		}
	}
	if src.snap != nil {
		held := src.orig.Namespaces
		if namespace == "" || len(held) == 0 {
			if namespace != "" && src.redact {
				return nil, "", fmt.Errorf("the snapshot was read from every namespace and is redacted: name no namespace")
			}
			return src.snap, namespace, nil
		}
		i := slices.Index(held, namespace)
		if i < 0 {
			return nil, "", fmt.Errorf("the snapshot holds namespaces %s, not %s", strings.Join(held, ", "), namespace)
		}
		// Redaction replaces the list in place, so the redacted copy's i-th namespace is this one's pseudonym.
		return src.snap, src.snap.Namespaces[i], nil
	}
	scope := src.scope
	if namespace != "" || all {
		scope.namespace, scope.allNamespaces = namespace, all
	}
	s, err := scope.collect(ctx, src.env)
	if err == nil && src.redact {
		s, err = snapshot.Redact(s)
	}
	return s, "", err
}

// keepNamespace leaves the findings about one namespace: those on its objects, and cluster-wide ones (a node, a
// storage class) that break something in it.
func keepNamespace(r *diagnose.Report, ns string) {
	if ns == "" {
		return
	}
	kept := r.Findings[:0]
	for _, f := range r.Findings {
		in := f.Object.Namespace == ns
		for _, a := range f.Affects {
			in = in || a.Namespace == ns
		}
		if in {
			kept = append(kept, f)
		}
	}
	r.Findings = kept
	r.Namespaces = []string{ns}
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// trimFindings leaves out findings less severe than least, then all but the first max (the most severe), and
// returns how many of the second kind it left out.
func trimFindings(r *diagnose.Report, least diagnose.Severity, max int) int {
	kept := r.Findings[:0]
	for _, f := range r.Findings {
		if f.Severity <= least {
			kept = append(kept, f)
		}
	}
	r.Findings = kept
	if len(kept) <= max {
		return 0
	}
	r.Findings = kept[:max]
	return len(kept) - max
}

func newMCPServer(src *source) *mcp.Server {
	return &mcp.Server{
		Info:         mcp.Info{Name: "kube-diagnose", Title: "kube-diagnose", Version: version},
		Instructions: mcpInstructions,
		Tools:        []mcp.Tool{diagnoseTool(src), listRulesTool(), explainRuleTool()},
		Prompts:      []mcp.Prompt{triagePrompt(src)},
		Resources:    ruleResources(),
	}
}

const rulesURI = "kube-diagnose://rules"

// ruleResources offers the rule catalogue to attach to a conversation: all of it as one table, or one rule by ID.
func ruleResources() *mcp.Resources {
	return &mcp.Resources{
		List: []mcp.Resource{{URI: rulesURI, Name: "rules", Title: "kube-diagnose rules", MIMEType: "text/markdown",
			Description: fmt.Sprintf("All %d rules: ID, severity, title and what each detects.", len(diagnose.Rules))}},
		Templates: []mcp.ResourceTemplate{{URITemplate: rulesURI + "/{id}", Name: "rule", Title: "One kube-diagnose rule",
			MIMEType: "text/plain", Description: "What one rule (KD101) detects and the evidence it rests on."}},
		Read: func(uri string) (mcp.ResourceText, bool) {
			if uri == rulesURI {
				var b strings.Builder
				b.WriteString("| Rule | Severity | Title | Detects |\n|---|---|---|---|\n")
				for _, r := range diagnose.Rules {
					fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", r.ID, r.Severity, r.Title, strings.ReplaceAll(r.Detects, "|", "\\|"))
				}
				return mcp.ResourceText{URI: uri, MIMEType: "text/markdown", Text: b.String()}, true
			}
			id, ok := strings.CutPrefix(uri, rulesURI+"/")
			if !ok {
				return mcp.ResourceText{}, false
			}
			r, ok := diagnose.RuleByID(strings.ToUpper(id))
			if !ok {
				return mcp.ResourceText{}, false
			}
			return mcp.ResourceText{URI: uri, MIMEType: "text/plain", Text: explainRule(r)}, true
		},
	}
}

// triagePrompt is the request a user would otherwise type each time: diagnose, explain, propose, and change nothing.
func triagePrompt(src *source) mcp.Prompt {
	return mcp.Prompt{
		Name:  "triage",
		Title: "Triage a namespace",
		Description: "Diagnose a namespace with kube-diagnose and explain each root cause, its evidence and the fix, " +
			"without changing anything.",
		Arguments: []mcp.Argument{{Name: "namespace", Description: "namespace to triage (default: the server's)"}},
		Get: func(a map[string]string) ([]mcp.Message, error) {
			ns := strings.TrimSpace(a["namespace"])
			if ns != "" && !validNamespace.MatchString(ns) {
				return nil, fmt.Errorf("%q is not a namespace name", ns)
			}
			if ns != "" && len(src.allowed) > 0 && !slices.Contains(src.allowed, ns) {
				return nil, fmt.Errorf("this server may read only %s", strings.Join(src.allowed, ", "))
			}
			call := "Call the kube-diagnose diagnose tool with no arguments."
			if ns != "" {
				call = fmt.Sprintf("Call the kube-diagnose diagnose tool with namespace %q.", ns)
			}
			text := call + ` Then, for each finding, most severe first:

1. Say in one or two plain sentences what is broken and why, naming the object to change.
2. Quote the evidence that shows it, with the read-only kubectl command for each piece.
3. Propose the fix as the exact change: the field and value, or the manifest lines, or the command.

Some findings are caused by another (pods failing because a Service has no ready pods): say which is the root.
If a rule is unclear, call explain_rule. If the report lists gaps (what could not be read), say what they may hide.
Do not change the cluster: kube-diagnose only reads, and every fix is the user's to apply. Ask before running any
command that is not read-only.`
			return []mcp.Message{{Role: "user", Content: mcp.Content{Type: "text", Text: text}}}, nil
		},
	}
}

// allowedNote tells the model up front which namespaces it may ask for, so it does not learn by failing.
func allowedNote(allowed []string) string {
	if len(allowed) == 0 {
		return ""
	}
	return "Only these namespaces may be read: " + strings.Join(allowed, ", ") + ". "
}

// redactedNote warns the model that the names it reads are not the cluster's, so it does not hand them to kubectl.
func redactedNote(redact bool) string {
	if !redact {
		return ""
	}
	return "Names, images and IP addresses in the report are pseudonyms (ns-1a2b3c4d), and logs are left out: " +
		"ask the user for the real name before suggesting a command. "
}

func diagnoseTool(src *source) mcp.Tool {
	return mcp.Tool{
		Name:  "diagnose",
		Title: "Diagnose Kubernetes workloads",
		Description: allowedNote(src.allowed) + redactedNote(src.redact) + "Reads a namespace (or every namespace) through kubectl, read-only, and reports each root cause " +
			"of a broken workload: the rule, the object to change, the evidence with the kubectl command that shows " +
			"it, and the fix. Without arguments it reads the namespace the server was started for, or the kubectl " +
			"context's.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"namespace":{"type":"string","description":"namespace to read"},` +
			`"all_namespaces":{"type":"boolean","description":"read every namespace"},` +
			`"ignore":{"type":"array","items":{"type":"string"},"description":"rule IDs whose findings to leave out"},` +
			`"min_severity":{"type":"string","enum":["critical","warning","info"],"description":"leave out less severe findings (default info: all)"},` +
			`"max_findings":{"type":"integer","minimum":1,"description":"most findings to return, most severe first (default 25)"}},` +
			`"additionalProperties":false}`),
		OutputSchema: reportSchema,
		Annotations:  &mcp.Annotations{ReadOnly: true, Idempotent: true, OpenWorld: true},
		Call: func(ctx context.Context, args json.RawMessage) (mcp.Result, error) {
			var a struct {
				Namespace     string   `json:"namespace"`
				AllNamespaces bool     `json:"all_namespaces"`
				Ignore        []string `json:"ignore"`
				MinSeverity   string   `json:"min_severity"`
				MaxFindings   int      `json:"max_findings"`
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
			least := diagnose.Info
			if a.MinSeverity != "" {
				if err := least.UnmarshalText([]byte(a.MinSeverity)); err != nil {
					return mcp.Result{}, fmt.Errorf("min_severity must be critical, warning or info, not %q", a.MinSeverity)
				}
			}
			if a.MaxFindings < 0 {
				return mcp.Result{}, fmt.Errorf("max_findings must be at least 1")
			}
			if a.MaxFindings == 0 {
				a.MaxFindings = defaultMaxFindings
			}
			ignored, err := ruleSet(a.Ignore)
			if err != nil {
				return mcp.Result{}, fmt.Errorf("ignore: %v; list_rules lists them", err)
			}
			mcp.Progress(ctx, 0, 2, "reading the cluster")
			s, only, err := src.read(ctx, a.Namespace, a.AllNamespaces)
			if err != nil {
				return mcp.Result{}, err
			}
			mcp.Progress(ctx, 1, 2, fmt.Sprintf("diagnosing %s and %s", plural(len(s.Pods), "pod"), plural(len(s.Events), "event")))
			r := diagnose.Diagnose(s)
			keepNamespace(&r, only)
			dropRules(&r, ignored)
			more := trimFindings(&r, least, a.MaxFindings)
			var b strings.Builder
			if err := report.Text(&b, r, report.Style{}); err != nil {
				return mcp.Result{}, err
			}
			if more > 0 {
				fmt.Fprintf(&b, "\n%d less severe findings were left out: call again with a larger max_findings, or "+
					"with namespace or min_severity to narrow it.\n", more)
			}
			// The text is for a model to read; the same report as data is for a client that acts on it.
			res := mcp.Text(b.String())
			res.StructuredContent = r
			return res, nil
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
