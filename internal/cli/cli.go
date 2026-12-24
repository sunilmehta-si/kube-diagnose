// Package cli is the kube-diagnose command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/collect"
	"github.com/sunilmehta-si/kube-diagnose/internal/diagnose"
	"github.com/sunilmehta-si/kube-diagnose/internal/report"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// validNamespace is the API's rule for namespace names (an RFC 1123 label).
var validNamespace = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// version is set at build time with -ldflags "-X ...cli.version=v1.2.3".
var version = "dev"

// Env is what the command line needs from the outside world, replaced in tests.
type Env struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// Kubectl returns the runner for a kubectl context ("" for the current one).
	Kubectl func(context string) collect.Runner
	IsTTY   bool
	Getenv  func(string) string
	Now     func() time.Time
}

// DefaultEnv talks to the real kubectl and the process's terminal.
func DefaultEnv() Env {
	tty := false
	if fi, err := os.Stdout.Stat(); err == nil {
		tty = fi.Mode()&os.ModeCharDevice != 0
	}
	return Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, IsTTY: tty, Getenv: os.Getenv, Now: time.Now,
		Kubectl: func(c string) collect.Runner { return collect.Kubectl{Context: c} }}
}

const usage = `kube-diagnose finds why Kubernetes workloads are broken, and shows the evidence for each cause.
It only reads: every kubectl command it runs is get, logs or version.

Usage:
  kube-diagnose [flags]                   diagnose the current namespace
  kube-diagnose -n shop                   diagnose one namespace
  kube-diagnose -A                        diagnose every namespace
  kube-diagnose --snapshot s.json.gz      diagnose a recorded snapshot instead of a cluster
  kube-diagnose record -n shop -o s.json.gz   save what it reads, to diagnose later or elsewhere
  kube-diagnose record -n shop --redact -o s.json.gz   the same with names replaced, to share in an issue
  kube-diagnose rules [KD101 | KD14 | words]   list the rules, explain one, list a range, or find those that mention words
  kube-diagnose mcp -n shop               serve kube-diagnose to an AI client as MCP tools (docs/mcp.md)
  kube-diagnose version

Flags:
`

// Run executes the command line and returns the exit code: 0 when it ran (and found nothing at or above
// --fail-on), 1 when --fail-on is met, 2 for usage errors or when the cluster cannot be read.
func Run(args []string, env Env) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version":
			fmt.Fprintf(env.Stdout, "kube-diagnose %s\n", version)
			return 0
		case "rules":
			return rules(args[1:], env)
		case "record":
			return record(args[1:], env)
		case "mcp":
			return serveMCP(args[1:], env)
		case "scan":
			args = args[1:]
		}
	}
	return scan(args, env)
}

type scopeFlags struct {
	namespace     string
	allNamespaces bool
	context       string
	logLines      int
	maxLogs       int
}

func (s *scopeFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&s.namespace, "namespace", "", "namespace to diagnose (default: the current context's namespace)")
	fs.StringVar(&s.namespace, "n", "", "shorthand for --namespace")
	fs.BoolVar(&s.allNamespaces, "all-namespaces", false, "diagnose every namespace")
	fs.BoolVar(&s.allNamespaces, "A", false, "shorthand for --all-namespaces")
	fs.StringVar(&s.context, "context", "", "kubectl context (default: the current context)")
	fs.IntVar(&s.logLines, "log-lines", 20, "lines of log to read from each crashed container")
	fs.IntVar(&s.maxLogs, "max-logs", 40, "most containers to read logs from (0 reads none)")
}

// check refuses scope flags that kubectl would read otherwise than meant: -n with -A, where -A wins and every
// namespace is read, a namespace the API cannot have, which kubectl would be asked for and fail on, and a count of
// log lines or logs below what it can mean (kubectl logs --tail=-1 reads the whole log).
func (s *scopeFlags) check() error {
	switch {
	case s.namespace != "" && s.allNamespaces:
		return fmt.Errorf("give -n or -A, not both")
	case s.namespace != "" && !validNamespace.MatchString(s.namespace):
		return fmt.Errorf("-n %q is not a namespace name", s.namespace)
	case s.logLines < 1:
		return fmt.Errorf("--log-lines must be at least 1, not %d", s.logLines)
	case s.maxLogs < 0:
		return fmt.Errorf("--max-logs must be 0 or more, not %d", s.maxLogs)
	}
	return nil
}

// interruptible is the context of one command line run: Ctrl-C stops the cluster read.
func interruptible() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

// collect reads the cluster, resolving the namespace from the kubectl context when none is given.
func (s *scopeFlags) collect(ctx context.Context, env Env) (*snapshot.Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	r := env.Kubectl(s.context)
	ns := s.namespace
	maxLogs := s.maxLogs
	if maxLogs == 0 {
		maxLogs = -1 // none; the collector reads its default for 0
	}
	if ns == "" && !s.allNamespaces {
		out, err := r.Run(ctx, strings.Fields(collect.CurrentNamespace)...)
		ns = strings.TrimSpace(string(out))
		if err != nil || !validNamespace.MatchString(ns) {
			ns = "default"
		}
	}
	return collect.Collect(ctx, r, collect.Options{Namespace: ns, AllNamespaces: s.allNamespaces, Context: s.context,
		LogLines: s.logLines, MaxLogs: maxLogs, Tool: "kube-diagnose " + version, Now: env.Now})
}

func newFlagSet(name string, env Env, extra string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() {
		fmt.Fprint(env.Stderr, extra)
		fs.PrintDefaults()
	}
	return fs
}

func scan(args []string, env Env) int {
	var sf scopeFlags
	fs := newFlagSet("kube-diagnose", env, usage)
	sf.register(fs)
	snap := fs.String("snapshot", "", "diagnose this snapshot file (from kube-diagnose record) instead of a cluster")
	output := fs.String("output", "text", "text, markdown or json")
	fs.StringVar(output, "o", "text", "shorthand for --output")
	failOn := fs.String("fail-on", "", "exit 1 when a finding is at least this severe: critical or warning")
	color := fs.String("color", "auto", "auto, always or never (NO_COLOR is honoured)")
	ignore := fs.String("ignore", "", "comma-separated rule IDs whose findings are left out, such as KD168 on a cluster without load balancers")
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "kube-diagnose: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if err := sf.check(); err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose: %v\n", err)
		return 2
	}
	if *color != "auto" && *color != "always" && *color != "never" {
		fmt.Fprintf(env.Stderr, "kube-diagnose: --color must be auto, always or never, not %q\n", *color)
		return 2
	}
	if !slices.Contains([]string{"text", "markdown", "md", "json"}, *output) {
		fmt.Fprintf(env.Stderr, "kube-diagnose: --output must be text, markdown or json, not %q\n", *output)
		return 2
	}
	ignored, err := ruleSet(strings.Split(*ignore, ","))
	if err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose: --ignore: %v (kube-diagnose rules lists them)\n", err)
		return 2
	}
	threshold, ok := map[string]int{"": -1, "critical": int(diagnose.Critical), "warning": int(diagnose.Warning)}[*failOn]
	if !ok {
		fmt.Fprintf(env.Stderr, "kube-diagnose: --fail-on must be critical or warning, not %q\n", *failOn)
		return 2
	}
	var s *snapshot.Snapshot
	if *snap != "" {
		if sf.namespace != "" || sf.allNamespaces || sf.context != "" {
			fmt.Fprintln(env.Stderr, "kube-diagnose: --snapshot reads a file; -n, -A and --context do not apply")
			return 2
		}
		s, err = snapshot.Read(*snap)
	} else {
		ctx, stop := interruptible()
		s, err = sf.collect(ctx, env)
		stop()
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose: %v\n", err)
		return 2
	}
	r := diagnose.Diagnose(s)
	if left := dropRules(&r, ignored); left > 0 {
		fmt.Fprintf(env.Stderr, "kube-diagnose: %d findings of ignored rules left out\n", left)
	}
	switch *output {
	case "text":
		useColor := *color == "always" || (*color == "auto" && env.IsTTY && env.Getenv("NO_COLOR") == "")
		err = report.Text(env.Stdout, r, report.Style{Color: useColor})
	case "markdown", "md":
		err = report.Markdown(env.Stdout, r)
	case "json":
		err = report.JSON(env.Stdout, r)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose: %v\n", err)
		return 2
	}
	for _, f := range r.Findings {
		if threshold >= 0 && int(f.Severity) <= threshold {
			return 1
		}
	}
	return 0
}

func record(args []string, env Env) int {
	var sf scopeFlags
	fs := newFlagSet("kube-diagnose record", env, "Usage: kube-diagnose record [-n NAMESPACE | -A] -o FILE[.gz]\n\n"+
		"Saves everything kube-diagnose reads (object specs and status, events, ConfigMap and Secret key names but never\n"+
		"their values, and the log tails of crashed containers) to one file, readable by you only.\n\nFlags:\n")
	sf.register(fs)
	out := fs.String("output", "", "file to write; a name ending in .gz is gzipped")
	fs.StringVar(out, "o", "", "shorthand for --output")
	redact := fs.Bool("redact", false, "replace names, images and IP addresses with pseudonyms and drop logs, for sharing")
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	if *out == "" || fs.NArg() > 0 {
		fs.Usage()
		return 2
	}
	if err := sf.check(); err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose record: %v\n", err)
		return 2
	}
	ctx, stop := interruptible()
	defer stop()
	s, err := sf.collect(ctx, env)
	if err == nil && *redact {
		s, err = snapshot.Redact(s)
	}
	if err == nil {
		err = snapshot.Write(*out, s)
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "kube-diagnose: %v\n", err)
		return 2
	}
	fmt.Fprintf(env.Stderr, "kube-diagnose: wrote %d pods, %d events and %d logs to %s\n", len(s.Pods), len(s.Events), len(s.Logs), *out)
	return 0
}

var (
	reRuleID     = regexp.MustCompile(`(?i)^KD\d{3}$`)
	reRulePrefix = regexp.MustCompile(`(?i)^KD\d{1,2}$`)
)

// findRules lists the rules a query names: a range (KD2 is every KD2xx rule, KD14 every rule about scheduling) or
// words that the title or description must all mention.
func findRules(query []string) (found []diagnose.Rule) {
	if len(query) == 1 && reRulePrefix.MatchString(query[0]) {
		prefix := strings.ToUpper(query[0])
		for _, r := range diagnose.Rules {
			if strings.HasPrefix(r.ID, prefix) {
				found = append(found, r)
			}
		}
		return found
	}
	for _, r := range diagnose.Rules {
		text := strings.ToLower(r.Title + " " + r.Detects)
		all := true
		for _, w := range query {
			all = all && strings.Contains(text, strings.ToLower(w))
		}
		if all {
			found = append(found, r)
		}
	}
	return found
}

func ruleLine(r diagnose.Rule) string { return fmt.Sprintf("%s  %-8s  %s", r.ID, r.Severity, r.Title) }

func explainRule(r diagnose.Rule) string {
	return fmt.Sprintf("%s %s (%s)\n\nDetects: %s\n\nEvidence: %s\n", r.ID, r.Title, r.Severity, r.Detects, r.Evidence)
}

func rules(args []string, env Env) int {
	if len(args) == 0 || !reRuleID.MatchString(args[0]) {
		found := findRules(args)
		for _, r := range found {
			fmt.Fprintln(env.Stdout, ruleLine(r))
		}
		if len(found) == 0 {
			if len(args) == 1 && reRulePrefix.MatchString(args[0]) {
				fmt.Fprintf(env.Stderr, "kube-diagnose: no rule starts with %s (kube-diagnose rules lists them)\n", strings.ToUpper(args[0]))
			} else {
				fmt.Fprintf(env.Stderr, "kube-diagnose: no rule mentions %s (kube-diagnose rules lists them)\n", strings.Join(args, " "))
			}
			return 2
		}
		return 0
	}
	code := 0
	for _, id := range args {
		r, ok := diagnose.RuleByID(strings.ToUpper(id))
		if !ok {
			fmt.Fprintf(env.Stderr, "kube-diagnose: no rule %s (kube-diagnose rules lists them)\n", id)
			code = 2
			continue
		}
		fmt.Fprintln(env.Stdout, explainRule(r))
	}
	return code
}

// ruleSet reads rule IDs, in any case, with blanks ignored; an ID that is no rule is an error.
func ruleSet(ids []string) (map[string]bool, error) {
	set := map[string]bool{}
	for _, id := range ids {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		if _, ok := diagnose.RuleByID(id); !ok {
			return nil, fmt.Errorf("no rule %s", id)
		}
		set[id] = true
	}
	return set, nil
}

// dropRules leaves out the findings of the given rules and returns how many it left out.
func dropRules(r *diagnose.Report, rules map[string]bool) int {
	if len(rules) == 0 {
		return 0
	}
	kept, left := r.Findings[:0], 0
	for _, f := range r.Findings {
		if rules[f.Rule] {
			left++
			continue
		}
		kept = append(kept, f)
	}
	r.Findings = kept
	return left
}

func parseExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}
