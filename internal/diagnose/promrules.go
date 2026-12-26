package diagnose

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"text/template"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// What can be told about a PrometheusRule's rules without a PromQL parser: the mistakes that make Prometheus's
// rule loader refuse a rule, of the kind a person makes by hand. The operator checks every rule of an object when
// it builds a Prometheus's rule files, and rejects the whole object for one bad rule with the words "invalid rule",
// which name neither the rule nor the mistake.

// templateFuncs are the functions Prometheus gives a rule's label and annotation templates, beyond Go's own. Only
// their names matter here: a template that calls another name does not parse.
var templateFuncs = func() template.FuncMap {
	m := template.FuncMap{}
	for _, name := range []string{"query", "first", "label", "value", "strvalue", "args", "reReplaceAll", "safeHtml", "match", "title", "toUpper", "toLower",
		"graphLink", "tableLink", "sortByLabel", "stripPort", "stripDomain", "humanize", "humanize1024", "humanizeDuration", "humanizePercentage", "humanizeTimestamp",
		"toTime", "toDuration", "now", "pathPrefix", "externalURL", "parseDuration", "urlQueryEscape"} {
		m[name] = func() string { return "" }
	}
	return m
}()

// templatePreamble is what Prometheus puts before every template of a rule, which is where $labels and $value
// come from.
const templatePreamble = "{{$labels := .Labels}}{{$externalLabels := .ExternalLabels}}{{$externalURL := .ExternalURL}}{{$value := .Value}}"

// templateProblem parses a label's or annotation's template as Prometheus does and returns what is wrong with it,
// in the parser's words, or "".
func templateProblem(text string) string {
	if !strings.Contains(text, "{{") {
		return ""
	}
	_, err := template.New("").Funcs(templateFuncs).Parse(templatePreamble + text)
	if err == nil {
		return ""
	}
	msg := err.Error()
	// "template: :1: function "x" not defined": the position is of no use for one line.
	if m := regexp.MustCompile(`^template: :\d+(?::\d+)?: `).FindString(msg); m != "" {
		msg = msg[len(m):]
	}
	if m := regexp.MustCompile(`^function "([^"]+)" not defined$`).FindStringSubmatch(msg); m != nil {
		var names []string
		for name := range templateFuncs {
			names = append(names, name)
		}
		// The name cut short (humanizePercent), then a near spelling, then the name without its prefix (upper).
		meant := ""
		sort.Slice(names, func(i, j int) bool {
			return len(names[i]) < len(names[j]) || len(names[i]) == len(names[j]) && names[i] < names[j]
		})
		for _, name := range names {
			if len(m[1]) > 4 && strings.HasPrefix(name, m[1]) {
				meant = name
				break
			}
		}
		if meant == "" {
			meant = nearestName(m[1], names)
		}
		for _, name := range names {
			if meant == "" && len(m[1]) > 3 && strings.HasSuffix(strings.ToLower(name), strings.ToLower(m[1])) {
				meant = name
			}
		}
		if meant != "" {
			return fmt.Sprintf("calls the template function %s, which does not exist (the function is %s)", m[1], meant)
		}
		return fmt.Sprintf("calls the template function %s, which does not exist", m[1])
	}
	return "has a template that does not parse: " + msg
}

// exprProblem finds what is wrong with a PromQL expression as far as its brackets and strings go: a bracket that
// is never closed or never opened, or a string without its closing quote. Brackets inside strings and comments do
// not count.
func exprProblem(expr string) string {
	closer := map[byte]byte{'(': ')', '[': ']', '{': '}'}
	var open []byte
	for i := 0; i < len(expr); i++ {
		switch c := expr[i]; c {
		case '#':
			for i < len(expr) && expr[i] != '\n' {
				i++
			}
		case '"', '\'', '`':
			j := i + 1
			for j < len(expr) && expr[j] != c {
				if expr[j] == '\\' && c != '`' {
					j++
				}
				j++
			}
			if j >= len(expr) {
				return fmt.Sprintf("a string opened with %c that is never closed", c)
			}
			i = j
		case '(', '[', '{':
			open = append(open, c)
		case ')', ']', '}':
			if len(open) == 0 {
				return fmt.Sprintf("a %c that nothing opens", c)
			}
			if want := closer[open[len(open)-1]]; want != c {
				return fmt.Sprintf("a %c where a %c should close the %c before it", c, want, open[len(open)-1])
			}
			open = open[:len(open)-1]
		}
	}
	if len(open) > 0 {
		return fmt.Sprintf("an opening %c that is never closed", open[0])
	}
	return ""
}

var reSeriesName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)

// ruleFault is the first rule of a PrometheusRule that Prometheus cannot load, and why.
type ruleFault struct {
	group, rule int
	name        string // "alert WebErrors", "recording rule web:rate5m", "rule 3"
	problem     string
	inExpr      bool
}

// findRuleFault looks through a PrometheusRule's rules for one Prometheus's loader refuses.
func findRuleFault(pr *kube.PrometheusRule) (ruleFault, bool) {
	for gi, g := range pr.Spec.Groups {
		for ri, r := range g.Rules {
			f := ruleFault{group: gi, rule: ri, name: fmt.Sprintf("rule %d of group %s", ri+1, g.Name)}
			switch {
			case r.Alert != "":
				f.name = fmt.Sprintf("alert %s of group %s", r.Alert, g.Name)
			case r.Record != "":
				f.name = fmt.Sprintf("recording rule %s of group %s", r.Record, g.Name)
			}
			expr := r.Expr.Str
			switch {
			case r.Alert != "" && r.Record != "":
				f.problem = "has both alert and record, and a rule is one or the other"
			case r.Alert == "" && r.Record == "":
				f.problem = "has neither alert nor record, so it is neither an alerting nor a recording rule"
			case r.Expr.IsName && strings.TrimSpace(expr) == "":
				f.problem = "has no expression"
			case r.Record != "" && !reSeriesName.MatchString(r.Record):
				f.problem = "records under a name that is not a valid series name (letters, digits, _ and : only, not starting with a digit)"
			case r.Record != "" && r.For != "":
				f.problem = "has for, which only an alerting rule takes"
			case r.Record != "" && len(r.Annotations) > 0:
				f.problem = "has annotations, which only an alerting rule takes"
			}
			if f.problem != "" {
				return f, true
			}
			if p := exprProblem(expr); p != "" {
				f.problem, f.inExpr = "has an expression with "+p, true
				return f, true
			}
			if r.Alert == "" {
				continue
			}
			for _, part := range []struct {
				what string
				m    map[string]string
			}{{"annotation", r.Annotations}, {"label", r.Labels}} {
				for _, key := range sortedKeys(part.m) {
					if p := templateProblem(part.m[key]); p != "" {
						f.problem = fmt.Sprintf("has a %s %s that %s", key, part.what, p)
						return f, true
					}
				}
			}
		}
	}
	return ruleFault{}, false
}

// invalidRule is KD522: the PrometheusRule holds a rule Prometheus cannot load. The API server stores it all the
// same unless the operator's admission webhook is installed, and the operator then rejects the whole object: the
// good rules beside the bad one are not evaluated either. Its event and log say "invalid rule" and no more, so
// the rule and the mistake are found here from the object.
func invalidRule(m *ruled) *Finding {
	_, rejected := m.rejection()
	if !rejected && len(m.by) == 0 {
		return nil
	}
	fault, found := findRuleFault(m.pr)
	if !found && !rejected {
		return nil
	}
	name, ns := m.obj.Name, m.obj.Namespace
	names, n := ruleNames(m.pr)
	f := &Finding{Rule: "KD522", Title: ruleTitle("KD522"), Severity: Warning, Object: m.obj}
	tail := fmt.Sprintf("The API server stores such a rule unless the operator's admission webhook checks it, and the operator then rejects the whole PrometheusRule, so %s are not evaluated, the valid ones included", names)
	if n == 1 {
		tail = fmt.Sprintf("The API server stores such a rule unless the operator's admission webhook checks it, and the operator then rejects the PrometheusRule, so %s is not evaluated", names)
	}
	if !found {
		f.Cause = fmt.Sprintf("the operator rejected PrometheusRule %s as invalid and does not say which of its rules is at fault or why. %s", name, tail)
		f.Evidence = m.rejectionEvidence()
		f.Fix = fmt.Sprintf("Check the rules with promtool, which names the rule and the mistake: save the object's spec (kubectl get prometheusrule %s -n %s -o jsonpath='{.spec}') to a file and run promtool check rules on it. The operator loads the object again by itself once it is valid.", word(name), word(ns))
		return f
	}
	f.Cause = fmt.Sprintf("PrometheusRule %s holds a rule Prometheus cannot load: %s %s. %s", name, fault.name, fault.problem, tail)
	f.Evidence = append([]Evidence{{Object: m.obj, What: fmt.Sprintf("%s %s", fault.name, fault.problem),
		Command: cmdGet("prometheusrule", ns, name, fmt.Sprintf("{.spec.groups[%d].rules[%d]}", fault.group, fault.rule))}}, m.rejectionEvidence()...)
	f.Fix = fmt.Sprintf("Correct %s in PrometheusRule %s; the operator loads the object again by itself once every rule in it is valid. promtool check rules finds such mistakes before they are applied, and the operator's admission webhook refuses them at kubectl apply.", fault.name, name)
	return f
}
