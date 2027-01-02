// Package faults loads the fault suite's scenarios and scores each tool's output on them. Every tool is judged by
// the same test, fixed before any run: does what it reported for the scenario's namespace name the root cause? The
// words that count are in each scenario's expect.json.
package faults

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/diagnose"
)

// Scenario is one broken (or healthy) namespace.
type Scenario struct {
	Name        string     `json:"-"`
	Namespace   string     `json:"namespace"`
	Description string     `json:"description"`
	Rule        string     `json:"rule"`   // the kube-diagnose rule that is the right answer; empty for a healthy control
	Object      string     `json:"object"` // Kind/name where the fix goes
	Keywords    [][]string `json:"keywords"`
}

// Healthy reports whether the scenario is a control: a namespace that works, where every finding is a false alarm.
func (s Scenario) Healthy() bool { return s.Rule == "" }

// IsControl reports whether a scenario of this name is a healthy control. Controls are named for what they are.
func IsControl(name string) bool { return name == "healthy" || strings.HasPrefix(name, "healthy-") }

// Load reads every faults/<name>/expect.json under dir, in name order.
func Load(dir string) ([]Scenario, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*", "expect.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var out []Scenario
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var s Scenario
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		s.Name = filepath.Base(filepath.Dir(p))
		if s.Namespace != "kd-"+s.Name {
			return nil, fmt.Errorf("%s: namespace %q should be kd-%s", p, s.Namespace, s.Name)
		}
		// A fault whose rule was left out is not counted as a control.
		if IsControl(s.Name) != s.Healthy() {
			return nil, fmt.Errorf("%s: a healthy control is named healthy-<what> and has no rule, and a fault has a rule and another name", p)
		}
		if s.Healthy() && (s.Object != "" || len(s.Keywords) > 0) {
			return nil, fmt.Errorf("%s: a healthy control has no object or keywords to look for", p)
		}
		if !s.Healthy() && len(s.Keywords) == 0 {
			return nil, fmt.Errorf("%s: a fault needs keywords that name its cause", p)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no scenarios under %s", dir)
	}
	return out, nil
}

// Pick keeps the scenarios that only names: a comma-separated list of names, each of which may be a pattern
// (healthy*). Empty keeps them all, and a name that matches no scenario is an error.
func Pick(ss []Scenario, only string) ([]Scenario, error) {
	if only == "" {
		return ss, nil
	}
	keep := map[string]bool{}
	for _, n := range strings.Split(only, ",") {
		n, found := strings.TrimSpace(n), false
		for _, s := range ss {
			if ok, err := path.Match(n, s.Name); err != nil {
				return nil, fmt.Errorf("%q: %w", n, err)
			} else if ok {
				keep[s.Name], found = true, true
			}
		}
		if !found {
			return nil, fmt.Errorf("no scenario is named %q", n)
		}
	}
	var out []Scenario
	for _, s := range ss {
		if keep[s.Name] {
			out = append(out, s)
		}
	}
	return out, nil
}

// Names reports whether text names the cause: for every keyword group, it contains at least one of the words,
// ignoring case. The scenario's own namespace is taken out of the text first. Its name describes the fault
// (kd-oomkilled), and every tool is given it, so a tool that only repeats the name of the namespace, as in the path
// of an object it reports, has named nothing.
func (s Scenario) Names(text string) bool {
	if len(s.Keywords) == 0 {
		return false
	}
	text = strings.ToLower(text)
	if s.Namespace != "" {
		text = strings.ReplaceAll(text, strings.ToLower(s.Namespace), "")
	}
	for _, group := range s.Keywords {
		hit := false
		for _, w := range group {
			if strings.Contains(text, strings.ToLower(w)) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// Item is one thing a tool reported, as text to judge.
type Item struct {
	Text  string
	Label string // what it is in a few words, for a list of false alarms: the rule and object it is about
}

// Outcome is how one tool did on one scenario.
type Outcome struct {
	Ran   bool   `json:"ran"`
	Items int    `json:"items"` // findings or results reported for the namespace
	Named bool   `json:"named"` // some item names the root cause
	First bool   `json:"first"` // the first item names it
	Exact bool   `json:"exact"` // kube-diagnose only: the expected rule on the expected object
	Error string `json:"error,omitempty"`
	// Alarms are the labels of what the tool reported on a healthy control: each is a false alarm.
	Alarms []string `json:"alarms,omitempty"`
	// Instead is, for kube-diagnose, the labels of what it reported on a fault whose cause it did not name.
	Instead []string `json:"instead,omitempty"`
}

// Judge scores a tool's items for a scenario.
func Judge(s Scenario, items []Item) Outcome {
	o := Outcome{Ran: true, Items: len(items)}
	for i, it := range items {
		if s.Names(it.Text) {
			o.Named = true
			if i == 0 {
				o.First = true
			}
		}
		if s.Healthy() {
			o.Alarms = append(o.Alarms, it.Label)
		}
	}
	return o
}

// KubeDiagnoseItems turns a kube-diagnose JSON report into items: each finding's rule, object, title and cause. The
// evidence is left out, since it quotes the cluster's own messages and would let a wrong cause pass.
func KubeDiagnoseItems(b []byte) ([]Item, diagnose.Report, error) {
	var r diagnose.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, r, fmt.Errorf("kube-diagnose output: %w", err)
	}
	var items []Item
	for _, f := range r.Findings {
		items = append(items, Item{Text: fmt.Sprintf("%s %s/%s: %s. %s", f.Rule, f.Object.Kind, f.Object.Name, f.Title, f.Cause),
			Label: fmt.Sprintf("%s on %s/%s", f.Rule, f.Object.Kind, f.Object.Name)})
	}
	return items, r, nil
}

// Exact reports whether kube-diagnose's first finding is the expected rule on the expected object.
func Exact(s Scenario, r diagnose.Report) bool {
	if len(r.Findings) == 0 || s.Healthy() {
		return false
	}
	f := r.Findings[0]
	return f.Rule == s.Rule && f.Object.Kind+"/"+f.Object.Name == s.Object
}

// K8sGPTItems turns `k8sgpt analyze --output json` into items: each result's kind, name and failure texts.
func K8sGPTItems(b []byte) ([]Item, error) {
	var out struct {
		Results []struct {
			Kind         string `json:"kind"`
			Name         string `json:"name"`
			ParentObject string `json:"parentObject"`
			Details      string `json:"details"`
			Error        []struct {
				Text string `json:"Text"`
			} `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("k8sgpt output: %w", err)
	}
	var items []Item
	for _, r := range out.Results {
		var texts []string
		for _, e := range r.Error {
			texts = append(texts, e.Text)
		}
		items = append(items, Item{Text: fmt.Sprintf("%s %s: %s %s", r.Kind, r.Name, strings.Join(texts, " "), r.Details),
			Label: fmt.Sprintf("%s %s: %s", r.Kind, r.Name, strings.Join(strings.Fields(strings.Join(texts, " ")), " "))})
	}
	return items, nil
}

// TextItems treats a free-text answer (HolmesGPT) as one item.
func TextItems(b []byte) []Item {
	t := strings.TrimSpace(string(b))
	if t == "" {
		return nil
	}
	return []Item{{Text: t, Label: "its answer"}}
}
