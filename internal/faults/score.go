package faults

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Tools in the order the results table shows them, with the file each run writes per namespace.
var Tools = []struct{ Name, Ext string }{
	{"kube-diagnose", ".json"}, {"k8sgpt", ".json"}, {"holmesgpt", ".txt"},
}

// Row is one scenario's outcomes, by tool name.
type Row struct {
	Scenario Scenario           `json:"scenario"`
	Outcomes map[string]Outcome `json:"outcomes"`
}

// Totals sums one tool's outcomes: over the faults, and apart from them over the healthy controls.
type Totals struct {
	Faults int `json:"faults"`
	Ran    int `json:"ran"`
	Named  int `json:"named"`
	First  int `json:"first"`
	Exact  int `json:"exact"`
	Extra  int `json:"extraItems"` // items on faults beyond the one that names the cause
	// Over the healthy controls: how many there are, how many the tool ran on, on how many it reported nothing, and
	// how many items it reported on the rest. A run that failed is not a clean one.
	HealthyTotal int `json:"healthyTotal"`
	HealthyRan   int `json:"healthyRan"`
	HealthyClean int `json:"healthyClean"`
	FalseAlarms  int `json:"falseAlarms"`
}

// CleanPercent is the share of healthy namespaces the tool reported nothing on, rounded down so that only a full
// score reads 100. The rest is its false-positive rate.
func (t Totals) CleanPercent() int {
	if t.HealthyTotal == 0 {
		return 0
	}
	return 100 * t.HealthyClean / t.HealthyTotal
}

// Result is a scored run.
type Result struct {
	Rows   []Row             `json:"rows"`
	Totals map[string]Totals `json:"totals"`
}

// Score reads each tool's output under dir (dir/<tool>/<namespace><ext>) and judges it. A tool with no output
// directory did not run; a namespace with a .err file instead of output is a run that failed.
func Score(scenarios []Scenario, dir string) (Result, error) {
	res := Result{Totals: map[string]Totals{}}
	for _, s := range scenarios {
		row := Row{Scenario: s, Outcomes: map[string]Outcome{}}
		for _, tool := range Tools {
			o, err := scoreOne(s, dir, tool.Name, tool.Ext)
			if err != nil {
				return res, err
			}
			row.Outcomes[tool.Name] = o
			t := res.Totals[tool.Name]
			if s.Healthy() {
				t.HealthyTotal++
				if o.Ran {
					t.HealthyRan++
					t.FalseAlarms += o.Items
					if o.Error == "" && o.Items == 0 {
						t.HealthyClean++
					}
				}
			} else {
				t.Faults++
				if o.Ran {
					t.Ran++
					t.Extra += o.Items
					if o.Named {
						t.Named++
						t.Extra--
					}
				}
				if o.First {
					t.First++
				}
				if o.Exact {
					t.Exact++
				}
			}
			res.Totals[tool.Name] = t
		}
		res.Rows = append(res.Rows, row)
	}
	return res, nil
}

func scoreOne(s Scenario, dir, tool, ext string) (Outcome, error) {
	base := filepath.Join(dir, tool, s.Namespace)
	if msg, err := os.ReadFile(base + ".err"); err == nil {
		return Outcome{Ran: true, Error: strings.TrimSpace(string(msg))}, nil
	}
	b, err := os.ReadFile(base + ext)
	if errors.Is(err, fs.ErrNotExist) {
		return Outcome{}, nil
	}
	if err != nil {
		return Outcome{}, err
	}
	switch tool {
	case "kube-diagnose":
		items, r, err := KubeDiagnoseItems(b)
		if err != nil {
			return Outcome{}, fmt.Errorf("%s: %w", base+ext, err)
		}
		o := Judge(s, items)
		o.Exact = Exact(s, r)
		if !s.Healthy() && !o.Named {
			for _, it := range items {
				o.Instead = append(o.Instead, it.Label)
			}
		}
		return o, nil
	case "k8sgpt":
		items, err := K8sGPTItems(b)
		if err != nil {
			return Outcome{}, fmt.Errorf("%s: %w", base+ext, err)
		}
		return Judge(s, items), nil
	}
	return Judge(s, TextItems(b)), nil
}

// Headline is kube-diagnose's score in one line: what it finds, and beside it how often it is quiet when there is
// nothing to find. Either number alone says little.
func Headline(r Result) string {
	t := r.Totals["kube-diagnose"]
	return fmt.Sprintf("%d/%d faults diagnosed · %d/%d healthy namespaces clean (%s)", t.Named, t.Faults, t.HealthyClean, t.HealthyTotal, plural(t.FalseAlarms, "false alarm"))
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Markdown renders the scored run: a summary per tool, then the healthy controls and the faults, one row each, then
// every false alarm by namespace and rule.
func Markdown(r Result) string {
	b := &strings.Builder{}
	fmt.Fprintf(b, "**kube-diagnose: %s**\n\n", Headline(r))
	b.WriteString("| Tool | Named the root cause | Healthy namespaces clean | False alarms | In its first finding | Other findings on the faults |\n|---|---|---|---|---|---|\n")
	for _, tool := range Tools {
		t := r.Totals[tool.Name]
		if t.Ran+t.HealthyRan == 0 {
			fmt.Fprintf(b, "| %s | not run | | | | |\n", tool.Name)
			continue
		}
		named := fmt.Sprintf("%d of %d", t.Named, t.Faults)
		if tool.Name == "kube-diagnose" {
			named += fmt.Sprintf(" (exact rule and object: %d)", t.Exact)
		}
		fmt.Fprintf(b, "| %s | %s | %d of %d (%d%%) | %d | %d | %d |\n", tool.Name, named, t.HealthyClean, t.HealthyTotal, t.CleanPercent(), t.FalseAlarms, t.First, t.Extra)
	}
	table(b, "Healthy namespace | What works in it", r.Rows, true)
	table(b, "Scenario | Fault", r.Rows, false)
	b.WriteString("\n✅ named the root cause in its first finding · ☑️ named it, but not first · ❌ did not name it · ✅ quiet: nothing reported on a healthy namespace · ⚠️ N: N false alarms · – not run\n")
	if alarms := Alarms(r); len(alarms) > 0 {
		b.WriteString("\nFalse alarms:\n\n")
		for _, a := range alarms {
			b.WriteString("- " + a + "\n")
		}
	}
	if missed := Missed(r); len(missed) > 0 {
		b.WriteString("\nFaults kube-diagnose did not name:\n\n")
		for _, m := range missed {
			b.WriteString("- " + m + "\n")
		}
	}
	return b.String()
}

func table(b *strings.Builder, head string, rows []Row, healthy bool) {
	b.WriteString("\n| " + head + " |")
	for _, tool := range Tools {
		b.WriteString(" " + tool.Name + " |")
	}
	b.WriteString("\n|---|---|" + strings.Repeat("---|", len(Tools)) + "\n")
	for _, row := range rows {
		if row.Scenario.Healthy() != healthy {
			continue
		}
		fmt.Fprintf(b, "| %s | %s |", row.Scenario.Name, row.Scenario.Description)
		for _, tool := range Tools {
			b.WriteString(" " + cell(row.Scenario, row.Outcomes[tool.Name]) + " |")
		}
		b.WriteString("\n")
	}
}

// Alarms lists every false alarm of the run, tool by tool: the healthy namespace, and the rule and object reported.
func Alarms(r Result) []string {
	var out []string
	for _, tool := range Tools {
		for _, row := range r.Rows {
			o := row.Outcomes[tool.Name]
			if row.Scenario.Healthy() && o.Error != "" {
				out = append(out, fmt.Sprintf("%s on %s: the run failed: %s", tool.Name, row.Scenario.Namespace, strings.Join(strings.Fields(o.Error), " ")))
			}
			for _, a := range o.Alarms {
				out = append(out, fmt.Sprintf("%s on %s: %s", tool.Name, row.Scenario.Namespace, a))
			}
		}
	}
	return out
}

// Missed lists the faults whose cause kube-diagnose did not name: the scenario, the finding expected, and what it
// reported instead, or that it did not run.
func Missed(r Result) []string {
	var out []string
	for _, row := range r.Rows {
		s, o := row.Scenario, row.Outcomes["kube-diagnose"]
		if s.Healthy() || o.Named {
			continue
		}
		said := "it reported nothing"
		switch {
		case !o.Ran:
			said = "it did not run"
		case o.Error != "":
			said = "the run failed: " + strings.Join(strings.Fields(o.Error), " ")
		case len(o.Instead) > 0:
			said = "it reported " + strings.Join(o.Instead, ", ")
		}
		out = append(out, fmt.Sprintf("%s: %s on %s expected, %s", s.Name, s.Rule, s.Object, said))
	}
	return out
}

func cell(s Scenario, o Outcome) string {
	switch {
	case !o.Ran:
		return "–"
	case o.Error != "":
		return "error"
	case s.Healthy() && o.Items == 0:
		return "✅ quiet"
	case s.Healthy():
		return fmt.Sprintf("⚠️ %d", o.Items)
	case o.First:
		return "✅"
	case o.Named:
		return "☑️"
	}
	return "❌"
}
