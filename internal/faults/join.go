package faults

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// PartFile is what a part of the suite writes, last of all, beside its results: a part without one did not finish.
const PartFile = "part.json"

// Part says which scenarios one cluster ran.
type Part struct {
	Part      int      `json:"part"` // from 1
	Of        int      `json:"of"`
	Scenarios []string `json:"scenarios"`
	// WaitSeconds is how long the part waited for its scenarios to settle before the first was read, and Unsettled
	// says of each that had not by the maximum what it was waiting for.
	WaitSeconds float64           `json:"waitSeconds"`
	Unsettled   map[string]string `json:"unsettled,omitempty"`
}

// Join copies the results and recordings of every part into out, to be scored as one run. It fails unless the parts
// are all there and between them ran each of the scenarios exactly once: a fault that no part read would otherwise
// count as one of the few a run may miss.
func Join(ss []Scenario, dirs []string, out string) ([]Part, error) {
	want := map[string]Scenario{}
	for _, s := range ss {
		want[s.Name] = s
	}
	ranIn := map[string]int{}
	timings := map[string]map[string]float64{}
	var parts []Part
	for _, dir := range dirs {
		b, err := os.ReadFile(filepath.Join(dir, PartFile))
		if err != nil {
			return nil, fmt.Errorf("a part of the suite did not finish: %w", err)
		}
		var p Part
		if err := json.Unmarshal(b, &p); err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		if p.Of != len(dirs) {
			return nil, fmt.Errorf("%s is part %d of %d, and %d are here", dir, p.Part, p.Of, len(dirs))
		}
		for _, q := range parts {
			if q.Part == p.Part {
				return nil, fmt.Errorf("part %d is here twice", p.Part)
			}
		}
		parts = append(parts, p)
		for _, name := range p.Scenarios {
			s, ok := want[name]
			if !ok {
				return nil, fmt.Errorf("part %d ran %s, which is not one of the scenarios asked for", p.Part, name)
			}
			if first, again := ranIn[name]; again {
				return nil, fmt.Errorf("%s ran in part %d and in part %d", name, first, p.Part)
			}
			ranIn[name] = p.Part
			if err := copyResults(s, dir, out); err != nil {
				return nil, err
			}
		}
		if len(p.Scenarios) == 0 {
			continue
		}
		b, err = os.ReadFile(filepath.Join(dir, "results", "timings.json"))
		if err != nil {
			return nil, err
		}
		var t map[string]map[string]float64
		if err := json.Unmarshal(b, &t); err != nil {
			return nil, fmt.Errorf("%s: timings.json: %w", dir, err)
		}
		for tool, byNamespace := range t {
			if timings[tool] == nil {
				timings[tool] = map[string]float64{}
			}
			for ns, seconds := range byNamespace {
				timings[tool][ns] = seconds
			}
		}
	}
	var absent []string
	for _, s := range ss {
		if _, ok := ranIn[s.Name]; !ok {
			absent = append(absent, s.Name)
		}
	}
	if len(absent) > 0 {
		return nil, fmt.Errorf("no part ran %s", strings.Join(absent, ", "))
	}
	b, err := json.MarshalIndent(timings, "", "  ")
	if err != nil {
		return nil, err
	}
	return parts, os.WriteFile(filepath.Join(out, "results", "timings.json"), append(b, '\n'), 0o644)
}

// copyResults copies what the tools wrote for one scenario. kube-diagnose must have written something, if only the
// error of a run that failed.
func copyResults(s Scenario, from, to string) error {
	ran := false
	for _, tool := range Tools {
		for _, ext := range []string{tool.Ext, ".err"} {
			ok, err := copyFile(from, to, filepath.Join("results", tool.Name, s.Namespace+ext))
			if err != nil {
				return err
			}
			ran = ran || ok && tool.Name == "kube-diagnose"
		}
	}
	if !ran {
		return fmt.Errorf("%s says it ran %s, and holds no kube-diagnose result for it", from, s.Name)
	}
	_, err := copyFile(from, to, filepath.Join("snapshots", s.Namespace+".snapshot.json.gz"))
	return err
}

func copyFile(from, to, name string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(from, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	dest := filepath.Join(to, name)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return false, err
	}
	return true, os.WriteFile(dest, b, 0o644)
}
