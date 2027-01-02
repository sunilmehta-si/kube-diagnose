package faults

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRun writes what a part of the suite leaves behind.
func writeRun(t *testing.T, p Part, leaveOut string) string {
	t.Helper()
	dir := t.TempDir()
	put := func(name, text string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if name != leaveOut {
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	times := map[string]float64{}
	for _, s := range p.Scenarios {
		put("results/kube-diagnose/kd-"+s+".json", `{"findings":[]}`)
		put("results/k8sgpt/kd-"+s+".err", "timed out")
		put("snapshots/kd-"+s+".snapshot.json.gz", "recording of "+s)
		times["kd-"+s] = 1.5
	}
	b, _ := json.Marshal(map[string]any{"kube-diagnose": times})
	put("results/timings.json", string(b))
	b, _ = json.Marshal(p)
	put(PartFile, string(b))
	return dir
}

func TestJoin(t *testing.T) {
	ss := []Scenario{{Name: "a", Namespace: "kd-a"}, {Name: "b", Namespace: "kd-b"}, {Name: "c", Namespace: "kd-c"}}
	one := Part{Part: 1, Of: 2, Scenarios: []string{"a", "c"}, WaitSeconds: 60}
	two := Part{Part: 2, Of: 2, Scenarios: []string{"b"}}
	out := t.TempDir()
	parts, err := Join(ss, []string{writeRun(t, one, ""), writeRun(t, two, "")}, out)
	if err != nil || len(parts) != 2 || parts[0].WaitSeconds != 60 {
		t.Fatalf("%v, %v", parts, err)
	}
	r, err := Score(ss, filepath.Join(out, "results"))
	if err != nil || r.Totals["kube-diagnose"].Ran+r.Totals["kube-diagnose"].HealthyRan != 3 {
		t.Errorf("the joined run is not whole: %+v, %v", r.Totals, err)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "snapshots", "kd-b.snapshot.json.gz")); string(b) != "recording of b" {
		t.Errorf("the recordings should come along: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "results", "k8sgpt", "kd-a.err")); string(b) != "timed out" {
		t.Errorf("a run that failed stays one: %q", b)
	}
	var times map[string]map[string]float64
	b, _ := os.ReadFile(filepath.Join(out, "results", "timings.json"))
	if json.Unmarshal(b, &times); len(times["kube-diagnose"]) != 3 {
		t.Errorf("timings: %s", b)
	}

	// A part with nothing to run has only its part.json.
	if _, err := Join(ss[:1], []string{writeRun(t, Part{Part: 1, Of: 2, Scenarios: []string{"a"}}, ""), writeRun(t, Part{Part: 2, Of: 2}, "results/timings.json")}, t.TempDir()); err != nil {
		t.Errorf("an empty part: %v", err)
	}

	for what, c := range map[string]struct {
		dirs []string
		want string
	}{
		"a part is missing":             {[]string{writeRun(t, one, "")}, "part 1 of 2, and 1 are here"},
		"a part was cut off":            {[]string{writeRun(t, one, ""), writeRun(t, two, PartFile)}, "did not finish"},
		"a part is there twice":         {[]string{writeRun(t, one, ""), writeRun(t, one, "")}, "here twice"},
		"a scenario ran twice":          {[]string{writeRun(t, one, ""), writeRun(t, Part{Part: 2, Of: 2, Scenarios: []string{"a", "b"}}, "")}, "a ran in part 1 and in part 2"},
		"no part ran a scenario":        {[]string{writeRun(t, one, ""), writeRun(t, Part{Part: 2, Of: 2}, "")}, "no part ran b"},
		"a part ran another scenario":   {[]string{writeRun(t, one, ""), writeRun(t, Part{Part: 2, Of: 2, Scenarios: []string{"b", "z"}}, "")}, "not one of the scenarios"},
		"a result is missing":           {[]string{writeRun(t, one, "results/kube-diagnose/kd-c.json"), writeRun(t, two, "")}, "no kube-diagnose result"},
		"a part has no directory there": {[]string{writeRun(t, one, ""), filepath.Join(t.TempDir(), "none")}, "did not finish"},
	} {
		if _, err := Join(ss, c.dirs, t.TempDir()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want an error with %q", what, err, c.want)
		}
	}
}
