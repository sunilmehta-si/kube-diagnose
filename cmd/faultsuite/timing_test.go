package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func savedRun(t *testing.T, id string) (workflowRun, workflowJobs) {
	t.Helper()
	var r workflowRun
	var js workflowJobs
	if err := readJSON("testdata/run-"+id+".json", &r); err != nil {
		t.Fatal(err)
	}
	if err := readJSON("testdata/jobs-"+id+".json", &js); err != nil {
		t.Fatal(err)
	}
	return r, js
}

// TestTimingsOfSavedRuns reads what GitHub said of two runs of 2 January 2027, pushed four seconds apart: the
// second waited for the first to end, and its job's created_at says it waited a second.
func TestTimingsOfSavedRuns(t *testing.T) {
	for _, c := range []struct {
		id        string
		wait, ran time.Duration
		warnings  int
	}{
		{"53291823230", 50*time.Minute + 12*time.Second, 45*time.Minute + 45*time.Second, 1},
		{"53291816820", 3 * time.Second, 50*time.Minute + 11*time.Second, 0},
	} {
		r, js := savedRun(t, c.id)
		ts, err := timings(r, js, "faults")
		if err != nil || len(ts) != 1 {
			t.Fatalf("%s: %v, %v", c.id, ts, err)
		}
		if ts[0].Wait != c.wait || ts[0].Ran != c.ran {
			t.Errorf("%s waited %s and ran %s; want %s and %s", c.id, ts[0].Wait, ts[0].Ran, c.wait, c.ran)
		}
		if w := slow(ts, 10*time.Minute, time.Hour); len(w) != c.warnings {
			t.Errorf("%s: %d warnings, want %d: %v", c.id, len(w), c.warnings, w)
		}
		if w := slow(ts, 10*time.Minute, 30*time.Minute); len(w) != c.warnings+1 {
			t.Errorf("%s ran over 30 minutes: %v", c.id, w)
		}
	}
}

func TestTimingsOfJobsThatDidNotRun(t *testing.T) {
	start := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	at := func(m int) *time.Time { v := start.Add(time.Duration(m) * time.Minute); return &v }
	js := workflowJobs{Jobs: []workflowJob{
		{Name: "part 1", Conclusion: "failure", StartedAt: at(1), CompletedAt: at(70)},
		{Name: "part 2", Conclusion: "cancelled"},
		{Name: "part 3", Conclusion: "success", StartedAt: at(-90), CompletedAt: at(-60)},
		{Name: "part 4", StartedAt: at(2)},
		{Name: "part 5", Conclusion: "skipped", StartedAt: at(2), CompletedAt: at(2)},
		{Name: "faults", Conclusion: "failure", StartedAt: at(71), CompletedAt: at(72)},
	}}
	ts, err := timings(workflowRun{RunStartedAt: start}, js, "part ")
	if err != nil || len(ts) != 5 {
		t.Fatalf("%v, %v", ts, err)
	}
	warnings := slow(ts, 10*time.Minute, time.Hour)
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "part 1 ran for 1h9m0s") {
		t.Errorf("a part that failed is measured too, and only it was slow: %v", warnings)
	}
	table := timingTable(ts, warnings)
	for _, want := range []string{"| part 1 | 1m0s | 1h9m0s | failure |", "| part 2 | did not start | – | cancelled |",
		"| part 3 | from an earlier attempt of this run | – | success |", "| part 4 | 2m0s | has not ended |  |", "| part 5 | did not start | – | skipped |", "⚠️ part 1 ran"} {
		if !strings.Contains(table, want) {
			t.Errorf("no %q in\n%s", want, table)
		}
	}
	if _, err := timings(workflowRun{RunStartedAt: start}, js, "cluster"); err == nil {
		t.Error("a run without such a job has no timing, and that should be said")
	}
	if _, err := timings(workflowRun{}, js, "part "); err == nil {
		t.Error("a run without a start has no timing, and that should be said")
	}
}

// TestTimingOnlyWarns runs the command as the workflow does: a run over both limits is a warning and not an error.
func TestTimingOnlyWarns(t *testing.T) {
	summary := filepath.Join(t.TempDir(), "summary.md")
	if err := os.WriteFile(summary, []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := timing([]string{"--run", "testdata/run-53291823230.json", "--jobs", "testdata/jobs-53291823230.json", "--job", "faults",
		"--max-wait", "10m", "--max-run", "40m", "--summary", summary})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(summary)
	if s := string(b); !strings.HasPrefix(s, "before\n") || !strings.Contains(s, "| faults | 50m12s | 45m45s | success |") || strings.Count(s, "⚠️") != 2 {
		t.Errorf("summary:\n%s", s)
	}
}
