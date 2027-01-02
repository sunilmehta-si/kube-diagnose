package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// workflowRun and workflowJobs are the parts of GitHub's answers about a run and its jobs that say when things happened.
type workflowRun struct {
	RunStartedAt time.Time `json:"run_started_at"`
}

type workflowJobs struct {
	Jobs []workflowJob `json:"jobs"`
}

type workflowJob struct {
	Name        string     `json:"name"`
	Conclusion  string     `json:"conclusion"`
	StartedAt   *time.Time `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at"`
}

// jobTiming is how long a job waited for its run to let it start, and how long it then ran.
type jobTiming struct {
	Name       string
	Wait, Ran  time.Duration
	Conclusion string
	Note       string // why there are no times, or which one is missing
}

// timings measures the jobs whose names begin with prefix. The wait is counted from the start of the run and not from
// the job's own created_at: a run held back by its concurrency group has no jobs until it is let go, so that says a
// second where the run stood for an hour.
func timings(r workflowRun, js workflowJobs, prefix string) ([]jobTiming, error) {
	if r.RunStartedAt.IsZero() {
		return nil, fmt.Errorf("the run has no run_started_at")
	}
	var out []jobTiming
	for _, j := range js.Jobs {
		if !strings.HasPrefix(j.Name, prefix) {
			continue
		}
		t := jobTiming{Name: j.Name, Conclusion: j.Conclusion}
		switch {
		case j.StartedAt == nil || j.StartedAt.IsZero() || j.Conclusion == "skipped":
			t.Note = "did not start"
		case j.StartedAt.Before(r.RunStartedAt):
			t.Note = "from an earlier attempt of this run"
		default:
			t.Wait = j.StartedAt.Sub(r.RunStartedAt)
			if j.CompletedAt == nil || j.CompletedAt.Before(*j.StartedAt) {
				t.Note = "has not ended"
			} else {
				t.Ran = j.CompletedAt.Sub(*j.StartedAt)
			}
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the run has no job whose name begins with %q", prefix)
	}
	return out, nil
}

// slow says what was over its limit.
func slow(ts []jobTiming, maxWait, maxRun time.Duration) []string {
	var out []string
	for _, t := range ts {
		if t.Wait > maxWait {
			out = append(out, fmt.Sprintf("%s waited %s before it started; over %s is worth a look", t.Name, t.Wait, maxWait))
		}
		if t.Ran > maxRun {
			out = append(out, fmt.Sprintf("%s ran for %s; over %s is worth a look", t.Name, t.Ran, maxRun))
		}
	}
	return out
}

func timingTable(ts []jobTiming, warnings []string) string {
	b := &strings.Builder{}
	b.WriteString("## Timing\n\n| Job | Waited to start | Ran for | Result |\n|---|---|---|---|\n")
	for _, t := range ts {
		wait, ran := t.Wait.String(), t.Ran.String()
		switch t.Note {
		case "":
		case "has not ended":
			ran = t.Note
		default:
			wait, ran = t.Note, "–"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n", t.Name, wait, ran, t.Conclusion)
	}
	for _, w := range warnings {
		b.WriteString("\n⚠️ " + w + "\n")
	}
	return b.String()
}

// timing reports how long a run's jobs waited and ran, from what GitHub's API says of them. It warns and never fails
// for a slow one: a slow machine is not a fault of the change under test, and should still be seen.
func timing(args []string) error {
	fs := flag.NewFlagSet("timing", flag.ExitOnError)
	runFile := fs.String("run", "", "GitHub's answer for the run (GET /repos/OWNER/REPO/actions/runs/ID)")
	jobsFile := fs.String("jobs", "", "GitHub's answer for its jobs (GET .../jobs)")
	prefix := fs.String("job", "", "measure the jobs whose names begin with this")
	maxWait := fs.Duration("max-wait", 10*time.Minute, "warn of a job that waited longer than this")
	maxRun := fs.Duration("max-run", 60*time.Minute, "warn of a job that ran longer than this")
	summary := fs.String("summary", "", "append the table to this file ($GITHUB_STEP_SUMMARY)")
	fs.Parse(args)
	var r workflowRun
	var js workflowJobs
	if err := readJSON(*runFile, &r); err != nil {
		return err
	}
	if err := readJSON(*jobsFile, &js); err != nil {
		return err
	}
	ts, err := timings(r, js, *prefix)
	if err != nil {
		return err
	}
	warnings := slow(ts, *maxWait, *maxRun)
	text := timingTable(ts, warnings)
	fmt.Print(text)
	for _, w := range warnings {
		fmt.Printf("::warning title=Slow fault suite::%s\n", w)
	}
	if *summary == "" {
		return nil
	}
	f, err := os.OpenFile(*summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readJSON(path string, to any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, to); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
