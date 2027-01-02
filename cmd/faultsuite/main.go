// Command faultsuite breaks a kind cluster in known ways, runs each troubleshooting tool on every broken namespace,
// and scores whether each tool named the root cause. It refuses to touch any cluster but a kind one.
//
//	faultsuite run   --kubeconfig .faults/kubeconfig [--k8sgpt bin/k8sgpt] [--holmes holmes]
//	faultsuite score --results .faults/results [--snapshots .faults/snapshots --require-clean] [--max-missed 4]
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/faults"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: faultsuite run|score [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = run(os.Args[2:])
	case "score":
		err = score(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "faultsuite:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig of the kind cluster to break (required; its context must be kind-*)")
	dir := fs.String("faults", "faults", "directory of scenarios")
	out := fs.String("out", ".faults", "where to write results/ and snapshots/")
	settle := fs.Duration("settle", 150*time.Second, "how long the faults run before any tool looks")
	kd := fs.String("kube-diagnose", "bin/kube-diagnose", "kube-diagnose binary")
	kdParallel := fs.Int("parallel", 2, "how many namespaces kube-diagnose reads at once (one, when HolmesGPT runs too)")
	k8sgpt := fs.String("k8sgpt", "", "k8sgpt binary; empty skips it")
	k8sgptParallel := fs.Int("k8sgpt-parallel", 8, "how many namespaces k8sgpt analyzes at once")
	holmes := fs.String("holmes", "", "HolmesGPT CLI; empty skips it")
	holmesModel := fs.String("holmes-model", "", "model for HolmesGPT (its --model flag)")
	only := fs.String("only", "", "comma-separated scenario names or patterns (healthy*) to run (default: all)")
	fs.Parse(args)
	if *k8sgptParallel < 1 || *kdParallel < 1 {
		return fmt.Errorf("--parallel and --k8sgpt-parallel must be at least 1")
	}
	if *holmes != "" {
		*kdParallel = 1 // a model's rate limit is the account's, and its runs are timed
	}
	if *kubeconfig == "" {
		return fmt.Errorf("--kubeconfig is required: faultsuite never uses the default kubeconfig")
	}
	kc, err := filepath.Abs(*kubeconfig)
	if err != nil {
		return err
	}
	ctxName, err := output("kubectl", "--kubeconfig", kc, "config", "current-context")
	if err != nil {
		return err
	}
	if ctxName = strings.TrimSpace(ctxName); !strings.HasPrefix(ctxName, "kind-") {
		return fmt.Errorf("refusing to break context %q: faultsuite only runs against kind clusters (kind-*)", ctxName)
	}
	scenarios, err := faults.Load(*dir)
	if err != nil {
		return err
	}
	if scenarios, err = faults.Pick(scenarios, *only); err != nil {
		return err
	}
	for _, s := range scenarios {
		if _, err := output("kubectl", "--kubeconfig", kc, "apply", "-f", filepath.Join(*dir, s.Name, "manifest.yaml")); err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
	}
	fmt.Fprintf(os.Stderr, "applied %d scenarios to %s; letting them run for %s\n", len(scenarios), ctxName, *settle)
	time.Sleep(*settle)

	env := append(os.Environ(), "KUBECONFIG="+kc, "NO_COLOR=1")
	timings := map[string]map[string]float64{}
	var mu sync.Mutex // guards timings: k8sgpt's runs finish on their own goroutines
	record := func(tool, ns string, d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		if timings[tool] == nil {
			timings[tool] = map[string]float64{}
		}
		timings[tool][ns] = d.Seconds()
	}
	// The timings are written after every scenario, and each scenario is a line in the log, so a run that is cut off
	// still shows how far it got and where the time went.
	saveTimings := func() error {
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.MarshalIndent(timings, "", "  ")
		return os.WriteFile(filepath.Join(*out, "results", "timings.json"), append(b, '\n'), 0o644)
	}
	// k8sgpt runs beside the loop, a few namespaces at a time. On a cluster with many admission webhooks (Kueue
	// brings dozens) one run takes over 16 seconds, nearly all of it waiting on its own client's rate limit, and one
	// after another the suite would take two hours. Each run is still timed by itself.
	var gpt sync.WaitGroup
	gptSlots := make(chan struct{}, *k8sgptParallel)
	started := time.Now()
	var done atomic.Int64
	// Most of a read is the wait for kubectl to start and for the API server, so two at once take little more time each.
	err = each(len(scenarios), *kdParallel, func(i int) error {
		s := scenarios[i]
		ns := s.Namespace
		// kube-diagnose reads the namespace once, into a recording, and diagnoses the recording: the committed result
		// is then of the committed recording, read at one moment, and the cluster is asked half as much. Its time is
		// the whole of it, the read and the diagnosis.
		snap := filepath.Join(*out, "snapshots", ns+".snapshot.json.gz")
		result := filepath.Join(*out, "results", "kube-diagnose", ns+".json")
		os.MkdirAll(filepath.Dir(snap), 0o755)
		rd, err := capture(env, "", *kd, "record", "-n", ns, "-o", snap)
		var dd time.Duration
		if err != nil {
			os.MkdirAll(filepath.Dir(result), 0o755)
			os.WriteFile(strings.TrimSuffix(result, ".json")+".err", []byte(err.Error()+"\n"), 0o644)
			report("kube-diagnose record", ns, err)
		} else {
			dd, err = capture(env, result, *kd, "--snapshot", snap, "-o", "json")
			report("kube-diagnose", ns, err)
		}
		record("kube-diagnose", ns, rd+dd)
		line := fmt.Sprintf("%d/%d %s: kube-diagnose %.1fs (read %.1fs, diagnosis %.1fs)", done.Add(1), len(scenarios), s.Name, (rd + dd).Seconds(), rd.Seconds(), dd.Seconds())
		if *k8sgpt != "" {
			gptSlots <- struct{}{} // waits here when k8sgpt has fallen that far behind, so the two tools look at a namespace close together
			gpt.Add(1)
			go func() {
				defer gpt.Done()
				defer func() { <-gptSlots }()
				d, err := capture(env, filepath.Join(*out, "results", "k8sgpt", ns+".json"), *k8sgpt,
					"analyze", "--namespace", ns, "--output", "json", "--kubeconfig", kc)
				record("k8sgpt", ns, d)
				report("k8sgpt", ns, err)
			}()
		}
		if *holmes != "" {
			q := fmt.Sprintf("Something is broken in Kubernetes namespace %s. Investigate it and state the root cause.", ns)
			a := []string{"ask", q, "--no-interactive"}
			if *holmesModel != "" {
				a = append(a, "--model", *holmesModel)
			}
			d, err := capture(env, filepath.Join(*out, "results", "holmesgpt", ns+".txt"), *holmes, a...)
			record("holmesgpt", ns, d)
			report("holmesgpt", ns, err)
			line += fmt.Sprintf(", holmesgpt %.1fs", d.Seconds())
		}
		fmt.Fprintf(os.Stderr, "%s (%s elapsed)\n", line, time.Since(started).Round(time.Second))
		return saveTimings()
	})
	gpt.Wait()
	if err != nil {
		return err
	}
	if *k8sgpt != "" {
		mu.Lock()
		var total float64
		for _, d := range timings["k8sgpt"] {
			total += d
		}
		n := len(timings["k8sgpt"])
		mu.Unlock()
		if n > 0 {
			fmt.Fprintf(os.Stderr, "k8sgpt: %d runs, %.1fs each on average, %d at a time (%s elapsed)\n", n, total/float64(n), *k8sgptParallel, time.Since(started).Round(time.Second))
		}
	}
	return saveTimings()
}

// each calls do for 0 to n-1, in that order and at most parallel at once, and returns the first error. After an error
// it starts no more, and waits for those under way.
func each(n, parallel int, do func(i int) error) error {
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first error
	slots := make(chan struct{}, parallel)
	for i := range n {
		slots <- struct{}{}
		mu.Lock()
		failed := first != nil
		mu.Unlock()
		if failed {
			break
		}
		wg.Go(func() {
			defer func() { <-slots }()
			if err := do(i); err != nil {
				mu.Lock()
				defer mu.Unlock()
				if first == nil {
					first = err
				}
			}
		})
	}
	wg.Wait()
	return first
}

// capture runs a tool and writes its stdout to path; on failure it writes path's .err twin instead, which the
// scorer reads as a failed run. kube-diagnose exits 1 only with --fail-on, so any non-zero exit is a failure.
func capture(env []string, path, bin string, args ...string) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	d := time.Since(start)
	if path == "" {
		if err != nil {
			return d, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return d, nil
	}
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err != nil {
		msg := fmt.Sprintf("%v\n%s", err, stderr.String())
		os.WriteFile(strings.TrimSuffix(path, filepath.Ext(path))+".err", []byte(msg), 0o644)
		return d, fmt.Errorf("%w: %s", err, firstLine(stderr.String()))
	}
	return d, os.WriteFile(path, stdout.Bytes(), 0o644)
}

func report(tool, ns string, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s on %s failed: %v\n", tool, ns, err)
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func output(bin string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %v: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func score(args []string) error {
	fs := flag.NewFlagSet("score", flag.ExitOnError)
	dir := fs.String("faults", "faults", "directory of scenarios")
	results := fs.String("results", ".faults/results", "directory of tool outputs from faultsuite run")
	md := fs.String("markdown", "", "also write the Markdown table here")
	js := fs.String("json", "", "also write the scored results as JSON here")
	only := fs.String("only", "", "score only these scenarios, as run --only takes them (default: all)")
	snapshots := fs.String("snapshots", "", "directory of recordings from faultsuite run; checks that each healthy control was healthy")
	requireClean := fs.Bool("require-clean", false, "fail when kube-diagnose reports anything on a healthy control, or did not run on one")
	maxMissed := fs.Int("max-missed", -1, "fail when kube-diagnose does not name the cause of more faults than this (default: no limit)")
	fs.Parse(args)
	scenarios, err := faults.Load(*dir)
	if err != nil {
		return err
	}
	if scenarios, err = faults.Pick(scenarios, *only); err != nil {
		return err
	}
	r, err := faults.Score(scenarios, *results)
	if err != nil {
		return err
	}
	text := faults.Markdown(r)
	fmt.Print(text)
	if *md != "" {
		if err := os.WriteFile(*md, []byte(text), 0o644); err != nil {
			return err
		}
	}
	if *js != "" {
		b, _ := json.MarshalIndent(r, "", "  ")
		if err := os.WriteFile(*js, append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	if *snapshots != "" {
		if err := settled(scenarios, *snapshots); err != nil {
			return err
		}
	}
	if t := r.Totals["kube-diagnose"]; *requireClean && t.HealthyClean != t.HealthyTotal {
		return fmt.Errorf("kube-diagnose was clean on %d of %d healthy namespaces; every one must be", t.HealthyClean, t.HealthyTotal)
	}
	if missed := faults.Missed(r); *maxMissed >= 0 && len(missed) > *maxMissed {
		return fmt.Errorf("kube-diagnose did not name the cause of %d faults, and %d are allowed:\n  %s", len(missed), *maxMissed, strings.Join(missed, "\n  "))
	}
	return nil
}

// settled fails when a healthy control was not healthy in its recording: then the control is at fault, not the tool
// that reported something on it, and a tool that reported nothing has not earned it.
func settled(scenarios []faults.Scenario, dir string) error {
	var bad []string
	for _, s := range scenarios {
		if !s.Healthy() {
			continue
		}
		snap, err := snapshot.Read(filepath.Join(dir, s.Namespace+".snapshot.json.gz"))
		if err != nil {
			return err
		}
		bad = append(bad, faults.Unsettled(snap)...)
	}
	if len(bad) > 0 {
		return fmt.Errorf("healthy controls that were not healthy when read:\n  %s", strings.Join(bad, "\n  "))
	}
	return nil
}
