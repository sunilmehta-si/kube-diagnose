package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/faults"
)

// busyBelow is the share of the machine's processors that is idle when it has no time to spare.
const busyBelow = 0.10

// settle waits until every scenario has settled (see faults.Watch), and at most for the maximum. It returns how long
// it waited, and of each scenario that had not settled by then what it was waiting for.
func settle(kubeconfig string, ss []faults.Scenario, quiet, most time.Duration) (time.Duration, map[string]string) {
	names := make([]string, len(ss))
	for i, s := range ss {
		names[i] = s.Name
	}
	w := faults.NewWatch(names, quiet)
	began := time.Now()
	last, before := began, processorTimes()
	nextLine := began
	for {
		items, err := watchedObjects(kubeconfig)
		now, after := time.Now(), processorTimes()
		idle, known := idleShare(before, after)
		if err == nil {
			err = w.Observe(items, now.Sub(last), known && idle < busyBelow)
			last, before = now, after // of a reading that failed, the next one covers the time
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "faultsuite: reading the cluster while it settles:", firstLine(err.Error()))
		}
		waiting, waited := w.Waiting(), now.Sub(began)
		machine := "unknown"
		if known {
			machine = fmt.Sprintf("%.0f%% idle", 100*idle)
		}
		if len(waiting) == 0 || waited >= most {
			fmt.Fprintf(os.Stderr, "%d of %d scenarios settled in %s (processors %s)\n", len(ss)-len(waiting), len(ss), waited.Round(time.Second), machine)
			for _, n := range slices.Sorted(maps.Keys(waiting)) {
				fmt.Fprintf(os.Stderr, "not settled after the maximum of %s: %s: %s\n", most, n, waiting[n])
			}
			return waited, waiting
		}
		if !now.Before(nextLine) {
			fmt.Fprintf(os.Stderr, "%d of %d scenarios settled after %s (processors %s%s)\n", len(ss)-len(waiting), len(ss), waited.Round(time.Second), machine, pressure())
			nextLine = now.Add(30 * time.Second)
		}
		time.Sleep(10 * time.Second)
	}
}

// watchedObjects reads what a Watch looks at, in every namespace at once.
func watchedObjects(kubeconfig string) ([]json.RawMessage, error) {
	out, err := output("kubectl", "--kubeconfig", kubeconfig, "--request-timeout", "60s", "get", strings.Join(faults.WatchedKinds, ","), "-A", "-o", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []json.RawMessage `json:"items"`
	}
	return list.Items, json.Unmarshal([]byte(out), &list)
}

// processorTimes reads from /proc/stat how long the machine's processors have been idle, and how long in all. kind's
// nodes are containers, so the machine's are theirs. Elsewhere than on Linux it returns zeros, which say nothing.
func processorTimes() [2]float64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return [2]float64{}
	}
	return parseProcessorTimes(string(b))
}

// parseProcessorTimes takes the first line, of all processors together: user, nice, system, idle, iowait, irq,
// softirq, steal, and then guest times that user already holds. Waiting for a disk is not idle here.
func parseProcessorTimes(stat string) [2]float64 {
	f := strings.Fields(firstLine(stat))
	if len(f) < 9 || f[0] != "cpu" {
		return [2]float64{}
	}
	var t [2]float64
	for i, v := range f[1:9] {
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return [2]float64{}
		}
		if i == 3 {
			t[0] = n
		}
		t[1] += n
	}
	return t
}

func idleShare(before, after [2]float64) (float64, bool) {
	all := after[1] - before[1]
	if before[1] == 0 || all <= 0 {
		return 0, false
	}
	return (after[0] - before[0]) / all, true
}

// pressure is how much of the last minute something stood still for want of a processor, the disk or memory, where
// the kernel keeps count (/proc/pressure). It is for the log: it says why a run was slow.
func pressure() string {
	var out string
	for _, what := range []string{"cpu", "io", "memory"} {
		b, err := os.ReadFile("/proc/pressure/" + what)
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(firstLine(string(b))) {
			if v, ok := strings.CutPrefix(f, "avg60="); ok {
				out += ", " + what + " pressure " + v + "%"
			}
		}
	}
	return out
}
