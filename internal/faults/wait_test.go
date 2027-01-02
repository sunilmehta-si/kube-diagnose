package faults

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func raws(objects ...string) []json.RawMessage {
	var out []json.RawMessage
	for _, o := range objects {
		out = append(out, json.RawMessage(o))
	}
	return out
}

// podJSON is a scheduled pod with one container.
func podJSON(ns, name, phase, state, last string, restarts int, ready bool) string {
	return fmt.Sprintf(`{"kind":"Pod","metadata":{"name":%q,"namespace":%q},"status":{"phase":%q,
		"conditions":[{"type":"PodScheduled","status":"True"},{"type":"Ready","status":"%s"}],
		"containerStatuses":[{"name":"app","ready":%t,"restartCount":%d,"state":%s,"lastState":%s}]}}`,
		name, ns, phase, map[bool]string{true: "True", false: "False"}[ready], ready, restarts, state, last)
}

const (
	isCreating = `{"waiting":{"reason":"ContainerCreating"}}`
	isBackOff  = `{"waiting":{"reason":"CrashLoopBackOff"}}`
	isRunning  = `{"running":{}}`
	hadFailed  = `{"terminated":{"reason":"Error","exitCode":1}}`
)

func observe(t *testing.T, w *Watch, busy bool, objects ...string) map[string]string {
	t.Helper()
	if err := w.Observe(raws(objects...), 30*time.Second, busy); err != nil {
		t.Fatal(err)
	}
	return w.Waiting()
}

func TestWatchWaitsForACrashLoopToShowItself(t *testing.T) {
	w := NewWatch([]string{"crash"}, time.Minute)
	seen := []string{
		podJSON("kd-crash", "web-7c9f-bcdfg", "Pending", isCreating, "{}", 0, false), // pulls its image
		podJSON("kd-crash", "web-7c9f-bcdfg", "Running", isRunning, "{}", 0, true),
		podJSON("kd-crash", "web-7c9f-bcdfg", "Running", isBackOff, hadFailed, 1, false),
		podJSON("kd-crash", "web-7c9f-bcdfg", "Running", isBackOff, hadFailed, 2, false),
		podJSON("kd-crash", "web-7c9f-bcdfg", "Running", isBackOff, hadFailed, 3, false),
		podJSON("kd-crash", "web-7c9f-bcdfg", "Running", isRunning, hadFailed, 3, false),
		podJSON("kd-crash", "web-7c9f-bcdfg", "Running", isBackOff, hadFailed, 4, false),
	}
	for i, o := range seen {
		if len(observe(t, w, false, o)) == 0 {
			t.Fatalf("settled at reading %d, while it was still changing", i)
		}
	}
	// A fifth crash, or a pod that took the first one's place, is nothing new.
	if left := observe(t, w, false, podJSON("kd-crash", "web-7c9f-fghjk", "Running", isBackOff, hadFailed, 5, false)); len(left) != 0 {
		t.Errorf("still waiting: %v", left)
	}
	if left := observe(t, w, false, podJSON("kd-crash", "web-7c9f-fghjk", "Failed", isBackOff, hadFailed, 6, false)); len(left) != 0 {
		t.Errorf("a fault that had settled does not go back: %v", left)
	}
}

// TestWatchDoesNotCountBusyTime is what went wrong in run 53291816820: on a machine with no time to spare, programs
// that fail at once had run for minutes without failing, and were read as they were.
func TestWatchDoesNotCountBusyTime(t *testing.T) {
	w := NewWatch([]string{"aws-no-identity"}, time.Minute)
	slow := podJSON("kd-aws-no-identity", "export-1", "Running", isRunning, "{}", 0, true)
	for range 20 {
		if left := observe(t, w, true, slow); len(left) != 1 {
			t.Fatal("settled while the machine was busy")
		}
	}
	observe(t, w, false, slow)
	if left := observe(t, w, false, slow); len(left) != 0 {
		t.Errorf("a minute of quiet on a machine with time to spare: %v", left)
	}
}

func TestWatchWaitsForAnImageUnlessThePodComplains(t *testing.T) {
	w := NewWatch([]string{"pull", "mount"}, time.Minute)
	warning := `{"kind":"Event","type":"Warning","reason":"FailedMount","metadata":{"name":"e","namespace":"kd-mount"},"involvedObject":{"kind":"Pod","name":"web-1"}}`
	late := `{"kind":"Event","type":"Warning","reason":"FailedScheduling","metadata":{"name":"e","namespace":"kd-pull"},"involvedObject":{"kind":"Pod","name":"web-1"}}`
	var left map[string]string
	for range 10 {
		left = observe(t, w, false, podJSON("kd-pull", "web-1", "Pending", isCreating, "{}", 0, false), late,
			podJSON("kd-mount", "web-1", "Pending", isCreating, "{}", 0, false), warning)
	}
	if len(left) != 1 || !strings.Contains(left["pull"], "container app is ContainerCreating") {
		t.Errorf("only the pod that pulls its image is waited for: %v", left)
	}
}

func TestWatchLooksPastAnInitContainer(t *testing.T) {
	pod := func(init string) string {
		return `{"kind":"Pod","metadata":{"name":"web-1","namespace":"kd-init"},"status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"True"}],
			"initContainerStatuses":[{"name":"wait","state":` + init + `}],
			"containerStatuses":[{"name":"app","state":{"waiting":{"reason":"PodInitializing"}}}]}}`
	}
	for init, want := range map[string]int{
		isRunning:  0, // waits for a Service that never answers
		isBackOff:  0,
		isCreating: 1,
		`{"terminated":{"reason":"Completed","exitCode":0}}`: 1, // and now the app's image
	} {
		w := NewWatch([]string{"init"}, time.Minute)
		var left map[string]string
		for range 10 {
			left = observe(t, w, false, pod(init))
		}
		if len(left) != want {
			t.Errorf("init container %s: %v", init, left)
		}
	}
}

func TestWatchHoldsAControlToItsHealth(t *testing.T) {
	w := NewWatch([]string{"healthy-web", "unscheduled", "empty"}, time.Minute)
	pending := `{"kind":"Pod","metadata":{"name":"web-1","namespace":"kd-unscheduled"},"status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable"}]}}`
	notReady := podJSON("kd-healthy-web", "web-1", "Running", isRunning, "{}", 0, false)
	ready := podJSON("kd-healthy-web", "web-1", "Running", isRunning, "{}", 0, true)
	elsewhere := podJSON("kube-system", "dns-1", "Pending", isCreating, "{}", 0, false)
	var left map[string]string
	for range 10 {
		left = observe(t, w, false, notReady, pending, elsewhere)
	}
	if len(left) != 1 || !strings.Contains(left["healthy-web"], "is not ready") {
		t.Errorf("a control that is not ready is waited for, and the other two are as they will stay: %v", left)
	}
	for range 3 {
		left = observe(t, w, false, ready, pending)
	}
	if len(left) != 0 {
		t.Errorf("the control is healthy: %v", left)
	}
	if left = observe(t, w, false, notReady, pending); len(left) != 1 {
		t.Error("a control that is no longer healthy is waited for again")
	}
}

func TestStableName(t *testing.T) {
	for name, want := range map[string]string{
		"web-85dcd7464b-km6jf": "web-85dcd7464b", "db-0": "db-0", "backup-29123456-x7k2p": "backup", "backup-29123456": "backup", "web-redis": "web-redis",
	} {
		if got := stableName(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}
