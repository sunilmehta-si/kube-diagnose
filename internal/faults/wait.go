package faults

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// WatchedKinds are what a Watch reads: everything whose status says how far a scenario has come, and the events.
var WatchedKinds = []string{"namespaces", "pods", "events", "deployments.apps", "statefulsets.apps", "daemonsets.apps", "jobs.batch", "cronjobs.batch",
	"persistentvolumeclaims", "horizontalpodautoscalers.autoscaling", "poddisruptionbudgets.policy",
	"scaledobjects.keda.sh", "scaledjobs.keda.sh", "certificates.cert-manager.io", "externalsecrets.external-secrets.io", "workloads.kueue.x-k8s.io"}

// Watch tells when each scenario has settled, so that no tool looks at one that is still starting. It is given the
// scenarios' names and the cluster's own objects, and never a scenario's expect.json: it does not know what a fault
// should come to look like, only whether anything new still happens.
//
// A scenario is settled once nothing new has happened in its namespace for the quiet time, and none of its pods still
// waits for an image or a volume without a complaint. New is what has not been seen there before: a container's third
// crash, a CronJob's next run and a probe's next failure repeat what the namespace has shown. A healthy control must
// also be healthy, by the same check that judges its recording.
//
// Time in which the machine was busy does not count as quiet. On a machine with no time to spare a program that fails
// in a second may take minutes to do so, and looks until then like one that works.
type Watch struct {
	quiet time.Duration
	names []string
	ns    map[string]*watched // by namespace
}

type watched struct {
	control bool
	seen    map[string]bool
	calm    time.Duration // how long, without the busy time, nothing new has happened
	last    string        // the newest thing to happen
	settled bool
	why     string // what it waits for, when it has not settled
}

// NewWatch watches the named scenarios.
func NewWatch(names []string, quiet time.Duration) *Watch {
	w := &Watch{quiet: quiet, names: names, ns: map[string]*watched{}}
	for _, n := range names {
		w.ns["kd-"+n] = &watched{control: IsControl(n), seen: map[string]bool{}, why: "nothing was read of it"}
	}
	return w
}

// object is as much of any object as a Watch looks at.
type object struct {
	Kind     string          `json:"kind"`
	Metadata kube.ObjectMeta `json:"metadata"`
	Status   struct {
		Phase      string           `json:"phase"`
		Conditions []kube.Condition `json:"conditions"`
	} `json:"status"`
}

// Observe takes one reading of the cluster, made elapsed after the one before.
func (w *Watch) Observe(items []json.RawMessage, elapsed time.Duration, busy bool) error {
	now := map[string]*snapshot.Snapshot{}
	facts := map[string][]string{}
	complained := map[string]bool{} // namespace/pod with a Warning event, other than that it could not be scheduled
	for ns := range w.ns {
		now[ns] = &snapshot.Snapshot{}
	}
	for _, raw := range items {
		var o object
		if err := json.Unmarshal(raw, &o); err != nil {
			return err
		}
		ns := o.Metadata.Namespace
		if o.Kind == "Namespace" {
			ns = o.Metadata.Name
		}
		s := now[ns]
		if s == nil {
			continue
		}
		name := o.Kind + " " + stableName(o.Metadata.Name)
		if o.Kind == "Event" {
			var e kube.Event
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			facts[ns] = append(facts[ns], fmt.Sprintf("%s %s: event %s", e.InvolvedObject.Kind, stableName(e.InvolvedObject.Name), e.Reason))
			if e.Type == "Warning" && e.Reason != "FailedScheduling" {
				complained[ns+"/"+e.InvolvedObject.Name] = true
			}
			continue
		}
		facts[ns] = append(facts[ns], name+": is there")
		if o.Metadata.DeletionTimestamp != nil {
			facts[ns] = append(facts[ns], name+": is being deleted")
		}
		if o.Status.Phase != "" {
			facts[ns] = append(facts[ns], name+": is "+o.Status.Phase)
		}
		for _, c := range o.Status.Conditions {
			facts[ns] = append(facts[ns], fmt.Sprintf("%s: %s=%s %s", name, c.Type, c.Status, c.Reason))
		}
		if err := addTo(s, o.Kind, raw); err != nil {
			return fmt.Errorf("%s in %s: %w", name, ns, err)
		}
	}
	for ns, x := range w.ns {
		s := now[ns]
		for _, p := range s.Pods {
			facts[ns] = append(facts[ns], containerFacts(p)...)
		}
		if !busy {
			x.calm += elapsed
		}
		for _, f := range facts[ns] {
			if !x.seen[f] {
				x.seen[f], x.calm, x.last = true, 0, f
			}
		}
		x.judge(s, func(p kube.Pod) bool { return complained[ns+"/"+p.Metadata.Name] }, w.quiet)
	}
	return nil
}

// judge decides whether the scenario has settled. A fault that has once settled stays so; a control has to be healthy
// at every reading, and so at the last.
func (x *watched) judge(s *snapshot.Snapshot, complained func(kube.Pod) bool, quiet time.Duration) {
	if x.settled && !x.control {
		return
	}
	x.settled, x.why = false, ""
	for _, p := range s.Pods {
		if c := starting(p); c != "" && !complained(p) {
			x.why = fmt.Sprintf("Pod %s: %s", p.Metadata.Name, c)
			return
		}
	}
	if x.control {
		if bad := Unsettled(s); len(bad) > 0 {
			x.why = "not healthy: " + strings.Join(bad, "; ")
			return
		}
	}
	if x.calm < quiet {
		x.why = fmt.Sprintf("quiet for %s of %s since %s", x.calm.Round(time.Second), quiet, x.last)
		return
	}
	x.settled = true
}

// Waiting lists the scenarios that have not settled, and what each waits for.
func (w *Watch) Waiting() map[string]string {
	out := map[string]string{}
	for _, n := range w.names {
		if x := w.ns["kd-"+n]; !x.settled {
			out[n] = x.why
		}
	}
	return out
}

// starting says what a pod still waits for before its containers run, or "" when it is past that, or is held up by
// something that its status already names.
func starting(p kube.Pod) string {
	if p.Status.Phase != "Pending" || p.Metadata.DeletionTimestamp != nil {
		return ""
	}
	scheduled, ok := kube.FindCondition(p.Status.Conditions, "PodScheduled")
	if !ok {
		return "the scheduler has not looked at it"
	}
	if scheduled.Status != "True" {
		return ""
	}
	if len(p.Status.ContainerStatuses) == 0 && len(p.Status.InitContainerStatuses) == 0 {
		return "the kubelet has not started it"
	}
	for _, c := range p.Status.InitContainerStatuses {
		if t := c.State.Terminated; t != nil && t.ExitCode == 0 || c.State.Running != nil && p.IsSidecar(c.Name) {
			continue
		}
		// The containers after this one wait for it, and it is running, has failed, or is itself still to be made.
		return creating(c)
	}
	for _, c := range p.Status.ContainerStatuses {
		if why := creating(c); why != "" {
			return why
		}
	}
	return ""
}

func creating(c kube.ContainerStatus) string {
	if w := c.State.Waiting; w != nil && (w.Reason == "ContainerCreating" || w.Reason == "PodInitializing") {
		return fmt.Sprintf("container %s is %s", c.Name, w.Reason)
	}
	return ""
}

// containerFacts are the states the pod's containers are in and were last in. Crashes count up to the third: by then a
// container is seen to be crashing again and again.
func containerFacts(p kube.Pod) []string {
	var out []string
	pod := "Pod " + stableName(p.Metadata.Name)
	for _, list := range [][]kube.ContainerStatus{p.Status.InitContainerStatuses, p.Status.ContainerStatuses} {
		for _, c := range list {
			say := func(format string, a ...any) { out = append(out, pod+" "+c.Name+": "+fmt.Sprintf(format, a...)) }
			switch {
			case c.State.Waiting != nil:
				say("waiting, %s", c.State.Waiting.Reason)
			case c.State.Running != nil:
				say("running, ready=%t", c.Ready)
			case c.State.Terminated != nil:
				say("exited, %s %d", c.State.Terminated.Reason, c.State.Terminated.ExitCode)
			}
			if t := c.LastTerminationState.Terminated; t != nil {
				say("had exited, %s %d", t.Reason, t.ExitCode)
			}
			if c.RestartCount > 0 {
				say("restarted %d times", min(c.RestartCount, 3))
			}
		}
	}
	return out
}

var (
	rePodSuffix = regexp.MustCompile(`-[bcdfghjklmnpqrstvwxz2456789]{5}$`) // the characters Kubernetes makes names of
	reRunSuffix = regexp.MustCompile(`-\d{8,}$`)                           // a CronJob's run
)

// stableName takes off a name what a replacement would have different: a pod's random end, and a CronJob's time.
func stableName(name string) string {
	return reRunSuffix.ReplaceAllString(rePodSuffix.ReplaceAllString(name, ""), "")
}

// addTo puts an object where Unsettled looks for its kind.
func addTo(s *snapshot.Snapshot, kind string, raw json.RawMessage) error {
	switch kind {
	case "Pod":
		return decode(raw, &s.Pods)
	case "Deployment", "StatefulSet", "DaemonSet":
		return decode(raw, &s.Workloads)
	case "Job":
		return decode(raw, &s.Jobs)
	case "CronJob":
		return decode(raw, &s.CronJobs)
	case "PersistentVolumeClaim":
		return decode(raw, &s.PVCs)
	case "HorizontalPodAutoscaler":
		return decode(raw, &s.HPAs)
	case "PodDisruptionBudget":
		return decode(raw, &s.PDBs)
	case "ScaledObject":
		return decode(raw, &s.ScaledObjects)
	case "Certificate":
		return decode(raw, &s.Certificates)
	case "ExternalSecret":
		return decode(raw, &s.ExternalSecrets)
	}
	return nil
}

func decode[T any](raw json.RawMessage, to *[]T) error {
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	*to = append(*to, v)
	return nil
}
