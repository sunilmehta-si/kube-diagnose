package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// index answers the lookups the rules make: an object by name, the events about an object, the owner of a pod.
type index struct {
	s          *snapshot.Snapshot
	workloads  map[kube.Ref]*kube.Workload
	jobs       map[kube.Ref]*kube.Job
	events     map[kube.Ref][]kube.Event
	configMaps map[nsName]kube.KeySet
	secrets    map[nsName]kube.KeySet
	sas        map[nsName]bool
	pvcs       map[nsName]*kube.PersistentVolumeClaim
	classes    map[string]*kube.StorageClass
	logs       map[logKey]snapshot.Log
	slices     map[nsName][]kube.EndpointSlice
	gaps       map[string]bool
}

type nsName struct{ ns, name string }

type logKey struct {
	ns, pod, container string
}

func newIndex(s *snapshot.Snapshot) *index {
	ix := &index{
		s: s, workloads: map[kube.Ref]*kube.Workload{}, jobs: map[kube.Ref]*kube.Job{}, events: map[kube.Ref][]kube.Event{},
		configMaps: map[nsName]kube.KeySet{}, secrets: map[nsName]kube.KeySet{}, sas: map[nsName]bool{},
		pvcs: map[nsName]*kube.PersistentVolumeClaim{}, classes: map[string]*kube.StorageClass{},
		logs: map[logKey]snapshot.Log{}, slices: map[nsName][]kube.EndpointSlice{}, gaps: map[string]bool{},
	}
	for i := range s.Workloads {
		ix.workloads[s.Workloads[i].Ref()] = &s.Workloads[i]
	}
	for i := range s.Jobs {
		ix.jobs[s.Jobs[i].Ref()] = &s.Jobs[i]
	}
	for _, e := range s.Events {
		// An object with more than ten alike events within ten minutes, each with another text, gets one that says so and
		// repeats the newest text (client-go tools/record). The rules read that text.
		e.Message = strings.TrimPrefix(e.Message, "(combined from similar events): ")
		r := kube.Ref{Kind: e.InvolvedObject.Kind, Namespace: e.InvolvedObject.Namespace, Name: e.InvolvedObject.Name}
		ix.events[r] = append(ix.events[r], e)
	}
	for r := range ix.events {
		evs := ix.events[r]
		sort.SliceStable(evs, func(i, j int) bool { return evs[i].Last().After(evs[j].Last()) }) // newest first
	}
	for _, c := range s.ConfigMaps {
		ix.configMaps[nsName{c.Namespace, c.Name}] = c
	}
	for _, c := range s.Secrets {
		ix.secrets[nsName{c.Namespace, c.Name}] = c
	}
	for _, sa := range s.ServiceAccounts {
		ix.sas[nsName{sa.Metadata.Namespace, sa.Metadata.Name}] = true
	}
	for i := range s.PVCs {
		ix.pvcs[nsName{s.PVCs[i].Metadata.Namespace, s.PVCs[i].Metadata.Name}] = &s.PVCs[i]
	}
	for i := range s.StorageClasses {
		ix.classes[s.StorageClasses[i].Metadata.Name] = &s.StorageClasses[i]
	}
	for _, l := range s.Logs {
		if len(l.Lines) > 0 && kube.NoLog(l.Lines[0]) {
			continue // the kubelet's note that the log is gone, not something the app printed
		}
		k := logKey{l.Pod.Namespace, l.Pod.Name, l.Container}
		if old, ok := ix.logs[k]; !ok || (l.Previous && !old.Previous) {
			ix.logs[k] = l
		}
	}
	for _, e := range s.EndpointSlices {
		k := nsName{e.Metadata.Namespace, e.ServiceName()}
		ix.slices[k] = append(ix.slices[k], e)
	}
	for _, g := range s.Gaps {
		ix.gaps[g.Resource] = true
	}
	return ix
}

// read reports whether the collector could read the resource; a rule that relies on the absence of an object must
// not fire when the list was never read.
func (ix *index) read(resource string) bool { return !ix.gaps[resource] }

// nsRead reports whether the namespace's objects were read: it was asked for, or every namespace was.
func (ix *index) nsRead(ns string) bool {
	return len(ix.s.Namespaces) == 0 || slices.Contains(ix.s.Namespaces, ns)
}

// eventsFor returns the events about an object, newest first, optionally only those with one of the reasons.
func (ix *index) eventsFor(r kube.Ref, reasons ...string) []kube.Event {
	evs := ix.events[r]
	if len(reasons) == 0 {
		return evs
	}
	var out []kube.Event
	for _, e := range evs {
		for _, reason := range reasons {
			if e.Reason == reason {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

// owner walks a pod's controller chain to the object a person edits: ReplicaSet to Deployment, Job to CronJob. A
// bare pod is its own owner.
func (ix *index) owner(p kube.Pod) kube.Ref {
	o, ok := p.Metadata.Controller()
	if !ok {
		return p.Ref()
	}
	ref := kube.Ref{Kind: o.Kind, Namespace: p.Metadata.Namespace, Name: o.Name}
	if o.Kind == "Job" {
		if j, ok := ix.jobs[ref]; ok {
			if c, ok := j.Metadata.Controller(); ok && c.Kind == "CronJob" {
				return kube.Ref{Kind: "CronJob", Namespace: p.Metadata.Namespace, Name: c.Name}
			}
		} else if i := strings.LastIndex(o.Name, "-"); i > 0 && reScheduledJob.MatchString(o.Name[i+1:]) {
			// The Job was deleted after the pods were read; its name is its CronJob's and the time it was due.
			if cj, ok := ix.cronJob(kube.Ref{Kind: "CronJob", Namespace: p.Metadata.Namespace, Name: o.Name[:i]}); ok {
				return cj.Ref()
			}
		}
	}
	if o.Kind == "ReplicaSet" {
		if rs, ok := ix.workloads[ref]; ok {
			if d, ok := rs.Metadata.Controller(); ok && d.Kind == "Deployment" {
				return kube.Ref{Kind: "Deployment", Namespace: p.Metadata.Namespace, Name: d.Name}
			}
		}
	}
	return ref
}

func (ix *index) cronJob(r kube.Ref) (kube.CronJob, bool) {
	for _, cj := range ix.s.CronJobs {
		if r.Kind == "CronJob" && cj.Metadata.Namespace == r.Namespace && cj.Metadata.Name == r.Name {
			return cj, true
		}
	}
	return kube.CronJob{}, false
}

// containerSpec finds a container or init container by name.
func containerSpec(p kube.Pod, name string) (kube.Container, bool) {
	for _, c := range append(append([]kube.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
		if c.Name == name {
			return c, true
		}
	}
	return kube.Container{}, false
}

func isInit(p kube.Pod, name string) bool {
	for _, c := range p.Spec.InitContainers {
		if c.Name == name {
			return true
		}
	}
	return false
}

// ---- kubectl commands that show each kind of evidence ----

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// shellPlain is a word a shell reads as written: what the API server lets most objects be named, and a field selector.
var shellPlain = regexp.MustCompile(`^[A-Za-z0-9_.:/@%+=,-]+$`)

// word is s as one word of a command: itself, or in quotes when a shell would read it otherwise. The API server
// checks the name of a Role, a RoleBinding or their cluster-wide kinds as a path segment only, so one may hold spaces,
// a semicolon or a $(...), and a snapshot file may hold any name at all.
func word(s string) string {
	if s == "" || shellPlain.MatchString(s) {
		return s
	}
	return shq(s)
}

// dataKeysTemplate prints the keys of a Secret or a ConfigMap, one a line, and none of the values.
const dataKeysTemplate = `go-template={{range $k, $v := .data}}{{$k}}{{"\n"}}{{end}}`

// words is ss as words of a command, each quoted where a shell needs it.
func words(ss []string) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = word(s)
	}
	return strings.Join(out, " ")
}

// labelWords is labels as kubectl label takes them, one word each: app=web tier=front.
func labelWords(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	return words(strings.Split(kube.FormatMap(m), ","))
}

// kubectl is a kubectl command, each argument one word of it, quoted where a shell needs it. An empty namespace,
// a cluster-wide object's, takes its -n with it. A rule's command is written with this or with one of the helpers
// below, so that no name goes into a command as it is.
func kubectl(args ...string) string {
	kept := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "-n" && i+1 < len(args) && args[i+1] == "" {
			i++
			continue
		}
		kept = append(kept, args[i])
	}
	return "kubectl " + words(kept)
}

func nsFlag(ns string) string {
	if ns == "" {
		return ""
	}
	return " -n " + word(ns)
}

func cmdEvents(r kube.Ref) string {
	return fmt.Sprintf("kubectl get events%s --field-selector %s", nsFlag(r.Namespace), word("involvedObject.kind="+r.Kind+",involvedObject.name="+r.Name))
}

func cmdContainerState(p kube.Pod, container, field string) string {
	list := "containerStatuses"
	if isInit(p, container) {
		list = "initContainerStatuses"
	}
	return fmt.Sprintf("kubectl get pod %s%s -o jsonpath=%s", word(p.Metadata.Name), nsFlag(p.Metadata.Namespace),
		shq(fmt.Sprintf(`{.status.%s[?(@.name=="%s")].%s}`, list, container, field)))
}

func cmdLogs(p kube.Pod, container string, previous bool) string {
	c := fmt.Sprintf("kubectl logs %s%s -c %s --tail=20", word(p.Metadata.Name), nsFlag(p.Metadata.Namespace), word(container))
	if previous {
		c += " --previous"
	}
	return c
}

func cmdGet(kind, ns, name, jsonpath string) string {
	c := fmt.Sprintf("kubectl get %s %s%s", strings.ToLower(kind), word(name), nsFlag(ns))
	if jsonpath != "" {
		c += " -o jsonpath=" + shq(jsonpath)
	}
	return c
}
