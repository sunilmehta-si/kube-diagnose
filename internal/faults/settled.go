package faults

import (
	"fmt"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// Unsettled lists what in a healthy control's recording is not healthy, from the objects' own status and with none of
// the diagnosis rules: a control that is broken, or was read before it had started, would otherwise let a tool that
// sees nothing pass, or blame a tool that is right. Empty means the namespace does what its manifest asks.
func Unsettled(s *snapshot.Snapshot) []string {
	var out []string
	bad := func(r kube.Ref, format string, a ...any) { out = append(out, r.String()+" "+fmt.Sprintf(format, a...)) }
	complete := map[string]bool{}
	for _, j := range s.Jobs {
		if isTrue(j.Status.Conditions, "Complete") {
			complete[j.Metadata.Name] = true
		} else if o, ok := j.Metadata.Controller(); !ok || o.Kind != "CronJob" || isTrue(j.Status.Conditions, "Failed") {
			bad(j.Ref(), "is not complete") // a CronJob's run may be going on as the namespace is read
		}
	}
	for _, p := range s.Pods {
		owner, _ := p.Metadata.Controller()
		switch {
		case p.Metadata.DeletionTimestamp != nil, p.Status.Phase == "Succeeded", owner.Kind == "Job" && complete[owner.Name]:
		case owner.Kind == "Job" && p.Status.Phase != "Failed": // its Job is judged above
		case p.Status.Phase != "Running":
			bad(p.Ref(), "is %s", p.Status.Phase)
		case !isTrue(p.Status.Conditions, "Ready"):
			bad(p.Ref(), "is not ready")
		}
		for _, c := range p.Status.ContainerStatuses {
			if c.RestartCount > 0 {
				bad(p.Ref(), "restarted container %s %d times", c.Name, c.RestartCount)
			}
		}
	}
	for _, w := range s.Workloads {
		if w.Ready() != w.Desired() {
			bad(w.Ref(), "has %d of %d pods ready", w.Ready(), w.Desired())
		}
		if w.Kind == "DaemonSet" && w.Desired() == 0 {
			bad(w.Ref(), "runs on no node")
		}
		if w.Kind == "Deployment" && (w.Status.UpdatedReplicas != w.Desired() || w.Status.Replicas != w.Desired()) {
			bad(w.Ref(), "has not finished its rollout")
		}
	}
	for _, c := range s.CronJobs {
		if c.Status.LastSuccessfulTime == nil {
			bad(c.Ref(), "has had no successful run")
		}
	}
	for _, c := range s.PVCs {
		if c.Status.Phase != "Bound" {
			bad(kube.Ref{Kind: "PersistentVolumeClaim", Namespace: c.Metadata.Namespace, Name: c.Metadata.Name}, "is %s", c.Status.Phase)
		}
	}
	for _, h := range s.HPAs {
		for _, t := range []string{"AbleToScale", "ScalingActive"} {
			if !isTrue(h.Status.Conditions, t) {
				bad(h.Ref(), "is not %s", t)
			}
		}
	}
	for _, o := range s.ScaledObjects {
		if !isTrue(o.Status.Conditions, "Ready") {
			bad(o.Ref(), "is not Ready")
		}
	}
	for _, c := range s.Certificates {
		if !isTrue(c.Status.Conditions, "Ready") {
			bad(c.Ref(), "is not Ready")
		}
	}
	for _, e := range s.ExternalSecrets {
		if !isTrue(e.Status.Conditions, "Ready") {
			bad(e.Ref(), "is not Ready")
		}
	}
	for _, b := range s.PDBs {
		if b.Status.ExpectedPods > 0 && b.Status.DisruptionsAllowed == 0 {
			bad(b.Ref(), "allows no disruptions")
		}
	}
	return out
}

func isTrue(cs []kube.Condition, kind string) bool {
	for _, c := range cs {
		if c.Type == kind {
			return c.Status == "True"
		}
	}
	return false
}
