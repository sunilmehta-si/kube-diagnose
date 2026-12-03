package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestIndexedJobNamesTheFailedIndexes(t *testing.T) {
	s := snap()
	var j kube.Job
	j.Metadata = kube.ObjectMeta{Name: "shard", Namespace: "shop"}
	zero, failed := int32(0), "1"
	j.Spec.CompletionMode, j.Spec.BackoffLimitPerIndex = "Indexed", &zero
	j.Status.FailedIndexes = &failed
	s.Jobs = []kube.Job{j}
	p := pod("shard-1-x2k9p", "")
	p.Metadata.OwnerReferences = []kube.OwnerReference{{Kind: "Job", Name: "shard", Controller: yes()}}
	p.Metadata.Annotations = map[string]string{"batch.kubernetes.io/job-completion-index": "1"}
	p.Status.Phase = "Failed"
	p.Status.ContainerStatuses = []kube.ContainerStatus{{Name: "web", State: kube.ContainerState{Terminated: &kube.ContainerStateTerminated{ExitCode: 3, Reason: "Error"}}}}
	s.Pods = []kube.Pod{p}
	f := only(t, Diagnose(s))
	expect(t, f, "KD110", "Job shop/shard", "exited with code 3",
		"Job shard gives each index its own retries (backoffLimitPerIndex 0), and index 1, this pod's, used them up (failed indexes: 1), and the Job runs the other indexes on and then fails")

	s.Jobs[0].Status.Conditions = []kube.Condition{{Type: "Failed", Status: "True", Reason: "FailedIndexes", Message: "Job has failed indexes"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD110", "Job shop/shard", "so the Job failed (FailedIndexes) once the other indexes ended")
	if e := f.Evidence[len(f.Evidence)-1]; e.What != "Job's failed indexes: 1" {
		t.Errorf("evidence %+v", e)
	}

	// An Indexed Job without retries per index counts failures for the whole Job: nothing about indexes.
	s.Jobs[0].Spec.BackoffLimitPerIndex = nil
	if f := only(t, Diagnose(s)); strings.Contains(f.Cause, "index") {
		t.Errorf("cause %q", f.Cause)
	}
}
