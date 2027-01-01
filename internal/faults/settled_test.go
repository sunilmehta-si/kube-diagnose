package faults

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// TestUnsettled reads what a control must be from the objects' status, as the API server writes it.
func TestUnsettled(t *testing.T) {
	const (
		ready = `"conditions":[{"type":"Ready","status":"True"}]`
		owned = `"ownerReferences":[{"kind":"Job","name":"j","controller":true}]`
	)
	for _, c := range []struct{ name, snap, want string }{
		{"nothing", `{}`, ""},
		{"a ready pod", `{"pods":[{"metadata":{"name":"p"},"status":{"phase":"Running",` + ready + `}}]}`, ""},
		{"a pod that is not ready", `{"pods":[{"metadata":{"name":"p"},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}]}}]}`, "Pod p is not ready"},
		{"a pod that waits", `{"pods":[{"metadata":{"name":"p"},"status":{"phase":"Pending"}}]}`, "Pod p is Pending"},
		{"a pod that restarted", `{"pods":[{"metadata":{"name":"p"},"status":{"phase":"Running",` + ready + `,"containerStatuses":[{"name":"c","restartCount":2}]}}]}`, "restarted container c 2 times"},
		{"a pod on its way out", `{"pods":[{"metadata":{"name":"p","deletionTimestamp":"2026-12-24T00:00:00Z"},"status":{"phase":"Running"}}]}`, ""},
		{"a complete Job with a failed pod", `{"pods":[{"metadata":{"name":"p",` + owned + `},"status":{"phase":"Failed"}}],"jobs":[{"metadata":{"name":"j"},"status":{"conditions":[{"type":"Complete","status":"True"}]}}]}`, ""},
		{"a Job still at it", `{"pods":[{"metadata":{"name":"p",` + owned + `},"status":{"phase":"Failed"}}],"jobs":[{"metadata":{"name":"j"}}]}`, "Job j is not complete"},
		{"a CronJob's run in progress", `{"jobs":[{"metadata":{"name":"j","ownerReferences":[{"kind":"CronJob","name":"c","controller":true}]}}]}`, ""},
		{"a CronJob that never succeeded", `{"cronJobs":[{"metadata":{"name":"c"}}]}`, "no successful run"},
		{"replicas 0 as asked", `{"workloads":[{"kind":"Deployment","metadata":{"name":"w"},"spec":{"replicas":0}}]}`, ""},
		{"replicas missing", `{"workloads":[{"kind":"Deployment","metadata":{"name":"w"},"spec":{"replicas":2},"status":{"replicas":2,"updatedReplicas":2,"readyReplicas":1}}]}`, "1 of 2 pods ready"},
		{"a rollout under way", `{"workloads":[{"kind":"Deployment","metadata":{"name":"w"},"spec":{"replicas":2},"status":{"replicas":3,"updatedReplicas":1,"readyReplicas":2}}]}`, "has not finished its rollout"},
		{"a DaemonSet with no node", `{"workloads":[{"kind":"DaemonSet","metadata":{"name":"w"}}]}`, "runs on no node"},
		{"an unbound claim", `{"persistentVolumeClaims":[{"metadata":{"name":"v"},"status":{"phase":"Pending"}}]}`, "PersistentVolumeClaim v is Pending"},
		{"an HPA without its metric", `{"horizontalPodAutoscalers":[{"metadata":{"name":"h"},"status":{"conditions":[{"type":"AbleToScale","status":"True"},{"type":"ScalingActive","status":"False"}]}}]}`, "is not ScalingActive"},
		{"a ScaledObject KEDA cannot use", `{"scaledObjects":[{"metadata":{"name":"s"}}]}`, "ScaledObject s is not Ready"},
		{"a Certificate that is issued", `{"certificates":[{"metadata":{"name":"c"},"status":{` + ready + `}}]}`, ""},
		{"a Certificate that is not", `{"certificates":[{"metadata":{"name":"c"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}]}`, "Certificate c is not Ready"},
		{"an ExternalSecret that has synced", `{"externalSecrets":[{"metadata":{"name":"e"},"status":{` + ready + `}}]}`, ""},
		{"an ExternalSecret that has not", `{"externalSecrets":[{"metadata":{"name":"e"}}]}`, "ExternalSecret e is not Ready"},
		{"a budget that blocks a drain", `{"podDisruptionBudgets":[{"metadata":{"name":"b"},"status":{"expectedPods":1}}]}`, "allows no disruptions"},
		{"a budget over no pods", `{"podDisruptionBudgets":[{"metadata":{"name":"b"}}]}`, ""},
	} {
		var s snapshot.Snapshot
		if err := json.Unmarshal([]byte(c.snap), &s); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := strings.Join(Unsettled(&s), "; ")
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
