package diagnose

import (
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func TestLocalTrafficPolicyDropsCallsFromNodesWithoutAPod(t *testing.T) {
	build := func() *snapshot.Snapshot {
		s := snap()
		deployment(s, "web", 1, 0)
		p := pod("web-rs-a", "web")
		crashed(&p, 1, "Error", 3)
		cache := pod("cache-x", "")
		cache.Metadata.Labels = map[string]string{"app": "cache"}
		cache.Spec.NodeName = "node-2"
		cache.Spec.Containers[0].Ports = []kube.ContainerPort{{Name: "redis", ContainerPort: 6379}}
		s.Pods = []kube.Pod{p, cache}
		svc := service("cache", map[string]string{"app": "cache"}, kube.IntOrString{Int: 6379})
		svc.Spec.Ports[0].Port = 6379
		svc.Spec.ClusterIP = "10.96.7.7"
		svc.Spec.InternalTrafficPolicy = "Local"
		s.Services = []kube.Service{svc}
		s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true,
			Lines: []string{"dial tcp 10.96.7.7:6379: i/o timeout"}}}
		return s
	}
	f := only(t, Diagnose(build()))
	expect(t, f, "KD383", "Deployment shop/web", "connection to Service cache times out",
		"internalTrafficPolicy: Local", "node node-1 has none (they run on node-2), so kube-proxy drops it")

	// With a pod of the Service on the caller's node, or with policy Cluster, the policy explains nothing.
	s := build()
	s.Pods[1].Spec.NodeName = "node-1"
	if f := only(t, Diagnose(s)); f.Rule == "KD383" {
		t.Errorf("local pod: %s", f.Cause)
	}
	s = build()
	s.Services[0].Spec.InternalTrafficPolicy = "Cluster"
	if f := only(t, Diagnose(s)); f.Rule == "KD383" {
		t.Errorf("policy Cluster: %s", f.Cause)
	}
}
