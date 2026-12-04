package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// meshed adds Istio's injected containers to a pod: istio-init first, and istio-proxy as an app container.
func meshed(p *kube.Pod) {
	p.Spec.InitContainers = append([]kube.Container{{Name: "istio-init", Image: "docker.io/istio/proxyv2:1.28.0"}}, p.Spec.InitContainers...)
	p.Spec.Containers = append(p.Spec.Containers, kube.Container{Name: "istio-proxy", Image: "docker.io/istio/proxyv2:1.28.0"})
}

func initWaitsForDB(log ...string) (*snapshot.Snapshot, *kube.Pod) {
	s := snap()
	p := pod("web", "")
	p.Spec.InitContainers = []kube.Container{{Name: "wait-db", Image: "registry.example.com/shop/migrate:3"}}
	p.Status.Phase = "Pending"
	notReady(&p)
	p.Status.InitContainerStatuses = []kube.ContainerStatus{{Name: "wait-db", RestartCount: 4,
		State:                kube.ContainerState{Waiting: &kube.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		LastTerminationState: kube.ContainerState{Terminated: &kube.ContainerStateTerminated{ExitCode: 1, Reason: "Error"}}}}
	p.Status.ContainerStatuses[0].State = kube.ContainerState{Waiting: &kube.ContainerStateWaiting{Reason: "PodInitializing"}}
	meshed(&p)
	s.Pods = []kube.Pod{p}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "wait-db", Previous: true, Lines: log}}
	return s, &s.Pods[0]
}

func TestMeshRedirectsAnInitContainersTraffic(t *testing.T) {
	s, p := initWaitsForDB(`migrate: dial tcp 10.96.40.2:5432: connect: connection refused`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD385", "Pod shop/web", "init container wait-db exits because its connection to 10.96.40.2:5432 is refused",
		"in the Istio mesh", "istio-proxy is an app container, which starts only after every init container has finished")
	if !strings.Contains(f.Fix, "UID 1337") || !strings.Contains(f.Fix, "excludeOutboundIPRanges") {
		t.Errorf("fix %q", f.Fix)
	}

	// Run as the proxy's user, it is left out of the redirection.
	uid := int64(1337)
	p.Spec.InitContainers[1].SecurityContext = &kube.SecurityContext{RunAsUser: &uid}
	if f := only(t, Diagnose(s)); f.Rule == "KD385" {
		t.Errorf("blamed the mesh for a container it does not redirect: %s", f.Cause)
	}
	p.Spec.InitContainers[1].SecurityContext = nil

	// A native sidecar proxy declared before it already runs; declared after, it does not.
	p.Spec.Containers = p.Spec.Containers[:1]
	sidecar := kube.Container{Name: "istio-proxy", RestartPolicy: "Always"}
	p.Spec.InitContainers = []kube.Container{p.Spec.InitContainers[0], sidecar, p.Spec.InitContainers[1]}
	if f := only(t, Diagnose(s)); f.Rule == "KD385" {
		t.Errorf("blamed a proxy that starts first: %s", f.Cause)
	}
	p.Spec.InitContainers = []kube.Container{p.Spec.InitContainers[0], p.Spec.InitContainers[2], sidecar}
	expect(t, only(t, Diagnose(s)), "KD385", "Pod shop/web", "a native sidecar declared after it")

	// Linkerd, with a timeout.
	p.Spec.InitContainers = []kube.Container{{Name: "linkerd-init"}, {Name: "wait-db"}}
	p.Spec.Containers = []kube.Container{p.Spec.Containers[0], {Name: "linkerd-proxy"}}
	s.Logs[0].Lines = []string{"Connecting to db (10.96.40.2:5432)", "wget: download timed out"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD385", "Pod shop/web", "Linkerd mesh", "linkerd-proxy")
	if !strings.Contains(f.Fix, "config.linkerd.io/skip-outbound-ports") {
		t.Errorf("fix %q", f.Fix)
	}

	// Outside a mesh, the same failure is not the mesh's.
	p.Spec.InitContainers, p.Spec.Containers = []kube.Container{{Name: "wait-db"}}, p.Spec.Containers[:1]
	if f := only(t, Diagnose(s)); f.Rule == "KD385" {
		t.Errorf("blamed a mesh the pod is not in: %s", f.Cause)
	}
}

func TestMeshMutualTLSDropsACallerOutsideIt(t *testing.T) {
	s := limitApp(`Get "http://payments/charge": read tcp 10.244.1.7:48812->10.96.8.20:80: read: connection reset by peer`)
	svc := service("payments", map[string]string{"app": "payments"}, port(8080))
	svc.Spec.ClusterIP = "10.96.8.20"
	backend := pod("payments-1", "")
	backend.Metadata.Labels = map[string]string{"app": "payments"}
	meshed(&backend)
	s.Pods = append(s.Pods, backend)
	s.Services = []kube.Service{svc}
	s.EndpointSlices = []kube.EndpointSlice{slice("payments", 1)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD335", "Deployment shop/web", "Service payments", "istio-proxy", "mutual TLS")

	// busybox names the host on its Connecting line; requests in its own message.
	s.Logs[0].Lines = []string{"Connecting to payments (10.96.8.20:80)", "wget: error getting response: Connection reset by peer"}
	expect(t, only(t, Diagnose(s)), "KD335", "Deployment shop/web", "Service payments")
	s.Logs[0].Lines = []string{"requests.exceptions.ConnectionError: HTTPConnectionPool(host='payments', port=80): Max retries exceeded with url: /charge (Caused by ProtocolError('Connection aborted.', ConnectionResetError(104, 'Connection reset by peer')))"}
	expect(t, only(t, Diagnose(s)), "KD335", "Deployment shop/web", "Service payments")

	// A caller in the mesh, or a backend outside it, is not this rule.
	meshed(&s.Pods[0])
	if f := only(t, Diagnose(s)); f.Rule == "KD335" {
		t.Errorf("blamed mTLS for a caller with a proxy: %s", f.Cause)
	}
	s.Pods[0].Spec.InitContainers, s.Pods[0].Spec.Containers = nil, s.Pods[0].Spec.Containers[:1]
	s.Pods[1].Spec.Containers = s.Pods[1].Spec.Containers[:1]
	if f := only(t, Diagnose(s)); f.Rule == "KD335" {
		t.Errorf("blamed mTLS for a backend outside the mesh: %s", f.Cause)
	}
}

func TestMeshProxyGetsNoConfigurationFromItsControlPlane(t *testing.T) {
	s := snap()
	p := pod("web-1", "web")
	meshed(&p)
	p.Status.Conditions[1].Status = "False"
	p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, kube.ContainerStatus{Name: "istio-proxy",
		State: kube.ContainerState{Running: &kube.ContainerStateRunning{StartedAt: t0}}})
	s.Pods = []kube.Pod{p}
	s.Events = []kube.Event{event("Pod", p.Metadata.Name, "Unhealthy", "Readiness probe failed: HTTP probe failed with statuscode: 503", time.Minute)}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "istio-proxy", Lines: []string{
		`2026-12-04T08:01:02.000000Z	warn	xds-grpc	connection error: desc = "transport: Error while dialing: dial tcp 10.96.200.10:15012: i/o timeout"`,
		"2026-12-04T08:01:05.000000Z	warn	Envoy proxy is NOT ready: config not received from XDS server (check Istiod logs) (is Istiod running?): cds updates: 0 successful, 0 rejected; lds updates: 0 successful, 0 rejected",
	}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD387", "ReplicaSet shop/web-rs", "container istio-proxy never becomes ready", "no configuration from istiod", "its connection to istiod fails")
	if !strings.Contains(f.Fix, "15012") {
		t.Errorf("fix %q", f.Fix)
	}
	// A proxy that is ready, or one not ready for another reason, is not this rule.
	s.Logs[0].Lines = []string{"Envoy proxy is NOT ready: server is not live, current state is: PRE_INITIALIZING"}
	if f := only(t, Diagnose(s)); f.Rule == "KD387" {
		t.Errorf("blamed istiod for another not-ready state: %s", f.Cause)
	}
}
