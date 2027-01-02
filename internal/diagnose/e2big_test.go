package diagnose

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func TestEnvironmentTooLargeToStart(t *testing.T) {
	const msg = `failed to create containerd task: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: exec: "/app/server": argument list too long`
	build := func() *kube.Pod {
		p := pod("web-rs-a", "web")
		p.Status.ContainerStatuses[0].State = kube.ContainerState{Waiting: &kube.ContainerStateWaiting{Reason: "CrashLoopBackOff"}}
		p.Status.ContainerStatuses[0].LastTerminationState = kube.ContainerState{Terminated: &kube.ContainerStateTerminated{ExitCode: 128, Reason: "StartError", Message: msg}}
		p.Status.ContainerStatuses[0].RestartCount = 3
		return &p
	}
	s := snap()
	deployment(s, "web", 1, 0)
	p := build()
	p.Spec.Containers[0].EnvFrom = []kube.EnvFromSource{{ConfigMapRef: &kube.NameRef{Name: "feature-flags"}}}
	s.Pods = []kube.Pod{*p}
	f := only(t, Diagnose(s))
	expect(t, f, "KD355", "Deployment shop/web", "exec refused its environment and arguments as too large",
		"the values it takes from every key of ConfigMap feature-flags")

	// Newer releases of runc leave the message in the log, and the container exits with 255.
	last := p.Status.ContainerStatuses[0].LastTerminationState.Terminated
	last.ExitCode, last.Reason, last.Message = 255, "Error", ""
	s.Pods = []kube.Pod{*p}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: []string{"exec /app/server: argument list too long"}}}
	expect(t, only(t, Diagnose(s)), "KD355", "Deployment shop/web", "every key of ConfigMap feature-flags")
	s.Logs[0].Lines = []string{"sh: rm: Argument list too long"} // a command of the script's
	if f := only(t, Diagnose(s)); f.Rule == "KD355" {
		t.Errorf("a shell's command: %s", f.Cause)
	}
	s.Logs = nil

	// A long literal value is named; so are hundreds of Services with service links on.
	p = build()
	p.Spec.Containers[0].Env = []kube.EnvVar{{Name: "CERT_BUNDLE", Value: strings.Repeat("A", 200*1024)}}
	s.Pods = []kube.Pod{*p}
	for i := range 800 {
		s.Services = append(s.Services, service(fmt.Sprintf("svc-%d", i), map[string]string{"app": fmt.Sprint(i)}, kube.IntOrString{Int: 80}))
	}
	f = byRule(t, Diagnose(s), "KD355")
	expect(t, f, "KD355", "Deployment shop/web", "variable CERT_BUNDLE holds 200 KiB",
		"enableServiceLinks is on and the namespace has 800 Services, so Kubernetes adds some 5600 variables (about 218 KiB)")
	if !strings.HasPrefix(f.Fix, "Set enableServiceLinks: false") {
		t.Errorf("fix %q", f.Fix)
	}
	off := false
	s.Pods[0].Spec.EnableServiceLinks = &off
	if f := byRule(t, Diagnose(s), "KD355"); strings.Contains(f.Cause, "enableServiceLinks") {
		t.Errorf("links off: %s", f.Cause)
	}
}

// byRule returns the one finding of a rule (the Services of this test have findings of their own).
func byRule(t *testing.T, r Report, rule string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Rule == rule {
			return f
		}
	}
	t.Fatalf("no %s finding among %d", rule, len(r.Findings))
	return Finding{}
}
