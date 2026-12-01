package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func limitApp(log ...string) *snapshot.Snapshot {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	crashed(&p, 1, "Error", 5)
	s.Pods = []kube.Pod{p}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: log}}
	return s
}

func TestNodesInotifyLimitIsUsedUp(t *testing.T) {
	// No instances left: the kernel says too many open files.
	s := limitApp(`level=error msg="error creating promtail" error="failed to make file target manager: failed to create fsnotify watcher: too many open files"`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD351", "Deployment shop/web", "cannot watch files for changes: node node-1 has no inotify instances (fs.inotify.max_user_instances, 128 by default) left", `the kernel's "too many open files" here is about that`)
	if !strings.Contains(f.Fix, "Raise fs.inotify.max_user_instances on the node") || !strings.Contains(f.Fix, "not a namespaced sysctl") {
		t.Errorf("fix %q", f.Fix)
	}
	// No watches left: it says no space left on device.
	for _, l := range []string{
		"Error: ENOSPC: System limit for number of file watchers reached, watch '/app/src'",
		"tail: inotify resources exhausted: no space left on device (inotify_add_watch)",
		"inotify watch limit reached",
	} {
		s.Logs[0].Lines = []string{l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD351", "Deployment shop/web", "has no inotify watches (fs.inotify.max_user_watches) left", `"no space left on device"`)
	}
}

func TestContainerCannotStartMoreProcessesOrThreads(t *testing.T) {
	s := limitApp("[1764490000.123][warning][os,thread] Failed to start thread - pthread_create failed (EAGAIN) for attributes: stacksize: 1024k",
		"java.lang.OutOfMemoryError: unable to create native thread: possibly out of memory or process/resource limits reached")
	s.Pods[0].Spec.Containers[0].Resources.Limits = map[string]string{"memory": "2Gi"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD350", "Deployment shop/web", "cannot start another process or thread (EAGAIN)", "the kubelet's podPidsLimit", "memory and files are not what is short")
	if !strings.Contains(f.Fix, "kubectl get --raw /api/v1/nodes/node-1/proxy/configz") {
		t.Errorf("fix %q", f.Fix)
	}
	for _, l := range []string{
		"sh: fork: retry: Resource temporarily unavailable",
		"RuntimeError: can't start new thread",
		"runtime: failed to create new OS thread (have 4096 already; errno=11)",
	} {
		s.Logs[0].Lines = []string{l}
		expect(t, only(t, Diagnose(s)), "KD350", "Deployment shop/web", "the limit on their number is reached")
	}
}
