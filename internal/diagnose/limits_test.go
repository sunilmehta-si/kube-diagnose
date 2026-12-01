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
