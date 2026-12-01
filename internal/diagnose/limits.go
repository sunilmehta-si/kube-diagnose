package diagnose

import (
	"fmt"
	"regexp"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// Limits of the node that a container meets and that no field of the pod sets. Their messages read like a full
// disk or a missing file, which is why they get rules of their own.
var (
	reInotify        = regexp.MustCompile(`(?i)failed to create fsnotify watcher|inotify_init1?\b[^"]*too many open files|inotify watch limit reached|System limit for number of file watchers reached|inotify[^"]*(?:no space left on device|too many open files)|(?:no space left on device|too many open files)[^"]*inotify|max_user_(?:watches|instances)`)
	reInotifyWatches = regexp.MustCompile(`(?i)no space left on device|ENOSPC|file watchers|watch limit|max_user_watches`)
)

// inotifyUsedUp is KD351: an app that watches files for changes (a log collector, a config reloader, a dev server)
// cannot, because the node has no inotify instances or watches left for its user. The kernel reports the first as
// "too many open files" and the second as "no space left on device"; neither is about files or disk.
func inotifyUsedUp(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reInotify)
	if m == nil {
		return nil
	}
	node := orNode(p.Spec.NodeName)
	which, sysctl, said := "inotify instances (fs.inotify.max_user_instances, 128 by default)", "fs.inotify.max_user_instances", "too many open files"
	if reInotifyWatches.MatchString(line) {
		which, sysctl, said = "inotify watches (fs.inotify.max_user_watches)", "fs.inotify.max_user_watches", "no space left on device"
	}
	cause := fmt.Sprintf("container %s exits because it cannot watch files for changes: %s has no %s left. The limit is per user for the whole node, so every container that runs as the same user ID (root, for most) draws on it, and the kernel's %q here is about that, not about files or disk", cs.Name, node, which, said)
	fix := fmt.Sprintf("Raise %s on the node (sysctl -w, made permanent in the node's image or by a privileged DaemonSet; 8192 instances and 524288 watches are common). It is not a namespaced sysctl, so a pod's securityContext.sysctls cannot set it. Then look for what uses them up: collectors and watchers that follow every pod's files.", sysctl)
	return newProblem(p, cs.Name, "KD351", "Node's inotify limit is used up", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "inotify|"+p.Spec.NodeName, fix, ev...)
}
