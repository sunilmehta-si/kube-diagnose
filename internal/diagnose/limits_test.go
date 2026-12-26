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
	// Node.js names the call after the file, and says EMFILE, which without the call is the container's own limit.
	uid := int64(23401)
	s.Pods[0].Spec.SecurityContext = &kube.PodSecurityContext{RunAsUser: &uid}
	s.Logs[0].Lines = []string{"Error: EMFILE: too many open files, watch '/etc'", "  code: 'EMFILE',"}
	expect(t, only(t, Diagnose(s)), "KD351", "Deployment shop/web", "has no inotify instances", "every container that runs as the same user ID, 23401 here, draws on it")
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

func TestContainerIsAtItsLimitOfOpenFiles(t *testing.T) {
	s := limitApp("2026/12/01 08:15:02 http: Accept error: accept tcp [::]:8080: accept4: too many open files; retrying in 1s", "fatal: listener closed")
	f := only(t, Diagnose(s))
	expect(t, f, "KD352", "Deployment shop/web", "at its limit of open files and sockets (EMFILE)", "No field of a pod sets that limit")
	if !strings.Contains(f.Fix, "raise its own soft limit") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"Error: EMFILE: too many open files, open '/app/data/cache/4f1a.json'"}
	expect(t, only(t, Diagnose(s)), "KD352", "Deployment shop/web", "limit of open files")
	// The same words about a file watcher are the node's inotify limit.
	s.Logs[0].Lines = []string{"failed to create fsnotify watcher: too many open files"}
	expect(t, only(t, Diagnose(s)), "KD351", "Deployment shop/web", "inotify instances")
}

func TestNodeHasNoDiskSpaceLeftForTheImage(t *testing.T) {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	waiting(&p, "ImagePullBackOff", `Back-off pulling image "registry.example.com/shop/web:1.4.2"`)
	p.Status.Phase = "Pending"
	s.Pods = []kube.Pod{p}
	s.Events = []kube.Event{event("Pod", "web-rs-a", "Failed", `Failed to pull image "registry.example.com/shop/web:1.4.2": failed to pull and unpack image "registry.example.com/shop/web:1.4.2": failed to extract layer sha256:4f4fb700ef54: write /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/812/fs/usr/lib/libpython3.so: no space left on device`, 0)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD353", "Deployment shop/web", "cannot be pulled because the disk of node node-1 is full", "The registry and the image are fine")
	if !strings.Contains(f.Fix, "crictl rmi --prune") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestImageNameHasNoRegistry(t *testing.T) {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	p.Spec.Containers[0].Image = "nginx:1.29"
	waiting(&p, "ErrImagePull", `rpc error: code = Unknown desc = short-name "nginx:1.29" did not resolve to an alias and no unqualified-search registries are defined in "/etc/containers/registries.conf"`)
	p.Status.Phase = "Pending"
	s.Pods = []kube.Pod{p}
	f := only(t, Diagnose(s))
	expect(t, f, "KD354", "Deployment shop/web", "image nginx:1.29 names no registry", "does not assume Docker Hub")
	if !strings.Contains(f.Fix, "docker.io/library/nginx:1.29") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Image = "acme/web:2"
	s.Pods[0].Status.ContainerStatuses[0].State.Waiting.Message = `Error: short-name resolution enforced but cannot prompt without a TTY`
	if f = only(t, Diagnose(s)); !strings.Contains(f.Fix, "docker.io/acme/web:2") || f.Rule != "KD354" {
		t.Errorf("%s fix %q", f.Rule, f.Fix)
	}
}

func TestServerRefusesTheNodesKernel(t *testing.T) {
	s := limitApp(`{"t":{"$date":"2026-12-05T06:25:39.744+00:00"},"s":"F",  "c":"CONTROL",  "id":12257600,"ctx":"main","msg":"MongoDB cannot start: Linux kernel versions 6.19 and newer has a known incompatibility with this version of MongoDB. See https://jira.mongodb.org/browse/SERVER-121912 for more information."}`)
	s.Pods[0].Spec.Containers[0].Image = "docker.io/library/mongo:8.3.13"
	s.Nodes[0].Status.NodeInfo.KernelVersion, s.Nodes[0].Status.NodeInfo.OSImage = "6.19.4-azure", "Ubuntu 24.04.4 LTS"
	other := s.Nodes[0]
	other.Metadata.Name = "node-2"
	other.Status.NodeInfo.KernelVersion = "6.8.0-1044-azure"
	newer := s.Nodes[0]
	newer.Metadata.Name = "node-3"
	newer.Status.NodeInfo.KernelVersion = "7.0.11-generic"
	s.Nodes = append(s.Nodes, other, newer)
	f := only(t, Diagnose(s))
	expect(t, f, "KD446", "Deployment shop/web", "MongoDB refuses to run on Linux 6.19 or newer", "node node-1 runs kernel 6.19.4-azure (Ubuntu 24.04.4 LTS)", "nodes with an older kernel: node-2;", "the image is docker.io/library/mongo:8.3.13")
	if !strings.Contains(f.Fix, "8.3.16 or newer") || !strings.Contains(f.Fix, "nodeSelector") || !hasEvidence(f, "Node node-1") {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence)
	}

	// From 8.0.38 and 8.3.16 (src/mongo/db/startup_check_rseq.cpp) the refusal names a range, which ends where Linux
	// tolerates the allocator again.
	s.Logs[0].Lines = []string{`{"t":{"$date":"2026-12-24T06:25:39.744+00:00"},"s":"F",  "c":"CONTROL",  "id":12257600,"ctx":"main","msg":"MongoDB cannot start: Linux kernel versions 6.19.0 through 7.0.13 have a known incompatibility with this version of MongoDB. See https://jira.mongodb.org/browse/SERVER-121912 for more information."}`}
	s.Pods[0].Spec.Containers[0].Image = "docker.io/library/mongo:8.3.17"
	s.Nodes[2].Status.NodeInfo.KernelVersion = "7.0.14-300.fc44.x86_64"
	f = only(t, Diagnose(s))
	expect(t, f, "KD446", "Deployment shop/web", "MongoDB refuses to run on Linux 6.19.0 through 7.0.13", "nodes with an older kernel: node-2; nodes with a kernel past those: node-3;")
	if !strings.Contains(f.Fix, "Upgrade the node's kernel past 7.0.13") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestKernelAtLeast(t *testing.T) {
	for _, tc := range []struct {
		k, v string
		want bool
	}{{"6.19.4-azure", "6.19", true}, {"6.8.0-1044-azure", "6.19", false}, {"7.0.11-generic", "6.19", true}, {"6.19", "6.19", true}, {"6.18.7", "6.19", false}} {
		if got := kernelAtLeast(tc.k, tc.v); got != tc.want {
			t.Errorf("kernelAtLeast(%q, %q) = %v", tc.k, tc.v, got)
		}
	}
}

func TestSearchServersBootstrapCheckFindsALimitTooLow(t *testing.T) {
	s := limitApp(`{"@timestamp":"2026-12-06T08:00:01.000Z", "log.level":"ERROR", "message":"node validation exception\n[1] bootstrap checks failed. You must address the points described in the following [1] lines before starting Elasticsearch.\nbootstrap check failure [1] of [1]: max virtual memory areas vm.max_map_count [65530] is too low, increase to at least [262144]"}`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD356", "Deployment shop/web", "finds the kernel's vm.max_map_count on node node-1 at 65530, and it needs at least 262144")
	if !strings.Contains(f.Fix, "sysctl -w vm.max_map_count=262144") || !strings.Contains(f.Fix, "node.store.allow_mmap: false") {
		t.Errorf("fix %q", f.Fix)
	}
	// An init container that sets it without privilege.
	p := &s.Pods[0]
	p.Spec.InitContainers = []kube.Container{{Name: "sysctl", Image: "busybox:1.37.0", Command: []string{"sysctl", "-w", "vm.max_map_count=262144"}}}
	expect(t, only(t, Diagnose(s)), "KD356", "Deployment shop/web", "init container sysctl sets it, but is not privileged")
	yes := true
	p.Spec.InitContainers[0].SecurityContext = &kube.SecurityContext{Privileged: &yes}
	expect(t, only(t, Diagnose(s)), "KD356", "Deployment shop/web", "init container sysctl sets it, so look at its log")
	p.Spec.InitContainers = nil
	for l, want := range map[string]string{
		"bootstrap check failure [1] of [1]: max file descriptors [4096] for elasticsearch process is too low, increase to at least [65535]":                      "limit of open files at 4096, and it needs at least 65535",
		"bootstrap check failure [1] of [1]: max number of threads [1024] for user [elasticsearch] is too low, increase to at least [4096]":                       "limit of threads at 1024",
		"bootstrap check failure [1] of [1]: memory locking requested for elasticsearch process but memory is not locked":                                         "bootstrap.memory_lock is set",
		"[2026-12-06T08:00:01,000][ERROR][o.o.b.OpenSearchBootstrap] max virtual memory areas vm.max_map_count [65530] is too low, increase to at least [262144]": "vm.max_map_count",
	} {
		s.Logs[0].Lines = []string{l}
		expect(t, only(t, Diagnose(s)), "KD356", "Deployment shop/web", want)
	}
}
