package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// Limits of the node that a container meets and that no field of the pod sets. Their messages read like a full
// disk or a missing file, which is why they get rules of their own.
var (
	reInotify        = regexp.MustCompile(`(?i)failed to create fsnotify watcher|(?:EMFILE|ENOSPC): [^"]*, watch '|inotify_init1?\b[^"]*too many open files|inotify watch limit reached|System limit for number of file watchers reached|inotify[^"]*(?:no space left on device|too many open files)|(?:no space left on device|too many open files)[^"]*inotify|max_user_(?:watches|instances)`)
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
	who := "every container that runs as the same user ID (root, for most) draws on it"
	if uid, known := p.RunAsUser(cs.Name); known && uid != 0 {
		who = fmt.Sprintf("every container that runs as the same user ID, %d here, draws on it", uid)
	}
	cause := fmt.Sprintf("container %s exits because it cannot watch files for changes: %s has no %s left. The limit is per user for the whole node, so %s, and the kernel's %q here is about that, not about files or disk", cs.Name, node, which, who, said)
	fix := fmt.Sprintf("Raise %s on the node (sysctl -w, made permanent in the node's image or by a privileged DaemonSet; 8192 instances and 524288 watches are common). It is not a namespaced sysctl, so a pod's securityContext.sysctls cannot set it. Then look for what uses them up: collectors and watchers that follow every pod's files.", sysctl)
	return newProblem(p, cs.Name, "KD351", "Node's inotify limit is used up", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "inotify|"+p.Spec.NodeName, fix, ev...)
}

// reNoProcess is a process or thread that could not be started for want of a slot (EAGAIN), as shells, glibc, the
// JVM, Python and Go say it.
var reNoProcess = regexp.MustCompile(`(?i)fork: (?:retry: )?Resource temporarily unavailable|pthread_create failed|unable to create (?:new )?native thread|can't start new thread|failed to create new OS thread|fork/exec [^:]+: resource temporarily unavailable`)

// processLimit is KD350: the container cannot start another process or thread. In a pod the count that runs out
// is the kubelet's podPidsLimit, which takes every process and every thread of all the pod's containers together;
// memory and files are not short, though the message is often read that way.
func processLimit(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reNoProcess)
	if m == nil {
		return nil
	}
	node := p.Spec.NodeName
	if node == "" {
		node = "NODE"
	}
	cause := fmt.Sprintf("container %s exits because it cannot start another process or thread (EAGAIN): the limit on their number is reached. For a pod that is the kubelet's podPidsLimit, which counts every process and thread of all the pod's containers; memory and files are not what is short", cs.Name)
	fix := fmt.Sprintf("Compare what the pod runs (threads count too: a JVM or a worker pool has hundreds) with the kubelet's podPidsLimit on its node (kubectl get --raw /api/v1/nodes/%s/proxy/configz). Lower the app's thread and worker counts, or fix a leak of child processes it never reaps; or have the limit raised in the kubelet's configuration, since no field of the pod sets it.", word(node))
	return newProblem(p, cs.Name, "KD350", "Container cannot start more processes or threads", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "pids", fix, ev...)
}

// reOpenFiles is an open or accept that failed because the process has too many descriptors open already.
var reOpenFiles = regexp.MustCompile(`(?i)too many open files|\bEMFILE\b`)

// openFileLimit is KD352: the process is at its limit of open files and sockets. Kubernetes has no setting for
// it: a container takes the limit its container runtime was started with, whose soft value is often 1024, and a
// server holding a connection per client, or leaking descriptors, reaches that.
func openFileLimit(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reOpenFiles)
	if m == nil {
		return nil
	}
	cause := fmt.Sprintf("container %s exits because it is at its limit of open files and sockets (EMFILE). No field of a pod sets that limit: the container has the one its node's container runtime runs with, whose soft value is often 1024", cs.Name)
	fix := "Have the app raise its own soft limit to the hard one when it starts (most servers have a setting: worker_rlimit_nofile for nginx; ulimit -n in an entrypoint script works too), and look for a leak if the count only ever grows (connections or files never closed). A higher hard limit is the container runtime's configuration on the node (LimitNOFILE of containerd)."
	return newProblem(p, cs.Name, "KD352", "Container is at its limit of open files", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "nofile", fix, ev...)
}

// reKernelRefused is a server that checks the node's kernel at start and refuses one it knows to break it: MongoDB 8,
// whose tcmalloc violates the rseq ABI that Linux 6.19 began to enforce. Linux 7.0.14 tolerates it again, and MongoDB
// 8.0.38 and 8.3.16, which know that, name the range they refuse.
var reKernelRefused = regexp.MustCompile(`MongoDB cannot start: Linux kernel versions ([\d.]+) (?:and newer|through ([\d.]+)) ha(?:s|ve) a known incompatibility with this version of MongoDB\. See (\S+?) for`)

// kernelRefused is KD446: the container's server refuses to run on the node's kernel. Every pod of the image fails
// alike on such nodes and runs on the others, so the node's kernel is named with the nodes that have another.
func kernelRefused(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reKernelRefused)
	if m == nil {
		return nil
	}
	first, last, ticket := m[1], m[2], m[3]
	refused := first + " or newer"
	if last != "" {
		refused = first + " through " + last
	}
	c, _ := containerSpec(p, cs.Name)
	cause := fmt.Sprintf("container %s exits at start because MongoDB refuses to run on Linux %s, which breaks its memory allocator (%s)", cs.Name, refused, ticket)
	var older, newer []string
	for _, n := range ix.s.Nodes {
		k := n.Status.NodeInfo.KernelVersion
		if n.Metadata.Name == p.Spec.NodeName {
			if k != "" {
				cause += fmt.Sprintf("; node %s runs kernel %s", n.Metadata.Name, k)
				if n.Status.NodeInfo.OSImage != "" {
					cause += " (" + n.Status.NodeInfo.OSImage + ")"
				}
			}
			ev = append(ev, Evidence{Object: kube.Ref{Kind: "Node", Name: n.Metadata.Name}, What: "the node's kernel", Command: cmdGet("node", "", n.Metadata.Name, "{.status.nodeInfo.kernelVersion}")})
		} else if k != "" && !kernelAtLeast(k, first) {
			older = append(older, n.Metadata.Name)
		} else if k != "" && last != "" && kernelAtLeast(k, last) && !kernelAtLeast(last, k) {
			newer = append(newer, n.Metadata.Name)
		}
	}
	if len(older) > 0 {
		cause += fmt.Sprintf("; nodes with an older kernel: %s", strings.Join(older, ", "))
	}
	if len(newer) > 0 {
		cause += fmt.Sprintf("; nodes with a kernel past those: %s", strings.Join(newer, ", "))
	}
	cause += fmt.Sprintf("; the image is %s", c.Image)
	fix := fmt.Sprintf("Run MongoDB 8.0.38, 8.3.16 or newer, which start on Linux 7.0.14 and newer and read the version an Ubuntu kernel is built from (uname calls every Ubuntu 7.0 kernel 7.0.0). On a kernel from %s to 7.0.13 MongoDB 8 does not run: upgrade the node's kernel, or keep the pod on nodes with a kernel before %s (a node label and nodeSelector).", first, first)
	if last != "" {
		fix = fmt.Sprintf("Upgrade the node's kernel past %s, or keep the pod on nodes with a kernel before %s or after %s (a node label and nodeSelector). This MongoDB release already accepts every kernel it can run on.", last, first, last)
	}
	return newProblem(p, cs.Name, "KD446", "Server refuses to run on the node's kernel", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 240)), "kernel|"+first, fix, ev...)
}

// kernelAtLeast reports whether kernel release k (6.19.2-generic) is at least version v (6.19).
func kernelAtLeast(k, v string) bool {
	num := func(s string) []int {
		var out []int
		for _, f := range strings.Split(s, ".") {
			n := 0
			i := 0
			for i < len(f) && f[i] >= '0' && f[i] <= '9' {
				n = n*10 + int(f[i]-'0')
				i++
			}
			if i == 0 {
				break
			}
			out = append(out, n)
			if i < len(f) {
				break
			}
		}
		return out
	}
	a, b := num(k), num(v)
	for i := 0; i < len(b); i++ {
		x := 0
		if i < len(a) {
			x = a[i]
		}
		if x != b[i] {
			return x > b[i]
		}
	}
	return true
}

// reBootstrapCheck is Elasticsearch's (and OpenSearch's, and SonarQube's embedded one) refusal to start in production
// mode under a limit of the node or the container that is too low: the kernel's memory map areas, open files, threads,
// or locked memory when bootstrap.memory_lock asks for it.
var reBootstrapCheck = regexp.MustCompile(`max virtual memory areas vm\.max_map_count \[(\d+)\] is too low, increase to at least \[(\d+)\]` +
	`|max file descriptors \[(\d+)\] for \S+ process is too low, increase to at least \[(\d+)\]` +
	`|max number of threads \[(\d+)\] for user \[[^\]]*\] is too low, increase to at least \[(\d+)\]` +
	`|(memory locking requested for \S+ process but memory is not locked)`)

// searchBootstrap is KD356: Elasticsearch or OpenSearch exits at start because a bootstrap check finds a limit too low.
func searchBootstrap(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reBootstrapCheck)
	if m == nil {
		return nil
	}
	node := orNode(p.Spec.NodeName)
	var cause, fix, key string
	switch {
	case m[1] != "":
		key = "maxmap|" + p.Spec.NodeName
		cause = fmt.Sprintf("container %s exits at start because its bootstrap check finds the kernel's vm.max_map_count on %s at %s, and it needs at least %s memory map areas for its index files", cs.Name, node, m[1], m[2])
		fix = fmt.Sprintf("Raise vm.max_map_count to %s on the nodes that run it: in the node's image or a privileged DaemonSet, or a privileged init container that runs sysctl -w vm.max_map_count=%s (the Elastic and OpenSearch charts have one). It is not a namespaced sysctl, so securityContext.sysctls cannot set it. Or set node.store.allow_mmap: false, which needs none.", m[2], m[2])
		for _, ic := range p.Spec.InitContainers {
			if strings.Contains(strings.Join(append(append([]string{}, ic.Command...), ic.Args...), " "), "max_map_count") {
				if ic.SecurityContext == nil || ic.SecurityContext.Privileged == nil || !*ic.SecurityContext.Privileged {
					cause += fmt.Sprintf("; init container %s sets it, but is not privileged, so the kernel refuses the write", ic.Name)
				} else {
					cause += fmt.Sprintf("; init container %s sets it, so look at its log", ic.Name)
				}
				break
			}
		}
	case m[3] != "":
		key = "esnofile"
		cause = fmt.Sprintf("container %s exits at start because its bootstrap check finds its limit of open files at %s, and it needs at least %s; the limit comes from the container runtime on %s, not from the pod", cs.Name, m[3], m[4], node)
		fix = fmt.Sprintf("Raise the container runtime's open-files limit on the node (LimitNOFILE in containerd's systemd unit, or its default rlimits) to %s or more; Kubernetes has no field for it.", m[4])
	case m[5] != "":
		key = "esnproc"
		cause = fmt.Sprintf("container %s exits at start because its bootstrap check finds its limit of threads at %s, and it needs at least %s; the limit comes from the container runtime on %s", cs.Name, m[5], m[6], node)
		fix = fmt.Sprintf("Raise the container runtime's process limit on the node (LimitNPROC in containerd's systemd unit) to %s or more.", m[6])
	default:
		key = "esmemlock"
		cause = fmt.Sprintf("container %s exits at start because bootstrap.memory_lock is set and it could not lock its memory: the container's memlock limit, from the container runtime on %s, is too low", cs.Name, node)
		fix = "Set bootstrap.memory_lock to false (on Kubernetes the usual answer: memory limits and no swap already keep the heap in memory), or raise the runtime's memlock limit on the node (LimitMEMLOCK=infinity) and give the container IPC_LOCK."
	}
	return newProblem(p, cs.Name, "KD356", "Search server's bootstrap check finds a limit too low", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 220)), key, fix, ev...)
}
