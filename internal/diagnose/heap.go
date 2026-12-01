package diagnose

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// A runtime that ran out of its own heap and said so before exiting: nothing killed it.
var (
	reJavaHeap      = regexp.MustCompile(`java\.lang\.OutOfMemoryError: (?:Java heap space|GC overhead limit exceeded)`)
	reNodeHeapFull  = regexp.MustCompile(`JavaScript heap out of memory|Reached heap limit|Ineffective mark-compacts near heap limit`)
	reMaxRAMPercent = regexp.MustCompile(`-XX:MaxRAMPercentage=([0-9.]+)`)
)

// runtimeFlags gathers where a JVM or Node reads its options: the command line and the variables that hold flags.
func runtimeFlags(c kube.Container) string {
	parts := append(append([]string{}, c.Command...), c.Args...)
	for _, e := range c.Env {
		switch e.Name {
		case "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTS", "_JAVA_OPTIONS", "NODE_OPTIONS":
			parts = append(parts, e.Value)
		}
	}
	return strings.Join(parts, " ")
}

// heapExhausted is KD319: the app exits because its language runtime's heap is full, while the container is well
// inside its memory limit, so nothing is OOMKilled and raising the limit alone changes nothing. A JVM takes a
// quarter of the container's memory for its heap unless told otherwise; Node sizes its heap by its own defaults.
func heapExhausted(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	flags := runtimeFlags(c)
	limit := c.Resources.Limits["memory"]
	lim, err := kube.ParseQuantity(limit)
	hasLimit := limit != "" && err == nil && lim > 0
	spec := Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's memory limit, command and options", cs.Name),
		Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")]['resources','command','args','env']}`, cs.Name))}
	under := "the container has no memory limit"
	if hasLimit {
		under = fmt.Sprintf("the container's memory limit is %s", limit)
	}
	if line, m := lastMatch(lines, reJavaHeap); m != nil {
		head := fmt.Sprintf("container %s exits because the JVM's heap is full (OutOfMemoryError), not because the container ran out of memory: nothing was OOMKilled", cs.Name)
		var cause, fix string
		switch {
		case reXmx.MatchString(flags):
			_, setting, size, _ := memoryIn(flags)
			cause = fmt.Sprintf("%s; the heap is capped by %s (%s), and %s", head, setting, kube.FormatQuantity("memory", size), under)
			fix = fmt.Sprintf("Raise %s if the app needs the heap, keeping it to about three quarters of the memory limit so the rest of the JVM fits; otherwise find what fills the heap (a heap dump: -XX:+HeapDumpOnOutOfMemoryError).", setting)
		case reMaxRAMPercent.MatchString(flags) && hasLimit:
			pct, _ := strconv.ParseFloat(reMaxRAMPercent.FindStringSubmatch(flags)[1], 64)
			cause = fmt.Sprintf("%s; the heap is %s%% of the memory limit (-XX:MaxRAMPercentage), %s of %s", head, strconv.FormatFloat(pct, 'f', -1, 64), kube.FormatQuantity("memory", lim*pct/100), limit)
			fix = "Raise the container's memory limit, which the heap follows, or the percentage (up to about 75); otherwise find what fills the heap (-XX:+HeapDumpOnOutOfMemoryError)."
		case hasLimit:
			cause = fmt.Sprintf("%s; with no -Xmx or -XX:MaxRAMPercentage the JVM takes a quarter of the container's memory for its heap: %s of the %s limit", head, kube.FormatQuantity("memory", lim/4), limit)
			fix = "Let the heap use more of the limit: set JAVA_TOOL_OPTIONS to -XX:MaxRAMPercentage=75 (the heap then follows the limit when it is raised). Raising the limit alone gives the heap only a quarter of the increase."
		default:
			cause = fmt.Sprintf("%s; with no -Xmx or -XX:MaxRAMPercentage, and no memory limit on the container, the heap is a quarter of the node's memory", head)
			fix = "Give the container a memory limit and set JAVA_TOOL_OPTIONS to -XX:MaxRAMPercentage=75, so the heap is sized from the limit and not from whatever node the pod lands on."
		}
		return newProblem(p, cs.Name, "KD319", "App runs out of its own heap, inside the container's memory limit", Critical,
			fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "heap|jvm", fix, append(ev, spec)...)
	}
	if line, m := lastMatch(lines, reNodeHeapFull); m != nil {
		head := fmt.Sprintf("container %s exits because Node's heap is full (JavaScript heap out of memory), not because the container ran out of memory: nothing was OOMKilled", cs.Name)
		var cause, fix string
		if reNodeHeap.MatchString(flags) {
			_, setting, size, _ := memoryIn(reNodeHeap.FindString(flags))
			cause = fmt.Sprintf("%s; the heap is capped by %s (%s), and %s", head, setting, kube.FormatQuantity("memory", size), under)
			fix = fmt.Sprintf("Raise %s if the app needs the heap, keeping it to about three quarters of the memory limit; otherwise find what fills the heap (node --heapsnapshot-near-heap-limit=1).", setting)
		} else {
			cause = fmt.Sprintf("%s; with no --max-old-space-size Node sizes its heap by its own default, which does not follow the container's limit, and %s", head, under)
			fix = "Set NODE_OPTIONS to --max-old-space-size with about three quarters of the container's memory limit, in MiB"
			if hasLimit {
				fix += fmt.Sprintf(" (%d for the %s limit)", int(lim*3/4)>>20, limit)
			}
			fix += "; raising the limit alone does not raise the heap."
		}
		return newProblem(p, cs.Name, "KD319", "App runs out of its own heap, inside the container's memory limit", Critical,
			fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "heap|node", fix, append(ev, spec)...)
	}
	return nil
}
