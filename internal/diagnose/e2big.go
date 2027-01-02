package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// maxArgStrlen is Linux's limit on one argument or one NAME=value string given to exec (MAX_ARG_STRLEN, 32 pages);
// the whole of the arguments and environment is limited too, to a quarter of the stack limit (2 MiB by default).
const maxArgStrlen = 128 * 1024

// serviceLinkVars is about how many variables the kubelet gives a container for each Service of its namespace with
// one port (FOO_SERVICE_HOST, FOO_SERVICE_PORT, FOO_PORT and four FOO_PORT_80_TCP*), at some 40 bytes each.
const serviceLinkVars, serviceLinkBytes = 7, 40

// reExecTooLarge is the runtime's own line for a program exec refused, in the container's log. A shell that cannot run
// a command with that many arguments writes another: sh: rm: Argument list too long.
var reExecTooLarge = regexp.MustCompile(`^exec /\S+: argument list too long$`)

// envTooLarge explains a container the runtime cannot start because exec refused its environment and arguments as
// too large (E2BIG): a single value over 128 KiB, or everything together over the kernel's limit. The causes seen in
// the spec are named: a long literal value or argument, and the variables Kubernetes adds for every Service of the
// namespace while enableServiceLinks is on. Values from ConfigMaps and Secrets are never read, so they are only named.
func envTooLarge(ix *index, p kube.Pod, cs kube.ContainerStatus, c kube.Container, msg string, ev []Evidence) *problem {
	if !strings.Contains(msg, "argument list too long") {
		return nil
	}
	var why []string
	fix := "Pass large data as a file (a ConfigMap or Secret volume) rather than a variable or argument."
	for _, e := range c.Env {
		if len(e.Value) > maxArgStrlen/2 {
			why = append(why, fmt.Sprintf("variable %s holds %d KiB", e.Name, len(e.Value)/1024))
		}
	}
	for i, a := range append(append([]string{}, c.Command...), c.Args...) {
		if len(a) > maxArgStrlen/2 {
			why = append(why, fmt.Sprintf("argument %d is %d KiB long", i, len(a)/1024))
		}
	}
	links := p.Spec.EnableServiceLinks == nil || *p.Spec.EnableServiceLinks
	n := 0
	for _, svc := range ix.s.Services {
		if svc.Metadata.Namespace == p.Metadata.Namespace {
			n++
		}
	}
	if links && n >= 500 {
		why = append(why, fmt.Sprintf("enableServiceLinks is on and the namespace has %d Services, so Kubernetes adds some %d variables (about %d KiB) to the environment",
			n, n*serviceLinkVars, n*serviceLinkVars*serviceLinkBytes/1024))
		fix = "Set enableServiceLinks: false in the pod spec (clients find Services by DNS name; the variables are a leftover from Docker links), and pass large data as files."
		ev = append(ev, Evidence{Object: p.Ref(), What: fmt.Sprintf("enableServiceLinks is on and namespace %s has %d Services", p.Metadata.Namespace, n),
			Command: kubectl("get", "services", "-n", p.Metadata.Namespace, "--no-headers") + " | wc -l"})
	}
	var from []string
	for _, e := range c.Env {
		if e.ValueFrom != nil && e.ValueFrom.ConfigMapKeyRef != nil {
			from = append(from, "ConfigMap "+e.ValueFrom.ConfigMapKeyRef.Name+" key "+e.ValueFrom.ConfigMapKeyRef.Key)
		}
		if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
			from = append(from, "Secret "+e.ValueFrom.SecretKeyRef.Name+" key "+e.ValueFrom.SecretKeyRef.Key)
		}
	}
	for _, e := range c.EnvFrom {
		if e.ConfigMapRef != nil {
			from = append(from, "every key of ConfigMap "+e.ConfigMapRef.Name)
		}
		if e.SecretRef != nil {
			from = append(from, "every key of Secret "+e.SecretRef.Name)
		}
	}
	if len(why) == 0 && len(from) > 0 {
		why = append(why, "the values it takes from "+strings.Join(from, ", ")+" (kube-diagnose does not read values; one over 128 KiB is enough)")
	}
	cause := fmt.Sprintf("container %s cannot start: exec refused its environment and arguments as too large (argument list too long; Linux allows 128 KiB per value and about 2 MiB in all)", cs.Name)
	if len(why) > 0 {
		cause += ": " + strings.Join(why, "; ")
	}
	return newProblem(p, cs.Name, "KD355", "Container's environment or arguments are too large to start", Critical, cause, "e2big", fix, ev...)
}
