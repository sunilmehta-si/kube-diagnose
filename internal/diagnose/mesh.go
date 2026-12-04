package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// A service mesh (Istio, Linkerd) joins a pod by injecting containers: a proxy every connection goes through, and an
// init container (or a CNI plugin, checked by a validation init container) that redirects the pod's traffic to it
// with iptables. KD385 and on are what that redirection and the proxy do to the app.

// meshProxies maps a mesh's proxy container to the mesh, and meshInits its init containers that set up or check the
// redirection.
var (
	meshProxies = map[string]string{"istio-proxy": "Istio", "linkerd-proxy": "Linkerd"}
	meshInits   = map[string]string{"istio-init": "Istio", "istio-validation": "Istio", "linkerd-init": "Linkerd", "linkerd-network-validator": "Linkerd"}
)

// meshOf says which mesh a pod is in, from its proxy container, and where the proxy is: an app container (started
// after every init container), or a native sidecar at a position among the init containers. pos is -1 for an app
// container.
func meshOf(p kube.Pod) (mesh, proxy string, pos int) {
	for i, c := range p.Spec.InitContainers {
		if m, ok := meshProxies[c.Name]; ok && c.RestartPolicy == "Always" {
			return m, c.Name, i
		}
	}
	for _, c := range p.Spec.Containers {
		if m, ok := meshProxies[c.Name]; ok {
			return m, c.Name, -1
		}
	}
	return "", "", -1
}

// meshInitBlocked is KD385: an init container's connection fails because the mesh already redirects the pod's
// traffic to its proxy, which is not running yet: an app container starts only after every init container, and a
// native sidecar only once the init containers before it are done.
func meshInitBlocked(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	if !isInit(p, cs.Name) || p.IsSidecar(cs.Name) || meshInits[cs.Name] != "" {
		return nil
	}
	mesh, proxy, pos := meshOf(p)
	if mesh == "" {
		return nil
	}
	at := -1
	redirected := false
	for i, c := range p.Spec.InitContainers {
		if c.Name == cs.Name {
			at = i
		}
		if meshInits[c.Name] == mesh {
			redirected = true
		}
	}
	if !redirected || pos >= 0 && pos < at {
		return nil // no redirection, or the proxy is a sidecar that already runs when this one does
	}
	host, port, how, line := connectFailure(lines)
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return nil
	}
	if uid, ok := p.RunAsUser(cs.Name); mesh == "Istio" && ok && uid == 1337 {
		return nil // Istio leaves the proxy's own user out of the redirection
	}
	where := "an app container, which starts only after every init container has finished"
	if pos >= 0 {
		where = "a native sidecar declared after it, which starts only once the init containers before it are done"
	}
	target := host
	if port != 0 {
		target = fmt.Sprintf("%s:%d", host, port)
	}
	cause := fmt.Sprintf("init container %s exits because its connection to %s is %s: the pod is in the %s mesh, whose setup has already redirected the pod's outbound traffic to the proxy, %s, and %s is %s, so nothing takes the connection; its log says: %q",
		cs.Name, target, how, mesh, proxy, proxy, where, clip(line, 200))
	fix := "Run the init container as the proxy's user, UID 1337 (runAsUser), which Istio leaves out of the redirection; or exclude its destination from it (traffic.sidecar.istio.io/excludeOutboundIPRanges or excludeOutboundPorts on the pod); or use native sidecars (Istio 1.19 and on with ENABLE_NATIVE_SIDECARS), so the proxy starts before the init containers."
	if mesh == "Linkerd" {
		fix = fmt.Sprintf("Skip the port in the redirection with the pod annotation config.linkerd.io/skip-outbound-ports: \"%d\" (or skip-outbound-ips), or run the proxy as a native sidecar (config.alpha.linkerd.io/proxy-enable-native-sidecar: \"true\"), so it starts before the init containers.", port)
	}
	return newProblem(p, cs.Name, "KD385", "Mesh redirects an init container's traffic to a proxy that is not running yet", Critical, cause, "meshinit|"+mesh, fix,
		append(ev, Evidence{Object: p.Ref(), What: fmt.Sprintf("the pod's init containers in order, and where %s is", proxy),
			Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, `{range .spec.initContainers[*]}{.name}{" "}{.restartPolicy}{"\n"}{end}{.spec.containers[*].name}`)})...)
}

// reEnvoyNotReady is pilot-agent's answer to the readiness probe while Envoy has no configuration.
var (
	reEnvoyNotReady = regexp.MustCompile(`Envoy proxy is NOT ready: ([^\n]+)`)
	reXDSFailure    = regexp.MustCompile(`(?i)(?:XDS|ADS|xds-grpc|istiod)[^\n]*?(connection refused|i/o timeout|no such host|context deadline exceeded|connection error|transport: Error while dialing)`)
)

// meshProxyNoConfig is KD387: the pod never becomes ready because its istio-proxy container gets no configuration
// from the control plane (istiod), so Envoy has no listeners and pilot-agent answers its readiness probe 503. The
// app container may run fine; the pod counts as ready only when the proxy is.
func meshProxyNoConfig(ix *index, p kube.Pod, cs kube.ContainerStatus) *problem {
	if cs.Name != "istio-proxy" || cs.Ready {
		return nil
	}
	lines := ix.logs[logKey{p.Metadata.Namespace, p.Metadata.Name, cs.Name}].Lines
	said := ""
	for i := len(lines) - 1; i >= 0 && said == ""; i-- {
		if m := reEnvoyNotReady.FindStringSubmatch(lines[i]); m != nil {
			said = lines[i]
		}
	}
	for _, e := range ix.eventsFor(p.Ref(), "Unhealthy") {
		if said == "" && mentionsContainer(e, cs.Name) && reEnvoyNotReady.MatchString(e.Message) {
			said = e.Message
		}
	}
	if said == "" || !strings.Contains(said, "XDS") && !strings.Contains(said, "config not received") {
		return nil
	}
	cause := fmt.Sprintf("container istio-proxy never becomes ready, so pod %s is not ready and its Services send it no traffic: Envoy has received no configuration from istiod, the mesh's control plane, and the proxy answers its readiness probe that it is not ready; it says: %q",
		p.Metadata.Name, clip(said, 200))
	for i := len(lines) - 1; i >= 0; i-- {
		if m := reXDSFailure.FindStringSubmatch(lines[i]); m != nil {
			cause += fmt.Sprintf("; its connection to istiod fails (%s): %q", m[1], clip(lines[i], 160))
			break
		}
	}
	fix := "Check that istiod runs and is ready (kubectl get pods -n istio-system -l app=istiod) and that the pod can reach it on port 15012: an egress NetworkPolicy that leaves out istio-system, or a revision label (istio.io/rev) naming an istiod that is not installed, stop it."
	return newProblem(p, cs.Name, "KD387", "Mesh proxy gets no configuration from its control plane", Critical, cause, "meshxds", fix,
		Evidence{Object: p.Ref(), What: "the proxy's readiness and its log", Detail: said, Command: cmdLogs(p, cs.Name, false)})
}
