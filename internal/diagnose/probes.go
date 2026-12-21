package diagnose

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// probeOf returns the container's probe of the given kind: "liveness", "readiness" or "startup".
func probeOf(c kube.Container, kind string) *kube.Probe {
	switch kind {
	case "liveness":
		return c.LivenessProbe
	case "readiness":
		return c.ReadinessProbe
	case "startup":
		return c.StartupProbe
	}
	return nil
}

// probeEvent returns the newest Unhealthy event about the container's probe of the given kind whose message matches.
func probeEvent(ix *index, p kube.Pod, container, kind string, re *regexp.Regexp) (kube.Event, bool) {
	for _, e := range ix.eventsFor(p.Ref(), "Unhealthy") {
		if mentionsContainer(e, container) && strings.HasPrefix(strings.ToLower(e.Message), kind+" probe") && re.MatchString(e.Message) {
			return e, true
		}
	}
	return kube.Event{}, false
}

func probeSpecEvidence(p kube.Pod, container, kind string) Evidence {
	return Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's %s probe", container, kind),
		Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].%sProbe}`, container, kind))}
}

// probeEffect says what a probe that can never pass does to the container.
func probeEffect(kind string, restarts int32) string {
	switch kind {
	case "readiness":
		return "so the container never becomes ready and gets no traffic"
	case "startup":
		return fmt.Sprintf("so the kubelet restarts the container before it is ever marked started (%d restarts)", restarts)
	}
	return fmt.Sprintf("so the kubelet restarts the container (%d restarts)", restarts)
}

var reProbeHTTPS = regexp.MustCompile(`server gave HTTP response to HTTPS client`)

// probeScheme finds an httpGet probe with scheme HTTPS against a port that answers plain HTTP: the kubelet's client
// gets an HTTP answer to its TLS handshake, and every probe fails.
func probeScheme(ix *index, p kube.Pod, cs kube.ContainerStatus, kind string) *problem {
	e, ok := probeEvent(ix, p, cs.Name, kind, reProbeHTTPS)
	if !ok {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	port := "its port"
	if pr := probeOf(c, kind); pr != nil && pr.HTTPGet != nil {
		port = "port " + pr.HTTPGet.Port.String()
	}
	return newProblem(p, cs.Name, "KD202", "Probe speaks HTTPS to a plain-HTTP port", Critical,
		fmt.Sprintf("container %s's %s probe uses scheme HTTPS, but the app answers plain HTTP on %s, so every probe fails (server gave HTTP response to HTTPS client), %s",
			cs.Name, kind, port, probeEffect(kind, cs.RestartCount)),
		"scheme|"+kind, "Set the probe's httpGet.scheme to HTTP, the default, or serve TLS on that port if the probe should use HTTPS.",
		eventEvidence(p.Ref(), e), probeSpecEvidence(p, cs.Name, kind))
}

// probeHost finds a failing httpGet or tcpSocket probe that sets host. The kubelet connects to that address instead of
// the pod's IP, from the node: localhost or 127.0.0.1 is the node itself, where the app is not listening, and any other
// address checks something other than this container.
func probeHost(ix *index, p kube.Pod, cs kube.ContainerStatus, kind string) *problem {
	c, _ := containerSpec(p, cs.Name)
	pr := probeOf(c, kind)
	if pr == nil {
		return nil
	}
	host, port := "", ""
	switch {
	case pr.HTTPGet != nil:
		host, port = pr.HTTPGet.Host, pr.HTTPGet.Port.String()
	case pr.TCPSocket != nil:
		host, port = pr.TCPSocket.Host, pr.TCPSocket.Port.String()
	}
	if host == "" || host == p.Status.PodIP {
		return nil
	}
	e, ok := probeEvent(ix, p, cs.Name, kind, reAnyProbeFailure)
	if !ok {
		return nil
	}
	where := "host " + host + ", not the pod"
	if loopback(host) {
		where = "host " + host + ", which the kubelet reaches on the node itself, not in the pod, where nothing listens on port " + port
	}
	return newProblem(p, cs.Name, "KD206", "Probe checks a host other than the pod", Critical,
		fmt.Sprintf("container %s's %s probe sets host, so the kubelet connects to %s, and the probe fails, %s", cs.Name, kind, where, probeEffect(kind, cs.RestartCount)),
		"host|"+kind+"|"+host,
		"Remove host from the probe so the kubelet connects to the pod's IP; to send a Host header for a virtual host, use httpGet.httpHeaders with name Host instead.",
		eventEvidence(p.Ref(), e), probeSpecEvidence(p, cs.Name, kind))
}

var reAnyProbeFailure = regexp.MustCompile(`(?i)probe (failed|errored)`)

var (
	reProbeRefused = regexp.MustCompile(`connect: connection refused`)
	// A flag that sets the address a server binds: --host 127.0.0.1, --bind=localhost, -b 127.0.0.1 and the like.
	reBindFlag = regexp.MustCompile(`(?i)(?:^|\s)(--?(?:host|bind|bind-address|bind-addr|listen|listen-address|listen-addr|address|addr|b|H))[= ]+(127\.0\.0\.1|localhost|\[?::1\]?)(?::(\d+))?(?:\s|$)`)
	// A server saying where it listens: "Listening on 127.0.0.1:8080", "Running on http://localhost:8080".
	reLoopbackLog = regexp.MustCompile(`(?i)(?:listen|running|serving|started|bound|available)[^\n]*?(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)`)
)

// bindEnv names the environment variables servers read their bind address from.
var bindEnv = map[string]bool{"HOST": true, "BIND": true, "BIND_ADDR": true, "BIND_ADDRESS": true, "LISTEN_ADDR": true,
	"LISTEN_ADDRESS": true, "LISTEN_HOST": true, "SERVER_HOST": true, "UVICORN_HOST": true, "GUNICORN_BIND": true}

// loopbackOnly says how the spec or the log shows the app listening on the loopback address only, for the port a
// probe uses: an address in the command (127.0.0.1:8080, --host localhost), a bind variable in env, or the server's
// own line in the log.
func loopbackOnly(c kube.Container, lines []string, port int32) (string, bool) {
	ps := strconv.Itoa(int(port))
	cmd := strings.Join(append(append([]string{}, c.Command...), c.Args...), " ")
	// The whole port: 127.0.0.1:8080 says nothing about a probe of port 80. A metrics or admin listener on the
	// loopback address beside the app's own is common.
	for _, a := range []string{"127.0.0.1:" + ps, "localhost:" + ps, "[::1]:" + ps} {
		for rest := cmd; ; {
			i := strings.Index(rest, a)
			if i < 0 {
				break
			}
			// After "://" it is a URL the command connects to, such as a wait loop's curl http://localhost:8080.
			url := i >= 3 && rest[i-3:i] == "://"
			if end := i + len(a); !url && (end == len(rest) || rest[end] < '0' || rest[end] > '9') {
				return fmt.Sprintf("its command binds %s", a), true
			}
			rest = rest[i+len(a):]
		}
	}
	for _, m := range reBindFlag.FindAllStringSubmatch(cmd, -1) {
		if m[3] == "" || m[3] == ps {
			return fmt.Sprintf("its command sets %s %s", m[1], m[2]), true
		}
	}
	for _, e := range c.Env {
		v := strings.TrimSuffix(e.Value, ":"+ps)
		if bindEnv[e.Name] && (v == "127.0.0.1" || v == "localhost" || v == "::1") {
			return fmt.Sprintf("its env sets %s=%s", e.Name, e.Value), true
		}
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if m := reLoopbackLog.FindStringSubmatch(lines[i]); m != nil && m[1] == ps {
			return fmt.Sprintf("its log says: %q", clip(lines[i], 160)), true
		}
	}
	return "", false
}

// probePort is the port number an HTTP or TCP probe of the pod's own address connects to, a named port looked up
// in the container's ports; 0 when the probe is of another type, sets a host, or names a port the container lacks.
func probePort(c kube.Container, kind string) int32 {
	pr := probeOf(c, kind)
	if pr == nil {
		return 0
	}
	var port kube.IntOrString
	switch {
	case pr.HTTPGet != nil && pr.HTTPGet.Host == "":
		port = pr.HTTPGet.Port
	case pr.TCPSocket != nil && pr.TCPSocket.Host == "":
		port = pr.TCPSocket.Port
	default:
		return 0
	}
	if !port.IsName {
		return port.Int
	}
	for _, cp := range c.Ports {
		if cp.Name == port.Str {
			return cp.ContainerPort
		}
	}
	return 0
}

// probeLoopback finds a probe that is refused because the app listens on 127.0.0.1 only. Inside a pod the loopback
// address is reachable from the pod's own containers and from nothing else: not the kubelet's probes, not Services,
// not other pods.
func probeLoopback(ix *index, p kube.Pod, cs kube.ContainerStatus, kind string) *problem {
	c, _ := containerSpec(p, cs.Name)
	n := probePort(c, kind)
	if n == 0 {
		return nil
	}
	e, ok := probeEvent(ix, p, cs.Name, kind, reProbeRefused)
	if !ok {
		return nil
	}
	how, ok := loopbackOnly(c, ix.logs[logKey{p.Metadata.Namespace, p.Metadata.Name, cs.Name}].Lines, n)
	if !ok {
		return nil
	}
	return newProblem(p, cs.Name, "KD215", "App listens on localhost only", Critical,
		fmt.Sprintf("container %s's %s probe is refused on port %d because the app listens on the loopback address only (%s): in a pod, 127.0.0.1 is reachable from the pod's own containers and from nothing else, not the kubelet, a Service or another pod, %s",
			cs.Name, kind, n, how, probeEffect(kind, cs.RestartCount)),
		"loopback|"+strconv.Itoa(int(n)),
		"Have the app listen on 0.0.0.0 (or [::]) instead of 127.0.0.1 or localhost: its bind flag or variable, such as --host 0.0.0.0.",
		eventEvidence(p.Ref(), e), probeSpecEvidence(p, cs.Name, kind),
		Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's command and env", cs.Name),
			Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].command}{" "}{.spec.containers[?(@.name=="%s")].args}{"\n"}{.spec.containers[?(@.name=="%s")].env}`, cs.Name, cs.Name, cs.Name))})
}

// The kubelet's gRPC probe messages (pkg/probe/grpc): a server without the health service, and a port where no gRPC
// server answers (it cannot connect, or the call fails before any reply).
var (
	reGRPCNoHealth = regexp.MustCompile(`does not implement the grpc health protocol`)
	reGRPCConnect  = regexp.MustCompile(`failed to connect service|health rpc probe failed|health rpc did not complete`)
)

// probeGRPC finds a failing gRPC probe that cannot pass: the server answers gRPC but does not implement
// grpc.health.v1.Health, or nothing on the port speaks gRPC at all (an HTTP/1 server, or nothing listening).
func probeGRPC(ix *index, p kube.Pod, cs kube.ContainerStatus, kind string) *problem {
	c, _ := containerSpec(p, cs.Name)
	pr := probeOf(c, kind)
	if pr == nil || pr.GRPC == nil {
		return nil
	}
	port := pr.GRPC.Port
	if e, ok := probeEvent(ix, p, cs.Name, kind, reGRPCNoHealth); ok {
		return newProblem(p, cs.Name, "KD209", "gRPC probe cannot pass on this port", Critical,
			fmt.Sprintf("container %s's %s probe calls the gRPC health service on port %d, and the server there answers gRPC but does not implement grpc.health.v1.Health, so the probe fails, %s", cs.Name, kind, port, probeEffect(kind, cs.RestartCount)),
			"grpc|"+kind, "Register the standard health service in the app (grpc-go: health.NewServer; most frameworks have it), or probe with tcpSocket or httpGet instead.",
			eventEvidence(p.Ref(), e), probeSpecEvidence(p, cs.Name, kind))
	}
	e, ok := probeEvent(ix, p, cs.Name, kind, reGRPCConnect)
	if !ok {
		return nil
	}
	declared := ""
	for _, cp := range c.Ports {
		if cp.ContainerPort == port && cp.Name != "" {
			declared = fmt.Sprintf(" (the container calls it %s)", cp.Name)
		}
	}
	return newProblem(p, cs.Name, "KD209", "gRPC probe cannot pass on this port", Critical,
		fmt.Sprintf("container %s's %s probe calls the gRPC health service on port %d%s, but nothing there speaks gRPC: the app serves something else on that port, such as plain HTTP, or does not listen on it, so the probe fails, %s", cs.Name, kind, port, declared, probeEffect(kind, cs.RestartCount)),
		"grpc|"+kind, "Point the probe's grpc.port at the app's gRPC port, or, if the app speaks HTTP, use an httpGet probe.",
		eventEvidence(p.Ref(), e), probeSpecEvidence(p, cs.Name, kind))
}

func loopback(host string) bool {
	return host == "localhost" || strings.HasPrefix(host, "127.") || host == "::1" || host == "[::1]"
}

var reProbePort = regexp.MustCompile(`(?i)probe errored`)

// probePortMissing finds a probe that names a port (port: health) the container does not declare. The kubelet cannot
// resolve the name, so it reports the probe as errored rather than failed: a readiness or startup probe never passes,
// and a liveness probe never fails, so it checks nothing.
func probePortMissing(ix *index, p kube.Pod, cs kube.ContainerStatus, kinds ...string) *problem {
	if cs.State.Running == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	for _, kind := range kinds {
		pr := probeOf(c, kind)
		if pr == nil {
			continue
		}
		var port kube.IntOrString
		switch {
		case pr.HTTPGet != nil:
			port = pr.HTTPGet.Port
		case pr.TCPSocket != nil:
			port = pr.TCPSocket.Port
		default:
			continue
		}
		if !port.IsName || declaresPort(c, port) {
			continue
		}
		var have []string
		for _, cp := range c.Ports {
			if cp.Name != "" {
				have = append(have, fmt.Sprintf("%s (%d)", cp.Name, cp.ContainerPort))
			} else {
				have = append(have, strconv.Itoa(int(cp.ContainerPort)))
			}
		}
		declared := "no ports"
		if len(have) > 0 {
			declared = "ports " + strings.Join(have, ", ")
		}
		var ev []Evidence
		if e, ok := probeEvent(ix, p, cs.Name, kind, reProbePort); ok {
			ev = append(ev, eventEvidence(p.Ref(), e))
		}
		ev = append(ev, probeSpecEvidence(p, cs.Name, kind),
			Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s declares %s", cs.Name, declared),
				Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].ports}`, cs.Name))})
		effect, sev := "so it never passes and the container never becomes ready", Critical
		switch kind {
		case "startup":
			effect = "so it never passes: the container is never marked started, its other probes never run, and it never becomes ready"
		case "liveness":
			effect, sev = "so it never fails either: it checks nothing and will not restart a hung container", Warning
		}
		return newProblem(p, cs.Name, "KD203", "Probe names a port the container does not have", sev,
			fmt.Sprintf("container %s's %s probe names port %q, but the container declares %s; the kubelet cannot resolve the name and reports the probe as errored, %s", cs.Name, kind, port.Str, declared, effect),
			"probeport|"+kind+"|"+port.Str,
			fmt.Sprintf("Name a port the container declares, or give the number; or add a ports entry named %q.", port.Str), ev...)
	}
	return nil
}

var reProbeStatus = regexp.MustCompile(`HTTP probe failed with statuscode: (\d+)`)

// probeStatus reads the HTTP status an httpGet probe was answered with and says what that status means for the
// probe, and what to change. The kubelet counts 200 to 399 as success, so only 4xx and 5xx fail a probe.
func probeStatus(ix *index, p kube.Pod, container, kind string) (what, fix string) {
	e, ok := probeEvent(ix, p, container, kind, reProbeStatus)
	if !ok {
		return "", ""
	}
	code, _ := strconv.Atoi(reProbeStatus.FindStringSubmatch(e.Message)[1])
	if code == 400 || code == 403 {
		if what, fix := hostRefused(ix, p, container, code); what != "" {
			return what, fix
		}
	}
	switch {
	case code == 404:
		return "the app answers 404, so it does not serve the probe's path", "Set the probe's path to one the app serves (its health endpoint), or add that endpoint to the app."
	case code == 401 || code == 403:
		return fmt.Sprintf("the app answers %d, so the probe's path needs credentials, and the kubelet sends none", code),
			"Probe a path that needs no authentication, or send what the app asks for with the probe's httpHeaders."
	case code == 400:
		return "the app answers 400, so it rejects the kubelet's request, often for its Host header (the pod's IP)",
			"Set the Host header the app expects with the probe's httpHeaders, or let the app accept health checks by IP."
	case code == 405:
		return "the app answers 405, so the probe's path does not accept GET", "Probe a path that answers GET; an httpGet probe sends nothing else."
	case code >= 500:
		return fmt.Sprintf("the app answers %d, so it serves the path and reports itself unhealthy", code),
			"The probe works; read the app's log for what its health check reports (a dependency it cannot reach, most often), and keep checks of other services out of a liveness probe."
	}
	return fmt.Sprintf("the app answers %d", code), "Point the probe at a path the app answers with a 2xx or 3xx status."
}

// reHostRefused is a web framework refusing a request for its Host header: Django's ALLOWED_HOSTS (400), Rails'
// host authorization (403), and Vite's allowedHosts (403). The kubelet's probe sends the pod's IP as the Host.
var reHostRefused = regexp.MustCompile(`Invalid HTTP_HOST header: '([^']+)'\. You may need to add '([^']+)' to (ALLOWED_HOSTS)` +
	`|(Blocked hosts?): (\S+)` +
	`|Blocked request\. This host \("([^"]+)"\) is not (allowed)`)

// hostRefused says that the app refuses the probe for its Host header, when its log shows the framework saying so.
func hostRefused(ix *index, p kube.Pod, container string, code int) (what, fix string) {
	line, m := lastMatch(ix.logs[logKey{p.Metadata.Namespace, p.Metadata.Name, container}].Lines, reHostRefused)
	if m == nil {
		return "", ""
	}
	host := m[1] + m[5] + m[6]
	header := "set the probe's httpHeaders to send a Host the app accepts (- name: Host, value: one of its names)"
	switch {
	case m[3] != "":
		return fmt.Sprintf("the app answers %d because Django refuses the Host header the kubelet sends, the pod's address %s, which is not in ALLOWED_HOSTS (its log says: %q)", code, host, clip(line, 160)),
			"Make the probe " + header + ", or let Django accept the pod's address (ALLOWED_HOSTS from an env var that holds the pod's IP through the downward API, status.podIP). ALLOWED_HOSTS = ['*'] would turn the check off for every request."
	case m[4] != "":
		return fmt.Sprintf("the app answers %d because Rails' host authorization blocks the Host header the kubelet sends, the pod's address %s (its log says: %q)", code, host, clip(line, 160)),
			"Exclude the health check's path from host authorization (config.host_authorization = { exclude: ->(request) { request.path == \"/up\" } }), or " + header + "."
	default:
		return fmt.Sprintf("the app answers %d because Vite's dev server refuses the Host header the kubelet sends, the pod's address %s (its log says: %q)", code, host, clip(line, 160)),
			"Serve the built app rather than Vite's dev server; meanwhile " + header + ", or add the name to server.allowedHosts."
	}
}

// reAnnounced matches a log line in which an app says it has started serving.
var reAnnounced = regexp.MustCompile(`(?i)\blisten|\bserving\b|\bstarted\b|\bready\b|up and running`)

// killedWhileStarting finds a container its liveness probe kills before the app has started: every probe finds
// nothing listening (connection refused), each run lasts about as long as the probe allows before it gives up, and
// the run's log shows no error and no sign the app was serving, and the probe checks a port the container declares. With no startupProbe, the liveness probe begins
// after initialDelaySeconds, and an app that takes longer than that plus periodSeconds x failureThreshold to start
// is killed every time, before it ever listens.
func killedWhileStarting(ix *index, p kube.Pod, cs kube.ContainerStatus, c kube.Container, ev []Evidence) *problem {
	pr := c.LivenessProbe
	t := cs.LastTerminationState.Terminated
	if pr == nil || c.StartupProbe != nil || pr.Exec != nil || t == nil || t.StartedAt.IsZero() || t.FinishedAt.IsZero() {
		return nil
	}
	// The probe must check a port the container declares: one it does not is more likely the wrong port than a slow
	// start, and the app need not say where it listens.
	var target kube.IntOrString
	switch {
	case pr.HTTPGet != nil:
		target = pr.HTTPGet.Port
	case pr.TCPSocket != nil:
		target = pr.TCPSocket.Port
	case pr.GRPC != nil:
		target = kube.IntOrString{Int: pr.GRPC.Port}
	}
	if !declaresPort(c, target) {
		return nil
	}
	port := "port " + target.String()
	e, ok := probeEvent(ix, p, cs.Name, "liveness", reProbeRefused)
	if !ok {
		return nil
	}
	period, threshold := pr.PeriodSeconds, pr.FailureThreshold
	if period == 0 {
		period = 10
	}
	if threshold == 0 {
		threshold = 3
	}
	budget := pr.InitialDelaySeconds + period*threshold
	grace := int64(30)
	if p.Spec.TerminationGracePeriodSeconds != nil {
		grace = *p.Spec.TerminationGracePeriodSeconds
	}
	ran := t.FinishedAt.Sub(t.StartedAt).Seconds()
	if ran < float64(pr.InitialDelaySeconds) || ran > float64(int64(budget)+grace+10) {
		return nil // it ran well past the probe's allowance: it started, and stopped answering later
	}
	log := ix.logs[logKey{p.Metadata.Namespace, p.Metadata.Name, cs.Name}]
	if !log.Previous {
		return nil
	}
	last := ""
	for _, l := range log.Lines {
		if reErrorLine.MatchString(l) || reAnnounced.MatchString(l) {
			return nil
		}
		if strings.TrimSpace(l) != "" {
			last = l
		}
	}
	cause := fmt.Sprintf("container %s is killed by its liveness probe before it has started: every probe finds nothing listening on %s (connection refused), the probe gives up after about %ds (initialDelaySeconds %d, then periodSeconds %d x failureThreshold %d), there is no startupProbe, and each run ends after %.0fs with no error in its log",
		cs.Name, port, budget, pr.InitialDelaySeconds, period, threshold, ran)
	if last != "" {
		cause += fmt.Sprintf(", the last line still about starting: %q", clip(last, 160))
	}
	cause += fmt.Sprintf(" (%d restarts)", cs.RestartCount)
	fix := fmt.Sprintf("Add a startupProbe that checks %s like the liveness probe, with failureThreshold x periodSeconds longer than the app takes to start (the liveness probe begins only once it passes), or make the app start faster. A longer initialDelaySeconds also works, but delays the first check of every start.", port)
	return newProblem(p, cs.Name, "KD306", "Liveness probe kills the container before it has started", Critical, cause, "startkill|"+port, fix,
		append(ev, eventEvidence(p.Ref(), e), probeSpecEvidence(p, cs.Name, "liveness"),
			Evidence{Object: p.Ref(), What: fmt.Sprintf("the last run lasted %.0fs", ran), Command: cmdContainerState(p, cs.Name, "lastState.terminated")})...)
}

// probeUDP finds an HTTP or TCP probe aimed at a port the container declares for UDP only: a DNS server's 53, a
// syslog or StatsD receiver. Probes connect over TCP, where nothing listens, so the probe is refused for ever.
func probeUDP(ix *index, p kube.Pod, cs kube.ContainerStatus, kind string) *problem {
	c, _ := containerSpec(p, cs.Name)
	pr := probeOf(c, kind)
	if pr == nil {
		return nil
	}
	var port kube.IntOrString
	how := "tcpSocket"
	switch {
	case pr.TCPSocket != nil:
		port = pr.TCPSocket.Port
	case pr.HTTPGet != nil:
		port, how = pr.HTTPGet.Port, "httpGet"
	default:
		return nil
	}
	var udp *kube.ContainerPort
	tcp := false
	for i, cp := range c.Ports {
		if port.IsName && cp.Name != port.Str || !port.IsName && cp.ContainerPort != port.Int {
			continue
		}
		if cp.Protocol == "UDP" {
			udp = &c.Ports[i]
		} else if cp.Protocol == "" || cp.Protocol == "TCP" {
			tcp = true
		}
	}
	if udp == nil || tcp {
		return nil
	}
	e, ok := probeEvent(ix, p, cs.Name, kind, reAnyProbeFailure)
	if !ok {
		return nil
	}
	named := ""
	if port.IsName {
		named = fmt.Sprintf(" (named %s)", port.Str)
	}
	return newProblem(p, cs.Name, "KD212", "Probe connects over TCP to a UDP port", Critical,
		fmt.Sprintf("container %s's %s probe (%s) checks port %d%s, which the container declares for UDP only: probes connect over TCP, where nothing listens on that port, so the probe fails, %s",
			cs.Name, kind, how, udp.ContainerPort, named, probeEffect(kind, cs.RestartCount)),
		"udp|"+kind+"|"+strconv.Itoa(int(udp.ContainerPort)),
		fmt.Sprintf("Probe a TCP port the app serves (a health or metrics endpoint), or use an exec probe that sends a real query (a DNS server: nslookup or dig against 127.0.0.1); a probe cannot check UDP port %d.", udp.ContainerPort),
		eventEvidence(p.Ref(), e), probeSpecEvidence(p, cs.Name, kind),
		Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's ports", cs.Name),
			Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].ports}`, cs.Name))})
}
