package diagnose

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// proxyVars are the variables HTTP clients read a proxy from, in the order they are looked up here.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"}

// A client that could not use its proxy, as Go, curl and Python's requests say it.
var reProxyFailed = regexp.MustCompile(`(?i)proxyconnect tcp|could not resolve proxy|cannot connect to proxy|unable to connect to proxy|tunnel connection failed|received HTTP code \d+ from proxy|CONNECT tunnel failed|ProxyError`)

// A failed lookup or connection, to be read next to the proxy's own host name.
var reHostFailed = regexp.MustCompile(`(?i)bad address|could not resolve|no such host|name or service not known|name resolution|connection refused|timed out|timeout|unreachable`)

// reNameFailed is a name that did not resolve, said without the name.
var reNameFailed = regexp.MustCompile(`(?i)name or service not known|temporary failure in name resolution|nodename nor servname provided`)

// proxyOf returns the proxy a container's env tells its HTTP clients to use: the variable, its value and the host.
func proxyOf(c kube.Container) (name, value, host string) {
	for _, v := range proxyVars {
		for _, e := range c.Env {
			if e.Name != v || e.Value == "" {
				continue
			}
			raw := e.Value
			if !strings.Contains(raw, "://") {
				raw = "http://" + raw
			}
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				return e.Name, e.Value, u.Hostname()
			}
		}
	}
	return "", "", ""
}

// noProxyCovers reports whether a NO_PROXY list keeps a host off the proxy: the host itself, a domain it ends with
// (.svc and svc both cover db.shop.svc), a CIDR that holds its address, or *.
func noProxyCovers(list, host string) bool {
	ip := net.ParseIP(host)
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if e == "*" || strings.EqualFold(e, host) {
			return true
		}
		if _, cidr, err := net.ParseCIDR(e); err == nil {
			if ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if ip == nil && strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(e, "*"), "."))) {
			return true
		}
	}
	return false
}

// proxiedClusterCall is KD338: the container's env names an HTTP proxy, the call that fails went to that proxy, and
// what the app was calling is a Service of the cluster that NO_PROXY does not keep off it. A proxy outside the
// cluster cannot resolve or reach a Service name, so the call fails there even when the Service is healthy; and
// NO_PROXY matches the host as the app wrote it, so .svc does not cover a bare db.
func proxiedClusterCall(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, ok := containerSpec(p, cs.Name)
	if !ok {
		return nil
	}
	name, value, proxyHost := proxyOf(c)
	if name == "" {
		return nil
	}
	value = shown(value) // a proxy URL often carries a user and password
	noProxy := ""
	for _, e := range c.Env {
		if e.Name == "NO_PROXY" || e.Name == "no_proxy" {
			noProxy = e.Value
		}
	}
	at := -1
	for i := len(lines) - 1; i >= 0 && at < 0; i-- {
		switch {
		case reProxyFailed.MatchString(lines[i]), strings.Contains(lines[i], proxyHost) && reHostFailed.MatchString(lines[i]):
			at = i
		case reNameFailed.MatchString(lines[i]):
			// A lookup that fails with no name given (Python's), on a call to a Service that exists and so does
			// resolve: the name that did not resolve is the proxy's, the one hop the client makes itself.
			_, h, _ := peerNear(lines, i)
			if svc, ok := serviceByHost(ix, p.Metadata.Namespace, h); ok && svc.Metadata.Name != "" && !noProxyCovers(noProxy, h) {
				at = i
			}
		}
	}
	if at < 0 {
		return nil
	}
	_, host, port := peerNear(lines, at)
	if host == proxyHost {
		host = ""
	}
	said := fmt.Sprintf("its log says: %q", clip(lines[at], 200))
	env := Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s sets %s=%s and NO_PROXY=%s", cs.Name, name, value, noProxy),
		Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].env}`, cs.Name))}
	peer, svc := peerText(ix, p.Metadata.Namespace, host, port)
	inCluster := svc != nil || strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".cluster.local")
	if host == "" || !inCluster || noProxyCovers(noProxy, host) {
		cause := fmt.Sprintf("container %s exits because the proxy its env names (%s=%s) cannot be used: it does not resolve, does not answer or refuses the request", cs.Name, name, value)
		return newProblem(p, cs.Name, "KD338", "Container's proxy settings send its calls to a proxy that fails them", Critical, cause+"; "+said, "proxy|"+proxyHost,
			fmt.Sprintf("Check the proxy address in %s, and that pods can reach it (DNS for %s, and an egress NetworkPolicy that allows it); remove the variable if this workload needs no proxy.", name, proxyHost), append(ev, env)...)
	}
	have := "NO_PROXY is not set"
	if noProxy != "" {
		have = fmt.Sprintf("NO_PROXY (%s) does not cover %s", noProxy, host)
	}
	cause := fmt.Sprintf("container %s exits because its call to %s goes to the proxy %s (%s) and fails there: %s, and a proxy outside the cluster cannot resolve or reach a Service", cs.Name, peer, proxyHost, name, have)
	add := ".svc,.cluster.local"
	if !strings.Contains(host, ".") {
		add = host + "," + add
		cause += "; NO_PROXY is matched against the host as the app writes it, so a bare Service name must be listed itself"
	}
	fix := fmt.Sprintf("Keep cluster traffic off the proxy: add %s to NO_PROXY (and no_proxy; some clients read only one), with the Service address range for calls by cluster IP.", add)
	if svc != nil {
		env2 := Evidence{Object: svc.Ref(), What: fmt.Sprintf("%s is Service %s of the cluster", host, svc.Metadata.Name), Command: cmdGet("service", svc.Metadata.Namespace, svc.Metadata.Name, `{.spec.clusterIP}`)}
		ev = append(ev, env2)
	}
	return newProblem(p, cs.Name, "KD338", "Container's proxy settings send its calls to a proxy that fails them", Critical, cause+"; "+said, "proxy|"+proxyHost, fix, append(ev, env)...)
}
