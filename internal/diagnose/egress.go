package diagnose

import (
	"fmt"
	"net"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// insideCluster reports whether a host a pod connected to is the cluster's own: a Service's name or cluster IP in any
// namespace, the API server, a pod's address, or a cluster DNS name.
func insideCluster(ix *index, host string, port int32) bool {
	h := strings.TrimSuffix(host, ".")
	// A cluster name, or a bare name the search path makes one. An IPv6 address has no dot either, and is no name.
	if strings.HasSuffix(h, ".svc") || strings.Contains(h, ".svc.") || strings.HasSuffix(h, ".cluster.local") || !strings.Contains(h, ".") && net.ParseIP(h) == nil {
		return true
	}
	if apiServerHost(ix, h, port) {
		return true
	}
	for _, svc := range ix.s.Services {
		if svc.Spec.ClusterIP == h || h == svc.Metadata.Name+"."+svc.Metadata.Namespace {
			return true
		}
	}
	for _, p := range ix.s.Pods {
		if p.Status.PodIP == h {
			return true
		}
	}
	return false
}

// egressAddress is the address a timed-out connection went to: the host itself when it is an IP, else the address
// busybox's "Connecting to host (ip:port)" line gives for it; "" when the log does not say.
func egressAddress(host string, lines []string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if m := reConnecting.FindStringSubmatch(lines[i]); m != nil && m[1] == host {
			return m[2]
		}
	}
	return ""
}

// ipBlockAllows reports whether an ipBlock admits the address.
func ipBlockAllows(b kube.IPBlock, ip net.IP) bool {
	_, n, err := net.ParseCIDR(b.CIDR)
	if err != nil || !n.Contains(ip) {
		return false
	}
	for _, e := range b.Except {
		if _, x, err := net.ParseCIDR(e); err == nil && x.Contains(ip) {
			return false
		}
	}
	return true
}

// egressBlocksOutside is KD384: a container exits after its connection to an address outside the cluster timed out,
// and the egress NetworkPolicies that select its pod allow nothing that reaches it. Pod and namespace selectors match
// pods only, never an outside address; only an ipBlock that holds the address, or a rule without peers, lets it out.
// With the address unknown (a name the log does not resolve), any ipBlock might hold it, and nothing is claimed.
func egressBlocksOutside(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	host, port, line := timedOutHost(lines)
	if host == "" || insideCluster(ix, host, port) {
		return nil
	}
	addr := egressAddress(host, lines)
	ip := net.ParseIP(addr)
	var policies []string
	for _, np := range ix.s.NetworkPolicies {
		if np.Metadata.Namespace != p.Metadata.Namespace || !np.AppliesToEgress() || !np.Spec.PodSelector.Matches(p.Metadata.Labels) {
			continue
		}
		policies = append(policies, np.Metadata.Name)
		for _, rule := range np.Spec.Egress {
			ports := len(rule.Ports) == 0
			for _, pp := range rule.Ports {
				if pp.Port == nil || pp.Port.IsName || port == 0 || pp.Admits(port, "") {
					ports = true
				}
			}
			peers := len(rule.To) == 0
			for _, to := range rule.To {
				if to.IPBlock != nil && (ip == nil || ipBlockAllows(*to.IPBlock, ip)) {
					peers = true
				}
			}
			if ports && peers {
				return nil // a rule allows it, or might: claim nothing
			}
		}
	}
	if len(policies) == 0 {
		return nil
	}
	ns := p.Metadata.Namespace
	target := host
	if addr != "" && addr != host {
		target = fmt.Sprintf("%s (%s)", host, addr)
	}
	if port != 0 {
		target += fmt.Sprintf(" port %d", port)
	}
	cidr := "the address's CIDR"
	if ip != nil {
		cidr = addr + "/32"
		if ip.To4() == nil {
			cidr = addr + "/128"
		}
	}
	cause := fmt.Sprintf("container %s exits because its connection to %s, outside the cluster, times out: the egress NetworkPolicies that select its pod (%s) allow no ipBlock that holds the address, and their pod and namespace selectors match pods only, never an outside address, so the traffic is dropped; its log says: %q",
		cs.Name, target, strings.Join(policies, ", "), clip(line, 200))
	fix := fmt.Sprintf("Add an egress rule to %s with an ipBlock for %s on port %d. A NetworkPolicy cannot name a host: for a name whose addresses change, use the CNI's own policy with domain names (Cilium's toFQDNs, Calico's domains) or an egress gateway.", policies[0], cidr, port)
	return newProblem(p, cs.Name, "KD384", "NetworkPolicy blocks the pod's connection to an address outside the cluster", Critical, cause, "npout|"+host, fix,
		append(ev, Evidence{Object: kube.Ref{Kind: "NetworkPolicy", Namespace: ns, Name: policies[0]},
			What: fmt.Sprintf("the egress rules of %s, which select the pod", strings.Join(policies, ", ")), Command: kubectl("get", "networkpolicies", "-n", ns, "-o", "yaml")})...)
}
