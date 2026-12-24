package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// dnsOnly is the usual first egress policy: the pods may resolve names and nothing else.
func dnsOnly() kube.NetworkPolicy {
	var np kube.NetworkPolicy
	np.Metadata = kube.ObjectMeta{Name: "dns-only", Namespace: "shop"}
	np.Spec.PodSelector = kube.LabelSelector{}
	np.Spec.PolicyTypes = []string{"Egress"}
	np.Spec.Egress = []kube.NetworkPolicyRule{{To: []kube.NetworkPolicyPeer{{NamespaceSelector: &kube.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}}}},
		Ports: []kube.NetworkPolicyPort{{Port: &kube.IntOrString{Int: 53}}}}}
	return np
}

func TestNetworkPolicyBlocksTheConnectionToAnAddressOutsideTheCluster(t *testing.T) {
	s := limitApp("Connecting to api.stripe.com (52.6.4.9:443)", "wget: download timed out")
	s.NetworkPolicies = []kube.NetworkPolicy{dnsOnly()}
	f := only(t, Diagnose(s))
	expect(t, f, "KD384", "Deployment shop/web", "connection to api.stripe.com (52.6.4.9) port 443, outside the cluster, times out", "(dns-only)", "match pods only")
	if !strings.Contains(f.Fix, "ipBlock for 52.6.4.9/32 on port 443") || !strings.Contains(f.Fix, "toFQDNs") {
		t.Errorf("fix %q", f.Fix)
	}

	// An ipBlock that holds the address, less an except that does not, lets it out: not this rule.
	allow := kube.NetworkPolicyRule{To: []kube.NetworkPolicyPeer{{IPBlock: &kube.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"10.0.0.0/8"}}}}}
	s.NetworkPolicies[0].Spec.Egress = append(s.NetworkPolicies[0].Spec.Egress, allow)
	if f := only(t, Diagnose(s)); f.Rule == "KD384" {
		t.Errorf("blamed a policy that allows the address: %s", f.Cause)
	}
	// An ipBlock elsewhere does not, nor one on another port.
	s.NetworkPolicies[0].Spec.Egress[1] = kube.NetworkPolicyRule{To: []kube.NetworkPolicyPeer{{IPBlock: &kube.IPBlock{CIDR: "192.168.0.0/16"}}}}
	expect(t, only(t, Diagnose(s)), "KD384", "Deployment shop/web", "api.stripe.com")
	s.NetworkPolicies[0].Spec.Egress[1] = kube.NetworkPolicyRule{To: []kube.NetworkPolicyPeer{{IPBlock: &kube.IPBlock{CIDR: "0.0.0.0/0"}}}, Ports: []kube.NetworkPolicyPort{{Port: &kube.IntOrString{Int: 80}}}}
	expect(t, only(t, Diagnose(s)), "KD384", "Deployment shop/web", "port 443")

	// A Go client names the address itself.
	s.NetworkPolicies[0].Spec.Egress = s.NetworkPolicies[0].Spec.Egress[:1]
	s.Logs[0].Lines = []string{`Post "https://hooks.example.com/notify": dial tcp 203.0.113.7:443: i/o timeout`}
	expect(t, only(t, Diagnose(s)), "KD384", "Deployment shop/web", "203.0.113.7 port 443")

	// An IPv6 address has no dot in it, and is an address all the same, not a bare name of the cluster's.
	s.Logs[0].Lines = []string{`Post "https://hooks.example.com/notify": dial tcp [2001:db8::7]:443: i/o timeout`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD384", "Deployment shop/web", "2001:db8::7 port 443")
	if !strings.Contains(f.Fix, "ipBlock for 2001:db8::7/128 on port 443") {
		t.Errorf("fix %q", f.Fix)
	}
	s.NetworkPolicies[0].Spec.Egress = append(s.NetworkPolicies[0].Spec.Egress, kube.NetworkPolicyRule{To: []kube.NetworkPolicyPeer{{IPBlock: &kube.IPBlock{CIDR: "2001:db8::/32"}}}})
	if f := only(t, Diagnose(s)); f.Rule == "KD384" {
		t.Errorf("blamed a policy whose ipBlock holds the IPv6 address: %s", f.Cause)
	}
	s.NetworkPolicies[0].Spec.Egress = s.NetworkPolicies[0].Spec.Egress[:1]

	// A name the log does not resolve, with an ipBlock rule present, might be allowed: nothing is claimed.
	s.NetworkPolicies[0].Spec.Egress = append(s.NetworkPolicies[0].Spec.Egress, kube.NetworkPolicyRule{To: []kube.NetworkPolicyPeer{{IPBlock: &kube.IPBlock{CIDR: "52.0.0.0/8"}}}})
	s.Logs[0].Lines = []string{"curl: (28) Failed to connect to api.stripe.com port 443 after 10001 ms: Timeout was reached"}
	if f := only(t, Diagnose(s)); f.Rule == "KD384" {
		t.Errorf("claimed a block for an address it does not know: %s", f.Cause)
	}

	// No egress policy selects the pod: a timeout is not the policy's.
	s.NetworkPolicies = nil
	s.Logs[0].Lines = []string{"Connecting to api.stripe.com (52.6.4.9:443)", "wget: download timed out"}
	if f := only(t, Diagnose(s)); f.Rule == "KD384" {
		t.Errorf("blamed a policy that does not exist: %s", f.Cause)
	}
}
