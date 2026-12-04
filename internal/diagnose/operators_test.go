package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// certificate is a cert-manager Certificate of namespace shop that writes secret, issued by the named issuer.
func certificate(name, secret, issuerKind, issuer string, conds ...kube.Condition) kube.Certificate {
	var c kube.Certificate
	c.Metadata = kube.ObjectMeta{Name: name, Namespace: "shop"}
	c.Spec.SecretName, c.Spec.DNSNames = secret, []string{"shop.example.com"}
	c.Spec.IssuerRef.Name, c.Spec.IssuerRef.Kind = issuer, issuerKind
	c.Status.Conditions = conds
	return c
}

func provider(ns, name string, conds ...kube.Condition) kube.Provider {
	var x kube.Provider
	x.Metadata = kube.ObjectMeta{Name: name, Namespace: ns}
	x.Status.Conditions = conds
	return x
}

// webhookMountsTLS is a pod waiting for its Secret volume shop-tls, which does not exist.
func webhookMountsTLS() *snapshot.Snapshot {
	s := snap()
	p := pod("webhook", "")
	p.Status.Phase = "Pending"
	waiting(&p, "ContainerCreating", "")
	p.Spec.Volumes = []kube.Volume{{Name: "certs", Secret: &kube.SecretVolumeSource{SecretName: "shop-tls"}}}
	s.Pods = []kube.Pod{p}
	s.Events = []kube.Event{event("Pod", "webhook", "FailedMount", `MountVolume.SetUp failed for volume "certs" : secret "shop-tls" not found`, 0)}
	return s
}

var notIssued = kube.Condition{Type: "Ready", Status: "False", Reason: "DoesNotExist", Message: "Issuing certificate as Secret does not exist"}

func TestSecretMissingBecauseCertificateIsNotIssued(t *testing.T) {
	s := webhookMountsTLS()
	expect(t, only(t, Diagnose(s)), "KD131", "Pod shop/webhook", "a volume of the pod needs Secret shop-tls")

	// cert-manager's Certificate writes it and is not ready; its ClusterIssuer is fine.
	s.Certificates = []kube.Certificate{certificate("shop-tls", "shop-tls", "ClusterIssuer", "letsencrypt", notIssued)}
	s.ClusterIssuers = []kube.Provider{provider("", "letsencrypt", kube.Condition{Type: "Ready", Status: "True"})}
	f := only(t, Diagnose(s))
	expect(t, f, "KD420", "Pod shop/webhook", "a volume of the pod needs Secret shop-tls, which does not exist in namespace shop: cert-manager's Certificate shop-tls writes it",
		`it is not ready (DoesNotExist): "Issuing certificate as Secret does not exist"`)
	if strings.Contains(f.Cause, "issuer it names") || !strings.Contains(f.Fix, "kubectl describe certificate shop-tls -n shop") {
		t.Errorf("cause %q fix %q", f.Cause, f.Fix)
	}

	// The ClusterIssuer it names does not exist; one near it does.
	s.Certificates[0].Spec.IssuerRef.Name = "letsencrpyt"
	f = only(t, Diagnose(s))
	expect(t, f, "KD420", "Pod shop/webhook", "the issuer it names is the cause: ClusterIssuer letsencrpyt does not exist; there is a ClusterIssuer letsencrypt")
	if !strings.Contains(f.Fix, "create ClusterIssuer letsencrpyt") {
		t.Errorf("fix %q", f.Fix)
	}

	// An Issuer of the namespace that is not ready: its own message. An Issuer of another namespace does not count.
	s.Certificates[0].Spec.IssuerRef.Name, s.Certificates[0].Spec.IssuerRef.Kind = "ca", ""
	s.Issuers = []kube.Provider{provider("shop", "ca", kube.Condition{Type: "Ready", Status: "False", Reason: "ErrGetKeyPair", Message: `Error getting keypair for CA issuer: secret "ca-key-pair" not found`})}
	f = only(t, Diagnose(s))
	expect(t, f, "KD420", "Pod shop/webhook", `Issuer ca is not ready (ErrGetKeyPair): "Error getting keypair for CA issuer`)
	if !strings.Contains(f.Fix, "An Issuer serves only its own namespace") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Issuers[0].Metadata.Namespace = "certs"
	expect(t, only(t, Diagnose(s)), "KD420", "Pod shop/webhook", "Issuer ca does not exist")
	// Issuers not read: nothing said of the issuer.
	s.Gaps = []snapshot.Gap{{Resource: "issuers.cert-manager.io"}}
	if f = only(t, Diagnose(s)); f.Rule != "KD420" || strings.Contains(f.Cause, "issuer it names") {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
	s.Gaps = nil
	// An external issuer (another API group) is not judged.
	s.Certificates[0].Spec.IssuerRef.Group = "awspca.cert-manager.io"
	if f = only(t, Diagnose(s)); strings.Contains(f.Cause, "issuer it names") {
		t.Errorf("external issuer judged: %s", f.Cause)
	}

	// No status at all: cert-manager has not seen it.
	s.Certificates[0].Status.Conditions = nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD420", "Pod shop/webhook", "it has no status at all, so cert-manager has not acted on it")
	if !strings.Contains(f.Fix, "kubectl get pods -n cert-manager") {
		t.Errorf("fix %q", f.Fix)
	}

	// A Certificate that says it is ready, or writes another Secret, or is of another namespace: KD131 as before.
	s.Certificates[0].Status.Conditions = []kube.Condition{{Type: "Ready", Status: "True"}}
	expect(t, only(t, Diagnose(s)), "KD131", "Pod shop/webhook", "needs Secret shop-tls")
	s.Certificates[0].Status.Conditions = []kube.Condition{notIssued}
	s.Certificates[0].Spec.SecretName = "other-tls"
	expect(t, only(t, Diagnose(s)), "KD131", "Pod shop/webhook", "needs Secret shop-tls")
	s.Certificates[0].Spec.SecretName, s.Certificates[0].Metadata.Namespace = "shop-tls", "certs"
	expect(t, only(t, Diagnose(s)), "KD131", "Pod shop/webhook", "needs Secret shop-tls")
}

func TestIngressAndGatewaySecretFromAnUnissuedCertificate(t *testing.T) {
	s := snap()
	defaultIngressClass(s)
	deployment(s, "web", 1, 1)
	s.Pods = []kube.Pod{pod("web-rs-a", "web")}
	s.Services = []kube.Service{service("web", map[string]string{"app": "web"}, named("http"))}
	s.EndpointSlices = []kube.EndpointSlice{slice("web", 1)}
	ing := ingress("shop", "web", 80, "")
	ing.Spec.TLS = []kube.IngressTLS{{Hosts: []string{"shop.example.com"}, SecretName: "shop-tls"}}
	s.Ingresses = []kube.Ingress{ing}
	s.Certificates = []kube.Certificate{certificate("shop-tls", "shop-tls", "ClusterIssuer", "letsencrypt", notIssued)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD420", "Ingress shop/shop", "serves TLS for shop.example.com from Secret shop-tls, which does not exist in namespace shop: cert-manager's Certificate shop-tls writes it",
		"the issuer it names is the cause: ClusterIssuer letsencrypt does not exist", "the controller serves its default certificate")
	// The Secret exists but holds no certificate: KD169's, whatever the Certificate says.
	s.Secrets = []kube.KeySet{{Namespace: "shop", Name: "shop-tls", Type: "Opaque", Keys: []string{"cert.pem"}}}
	expect(t, only(t, Diagnose(s)), "KD169", "Ingress shop/shop", "which has no tls.crt and tls.key")

	// A Gateway listener's certificate Secret, from the same Certificate.
	g := gatewaySnapshot()
	l := kube.Listener{Name: "https", Port: 443, Protocol: "HTTPS"}
	l.TLS = &struct {
		Mode            string `json:"mode,omitempty"`
		CertificateRefs []struct {
			Group     string `json:"group,omitempty"`
			Kind      string `json:"kind,omitempty"`
			Name      string `json:"name"`
			Namespace string `json:"namespace,omitempty"`
		} `json:"certificateRefs,omitempty"`
	}{}
	l.TLS.CertificateRefs = append(l.TLS.CertificateRefs, struct {
		Group     string `json:"group,omitempty"`
		Kind      string `json:"kind,omitempty"`
		Name      string `json:"name"`
		Namespace string `json:"namespace,omitempty"`
	}{Name: "shop-tls"})
	g.Gateways[0].Spec.Listeners = append(g.Gateways[0].Spec.Listeners, l)
	g.Certificates = []kube.Certificate{certificate("shop-tls", "shop-tls", "ClusterIssuer", "letsencrypt", notIssued)}
	g.ClusterIssuers = []kube.Provider{provider("", "letsencrypt", kube.Condition{Type: "Ready", Status: "True"})}
	expect(t, only(t, Diagnose(g)), "KD420", "Gateway shop/public", "listener https of Gateway public (port 443, HTTPS) terminates TLS with Secret shop-tls, which does not exist in namespace shop: cert-manager's Certificate shop-tls writes it",
		"the controller cannot serve the listener")
}
