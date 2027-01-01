package diagnose

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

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
	// The name is a ClusterIssuer's, and the issuerRef left the kind out, which means Issuer.
	s.ClusterIssuers = append(s.ClusterIssuers, provider("", "ca", kube.Condition{Type: "Ready", Status: "True"}))
	f = only(t, Diagnose(s))
	expect(t, f, "KD420", "Pod shop/webhook", "Issuer ca does not exist; there is a ClusterIssuer ca, and a reference that does not say kind: ClusterIssuer is not to it")
	if !strings.Contains(f.Fix, "Set kind: ClusterIssuer in Certificate shop-tls's issuerRef") {
		t.Errorf("fix %q", f.Fix)
	}
	s.ClusterIssuers = s.ClusterIssuers[:len(s.ClusterIssuers)-1]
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

func TestSecretMissingBecauseExternalSecretDoesNotSync(t *testing.T) {
	s := snap()
	deployment(s, "api", 1, 0)
	p := pod("api-rs-a", "api")
	p.Spec.Containers[0].EnvFrom = []kube.EnvFromSource{{SecretRef: &kube.NameRef{Name: "db-credentials"}}}
	waiting(&p, "CreateContainerConfigError", `secret "db-credentials" not found`)
	s.Pods = []kube.Pod{p}
	var es kube.ExternalSecret
	es.Metadata = kube.ObjectMeta{Name: "db", Namespace: "shop"}
	es.Spec.SecretStoreRef.Name, es.Spec.Target.Name = "vault", "db-credentials"
	es.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "False", Reason: "SecretSyncedError", Message: "could not get secret data from provider"}}
	s.ExternalSecrets = []kube.ExternalSecret{es}
	s.SecretStores = []kube.Provider{provider("shop", "vault", kube.Condition{Type: "Ready", Status: "True"})}
	f := only(t, Diagnose(s))
	expect(t, f, "KD421", "Deployment shop/api", "container web needs Secret db-credentials, which does not exist in namespace shop: ExternalSecret db writes it from SecretStore vault",
		`it is not ready (SecretSyncedError): "could not get secret data from provider"`)
	if strings.Contains(f.Cause, "store it reads through") || !strings.Contains(f.Fix, "kubectl describe externalsecret db -n shop") || !strings.Contains(f.Fix, "is in the operator's log") {
		t.Errorf("cause %q fix %q", f.Cause, f.Fix)
	}
	// Neither the condition nor the event of a 2.x release says which key: the spec does.
	if err := json.Unmarshal([]byte(`{"data": [{"remoteRef": {"key": "/shop/database", "property": "user"}}, {"remoteRef": {"key": "/shop/database", "property": "password"}}], "dataFrom": [{"extract": {"key": "/shop/api"}}]}`), &s.ExternalSecrets[0].Spec); err != nil {
		t.Fatal(err)
	}
	expect(t, only(t, Diagnose(s)), "KD421", "Deployment shop/api", "it asks the store for /shop/database, /shop/api")

	// The store is not ready: its own message is the cause.
	s.SecretStores[0].Status.Conditions = []kube.Condition{{Type: "Ready", Status: "False", Reason: "InvalidProviderConfig", Message: "unable to log in with Kubernetes auth: permission denied"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD421", "Deployment shop/api", `the store it reads through is the cause: SecretStore vault is not ready (InvalidProviderConfig): "unable to log in with Kubernetes auth: permission denied"`)
	if !strings.Contains(f.Fix, "Fix SecretStore vault, which exists and is not ready") || strings.Contains(f.Fix, "create") {
		t.Errorf("fix %q", f.Fix)
	}
	// The store is a ClusterSecretStore, and the secretStoreRef left the kind out, which means SecretStore.
	s.SecretStores, s.ClusterSecretStores = nil, []kube.Provider{provider("", "vault", kube.Condition{Type: "Ready", Status: "True"})}
	f = only(t, Diagnose(s))
	expect(t, f, "KD421", "Deployment shop/api", "SecretStore vault does not exist; there is a ClusterSecretStore vault")
	if !strings.Contains(f.Fix, "Set kind: ClusterSecretStore in ExternalSecret db's secretStoreRef") {
		t.Errorf("fix %q", f.Fix)
	}
	// A ClusterSecretStore that does not exist, with a near one.
	store := &s.ExternalSecrets[0].Spec.SecretStoreRef
	store.Kind, store.Name = "ClusterSecretStore", "aws-param-store"
	s.ClusterSecretStores = []kube.Provider{provider("", "aws-params-store", kube.Condition{Type: "Ready", Status: "True"})}
	expect(t, only(t, Diagnose(s)), "KD421", "Deployment shop/api", "ClusterSecretStore aws-param-store does not exist; there is a ClusterSecretStore aws-params-store")

	// No target name: the Secret is the ExternalSecret's own name.
	s.ExternalSecrets[0].Spec.Target.Name, s.ExternalSecrets[0].Metadata.Name = "", "db-credentials"
	expect(t, only(t, Diagnose(s)), "KD421", "Deployment shop/api", "ExternalSecret db-credentials writes it")
	// No status: the operator has not seen it.
	s.ExternalSecrets[0].Status.Conditions = nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD421", "Deployment shop/api", "so External Secrets Operator has not acted on it")
	if !strings.Contains(f.Fix, "kubectl get pods -n external-secrets") {
		t.Errorf("fix %q", f.Fix)
	}
	// Ready, or writing another Secret: KD131.
	s.ExternalSecrets[0].Status.Conditions = []kube.Condition{{Type: "Ready", Status: "True"}}
	expect(t, only(t, Diagnose(s)), "KD131", "Deployment shop/api", "needs Secret db-credentials")
	s.ExternalSecrets[0].Status.Conditions, s.ExternalSecrets[0].Spec.Target.Name = []kube.Condition{{Type: "Ready", Status: "False"}}, "other"
	expect(t, only(t, Diagnose(s)), "KD131", "Deployment shop/api", "needs Secret db-credentials")
}

func TestCertificateIsNotRenewed(t *testing.T) {
	s := snap()
	now := s.CollectedAt
	at := func(d time.Duration) *time.Time { x := now.Add(d); return &x }
	c := certificate("shop-tls", "shop-tls", "ClusterIssuer", "letsencrypt",
		kube.Condition{Type: "Ready", Status: "True", Reason: "Ready"},
		kube.Condition{Type: "Issuing", Status: "False", Reason: "Failed", Message: `The certificate request has failed to complete and will be retried: Failed to wait for order resource "shop-tls-1-123" to become ready: order is in "errored" state: Failed to finalize Order: 429 urn:ietf:params:acme:error:rateLimited`})
	c.Status.NotAfter, c.Status.RenewalTime, c.Status.LastFailureTime, c.Status.FailedIssuanceAttempts = at(9*24*time.Hour), at(-21*24*time.Hour), at(-time.Hour), 6
	s.Certificates = []kube.Certificate{c}
	s.Secrets = []kube.KeySet{{Namespace: "shop", Name: "shop-tls", Type: "kubernetes.io/tls", Keys: []string{"tls.crt", "tls.key"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD422", "Certificate shop/shop-tls", "meant to renew the certificate in Secret shop-tls at", "its renewal fails (Failed)", "rateLimited", "6 issuance attempts have failed", "9 days after this diagnosis", "nothing in the namespace serves it yet")
	if f.Severity != Warning || !strings.Contains(f.Fix, "kubectl cert-manager renew shop-tls -n shop") {
		t.Errorf("severity %s fix %q", f.Severity, f.Fix)
	}

	// Expired, and served by an Ingress and mounted by a workload: critical.
	s.Certificates[0].Status.NotAfter = at(-2 * time.Hour)
	ing := ingress("shop", "web", 80, "")
	ing.Spec.TLS = []kube.IngressTLS{{Hosts: []string{"shop.example.com"}, SecretName: "shop-tls"}}
	s.Ingresses = []kube.Ingress{ing}
	defaultIngressClass(s)
	deployment(s, "web", 1, 1)
	p := pod("web-rs-a", "web")
	p.Spec.Volumes = []kube.Volume{{Name: "tls", Secret: &kube.SecretVolumeSource{SecretName: "shop-tls"}}}
	s.Pods = []kube.Pod{p}
	s.Services = []kube.Service{service("web", map[string]string{"app": "web"}, named("http"))}
	s.EndpointSlices = []kube.EndpointSlice{slice("web", 1)}
	f = only(t, Diagnose(s))
	expect(t, f, "KD422", "Certificate shop/shop-tls", "the certificate in Secret shop-tls expired at", "it is served by Ingress shop, Deployment web")
	if f.Severity != Critical {
		t.Errorf("severity %s", f.Severity)
	}

	// The issuer cannot sign: cert-manager has asked and waits, so the renewal is under way for good (Issuing True).
	conds, ref := s.Certificates[0].Status.Conditions, s.Certificates[0].Spec.IssuerRef
	s.Certificates[0].Status.Conditions = []kube.Condition{{Type: "Issuing", Status: "True", Reason: "Expired", Message: "Issuing certificate as Certificate expired on Wed, 01 Jan 2025 00:00:00 UTC"}}
	s.Certificates[0].Spec.IssuerRef.Name, s.Certificates[0].Spec.IssuerRef.Kind = "internal", "Issuer"
	s.Issuers = []kube.Provider{provider("shop", "internal", kube.Condition{Type: "Ready", Status: "False", Reason: "ErrGetKeyPair", Message: `Error getting keypair for CA issuer: secrets "internal-ca" not found`})}
	f = only(t, Diagnose(s))
	expect(t, f, "KD422", "Certificate shop/shop-tls", "its renewal has started and does not finish (Expired)", `the issuer it names is the cause: Issuer internal is not ready (ErrGetKeyPair)`, "internal-ca")
	if !strings.HasPrefix(f.Fix, "Fix Issuer internal, which exists and is not ready: its condition says what it lacks (kubectl describe issuer internal -n shop)") || !strings.Contains(f.Fix, "kubectl cert-manager renew shop-tls -n shop") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Certificates[0].Status.Conditions, s.Certificates[0].Spec.IssuerRef, s.Issuers = conds, ref, nil

	// Renewal due less than an hour ago, or no failure yet: cert-manager is at work.
	s.Certificates[0].Status.NotAfter = at(9 * 24 * time.Hour)
	s.Certificates[0].Status.RenewalTime = at(-30 * time.Minute)
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("renewal just due: %+v", r.Findings)
	}
	s.Certificates[0].Status.RenewalTime, s.Certificates[0].Status.LastFailureTime, s.Certificates[0].Status.FailedIssuanceAttempts = at(-48*time.Hour), nil, 0
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("no failure: %+v", r.Findings)
	}
}

func TestExternalSecretNoLongerSyncs(t *testing.T) {
	s := snap()
	var es kube.ExternalSecret
	es.Metadata = kube.ObjectMeta{Name: "db", Namespace: "shop"}
	es.Spec.SecretStoreRef.Name, es.Spec.Target.Name = "vault", "db-credentials"
	es.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "False", Reason: "SecretSyncedError", Message: "error retrieving secret at .data[0], key: shop/db, err: permission denied"}}
	refreshed := s.CollectedAt.Add(-6 * 24 * time.Hour)
	es.Status.RefreshTime = &refreshed
	s.ExternalSecrets = []kube.ExternalSecret{es}
	s.Secrets = []kube.KeySet{keys("shop", "db-credentials", "password")}
	f := only(t, Diagnose(s))
	expect(t, f, "KD423", "ExternalSecret shop/db", "no longer syncs Secret db-credentials from SecretStore vault (SecretSyncedError)", "permission denied", "6 days before this diagnosis", "a rotated password")
	if !strings.Contains(f.Fix, "kubectl annotate externalsecret db -n shop force-sync") || f.Severity != Warning {
		t.Errorf("severity %s fix %q", f.Severity, f.Fix)
	}
	// The store it names does not exist.
	s.SecretStores = []kube.Provider{provider("shop", "vault-prod", kube.Condition{Type: "Ready", Status: "True"})}
	expect(t, only(t, Diagnose(s)), "KD423", "ExternalSecret shop/db", "the store it reads through is the cause: SecretStore vault does not exist")
	// Ready, or the Secret missing (KD421's, from what needs it), or Secrets not read: nothing here.
	s.ExternalSecrets[0].Status.Conditions[0].Status = "True"
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("ready: %+v", r.Findings)
	}
	s.ExternalSecrets[0].Status.Conditions[0].Status = "False"
	s.Secrets = nil
	if r := Diagnose(s); len(r.Findings) != 0 {
		t.Errorf("no Secret: %+v", r.Findings)
	}
}

func TestTLSSecretAskedOfCertManagerByAnnotation(t *testing.T) {
	s := snap()
	defaultIngressClass(s)
	deployment(s, "web", 1, 1)
	s.Pods = []kube.Pod{pod("web-rs-a", "web")}
	s.Services = []kube.Service{service("web", map[string]string{"app": "web"}, named("http"))}
	s.EndpointSlices = []kube.EndpointSlice{slice("web", 1)}
	ing := ingress("shop", "web", 80, "")
	ing.Metadata.Annotations = map[string]string{"cert-manager.io/cluster-issuer": "letsencrypt"}
	ing.Spec.TLS = []kube.IngressTLS{{Hosts: []string{"shop.example.com"}, SecretName: "shop-tls"}}
	s.Ingresses = []kube.Ingress{ing}
	f := only(t, Diagnose(s))
	expect(t, f, "KD169", "Ingress shop/shop", "the Ingress asks cert-manager for it (annotation cert-manager.io/cluster-issuer: letsencrypt), and no Certificate writes it")
	if !strings.Contains(f.Fix, "ingress-shim then makes the Certificate") {
		t.Errorf("fix %q", f.Fix)
	}
	// Certificates not read: nothing claimed of cert-manager.
	s.Gaps = []snapshot.Gap{{Resource: "certificates.cert-manager.io"}}
	if f := only(t, Diagnose(s)); strings.Contains(f.Cause, "asks cert-manager") {
		t.Errorf("certificates not read: %s", f.Cause)
	}

	// A Gateway's annotation: cert-manager's gateway-shim is off unless the Gateway API is enabled.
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
	g.Gateways[0].Metadata.Annotations = map[string]string{"cert-manager.io/issuer": "ca"}
	f = only(t, Diagnose(g))
	expect(t, f, "KD370", "Gateway shop/public", "annotation cert-manager.io/issuer: ca", "runs without the Gateway API enabled")
	if !strings.Contains(f.Fix, "enableGatewayAPI") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestInDays(t *testing.T) {
	for d, want := range map[time.Duration]string{150 * time.Second: "2 minutes", 119 * time.Minute: "119 minutes", 2 * time.Hour: "2 hours", 47 * time.Hour: "47 hours", 9 * 24 * time.Hour: "9 days"} {
		if got := inDays(d); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}
