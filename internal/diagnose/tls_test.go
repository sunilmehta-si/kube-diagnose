package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// tlsSnapshot is Deployment web, crash-looping with the given log, beside Service db on port 8443.
func tlsSnapshot(log ...string) *snapshot.Snapshot {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	crashed(&p, 1, "Error", 5)
	db := service("db", map[string]string{"app": "db"}, port(8443))
	db.Spec.Ports[0].Port = 8443
	d := pod("db-0", "")
	d.Metadata.Labels = map[string]string{"app": "db"}
	d.Spec.Containers[0].Ports = []kube.ContainerPort{{Name: "https", ContainerPort: 8443}}
	s.Pods, s.Services, s.EndpointSlices = []kube.Pod{p, d}, []kube.Service{db}, []kube.EndpointSlice{slice("db", 1)}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: log}}
	return s
}

func TestContainerDoesNotTrustTheServersCertificate(t *testing.T) {
	// Python's ssl, with the URL the app printed before it.
	s := tlsSnapshot("calling https://db:8443/health",
		"urllib.error.URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1082)>")
	f := only(t, Diagnose(s))
	expect(t, f, "KD331", "Deployment shop/web", "does not accept the TLS certificate of Service db (db:8443)", "it is self-signed", "its log says")
	if !strings.Contains(f.Fix, "SSL_CERT_FILE") || !strings.Contains(f.Fix, "Do not switch verification off") {
		t.Errorf("fix %q", f.Fix)
	}
	// Go, curl, Node and Java say it their own ways; requests names the host and port apart.
	for _, l := range []string{
		`Get "https://db.shop.svc:8443/": tls: failed to verify certificate: x509: certificate signed by unknown authority`,
		`curl: (60) SSL certificate problem: unable to get local issuer certificate`,
		`Error: unable to verify the first certificate`,
		`requests.exceptions.SSLError: HTTPSConnectionPool(host='db', port=8443): Max retries exceeded (Caused by SSLError(SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1000)')))`,
		`sun.security.provider.certpath.SunCertPathBuilderException: unable to find valid certification path to requested target`,
	} {
		s.Logs[0].Lines = []string{"GET https://db:8443/", l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD331", "Deployment shop/web", "Service db", "signed by an authority that is not among those the container trusts")
	}
	// A host that is no Service of the namespace is named as written.
	s.Logs[0].Lines = []string{`Get "https://vault.corp.example/v1/sys/health": tls: failed to verify certificate: x509: certificate signed by unknown authority`}
	expect(t, only(t, Diagnose(s)), "KD331", "Deployment shop/web", "the TLS certificate of vault.corp.example:443")
	// A CA that is mounted and that nothing points the client at.
	s.Logs[0].Lines = []string{"calling https://db:8443/", "ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate in certificate chain (_ssl.c:1082)"}
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "ca", ConfigMap: &kube.ConfigMapVolumeSource{Name: "db-ca"}}}
	s.Pods[0].Spec.Containers[0].VolumeMounts = []kube.VolumeMount{{Name: "ca", MountPath: "/etc/db-ca"}}
	s.ConfigMaps = []kube.KeySet{keys("shop", "db-ca", "ca.crt")}
	f = only(t, Diagnose(s))
	expect(t, f, "KD331", "Deployment shop/web", "ConfigMap db-ca is mounted with /etc/db-ca/ca.crt, and nothing tells the client to use it")
	if !strings.Contains(f.Fix, "Point the client at /etc/db-ca/ca.crt") {
		t.Errorf("fix %q", f.Fix)
	}
	// A client told to trust a file that does not hold this authority.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "SSL_CERT_FILE", Value: "/etc/db-ca/ca.crt"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD331", "Deployment shop/web", "told to trust SSL_CERT_FILE=/etc/db-ca/ca.crt, which does not hold the authority")
	// The API server: its authority is in every pod.
	s.Pods[0].Spec.Containers[0].Env = nil
	s.Logs[0].Lines = []string{`GET https://kubernetes.default.svc/api`, `curl: (60) SSL certificate problem: unable to get local issuer certificate`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD331", "Deployment shop/web", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	// A log with no handshake failure is another rule's.
	s.Logs[0].Lines = []string{"calling https://db:8443/", "ValueError: certificate file not set"}
	if f := only(t, Diagnose(s)); f.Rule != "KD110" {
		t.Errorf("no TLS failure: %s %s", f.Rule, f.Cause)
	}
}
