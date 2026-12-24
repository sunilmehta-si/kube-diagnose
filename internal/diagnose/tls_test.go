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

func TestServersCertificateIsForAnotherName(t *testing.T) {
	// Go lists the names the certificate covers: one of them is the same Service.
	s := tlsSnapshot(`Get "https://db:8443/": tls: failed to verify certificate: x509: certificate is valid for db.shop.svc, db.shop.svc.cluster.local, not db`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "DB_URL", Value: "https://db:8443"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD332", "Deployment shop/web", "the TLS certificate of Service db does not name db", "the certificate covers db.shop.svc, db.shop.svc.cluster.local, and db.shop.svc is the same Service")
	if f.Fix != "Call the Service as db.shop.svc, the name its certificate covers, in place of db (DB_URL=https://db:8443)." {
		t.Errorf("fix %q", f.Fix)
	}
	// A wildcard covers one label.
	s.Logs[0].Lines = []string{`Get "https://db:8443/": tls: failed to verify certificate: x509: certificate is valid for *.shop.svc.cluster.local, not db`}
	expect(t, only(t, Diagnose(s)), "KD332", "Deployment shop/web", "db.shop.svc.cluster.local is the same Service")
	// Python does not list them: the fix is the certificate, or another name.
	s.Logs[0].Lines = []string{"calling https://db:8443/", "ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch, certificate is not valid for 'db'. (_ssl.c:1082)"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD332", "Deployment shop/web", "the TLS certificate of Service db does not name db, the host the container asks for")
	if !strings.Contains(f.Fix, "a Service answers to db, db.shop, db.shop.svc, db.shop.svc.cluster.local") {
		t.Errorf("fix %q", f.Fix)
	}
	// A certificate for some other host entirely.
	s.Logs[0].Lines = []string{`Error: Hostname/IP does not match certificate's altnames: Host: db. is not in the cert's altnames: DNS:legacy-db.corp.example`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD332", "Deployment shop/web", "the certificate covers legacy-db.corp.example")
	if strings.Contains(f.Cause, "same Service") {
		t.Errorf("cause %q", f.Cause)
	}
	// By cluster IP: certificates name hosts.
	s.Services[0].Spec.ClusterIP = "10.96.37.4"
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "DB_URL", Value: "https://10.96.37.4:8443"}}
	for _, l := range []string{
		`Get "https://10.96.37.4:8443/": tls: failed to verify certificate: x509: cannot validate certificate for 10.96.37.4 because it doesn't contain any IP SANs`,
		`ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: IP address mismatch, certificate is not valid for '10.96.37.4'. (_ssl.c:1082)`,
		`javax.net.ssl.SSLHandshakeException: No subject alternative names matching IP address 10.96.37.4 found`,
	} {
		s.Logs[0].Lines = []string{l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD332", "Deployment shop/web", "it calls Service db by its address 10.96.37.4", "names no such address")
		if !strings.Contains(f.Fix, "db.shop.svc.cluster.local") || !strings.Contains(f.Fix, "DB_URL=https://10.96.37.4:8443") {
			t.Errorf("fix %q", f.Fix)
		}
	}
	// curl, against a host outside the cluster.
	s.Logs[0].Lines = []string{`curl: (60) SSL: no alternative certificate subject name matches target host name 'api.partner.example'`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD332", "Deployment shop/web", "the TLS certificate of the server does not name api.partner.example")
}

func TestServersCertificateHasExpired(t *testing.T) {
	s := tlsSnapshot(`Get "https://db:8443/": tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time 2026-11-30T08:15:02Z is after 2026-11-01T00:00:00Z`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD333", "Deployment shop/web", "the TLS certificate of Service db (db:8443) has expired", "its last day was 2026-11-01T00:00:00Z, and the container's clock read 2026-11-30T08:15:02Z")
	if !strings.Contains(f.Fix, "Renew the server's certificate") || !strings.Contains(f.Fix, "the pods behind Service db") {
		t.Errorf("fix %q", f.Fix)
	}
	for _, l := range []string{
		"urllib.error.URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate has expired (_ssl.c:1082)>",
		"curl: (60) SSL certificate problem: certificate has expired",
		"Error: certificate has expired",
		"code: 'CERT_HAS_EXPIRED'",
		"java.security.cert.CertificateExpiredException: NotAfter: Sun Nov 01 00:00:00 UTC 2026",
	} {
		s.Logs[0].Lines = []string{"calling https://db:8443/", l}
		expect(t, only(t, Diagnose(s)), "KD333", "Deployment shop/web", "Service db (db:8443) has expired")
	}
	// Not yet valid: the clocks.
	for _, l := range []string{
		`Get "https://db:8443/": tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time 2026-11-30T08:15:02Z is before 2026-11-30T08:20:00Z`,
		"ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate is not yet valid (_ssl.c:1082)",
	} {
		s.Logs[0].Lines = []string{"calling https://db:8443/", l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD333", "Deployment shop/web", "is not valid yet")
		if !strings.Contains(f.Fix, "Check the clocks") {
			t.Errorf("fix %q", f.Fix)
		}
	}
}

// Go before 1.16, and what is built with it, prints the sentence without the two times: it then says "not yet
// valid" of a certificate that has, nearly always, expired.
func TestGoDoesNotSayWhetherTheCertificateExpired(t *testing.T) {
	s := tlsSnapshot(`Get "https://db:8443/": x509: certificate has expired or is not yet valid`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD333", "Deployment shop/web", "the TLS certificate of Service db (db:8443) has expired or is not valid yet (the client does not say which)")
	if !strings.HasPrefix(f.Fix, "Renew the server's certificate") || !strings.Contains(f.Fix, "openssl s_client") || !strings.Contains(f.Fix, "the pods behind Service db") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestContainerSpeaksTLSToAPlainTextPort(t *testing.T) {
	s := tlsSnapshot("calling https://db:8080/health",
		"urllib.error.URLError: <urlopen error [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1082)>")
	s.Services[0].Spec.Ports = []kube.ServicePort{{Name: "http", Port: 8080, TargetPort: port(8080)}, {Name: "https", Port: 8443, TargetPort: port(8443)}}
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "DB_URL", Value: "https://db:8080"}}
	s.Pods[1].Spec.Containers[0].Ports = []kube.ContainerPort{{Name: "http", ContainerPort: 8080}, {Name: "https", ContainerPort: 8443}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD334", "Deployment shop/web", "speaks TLS to Service db (db:8080), and that port answers in plain text", "Service db's port 8080 is named http", "the Service's TLS port is 8443")
	if f.Fix != "Call the Service's TLS port (https, 8443) in place of 8080, or call port 8080 with http:// (DB_URL=https://db:8080)." {
		t.Errorf("fix %q", f.Fix)
	}
	// A Service with no TLS port: the scheme is wrong, or the server should serve TLS.
	s.Services[0].Spec.Ports = s.Services[0].Spec.Ports[:1]
	for _, l := range []string{
		`Get "https://db:8080/": http: server gave HTTP response to HTTPS client`,
		`dial: tls: first record does not look like a TLS handshake (https://db:8080)`,
		`curl: (35) error:0A00010B:SSL routines::wrong version number`,
		`javax.net.ssl.SSLException: Unsupported or unrecognized SSL message`,
	} {
		s.Logs[0].Lines = []string{"GET https://db:8080/", l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD334", "Deployment shop/web", "speaks TLS to Service db (db:8080)")
		if !strings.Contains(f.Fix, "http:// in place of https:// (DB_URL=https://db:8080)") {
			t.Errorf("fix %q", f.Fix)
		}
	}
}

func TestContainerSendsPlainHTTPToATLSPort(t *testing.T) {
	// The connection is dropped, and the Service's pods name the port https.
	s := tlsSnapshot("calling http://db:8443/health", "ConnectionResetError: [Errno 104] Connection reset by peer")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "DB_URL", Value: "http://db:8443"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD335", "Deployment shop/web", "sends plain HTTP to Service db (db:8443), and that port serves TLS", "Service db's port 8443", "drops the connection at the first plain-text byte")
	if !strings.Contains(f.Fix, "https:// in place of http:// (DB_URL=http://db:8443)") {
		t.Errorf("fix %q", f.Fix)
	}
	// A server that says so, on a port nothing marks as TLS.
	s.Services[0].Spec.Ports[0].Port = 9000
	s.Services[0].Spec.Ports[0].TargetPort = port(9000)
	s.Pods[1].Spec.Containers[0].Ports = []kube.ContainerPort{{Name: "api", ContainerPort: 9000}}
	s.Logs[0].Lines = []string{"GET http://db:9000/ -> 400 Client sent an HTTP request to an HTTPS server."}
	expect(t, only(t, Diagnose(s)), "KD335", "Deployment shop/web", "the server answers that the request was not TLS")
	// A dropped connection on such a port is not known to be this: another rule's.
	s.Logs[0].Lines = []string{"calling http://db:9000/", "http.client.RemoteDisconnected: Remote end closed connection without response"}
	if f := only(t, Diagnose(s)); f.Rule == "KD335" {
		t.Errorf("unmarked port: %s", f.Cause)
	}
	// Unless the Service's pods sit behind a mesh proxy and this pod has none.
	s.Pods[1].Spec.Containers = append(s.Pods[1].Spec.Containers, kube.Container{Name: "istio-proxy", Image: "docker.io/istio/proxyv2:1.28.0"})
	s.Pods[1].Status.ContainerStatuses = append(s.Pods[1].Status.ContainerStatuses, kube.ContainerStatus{Name: "istio-proxy", Ready: true, State: s.Pods[1].Status.ContainerStatuses[0].State})
	f = only(t, Diagnose(s))
	expect(t, f, "KD335", "Deployment shop/web", "its plain HTTP request to Service db (db:9000) is dropped", "run the mesh proxy istio-proxy", "this pod has no proxy")
	if !strings.Contains(f.Fix, "Add this pod to the mesh") {
		t.Errorf("fix %q", f.Fix)
	}
	// An https URL that is dropped is not plain HTTP.
	s.Logs[0].Lines = []string{"calling https://db:9000/", "ConnectionResetError: [Errno 104] Connection reset by peer"}
	if f := only(t, Diagnose(s)); f.Rule == "KD335" {
		t.Errorf("https: %s", f.Cause)
	}
}

func TestServerRequiresAClientCertificate(t *testing.T) {
	s := tlsSnapshot("calling https://db:8443/", "ssl.SSLError: [SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED] tlsv13 alert certificate required (_ssl.c:2713)")
	f := only(t, Diagnose(s))
	expect(t, f, "KD336", "Deployment shop/web", "Service db (db:8443) asks every client for a certificate (mutual TLS), and the container presents none")
	if !strings.Contains(f.Fix, "Issue the client a certificate") {
		t.Errorf("fix %q", f.Fix)
	}
	for _, l := range []string{
		`Get "https://db:8443/": remote error: tls: certificate required`,
		`curl: (56) OpenSSL SSL_read: error:0A00045C:SSL routines::tlsv13 alert certificate required, errno 0`,
		`<html><head><title>400 No required SSL certificate was sent</title></head>`,
	} {
		s.Logs[0].Lines = []string{"GET https://db:8443/", l}
		expect(t, only(t, Diagnose(s)), "KD336", "Deployment shop/web", "the container presents none")
	}
	// A key pair that is mounted and not presented.
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "client-tls", Secret: &kube.SecretVolumeSource{SecretName: "web-client-tls"}}}
	s.Pods[0].Spec.Containers[0].VolumeMounts = []kube.VolumeMount{{Name: "client-tls", MountPath: "/etc/client-tls/"}}
	s.Secrets = []kube.KeySet{keys("shop", "web-client-tls", "ca.crt", "tls.crt", "tls.key")}
	f = only(t, Diagnose(s))
	expect(t, f, "KD336", "Deployment shop/web", "Secret web-client-tls, with a certificate and its key, is mounted at /etc/client-tls, and the client is not told to use it")
	// One that is presented and refused.
	s.Logs[0].Lines = []string{`Get "https://db:8443/": remote error: tls: unknown certificate authority`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD336", "Deployment shop/web", "the one the container presents is signed by an authority the server does not trust", "it comes from Secret web-client-tls")
	if !strings.Contains(f.Fix, "its client CA") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"ssl.SSLError: [SSL: SSLV3_ALERT_BAD_CERTIFICATE] sslv3 alert bad certificate (_ssl.c:2713)"}
	expect(t, only(t, Diagnose(s)), "KD336", "Deployment shop/web", "does not accept the one the container presents")
	// A mesh proxy on the far side only.
	s.Pods[0].Spec.Volumes, s.Pods[0].Spec.Containers[0].VolumeMounts = nil, nil
	s.Pods[1].Spec.Containers = append(s.Pods[1].Spec.Containers, kube.Container{Name: "linkerd-proxy", Image: "cr.l5d.io/linkerd/proxy:stable-2.14.10"})
	s.Pods[1].Status.ContainerStatuses = append(s.Pods[1].Status.ContainerStatuses, kube.ContainerStatus{Name: "linkerd-proxy", Ready: true, State: s.Pods[1].Status.ContainerStatuses[0].State})
	s.Logs[0].Lines = []string{`Get "https://db:8443/": remote error: tls: certificate required`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD336", "Deployment shop/web", "run the mesh proxy linkerd-proxy, which takes only certificates the mesh issued")
}

func TestProxySettingsSendAClusterCallToTheProxy(t *testing.T) {
	// busybox wget names the proxy it cannot resolve; the app printed the URL before it.
	s := tlsSnapshot("GET http://db:8443/health", "wget: bad address 'proxy.corp.example'")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "http_proxy", Value: "http://proxy.corp.example:3128"}, {Name: "NO_PROXY", Value: "localhost,127.0.0.1,.svc"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD338", "Deployment shop/web", "its call to Service db (db:8443) goes to the proxy proxy.corp.example (http_proxy) and fails there",
		"NO_PROXY (localhost,127.0.0.1,.svc) does not cover db", "a bare Service name must be listed itself")
	if !strings.Contains(f.Fix, "add db,.svc,.cluster.local to NO_PROXY") {
		t.Errorf("fix %q", f.Fix)
	}
	// Python says only that a name did not resolve: on a call to a Service that exists, that name is the proxy's.
	s.Logs[0].Lines = []string{"GET http://db:8443/health failed: <urlopen error [Errno -2] Name or service not known>"}
	expect(t, only(t, Diagnose(s)), "KD338", "Deployment shop/web", "its call to Service db (db:8443) goes to the proxy proxy.corp.example (http_proxy)")
	// Go and curl, by the full name, with no NO_PROXY at all.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "HTTPS_PROXY", Value: "proxy.corp.example:3128"}}
	for _, l := range []string{
		`Get "https://db.shop.svc.cluster.local:8443/": proxyconnect tcp: dial tcp: lookup proxy.corp.example on 10.96.0.10:53: no such host`,
		`curl: (56) Received HTTP code 403 from proxy after CONNECT (https://db.shop.svc.cluster.local:8443/)`,
	} {
		s.Logs[0].Lines = []string{l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD338", "Deployment shop/web", "Service db (db.shop.svc.cluster.local:8443) goes to the proxy proxy.corp.example (HTTPS_PROXY)", "NO_PROXY is not set")
		if !strings.Contains(f.Fix, "add .svc,.cluster.local to NO_PROXY") {
			t.Errorf("fix %q", f.Fix)
		}
	}
	// A call outside the cluster: it is the proxy itself that fails.
	s.Logs[0].Lines = []string{`Get "https://api.partner.example/v1": proxyconnect tcp: dial tcp 10.20.30.40:3128: i/o timeout`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD338", "Deployment shop/web", "the proxy its env names (HTTPS_PROXY=proxy.corp.example:3128) cannot be used")
	// NO_PROXY covers the Service, so its failure is not the proxy's; and a pod with no proxy is not this.
	s.Pods[0].Spec.Containers[0].Env = append(s.Pods[0].Spec.Containers[0].Env, kube.EnvVar{Name: "NO_PROXY", Value: ".cluster.local"})
	s.Logs[0].Lines = []string{`Get "https://db.shop.svc.cluster.local:8443/": proxyconnect tcp: dial tcp: lookup proxy.corp.example: no such host`}
	if f = only(t, Diagnose(s)); !strings.Contains(f.Cause, "cannot be used") {
		t.Errorf("covered by NO_PROXY: %s", f.Cause)
	}
	s.Pods[0].Spec.Containers[0].Env = nil
	if f = only(t, Diagnose(s)); f.Rule == "KD338" {
		t.Errorf("no proxy set: %s", f.Cause)
	}
}

func TestServerCannotLoadItsCertificateOrKey(t *testing.T) {
	s := tlsSnapshot("cannot load /etc/tls/tls.crt: [SSL] PEM lib (_ssl.c:4163)")
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "tls", Secret: &kube.SecretVolumeSource{SecretName: "web-tls"}}}
	s.Pods[0].Spec.Containers[0].VolumeMounts = []kube.VolumeMount{{Name: "tls", MountPath: "/etc/tls"}}
	s.Secrets = []kube.KeySet{keys("shop", "web-tls", "tls.crt", "tls.key")}
	f := only(t, Diagnose(s))
	expect(t, f, "KD337", "Deployment shop/web", "cannot read the certificate and key of Secret web-tls, mounted at /etc/tls: the data is not PEM", "a value encoded twice")
	if !strings.Contains(f.Fix, "kubectl create secret tls web-tls --cert=<certificate file> --key=<key file> -n shop") {
		t.Errorf("fix %q", f.Fix)
	}
	for _, l := range []string{
		"tls: failed to find any PEM data in certificate input",
		`nginx: [emerg] cannot load certificate "/etc/tls/tls.crt": PEM_read_bio_X509_AUX() failed (SSL: error:0480006C:PEM routines::no start line:Expecting: TRUSTED CERTIFICATE)`,
	} {
		s.Logs[0].Lines = []string{l}
		expect(t, only(t, Diagnose(s)), "KD337", "Deployment shop/web", "the data is not PEM")
	}
	// A key that is not the certificate's.
	for _, l := range []string{
		"ssl.SSLError: [X509: KEY_VALUES_MISMATCH] key values mismatch (_ssl.c:4184)",
		"listen: tls: private key does not match public key",
	} {
		s.Logs[0].Lines = []string{l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD337", "Deployment shop/web", "the private key is not the one the certificate was issued for")
		if !strings.Contains(f.Fix, "openssl x509 -noout -pubkey") {
			t.Errorf("fix %q", f.Fix)
		}
	}
	// With no Secret of that shape mounted, the files are named as given.
	s.Pods[0].Spec.Volumes, s.Pods[0].Spec.Containers[0].VolumeMounts = nil, nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD337", "Deployment shop/web", "cannot use the certificate and key it is given")
	if strings.Contains(f.Fix, "kubectl create secret") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestFindingsDoNotPrintAURLsPassword(t *testing.T) {
	// The variable that holds the host is quoted in the fix; its password is not.
	s := tlsSnapshot(`Get "https://db:8443/": tls: failed to verify certificate: x509: certificate is valid for db.shop.svc, not db`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "DB_URL", Value: "https://app:hunter2@db:8443/shop"}}
	f := only(t, Diagnose(s))
	if !strings.Contains(f.Fix, "(DB_URL=https://app:***@db:8443/shop)") {
		t.Errorf("fix %q", f.Fix)
	}
	// A proxy written with credentials.
	s = tlsSnapshot("GET http://db:8443/health", "wget: bad address 'proxy.corp.example'")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "http_proxy", Value: "http://svc-shop:pr0xy-pass@proxy.corp.example:3128"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD338", "Deployment shop/web", "the proxy proxy.corp.example (http_proxy)")
	for _, e := range f.Evidence {
		if strings.Contains(e.What+e.Detail, "pr0xy-pass") || strings.Contains(f.Cause+f.Fix, "pr0xy-pass") {
			t.Errorf("password printed: %s / %s", e.What, f.Cause)
		}
	}
	if shown("redis://cache:6379/0") != "redis://cache:6379/0" || shown("postgres://app@db/shop") != "postgres://app@db/shop" {
		t.Error("a URL with no password is shown as it is")
	}
}
