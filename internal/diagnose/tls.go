package diagnose

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// A TLS handshake that failed, as clients print it: Go, Python's ssl, curl, Node and Java. Each kind is its own rule,
// because each has its own fix.
var reTLSFailed = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"untrusted", regexp.MustCompile(`x509: certificate signed by unknown authority|certificate verify failed: (?:self[- ]signed certificate|unable to get (?:local )?issuer certificate)|SSL certificate problem: (?:self[- ]signed certificate|unable to get local issuer certificate)|SELF_SIGNED_CERT|UNABLE_TO_VERIFY_LEAF_SIGNATURE|unable to verify the first certificate|unable to find valid certification path to requested target`)},
	{"name", regexp.MustCompile(`x509: certificate is valid for (.+?), not ([A-Za-z0-9.:-]+)|x509: cannot validate certificate for ([0-9a-fA-F.:]+) because it doesn't contain any IP SANs|x509: certificate is not valid for any names, but wanted to match ([A-Za-z0-9.-]+)|(?:Hostname|IP address) mismatch, certificate is not valid for '([^']+)'|no alternative certificate subject name matches target host ?name '([^']+)'|does not match certificate's altnames: (?:Host|IP): ([A-Za-z0-9.:-]+?)\.? is not in the cert's (?:altnames|list): ?(.*)|No (?:subject alternative (?:DNS )?names? matching|name matching) (?:IP address )?([A-Za-z0-9.:-]+) found`)},
	{"expired", regexp.MustCompile(`x509: certificate has expired or is not yet valid(?:: current time (\S+) is (after|before) (\S+))?|certificate verify failed: certificate (has expired|is not yet valid)|SSL certificate problem: certificate (has expired|is not yet valid)|CERT_HAS_EXPIRED|CERT_NOT_YET_VALID|CertificateExpiredException|CertificateNotYetValidException|certificate has expired`)},
	{"plain", regexp.MustCompile(`server gave HTTP response to HTTPS client|first record does not look like a TLS handshake|WRONG_VERSION_NUMBER|wrong version number|Unsupported or unrecognized SSL message|record layer failure|packet length too long`)},
	{"clientcert", regexp.MustCompile(`(?i)tls: certificate required|CERTIFICATE_REQUIRED|alert certificate required|No required SSL certificate was sent|remote error: tls: (bad certificate|unknown certificate authority)|ALERT_(BAD_CERTIFICATE|UNKNOWN_CA)|alert (bad certificate|unknown ca)`)},
}

// Where a client was connecting, as the line that failed or the ones just before it say: a URL, or the host and
// port as Python's requests prints them.
var (
	reURL      = regexp.MustCompile(`\b(https?)://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d+))?`)
	reHostPort = regexp.MustCompile(`host='([A-Za-z0-9.-]+)', port=(\d+)`)
)

// tlsFailure is the newest failed handshake in a log.
type tlsFailure struct {
	kind   string
	match  []string // the pattern's match and its groups
	line   string
	scheme string // of the URL the client was calling, when the log has one
	host   string
	port   int32
}

// tlsFailed returns the newest TLS failure in a log, with the peer when the log names it within a few lines.
func tlsFailed(lines []string) (tlsFailure, bool) {
	for i := len(lines) - 1; i >= 0; i-- {
		for _, p := range reTLSFailed {
			m := p.re.FindStringSubmatch(lines[i])
			if m == nil {
				continue
			}
			f := tlsFailure{kind: p.kind, match: m, line: lines[i]}
			f.scheme, f.host, f.port = peerNear(lines, i)
			return f, true
		}
	}
	return tlsFailure{}, false
}

var (
	rePool             = regexp.MustCompile(`(HTTPS?)ConnectionPool\(host='([^']+)', port=(\d+)\)`)
	reBusyboxHTTPError = regexp.MustCompile(`^wget: error getting response`)
)

// peerNear finds the URL or host a client was calling when line i was printed: on that line, else on one of the
// eight before it (a traceback puts the error last).
func peerNear(lines []string, i int) (scheme, host string, port int32) {
	for j := i; j >= 0 && j >= i-8; j-- {
		// Python's requests names its pool, not a URL: HTTPConnectionPool(host='api', port=80).
		if m := rePool.FindStringSubmatch(lines[j]); m != nil {
			n, _ := strconv.Atoi(m[3])
			return map[string]string{"HTTP": "http", "HTTPS": "https"}[m[1]], m[2], int32(n)
		}
		// busybox wget names the host on its Connecting line, and says "error getting response" only for HTTP.
		if j < i && reBusyboxHTTPError.MatchString(lines[i]) {
			if m := reConnecting.FindStringSubmatch(lines[j]); m != nil {
				n, _ := strconv.Atoi(m[3])
				return "http", m[1], int32(n)
			}
		}
		if m := reURL.FindStringSubmatch(lines[j]); m != nil {
			n, _ := strconv.Atoi(m[3])
			if n == 0 {
				n = map[string]int{"http": 80, "https": 443}[m[1]]
			}
			return m[1], strings.TrimSuffix(strings.Trim(m[2], "[]"), "."), int32(n)
		}
		if m := reHostPort.FindStringSubmatch(lines[j]); m != nil {
			n, _ := strconv.Atoi(m[2])
			return "", strings.TrimSuffix(m[1], "."), int32(n)
		}
	}
	return "", "", 0
}

// peerText names what a client was calling: the Service a host means, with the host and port as the client wrote
// them, or the bare host when it is no Service of the snapshot.
func peerText(ix *index, ns, host string, port int32) (string, *kube.Service) {
	if host == "" {
		return "the server it calls", nil
	}
	at := host
	if port != 0 {
		at = fmt.Sprintf("%s:%d", host, port)
	}
	svcNS, name, ok := serviceName(ns, host)
	if !ok {
		svcNS = ns
	}
	if svc, found := serviceByHost(ix, svcNS, host); found {
		return fmt.Sprintf("Service %s (%s)", svc.Metadata.Name, at), &svc
	} else if ok && svcNS != ns {
		return fmt.Sprintf("Service %s in namespace %s (%s)", name, svcNS, at), nil
	}
	return at, nil
}

// reCAKey matches the keys a ConfigMap or Secret holds a certificate authority under.
var reCAKey = regexp.MustCompile(`(?i)^(?:ca(?:[-_.]bundle|[-_.]cert(?:ificate)?s?)?|root[-_.]?ca|service-ca|tls-ca|cacerts?)\.(?:crt|pem|cer)$|^ca-certificates\.crt$`)

// caEnv are the variables that tell a client which authorities to trust.
var caEnv = []string{"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE", "PGSSLROOTCERT"}

// mountedCA finds a certificate authority the container already has: a ConfigMap or Secret volume with a ca.crt (or
// a like key), and the path it is mounted at.
func mountedCA(ix *index, p kube.Pod, container string) (source, path string, m kube.Mount, ok bool) {
	c, _ := containerSpec(p, container)
	for _, vm := range c.VolumeMounts {
		mt, found := p.MountAt(container, vm.MountPath)
		if !found {
			continue
		}
		kind, name := "", ""
		switch {
		case mt.Volume.ConfigMap != nil:
			kind, name = "configmap", mt.Volume.ConfigMap.Name
		case mt.Volume.Secret != nil:
			kind, name = "secret", mt.Volume.Secret.SecretName
		default:
			continue
		}
		ks, exists, _ := ix.keySet(kind, p.Metadata.Namespace, name)
		if !exists {
			continue
		}
		for _, k := range ks.Keys {
			if reCAKey.MatchString(k) {
				return fmt.Sprintf("%s %s", kindName(kind), name), strings.TrimRight(vm.MountPath, "/") + "/" + k, mt, true
			}
		}
	}
	return "", "", kube.Mount{}, false
}

// tlsProblem finds a container that exits because a TLS handshake with a server it calls fails.
func tlsProblem(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	f, ok := tlsFailed(lines)
	if !ok {
		return nil
	}
	peer, svc := peerText(ix, p.Metadata.Namespace, f.host, f.port)
	said := fmt.Sprintf("its log says: %q", clip(f.line, 220))
	if svc != nil {
		ev = append(ev, Evidence{Object: svc.Ref(), What: fmt.Sprintf("the container calls %s, which is Service %s", f.host, svc.Metadata.Name),
			Command: cmdGet("service", svc.Metadata.Namespace, svc.Metadata.Name, `{.spec.ports}`)})
	}
	switch f.kind {
	case "untrusted":
		return certUntrusted(ix, p, cs, f, peer, said, ev)
	case "name":
		return certForAnotherName(ix, p, cs, f, svc, said, ev)
	case "expired":
		return certExpired(p, cs, f, peer, svc, said, ev)
	case "plain":
		return tlsToPlainPort(p, cs, f, peer, svc, said, ev)
	case "clientcert":
		return clientCertRequired(ix, p, cs, f, peer, svc, said, ev)
	}
	return nil
}

// certUntrusted is KD331: the server's certificate chains to no authority the client trusts. Certificates made
// inside a cluster (cert-manager, a service mesh, openssl by hand) are signed by an authority no image ships.
func certUntrusted(ix *index, p kube.Pod, cs kube.ContainerStatus, f tlsFailure, peer, said string, ev []Evidence) *problem {
	why := "it is signed by an authority that is not among those the container trusts"
	if regexp.MustCompile(`(?i)self[-_ ]signed`).MatchString(f.line) {
		why = "it is self-signed, and the container trusts only the authorities in its image"
	}
	cause := fmt.Sprintf("container %s exits because it does not accept the TLS certificate of %s: %s", cs.Name, peer, why)
	fix := "Give the container the authority (CA) that signed the server's certificate, as a ConfigMap or Secret volume, and point the client at it: SSL_CERT_FILE for Python, Go and OpenSSL, REQUESTS_CA_BUNDLE for Python's requests, NODE_EXTRA_CA_CERTS for Node, --cacert for curl. Do not switch verification off: that accepts any server."
	c, _ := containerSpec(p, cs.Name)
	told := ""
	for _, e := range c.Env {
		for _, name := range caEnv {
			if e.Name == name && e.Value != "" {
				told = fmt.Sprintf("%s=%s", e.Name, e.Value)
			}
		}
	}
	src, path, m, mounted := mountedCA(ix, p, cs.Name)
	switch {
	case apiServerHost(ix, f.host, f.port):
		cause += "; the API server's certificate is signed by the cluster's own authority, which every pod has at /var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
		fix = "Have the client trust /var/run/secrets/kubernetes.io/serviceaccount/ca.crt for the API server (client libraries' in-cluster configuration does so; curl takes --cacert). Do not switch verification off."
	case mounted && told == "":
		cause += fmt.Sprintf("; %s is mounted with %s, and nothing tells the client to use it", src, path)
		fix = fmt.Sprintf("Point the client at %s if that is the authority that signed the server's certificate: SSL_CERT_FILE for Python, Go and OpenSSL, REQUESTS_CA_BUNDLE for Python's requests, NODE_EXTRA_CA_CERTS for Node, --cacert for curl. Do not switch verification off: that accepts any server.", path)
		ev = append(ev, mountEvidence(p, cs.Name, m))
	case told != "":
		cause += fmt.Sprintf("; the container is told to trust %s, which does not hold the authority that signed this certificate", told)
		fix = fmt.Sprintf("Put the authority (CA) that signed the server's certificate in the file %s names, or issue the server a certificate from the authority that file holds. Do not switch verification off: that accepts any server.", told)
	}
	return newProblem(p, cs.Name, "KD331", "Container does not trust the server's certificate", Critical, cause+"; "+said, "tls-untrusted|"+f.host, fix, ev...)
}

// certNames reads, from a matched name failure, the name the client asked for and the names the certificate covers
// (Go and Node print them; the others do not).
func certNames(f tlsFailure) (wanted string, covers []string) {
	m := f.match
	list := ""
	switch {
	case m[2] != "":
		wanted, list = m[2], m[1]
	case m[7] != "":
		wanted, list = m[7], m[8]
	default:
		for _, g := range []string{m[3], m[4], m[5], m[6], m[9]} {
			if g != "" {
				wanted = g
			}
		}
	}
	for _, n := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		n = strings.TrimPrefix(strings.TrimPrefix(strings.Trim(n, `"'`), "DNS:"), "IP Address:")
		if n != "" {
			covers = append(covers, n)
		}
	}
	return strings.TrimSuffix(wanted, "."), covers
}

// certCovers reports whether a certificate name covers a host: the same name, or a wildcard for its first label.
func certCovers(name, host string) bool {
	if strings.EqualFold(name, host) {
		return true
	}
	rest, ok := strings.CutPrefix(name, "*.")
	_, after, dotted := strings.Cut(host, ".")
	return ok && dotted && strings.EqualFold(rest, after)
}

// reURLPassword is the password of a URL written with one: postgres://app:hunter2@db/shop.
var reURLPassword = regexp.MustCompile(`(://[^/\s:@]*:)[^/\s@]+(@)`)

// shown is a value as a finding may print it: a URL's password is replaced with ***, since findings are pasted into
// tickets and chats.
func shown(v string) string {
	return reURLPassword.ReplaceAllString(v, "${1}***${2}")
}

// envNaming returns the variable of a container whose value holds a host name, as NAME=value.
func envNaming(c kube.Container, host string) string {
	for _, e := range c.Env {
		if host != "" && wordIn(e.Value, host) {
			return fmt.Sprintf("%s=%s", e.Name, shown(e.Value))
		}
	}
	return ""
}

// certForAnotherName is KD332: the server's certificate is trusted and names other hosts than the one the client
// asked for. A Service answers to four names (db, db.shop, db.shop.svc, db.shop.svc.cluster.local) and to its
// cluster IP; a certificate covers only the ones written into it.
func certForAnotherName(ix *index, p kube.Pod, cs kube.ContainerStatus, f tlsFailure, svc *kube.Service, said string, ev []Evidence) *problem {
	ns := p.Metadata.Namespace
	wanted, covers := certNames(f)
	if wanted == "" {
		wanted = f.host
	}
	if svc == nil {
		svcNS, _, ok := serviceName(ns, wanted)
		if !ok {
			svcNS = ns
		}
		if found, ok := serviceByHost(ix, svcNS, wanted); ok {
			svc = &found
			ev = append(ev, Evidence{Object: svc.Ref(), What: fmt.Sprintf("the container calls %s, which is Service %s", wanted, svc.Metadata.Name),
				Command: cmdGet("service", svc.Metadata.Namespace, svc.Metadata.Name, `{.spec.clusterIP}`)})
		}
	}
	server := "the server"
	var forms []string
	if svc != nil {
		server = "Service " + svc.Metadata.Name
		n, sns := svc.Metadata.Name, svc.Metadata.Namespace
		forms = []string{n, n + "." + sns, n + "." + sns + ".svc", n + "." + sns + ".svc.cluster.local"}
	}
	c, _ := containerSpec(p, cs.Name)
	where := "the app's configuration"
	if e := envNaming(c, wanted); e != "" {
		where = e
	}
	// The name of the same Service that the certificate does cover.
	better := ""
	for _, form := range forms {
		for _, n := range covers {
			if better == "" && certCovers(n, form) {
				better = form
			}
		}
	}
	byIP := regexp.MustCompile(`^[0-9.]+$|:`).MatchString(wanted)
	cause := fmt.Sprintf("container %s exits because the TLS certificate of %s does not name %s, the host the container asks for", cs.Name, server, wanted)
	if byIP {
		cause = fmt.Sprintf("container %s exits because it calls %s by its address %s, and the server's TLS certificate names no such address", cs.Name, server, wanted)
	}
	if len(covers) > 0 {
		cause += fmt.Sprintf("; the certificate covers %s", strings.Join(covers, ", "))
	}
	var fix string
	switch {
	case better != "":
		cause += fmt.Sprintf(", and %s is the same Service", better)
		fix = fmt.Sprintf("Call the Service as %s, the name its certificate covers, in place of %s (%s).", better, wanted, where)
	case svc != nil && byIP:
		fix = fmt.Sprintf("Call the Service by a name its certificate covers (%s, if the certificate was issued for the Service) in place of the address %s (%s): certificates name hosts, and a cluster IP changes when the Service is recreated.", forms[3], wanted, where)
	case svc != nil:
		fix = fmt.Sprintf("Issue the server a certificate whose subject alternative names include the name clients use (%s; a Service answers to %s), or call it by a name the certificate covers (%s).", wanted, strings.Join(forms, ", "), where)
	default:
		fix = fmt.Sprintf("Call the server by a name its certificate covers, or issue it a certificate whose subject alternative names include %s (%s).", wanted, where)
	}
	return newProblem(p, cs.Name, "KD332", "Server's certificate is for another name", Critical, cause+"; "+said, "tls-name|"+wanted, fix, ev...)
}

// certExpired is KD333: the server's certificate is past its last day, or not yet at its first. Go prints both
// times; the others say only which. Go before 1.16 says neither: its one sentence, "has expired or is not yet
// valid", stands for both, and is not taken for the rarer of the two.
func certExpired(p kube.Pod, cs kube.ContainerStatus, f tlsFailure, peer string, svc *kube.Service, said string, ev []Evidence) *problem {
	m := f.match
	either := m[2] == "" && strings.HasPrefix(m[0], "x509: certificate has expired or is not yet valid")
	early := !either && (m[2] == "before" || strings.Contains(f.line, "not yet valid") && m[2] != "after" || strings.Contains(f.line, "NOT_YET_VALID") || strings.Contains(f.line, "NotYetValid"))
	what := "has expired"
	switch {
	case either:
		what = "has expired or is not valid yet (the client does not say which)"
	case early:
		what = "is not valid yet"
	}
	cause := fmt.Sprintf("container %s exits because the TLS certificate of %s %s", cs.Name, peer, what)
	switch {
	case m[2] == "after":
		cause += fmt.Sprintf(": its last day was %s, and the container's clock read %s", m[3], m[1])
	case m[2] == "before":
		cause += fmt.Sprintf(": its first day is %s, and the container's clock read %s", m[3], m[1])
	}
	fix := "Renew the server's certificate and restart the server so that it serves the new one; if cert-manager or another issuer renews it, see why the renewal did not happen (kubectl describe certificate) and whether the server reloads the Secret."
	switch {
	case either:
		server := "<host>:<port>"
		if f.host != "" && f.port != 0 {
			server = net.JoinHostPort(f.host, strconv.Itoa(int(f.port)))
		}
		fix += fmt.Sprintf(" Its dates say which it is (openssl s_client -connect %s </dev/null | openssl x509 -noout -dates, from a pod): when the first day is ahead of the clock, check the clocks instead.", server)
	case early:
		fix = "Check the clocks: a certificate issued a moment ago is not valid yet on a node whose clock runs behind the issuer's. If the first day is far ahead, the certificate was issued with the wrong dates."
	}
	if svc != nil {
		fix += fmt.Sprintf(" The certificate is the one the pods behind Service %s serve.", svc.Metadata.Name)
	}
	return newProblem(p, cs.Name, "KD333", "Server's certificate has expired or is not yet valid", Critical, cause+"; "+said, "tls-expired|"+f.host, fix, ev...)
}

// looksTLS reports whether a port's name or number says it serves TLS.
func looksTLS(name string, port int32) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "https") || strings.Contains(name, "tls") || strings.Contains(name, "ssl") || port == 443 || port == 8443 || port == 6443
}

// servicePort returns the port of a Service that a client connected to; a Service with one port has only that one.
func servicePort(svc *kube.Service, port int32) (kube.ServicePort, bool) {
	for _, sp := range svc.Spec.Ports {
		if sp.Port == port {
			return sp, true
		}
	}
	return kube.ServicePort{}, false
}

// tlsToPlainPort is KD334: the client opens a TLS handshake and the port answers in plain text, so the first bytes
// it reads are not a TLS record. The URL says https and the port serves http.
func tlsToPlainPort(p kube.Pod, cs kube.ContainerStatus, f tlsFailure, peer string, svc *kube.Service, said string, ev []Evidence) *problem {
	cause := fmt.Sprintf("container %s exits because it speaks TLS to %s, and that port answers in plain text", cs.Name, peer)
	c, _ := containerSpec(p, cs.Name)
	where := "the app's configuration"
	if e := envNaming(c, f.host); e != "" {
		where = e
	}
	fix := fmt.Sprintf("Call the port with http:// in place of https:// (%s), or have the server serve TLS on it.", where)
	if svc != nil {
		if sp, ok := servicePort(svc, f.port); ok && sp.Name != "" {
			cause += fmt.Sprintf(" (Service %s's port %d is named %s)", svc.Metadata.Name, sp.Port, sp.Name)
		}
		for _, sp := range svc.Spec.Ports {
			if sp.Port != f.port && looksTLS(sp.Name, sp.Port) {
				name := ""
				if sp.Name != "" {
					name = sp.Name + ", "
				}
				cause += fmt.Sprintf("; the Service's TLS port is %d", sp.Port)
				fix = fmt.Sprintf("Call the Service's TLS port (%s%d) in place of %d, or call port %d with http:// (%s).", name, sp.Port, f.port, f.port, where)
				break
			}
		}
	}
	return newProblem(p, cs.Name, "KD334", "Container speaks TLS to a port that serves plain text", Critical, cause+"; "+said, "tls-plain|"+f.host, fix, ev...)
}

// A server that got a plain HTTP request on its TLS port and said so (Go, nginx, Apache, Tomcat), and what a
// client sees when the server just drops the connection instead.
var (
	rePlainToTLS = regexp.MustCompile(`Client sent an HTTP request to an HTTPS server|plain HTTP request was sent to HTTPS port|speaking plain HTTP to an SSL-enabled server port|This combination of host and port requires TLS`)
	reDropped    = regexp.MustCompile(`(?i)connection reset by peer|Remote end closed connection without response|Empty reply from server|socket hang up|malformed HTTP response|unexpected EOF|: EOF\b|BadStatusLine|ECONNRESET`)
)

// backendPods are the pods a Service selects.
func backendPods(ix *index, svc *kube.Service) []kube.Pod {
	var out []kube.Pod
	if len(svc.Spec.Selector) == 0 {
		return nil
	}
	for _, q := range ix.s.Pods {
		if q.Metadata.Namespace == svc.Metadata.Namespace && kube.MatchesMap(svc.Spec.Selector, q.Metadata.Labels) {
			out = append(out, q)
		}
	}
	return out
}

// meshSidecar names a pod's service-mesh proxy, which speaks the mesh's mutual TLS for the pod.
func meshSidecar(p kube.Pod) string {
	for _, c := range append(append([]kube.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
		switch c.Name {
		case "istio-proxy", "linkerd-proxy", "kuma-sidecar", "consul-dataplane":
			return c.Name
		}
	}
	return ""
}

// meshOnlyBehind returns the mesh proxy the Service's pods run when the calling pod runs none: in the mesh's strict
// mode such a port takes only connections from other proxies.
func meshOnlyBehind(ix *index, p kube.Pod, svc *kube.Service) string {
	if svc == nil || meshSidecar(p) != "" {
		return ""
	}
	for _, q := range backendPods(ix, svc) {
		if m := meshSidecar(q); m != "" {
			return m
		}
	}
	return ""
}

// plainToTLSPort is KD335: the client sends plain HTTP (an http:// URL) to a port that serves TLS. Some servers
// answer 400 and say so; most drop the connection, which the client reports as a reset or an empty reply, so that
// case needs the port to be known as TLS: by its name or number, or because the Service's pods sit behind a mesh
// proxy that takes only the mesh's mutual TLS and this pod has no proxy.
func plainToTLSPort(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	for i := len(lines) - 1; i >= 0; i-- {
		said := rePlainToTLS.MatchString(lines[i])
		if !said && !reDropped.MatchString(lines[i]) {
			continue
		}
		scheme, host, port := peerNear(lines, i)
		if scheme == "https" || (!said && scheme != "http") {
			return nil
		}
		peer, svc := peerText(ix, p.Metadata.Namespace, host, port)
		mesh := meshOnlyBehind(ix, p, svc)
		tlsPort := ""
		if svc != nil {
			if sp, ok := servicePort(svc, port); ok {
				for _, q := range backendPods(ix, svc) {
					if n, name := backendPort(*svc, port, q); looksTLS(name, n) && tlsPort == "" {
						tlsPort = fmt.Sprintf("the pods' port %d", n)
						if name != "" {
							tlsPort += " (" + name + ")"
						}
					}
				}
				if looksTLS(sp.Name, sp.Port) {
					tlsPort = fmt.Sprintf("Service %s's port %d", svc.Metadata.Name, sp.Port)
					if sp.Name != "" {
						tlsPort += " (" + sp.Name + ")"
					}
				}
			}
		}
		if !said && tlsPort == "" && mesh == "" {
			return nil
		}
		c, _ := containerSpec(p, cs.Name)
		where := "the app's configuration"
		if e := envNaming(c, host); e != "" {
			where = e
		}
		cause := fmt.Sprintf("container %s exits because it sends plain HTTP to %s, and that port serves TLS", cs.Name, peer)
		fix := fmt.Sprintf("Call the port with https:// in place of http:// (%s), and give the client the authority (CA) that signed the server's certificate.", where)
		switch {
		case said:
			cause += ": the server answers that the request was not TLS"
		case mesh != "":
			cause = fmt.Sprintf("container %s exits because its plain HTTP request to %s is dropped: the Service's pods run the mesh proxy %s, which in strict mode takes only the mesh's mutual TLS, and this pod has no proxy", cs.Name, peer, mesh)
			fix = fmt.Sprintf("Add this pod to the mesh (enable sidecar injection for it, then recreate it), so its proxy speaks the mesh's TLS for it; or allow plain text to that workload in the mesh's policy (PERMISSIVE mode for %s).", mesh)
		default:
			cause += fmt.Sprintf(" (%s): the server drops the connection at the first plain-text byte", tlsPort)
		}
		if svc != nil {
			ev = append(ev, Evidence{Object: svc.Ref(), What: fmt.Sprintf("the container calls %s, which is Service %s", host, svc.Metadata.Name),
				Command: cmdGet("service", svc.Metadata.Namespace, svc.Metadata.Name, `{.spec.ports}`)})
		}
		return newProblem(p, cs.Name, "KD335", "Container sends plain HTTP to a port that serves TLS", Critical,
			fmt.Sprintf("%s; its log says: %q", cause, clip(lines[i], 220)), "plain-tls|"+host, fix, ev...)
	}
	return nil
}

// mountedKeyPair finds a client certificate the container already has: a Secret volume with tls.crt and tls.key
// (or client.crt and client.key), and the directory it is mounted at.
func mountedKeyPair(ix *index, p kube.Pod, container string) (secret, dir string, m kube.Mount, ok bool) {
	c, _ := containerSpec(p, container)
	for _, vm := range c.VolumeMounts {
		mt, found := p.MountAt(container, vm.MountPath)
		if !found || mt.Volume.Secret == nil {
			continue
		}
		ks, exists, _ := ix.keySet("secret", p.Metadata.Namespace, mt.Volume.Secret.SecretName)
		if exists && (ks.Has("tls.crt") && ks.Has("tls.key") || ks.Has("client.crt") && ks.Has("client.key")) {
			return mt.Volume.Secret.SecretName, strings.TrimRight(vm.MountPath, "/"), mt, true
		}
	}
	return "", "", kube.Mount{}, false
}

// clientCertRequired is KD336: the server asks every client for a certificate (mutual TLS) and the container sends
// none, or sends one the server does not accept.
func clientCertRequired(ix *index, p kube.Pod, cs kube.ContainerStatus, f tlsFailure, peer string, svc *kube.Service, said string, ev []Evidence) *problem {
	low := strings.ToLower(f.line)
	rejected := strings.Contains(low, "bad certificate") || strings.Contains(low, "bad_certificate")
	unknownCA := strings.Contains(low, "unknown ca") || strings.Contains(low, "unknown_ca") || strings.Contains(low, "unknown certificate authority")
	cause := fmt.Sprintf("container %s exits because %s asks every client for a certificate (mutual TLS)", cs.Name, peer)
	fix := "Issue the client a certificate from the authority the server trusts for clients, mount it as a Secret, and have the client present it (curl --cert and --key, cert= in Python's requests, tls.Config.Certificates in Go)."
	switch {
	case unknownCA:
		cause += ", and the one the container presents is signed by an authority the server does not trust"
	case rejected:
		cause += ", and does not accept the one the container presents"
	default:
		cause += ", and the container presents none"
	}
	secret, dir, m, mounted := mountedKeyPair(ix, p, cs.Name)
	mesh := meshOnlyBehind(ix, p, svc)
	switch {
	case mesh != "":
		cause += fmt.Sprintf("; the Service's pods run the mesh proxy %s, which takes only certificates the mesh issued, and this pod has no proxy", mesh)
		fix = fmt.Sprintf("Add this pod to the mesh (enable sidecar injection for it, then recreate it) and call the Service in plain HTTP: the proxies do the TLS. Or allow connections from outside the mesh in its policy (PERMISSIVE mode for %s).", mesh)
	case mounted && !rejected && !unknownCA:
		cause += fmt.Sprintf("; Secret %s, with a certificate and its key, is mounted at %s, and the client is not told to use it", secret, dir)
		fix = fmt.Sprintf("Have the client present the certificate and key under %s (curl --cert and --key, cert= in Python's requests, tls.Config.Certificates in Go).", dir)
		ev = append(ev, mountEvidence(p, cs.Name, m))
	case mounted:
		cause += fmt.Sprintf("; it comes from Secret %s, mounted at %s", secret, dir)
		fix = fmt.Sprintf("Issue the certificate in Secret %s from the authority the server trusts for clients (its client CA), or add this certificate's issuer to that authority bundle.", secret)
		ev = append(ev, mountEvidence(p, cs.Name, m))
	}
	return newProblem(p, cs.Name, "KD336", "Server requires a client certificate", Critical, cause+"; "+said, "tls-client|"+f.host, fix, ev...)
}

// A server that cannot load the certificate or key it is given, as Go's crypto/tls, OpenSSL (Python, nginx) say it:
// data that is not PEM, or a key that is not the certificate's.
var (
	reCertNotPEM  = regexp.MustCompile(`failed to find any PEM data in (?:certificate|key) input|\[SSL\] PEM lib|PEM routines[^"]*no start line|PEM_read_bio|bad base64 decode|NO_CERTIFICATE_OR_CRL_FOUND|cannot load certificate`)
	reKeyMismatch = regexp.MustCompile(`(?i)private key does not match public key|key values mismatch`)
)

// secretCreateCmd makes or replaces a TLS Secret from the two files, which kubectl encodes itself.
const secretCreateCmd = "kubectl create secret tls %s --cert=<certificate file> --key=<key file> -n %s --dry-run=client -o yaml | kubectl apply -f -"

// serverCertUnusable is KD337: a server exits at startup because the certificate and key mounted for it cannot be
// loaded. A Secret's values are not read, so the finding cannot say what is in them: it says what the server
// found, which Secret the files come from, and the usual ways such a Secret is made wrong.
func serverCertUnusable(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reKeyMismatch)
	mismatch := m != nil
	if !mismatch {
		if line, m = lastMatch(lines, reCertNotPEM); m == nil {
			return nil
		}
	}
	secret, dir, mount, mounted := mountedKeyPair(ix, p, cs.Name)
	from := "the certificate and key it is given"
	if mounted {
		from = fmt.Sprintf("the certificate and key of Secret %s, mounted at %s", secret, dir)
		ev = append(ev, mountEvidence(p, cs.Name, mount))
	}
	var cause, fix string
	if mismatch {
		cause = fmt.Sprintf("container %s exits because it cannot use %s: the private key is not the one the certificate was issued for, as when a renewed certificate is stored with the old key, or the two come from different issues", cs.Name, from)
		fix = "Store a certificate with its own key. Compare them: the public key of the certificate (openssl x509 -noout -pubkey) and of the key (openssl pkey -pubout) must be the same."
	} else {
		cause = fmt.Sprintf("container %s exits because it cannot read %s: the data is not PEM (no -----BEGIN line). The usual cause is a value encoded twice: under data: a Secret takes the file's base64 once, and under stringData: the file's text itself, so base64 put under stringData:, or base64 of base64 under data:, reaches the app still encoded", cs.Name, from)
		fix = "Check what the app reads (kubectl exec into a pod of it, or decode the Secret's value once: it should start with -----BEGIN)."
	}
	if mounted {
		fix += " Recreate the Secret from the files themselves, which encodes them correctly: " + fmt.Sprintf(secretCreateCmd, word(secret), word(p.Metadata.Namespace)) + "; then restart the pods."
	}
	key := "certload|notpem"
	if mismatch {
		key = "certload|mismatch"
	}
	return newProblem(p, cs.Name, "KD337", "Server cannot load its TLS certificate or key", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), key, fix, ev...)
}
