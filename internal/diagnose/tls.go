package diagnose

import (
	"fmt"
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

// peerNear finds the URL or host a client was calling when line i was printed: on that line, else on one of the
// eight before it (a traceback puts the error last).
func peerNear(lines []string, i int) (scheme, host string, port int32) {
	for j := i; j >= 0 && j >= i-8; j-- {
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
