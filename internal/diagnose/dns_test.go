package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// The lines are what each client prints when DNS does not know a name.
func TestUnresolvedHost(t *testing.T) {
	for line, want := range map[string]string{
		"wget: bad address 'db:5432'":                                                                                                                             "db",
		"curl: (6) Could not resolve host: payments.shop":                                                                                                         "payments.shop",
		`dial tcp: lookup orders on 10.96.0.10:53: no such host`:                                                                                                  "orders",
		`dial tcp: lookup orders.shop.svc.cluster.local: no such host`:                                                                                            "orders.shop.svc.cluster.local",
		`NameResolutionError: Failed to resolve 'redis' ([Errno -2] Name or service not known)`:                                                                   "redis",
		"Error: getaddrinfo ENOTFOUND mongo":                                                                                                                      "mongo",
		"java.net.UnknownHostException: kafka":                                                                                                                    "kafka",
		`psql: error: could not translate host name "postgres" to address: Name or service not known`:                                                             "postgres",
		"** server can't find db.: NXDOMAIN":                                                                                                                      "db",
		`dial tcp: lookup db on 10.96.0.10:53: read udp 10.244.0.9:41234->10.96.0.10:53: i/o timeout`:                                                             "db",
		`nginx: [emerg] host not found in upstream "api:8080" in /etc/nginx/conf.d/default.conf:5`:                                                                "api",
		`2026/12/06 08:00:01 [error] 29#29: *1 api.shop.svc.cluster.local could not be resolved (3: Host not found)`:                                              "",
		`2026/12/06 08:00:01 [error] 29#29: *1 "api.shop.svc.cluster.local" could not be resolved (3: Host not found)`:                                            "api.shop.svc.cluster.local",
		`[ALERT]    (1) : config : parsing [/usr/local/etc/haproxy/haproxy.cfg:12] : 'server web1' : could not resolve address 'web'.`:                            "web",
		`ERROR 2005 (HY000): Unknown MySQL server host 'mysql' (-2)`:                                                                                              "mysql",
		`ERROR 2005 (HY000): Unknown server host 'mariadb' (-2)`:                                                                                                  "mariadb",
		`redis.exceptions.ConnectionError: Error -2 connecting to redis:6379. Name or service not known.`:                                                         "redis",
		`%3|1764999601.123|FAIL|rdkafka#producer-1| [thrd:kafka:9092/bootstrap]: kafka:9092/bootstrap: Failed to resolve 'kafka:9092': Name or service not known`: "kafka",
		`Couldn't resolve server kafka:9092 from bootstrap.servers as DNS resolution failed for kafka`:                                                            "kafka",
		`System.Net.Sockets.SocketException (00000001, 11): Name or service not known (db:5432)`:                                                                  "db",
		`requests.exceptions.ConnectionError: HTTPConnectionPool(host='orders', port=8080): Max retries exceeded with url: / (Caused by NewConnectionError('<urllib3.connection.HTTPConnection object at 0x7f>: Failed to establish a new connection: [Errno -2] Name or service not known'))`: "orders",
		`aiohttp.client_exceptions.ClientConnectorError: Cannot connect to host payments:8000 ssl:default [Name or service not known]`:                                                                                                                                                         "payments",
		`PHP Warning:  mysqli::__construct(): php_network_getaddresses: getaddrinfo for mysql failed: Name or service not known in /var/www/html/db.php on line 3`:                                                                                                                             "mysql",
		`aiohttp.client_exceptions.ClientConnectorError: Cannot connect to host payments:8000 ssl:default [Connection refused]`:                                                                                                                                                                "",
		"connection refused": "",
	} {
		if got, _ := unresolvedHost([]string{line}); got != want {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
}

func TestServiceName(t *testing.T) {
	for host, want := range map[string][2]string{
		"db":                            {"shop", "db"},
		"db.billing":                    {"billing", "db"},
		"db.billing.svc":                {"billing", "db"},
		"db.billing.svc.cluster.local":  {"billing", "db"},
		"DB.Billing.svc.cluster.local.": {"", ""}, // a trailing dot is trimmed by unresolvedHost, not here
		"api.example.com":               {"", ""},
	} {
		ns, svc, ok := serviceName("shop", host)
		if ok != (want[1] != "") || ns != want[0] || svc != want[1] {
			t.Errorf("%s: got %s/%s %v, want %v", host, ns, svc, ok, want)
		}
	}
}

func TestMissingServiceNeedsTheNamespaceRead(t *testing.T) {
	s := snap()
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	ix := newIndex(s)
	lines := []string{"wget: bad address 'db:5432'"}
	if _, _, _, ok := ix.missingService("shop", lines); ok {
		t.Error("Service db exists")
	}
	if ns, svc, _, ok := ix.missingService("shop", []string{"wget: bad address 'cache:6379'"}); !ok || ns != "shop" || svc != "cache" {
		t.Errorf("cache is missing: %s/%s %v", ns, svc, ok)
	}
	if _, _, _, ok := ix.missingService("shop", []string{"wget: bad address 'cache.billing'"}); ok {
		t.Error("namespace billing was not collected, so the snapshot cannot say cache is missing there")
	}
	s.Gaps = []snapshot.Gap{{Resource: "services", Error: "forbidden"}}
	if _, _, _, ok := newIndex(s).missingService("shop", []string{"wget: bad address 'cache:6379'"}); ok {
		t.Error("the Service list was not read")
	}
}

// curl 8 says "Couldn't connect to server" where older versions said "Connection refused".
func TestRefusedServiceByCurl(t *testing.T) {
	s := snap()
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	ix := newIndex(s)
	for _, line := range []string{
		"curl: (7) Failed to connect to db port 5432 after 2 ms: Couldn't connect to server",
		"curl: (7) Failed to connect to db port 5432: Connection refused",
	} {
		if svc, _, ok := refusedService(ix, "shop", []string{line}); !ok || svc.Metadata.Name != "db" {
			t.Errorf("%q: %v %v", line, svc.Metadata.Name, ok)
		}
	}
}

func TestHostNetworkPodResolvesWithTheNodesDNS(t *testing.T) {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	p.Spec.HostNetwork, p.Spec.DNSPolicy = true, "ClusterFirst"
	crashed(&p, 1, "Error", 3)
	s.Pods = []kube.Pod{p}
	s.Services = []kube.Service{service("api", nil, port(8080))} // its endpoints are managed by hand
	s.EndpointSlices = []kube.EndpointSlice{slice("api", 1)}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: []string{"wget: bad address 'api.shop.svc.cluster.local'"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD261", "Deployment shop/web", "api.shop.svc.cluster.local does not resolve", "dnsPolicy ClusterFirst")
	if !strings.Contains(f.Fix, "ClusterFirstWithHostNet") {
		t.Errorf("fix %q", f.Fix)
	}

	// The right policy: the lookup failed for another reason.
	s.Pods[0].Spec.DNSPolicy = "ClusterFirstWithHostNet"
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD261" {
			t.Errorf("ClusterFirstWithHostNet is the fix, not the fault: %+v", f)
		}
	}
	// dnsPolicy Default does the same off the host network.
	s.Pods[0].Spec.HostNetwork, s.Pods[0].Spec.DNSPolicy = false, "Default"
	f = only(t, Diagnose(s))
	expect(t, f, "KD261", "Deployment shop/web", "dnsPolicy Default, which means the node's resolver")
	if !strings.Contains(f.Fix, "dnsPolicy: ClusterFirst") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.HostNetwork = true

	// An outside name is the node resolver's to answer.
	s.Pods[0].Spec.DNSPolicy = ""
	s.Logs[0].Lines = []string{"wget: bad address 'db.example.com'"}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD261" {
			t.Errorf("an outside name: %+v", f)
		}
	}
}

func TestClusterDNSDoesNotAnswerThePod(t *testing.T) {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	crashed(&p, 1, "Error", 5)
	s.Pods = []kube.Pod{p}
	s.Services = []kube.Service{service("db", map[string]string{"app": "web"}, port(8080))}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: []string{`dial tcp: lookup db on 10.96.0.10:53: read udp 10.244.0.14:41822->10.96.0.10:53: i/o timeout`}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD382", "Deployment shop/web", "its lookup of db gets no answer from cluster DNS (10.96.0.10)", "no NetworkPolicy of its namespace keeps it from port 53")
	if !strings.Contains(f.Fix, "kubectl get pods -n kube-system -l k8s-app=kube-dns") {
		t.Errorf("fix %q", f.Fix)
	}
	for _, l := range []string{"Error: getaddrinfo EAI_AGAIN db", "socket.gaierror: [Errno -3] Temporary failure in name resolution"} {
		s.Logs[0].Lines = []string{l}
		expect(t, only(t, Diagnose(s)), "KD382", "Deployment shop/web", "no answer from cluster DNS")
	}
	// With every namespace read, the state of CoreDNS is part of the cause.
	s.Namespaces = nil
	dns := pod("coredns-1", "")
	dns.Metadata.Namespace, dns.Metadata.Labels = "kube-system", map[string]string{"k8s-app": "kube-dns"}
	dns.Status.Conditions[1].Status = "False"
	dns.Status.ContainerStatuses[0].Ready = false
	s.Pods = append(s.Pods, dns)
	var got Finding
	for _, x := range Diagnose(s).Findings {
		if x.Rule == "KD382" {
			got = x
		}
	}
	expect(t, got, "KD382", "Deployment shop/web", "none of the 1 CoreDNS pods in kube-system is ready")
	// A name that does not exist is another rule's, and so is a pod that an egress policy keeps from DNS.
	s.Pods = s.Pods[:1]
	s.Namespaces = []string{"shop"}
	s.Logs[0].Lines = []string{"dial tcp: lookup cache on 10.96.0.10:53: no such host"}
	if f = only(t, Diagnose(s)); f.Rule != "KD121" {
		t.Errorf("NXDOMAIN: %s %s", f.Rule, f.Cause)
	}
}

func TestNginxUpstreamThatIsNoServiceIsNamed(t *testing.T) {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	crashed(&p, 1, "Error", 3)
	p.Spec.Containers[0].Image = "nginx:1.29-alpine"
	s.Pods = []kube.Pod{p}
	s.Services = []kube.Service{service("orders", map[string]string{"app": "orders"}, port(8080))}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: []string{
		"/docker-entrypoint.sh: Configuration complete; ready for start up",
		`2026/12/06 08:00:01 [emerg] 1#1: host not found in upstream "order:8080" in /etc/nginx/conf.d/default.conf:5`,
		`nginx: [emerg] host not found in upstream "order:8080" in /etc/nginx/conf.d/default.conf:5`}}}
	expect(t, Diagnose(s).Findings[0], "KD121", "Deployment shop/web", "cannot resolve order: there is no Service order in namespace shop", "the namespace has Service orders")
}
