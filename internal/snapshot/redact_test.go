package snapshot

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestRedactRemovesIdentifiersAndKeepsShape(t *testing.T) {
	paths, _ := filepath.Glob("../../testdata/faults/*.snapshot.json.gz")
	if len(paths) < 20 {
		t.Fatalf("recorded snapshots: %d", len(paths))
	}
	// The race detector makes a recording some forty times slower to read and redact, and all of them took the ten
	// minutes a package gets. make test's pass with the detector is -short and reads one in eight; its pass without
	// reads every one.
	if testing.Short() {
		paths = oneInEight(paths)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, err := Read(path)
			if err != nil {
				t.Fatal(err)
			}
			red, err := redactWithKey(s, []byte("test-key"))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(red)
			text := string(b)
			var secrets []string
			secrets = append(secrets, s.Namespaces...)
			for _, p := range s.Pods {
				secrets = append(secrets, p.Metadata.Name, p.Spec.NodeName)
				for _, c := range p.Spec.Containers {
					if repo := imageRepository(c.Image); kube.OfficialBaseImage(repo) == "" {
						secrets = append(secrets, repo)
					} else if !strings.Contains(text, repo) {
						t.Errorf("%s: an official base image is public, and is kept: %s", name, repo)
					}
				}
			}
			// Label keys are kept by design, and the well-known ones (batch.kubernetes.io/controller-uid) hold words a
			// name may also be: a pod called batch.
			unkeyed := reWellKnownKey.ReplaceAllString(text, `"$1":`)
			// UIDs are random, carry no name, and may hold a short name by chance: 869032db-1349-... holds db-1.
			unkeyed = reUUID.ReplaceAllString(unkeyed, "<uid>")
			// An API group is no name: Job.batch "train" not found.
			unkeyed = strings.ReplaceAll(unkeyed, "Job.batch ", "Job ")
			for _, sec := range secrets {
				if sec != "" && strings.Contains(unkeyed, sec) {
					t.Errorf("%s: redacted snapshot still contains %q", name, sec)
				}
			}
			// What a controller names after a workload: a pod, made or refused, and a revision.
			for _, w := range s.Workloads {
				made := regexp.MustCompile(`(?:^|[^A-Za-z0-9.-])` + regexp.QuoteMeta(w.Metadata.Name) + `-(?:[bcdfghjklmnpqrstvwxz2456789]{5,10}|[0-9])(?:-|[^A-Za-z0-9-])`)
				if m := made.FindString(text); m != "" {
					t.Errorf("%s: redacted snapshot still contains a name made from %s's: %q", name, w.Metadata.Name, m)
				}
			}
			if !red.Redacted || red.Context != "" || len(red.Logs) != 0 || len(red.Pods) != len(s.Pods) || len(red.Events) != len(s.Events) {
				t.Errorf("%s: shape changed: redacted=%v context=%q logs=%d pods %d/%d", name, red.Redacted, red.Context, len(red.Logs), len(red.Pods), len(s.Pods))
			}
			again, _ := redactWithKey(s, []byte("test-key"))
			if b2, _ := json.Marshal(again); string(b2) != text {
				t.Errorf("%s: redaction is not deterministic for one key", name)
			}
		})
	}
}

func oneInEight(paths []string) []string {
	var some []string
	for i := 0; i < len(paths); i += 8 {
		some = append(some, paths[i])
	}
	return some
}

func TestRedactKeepsTokensWhole(t *testing.T) {
	r := &redactor{key: []byte("k"), names: map[string]string{}, images: map[string]string{}, ips: map[string]string{}}
	r.addName("svc", "web")
	r.addName("pod", "web-rs-a")
	r.addName("ns", "shop")
	r.addImage("ghcr.io/acme/web:2.0")
	r.build()
	got := r.text(`pod "web-rs-a" for Service web, webhook web.shop.svc, image ghcr.io/acme/web:2.0 at 10.244.0.7:8080, wget http://api.shop.svc.cluster.local/`)
	for _, gone := range []string{`"web-rs-a"`, "Service web,", "ghcr.io/acme/web", "10.244.0.7", ".shop.svc"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q still in %q", gone, got)
		}
	}
	for _, kept := range []string{"webhook", ":2.0", ":8080", "registry.invalid/image-"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q missing from %q", kept, got)
		}
	}
}

// TestRedactNamesObjectsThatDoNotExist covers the names a snapshot holds only as references: a missing ConfigMap,
// Secret, claim, Service or TLS Secret is named by the diagnosis, so it must be pseudonymised too.
func TestRedactNamesObjectsThatDoNotExist(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop"}
	p.Spec.Containers = []kube.Container{{Name: "web", Image: "nginx", EnvFrom: []kube.EnvFromSource{{ConfigMapRef: &kube.NameRef{Name: "web-config"}}},
		Env:            []kube.EnvVar{{Name: "DB", ValueFrom: &kube.EnvVarSource{SecretKeyRef: &kube.KeyRef{Name: "db-password", Key: "pw"}}}},
		ReadinessProbe: &kube.Probe{HTTPGet: &kube.HTTPGetAction{Host: "health.corp.acme.example", Port: kube.IntOrString{Int: 8080}}},
		LivenessProbe:  &kube.Probe{TCPSocket: &kube.TCPSocketAction{Host: "192.168.40.12", Port: kube.IntOrString{Int: 8080}}}}}
	p.Status.PodIP = "172.16.9.4"
	p.Spec.Volumes = []kube.Volume{{Name: "data", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "orders-data"}}}
	projected := kube.ProjectedSource{ConfigMap: &kube.ConfigMapVolumeSource{Name: "feature-flags"}}
	projected.Secret = &struct {
		Name     string           `json:"name"`
		Items    []kube.KeyToPath `json:"items,omitempty"`
		Optional *bool            `json:"optional,omitempty"`
	}{Name: "partner-api-keys"}
	p.Spec.Volumes = append(p.Spec.Volumes, kube.Volume{Name: "bundle", Projected: &kube.ProjectedVolumeSource{Sources: []kube.ProjectedSource{projected}}})
	p.Spec.ImagePullSecrets = []kube.LocalObjectReference{{Name: "regcred"}}
	var ss kube.Workload
	ss.Kind, ss.Metadata = "StatefulSet", kube.ObjectMeta{Name: "db", Namespace: "shop"}
	ss.Spec.ServiceName = "db-headless"
	var ing kube.Ingress
	ing.Metadata = kube.ObjectMeta{Name: "shop", Namespace: "shop"}
	ing.Spec.DefaultBackend = &kube.IngressBackend{Service: &kube.IngressServiceBackend{Name: "storefront"}}
	ing.Spec.TLS = []kube.IngressTLS{{Hosts: []string{"shop.acme.example"}, SecretName: "acme-tls"}}
	var svc kube.Service
	svc.Metadata = kube.ObjectMeta{Name: "web", Namespace: "shop"}
	svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress, struct {
		IP       string `json:"ip,omitempty"`
		Hostname string `json:"hostname,omitempty"`
	}{Hostname: "a1b2.elb.acme.example"})
	var job kube.Job
	job.Metadata = kube.ObjectMeta{Name: "nightly-29001", Namespace: "shop", OwnerReferences: []kube.OwnerReference{{Kind: "CronJob", Name: "nightly-export"}}}
	// A volume reserved for a claim that is gone names that claim (KD157), and a Job waiting for Kueue names its queue.
	var pv kube.PersistentVolume
	pv.Metadata.Name = "orders-pv"
	pv.Spec.ClaimRef = &kube.ClaimReference{Namespace: "shop", Name: "orders-data-old"}
	job.Metadata.Labels = map[string]string{"kueue.x-k8s.io/queue-name": "team-payments"}
	var cj kube.CronJob
	cj.Metadata = kube.ObjectMeta{Name: "invoice-sweep", Namespace: "shop"}
	cj.Status.Active = append(cj.Status.Active, struct {
		Name string `json:"name"`
	}{Name: "invoice-sweep-29002"})
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}, Workloads: []kube.Workload{ss},
		Ingresses: []kube.Ingress{ing}, Services: []kube.Service{svc}, Jobs: []kube.Job{job}, CronJobs: []kube.CronJob{cj}, PVs: []kube.PersistentVolume{pv}}
	// Karpenter names a NodePool only in its events.
	var ke kube.Event
	ke.InvolvedObject.Kind, ke.InvolvedObject.Namespace, ke.InvolvedObject.Name = "Pod", "shop", "web-1"
	ke.Reason, ke.Message = "FailedScheduling", `Failed to schedule pod, all available instance types exceed limits for nodepool: "payments-gpu"`
	s.Events = []kube.Event{ke}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, name := range []string{"web-config", "db-password", "orders-data", "regcred", "db-headless", "storefront", "acme-tls", "shop.acme.example", "a1b2.elb.acme.example", "nightly-export",
		"orders-pv", "orders-data-old", "team-payments", "payments-gpu", "invoice-sweep", "feature-flags", "partner-api-keys",
		"health.corp.acme.example", "192.168.40.12", "172.16.9.4"} {
		if strings.Contains(string(b), name) {
			t.Errorf("redacted snapshot still contains %q", name)
		}
	}
}

// TestRedactKeepsASliceNamedForItsService covers an EndpointSlice named for its Service: after redaction it is still
// named for the Service's pseudonym, so KD264 can link a slice that lacks its label, and a suffix someone wrote is
// replaced, not kept.
func TestRedactKeepsASliceNamedForItsService(t *testing.T) {
	var svc kube.Service
	svc.Metadata = kube.ObjectMeta{Name: "payments", Namespace: "shop"}
	gen := kube.EndpointSlice{Metadata: kube.ObjectMeta{Name: "payments-1", Namespace: "shop"}}
	wrote := kube.EndpointSlice{Metadata: kube.ObjectMeta{Name: "payments-acme-internal", Namespace: "shop"}}
	other := kube.EndpointSlice{Metadata: kube.ObjectMeta{Name: "paymentsdb", Namespace: "shop"}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Services: []kube.Service{svc}, EndpointSlices: []kube.EndpointSlice{gen, wrote, other}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	p := red.Services[0].Metadata.Name
	if got := red.EndpointSlices[0].Metadata.Name; got != p+"-1" {
		t.Errorf("slice payments-1 became %q, want %q", got, p+"-1")
	}
	if got := red.EndpointSlices[1].Metadata.Name; !strings.HasPrefix(got, p+"-") || strings.Contains(got, "acme") || strings.Contains(got, "internal") {
		t.Errorf("slice payments-acme-internal became %q", got)
	}
	if got := red.EndpointSlices[2].Metadata.Name; strings.HasPrefix(got, p) || strings.Contains(got, "payments") {
		t.Errorf("slice paymentsdb became %q", got)
	}
}

// TestRedactKeepsAHostAliasOnItsService covers KD317: a hostAliases name for a Service, short or fully qualified, takes
// the Service's pseudonym; any other host is renamed, and its address replaced.
func TestRedactKeepsAHostAliasOnItsService(t *testing.T) {
	var svc kube.Service
	svc.Metadata = kube.ObjectMeta{Name: "db", Namespace: "shop"}
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop"}
	p.Spec.HostAliases = append(p.Spec.HostAliases, struct {
		IP        string   `json:"ip"`
		Hostnames []string `json:"hostnames,omitempty"`
	}{"10.96.255.250", []string{"db", "db.shop.svc.cluster.local", "legacy.corp.example"}})
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Services: []kube.Service{svc}, Pods: []kube.Pod{p}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	name, ns := red.Services[0].Metadata.Name, red.Services[0].Metadata.Namespace
	a := red.Pods[0].Spec.HostAliases[0]
	if want := []string{name, name + "." + ns + ".svc.cluster.local"}; !slices.Equal(a.Hostnames[:2], want) {
		t.Errorf("hostnames %v, want %v first", a.Hostnames, want)
	}
	if h := a.Hostnames[2]; strings.Contains(h, "legacy") || strings.Contains(h, "corp") || strings.Contains(h, "example") {
		t.Errorf("outside host kept: %s", h)
	}
	if a.IP == "10.96.255.250" {
		t.Errorf("address kept: %s", a.IP)
	}
}

// TestRedactLeavesLoopbackAddresses covers the addresses that name no machine: an app bound to 127.0.0.1 is a fault a
// diagnosis has to see after redaction, while every other address is still replaced.
func TestRedactLeavesLoopbackAddresses(t *testing.T) {
	r := &redactor{key: []byte("k"), names: map[string]string{}, images: map[string]string{}, ips: map[string]string{}}
	r.build()
	got := r.text("httpd -p 127.0.0.1:8080, uvicorn --host 0.0.0.0, peer 192.168.40.12:443, dial tcp 10.244.0.9:8080")
	for _, kept := range []string{"127.0.0.1:8080", "--host 0.0.0.0"} {
		if !strings.Contains(got, kept) {
			t.Errorf("%q missing from %q", kept, got)
		}
	}
	for _, gone := range []string{"192.168.40.12", "10.244.0.9"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q still in %q", gone, got)
		}
	}
}

// TestRedactReplacesIPv6Addresses: a dual-stack or IPv6 cluster's pod and node addresses are replaced as IPv4 ones
// are, the same address by the same pseudonym, and text that only looks like one is left alone.
func TestRedactReplacesIPv6Addresses(t *testing.T) {
	r := &redactor{key: []byte("k"), names: map[string]string{}, images: map[string]string{}, ips: map[string]string{}}
	r.build()
	got := r.text("dial tcp [fd00:10:244::5]:8080: refused; peer 2001:db8:0:0:0:0:0:7 and 2001:DB8::7; FD00:10:244:0::5")
	for _, gone := range []string{"fd00:10:244::5", "2001:db8", "2001:DB8", "FD00:10:244"} {
		if strings.Contains(got, gone) {
			t.Errorf("%q still in %q", gone, got)
		}
	}
	a, b := r.text("fd00:10:244::5"), r.text("2001:db8::7")
	if !strings.Contains(got, "["+a+"]:8080") || strings.Count(got, b) != 2 || strings.Count(got, a) != 2 || a == b {
		t.Errorf("not one pseudonym per address: %q (%s, %s)", got, a, b)
	}
	kept := "listen [::1]:8080 and [::]:80; at 2026-12-19T10:58:00Z 10:58:00; mac aa:bb:cc:dd:ee:ff; std::string; sha256:abcd"
	if got := r.text(kept); got != kept {
		t.Errorf("changed %q to %q", kept, got)
	}
}

func TestRedactRenamesEveryNamespaceOfTheCluster(t *testing.T) {
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}}
	s.NamespaceObjects = []kube.Namespace{
		{Metadata: kube.ObjectMeta{Name: "shop", Labels: map[string]string{"kubernetes.io/metadata.name": "shop", "team": "storefront"}}},
		{Metadata: kube.ObjectMeta{Name: "payments-prod", Labels: map[string]string{"kubernetes.io/metadata.name": "payments-prod"}}},
	}
	out, err := Redact(s)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	for _, leaked := range []string{"shop", "payments-prod", "storefront"} {
		if strings.Contains(string(b), leaked) {
			t.Errorf("%q survives redaction: %s", leaked, b)
		}
	}
	// A namespace's own name label still equals its name, so a selector on it matches as before.
	for _, n := range out.NamespaceObjects {
		if n.Metadata.Labels["kubernetes.io/metadata.name"] != n.Metadata.Name {
			t.Errorf("name label %q differs from name %q", n.Metadata.Labels["kubernetes.io/metadata.name"], n.Metadata.Name)
		}
	}
	if out.NamespaceObjects[0].Metadata.Name != out.Namespaces[0] {
		t.Errorf("namespace renamed two ways: %q and %q", out.NamespaceObjects[0].Metadata.Name, out.Namespaces[0])
	}
}

func TestRedactRenamesRolesAndKeepsBuiltInClusterRoles(t *testing.T) {
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}}
	s.Roles = []kube.Role{{Metadata: kube.ObjectMeta{Name: "billing-reader", Namespace: "shop"}}}
	var own, builtin kube.RoleBinding
	own.Metadata = kube.ObjectMeta{Name: "billing-read", Namespace: "shop"}
	own.RoleRef.Kind, own.RoleRef.Name = "Role", "ledger-reader" // a Role that does not exist is still a name
	own.Subjects = []kube.Subject{{Kind: "ServiceAccount", Name: "invoicer", Namespace: "shop"}, {Kind: "User", Name: "priya@example.com"}}
	builtin.Metadata = kube.ObjectMeta{Name: "viewers", Namespace: "shop"}
	builtin.RoleRef.Kind, builtin.RoleRef.Name = "ClusterRole", "view"
	s.RoleBindings = []kube.RoleBinding{own, builtin}
	s.ClusterRoles = []string{"acme-operator", "system:node", "view"}
	s.Events = []kube.Event{{Message: "the view of the ledger-reader role"}}
	out, err := Redact(s)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(out)
	for _, leaked := range []string{"billing-reader", "billing-read", "ledger-reader", "invoicer", "priya@example.com", "acme-operator", "shop"} {
		if strings.Contains(string(b), leaked) {
			t.Errorf("%q survives redaction: %s", leaked, b)
		}
	}
	if out.RoleBindings[1].RoleRef.Name != "view" || out.ClusterRoles[1] != "system:node" || out.ClusterRoles[2] != "view" {
		t.Errorf("built-in ClusterRoles should keep their names: %+v %v", out.RoleBindings[1].RoleRef, out.ClusterRoles)
	}
	// "view" is also a word, and stays one.
	if !strings.HasPrefix(out.Events[0].Message, "the view of the ") {
		t.Errorf("message %q", out.Events[0].Message)
	}
}

func TestRedactRenamesTheGatewayAPIsObjects(t *testing.T) {
	var gw kube.Gateway
	gw.Metadata = kube.ObjectMeta{Name: "acme-public", Namespace: "shop"}
	gw.Spec.GatewayClassName = "acme-envoy"
	gw.Spec.Listeners = []kube.Listener{{Name: "https", Hostname: "*.shop.acme.example", Port: 443, Protocol: "HTTPS"}}
	var class kube.GatewayClass
	class.Metadata.Name = "acme-envoy"
	var rt kube.Route
	rt.Kind, rt.Metadata = "HTTPRoute", kube.ObjectMeta{Name: "checkout-route", Namespace: "shop"}
	rt.Spec.Hostnames = []string{"pay.shop.acme.example"}
	rt.Spec.ParentRefs = []kube.ParentRef{{Name: "acme-public", Namespace: "edge-gateways", SectionName: "https"}}
	rt.Spec.Rules = append(rt.Spec.Rules, kube.RouteRule{BackendRefs: []kube.BackendRef{{Name: "checkout-v2"}}})
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Gateways: []kube.Gateway{gw}, GatewayClasses: []kube.GatewayClass{class}, Routes: []kube.Route{rt}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, name := range []string{"acme-public", "acme-envoy", "shop.acme.example", "checkout-route", "pay.", "acme", "edge-gateways", "checkout-v2"} {
		if strings.Contains(string(b), name) {
			t.Errorf("redacted snapshot still contains %q", name)
		}
	}
	// The wildcard listener still covers the route's hostname, label for label.
	l, h := red.Gateways[0].Spec.Listeners[0].Hostname, red.Routes[0].Spec.Hostnames[0]
	if !strings.HasPrefix(l, "*.") || !strings.HasSuffix(h, l[1:]) || h == l[2:] {
		t.Errorf("listener %q, route %q", l, h)
	}
	// The route still names its Gateway and its listener, so the diagnosis of the redacted snapshot is the same.
	if red.Routes[0].Spec.ParentRefs[0].Name != red.Gateways[0].Metadata.Name || red.Routes[0].Spec.ParentRefs[0].SectionName != "https" || red.Routes[0].Kind != "HTTPRoute" {
		t.Errorf("route %+v, gateway %+v", red.Routes[0].Spec.ParentRefs, red.Gateways[0].Metadata)
	}
}

func TestRedactRenamesCertificatesAndExternalSecrets(t *testing.T) {
	var c kube.Certificate
	c.Metadata = kube.ObjectMeta{Name: "acme-cert", Namespace: "shop"}
	c.Spec.SecretName, c.Spec.DNSNames = "acme-tls", []string{"pay.acme.example"}
	c.Spec.IssuerRef.Name, c.Spec.IssuerRef.Kind = "acme-letsencrpyt", "ClusterIssuer"
	c.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "False", Reason: "Pending",
		Message: `Referenced "ClusterIssuer" not found: clusterissuer.cert-manager.io "acme-letsencrpyt" not found`}}
	var issuer kube.Provider
	issuer.Metadata.Name = "acme-letsencrypt"
	var es kube.ExternalSecret
	es.Metadata = kube.ObjectMeta{Name: "acme-db", Namespace: "shop"}
	es.Spec.SecretStoreRef.Name, es.Spec.Target.Name = "acme-vault", "acme-db-credentials"
	if err := json.Unmarshal([]byte(`{"data": [{"remoteRef": {"key": "/acme/prod/database", "property": "acme-password"}}], "dataFrom": [{"extract": {"key": "acme-api"}}]}`), &es.Spec); err != nil {
		t.Fatal(err)
	}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Certificates: []kube.Certificate{c},
		ClusterIssuers: []kube.Provider{issuer}, ExternalSecrets: []kube.ExternalSecret{es}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	if strings.Contains(string(b), "acme") {
		t.Errorf("redacted snapshot still names acme: %s", b)
	}
	// The message names the issuer the Certificate names, by the same pseudonym.
	rc := red.Certificates[0]
	if !strings.Contains(rc.Status.Conditions[0].Message, `"`+rc.Spec.IssuerRef.Name+`" not found`) || rc.Spec.IssuerRef.Name == red.ClusterIssuers[0].Metadata.Name {
		t.Errorf("certificate %+v, issuer %q", rc, red.ClusterIssuers[0].Metadata.Name)
	}
	if red.ExternalSecrets[0].TargetName() == red.ExternalSecrets[0].Metadata.Name {
		t.Errorf("external secret %+v", red.ExternalSecrets[0])
	}
}

func TestRedactRenamesDynamicResourceAllocationsObjects(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "trainer-0", Namespace: "ml"}
	p.Spec.ResourceClaims = []kube.PodResourceClaim{{Name: "gpu", ResourceClaimName: "acme-a100-pair"}, {Name: "nic", ResourceClaimTemplateName: "acme-rdma"}}
	var claim kube.ResourceClaim
	claim.Metadata = kube.ObjectMeta{Name: "acme-a100-pair", Namespace: "ml"}
	claim.Spec.Devices.Requests = []kube.DeviceRequest{{Name: "gpu", Exactly: &kube.ExactDeviceRequest{DeviceClassName: "gpu.nvidia.com", Count: 2}}}
	var sl kube.ResourceSlice
	sl.Metadata.Name = "gpu-node-17-gpu.nvidia.com-x2k9"
	sl.Spec.Driver, sl.Spec.NodeName, sl.Spec.Pool.Name = "gpu.nvidia.com", "gpu-node-17", "gpu-node-17"
	var e kube.Event
	e.InvolvedObject.Kind, e.InvolvedObject.Namespace, e.InvolvedObject.Name = "Pod", "ml", "trainer-0"
	e.Message = `PodResourceClaim nic: create ResourceClaim : resourceclaims.resource.k8s.io "trainer-0-nic-x7k2p" is forbidden: exceeded quota`
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"ml"}, Pods: []kube.Pod{p}, ResourceAllocationRead: true,
		ResourceClaims: []kube.ResourceClaim{claim}, ResourceSlices: []kube.ResourceSlice{sl}, Events: []kube.Event{e}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, name := range []string{"acme-a100-pair", "acme-rdma", "gpu-node-17", "trainer-0"} {
		if strings.Contains(string(b), name) {
			t.Errorf("redacted snapshot still contains %q", name)
		}
	}
	// A claim made for the pod from its template, named in a message: the pod's pseudonym, the entry, the suffix.
	if want := red.Pods[0].Metadata.Name + "-nic-x7k2p"; !strings.Contains(red.Events[0].Message, want) {
		t.Errorf("message %q lacks %q", red.Events[0].Message, want)
	}
	// The pod still names its claim, and the claim its class and the slice its driver, so the diagnosis is the same.
	if red.Pods[0].Spec.ResourceClaims[0].ResourceClaimName != red.ResourceClaims[0].Metadata.Name || red.Pods[0].Spec.ResourceClaims[0].Name != "gpu" {
		t.Errorf("pod %+v, claim %+v", red.Pods[0].Spec.ResourceClaims, red.ResourceClaims[0].Metadata)
	}
	if red.ResourceClaims[0].Spec.Devices.Requests[0].Exactly.DeviceClassName != "gpu.nvidia.com" || red.ResourceSlices[0].Spec.Driver != "gpu.nvidia.com" || !red.ResourceAllocationRead {
		t.Errorf("claim %+v, slice %+v", red.ResourceClaims[0].Spec, red.ResourceSlices[0].Spec)
	}
}

func TestRedactKeepsACronJobsRunsNamedForIt(t *testing.T) {
	var cj kube.CronJob
	cj.Metadata = kube.ObjectMeta{Name: "nightly-backup", Namespace: "shop"}
	var e kube.Event
	e.InvolvedObject.Kind, e.InvolvedObject.Namespace, e.InvolvedObject.Name = "Job", "shop", "nightly-backup-29927834"
	e.Reason, e.Message = "BackoffLimitExceeded", "Job has reached the specified backoff limit"
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, CronJobs: []kube.CronJob{cj}, Events: []kube.Event{e}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(red); strings.Contains(string(b), "nightly-backup") {
		t.Errorf("still names the CronJob: %s", b)
	}
	if want := red.CronJobs[0].Metadata.Name + "-29927834"; red.Events[0].InvolvedObject.Name != want {
		t.Errorf("run %q, want %q", red.Events[0].InvolvedObject.Name, want)
	}
}

var reUUID = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

var reWellKnownKey = regexp.MustCompile(`"[a-z0-9.-]*kubernetes\.io/([^"]*)":`)

// TestRedactRenamesFinalizersAndWhatADeletedNamespaceNames covers the names 0.19.0 began to read: an operator's
// finalizer, the custom resources a deleted namespace's conditions list, and the container an HPA's metric names.
func TestRedactRenamesFinalizersAndWhatADeletedNamespaceNames(t *testing.T) {
	gone := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)
	var w kube.Workload
	w.Kind, w.Metadata = "Deployment", kube.ObjectMeta{Name: "web", Namespace: "shop", DeletionTimestamp: &gone,
		Finalizers: []string{"backups.acme.example/snapshot", "foregroundDeletion"}}
	var claim kube.PersistentVolumeClaim
	claim.Metadata = kube.ObjectMeta{Name: "data", Namespace: "shop", Finalizers: []string{"kubernetes.io/pvc-protection"}}
	ns := kube.Namespace{Metadata: kube.ObjectMeta{Name: "old", DeletionTimestamp: &gone}, Status: &kube.NamespaceStatus{Phase: "Terminating", Conditions: []kube.Condition{
		{Type: "NamespaceContentRemaining", Status: "True", Message: "Some resources are remaining: configmaps. has 1 resource instances, tenants.acme.example has 2 resource instances"},
		{Type: "NamespaceFinalizersRemaining", Status: "True", Message: "Some content in the namespace has finalizers remaining: tenants.acme.example/cleanup in 3 resource instances"}}}}
	var h kube.HorizontalPodAutoscaler
	h.Metadata = kube.ObjectMeta{Name: "web", Namespace: "shop"}
	h.Spec.ScaleTargetRef.Kind, h.Spec.ScaleTargetRef.Name = "Deployment", "web"
	h.Spec.Metrics = []kube.HPAMetric{{Type: "ContainerResource"}}
	h.Spec.Metrics[0].ContainerResource = &struct {
		Name      string `json:"name"`
		Container string `json:"container"`
	}{"cpu", "storefront-app"}
	s := &Snapshot{SchemaVersion: SchemaVersion, Workloads: []kube.Workload{w}, PVCs: []kube.PersistentVolumeClaim{claim},
		NamespaceObjects: []kube.Namespace{ns}, HPAs: []kube.HorizontalPodAutoscaler{h}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, name := range []string{"acme", "storefront-app"} {
		if strings.Contains(string(b), name) {
			t.Errorf("redacted snapshot still contains %q: %s", name, b)
		}
	}
	// Kubernetes' own finalizers and kinds are what the rules read, and name no one.
	for _, kept := range []string{"foregroundDeletion", "kubernetes.io/pvc-protection", "configmaps. has 1 resource instances", " in 3 resource instances", " has 2 resource instances"} {
		if !strings.Contains(string(b), kept) {
			t.Errorf("redaction changed %q: %s", kept, b)
		}
	}
	if f := red.Workloads[0].Metadata.Finalizers[0]; !strings.Contains(red.NamespaceObjects[0].Status.Conditions[1].Message, "finalizer-") || !strings.HasPrefix(f, "finalizer-") {
		t.Errorf("finalizers %q / %q", f, red.NamespaceObjects[0].Status.Conditions[1].Message)
	}
}

// TestRedactReplacesAnnotationValues covers what people write into annotations, which is anything.
func TestRedactReplacesAnnotationValues(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop", Annotations: map[string]string{
		"acme.example/owner":                   "jane.doe@acme.example",
		"eks.amazonaws.com/role-arn":           "arn:aws:iam::123456789012:role/shop-web",
		"kubernetes.io/change-cause":           "kubectl set image deployment/web web=registry.acme.example/web:1.4.3 --record",
		"prometheus.io/scrape":                 "true",
		"prometheus.io/port":                   "9102",
		"kubernetes.io/limit-ranger":           "LimitRanger plugin set: memory limit for container web",
		"volume.kubernetes.io/selected-node":   "node-a",
		"deployment.kubernetes.io/revision":    "7",
		"cluster-autoscaler.k8s.io/safe-evict": "false",
	}}
	p.Spec.Containers = []kube.Container{{Name: "web", Image: "nginx"}}
	p.Spec.NodeName = "node-a"
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"jane.doe", "123456789012", "shop-web", "kubectl set image", "registry.acme.example", "node-a"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	a := red.Pods[0].Metadata.Annotations
	// The keys stay, as label keys do, so a rule can still see that an annotation is set; plain values stay too.
	if !strings.HasPrefix(a["eks.amazonaws.com/role-arn"], "annotation-") || !strings.HasPrefix(a["acme.example/owner"], "annotation-") || !strings.HasPrefix(a["kubernetes.io/change-cause"], "annotation-") {
		t.Errorf("values %v", a)
	}
	if a["prometheus.io/scrape"] != "true" || a["prometheus.io/port"] != "9102" || a["deployment.kubernetes.io/revision"] != "7" || a["cluster-autoscaler.k8s.io/safe-evict"] != "false" {
		t.Errorf("plain values %v", a)
	}
	// Kubernetes' own are read by the rules: their text is kept and the names in it replaced, the same way as
	// everywhere else, so the node an annotation names is still the pod's node.
	ctr := red.Pods[0].Spec.Containers[0].Name
	if a["kubernetes.io/limit-ranger"] != "LimitRanger plugin set: memory limit for container "+ctr || a["volume.kubernetes.io/selected-node"] != red.Pods[0].Spec.NodeName {
		t.Errorf("own annotations %v (container %s, node %s)", a, ctr, red.Pods[0].Spec.NodeName)
	}
}

// TestRedactReplacesLiteralCredentials covers the credentials a pod spec holds in the clear: a variable or a flag
// named for one, and the password in a connection URL.
func TestRedactReplacesLiteralCredentials(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop"}
	p.Spec.Containers = []kube.Container{{Name: "web", Image: "nginx",
		Args: []string{"--listen=:8080", "--admin-password=s3cr3t-admin", "--log-level=debug", "--db-password=$(DB_PASSWORD)", "--api-key=$API_KEY"},
		Env: []kube.EnvVar{
			{Name: "DB_PASSWORD", Value: "hunter2\n"},
			{Name: "API_TOKEN", Value: "tok-9f8e7d"},
			{Name: "DATABASE_URL", Value: "postgres://app:pg-pass-123@db:5432/shop"},
			{Name: "REDIS_URL", Value: "redis://cache:6379/0"},
			{Name: "ADMIN_PASSWORD", Value: "$(DB_PASSWORD)"},
			{Name: "LOG_LEVEL", Value: "debug"},
			{Name: "SESSION_SECRET", ValueFrom: &kube.EnvVarSource{SecretKeyRef: &kube.KeyRef{Name: "web", Key: "session"}}},
			{Name: "SIGNING_KEY", Value: "sk-signing-77aa"},
			{Name: "TLS_KEY", Value: "/etc/tls/tls.key"},
		}}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"hunter2", "tok-9f8e7d", "pg-pass-123", "s3cr3t-admin", "sk-signing-77aa"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	c := red.Pods[0].Spec.Containers[0]
	env := map[string]string{}
	for _, e := range c.Env {
		env[e.Name] = e.Value
	}
	// The final newline of a block scalar is a fault the rules name, so it survives; a reference to another
	// variable, and values that are no credential, are what the rules read.
	// A variable named for a key holds one, unless its value is the path to a key file.
	if !strings.HasPrefix(env["SIGNING_KEY"], "credential-") || env["TLS_KEY"] != "/etc/tls/tls.key" {
		t.Errorf("keys %q", env)
	}
	if !strings.HasPrefix(env["DB_PASSWORD"], "credential-") || !strings.HasSuffix(env["DB_PASSWORD"], "\n") || env["ADMIN_PASSWORD"] != "$(DB_PASSWORD)" || env["LOG_LEVEL"] != "debug" {
		t.Errorf("env %q", env)
	}
	if !strings.HasPrefix(env["DATABASE_URL"], "postgres://app:credential-") || !strings.Contains(env["DATABASE_URL"], "@db:5432/") || !strings.HasPrefix(env["REDIS_URL"], "redis://") {
		t.Errorf("urls %q", env)
	}
	if c.Args[0] != "--listen=:8080" || !strings.HasPrefix(c.Args[1], "--admin-password=credential-") || c.Args[2] != "--log-level=debug" || c.Env[6].ValueFrom == nil ||
		c.Args[3] != "--db-password=$(DB_PASSWORD)" || c.Args[4] != "--api-key=$API_KEY" {
		t.Errorf("args %q env %+v", c.Args, c.Env[6])
	}
}

// TestRedactReplacesCredentialsInCommandLines covers a credential flag's value written as the next word of the
// list, one inside a script handed to a shell, and a bearer token in an exec probe's curl command.
func TestRedactReplacesCredentialsInCommandLines(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop"}
	p.Spec.Containers = []kube.Container{{Name: "web", Image: "nginx",
		Command: []string{"sh", "-c", "exec app --db-password=pw-in-script-1 --api-key apikey-in-script-2 --port 8080"},
		Args: []string{"--token", "tok-alone-3", "--password-file", "/etc/app/pw", "--secret", "$(APP_SECRET)", "--verbose",
			"--encryption-key", "enc-alone-4", "--license-key=lic-inline-5", "--tls-key", "/etc/tls/tls.key", "--key", "client.pem"},
		LivenessProbe: &kube.Probe{Exec: &kube.ExecAction{Command: []string{"curl", "-fsH",
			"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.4bd8f1", "http://localhost:8080/healthz"}}},
	}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"pw-in-script-1", "apikey-in-script-2", "tok-alone-3", "eyJhbGciOiJIUzI1NiJ9", "enc-alone-4", "lic-inline-5"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	c := red.Pods[0].Spec.Containers[0]
	// What is not a credential stays: a path to one, a reference to a variable, the flags around them.
	if !strings.HasPrefix(c.Args[8], "credential-") || !strings.HasPrefix(c.Args[9], "--license-key=credential-") || c.Args[11] != "/etc/tls/tls.key" || c.Args[13] != "client.pem" {
		t.Errorf("key args %q", c.Args)
	}
	if c.Args[3] != "/etc/app/pw" || c.Args[5] != "$(APP_SECRET)" || c.Args[6] != "--verbose" || !strings.HasPrefix(c.Args[1], "credential-") {
		t.Errorf("args %q", c.Args)
	}
	if !strings.Contains(c.Command[2], "--port 8080") || !strings.HasPrefix(c.Command[2], "exec app --db-password=credential-") {
		t.Errorf("command %q", c.Command)
	}
	if got := c.LivenessProbe.Exec.Command[2]; !strings.HasPrefix(got, "Authorization: Bearer credential-") {
		t.Errorf("probe %q", got)
	}
}

// TestRedactRenamesWhatAClaimIsFilledFromAndALoadBalancerClass covers two names 0.20.0 began to read.
func TestRedactRenamesWhatAClaimIsFilledFromAndALoadBalancerClass(t *testing.T) {
	var claim kube.PersistentVolumeClaim
	claim.Metadata = kube.ObjectMeta{Name: "orders-copy", Namespace: "shop"}
	claim.Spec.DataSource = &kube.DataSource{Kind: "PersistentVolumeClaim", Name: "order-data"}
	claim.Spec.DataSourceRef = &kube.DataSource{Kind: "PersistentVolumeClaim", Name: "order-data"}
	var svc kube.Service
	svc.Metadata = kube.ObjectMeta{Name: "web", Namespace: "shop"}
	class := "lb.acme.example/internal"
	svc.Spec.Type, svc.Spec.LoadBalancerClass = "LoadBalancer", &class
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, PVCs: []kube.PersistentVolumeClaim{claim}, Services: []kube.Service{svc}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"order-data", "orders-copy", "acme"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	// The claim still names a source, the same one in both fields, and the Service still names a class.
	c := red.PVCs[0].Spec
	if c.DataSource == nil || c.DataSource.Name == "" || c.DataSource.Name != c.DataSourceRef.Name || red.Services[0].Spec.LoadBalancerClass == nil || *red.Services[0].Spec.LoadBalancerClass == "" {
		t.Errorf("%+v %+v", c.DataSource, red.Services[0].Spec.LoadBalancerClass)
	}
}

// TestRedactCoversKueuesObjects: the names of queues, flavors, cohorts and Workloads go, in the objects and in what
// Kueue wrote about them, and a message still names the queue by the pseudonym the queue itself got.
func TestRedactCoversKueuesObjects(t *testing.T) {
	var lq kube.LocalQueue
	lq.Metadata = kube.ObjectMeta{Name: "team-payments", Namespace: "shop"}
	lq.Spec.ClusterQueue = "payments-gpus"
	var w kube.QueuedWorkload
	w.Metadata = kube.ObjectMeta{Name: "job-fraud-model-7c2d1", Namespace: "shop", OwnerReferences: []kube.OwnerReference{{Kind: "Job", Name: "fraud-model"}}}
	w.Spec.QueueName = "team-payments"
	w.Status.Conditions = []kube.Condition{{Type: "QuotaReserved", Status: "False", Reason: "Inadmissible",
		Message: "couldn't assign flavors to pod set main: insufficient unused quota for nvidia.com/gpu in flavor acme-a100, 2 more needed"}}
	var cq kube.ClusterQueue
	cq.Metadata.Name = "payments-gpus"
	cq.Spec.CohortName = "acme-research"
	cq.Spec.ResourceGroups = []kube.ResourceGroup{{CoveredResources: []string{"nvidia.com/gpu"}, Flavors: []kube.FlavorQuotas{{Name: "acme-a100"}, {Name: "acme-spot"}}}}
	cq.Status.Conditions = []kube.Condition{{Type: "Active", Status: "False", Reason: "FlavorNotFound", Message: "Can't admit new workloads: references missing ResourceFlavor(s): acme-spot."}}
	var rf kube.ResourceFlavor
	rf.Metadata.Name = "acme-a100"
	rf.Spec.NodeLabels = map[string]string{"pool": "acme-gpu-west"}
	cq.Spec.AdmissionChecks = []string{"acme-scale-up"}
	var ac kube.AdmissionCheck
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"acme-scale-up"},"spec":{"controllerName":"kueue.x-k8s.io/provisioning-request","parameters":{"kind":"ProvisioningRequestConfig","name":"acme-west-nodes"}}}`), &ac); err != nil {
		t.Fatal(err)
	}
	var job kube.Job
	job.Metadata = kube.ObjectMeta{Name: "fraud-model", Namespace: "shop", Labels: map[string]string{"kueue.x-k8s.io/queue-name": "team-payments"}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, KueueAPI: "served", Jobs: []kube.Job{job},
		LocalQueues: []kube.LocalQueue{lq}, QueuedWorkloads: []kube.QueuedWorkload{w}, ClusterQueues: []kube.ClusterQueue{cq}, ResourceFlavors: []kube.ResourceFlavor{rf}, AdmissionChecks: []kube.AdmissionCheck{ac}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, name := range []string{"team-payments", "payments-gpus", "fraud-model", "acme-a100", "acme-spot", "acme-research", "acme-gpu-west", "acme-scale-up", "acme-west-nodes"} {
		if strings.Contains(string(b), name) {
			t.Errorf("redacted snapshot still contains %q", name)
		}
	}
	// What the rules join on still joins: the Workload's queue is the LocalQueue, its owner the Job, and Kueue's
	// messages name the flavors by the names the flavors now have. The resource's name is no secret and stays.
	rw, rcq := red.QueuedWorkloads[0], red.ClusterQueues[0]
	flavor, missing := red.ResourceFlavors[0].Metadata.Name, rcq.Spec.ResourceGroups[0].Flavors[1].Name
	if rw.Spec.QueueName != red.LocalQueues[0].Metadata.Name || rw.Metadata.OwnerReferences[0].Name != red.Jobs[0].Metadata.Name ||
		red.LocalQueues[0].Spec.ClusterQueue != rcq.Metadata.Name || rcq.Spec.ResourceGroups[0].Flavors[0].Name != flavor {
		t.Errorf("names no longer join: %s", b)
	}
	if rac := red.AdmissionChecks[0]; rac.Metadata.Name != rcq.Spec.AdmissionChecks[0] || rac.Spec.ControllerName != "kueue.x-k8s.io/provisioning-request" {
		t.Errorf("check no longer joins its queue, or lost its controller: %+v", rac)
	}
	if m := rw.Status.Conditions[0].Message; !strings.Contains(m, "insufficient unused quota for nvidia.com/gpu in flavor "+flavor+", 2 more needed") {
		t.Errorf("workload message %q", m)
	}
	if m := rcq.Status.Conditions[0].Message; !strings.Contains(m, "ResourceFlavor(s): "+missing+".") {
		t.Errorf("cluster queue message %q", m)
	}
}

// A label value that is also the first word of a Kubernetes project's domain must not rewrite the names under that
// domain: the recording of a pod behind Kueue's gate lost the gate this way, with Kueue's own pods labelled
// app.kubernetes.io/name: kueue in the same snapshot.
func TestRedactKeepsNamesUnderKubernetesDomains(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "solver", Namespace: "shop", Labels: map[string]string{"app.kubernetes.io/name": "kueue", "team": "gateway", "kueue.x-k8s.io/queue-name": "tiny"},
		Finalizers: []string{"kueue.x-k8s.io/managed"}}
	p.Spec.SchedulingGates = []kube.SchedulingGate{{Name: "kueue.x-k8s.io/admission"}, {Name: "kueue.x-k8s.io/topology"}}
	p.Status.Conditions = []kube.Condition{{Type: "PodScheduled", Status: "False", Reason: "SchedulingGated",
		Message: "gated by kueue.x-k8s.io/admission; see httproutes.gateway.networking.k8s.io and node.kubernetes.io/not-ready; team gateway of kueue"}}
	var lq kube.LocalQueue
	lq.Metadata = kube.ObjectMeta{Name: "tiny", Namespace: "shop"}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}, LocalQueues: []kube.LocalQueue{lq}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	rp := red.Pods[0]
	if rp.Spec.SchedulingGates[0].Name != "kueue.x-k8s.io/admission" || rp.Spec.SchedulingGates[1].Name != "kueue.x-k8s.io/topology" {
		t.Errorf("gates %+v", rp.Spec.SchedulingGates)
	}
	m := rp.Status.Conditions[0].Message
	for _, keep := range []string{"gated by kueue.x-k8s.io/admission;", "httproutes.gateway.networking.k8s.io", "node.kubernetes.io/not-ready"} {
		if !strings.Contains(m, keep) {
			t.Errorf("message lost %q: %s", keep, m)
		}
	}
	// The label values themselves are still replaced, in the labels and where they stand alone in text.
	if strings.HasSuffix(m, "team gateway of kueue") || rp.Metadata.Labels["app.kubernetes.io/name"] == "kueue" || rp.Metadata.Labels["team"] == "gateway" {
		t.Errorf("label values left in place: %s %v", m, rp.Metadata.Labels)
	}
	if rp.Metadata.Labels["kueue.x-k8s.io/queue-name"] != red.LocalQueues[0].Metadata.Name {
		t.Errorf("the queue label no longer names the LocalQueue: %v %s", rp.Metadata.Labels, red.LocalQueues[0].Metadata.Name)
	}
}

func TestRedactCoversKEDAsObjects(t *testing.T) {
	var so kube.ScaledObject
	so.Metadata = kube.ObjectMeta{Name: "orders-scaler", Namespace: "shop"}
	so.Spec.ScaleTargetRef.Name, so.Spec.ScaleTargetRef.EnvSourceContainerName = "orders", "consumer"
	so.Spec.Triggers = []kube.ScaleTrigger{{Type: "rabbitmq", Name: "backlog", Metadata: map[string]string{
		"host": "amqp://orders:hunter2@rabbit.shop.svc:5672/", "queueName": "orders", "password": "hunter2", "passwordFromEnv": "RABBIT_PASSWORD", "apiKey": "abc123", "value": "20"}}}
	so.Spec.Triggers[0].AuthenticationRef = &struct {
		Name string `json:"name"`
		Kind string `json:"kind,omitempty"`
	}{Name: "rabbit-auth"}
	so.Status.HPAName = "keda-hpa-orders-scaler"
	so.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "False", Reason: "ScaledObjectCheckFailed", Message: "error getting triggerAuthentication rabbit-auth for orders-scaler"}}
	var ta kube.TriggerAuthentication
	ta.Metadata = kube.ObjectMeta{Name: "rabbit-auth", Namespace: "shop"}
	ta.Spec.SecretTargetRef = []kube.AuthTargetRef{{Parameter: "host", Name: "rabbit-credentials", Key: "url"}}
	var sj kube.ScaledJob
	sj.Metadata = kube.ObjectMeta{Name: "resize-images", Namespace: "shop"}
	sj.Spec.Triggers = []kube.ScaleTrigger{{Type: "redis", Metadata: map[string]string{"address": "cache.shop.svc:6379", "listName": "images"}}}
	sj.Spec.Triggers[0].AuthenticationRef = &struct {
		Name string `json:"name"`
		Kind string `json:"kind,omitempty"`
	}{Name: "rabbit-auth"}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, ScaledObjects: []kube.ScaledObject{so}, ScaledJobs: []kube.ScaledJob{sj}, TriggerAuthentications: []kube.TriggerAuthentication{ta}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"orders", "hunter2", "abc123", "rabbit-auth", "rabbit-credentials", "resize-images", "consumer", "backlog"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%q left in the redacted snapshot: %s", leak, b)
		}
	}
	rso, rta, rsj := red.ScaledObjects[0], red.TriggerAuthentications[0], red.ScaledJobs[0]
	tr := rso.Spec.Triggers[0]
	// What the rules read is kept: the trigger's type, the variable a setting names, plain numbers, and the links
	// between the objects.
	if tr.Type != "rabbitmq" || tr.Metadata["passwordFromEnv"] != "RABBIT_PASSWORD" || tr.Metadata["value"] != "20" {
		t.Errorf("trigger %+v", tr)
	}
	if !strings.HasPrefix(tr.Metadata["password"], "credential-") || !strings.HasPrefix(tr.Metadata["apiKey"], "credential-") || !strings.Contains(tr.Metadata["host"], ":credential-") {
		t.Errorf("credentials %+v", tr.Metadata)
	}
	if tr.AuthName() != rta.Metadata.Name || rsj.Spec.Triggers[0].AuthName() != rta.Metadata.Name || !strings.Contains(rso.Status.Conditions[0].Message, rta.Metadata.Name) {
		t.Errorf("the triggers no longer name the TriggerAuthentication: %+v %+v %s", tr.AuthenticationRef, rta.Metadata, rso.Status.Conditions[0].Message)
	}
	if !strings.HasPrefix(rso.Status.HPAName, "hpa-") || rta.Spec.SecretTargetRef[0].Key != "url" || rta.Spec.SecretTargetRef[0].Parameter != "host" {
		t.Errorf("%s %+v", rso.Status.HPAName, rta.Spec.SecretTargetRef)
	}
}

func TestRedactCoversThePrometheusOperatorsObjects(t *testing.T) {
	var p kube.Prometheus
	var sm kube.ServiceMonitor
	var pm kube.PodMonitor
	var pr kube.PrometheusRule
	var outside kube.ServiceMonitor
	for v, doc := range map[any]string{
		&outside: `{"metadata":{"name":"fleet-wide","namespace":"observability","labels":{"release":"platform-stack"}},"spec":{"selector":{"matchLabels":{"tier":"edge-proxy"}},"namespaceSelector":{"any":true}}}`,
		&p: `{"metadata":{"name":"platform-prom","namespace":"observability"},"spec":{"serviceAccountName":"prom-reader",
			"serviceMonitorSelector":{"matchLabels":{"release":"platform-stack"}},"serviceMonitorNamespaceSelector":{"matchLabels":{"scrape":"tenant-a"}},
			"scrapeClasses":[{"name":"mesh-mtls"}],"additionalScrapeConfigs":{"name":"extra-scrapes","key":"jobs.yaml"},
			"alerting":{"alertmanagers":[{"namespace":"observability","name":"pager-am","port":"web"}]}},
			"status":{"conditions":[{"type":"Reconciled","status":"False","reason":"ReconciliationFailed","message":"secret extra-scrapes not found in observability"}]}}`,
		&sm: `{"metadata":{"name":"checkout-metrics","namespace":"shop","labels":{"release":"platform-stack"}},
			"spec":{"selector":{"matchLabels":{"app":"checkout"}},"namespaceSelector":{"matchNames":["shop","payments-prod"]},"scrapeClass":"mesh-mtls",
			"endpoints":[{"port":"metrics","basicAuth":{"username":{"name":"scrape-login","key":"user"},"password":{"name":"scrape-login","key":"pass"}},
				"tlsConfig":{"ca":{"configMap":{"name":"corp-ca","key":"ca.crt"}},"keySecret":{"name":"scrape-key","key":"tls.key"}}}]},
			"status":{"bindings":[{"resource":"prometheuses","namespace":"observability","name":"platform-prom","conditions":[{"type":"Accepted","status":"False","reason":"InvalidConfiguration","message":"secret scrape-login not found"}]}]}}`,
		&pm: `{"metadata":{"name":"batch-metrics","namespace":"shop"},"spec":{"selector":{"matchLabels":{"app":"batch"}},
			"podMetricsEndpoints":[{"port":"metrics","authorization":{"credentials":{"name":"batch-token","key":"token"}}}]}}`,
		&pr: `{"metadata":{"name":"checkout-alerts","namespace":"shop"},"spec":{"groups":[{"name":"checkout.availability","rules":[
			{"alert":"CheckoutDown","expr":"up{job=\"checkout\",namespace=\"shop\"} == 0","for":"5m"},{"record":"checkout:requests:rate5m","expr":"sum(rate(http_requests_total{job=\"checkout\"}[5m]))"}]}]}}`,
	} {
		if err := json.Unmarshal([]byte(doc), v); err != nil {
			t.Fatal(err)
		}
	}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, MonitoringAPI: "served", MonitoringWide: true,
		Prometheuses: []kube.Prometheus{p}, ServiceMonitors: []kube.ServiceMonitor{sm}, PodMonitors: []kube.PodMonitor{pm}, PrometheusRules: []kube.PrometheusRule{pr},
		OutsideMonitorsRead: true, OutsideServiceMonitors: []kube.ServiceMonitor{outside},
		PrometheusAccess: &kube.ClusterAccess{
			Grants: []kube.ClusterGrant{
				{Binding: "platform-prom-scrape", ClusterRole: "tenant-metrics-reader", Subject: kube.Subject{Kind: "ServiceAccount", Namespace: "observability", Name: "prom-reader"}},
				{Binding: "system:basic-user", ClusterRole: "system:basic-user", Subject: kube.Subject{Kind: "Group", Name: "system:authenticated"}},
			},
			Roles: []kube.Role{{Metadata: kube.ObjectMeta{Name: "tenant-metrics-reader"}, Rules: []kube.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods", "endpoints"}, ResourceNames: []string{"ledger-db"}, Verbs: []string{"list"}}}}},
		}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	// The account a grant names is still the Prometheus's, the groups and roles that are Kubernetes' own keep
	// their names, and a rule still grants the same verbs on the same resources.
	if g := red.PrometheusAccess.Grants; !g[0].Subject.NamesAccount("", red.Prometheuses[0].Metadata.Namespace, red.Prometheuses[0].ServiceAccount()) || g[0].ClusterRole != red.PrometheusAccess.Roles[0].Metadata.Name ||
		g[1].Subject.Name != "system:authenticated" || g[1].ClusterRole != "system:basic-user" || red.PrometheusAccess.Roles[0].Rules[0].Resources[1] != "endpoints" {
		t.Errorf("redacted access %+v", red.PrometheusAccess)
	}
	for _, leak := range []string{"platform-prom", "observability", "prom-reader", "platform-stack", "tenant-a", "mesh-mtls", "extra-scrapes", "pager-am", "checkout", "payments-prod",
		"scrape-login", "corp-ca", "scrape-key", "batch-metrics", "batch-token", "CheckoutDown", "shop", "tenant-metrics-reader", "ledger-db", "fleet-wide", "edge-proxy"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%q left in the redacted snapshot: %s", leak, b)
		}
	}
	// What the rules read still holds: the Prometheus selects the monitor as before, the binding names the
	// Prometheus, the endpoint its port, and the rule is still an alert with its wait.
	rp, rsm, rpr := red.Prometheuses[0], red.ServiceMonitors[0], red.PrometheusRules[0]
	if !rp.Spec.ServiceMonitorSelector.Matches(rsm.Metadata.Labels) || rp.Spec.ServiceMonitorNamespaceSelector.Matches(map[string]string{"scrape": "tenant-a"}) {
		t.Errorf("selection changed: %+v %+v", rp.Spec.ServiceMonitorSelector, rsm.Metadata.Labels)
	}
	if bind := rsm.Status.Bindings[0]; bind.Name != rp.Metadata.Name || bind.Namespace != rp.Metadata.Namespace || bind.Conditions[0].Reason != "InvalidConfiguration" ||
		!strings.Contains(bind.Conditions[0].Message, rsm.Spec.Endpoints[0].BasicAuth.Password.Name) {
		t.Errorf("binding %+v", bind)
	}
	if e := rsm.Spec.Endpoints[0]; e.Port != "metrics" || e.BasicAuth.Password.Key != "pass" || rsm.Spec.ScrapeClass != rp.Spec.ScrapeClasses[0].Name || rsm.Spec.NamespaceSelector.MatchNames[0] != rsm.Metadata.Namespace {
		t.Errorf("endpoint %+v", rsm.Spec)
	}
	if g := rpr.Spec.Groups[0]; g.Rules[0].Alert == "" || g.Rules[0].For != "5m" || !strings.Contains(g.Rules[0].Expr.Str, "up{job=") || g.Rules[1].Record == "" {
		t.Errorf("rule %+v", g)
	}
}

func TestRedactRenamesTheOperatorsRuleFiles(t *testing.T) {
	// The rule files of a Prometheus name rules of namespaces the snapshot does not hold.
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"observability"}, ConfigMaps: []kube.KeySet{{Namespace: "observability", Name: "prometheus-platform-rulefiles-0",
		Keys: []string{"payments-prod-ledger-alerts-420a6d38-9652-49e0-ab4d-a04645977774.yaml", "observability-node-rules-0c1d2e3f-0000-4aaa-8bbb-123456789abc.yaml", "notes.yaml"}}}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"payments-prod", "ledger-alerts", "node-rules", "420a6d38"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%q left in the redacted snapshot: %s", leak, b)
		}
	}
	keys := red.ConfigMaps[0].Keys
	if len(keys) != 3 || !strings.HasPrefix(keys[0], "rulefile-") || !strings.HasSuffix(keys[0], ".yaml") || keys[0] == keys[1] || keys[2] != "notes.yaml" {
		t.Errorf("keys %v", keys)
	}
}

func TestRedactKeepsTheNamesEveryClusterHas(t *testing.T) {
	// Namespace default carries its own name as a label value. That is no reason to rename "default": a RoleBinding
	// that names ServiceAccount default must still name the account of a Prometheus that sets none.
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"},
		NamespaceObjects: []kube.Namespace{
			{Metadata: kube.ObjectMeta{Name: "default", Labels: map[string]string{"kubernetes.io/metadata.name": "default"}}},
			{Metadata: kube.ObjectMeta{Name: "kube-system", Labels: map[string]string{"kubernetes.io/metadata.name": "kube-system"}}},
			{Metadata: kube.ObjectMeta{Name: "shop", Labels: map[string]string{"kubernetes.io/metadata.name": "shop"}}},
		},
		RoleBindings: []kube.RoleBinding{{Metadata: kube.ObjectMeta{Name: "prometheus", Namespace: "shop"},
			Subjects: []kube.Subject{{Kind: "ServiceAccount", Name: "default", Namespace: "shop"}, {Kind: "ServiceAccount", Name: "coredns", Namespace: "kube-system"}}}},
	}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	subs := red.RoleBindings[0].Subjects
	if subs[0].Name != "default" || subs[1].Namespace != "kube-system" {
		t.Errorf("subjects %+v", subs)
	}
	if subs[0].Namespace == "shop" || subs[1].Name == "coredns" {
		t.Errorf("names of this cluster kept: %+v", subs)
	}
	for _, n := range red.NamespaceObjects {
		if v := n.Metadata.Labels["kubernetes.io/metadata.name"]; v != n.Metadata.Name {
			t.Errorf("namespace %s is labelled %s", n.Metadata.Name, v)
		}
	}
}

// TestRedactKeepsTheKeysOfKubernetesSecretTypes has a volume called tls, as pods that mount a certificate do. With it,
// tls.crt became another key, and KD169 said of the redacted snapshot that the Secret has no certificate: the fault
// suite's control healthy-ingress-tls found it.
func TestRedactKeepsTheKeysOfKubernetesSecretTypes(t *testing.T) {
	r := &redactor{key: []byte("k"), names: map[string]string{}, images: map[string]string{}, ips: map[string]string{}}
	for _, n := range []string{"tls", "ca", "crt", "acme-tls", "acme", "ssh-privatekey"} {
		r.addName("vol", n)
	}
	r.build()
	for _, key := range []string{"tls.crt", "tls.key", "ca.crt", ".dockerconfigjson", ".dockercfg", "ssh-privatekey"} {
		if got := r.text(key); got != key {
			t.Errorf("key %s became %q", key, got)
		}
	}
	if got := r.text("cp tls.crt tls.key /certs/ca.crt"); got != "cp tls.crt tls.key /certs/ca.crt" {
		t.Errorf("keys side by side: %q", got)
	}
	for _, own := range []string{"acme-tls.crt", "/etc/acme/tls.crt", "tls"} {
		if got := r.text(own); strings.Contains(got, "acme") || got == own {
			t.Errorf("%s became %q", own, got)
		}
	}
}

func TestRedactKeepsExtendedResourceNamesWhole(t *testing.T) {
	// A pod labelled vendor: nvidia makes "nvidia" a name to replace. The resource it asks for is nvidia.com/gpu, a
	// key of its requests and of the node's allocatable, which are kept; the scheduler's message must go on naming
	// that resource, or the request and the message are of two things.
	var pod kube.Pod
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"train-0","namespace":"ml","labels":{"vendor":"nvidia","team":"acme"}},
		"spec":{"containers":[{"name":"train","image":"registry.acme.example/train:1","resources":{"limits":{"nvidia.com/gpu":"2","acme.example/fpga":"1"}}}]},
		"status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable",
		"message":"0/1 nodes are available: 1 Insufficient nvidia.com/gpu, 1 Insufficient acme.example/fpga. nvidia drivers are acme's to install."}]}}`), &pod); err != nil {
		t.Fatal(err)
	}
	var node kube.Node
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"gpu-node-1"},"status":{"allocatable":{"cpu":"8","nvidia.com/gpu":"1"}}}`), &node); err != nil {
		t.Fatal(err)
	}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"ml"}, Pods: []kube.Pod{pod}, Nodes: []kube.Node{node}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	msg := red.Pods[0].Status.Conditions[0].Message
	if !strings.Contains(msg, "Insufficient nvidia.com/gpu, 1 Insufficient acme.example/fpga.") {
		t.Errorf("the message no longer names the resources: %s", msg)
	}
	// Outside a resource's name, the label values are replaced as before.
	if strings.Contains(msg, "nvidia drivers") || strings.Contains(msg, "acme's") {
		t.Errorf("label values left in the message: %s", msg)
	}
	if _, ok := red.Nodes[0].Status.Allocatable["nvidia.com/gpu"]; !ok {
		t.Errorf("allocatable %v", red.Nodes[0].Status.Allocatable)
	}
	if red.Pods[0].Metadata.Labels["vendor"] == "nvidia" {
		t.Error("the label value should be replaced")
	}
}

func TestRedactKeepsTheShapeOfARulesTemplates(t *testing.T) {
	var pr kube.PrometheusRule
	if err := json.Unmarshal([]byte(`{"metadata":{"name":"checkout-alerts","namespace":"shop"},"spec":{"groups":[{"name":"checkout","rules":[
		{"alert":"CheckoutErrors","expr":"rate(http_errors_total[5m]) > 0.05","labels":{"severity":"page","team":"{{ $labels.team | toUpper }}"}}]}]}}`), &pr); err != nil {
		t.Fatal(err)
	}
	pr.Spec.Groups[0].Rules[0].Annotations = map[string]string{
		"summary":     `{{ $value | humanizePercent }} of requests to checkout at Acme fail`,
		"description": "Pod {{ $labels.pod }} of {{ query \"up{job='payments-prod'}\" | first | value }} is down, see {{ printf `https://wiki.acme.example/%s` $labels.alertname }}",
		"runbook":     `https://wiki.acme.example/runbooks/checkout`,
		"broken":      `{{ $value | printf "%.2f at Acme HQ }}`,
		"open":        `errors at Acme: {{ $value`,
	}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, PrometheusRules: []kube.PrometheusRule{pr}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"Acme", "acme", "payments-prod", "wiki", "checkout", "requests to"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%q left in the redacted snapshot: %s", leak, b)
		}
	}
	rule := red.PrometheusRules[0].Spec.Groups[0].Rules[0]
	const w = `text-[0-9a-f]{8}`
	for key, shape := range map[string]string{
		"summary":     `^\{\{ \$value \| humanizePercent \}\} ` + w + `$`,
		"description": `^` + w + ` \{\{ \$labels\.pod \}\} ` + w + ` \{\{ query "` + w + `" \| first \| value \}\} ` + w + " \\{\\{ printf `" + w + "` \\$labels\\.alertname \\}\\}$",
		"runbook":     `^annotation-[0-9a-f]{8}$`,
		// A string that is not closed stays not closed, and an action that is not closed stays open.
		"broken": `^\{\{ \$value \| printf "` + w + `\}\}$`,
		"open":   `^` + w + ` \{\{ \$value$`,
	} {
		if got := rule.Annotations[key]; !regexp.MustCompile(shape).MatchString(got) {
			t.Errorf("%s: %q", key, got)
		}
	}
	if got := rule.Labels["team"]; got != "{{ $labels.team | toUpper }}" {
		t.Errorf("label team: %q", got)
	}
	if rule.Labels["severity"] == "page" {
		t.Error("a label value that is no template is replaced as elsewhere")
	}
	// Only rules are read as templates: braces in another object's annotation are someone's text.
	pod := kube.Pod{Metadata: kube.ObjectMeta{Name: "web-1", Namespace: "shop", Annotations: map[string]string{"notes": `{{ ask "jo@acme.example" }}`}}}
	red, err = redactWithKey(&Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{pod}}, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	if got := red.Pods[0].Metadata.Annotations["notes"]; !regexp.MustCompile(`^annotation-[0-9a-f]{8}$`).MatchString(got) {
		t.Errorf("a pod's annotation: %q", got)
	}
}

// TestRedactDropsTheContextAndTheUserFromWhatCouldNotBeRead: a gap holds kubectl's own words, the command with its
// --context and the API server's refusal, which names the user.
func TestRedactDropsTheContextAndTheUserFromWhatCouldNotBeRead(t *testing.T) {
	const context = "arn:aws:eks:eu-west-1:123456789012:cluster/prod-eu"
	s := &Snapshot{SchemaVersion: SchemaVersion, Context: context, Namespaces: []string{"shop"}, Gaps: []Gap{
		{Resource: "events", Namespace: "shop", Error: "kubectl get events -o json -n shop --context " + context +
			`: Error from server (Forbidden): events is forbidden: User "jane.doe@acme.example" cannot list resource "events" in API group "" in the namespace "shop"`},
		{Resource: "secrets", Namespace: "shop", Error: "kubectl get secrets -n shop --context " + context +
			`: Error from server (Forbidden): secrets is forbidden: User "system:serviceaccount:ci:deploy-bo…`},
	}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"123456789012", "prod-eu", "eu-west-1", "jane", "acme.example", "deploy-bo", `"shop"`} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	// What the gap says is kept: which resource, and that the read was forbidden.
	if g := red.Gaps[0]; g.Resource != "events" || !strings.Contains(g.Error, "Error from server (Forbidden): events is forbidden: User \"user-") ||
		!strings.Contains(g.Error, "cannot list resource \"events\"") || !strings.Contains(g.Error, "--context context-") {
		t.Errorf("gap %+v", g)
	}
}

// TestRedactReplacesCredentialsAScriptAssigns covers a variable named for a credential that is given its value in
// a script (export DB_PASSWORD=..., API_TOKEN=... ./run), as a word of the command (env PGPASSWORD=... psql), or
// inside a connection string held in a variable of another name.
func TestRedactReplacesCredentialsAScriptAssigns(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop"}
	p.Spec.Containers = []kube.Container{{Name: "web", Image: "nginx",
		Command: []string{"sh", "-c", `export DB_PASSWORD=pw-exported-1 PORT=8080; API_TOKEN="tok quoted 2" SIGNING_KEY='key-quoted-3' ./run --level=debug && TOKEN=$(cat /run/token) PASSWORD_FILE=/run/pw LICENSE_KEY=$LICENSE ./next`},
		Args:    []string{"env", "PGPASSWORD=pw-word-4", "LOG_LEVEL=debug", "psql"},
		Env: []kube.EnvVar{
			{Name: "CONNECTION", Value: "Server=db.internal;User Id=app;Password=pw-connstr-5;Encrypt=true"},
			{Name: "BUS", Value: "Endpoint=sb://bus.example.net/;SharedAccessKey=c2FzLWtleS02Cg=="},
			{Name: "JAVA_OPTS", Value: "-Xmx1g -Dfile.encoding=UTF-8"},
		},
		Lifecycle: &kube.Lifecycle{PreStop: &kube.LifecycleHandler{Exec: &kube.ExecAction{Command: []string{"sh", "-c", "ADMIN_SECRET=pw-hook-7 drain"}}}},
	}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"pw-exported-1", "tok quoted 2", "quoted 2", "key-quoted-3", "pw-word-4", "pw-connstr-5", "c2FzLWtleS02Cg", "pw-hook-7"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	c := red.Pods[0].Spec.Containers[0]
	// The script keeps its shape, and what is no credential stays: another variable, a flag, a reference to a
	// variable or a command's output, and the path of a file that holds the credential.
	script := regexp.MustCompile(`credential-[0-9a-f]{8}`).ReplaceAllString(c.Command[2], "X")
	if want := `export DB_PASSWORD=X PORT=8080; API_TOKEN="X" SIGNING_KEY='X' ./run --level=debug && TOKEN=$(cat /run/token) PASSWORD_FILE=/run/pw LICENSE_KEY=$LICENSE ./next`; script != want {
		t.Errorf("script\n got %s\nwant %s", script, want)
	}
	if c.Args[0] != "env" || !strings.HasPrefix(c.Args[1], "PGPASSWORD=credential-") || c.Args[2] != "LOG_LEVEL=debug" || c.Args[3] != "psql" {
		t.Errorf("args %q", c.Args)
	}
	if v := c.Env[0].Value; !strings.Contains(v, ";User Id=app;Password=credential-") || !strings.HasSuffix(v, ";Encrypt=true") {
		t.Errorf("connection string %q", v)
	}
	if c.Env[2].Value != "-Xmx1g -Dfile.encoding=UTF-8" {
		t.Errorf("JAVA_OPTS %q", c.Env[2].Value)
	}
}

// TestRedactReplacesAQuotedFlagValueInAScript: inside a script a flag's value is often quoted, after = or a space.
func TestRedactReplacesAQuotedFlagValueInAScript(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop"}
	p.Spec.Containers = []kube.Container{{Name: "web", Image: "nginx", Command: []string{"sh", "-c",
		`mysql --password="pw-dq-1" --user "app" && sync --token 'tok sq 2' --api-key "$API_KEY" --secret '' --password-file "/run/pw" --port "8080"`}}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	got := regexp.MustCompile(`credential-[0-9a-f]{8}`).ReplaceAllString(red.Pods[0].Spec.Containers[0].Command[2], "X")
	// The quotes stay, and so does what is no credential: a reference to a variable, an empty value, a path.
	if want := `mysql --password="X" --user "app" && sync --token 'X' --api-key "$API_KEY" --secret '' --password-file "/run/pw" --port "8080"`; got != want {
		t.Errorf("script\n got %s\nwant %s", got, want)
	}
}

// TestRedactReplacesCredentialsInAURLsQuery: a token rides in a URL's query in a probe's path, in the kubelet's
// event that quotes the probe's URL, and in the URLs a container is given.
func TestRedactReplacesCredentialsInAURLsQuery(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop"}
	p.Spec.Containers = []kube.Container{{Name: "web", Image: "nginx",
		Args: []string{"--blob=https://acct.blob.example.net/c/f?sv=2024-11-04&sig=c2lnLTM%3D&sp=r", "--jdbc=jdbc:postgresql://db/shop?user=app&password=pw-jdbc-4"},
		Env: []kube.EnvVar{{Name: "WEBHOOK_URL", Value: "https://hooks.example.com/in?channel=ops&access_token=tok-url-2"},
			{Name: "MAPS_URL", Value: "https://maps.example.com/api?key=AIza-key-5&size=$(SIZE)&token=$(MAP_TOKEN)"}},
		ReadinessProbe: &kube.Probe{HTTPGet: &kube.HTTPGetAction{Path: "/healthz?token=tok-probe-1&verbose=1", Port: kube.IntOrString{Int: 8080}}},
	}}
	var e kube.Event
	e.InvolvedObject.Kind, e.InvolvedObject.Namespace, e.InvolvedObject.Name = "Pod", "shop", "web-1"
	e.Reason, e.Message = "Unhealthy", `Readiness probe failed: Get "http://10.244.1.7:8080/healthz?token=tok-probe-1&verbose=1": context deadline exceeded`
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}, Events: []kube.Event{e}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"tok-probe-1", "tok-url-2", "c2lnLTM", "pw-jdbc-4", "AIza-key-5"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	c := red.Pods[0].Spec.Containers[0]
	x := func(s string) string { return regexp.MustCompile(`credential-[0-9a-f]{8}`).ReplaceAllString(s, "X") }
	// The rest of each URL stays, and so does a reference to a variable.
	if got := c.ReadinessProbe.HTTPGet.Path; x(got) != "/healthz?token=X&verbose=1" || !strings.Contains(red.Events[0].Message, got+`": context deadline exceeded`) {
		t.Errorf("probe path %q, event %q", got, red.Events[0].Message)
	}
	if got := x(c.Env[0].Value); got != "https://hooks.example.com/in?channel=ops&access_token=X" {
		t.Errorf("webhook %q", got)
	}
	if got := x(c.Env[1].Value); got != "https://maps.example.com/api?key=X&size=$(SIZE)&token=$(MAP_TOKEN)" {
		t.Errorf("maps %q", got)
	}
	if got := x(c.Args[0]); got != "--blob=https://acct.blob.example.net/c/f?sv=2024-11-04&sig=X&sp=r" {
		t.Errorf("blob %q", got)
	}
}

// TestRedactReplacesBasicAuthInACommand: a probe that signs in with a user and password holds them as curl's -u
// user:password or as the header that says the same in base64.
func TestRedactReplacesBasicAuthInACommand(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "web-1", Namespace: "shop"}
	p.Spec.Containers = []kube.Container{{Name: "web", Image: "nginx",
		// YWRtaW46cHctaGVhZGVyLTE= is admin:pw-header-1
		Command:        []string{"sh", "-c", `curl -fs -u admin:pw-inline-2 http://localhost:9200/_health || curl -H "Authorization: Basic YWRtaW46cHctaGVhZGVyLTE=" http://localhost:9200/ && sort -u names:all`},
		LivenessProbe:  &kube.Probe{Exec: &kube.ExecAction{Command: []string{"curl", "-s", "--user", "probe:pw-word-3", "http://localhost:15672/api/health"}}},
		ReadinessProbe: &kube.Probe{Exec: &kube.ExecAction{Command: []string{"curl", "-u", "elastic:$ELASTIC_PASSWORD", "http://localhost:9200"}}},
	}}
	var e kube.Event
	e.InvolvedObject.Kind, e.InvolvedObject.Namespace, e.InvolvedObject.Name = "Pod", "shop", "web-1"
	e.Message = "Readiness probe failed: HTTP probe failed with statuscode: 401: Basic authentication is required"
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}, Events: []kube.Event{e}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"pw-inline-2", "YWRtaW46cHctaGVhZGVyLTE", "pw-word-3"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	c := red.Pods[0].Spec.Containers[0]
	x := func(s string) string { return regexp.MustCompile(`credential-[0-9a-f]{8}`).ReplaceAllString(s, "X") }
	if got, want := x(c.Command[2]), `curl -fs -u admin:X http://localhost:9200/_health || curl -H "Authorization: Basic X" http://localhost:9200/ && sort -u names:all`; got != want {
		t.Errorf("script\n got %s\nwant %s", got, want)
	}
	if got := x(c.LivenessProbe.Exec.Command[3]); got != "probe:X" {
		t.Errorf("--user word %q", got)
	}
	// A password that is a reference to a variable is none, and "Basic authentication" is no header.
	if got := c.ReadinessProbe.Exec.Command[2]; got != "elastic:$ELASTIC_PASSWORD" {
		t.Errorf("reference %q", got)
	}
	if red.Events[0].Message != e.Message {
		t.Errorf("event %q", red.Events[0].Message)
	}
}

// TestRedactReplacesAVariableNamedPwd: MYSQL_PWD is the variable MySQL's clients read the password from.
func TestRedactReplacesAVariableNamedPwd(t *testing.T) {
	var p kube.Pod
	p.Metadata = kube.ObjectMeta{Name: "db-1", Namespace: "shop"}
	p.Spec.Containers = []kube.Container{{Name: "dump", Image: "mysql",
		Command: []string{"sh", "-c", "DB_PWD=pw-script-2 mysqldump shop"},
		Env: []kube.EnvVar{{Name: "MYSQL_PWD", Value: "pw-env-1"}, {Name: "PWD", Value: "/srv/app"}, {Name: "OLDPWD", Value: "/srv"},
			{Name: "REDIS_PWD", Value: "$(REDIS_PASSWORD)"}}}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Pods: []kube.Pod{p}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	c := red.Pods[0].Spec.Containers[0]
	if !strings.HasPrefix(c.Env[0].Value, "credential-") || !strings.HasPrefix(c.Command[2], "DB_PWD=credential-") {
		t.Errorf("a password kept: env %q, script %q", c.Env[0].Value, c.Command[2])
	}
	// PWD is the working directory, and a reference to another variable is no password.
	if c.Env[1].Value != "/srv/app" || c.Env[2].Value != "/srv" || c.Env[3].Value != "$(REDIS_PASSWORD)" {
		t.Errorf("env %+v", c.Env)
	}
}

// TestRedactReplacesWhatPeopleWriteUnderKubernetesDomains: the load balancer, ingress and DNS controllers read their
// settings from annotations under kubernetes.io, and those are written by people: a certificate's ARN with the
// account number, the host name to publish, the address of a sign-in service.
func TestRedactReplacesWhatPeopleWriteUnderKubernetesDomains(t *testing.T) {
	var svc kube.Service
	svc.Metadata = kube.ObjectMeta{Name: "web", Namespace: "shop", Annotations: map[string]string{
		"external-dns.alpha.kubernetes.io/hostname":               "shop.acme.example",
		"service.beta.kubernetes.io/aws-load-balancer-ssl-cert":   "arn:aws:acm:eu-west-1:123456789012:certificate/0f3b",
		"service.beta.kubernetes.io/aws-load-balancer-internal":   "true",
		"service.beta.kubernetes.io/azure-load-balancer-internal": "true",
	}}
	var ing kube.Ingress
	ing.Metadata = kube.ObjectMeta{Name: "web", Namespace: "shop", Annotations: map[string]string{
		"alb.ingress.kubernetes.io/certificate-arn": "arn:aws:acm:eu-west-1:123456789012:certificate/77aa",
		"nginx.ingress.kubernetes.io/auth-url":      "https://sso.corp.example/oauth2/auth",
		"kubernetes.io/description":                 "Shop front end, owned by jane.doe@acme.example",
		"kubernetes.io/ingress.class":               "edge",
	}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Services: []kube.Service{svc}, Ingresses: []kube.Ingress{ing},
		IngressClasses: []kube.IngressClass{{Metadata: kube.ObjectMeta{Name: "edge"}}}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, leak := range []string{"acme.example", "123456789012", "0f3b", "77aa", "corp.example", "jane.doe", "Shop front end"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("redacted snapshot still contains %q: %s", leak, b)
		}
	}
	sa, ia := red.Services[0].Metadata.Annotations, red.Ingresses[0].Metadata.Annotations
	// The keys stay, and so do a plain value and what the rules read: the class an Ingress asks for by annotation
	// is still the IngressClass's name.
	if len(sa) != 4 || len(ia) != 4 || sa["service.beta.kubernetes.io/aws-load-balancer-internal"] != "true" ||
		ia["kubernetes.io/ingress.class"] != red.IngressClasses[0].Metadata.Name {
		t.Errorf("annotations %v %v in %s", sa, ia, b)
	}
}

// TestRedactReplacesWhatOnlyATemplateNames: a Deployment whose ServiceAccount does not exist has no pod, so what its
// pods would name is in the template and in the event, and was left as it was.
func TestRedactReplacesWhatOnlyATemplateNames(t *testing.T) {
	spec := kube.PodSpec{ServiceAccountName: "acme-billing", PriorityClassName: "acme-gold",
		Containers: []kube.Container{{Name: "ledger", Image: "registry.acme.example/ledger:1", EnvFrom: []kube.EnvFromSource{{SecretRef: &kube.NameRef{Name: "acme-keys"}}}}}}
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"},
		Workloads: make([]kube.Workload, 1), Jobs: make([]kube.Job, 1), CronJobs: make([]kube.CronJob, 1),
		Events: []kube.Event{{Message: `pods "x" is forbidden: error looking up service account shop/acme-billing: serviceaccount "acme-billing" not found`}}}
	s.Workloads[0].Kind, s.Workloads[0].Spec.Template.Spec = "Deployment", spec
	s.Jobs[0].Spec.Template.Spec.ServiceAccountName = "acme-import"
	s.CronJobs[0].Spec.JobTemplate.Spec.Template.Spec.ServiceAccountName = "acme-nightly"
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(red)
	for _, own := range []string{"acme", "ledger"} {
		if strings.Contains(string(b), own) {
			t.Errorf("%s is left: %s", own, b)
		}
	}
	if sa := red.Workloads[0].Spec.Template.Spec.ServiceAccountName; !strings.Contains(red.Events[0].Message, `serviceaccount "`+sa+`"`) {
		t.Errorf("template says %s, event %q", sa, red.Events[0].Message)
	}
}

// TestRedactLeavesTimesAlone: Kueue's max-exec-time-seconds label was 30 in the fault suite, 30 became a name to
// replace, and a time of 07:09:30.02 became one that could not be read: --redact failed.
func TestRedactLeavesTimesAlone(t *testing.T) {
	at := time.Date(2027, 1, 1, 7, 9, 30, 23202000, time.UTC)
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, CollectedAt: at,
		Jobs:   []kube.Job{{Metadata: kube.ObjectMeta{Name: "import", Labels: map[string]string{"kueue.x-k8s.io/max-exec-time-seconds": "30"}}}},
		Events: []kube.Event{{Message: "exceeded at 2027-01-01T07:09:30.5+05:30 after 30 seconds"}}}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	if !red.CollectedAt.Equal(at) {
		t.Errorf("taken at %s", red.CollectedAt)
	}
	if m := red.Events[0].Message; !strings.Contains(m, "2027-01-01T07:09:30.5+05:30") || strings.Contains(m, "after 30 ") {
		t.Errorf("message %q", m)
	}
}

// TestRedactReplacesNamesMadeFromAnothersName: a pod a quota refuses is never made, and a StatefulSet's revision is no
// object in the snapshot, so their names were in no list and stayed, with the workload's name in them.
func TestRedactReplacesNamesMadeFromAnothersName(t *testing.T) {
	s := &Snapshot{SchemaVersion: SchemaVersion, Namespaces: []string{"shop"}, Workloads: make([]kube.Workload, 3),
		Pods: []kube.Pod{{Metadata: kube.ObjectMeta{Name: "ledger-1"}}}}
	for i, n := range []string{"ledger", "billing", "billing-5478fd465b"} {
		s.Workloads[i].Kind, s.Workloads[i].Metadata.Name = []string{"StatefulSet", "Deployment", "ReplicaSet"}[i], n
	}
	msgs := []string{
		`pods "billing-5478fd465b-2mmbf" is forbidden: exceeded quota`,
		`pods "billing-5478fd465b-" is forbidden`,
		`Create Pod ledger-0 in StatefulSet ledger failed`,
		`Invalid value: "ledger-86c879d756": must be no more than 63 bytes`,
		`ledger-1 is ready`,
		`billing-export and billing-2mmbf-old are someone's`,
	}
	for _, m := range msgs {
		s.Events = append(s.Events, kube.Event{Message: m})
	}
	red, err := redactWithKey(s, []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	sts, rs, pod := red.Workloads[0].Metadata.Name, red.Workloads[2].Metadata.Name, red.Pods[0].Metadata.Name
	for i, want := range []string{
		`pods "` + rs + `-2mmbf" is forbidden: exceeded quota`,
		`pods "` + rs + `-" is forbidden`,
		`Create Pod ` + sts + `-0 in StatefulSet ` + sts + ` failed`,
		`Invalid value: "` + sts + `-86c879d756": must be no more than 63 bytes`,
		pod + ` is ready`, // in the list: its own pseudonym, as before
		msgs[5],           // not names a controller makes, and "billing" in them is not the whole name
	} {
		if got := red.Events[i].Message; got != want {
			t.Errorf("%q became %q, want %q", msgs[i], got, want)
		}
	}
}
