package snapshot

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// reNodePool finds a NodePool's name in Karpenter's messages: nodepool "gpu", or nodepool: "gpu".
var reNodePool = regexp.MustCompile(`(?i)nodepool:? "([a-z0-9.-]+)"`)

// Redact returns a copy of the snapshot that can be shared: every namespace, object, node and container name is
// replaced by a pseudonym wherever it appears (fields, event messages, conditions), image repositories are
// replaced (tags are kept; Docker Hub's official base images, busybox or ubuntu, are kept whole), IP addresses are replaced, the context name is dropped, and container logs are removed.
// Pseudonyms are keyed by a random secret that is not kept, so they cannot be reversed, and a name maps to the same
// pseudonym throughout one snapshot, so the diagnosis of the redacted snapshot is the diagnosis of the original.
func Redact(s *Snapshot) (*Snapshot, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return redactWithKey(s, key)
}

func redactWithKey(s *Snapshot, key []byte) (*Snapshot, error) {
	r := &redactor{key: key, names: map[string]string{}, images: map[string]string{}, ips: map[string]string{}}
	r.collect(s)
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var tree any
	if err := json.Unmarshal(b, &tree); err != nil {
		return nil, err
	}
	r.gatherLabels(tree, false)
	r.gatherFinalizers(tree)
	seen := map[string]bool{}
	r.gatherResources(tree, false, seen)
	for name := range seen {
		r.resources = append(r.resources, name)
	}
	sort.Slice(r.resources, func(i, j int) bool {
		return len(r.resources[i]) > len(r.resources[j]) || len(r.resources[i]) == len(r.resources[j]) && r.resources[i] < r.resources[j]
	})
	r.build()
	tree = r.walk(tree)
	b, err = json.Marshal(tree)
	if err != nil {
		return nil, err
	}
	out := &Snapshot{}
	if err := json.Unmarshal(b, out); err != nil {
		return nil, err
	}
	out.Context, out.Redacted = "", true
	if len(s.Logs) > 0 {
		out.Gaps = append(out.Gaps, Gap{Resource: "logs", Error: fmt.Sprintf("%d container logs removed by redaction", len(s.Logs))})
	}
	out.Logs = []Log{}
	return out, nil
}

type redactor struct {
	key    []byte
	names  map[string]string // name -> pseudonym
	images map[string]string // image repository -> pseudonym
	// kept are the official base images, left as they are, tag and digest too: a name inside one (a volume called
	// docker, in docker.io/library/busybox; a pod index label 1, in tag 1.37.0) must not be replaced there.
	kept   []string
	ips    map[string]string
	nameRe *regexp.Regexp
	// claimPrefixes maps POD-ENTRY, the start of a claim made from a template for a pod (POD-ENTRY-xxxxx), to the
	// pod's pseudonym and the entry: such a claim may be named in a message before it exists, or after it is gone.
	claimPrefixes map[string]string
	claimRe       *regexp.Regexp
	// makers are the objects whose controllers name other objects after them: NAME-xxxxx, a pod; NAME-0, a
	// StatefulSet's; NAME-5478fd465b, its revision. childRe finds such a name, which may be of an object that was
	// never made (the pod a quota refuses) and so is in no list, only in a message or a status.
	makers  []string
	childRe *regexp.Regexp
	// svcRe finds a name in a cluster DNS name, service.namespace.svc, where a dot comes before it.
	svcRe *regexp.Regexp
	// resources are the extended resources that pods ask for and nodes offer (nvidia.com/gpu), longest first.
	// They are the keys of requests, limits and a node's allocatable, and keys are kept; a name inside one (a pod
	// labelled vendor: nvidia) must not be replaced where a message names the resource, or the pod's request and
	// the node's offer are no longer of one thing.
	resources []string
	// inRules is set while the PrometheusRules are rewritten: their annotations and labels are templates.
	inRules bool
}

// reRuleFile is the key the Prometheus Operator gives a PrometheusRule in a Prometheus's rule-file ConfigMap:
// <namespace>-<name>-<uid>.yaml.
var reRuleFile = regexp.MustCompile(`^.+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.yaml$`)

func (r *redactor) pseudonym(prefix, value string) string {
	m := hmac.New(sha256.New, r.key)
	m.Write([]byte(prefix + "\x00" + value))
	return prefix + "-" + hex.EncodeToString(m.Sum(nil))[:8]
}

// everyClusters reports whether a name is one every cluster has, which says nothing about this one and which the
// rules read: the default namespace and its default ServiceAccount, kube-system, and the wildcard.
func everyClusters(name string) bool {
	return name == "" || name == "*" || name == "default" || name == "kube-system"
}

func (r *redactor) addName(prefix, name string) {
	if everyClusters(name) {
		return
	}
	if _, ok := r.names[name]; !ok {
		r.names[name] = r.pseudonym(prefix, name)
	}
}

// addHost names a Gateway API hostname label by label, so that a wildcard listener (*.shop.example.com) still covers
// the route hostnames under it (pay.shop.example.com) after redaction, and KD367 judges them alike.
func (r *redactor) addHost(h string) {
	if _, ok := r.names[h]; ok || h == "" || h == "*" {
		return
	}
	labels := strings.Split(h, ".")
	for i, l := range labels {
		if l != "*" {
			labels[i] = r.pseudonym("h", l)
		}
	}
	r.names[h] = strings.Join(labels, ".")
}

// addSliceName gives an EndpointSlice named for a Service (the Service's name and a suffix, as slices are named) the
// Service's pseudonym and the same suffix, so the slice still reads as the Service's after redaction; KD264 links a
// slice that lacks its label by that name. Services must be added first.
func (r *redactor) addSliceName(name string) {
	if _, ok := r.names[name]; ok || name == "" {
		return
	}
	best := ""
	for svc, pseudo := range r.names {
		if strings.HasPrefix(pseudo, "svc-") && len(svc) > len(best) && len(name) > len(svc)+1 && strings.HasPrefix(name, svc) && name[len(svc)] == '-' {
			best = svc
		}
	}
	if best == "" {
		r.addName("eps", name)
		return
	}
	suffix := name[len(best)+1:]
	if !reGeneratedSuffix.MatchString(suffix) {
		suffix = r.pseudonym("eps", name)[len("eps-"):] // a suffix someone wrote may say something: replaced too
	}
	r.names[name] = r.names[best] + "-" + suffix
}

// reGeneratedSuffix is a suffix a controller or a person adds to tell slices apart: a number or a few random characters.
var reGeneratedSuffix = regexp.MustCompile(`^[a-z0-9]{1,5}$`)

func (r *redactor) addImage(image string) {
	repo := imageRepository(image)
	// An official base image names nothing of the cluster's, and a diagnosis reads it (KD315).
	if repo != "" && kube.OfficialBaseImage(repo) != "" && !slices.Contains(r.kept, image) {
		r.kept = append(r.kept, image)
		sort.Slice(r.kept, func(i, j int) bool { return len(r.kept[i]) > len(r.kept[j]) })
	}
	if repo != "" && kube.OfficialBaseImage(repo) == "" {
		if _, ok := r.images[repo]; !ok {
			r.images[repo] = "registry.invalid/" + r.pseudonym("image", repo)
		}
	}
}

// imageRepository is the image reference without its tag or digest.
func imageRepository(image string) string {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return image
}

// What a gap's error names beside the objects: kubectl's command line with the --context it was given, and the user
// the API server refused (an e-mail address, a cloud role, a ServiceAccount). Either may be cut short at the end.
var (
	reGapContext = regexp.MustCompile(`--context (\S+)`)
	reGapUser    = regexp.MustCompile(`User "([^"]+)`)
)

// addPodSpec names what a pod's spec, or a template's, refers to.
func (r *redactor) addPodSpec(spec kube.PodSpec) {
	r.addName("node", spec.NodeName)
	r.addName("sa", spec.ServiceAccountName)
	for _, c := range append(append([]kubeContainer{}, toContainers(spec.InitContainers)...), toContainers(spec.Containers)...) {
		r.addName("ctr", c.name)
		r.addImage(c.image)
	}
	// Objects the pod refers to are named even when they do not exist, which is when a diagnosis names them.
	for _, c := range append(append([]kube.Container{}, spec.InitContainers...), spec.Containers...) {
		for _, e := range c.EnvFrom {
			if e.ConfigMapRef != nil {
				r.addName("cm", e.ConfigMapRef.Name)
			}
			if e.SecretRef != nil {
				r.addName("secret", e.SecretRef.Name)
			}
		}
		// A probe's host may name a machine; an IP address is replaced with the other addresses.
		for _, pr := range []*kube.Probe{c.LivenessProbe, c.ReadinessProbe, c.StartupProbe} {
			if pr != nil && pr.HTTPGet != nil && !reIPv4.MatchString(pr.HTTPGet.Host) && pr.HTTPGet.Host != "localhost" {
				r.addName("host", pr.HTTPGet.Host)
			}
			if pr != nil && pr.TCPSocket != nil && !reIPv4.MatchString(pr.TCPSocket.Host) && pr.TCPSocket.Host != "localhost" {
				r.addName("host", pr.TCPSocket.Host)
			}
		}
		for _, e := range c.Env {
			if e.ValueFrom != nil && e.ValueFrom.ConfigMapKeyRef != nil {
				r.addName("cm", e.ValueFrom.ConfigMapKeyRef.Name)
			}
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
				r.addName("secret", e.ValueFrom.SecretKeyRef.Name)
			}
		}
	}
	for _, ref := range spec.ImagePullSecrets {
		r.addName("secret", ref.Name)
	}
	r.addName("pc", spec.PriorityClassName)
	for _, v := range spec.Volumes {
		r.addName("vol", v.Name)
		if v.ConfigMap != nil {
			r.addName("cm", v.ConfigMap.Name)
		}
		if v.Secret != nil {
			r.addName("secret", v.Secret.SecretName)
		}
		if v.PersistentVolumeClaim != nil {
			r.addName("pvc", v.PersistentVolumeClaim.ClaimName)
		}
		if v.Projected != nil {
			for _, src := range v.Projected.Sources {
				if src.ConfigMap != nil {
					r.addName("cm", src.ConfigMap.Name)
				}
				if src.Secret != nil {
					r.addName("secret", src.Secret.Name)
				}
			}
		}
	}
}

// collect gathers every identifier the snapshot holds, longest pseudonymised first later.
func (r *redactor) collect(s *Snapshot) {
	// The context is dropped from its own field, and is named again in the command of every read that failed.
	r.addName("context", s.Context)
	for _, g := range s.Gaps {
		for _, m := range reGapContext.FindAllStringSubmatch(g.Error, -1) {
			r.addName("context", strings.TrimRight(m[1], ":…"))
		}
		for _, m := range reGapUser.FindAllStringSubmatch(g.Error, -1) {
			if u := strings.TrimSuffix(m[1], "…"); u != "system:anonymous" {
				r.addName("user", u)
			}
		}
	}
	for _, ns := range s.Namespaces {
		r.addName("ns", ns)
	}
	for _, ns := range s.NamespaceObjects {
		r.addName("ns", ns.Metadata.Name)
		if ns.Status == nil {
			continue
		}
		for _, c := range ns.Status.Conditions {
			for _, m := range reLeftFinalizer.FindAllStringSubmatch(c.Message, -1) {
				if !ownFinalizer(m[1]) {
					r.addName("finalizer", m[1])
				}
			}
			for _, m := range reLeftKind.FindAllStringSubmatch(c.Message, -1) {
				if !strings.HasSuffix(m[1], "k8s.io") {
					r.addName("resource", m[1])
				}
			}
		}
	}
	for _, p := range s.Pods {
		r.addName("ns", p.Metadata.Namespace)
		r.addName("pod", p.Metadata.Name)
		for _, o := range p.Metadata.OwnerReferences {
			r.addName("owner", o.Name)
		}
		r.addPodSpec(p.Spec)
	}
	// And what a template names, which is in no pod when the pods are refused.
	for _, w := range s.Workloads {
		r.addPodSpec(w.Spec.Template.Spec)
	}
	for _, j := range s.Jobs {
		r.addPodSpec(j.Spec.Template.Spec)
	}
	for _, c := range s.CronJobs {
		r.addPodSpec(c.Spec.JobTemplate.Spec.Template.Spec)
	}
	for _, n := range s.Nodes {
		r.addName("node", n.Metadata.Name)
	}
	for _, w := range s.Workloads {
		r.addName("ns", w.Metadata.Namespace)
		r.addName(strings.ToLower(w.Kind), w.Metadata.Name)
		r.makers = append(r.makers, w.Metadata.Name)
		r.addName("svc", w.Spec.ServiceName)
	}
	for _, c := range s.CronJobs {
		r.addName("cronjob", c.Metadata.Name)
		r.makers = append(r.makers, c.Metadata.Name)
		for _, a := range c.Status.Active {
			r.addName("job", a.Name)
		}
	}
	for _, j := range s.Jobs {
		r.addName("job", j.Metadata.Name)
		r.makers = append(r.makers, j.Metadata.Name)
		for _, o := range j.Metadata.OwnerReferences {
			r.addName("owner", o.Name)
		}
	}
	for _, w := range s.Workloads {
		for _, o := range w.Metadata.OwnerReferences {
			r.addName("owner", o.Name)
		}
	}
	for _, x := range s.Services {
		r.addName("svc", x.Metadata.Name)
		if c := x.Spec.LoadBalancerClass; c != nil {
			r.addName("lbclass", *c) // a class is named for whoever implements it: example.com/internal-lb
		}
		for _, lb := range x.Status.LoadBalancer.Ingress {
			r.addName("host", lb.Hostname)
		}
	}
	for _, x := range s.EndpointSlices {
		r.addSliceName(x.Metadata.Name)
	}
	for _, x := range s.Ingresses {
		r.addName("ing", x.Metadata.Name)
		for _, rule := range x.Spec.Rules {
			r.addName("host", rule.Host)
			if rule.HTTP != nil {
				for _, p := range rule.HTTP.Paths {
					if p.Backend.Service != nil {
						r.addName("svc", p.Backend.Service.Name)
					}
				}
			}
		}
		if b := x.Spec.DefaultBackend; b != nil && b.Service != nil {
			r.addName("svc", b.Service.Name)
		}
		for _, t := range x.Spec.TLS {
			r.addName("secret", t.SecretName)
			for _, h := range t.Hosts {
				r.addName("host", h)
			}
		}
		if x.Spec.IngressClassName != nil {
			r.addName("ingclass", *x.Spec.IngressClassName)
		}
	}
	// The Gateway API's objects and what they name. Listener names (http, https) are left: they are a Gateway's
	// section names, chosen from a few words, and replacing them would replace those words everywhere.
	for _, x := range s.GatewayClasses {
		r.addName("gwclass", x.Metadata.Name)
	}
	for _, x := range s.Gateways {
		r.addName("gw", x.Metadata.Name)
		r.addName("gwclass", x.Spec.GatewayClassName) // the class it names may not exist, and is then named
		for _, l := range x.Spec.Listeners {
			r.addHost(l.Hostname)
			if l.TLS != nil {
				for _, c := range l.TLS.CertificateRefs {
					r.addName("ns", c.Namespace)
					r.addName("secret", c.Name)
				}
			}
		}
	}
	// cert-manager's and External Secrets Operator's objects, the Secrets they write, and the issuers and stores
	// they name, which may not exist.
	for _, x := range s.Certificates {
		r.addName("cert", x.Metadata.Name)
		r.makers = append(r.makers, x.Metadata.Name) // its CertificateRequest, NAME-1, and its next key's Secret
		r.addName("secret", x.Spec.SecretName)
		r.addName("issuer", x.Spec.IssuerRef.Name)
		for _, h := range x.Spec.DNSNames {
			r.addHost(h)
		}
	}
	for _, xs := range [][]kube.Provider{s.Issuers, s.ClusterIssuers} {
		for _, x := range xs {
			r.addName("issuer", x.Metadata.Name)
		}
	}
	for _, x := range s.ExternalSecrets {
		r.addName("es", x.Metadata.Name)
		r.addName("secret", x.TargetName())
		r.addName("store", x.Spec.SecretStoreRef.Name)
		for _, k := range x.RemoteKeys() {
			r.addName("key", k)
		}
	}
	for _, xs := range [][]kube.Provider{s.SecretStores, s.ClusterSecretStores} {
		for _, x := range xs {
			r.addName("store", x.Metadata.Name)
		}
	}
	for _, x := range s.LocalQueues {
		r.addName("lq", x.Metadata.Name)
		r.addName("cq", x.Spec.ClusterQueue)
	}
	// Kueue's other objects: a Workload's name carries its Job's, and Kueue's messages on it name queues and flavors.
	for _, x := range s.QueuedWorkloads {
		r.addName("wl", x.Metadata.Name)
		r.addName("lq", x.Spec.QueueName)
		if x.Status.Admission != nil {
			r.addName("cq", x.Status.Admission.ClusterQueue)
		}
		for _, c := range x.Status.AdmissionChecks {
			r.addName("check", c.Name)
		}
	}
	for _, x := range s.ClusterQueues {
		r.addName("cq", x.Metadata.Name)
		r.addName("cohort", x.Spec.CohortName)
		r.addName("cohort", x.Spec.Cohort)
		for _, g := range x.Spec.ResourceGroups {
			for _, f := range g.Flavors {
				r.addName("flavor", f.Name)
			}
		}
		for _, c := range x.CheckNames() {
			r.addName("check", c)
		}
	}
	for _, x := range s.ResourceFlavors {
		r.addName("flavor", x.Metadata.Name)
	}
	for _, x := range s.AdmissionChecks {
		r.addName("check", x.Metadata.Name)
		if x.Spec.Parameters != nil {
			r.addName("params", x.Spec.Parameters.Name)
		}
	}
	// KEDA's objects: a ScaledObject names the workload it scales and, through its triggers, its authentication;
	// a TriggerAuthentication names the Secrets and ConfigMaps it reads.
	for _, x := range s.ScaledObjects {
		r.addName("so", x.Metadata.Name)
		r.addName("workload", x.Spec.ScaleTargetRef.Name)
		r.addName("c", x.Spec.ScaleTargetRef.EnvSourceContainerName)
		r.addName("hpa", x.Status.HPAName)
		for _, t := range x.Spec.Triggers {
			r.addName("trigger", t.Name)
			r.addName("ta", t.AuthName())
		}
	}
	for _, x := range s.ScaledJobs {
		r.addName("sj", x.Metadata.Name)
		r.addName("c", x.Spec.EnvSourceContainerName)
		for _, t := range x.Spec.Triggers {
			r.addName("trigger", t.Name)
			r.addName("ta", t.AuthName())
		}
	}
	for _, xs := range [][]kube.TriggerAuthentication{s.TriggerAuthentications, s.ClusterTriggerAuthentications} {
		for _, x := range xs {
			r.addName("ta", x.Metadata.Name)
			for _, ref := range x.Spec.SecretTargetRef {
				r.addName("secret", ref.Name)
			}
			for _, ref := range x.Spec.ConfigMapTargetRef {
				r.addName("cm", ref.Name)
			}
			for _, e := range x.Spec.Env {
				r.addName("c", e.ContainerName)
			}
		}
	}
	// The Prometheus Operator's objects: a Prometheus names its ServiceAccount and the Alertmanagers it sends to; a
	// monitor names the namespaces it looks in and the Secrets and ConfigMaps it signs in with; a rule's groups,
	// alerts and recorded series are named by people, and its expressions quote the names above.
	for _, x := range s.Prometheuses {
		r.addName("ns", x.Metadata.Namespace)
		r.addName("prom", x.Metadata.Name)
		r.addName("sa", x.Spec.ServiceAccountName)
		for _, c := range x.Spec.ScrapeClasses {
			r.addName("scrapeclass", c.Name)
		}
		if ref := x.Spec.AdditionalScrapeConfigs; ref != nil {
			r.addName("secret", ref.Name)
		}
		if a := x.Spec.Alerting; a != nil {
			for _, am := range a.Alertmanagers {
				r.addName("ns", am.Namespace)
				r.addName("svc", am.Name)
			}
		}
	}
	monitor := func(prefix, name, class string, in kube.MonitorNamespaces, eps []kube.ScrapeEndpoint) {
		r.addName(prefix, name)
		r.addName("scrapeclass", class)
		for _, n := range in.MatchNames {
			r.addName("ns", n)
		}
		for _, e := range eps {
			var secrets []*kube.KeyRef
			var either []kube.SecretOrConfigMap
			secrets = append(secrets, e.BearerTokenSecret)
			if e.BasicAuth != nil {
				secrets = append(secrets, e.BasicAuth.Username, e.BasicAuth.Password)
			}
			if e.Authorization != nil {
				secrets = append(secrets, e.Authorization.Credentials)
			}
			if e.OAuth2 != nil {
				secrets, either = append(secrets, e.OAuth2.ClientSecret), append(either, e.OAuth2.ClientID)
			}
			if e.TLSConfig != nil {
				secrets, either = append(secrets, e.TLSConfig.KeySecret), append(either, e.TLSConfig.CA, e.TLSConfig.Cert)
			}
			for _, x := range either {
				secrets = append(secrets, x.Secret)
				if x.ConfigMap != nil {
					r.addName("cm", x.ConfigMap.Name)
				}
			}
			for _, ref := range secrets {
				if ref != nil {
					r.addName("secret", ref.Name)
				}
			}
		}
	}
	for _, x := range s.ServiceMonitors {
		monitor("sm", x.Metadata.Name, x.Spec.ScrapeClass, x.Spec.NamespaceSelector, x.Spec.Endpoints)
	}
	for _, x := range s.PodMonitors {
		monitor("pm", x.Metadata.Name, x.Spec.ScrapeClass, x.Spec.NamespaceSelector, x.Spec.PodMetricsEndpoints)
	}
	for _, x := range s.OutsideServiceMonitors {
		r.addName("ns", x.Metadata.Namespace)
		monitor("sm", x.Metadata.Name, "", x.Spec.NamespaceSelector, nil)
	}
	for _, x := range s.OutsidePodMonitors {
		r.addName("ns", x.Metadata.Namespace)
		monitor("pm", x.Metadata.Name, "", x.Spec.NamespaceSelector, nil)
	}
	for _, x := range s.PrometheusRules {
		r.addName("promrule", x.Metadata.Name)
		for _, g := range x.Spec.Groups {
			r.addName("group", g.Name)
			for _, rule := range g.Rules {
				r.addName("alert", rule.Alert)
				r.addName("series", rule.Record)
			}
		}
	}
	for _, x := range s.BackendTLSPolicies {
		r.addName("btls", x.Metadata.Name)
		for _, t := range x.Spec.TargetRefs {
			r.addName("svc", t.Name)
		}
		for _, c := range x.Spec.Validation.CACertificateRefs {
			r.addName("cm", c.Name)
		}
		r.addHost(x.Spec.Validation.Hostname)
	}
	for _, x := range s.ReferenceGrants {
		r.addName("refgrant", x.Metadata.Name)
		for _, f := range x.Spec.From {
			r.addName("ns", f.Namespace)
		}
		for _, t := range x.Spec.To {
			r.addName("svc", t.Name)
		}
	}
	for _, x := range s.Routes {
		r.addName("route", x.Metadata.Name)
		for _, h := range x.Spec.Hostnames {
			r.addHost(h)
		}
		for _, p := range x.Spec.ParentRefs {
			r.addName("ns", p.Namespace)
			r.addName("gw", p.Name)
		}
		for _, rule := range x.Spec.Rules {
			for _, b := range rule.BackendRefs {
				r.addName("ns", b.Namespace)
				r.addName("svc", b.Name)
			}
		}
	}
	// Dynamic resource allocation: claims and templates are named, as is a pod's reference to one that may not
	// exist. The name a pod gives a claim in its own spec (gpu) is left, as are DeviceClass and driver names: like a
	// StorageClass's, they name a kind of device, not something of the cluster's.
	for _, p := range s.Pods {
		for _, c := range p.Spec.ResourceClaims {
			r.addName("claim", c.ResourceClaimName)
			r.addName("claimtpl", c.ResourceClaimTemplateName)
			if c.ResourceClaimTemplateName != "" && p.Metadata.Name != "" {
				if r.claimPrefixes == nil {
					r.claimPrefixes = map[string]string{}
				}
				r.claimPrefixes[p.Metadata.Name+"-"+c.Name] = r.names[p.Metadata.Name] + "-" + c.Name
			}
		}
		for _, c := range p.Status.ResourceClaimStatuses {
			r.addName("claim", c.ResourceClaimName)
		}
	}
	for _, x := range s.ResourceClaims {
		r.addName("claim", x.Metadata.Name)
		for _, o := range x.Metadata.OwnerReferences {
			r.addName("owner", o.Name)
		}
	}
	for _, x := range s.ResourceClaimTemplates {
		r.addName("claimtpl", x.Metadata.Name)
	}
	for _, x := range s.ResourceSlices {
		r.addName("rslice", x.Metadata.Name)
		r.addName("node", x.Spec.NodeName)
		r.addName("pool", x.Spec.Pool.Name)
	}
	for _, x := range s.HPAs {
		r.addName("hpa", x.Metadata.Name)
		r.addName("target", x.Spec.ScaleTargetRef.Name)
		for _, m := range x.Spec.Metrics {
			if m.ContainerResource != nil {
				r.addName("ctr", m.ContainerResource.Container) // one the pods do not have is still a name (KD299)
			}
		}
	}
	for _, x := range s.PDBs {
		r.addName("pdb", x.Metadata.Name)
	}
	for _, x := range s.PVCs {
		r.addName("pvc", x.Metadata.Name)
		r.addName("pv", x.Spec.VolumeName)
		// The claim or snapshot a claim is to be filled from is a name too, and may be one that does not exist (KD255).
		for _, src := range []*kube.DataSource{x.Spec.DataSource, x.Spec.DataSourceRef} {
			if src != nil {
				r.addName("source", src.Name)
			}
		}
	}
	for _, x := range s.PVs {
		r.addName("pv", x.Metadata.Name)
		if x.Spec.ClaimRef != nil {
			r.addName("pvc", x.Spec.ClaimRef.Name) // the claim it is reserved for may be gone, and is then named
		}
	}
	for _, x := range s.NetworkPolicies {
		r.addName("netpol", x.Metadata.Name)
	}
	for _, x := range s.ResourceQuotas {
		r.addName("quota", x.Metadata.Name)
	}
	for _, x := range s.PriorityClasses {
		r.addName("pc", x.Metadata.Name)
	}
	for _, x := range s.ServiceAccounts {
		r.addName("sa", x.Metadata.Name)
		for _, ref := range x.ImagePullSecrets {
			r.addName("secret", ref.Name)
		}
	}
	for _, x := range s.Roles {
		r.addName("role", x.Metadata.Name)
	}
	for _, x := range s.RoleBindings {
		r.addName("ns", x.Metadata.Namespace)
		r.addName("rolebinding", x.Metadata.Name)
		if !builtinClusterRole(x.RoleRef.Name) {
			r.addName("role", x.RoleRef.Name) // the role it grants may not exist, and is then named
		}
		for _, sub := range x.Subjects {
			r.addName("ns", sub.Namespace)
			r.addName("subject", sub.Name)
		}
	}
	for _, x := range s.ClusterRoles {
		if !builtinClusterRole(x) {
			r.addName("role", x)
		}
	}
	// What RBAC grants the Prometheus objects' ServiceAccounts: bindings and roles are named by people, and so are
	// the accounts; the groups every ServiceAccount is in are Kubernetes' own and stay.
	if a := s.PrometheusAccess; a != nil {
		for _, g := range a.Grants {
			if !builtinClusterRole(g.Binding) {
				r.addName("rolebinding", g.Binding)
			}
			if !builtinClusterRole(g.ClusterRole) {
				r.addName("role", g.ClusterRole)
			}
			r.addName("ns", g.Subject.Namespace)
			if !strings.HasPrefix(g.Subject.Name, "system:") {
				r.addName("subject", g.Subject.Name)
			}
		}
		for _, role := range a.Roles {
			if !builtinClusterRole(role.Metadata.Name) {
				r.addName("role", role.Metadata.Name)
			}
			for _, rule := range role.Rules {
				for _, n := range rule.ResourceNames {
					r.addName("name", n)
				}
			}
		}
	}
	for _, x := range s.ConfigMaps {
		r.addName("cm", x.Name)
		// The Prometheus Operator writes each PrometheusRule a Prometheus loads into a ConfigMap of the Prometheus's
		// namespace, under a key made of the rule's namespace, its name and its UID. The rule may be of a namespace
		// that was not read, so the key is the only place its name is, and it is renamed whole.
		for _, k := range x.Keys {
			if reRuleFile.MatchString(k) {
				r.addName("rulefile", strings.TrimSuffix(k, ".yaml"))
			}
		}
	}
	for _, x := range s.Secrets {
		r.addName("secret", x.Name)
	}
	for _, e := range s.Events {
		r.addName("ns", e.InvolvedObject.Namespace)
		r.addName("obj", e.InvolvedObject.Name)
		r.addName("event", e.Metadata.Name)
		// Karpenter names its NodePools in the events it posts on pods (KD390); the snapshot holds them nowhere else.
		for _, m := range reNodePool.FindAllStringSubmatch(e.Message, -1) {
			r.addName("nodepool", m[1])
		}
	}
	// A CronJob's runs are named for it, NAME-<the minute it was scheduled for>, and a diagnosis reads that: a run
	// that is deleted leaves only its name in events (KD297). The run keeps its CronJob's pseudonym and its suffix,
	// a time that says nothing of the cluster.
	for _, c := range s.CronJobs {
		pseudo, prefix := r.names[c.Metadata.Name], c.Metadata.Name+"-"
		for n := range r.names {
			if suffix, ok := strings.CutPrefix(n, prefix); ok && pseudo != "" && reRunSuffix.MatchString(suffix) {
				r.names[n] = pseudo + "-" + suffix
			}
		}
	}
	// A ReplicaSet's pods are named for it, NAME-<five generated letters>, and a diagnosis reads that: a pod the
	// scheduler preempted is gone and left only its name in events (KD391). Such a pod keeps its ReplicaSet's
	// pseudonym and the generated suffix, which says nothing of the cluster.
	for _, p := range s.Pods {
		for _, o := range p.Metadata.OwnerReferences {
			pseudo, prefix := r.names[o.Name], o.Name+"-"
			if o.Kind != "ReplicaSet" || pseudo == "" {
				continue
			}
			for n := range r.names {
				if suffix, ok := strings.CutPrefix(n, prefix); ok && rePodSuffix.MatchString(suffix) {
					r.names[n] = pseudo + "-" + suffix
				}
			}
		}
	}
	// A pod's hostAliases name hosts. One that starts with a name the snapshot holds (a Service: db, or
	// db.shop.svc.cluster.local) is left to the text pass, which gives it that name's pseudonym, so KD317 still matches
	// it to its Service; any other is a machine outside the cluster, named label by label.
	for _, p := range s.Pods {
		for _, a := range p.Spec.HostAliases {
			for _, h := range a.Hostnames {
				if _, ok := r.names[strings.Split(h, ".")[0]]; !ok {
					r.addHost(h)
				}
			}
		}
	}
}

var reRunSuffix = regexp.MustCompile(`^\d{6,}$`)

// rePodSuffix is the suffix the API server generates for a ReplicaSet's pod names.
var rePodSuffix = regexp.MustCompile(`^[bcdfghjklmnpqrstvwxz2456789]{5}$`)

type kubeContainer struct{ name, image string }

func toContainers(cs []kube.Container) []kubeContainer {
	out := make([]kubeContainer, len(cs))
	for i, c := range cs {
		out[i] = kubeContainer{c.Name, c.Image}
	}
	return out
}

var labelMaps = map[string]bool{"labels": true, "selector": true, "matchLabels": true, "nodeSelector": true, "nodeLabels": true}

// gatherLabels pseudonymises every label value before any text is rewritten, so a value is replaced the same way
// in labels, selectors and free text.
func (r *redactor) gatherLabels(v any, inLabels bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s, ok := val.(string); ok && inLabels {
				// Not the names every cluster has: namespace default is labelled kubernetes.io/metadata.name:
				// default, and that made "default" a name to replace wherever it is written, while what is
				// default without being written (the ServiceAccount of a pod or a Prometheus that names
				// none) stayed.
				if _, known := r.names[s]; !known && !everyClusters(s) {
					r.names[s] = r.pseudonym("label", s)
				}
				continue
			}
			r.gatherLabels(val, labelMaps[k])
		}
	case []any:
		for _, e := range x {
			r.gatherLabels(e, false)
		}
	}
}

// ownFinalizer reports whether a finalizer is one of Kubernetes' own (foregroundDeletion,
// kubernetes.io/pvc-protection, anything under k8s.io), which name no one and which the rules read.
func ownFinalizer(f string) bool {
	domain, _, _ := strings.Cut(f, "/")
	return !strings.Contains(domain, ".") || strings.HasSuffix(domain, "kubernetes.io") || strings.HasSuffix(domain, "k8s.io")
}

// resourceMaps are the maps whose keys are resource names: what a container asks for, what a node has and offers,
// and what a quota or a LimitRange counts.
var resourceMaps = map[string]bool{"requests": true, "limits": true, "allocatable": true, "capacity": true}

// gatherResources notes the extended resources named as keys of those maps: the names with a domain, as
// nvidia.com/gpu, which cpu, memory and the like have not.
func (r *redactor) gatherResources(v any, inResources bool, seen map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if domain, _, ok := strings.Cut(k, "/"); inResources && ok && strings.Contains(domain, ".") {
				seen[k] = true
			}
			r.gatherResources(val, resourceMaps[k], seen)
		}
	case []any:
		for _, e := range x {
			r.gatherResources(e, false, seen)
		}
	}
}

// gatherFinalizers pseudonymises the finalizers that objects carry, other than Kubernetes' own: an operator's
// finalizer is named for its maker's domain (backups.acme.example/snapshot).
func (r *redactor) gatherFinalizers(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if list, ok := val.([]any); ok && k == "finalizers" {
				for _, e := range list {
					if f, ok := e.(string); ok && !ownFinalizer(f) {
						r.addName("finalizer", f)
					}
				}
				continue
			}
			r.gatherFinalizers(val)
		}
	case []any:
		for _, e := range x {
			r.gatherFinalizers(e)
		}
	}
}

// What a deleted namespace's conditions name: the finalizers on what is left in it, and the kinds left, which for a
// custom resource carry its maker's API group.
var (
	reLeftFinalizer = regexp.MustCompile(`(\S+) in \d+ resource instances`)
	reLeftKind      = regexp.MustCompile(`([a-z0-9-]+\.[a-z0-9.-]*[a-z0-9]) has \d+ resource instances`)
)

// build compiles one pattern that matches any collected name as a whole token, longest first, so that "web-rs-a"
// is replaced as a whole before "web".
func (r *redactor) build() {
	if len(r.claimPrefixes) > 0 {
		var ps []string
		for p := range r.claimPrefixes {
			ps = append(ps, regexp.QuoteMeta(p))
		}
		sort.Slice(ps, func(i, j int) bool { return len(ps[i]) > len(ps[j]) || len(ps[i]) == len(ps[j]) && ps[i] < ps[j] })
		r.claimRe = regexp.MustCompile(`(` + strings.Join(ps, "|") + `)-([a-z0-9]{5})\b`)
	}
	if len(r.names) == 0 {
		return
	}
	var makers []string
	for _, m := range r.makers {
		if _, ok := r.names[m]; ok {
			makers = append(makers, regexp.QuoteMeta(m))
		}
	}
	if len(makers) > 0 {
		sort.Slice(makers, func(i, j int) bool {
			return len(makers[i]) > len(makers[j]) || len(makers[i]) == len(makers[j]) && makers[i] < makers[j]
		})
		r.childRe = regexp.MustCompile(`(^|[^A-Za-z0-9.-])(` + strings.Join(makers, "|") + `)-((?:` + generated + `{5,10}|[0-9]{1,10})?(?:-` + generated + `{5})?-?)`)
	}
	names := make([]string, 0, len(r.names))
	for n := range r.names {
		names = append(names, regexp.QuoteMeta(n))
	}
	sort.Slice(names, func(i, j int) bool {
		return len(names[i]) > len(names[j]) || len(names[i]) == len(names[j]) && names[i] < names[j]
	})
	// Names never contain "_", and the kubelet writes pods as name_namespace(uid), so "_" ends a name.
	r.nameRe = regexp.MustCompile(`(^|[^A-Za-z0-9.-])(` + strings.Join(names, "|") + `)($|[^A-Za-z0-9-]|\.[^A-Za-z0-9])`)
	r.svcRe = regexp.MustCompile(`(\.)(` + strings.Join(names, "|") + `)(\.svc(?:$|[^A-Za-z0-9-]))`)
}

// generated is the alphabet Kubernetes makes suffixes and hashes of (apimachinery's util/rand): no vowels, so no words.
const generated = `[bcdfghjklmnpqrstvwxz2456789]`

// children gives each name made from another object's that object's pseudonym and the same suffix, through put, which
// sets the result aside. A name that is in a list of its own has a pseudonym of its own.
func (r *redactor) children(s string, put func(string) string) string {
	if r.childRe == nil {
		return s
	}
	var b strings.Builder
	at := 0
	for _, m := range r.childRe.FindAllStringSubmatchIndex(s, -1) {
		whole, end := s[m[4]:m[7]], m[7]
		if _, listed := r.names[whole]; listed || end < len(s) && (s[end] == '-' || isAlnum(s[end])) {
			continue // web-sa, web-serviceaccount: someone's own name, not one made from web
		}
		b.WriteString(s[at:m[4]])
		b.WriteString(put(r.names[s[m[4]:m[5]]] + s[m[5]:m[7]]))
		at = end
	}
	return b.String() + s[at:]
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// reTimestamp is a time as Kubernetes writes one. A label whose value is 30 would take its seconds for the label's, and
// the snapshot could not be read again.
var reTimestamp = regexp.MustCompile(`\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})`)

var reIPv4 = regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)

// reIPv6 is a run of hex digits and at least two colons, which may be an IPv6 address (fd00:10:244::5); ipv6 parses
// each to be sure, so a timestamp's 10:58:00 or a MAC address is left alone.
var reIPv6 = regexp.MustCompile(`[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:]*`)

// ipv6 replaces the IPv6 addresses in s, as text does the IPv4 ones, in a dual-stack or IPv6 cluster: pod and node
// addresses, and the ones events and logs quote ([fd00:10:244::5]:8080). The loopback and unspecified addresses name
// no machine and are kept, as 127.0.0.1 and 0.0.0.0 are.
func (r *redactor) ipv6(s string) string {
	if !strings.Contains(s, "::") && strings.Count(s, ":") < 7 {
		return s // an address has :: or eight groups
	}
	word := func(c byte) bool {
		return c == '_' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	var b strings.Builder
	last := 0
	for _, m := range reIPv6.FindAllStringIndex(s, -1) {
		start, end := m[0], m[1]
		// Part of a longer word (std::string, a hash, an IPv4-mapped tail) is no address.
		if start > 0 && word(s[start-1]) || end < len(s) && word(s[end]) {
			continue
		}
		a, err := netip.ParseAddr(s[start:end])
		if err != nil || !a.Is6() || a.Is4In6() || a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		key := a.String()
		if _, ok := r.ips[key]; !ok {
			mac := hmac.New(sha256.New, r.key)
			mac.Write([]byte("ip6\x00" + key))
			h := mac.Sum(nil)
			r.ips[key] = fmt.Sprintf("fd%02x:%02x%02x:%02x%02x::%02x%02x", h[0], h[1], h[2], h[3], h[4], h[5], h[6])
		}
		b.WriteString(s[last:start])
		b.WriteString(r.ips[key])
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// What holds a credential in a pod's spec: a variable named for one, a flag named for one, and the password in a
// connection URL (postgres://app:hunter2@db/shop).
var (
	reSecretName = regexp.MustCompile(`(?i)pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential`)
	reSecretFlag = regexp.MustCompile(`(?i)^(--?[a-z0-9._-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[a-z0-9._-]*=)(.+)$`)
	reURLSecret  = regexp.MustCompile(`(://[^/\s:@]*:)([^/\s@]+)(@)`)
	// A credential in a URL's query, ?token=... or &password=..., named as a variable would be, or by one of the
	// short names a signed URL uses (key, sig). The kubelet quotes a probe's URL in its events, so this is read in
	// any text.
	reURLQuery    = regexp.MustCompile(`([?&])([A-Za-z0-9_.-]+)=([^&\s"'#<>]+)`)
	reQueryKey    = regexp.MustCompile(`(?i)^(?:key|sig|signature)$`)
	reCredentialP = regexp.MustCompile(`^credential-[0-9a-f]{8}$`)
	// The same flag inside a longer line, a script under sh -c or an exec probe's command, with its value after = or
	// a space, bare or in quotes; and a flag written alone, whose value is the next word of a command or args list.
	reSecretFlagInLine = regexp.MustCompile(`(?i)(^|[\s"'])(--?[a-z0-9._-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[a-z0-9._-]*)(=|[ \t]+)("[^"]*"|'[^']*'|[^\s"'$-][^\s"']*)`)
	reSecretFlagAlone  = regexp.MustCompile(`(?i)^--?[a-z0-9._-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[a-z0-9._-]*$`)
	// A flag that names where a credential is (a file, a variable, a Secret), not the credential: its value stays.
	reSecretFlagNamesPlace = regexp.MustCompile(`(?i)[._-](?:file|path|dir|name|ref|env|from)$`)
	// A bearer token written into a command: curl -H "Authorization: Bearer eyJhbGciOi...".
	reBearer = regexp.MustCompile(`(?i)\b(bearer\s+)([A-Za-z0-9._~+/-]+=*)`)
	// Basic authentication written into a command: the header, whose word after Basic is user:password in base64
	// (basicPair makes sure, so "Basic authentication required" stays), and curl's -u user:password.
	reBasic    = regexp.MustCompile(`(?i)\b(basic\s+)([A-Za-z0-9+/]{4,}={0,2})`)
	reCurlUser = regexp.MustCompile(`(\bcurl\b[^|;&\n]*?\s(?:-u|--user)(?:=|\s+)["']?[^\s:"'$]+:)([^\s"'$][^\s"']*)`)
	// A variable or flag whose last word is key holds one: SIGNING_KEY, JWT_KEY, --encryption-key. A bare --key is
	// usually a file (curl --key), and a value that is a path names where the key is, not the key. A variable whose
	// last word is pwd holds a password, as MYSQL_PWD does for MySQL's clients; PWD alone is the working directory.
	reKeyName      = regexp.MustCompile(`(?i)[a-z0-9][._-](?:key|pwd)$`)
	reKeyFlag      = regexp.MustCompile(`(?i)^(--?[a-z0-9][a-z0-9._-]*[._-]key=)(.+)$`)
	reKeyFlagAlone = regexp.MustCompile(`(?i)^--?[a-z0-9][a-z0-9._-]*[._-]key$`)
)

// namesKey says whether a variable or flag named name holds the key it is named for in val: its last word is key,
// and val is no path to a key file and no reference to a variable.
func namesKey(name, val string) bool {
	return reKeyName.MatchString(name) && !strings.HasPrefix(val, "$") && !strings.HasPrefix(val, "/") &&
		!strings.HasPrefix(val, "./") && !strings.HasPrefix(val, "~/")
}

// basicPair reports whether a word is base64 of user:password, as a basic-auth header carries it.
func basicPair(word string) bool {
	b, err := base64.StdEncoding.DecodeString(word)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(word, "="))
	}
	if err != nil || !utf8.Valid(b) || !bytes.Contains(b, []byte(":")) {
		return false
	}
	return !bytes.ContainsFunc(b, func(c rune) bool { return c < ' ' || c == 0x7f })
}

// credential replaces a literal credential with a pseudonym. A final newline is kept: a value that ends with one,
// from a YAML block, is a fault the rules name (KD238).
func (r *redactor) credential(v string) string {
	nl := ""
	if strings.HasSuffix(v, "\n") {
		nl = "\n"
	}
	return r.pseudonym("credential", v) + nl
}

// env redacts the literal values of a container's variables that are named for a credential (DB_PASSWORD,
// API_TOKEN). A value that only refers to another variable, $(DB_PASSWORD), is no credential and is kept: the rules
// read such references.
func (r *redactor) env(v any) any {
	list, ok := v.([]any)
	if !ok {
		return r.walk(v)
	}
	for i, e := range list {
		m, ok := e.(map[string]any)
		name, _ := m["name"].(string)
		val, isText := m["value"].(string)
		if ok && isText && val != "" && (reSecretName.MatchString(name) && !strings.HasPrefix(val, "$(") || namesKey(name, val)) {
			out := make(map[string]any, len(m))
			for k, x := range m {
				out[k] = r.walk(x)
			}
			out["value"] = r.credential(val)
			list[i] = out
			continue
		}
		if ok && isText {
			m["value"] = r.assignments(val) // a connection string, or options, with a credential inside
		}
		list[i] = r.walk(e)
	}
	return list
}

// triggers redacts the settings of a KEDA ScaledObject's triggers. A setting named for a credential (password,
// apiKey) holds one, written into the manifest, and becomes a pseudonym; one that ends in FromEnv holds the name of
// a variable of the workload's container, which is no secret and which the rules compare with the container's.
func (r *redactor) triggers(v any) any {
	list, ok := v.([]any)
	if !ok {
		return r.walk(v)
	}
	for i, e := range list {
		t, ok := e.(map[string]any)
		md, isMap := t["metadata"].(map[string]any)
		if !ok || !isMap {
			list[i] = r.walk(e)
			continue
		}
		out := make(map[string]any, len(t))
		for k, x := range t {
			if k != "metadata" {
				out[k] = r.walk(x)
			}
		}
		settings := make(map[string]any, len(md))
		for k, x := range md {
			if val, isText := x.(string); isText && val != "" && reSecretName.MatchString(k) && !strings.HasSuffix(k, "FromEnv") {
				settings[k] = r.credential(val)
				continue
			}
			settings[k] = r.walk(x)
		}
		out["metadata"] = settings
		list[i] = out
	}
	return list
}

// reAssignment is a variable given its value where a pod's spec holds scripts and settings: in a shell script
// (export DB_PASSWORD=..., API_TOKEN=... ./run), as a word of a command (env PGPASSWORD=... psql), or in a
// connection string (Server=db;Password=...;). The value is quoted, or runs to the next space or separator.
var reAssignment = regexp.MustCompile("(^|[\\s;&|(\"'`])([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|[^\\s\"'`;&|)]+)")

// assignments redacts the values such variables are given in a command, an args item or a variable's value, when
// the variable is named for a credential. As in env, a value that refers to a variable or a command's output
// ($DB_PASSWORD, $(cat /run/token)) is none, and neither is the path a variable named ..._FILE holds.
func (r *redactor) assignments(s string) string {
	return reAssignment.ReplaceAllStringFunc(s, func(m string) string {
		sub := reAssignment.FindStringSubmatch(m)
		name, val, quote := sub[2], sub[3], ""
		if val[0] == '"' || val[0] == '\'' {
			quote, val = val[:1], val[1:len(val)-1]
		}
		if val == "" || strings.HasPrefix(val, "$") || reSecretFlagNamesPlace.MatchString(name) ||
			!reSecretName.MatchString(name) && !namesKey(name, val) {
			return m
		}
		return sub[1] + name + "=" + quote + r.pseudonym("credential", val) + quote
	})
}

// words redacts a command or args list: a credential flag written alone (--password) has its value in the next word.
func (r *redactor) words(v any) any {
	list, ok := v.([]any)
	if !ok {
		return r.walk(v)
	}
	curl := false
	for i := 0; i < len(list); i++ {
		w, isText := list[i].(string)
		if isText {
			list[i] = r.assignments(w)
		}
		list[i] = r.walk(list[i])
		// curl's -u user:password as two words of the list; a password that refers to a variable is none.
		curl = curl || w == "curl" || strings.HasSuffix(w, "/curl")
		if curl && (w == "-u" || w == "--user") && i+1 < len(list) {
			next, _ := list[i+1].(string)
			if user, pass, ok := strings.Cut(next, ":"); ok && pass != "" && !strings.HasPrefix(pass, "$") {
				list[i+1] = r.text(user) + ":" + r.credential(pass)
				i++
				continue
			}
		}
		if i+1 < len(list) && reSecretFlagAlone.MatchString(w) && !reSecretFlagNamesPlace.MatchString(w) {
			if next, ok := list[i+1].(string); ok && next != "" && !strings.HasPrefix(next, "-") && !strings.HasPrefix(next, "$") {
				list[i+1] = r.credential(next)
				i++
			}
		} else if i+1 < len(list) && reKeyFlagAlone.MatchString(w) {
			if next, ok := list[i+1].(string); ok && next != "" && !strings.HasPrefix(next, "-") && namesKey(w, next) {
				list[i+1] = r.credential(next)
				i++
			}
		}
	}
	return list
}

func (r *redactor) text(s string) string {
	s = reURLSecret.ReplaceAllStringFunc(s, func(m string) string {
		sub := reURLSecret.FindStringSubmatch(m)
		return sub[1] + r.pseudonym("credential", sub[2]) + sub[3]
	})
	s = reURLQuery.ReplaceAllStringFunc(s, func(m string) string {
		sub := reURLQuery.FindStringSubmatch(m)
		if !reSecretName.MatchString(sub[2]) && !reQueryKey.MatchString(sub[2]) || strings.HasPrefix(sub[3], "$") || reCredentialP.MatchString(sub[3]) {
			return m
		}
		return sub[1] + sub[2] + "=" + r.pseudonym("credential", sub[3])
	})
	// A value that refers to a variable, $(DB_PASSWORD) or the shell's $DB_PASSWORD, is no credential, and the rules
	// read such references (KD205, KD213), as they do in env.
	if m := reSecretFlag.FindStringSubmatch(s); m != nil && !strings.HasPrefix(m[2], "$") {
		return m[1] + r.credential(m[2])
	}
	if m := reKeyFlag.FindStringSubmatch(s); m != nil && namesKey(strings.TrimSuffix(m[1], "="), m[2]) {
		return m[1] + r.credential(m[2])
	}
	s = reSecretFlagInLine.ReplaceAllStringFunc(s, func(m string) string {
		sub := reSecretFlagInLine.FindStringSubmatch(m)
		val, quote := sub[4], ""
		if val[0] == '"' || val[0] == '\'' {
			quote, val = val[:1], val[1:len(val)-1]
		}
		// In quotes as without them, an empty value and a reference to a variable are no credential.
		if reSecretFlagNamesPlace.MatchString(sub[2]) || val == "" || strings.HasPrefix(val, "$") {
			return m
		}
		return sub[1] + sub[2] + sub[3] + quote + r.pseudonym("credential", val) + quote
	})
	s = reBearer.ReplaceAllStringFunc(s, func(m string) string {
		sub := reBearer.FindStringSubmatch(m)
		// A token, not a word: "Bearer authentication required" in an event names no secret.
		if len(sub[2]) < 16 || !strings.ContainsAny(sub[2], "0123456789") {
			return m
		}
		return sub[1] + r.pseudonym("credential", sub[2])
	})
	s = reBasic.ReplaceAllStringFunc(s, func(m string) string {
		sub := reBasic.FindStringSubmatch(m)
		if !basicPair(sub[2]) {
			return m
		}
		return sub[1] + r.pseudonym("credential", sub[2])
	})
	s = reCurlUser.ReplaceAllStringFunc(s, func(m string) string {
		sub := reCurlUser.FindStringSubmatch(m)
		return sub[1] + r.pseudonym("credential", sub[2])
	})
	repos := make([]string, 0, len(r.images))
	for repo := range r.images {
		repos = append(repos, repo)
	}
	sort.Slice(repos, func(i, j int) bool { return len(repos[i]) > len(repos[j]) })
	for _, repo := range repos {
		s = strings.ReplaceAll(s, repo, r.images[repo])
	}
	s = reIPv4.ReplaceAllStringFunc(s, func(ip string) string {
		// The loopback and "every address" forms name no machine, and a diagnosis reads them: an app bound to
		// 127.0.0.1 is a fault (KD215), one bound to 0.0.0.0 is not.
		if strings.HasPrefix(ip, "127.") || ip == "0.0.0.0" {
			return ip
		}
		if _, ok := r.ips[ip]; !ok {
			m := hmac.New(sha256.New, r.key)
			m.Write([]byte("ip\x00" + ip))
			h := m.Sum(nil)
			r.ips[ip] = fmt.Sprintf("10.%d.%d.%d", h[0], h[1], h[2])
		}
		return r.ips[ip]
	})
	s = r.ipv6(s)
	if r.nameRe == nil {
		return s
	}
	// A claim made for a pod from a template keeps the pod's pseudonym, the entry and the generated suffix.
	if r.claimRe != nil {
		s = r.claimRe.ReplaceAllStringFunc(s, func(m string) string {
			sub := r.claimRe.FindStringSubmatch(m)
			return r.claimPrefixes[sub[1]] + "-" + sub[2]
		})
	}
	// Kept image repositories are set aside while names are replaced, then put back.
	for i, image := range r.kept {
		s = strings.ReplaceAll(s, image, keptToken(i))
	}
	// So are the names Kubernetes projects define under their own domains (a scheduling gate, an API group, a label
	// key or a finalizer such as kueue.x-k8s.io/admission): a workload labelled app.kubernetes.io/name: kueue makes
	// "kueue" a name to replace, and the gate would no longer be the gate.
	var own []string
	put := func(m string) string {
		own = append(own, m)
		return ownToken(len(own) - 1)
	}
	s = reTimestamp.ReplaceAllStringFunc(s, put)
	s = reProjectName.ReplaceAllStringFunc(s, put)
	// And the keys Kubernetes gives a Secret of its own types: a volume called tls would make tls.crt another key, and
	// the Secret one without a certificate.
	// Twice, as a match takes the character after it, which may be the one before the next.
	for i := 0; i < 2; i++ {
		s = reTypedKey.ReplaceAllStringFunc(s, func(m string) string {
			sub := reTypedKey.FindStringSubmatch(m)
			own = append(own, sub[2])
			return sub[1] + ownToken(len(own)-1) + sub[3]
		})
	}
	// And so are the extended resources the snapshot's pods and nodes name as keys, which are kept there.
	for _, name := range r.resources {
		if strings.Contains(s, name) {
			s = strings.ReplaceAll(s, name, ownToken(len(own)))
			own = append(own, name)
		}
	}
	s = r.children(s, put)
	// A match consumes its delimiters, so run until nothing changes to catch adjacent names.
	for i := 0; i < 4; i++ {
		next := r.nameRe.ReplaceAllStringFunc(s, func(m string) string {
			sub := r.nameRe.FindStringSubmatch(m)
			return sub[1] + r.names[sub[2]] + sub[3]
		})
		if next == s {
			break
		}
		s = next
	}
	s = r.svcRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := r.svcRe.FindStringSubmatch(m)
		return sub[1] + r.names[sub[2]] + sub[3]
	})
	for i, image := range r.kept {
		s = strings.ReplaceAll(s, keptToken(i), image)
	}
	for i, name := range own {
		s = strings.ReplaceAll(s, ownToken(i), name)
	}
	return s
}

// reProjectName is a name under a domain of the Kubernetes project: k8s.io, x-k8s.io, kubernetes.io and their
// subdomains, with the one path segment a label key, gate or finalizer adds.
var reProjectName = regexp.MustCompile(`\b(?:[a-z0-9-]+\.)*(?:x-k8s\.io|k8s\.io|kubernetes\.io)(?:/[A-Za-z0-9][A-Za-z0-9._-]*)?`)

// reTypedKey is a key of the Secret types Kubernetes defines (kubernetes.io/tls, dockerconfigjson, dockercfg and
// ssh-auth) or of the CA bundle it publishes in every namespace. Every cluster has them, and rules look for them. Only a whole name counts:
// acme-tls.crt is someone's own file.
var reTypedKey = regexp.MustCompile(`(^|[^A-Za-z0-9._-])(tls\.crt|tls\.key|ca\.crt|\.dockerconfigjson|\.dockercfg|ssh-privatekey)($|[^A-Za-z0-9._-])`)

// ownToken stands in for such a name while names are replaced, as keptToken does for an image.
func ownToken(i int) string { return "\x00" + strings.Repeat("\x02", i+1) + "\x00" }

// keptToken stands in for a kept image while names are replaced: control characters only, which no name or label
// value holds.
func keptToken(i int) string { return "\x00" + strings.Repeat("\x01", i+1) + "\x00" }

func (r *redactor) walk(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if labelMaps[k] {
				out[k] = r.labels(val)
				continue
			}
			if k == "annotations" {
				out[k] = r.annotations(val)
				continue
			}
			if k == "env" {
				out[k] = r.env(val)
				continue
			}
			if k == "command" || k == "args" {
				out[k] = r.words(val)
				continue
			}
			if k == "triggers" {
				out[k] = r.triggers(val)
				continue
			}
			if k == "prometheusRules" {
				r.inRules = true
				out[k] = r.walk(val)
				r.inRules = false
				continue
			}
			out[k] = r.walk(val)
		}
		return out
	case []any:
		for i := range x {
			x[i] = r.walk(x[i])
		}
		return x
	case string:
		return r.text(x)
	}
	return v
}

// labels keeps label keys and redacts values, so selectors still match the pods they matched.
// rePlainValue is an annotation value that says nothing about anyone: a number, a boolean, a duration.
var rePlainValue = regexp.MustCompile(`^(?:true|false|[0-9]+(?:\.[0-9]+)?[a-zA-Z%]{0,2})$`)

// reSettingsDomain is a domain under kubernetes.io whose annotations Kubernetes does not write: they are the settings
// people give an ingress controller, a cloud's load balancer or external-dns, and hold a certificate's ARN with the
// account number, the host name to publish, the address of a sign-in service. No rule reads them.
var reSettingsDomain = regexp.MustCompile(`(?:^|\.)(?:ingress|service\.beta|external-dns\.alpha)\.kubernetes\.io$`)

// annotations redacts an object's annotations. People put anything in them: an owner's e-mail address, a ticket
// link, a cloud role's ARN with the account number. Kubernetes' own (kubernetes.io, k8s.io) hold what its controllers
// wrote, which the rules read, so their names are replaced like any text; the change-cause one is a command line
// someone typed, the description is prose, and a controller's settings (reSettingsDomain) are people's too. Every other value becomes a pseudonym unless it is a bare number or boolean: a rule that reads
// such an annotation needs to know that it is set, not what it says.
func (r *redactor) annotations(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return r.walk(v)
	}
	out := make(map[string]any, len(m))
	for k, val := range m {
		s, isText := val.(string)
		domain, _, _ := strings.Cut(k, "/")
		own := (strings.HasSuffix(domain, "kubernetes.io") || strings.HasSuffix(domain, "k8s.io")) && !reSettingsDomain.MatchString(domain) &&
			k != "kubernetes.io/change-cause" && k != "kubernetes.io/description"
		switch {
		case k == kube.LastApplied:
			// a copy of the manifest: snapshots recorded before 0.20.0 still hold it
		case !isText || own:
			out[k] = r.walk(val)
		case rePlainValue.MatchString(s) || s == "":
			out[k] = s
		case r.inRules && strings.Contains(s, "{{"):
			out[k] = r.template(s)
		default:
			out[k] = r.pseudonym("annotation", s)
		}
	}
	return out
}

// template redacts an annotation or label of an alerting rule that is a template, as most are ("{{ $value |
// humanizePercentage }} of requests to {{ $labels.service }} fail"). The words between the actions become
// pseudonyms, and so does every string an action quotes, a query above all. What is left of an action is its
// shape, the functions it calls and the labels it reads, which is what Prometheus refuses a rule for (KD522):
// a function that does not exist, an action that is not closed.
func (r *redactor) template(s string) string {
	var b strings.Builder
	words := func(t string) {
		trimmed := strings.TrimSpace(t)
		if trimmed == "" {
			b.WriteString(t)
			return
		}
		i := strings.Index(t, trimmed)
		b.WriteString(t[:i] + r.pseudonym("text", trimmed) + t[i+len(trimmed):])
	}
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			words(s)
			return b.String()
		}
		words(s[:i])
		action, rest := s[i:], ""
		if j := strings.Index(action, "}}"); j >= 0 {
			action, rest = action[:j+2], action[j+2:]
		}
		for k := 0; k < len(action); k++ {
			q := action[k]
			if q != '"' && q != '`' {
				b.WriteByte(q)
				continue
			}
			// The string runs to its closing quote, or, when it has none, to the end of the action.
			end := k + 1
			for end < len(action) && action[end] != q {
				if q == '"' && action[end] == '\\' {
					end++
				}
				end++
			}
			closed := end < len(action)
			if !closed {
				end = len(action)
				if strings.HasSuffix(action, "}}") {
					end -= 2
				}
			}
			b.WriteByte(q)
			if inner := action[k+1 : min(end, len(action))]; inner != "" {
				b.WriteString(r.pseudonym("text", inner))
			}
			if closed {
				b.WriteByte(q)
				k = end
			} else {
				k = end - 1
			}
		}
		if rest == "" && !strings.HasSuffix(action, "}}") {
			return b.String()
		}
		s = rest
		if s == "" {
			return b.String()
		}
	}
}

func (r *redactor) labels(v any) any {
	m, ok := v.(map[string]any)
	if !ok {
		return r.walk(v)
	}
	out := make(map[string]any, len(m))
	for k, val := range m {
		if s, ok := val.(string); ok && r.inRules && strings.Contains(s, "{{") {
			out[k] = r.template(s)
			continue
		}
		if s, ok := val.(string); ok && r.names[s] != "" {
			out[k] = r.names[s]
			continue
		}
		out[k] = r.walk(val)
	}
	return out
}

// builtinClusterRole reports whether a ClusterRole is one every cluster has. Their names say nothing about the
// cluster, and several are everyday words (view, edit, admin) that must not be replaced wherever they occur.
func builtinClusterRole(name string) bool {
	switch name {
	case "admin", "edit", "view", "cluster-admin":
		return true
	}
	return strings.HasPrefix(name, "system:")
}
