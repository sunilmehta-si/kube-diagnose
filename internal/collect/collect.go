package collect

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// Options says what to read.
type Options struct {
	Namespace     string // one namespace; ignored when AllNamespaces is set
	AllNamespaces bool
	Context       string // recorded in the snapshot; the Runner applies it
	LogLines      int    // lines of log to keep per container (default 20)
	MaxLogs       int    // most containers to read logs from (default 40; negative reads none)
	Tool          string // kube-diagnose version, recorded in the snapshot
	Now           func() time.Time
}

// Key names only: kubectl receives the objects, but this process sees names, types and key names, never values.
const (
	configMapKeys = `{{range .items}}{{.metadata.namespace}}{{"\t"}}{{.metadata.name}}{{"\t"}}{{"\t"}}` +
		`{{range $k, $v := .data}}{{$k}},{{end}}{{range $k, $v := .binaryData}}{{$k}},{{end}}{{"\n"}}{{end}}`
	secretKeys = `{{range .items}}{{.metadata.namespace}}{{"\t"}}{{.metadata.name}}{{"\t"}}{{.type}}{{"\t"}}` +
		`{{range $k, $v := .data}}{{$k}},{{end}}{{"\n"}}{{end}}`
)

// maxParallel is how many kubectl reads run at once.
const maxParallel = 8

// Collect reads everything the rules use. A resource the user may not read is recorded as a gap, not an error: a
// diagnosis from the rest is still useful, and the report says what it could not see.
func Collect(ctx context.Context, r Runner, o Options) (*snapshot.Snapshot, error) {
	if o.LogLines <= 0 {
		o.LogLines = 20
	}
	if o.MaxLogs == 0 {
		o.MaxLogs = 40
	}
	if o.MaxLogs < 0 {
		o.MaxLogs = 0
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	s := &snapshot.Snapshot{SchemaVersion: snapshot.SchemaVersion, Tool: o.Tool, CollectedAt: now().UTC(), Context: o.Context}
	scope := []string{"-A"}
	if !o.AllNamespaces {
		if o.Namespace == "" {
			return nil, fmt.Errorf("a namespace or all namespaces is required")
		}
		scope = []string{"-n", o.Namespace}
		s.Namespaces = []string{o.Namespace}
	}
	if s.Context == "" {
		if out, err := r.Run(ctx, "config", "current-context"); err == nil {
			s.Context = strings.TrimSpace(string(out))
		}
	}
	if out, err := r.Run(ctx, "version", "-o", "json"); err == nil {
		var v struct {
			ServerVersion struct {
				GitVersion string `json:"gitVersion"`
			} `json:"serverVersion"`
		}
		if json.Unmarshal(out, &v) == nil {
			s.ServerVersion = v.ServerVersion.GitVersion
		}
	}
	ns := o.Namespace
	if o.AllNamespaces {
		ns = ""
	}
	r = newGrouped(r)
	// The first read decides whether the cluster is reachable at all: if pods cannot be listed for any reason but
	// RBAC, nothing else will work either.
	if err := list(ctx, r, s, "pods", ns, scope, &s.Pods); err != nil {
		return nil, err
	}
	steps := []func(g *snapshot.Snapshot) error{
		func(g *snapshot.Snapshot) error { return list(ctx, r, g, "events", ns, scope, &s.Events) },
		func(g *snapshot.Snapshot) error { return list(ctx, r, g, "services", ns, scope, &s.Services) },
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "endpointslices.discovery.k8s.io", ns, scope, &s.EndpointSlices)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "ingresses.networking.k8s.io", ns, scope, &s.Ingresses)
		},
		func(g *snapshot.Snapshot) error { return workloads(ctx, r, g, ns, scope, &s.Workloads) },
		func(g *snapshot.Snapshot) error { return list(ctx, r, g, "jobs.batch", ns, scope, &s.Jobs) },
		func(g *snapshot.Snapshot) error { return list(ctx, r, g, "cronjobs.batch", ns, scope, &s.CronJobs) },
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "horizontalpodautoscalers.autoscaling", ns, scope, &s.HPAs)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "poddisruptionbudgets.policy", ns, scope, &s.PDBs)
		},
		func(g *snapshot.Snapshot) error { return list(ctx, r, g, "persistentvolumeclaims", ns, scope, &s.PVCs) },
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "networkpolicies.networking.k8s.io", ns, scope, &s.NetworkPolicies)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "resourcequotas", ns, scope, &s.ResourceQuotas)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "serviceaccounts", ns, scope, &s.ServiceAccounts)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "roles.rbac.authorization.k8s.io", ns, scope, &s.Roles)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "rolebindings.rbac.authorization.k8s.io", ns, scope, &s.RoleBindings)
		},
		func(g *snapshot.Snapshot) error {
			return names(ctx, r, g, "clusterroles.rbac.authorization.k8s.io", &s.ClusterRoles)
		},
		func(g *snapshot.Snapshot) error {
			return keys(ctx, r, g, "configmaps", ns, scope, configMapKeys, &s.ConfigMaps)
		},
		func(g *snapshot.Snapshot) error { return keys(ctx, r, g, "secrets", ns, scope, secretKeys, &s.Secrets) },
		func(g *snapshot.Snapshot) error { return list(ctx, r, g, "nodes", "", nil, &s.Nodes) },
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "storageclasses.storage.k8s.io", "", nil, &s.StorageClasses)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "ingressclasses.networking.k8s.io", "", nil, &s.IngressClasses)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "runtimeclasses.node.k8s.io", "", nil, &s.RuntimeClasses)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "priorityclasses.scheduling.k8s.io", "", nil, &s.PriorityClasses)
		},
		func(g *snapshot.Snapshot) error { return list(ctx, r, g, "persistentvolumes", "", nil, &s.PVs) },
		func(g *snapshot.Snapshot) error { return namespaces(ctx, r, g, &s.NamespaceObjects) },
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "gateways.gateway.networking.k8s.io", ns, scope, &s.Gateways)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "gatewayclasses.gateway.networking.k8s.io", "", nil, &s.GatewayClasses)
		},
		func(g *snapshot.Snapshot) error { return routes(ctx, r, g, ns, scope, &s.Routes) },
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "referencegrants.gateway.networking.k8s.io", ns, scope, &s.ReferenceGrants)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "backendtlspolicies.gateway.networking.k8s.io", ns, scope, &s.BackendTLSPolicies)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "certificates.cert-manager.io", ns, scope, &s.Certificates)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "issuers.cert-manager.io", ns, scope, &s.Issuers)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "clusterissuers.cert-manager.io", "", nil, &s.ClusterIssuers)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "externalsecrets.external-secrets.io", ns, scope, &s.ExternalSecrets)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "secretstores.external-secrets.io", ns, scope, &s.SecretStores)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "clustersecretstores.external-secrets.io", "", nil, &s.ClusterSecretStores)
		},
		func(g *snapshot.Snapshot) error { return resourceAllocation(ctx, r, g, s, ns, scope) },
		func(g *snapshot.Snapshot) error { return kueue(ctx, r, g, s, ns, scope) },
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "scaledobjects.keda.sh", ns, scope, &s.ScaledObjects)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "scaledjobs.keda.sh", ns, scope, &s.ScaledJobs)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "triggerauthentications.keda.sh", ns, scope, &s.TriggerAuthentications)
		},
		func(g *snapshot.Snapshot) error {
			return list(ctx, r, g, "clustertriggerauthentications.keda.sh", "", nil, &s.ClusterTriggerAuthentications)
		},
		func(g *snapshot.Snapshot) error { return monitoring(ctx, r, g, s, ns, scope) },
	}
	// The reads are independent, so a few kubectl processes run at once (grouped sees to how many). Every step
	// writes its own field of the snapshot and collects its gaps apart, which are then added in the steps' order: the
	// snapshot comes out the same as if they had run one by one.
	gaps := make([]snapshot.Snapshot, len(steps))
	errs := make([]error, len(steps))
	var wg sync.WaitGroup
	for i, step := range steps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = step(&gaps[i])
		}()
	}
	wg.Wait()
	for i := range steps {
		if errs[i] != nil {
			return nil, errs[i]
		}
		s.Gaps = append(s.Gaps, gaps[i].Gaps...)
	}
	if err := prometheusAccess(ctx, r, s); err != nil {
		return nil, err
	}
	if err := outsideMonitors(ctx, r, s); err != nil {
		return nil, err
	}
	logs(ctx, r, s, o.LogLines, o.MaxLogs)
	// A read stopped while the logs were read (Ctrl-C, or the time limit) lacks them without a gap that says so:
	// it is no snapshot, as one stopped during the lists above is none.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s, nil
}

// names reads the names of a cluster-scoped resource, and nothing else of it.
func names(ctx context.Context, r Runner, s *snapshot.Snapshot, resource string, out *[]string) error {
	b, err := r.Run(ctx, "get", resource, "-o", `go-template={{range .items}}{{.metadata.name}}{{"\n"}}{{end}}`)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.Gaps = append(s.Gaps, snapshot.Gap{Resource: resource, Error: firstLine(err.Error())})
		return nil
	}
	for _, n := range strings.Fields(string(b)) {
		*out = append(*out, n)
	}
	sort.Strings(*out)
	return nil
}

// namespaces reads every namespace of the cluster and keeps its name and labels: a NetworkPolicy's
// namespaceSelector is judged against the labels. Of a namespace that is being deleted it also keeps when, and the
// conditions that say what the deletion waits for.
func namespaces(ctx context.Context, r Runner, s *snapshot.Snapshot, out *[]kube.Namespace) error {
	var all []kube.Namespace
	if err := list(ctx, r, s, "namespaces", "", nil, &all); err != nil {
		return err
	}
	for _, n := range all {
		kept := kube.Namespace{Metadata: kube.ObjectMeta{Name: n.Metadata.Name, Labels: n.Metadata.Labels}}
		if n.Metadata.DeletionTimestamp != nil {
			kept.Metadata.DeletionTimestamp, kept.Status = n.Metadata.DeletionTimestamp, n.Status
		}
		*out = append(*out, kept)
	}
	return nil
}

// optionalAPI reports whether a resource belongs to an API a cluster may not serve at all, the Gateway API's or an
// operator's (cert-manager, External Secrets Operator, KEDA, the Prometheus Operator), whose absence is no gap.
func optionalAPI(resource string) bool {
	for _, g := range []string{".gateway.networking.k8s.io", ".cert-manager.io", ".external-secrets.io", ".keda.sh", ".monitoring.coreos.com"} {
		if strings.HasSuffix(resource, g) {
			return true
		}
	}
	return false
}

// list runs `kubectl get <resource> -o json` into out. Errors become gaps unless the context is cancelled.
func list[T any](ctx context.Context, r Runner, s *snapshot.Snapshot, resource, ns string, scope []string, out *[]T) error {
	args := append([]string{"get", resource, "-o", "json"}, scope...)
	b, err := r.Run(ctx, args...)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if resource == "pods" && !Forbidden(err) {
			return fmt.Errorf("cannot read the cluster: %w", err)
		}
		if optionalAPI(resource) && notServed(err) {
			return nil // the cluster has no such API: nothing to read, and nothing missed
		}
		s.Gaps = append(s.Gaps, snapshot.Gap{Resource: resource, Namespace: ns, Error: firstLine(err.Error())})
		return nil
	}
	var l kube.List[T]
	if err := json.Unmarshal(b, &l); err != nil {
		return fmt.Errorf("kubectl get %s: unexpected output: %w", resource, err)
	}
	*out = append(*out, l.Items...)
	return nil
}

// resourceAllocation reads dynamic resource allocation's objects: the DeviceClasses first, which tell whether the
// cluster serves resource.k8s.io at all (before 1.32 it may not, and then there is nothing to read and nothing
// missed), then the namespace's ResourceClaims and ResourceClaimTemplates and the cluster's ResourceSlices.
func resourceAllocation(ctx context.Context, r Runner, g, s *snapshot.Snapshot, ns string, scope []string) error {
	const classes = "deviceclasses.resource.k8s.io"
	b, err := r.Run(ctx, "get", classes, "-o", "json")
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil && notServed(err):
		return nil
	case err != nil:
		g.Gaps = append(g.Gaps, snapshot.Gap{Resource: classes, Error: firstLine(err.Error())})
	default:
		var l kube.List[kube.DeviceClass]
		if err := json.Unmarshal(b, &l); err != nil {
			return fmt.Errorf("kubectl get %s: unexpected output: %w", classes, err)
		}
		s.DeviceClasses = l.Items
	}
	s.ResourceAllocationRead = true
	if err := list(ctx, r, g, "resourceclaims.resource.k8s.io", ns, scope, &s.ResourceClaims); err != nil {
		return err
	}
	if err := list(ctx, r, g, "resourceclaimtemplates.resource.k8s.io", ns, scope, &s.ResourceClaimTemplates); err != nil {
		return err
	}
	return list(ctx, r, g, "resourceslices.resource.k8s.io", "", nil, &s.ResourceSlices)
}

// kueue reads Kueue's LocalQueues, and so learns whether the cluster serves Kueue's API at all: a Job that waits for
// Kueue on a cluster without it waits for ever. Where Kueue is served it reads what says why a Job waits: the
// namespace's Workloads, on which Kueue writes its reason, and the cluster's ClusterQueues, ResourceFlavors and AdmissionChecks.
func kueue(ctx context.Context, r Runner, g, s *snapshot.Snapshot, ns string, scope []string) error {
	const resource = "localqueues.kueue.x-k8s.io"
	b, err := r.Run(ctx, append([]string{"get", resource, "-o", "json"}, scope...)...)
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil && notServed(err):
		s.KueueAPI = "absent"
		return nil
	case err != nil:
		g.Gaps = append(g.Gaps, snapshot.Gap{Resource: resource, Error: firstLine(err.Error())})
		return nil
	}
	var l kube.List[kube.LocalQueue]
	if err := json.Unmarshal(b, &l); err != nil {
		return fmt.Errorf("kubectl get %s: unexpected output: %w", resource, err)
	}
	s.LocalQueues, s.KueueAPI = l.Items, "served"
	if err := list(ctx, r, g, "workloads.kueue.x-k8s.io", ns, scope, &s.QueuedWorkloads); err != nil {
		return err
	}
	if err := list(ctx, r, g, "clusterqueues.kueue.x-k8s.io", "", nil, &s.ClusterQueues); err != nil {
		return err
	}
	if err := list(ctx, r, g, "resourceflavors.kueue.x-k8s.io", "", nil, &s.ResourceFlavors); err != nil {
		return err
	}
	return list(ctx, r, g, "admissionchecks.kueue.x-k8s.io", "", nil, &s.AdmissionChecks)
}

// monitoring reads the Prometheus Operator's objects, where the cluster serves them: the namespace's ServiceMonitors,
// PodMonitors and PrometheusRules, and the Prometheus objects of every namespace. A Prometheus runs in a namespace
// of its own and picks up monitors from others by label, so whether an app is scraped is decided by an object
// outside the app's namespace; of those only the name, the namespace and the spec the rules read are kept, as of
// the cluster's namespaces only names and labels are. A user who may not list them in every namespace gets those
// of the namespaces asked for, and MonitoringWide stays false, so no rule concludes from what was not read.
func monitoring(ctx context.Context, r Runner, g, s *snapshot.Snapshot, ns string, scope []string) error {
	const proms = "prometheuses.monitoring.coreos.com"
	b, err := r.Run(ctx, "get", proms, "-o", "json", "-A")
	switch {
	case err != nil && ctx.Err() != nil:
		return ctx.Err()
	case err != nil && notServed(err):
		s.MonitoringAPI = "absent"
		return nil
	case err != nil:
		g.Gaps = append(g.Gaps, snapshot.Gap{Resource: proms, Error: firstLine(err.Error())})
		if scope[0] != "-A" {
			var quiet snapshot.Snapshot // the gap is noted already
			if err := list(ctx, r, &quiet, proms, ns, scope, &s.Prometheuses); err != nil {
				return err
			}
		}
	default:
		var l kube.List[kube.Prometheus]
		if err := json.Unmarshal(b, &l); err != nil {
			return fmt.Errorf("kubectl get %s: unexpected output: %w", proms, err)
		}
		s.Prometheuses, s.MonitoringWide = l.Items, true
	}
	for i := range s.Prometheuses {
		m := s.Prometheuses[i].Metadata
		s.Prometheuses[i].Metadata = kube.ObjectMeta{Name: m.Name, Namespace: m.Namespace, CreationTimestamp: m.CreationTimestamp}
	}
	s.MonitoringAPI = "served"
	if err := list(ctx, r, g, "servicemonitors.monitoring.coreos.com", ns, scope, &s.ServiceMonitors); err != nil {
		return err
	}
	if err := list(ctx, r, g, "podmonitors.monitoring.coreos.com", ns, scope, &s.PodMonitors); err != nil {
		return err
	}
	return list(ctx, r, g, "prometheusrules.monitoring.coreos.com", ns, scope, &s.PrometheusRules)
}

// prometheusAccess reads what RBAC grants the ServiceAccounts the Prometheus objects run as, when there are
// ServiceMonitors or PodMonitors to judge, or pods that ask by annotation to be scraped: a Prometheus may scrape a namespace only if it may list its Services,
// Endpoints and pods, and the grant is usually a ClusterRoleBinding. Of the cluster's ClusterRoleBindings it keeps
// those that name such an account, or a group every ServiceAccount is in, and of the ClusterRoles the rules of
// those these bindings, and the RoleBindings read, grant to the accounts. It runs after the other reads, which it
// builds on.
func prometheusAccess(ctx context.Context, r Runner, s *snapshot.Snapshot) error {
	asks := slices.ContainsFunc(s.Pods, func(p kube.Pod) bool { return p.Metadata.Annotations[ScrapeAnnotation] == "true" })
	if len(s.Prometheuses) == 0 || len(s.ServiceMonitors)+len(s.PodMonitors) == 0 && !asks {
		return nil
	}
	named := func(sub kube.Subject, bindingNS string) bool {
		for _, p := range s.Prometheuses {
			if sub.NamesAccount(bindingNS, p.Metadata.Namespace, p.ServiceAccount()) {
				return true
			}
		}
		return false
	}
	var bindings []kube.RoleBinding
	before := len(s.Gaps)
	if err := list(ctx, r, s, "clusterrolebindings.rbac.authorization.k8s.io", "", nil, &bindings); err != nil {
		return err
	}
	if len(s.Gaps) > before {
		return nil // not allowed to list them: what Prometheus may do is not known, and the gap says so
	}
	access := &kube.ClusterAccess{}
	roles := map[string]bool{}
	for _, b := range bindings {
		for _, sub := range b.Subjects {
			if b.RoleRef.Kind == "ClusterRole" && named(sub, "") {
				access.Grants = append(access.Grants, kube.ClusterGrant{Binding: b.Metadata.Name, ClusterRole: b.RoleRef.Name, Subject: sub})
				roles[b.RoleRef.Name] = true
			}
		}
	}
	for _, b := range s.RoleBindings {
		if b.RoleRef.Kind == "ClusterRole" && slices.ContainsFunc(b.Subjects, func(sub kube.Subject) bool { return named(sub, b.Metadata.Namespace) }) {
			roles[b.RoleRef.Name] = true
		}
	}
	if len(roles) > 0 {
		wanted := make([]string, 0, len(roles))
		for name := range roles {
			wanted = append(wanted, name)
		}
		sort.Strings(wanted)
		args := append([]string{"get", "clusterroles.rbac.authorization.k8s.io"}, wanted...)
		b, err := r.Run(ctx, append(args, "--ignore-not-found", "-o", "json")...)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.Gaps = append(s.Gaps, snapshot.Gap{Resource: "clusterroles.rbac.authorization.k8s.io (rules)", Error: firstLine(err.Error())})
			return nil
		}
		// kubectl prints one object as itself and several as a list.
		var l kube.List[kube.Role]
		var one kube.Role
		if err := json.Unmarshal(b, &l); len(bytes.TrimSpace(b)) > 0 && err != nil {
			return fmt.Errorf("kubectl get clusterroles: unexpected output: %w", err)
		}
		if len(l.Items) == 0 && len(bytes.TrimSpace(b)) > 0 && json.Unmarshal(b, &one) == nil && one.Metadata.Name != "" {
			l.Items = []kube.Role{one}
		}
		for _, role := range l.Items {
			access.Roles = append(access.Roles, kube.Role{Metadata: kube.ObjectMeta{Name: role.Metadata.Name}, Rules: role.Rules})
		}
	}
	s.PrometheusAccess = access
	return nil
}

// ScrapeAnnotation is the annotation by which a pod asks to be scraped, a convention of Prometheus's example
// configuration that many charts follow and that a Prometheus run by the operator does not read.
const ScrapeAnnotation = "prometheus.io/scrape"

// outsideMonitors reads the ServiceMonitors and PodMonitors of the namespaces that were not asked for which look
// into the ones that were, when pods there ask by annotation to be scraped: whether a monitor selects such pods
// cannot be told from their own namespace, since a monitor may sit beside its Prometheus and look everywhere. Of
// each it keeps the name, namespace, labels, selector and where it looks, and nothing of how it scrapes.
func outsideMonitors(ctx context.Context, r Runner, s *snapshot.Snapshot) error {
	if s.MonitoringAPI != "served" || len(s.Prometheuses) == 0 || len(s.Namespaces) == 0 ||
		!slices.ContainsFunc(s.Pods, func(p kube.Pod) bool { return p.Metadata.Annotations[ScrapeAnnotation] == "true" }) {
		return nil
	}
	looksIn := func(ns string, in kube.MonitorNamespaces) bool {
		if slices.Contains(s.Namespaces, ns) {
			return false // read already, whole
		}
		return in.Any || slices.ContainsFunc(in.MatchNames, func(n string) bool { return slices.Contains(s.Namespaces, n) })
	}
	before := len(s.Gaps)
	var sms []kube.ServiceMonitor
	var pms []kube.PodMonitor
	if err := list(ctx, r, s, "servicemonitors.monitoring.coreos.com", "", []string{"-A"}, &sms); err != nil {
		return err
	}
	if err := list(ctx, r, s, "podmonitors.monitoring.coreos.com", "", []string{"-A"}, &pms); err != nil {
		return err
	}
	if len(s.Gaps) > before {
		return nil
	}
	for _, m := range sms {
		if looksIn(m.Metadata.Namespace, m.Spec.NamespaceSelector) {
			var kept kube.ServiceMonitor
			kept.Metadata = kube.ObjectMeta{Name: m.Metadata.Name, Namespace: m.Metadata.Namespace, Labels: m.Metadata.Labels}
			kept.Spec.Selector, kept.Spec.NamespaceSelector = m.Spec.Selector, m.Spec.NamespaceSelector
			s.OutsideServiceMonitors = append(s.OutsideServiceMonitors, kept)
		}
	}
	for _, m := range pms {
		if looksIn(m.Metadata.Namespace, m.Spec.NamespaceSelector) {
			var kept kube.PodMonitor
			kept.Metadata = kube.ObjectMeta{Name: m.Metadata.Name, Namespace: m.Metadata.Namespace, Labels: m.Metadata.Labels}
			kept.Spec.Selector, kept.Spec.NamespaceSelector = m.Spec.Selector, m.Spec.NamespaceSelector
			s.OutsidePodMonitors = append(s.OutsidePodMonitors, kept)
		}
	}
	s.OutsideMonitorsRead = true
	return nil
}

// notServed reports whether kubectl failed because the API server does not serve the resource at all: its CRD is
// not installed.
func notServed(err error) bool {
	return strings.Contains(err.Error(), "doesn't have a resource type")
}

// routes reads the HTTPRoutes and GRPCRoutes, which are read alike.
func routes(ctx context.Context, r Runner, s *snapshot.Snapshot, ns string, scope []string, out *[]kube.Route) error {
	for _, k := range []struct{ resource, kind string }{
		{"httproutes.gateway.networking.k8s.io", "HTTPRoute"}, {"grpcroutes.gateway.networking.k8s.io", "GRPCRoute"},
	} {
		var rs []kube.Route
		if err := list(ctx, r, s, k.resource, ns, scope, &rs); err != nil {
			return err
		}
		for i := range rs {
			rs[i].Kind = k.kind
		}
		*out = append(*out, rs...)
	}
	return nil
}

func workloads(ctx context.Context, r Runner, s *snapshot.Snapshot, ns string, scope []string, out *[]kube.Workload) error {
	for _, k := range []struct{ resource, kind string }{
		{"deployments.apps", "Deployment"}, {"replicasets.apps", "ReplicaSet"},
		{"statefulsets.apps", "StatefulSet"}, {"daemonsets.apps", "DaemonSet"},
	} {
		var ws []kube.Workload
		if err := list(ctx, r, s, k.resource, ns, scope, &ws); err != nil {
			return err
		}
		for i := range ws {
			ws[i].Kind = k.kind
		}
		*out = append(*out, ws...)
	}
	return nil
}

func keys(ctx context.Context, r Runner, s *snapshot.Snapshot, resource, ns string, scope []string, tmpl string, out *[]kube.KeySet) error {
	args := append([]string{"get", resource, "-o", "go-template=" + tmpl}, scope...)
	b, err := r.Run(ctx, args...)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.Gaps = append(s.Gaps, snapshot.Gap{Resource: resource, Namespace: ns, Error: firstLine(err.Error())})
		return nil
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 4 {
			continue
		}
		k := kube.KeySet{Namespace: f[0], Name: f[1], Type: strings.TrimSpace(strings.ReplaceAll(f[2], "<no value>", "")), Keys: []string{}}
		for _, key := range strings.Split(f[3], ",") {
			if key != "" {
				k.Keys = append(k.Keys, key)
			}
		}
		sort.Strings(k.Keys)
		*out = append(*out, k)
	}
	return nil
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// logs reads the tail of the log of every container that crashed or is restarting: the previous instance's log
// when there is one, since that is the run that failed. It also reads the current log of an init container that is
// still running in a pending pod, since what it waits for is usually what it prints, and of an app container that
// runs and is not ready.
func logs(ctx context.Context, r Runner, s *snapshot.Snapshot, lines, max int) {
	type want struct {
		pod       kube.Pod
		container string
		previous  bool
		failed    bool // the run wanted is one that failed, and was the container's latest when the pods were read
	}
	var wants []want
	for _, p := range s.Pods {
		for _, c := range p.Status.InitContainerStatuses {
			if p.Status.Phase == "Pending" && c.State.Running != nil && c.RestartCount == 0 && !p.IsSidecar(c.Name) {
				wants = append(wants, want{p, c.Name, false, false})
			}
		}
		statuses := append(append([]kube.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
		for _, c := range statuses {
			crashed := c.LastTerminationState.Terminated != nil && c.LastTerminationState.Terminated.ExitCode != 0
			failedNow := c.State.Terminated != nil && c.State.Terminated.ExitCode != 0
			// A container that has just exited is the run that failed: its log is the current one. Otherwise the
			// failed run is the previous instance.
			if failedNow {
				wants = append(wants, want{p, c.Name, false, true})
			} else if c.RestartCount > 0 || crashed {
				wants = append(wants, want{p, c.Name, c.LastTerminationState.Terminated != nil, false})
			}
		}
		// An app container that runs and is not ready: its readiness probe fails, and its log often says why (the
		// port it listens on, what it waits for).
		for _, c := range p.Status.ContainerStatuses {
			if c.State.Running != nil && !c.Ready && c.RestartCount == 0 && p.Metadata.DeletionTimestamp == nil {
				wants = append(wants, want{p, c.Name, false, false})
			}
		}
	}
	if len(wants) > max {
		s.Gaps = append(s.Gaps, snapshot.Gap{Resource: "logs", Error: fmt.Sprintf("read the logs of %d of the %d containers that crashed, restarted or are not ready; --max-logs reads more", max, len(wants))})
		wants = wants[:max]
	}
	// Read a few at once, and keep the containers' order in the snapshot.
	read := make([]*snapshot.Log, len(wants))
	failed := make([]*snapshot.Gap, len(wants))
	sem := make(chan struct{}, maxParallel)
	var wg sync.WaitGroup
	for i, w := range wants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			args := []string{"logs", w.pod.Metadata.Name, "-n", w.pod.Metadata.Namespace, "-c", w.container, fmt.Sprintf("--tail=%d", lines)}
			previous := w.previous
			b, err := readLog(ctx, r, args, previous)
			if err == nil && unretrievable(b) {
				// The kubelet keeps one dead instance's log; when that is the other one, read it instead.
				previous = !previous
				b, err = readLog(ctx, r, args, previous)
				if err == nil && unretrievable(b) {
					// Neither is there: the kubelet is restarting the container, has removed the dead instance and
					// has not reported the new one yet. It has a moment later.
					select {
					case <-ctx.Done():
					case <-time.After(logRetryWait):
						b, err = readLog(ctx, r, args, previous)
					}
				}
				if err == nil && unretrievable(b) {
					err = fmt.Errorf("kubectl logs %s -c %s: %s", w.pod.Metadata.Name, w.container, firstLine(string(b)))
				}
			}
			if err == nil && w.failed && !previous && len(bytes.TrimSpace(b)) == 0 {
				// The container has started again since the pods were read, and the new run has printed nothing yet: the
				// run that failed is the previous one now.
				if last, e := readLog(ctx, r, args, true); e == nil && !unretrievable(last) && len(bytes.TrimSpace(last)) > 0 {
					b, previous = last, true
				}
			}
			if err != nil {
				if ctx.Err() == nil {
					failed[i] = &snapshot.Gap{Resource: "logs", Namespace: w.pod.Metadata.Namespace, Error: firstLine(err.Error())}
				}
				return
			}
			l := &snapshot.Log{Pod: w.pod.Ref(), Container: w.container, Previous: previous, Lines: logLines(b)}
			if bytes.Count(b, []byte("\n")) >= lines && startsInTraceback(l.Lines) { // a shorter tail is the whole log
				args[len(args)-1] = fmt.Sprintf("--tail=%d", 6*lines)
				if more, e := readLog(ctx, r, args, previous); e == nil {
					l.Lines = append(causeAbove(logLines(more), l.Lines), l.Lines...)
				}
			}
			read[i] = l
		}()
	}
	wg.Wait()
	for i := range wants {
		if failed[i] != nil {
			s.Gaps = append(s.Gaps, *failed[i])
		}
		if read[i] != nil {
			s.Logs = append(s.Logs, *read[i])
		}
	}
}

// logLines splits what kubectl printed of a log into its lines, without colours, empty lines and the ends of long ones.
func logLines(b []byte) []string {
	lines := []string{}
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		line = ansi.ReplaceAllString(strings.TrimRight(line, "\r"), "")
		line = cut(line, 400)
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// logRetryWait is how long a log is waited for when the kubelet has none of the container's: longer than it takes to
// report a restart (its status sync runs every second).
var logRetryWait = 2 * time.Second

func readLog(ctx context.Context, r Runner, args []string, previous bool) ([]byte, error) {
	if previous {
		args = append(append([]string{}, args...), "--previous")
	}
	return r.Run(ctx, args...)
}

// unretrievable reports whether kubectl printed the kubelet's note that a container's log is gone instead of a log.
func unretrievable(b []byte) bool {
	return kube.NoLog(string(b))
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return cut(s, 300)
}

// cut keeps the first n bytes of s, less the start of a character that would be left in half, and marks the cut.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
