package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

// groups are the resource types read by one kubectl command, `kubectl get a,b,c -o json`. Each command starts a
// process, reads the cluster's list of APIs and opens a connection before its one request, and sixty of them took five
// seconds of a cluster's read where a dozen do. The types of a group are ones the same people may read: a group with
// one type that is refused, or that the cluster does not serve, is read again type by type.
var groups = [][]string{
	{"events", "services", "endpointslices.discovery.k8s.io", "ingresses.networking.k8s.io"},
	{"deployments.apps", "replicasets.apps", "statefulsets.apps", "daemonsets.apps"},
	{"jobs.batch", "cronjobs.batch", "horizontalpodautoscalers.autoscaling", "poddisruptionbudgets.policy",
		"persistentvolumeclaims", "networkpolicies.networking.k8s.io", "resourcequotas", "serviceaccounts"},
	{"roles.rbac.authorization.k8s.io", "rolebindings.rbac.authorization.k8s.io"},
	{"nodes", "persistentvolumes", "namespaces"},
	{"storageclasses.storage.k8s.io", "ingressclasses.networking.k8s.io", "runtimeclasses.node.k8s.io", "priorityclasses.scheduling.k8s.io"},
	{"gateways.gateway.networking.k8s.io", "httproutes.gateway.networking.k8s.io", "referencegrants.gateway.networking.k8s.io"},
	{"certificates.cert-manager.io", "issuers.cert-manager.io"},
	{"externalsecrets.external-secrets.io", "secretstores.external-secrets.io"},
	{"resourceclaims.resource.k8s.io", "resourceclaimtemplates.resource.k8s.io"},
	{"localqueues.kueue.x-k8s.io", "workloads.kueue.x-k8s.io"},
	{"clusterqueues.kueue.x-k8s.io", "resourceflavors.kueue.x-k8s.io", "admissionchecks.kueue.x-k8s.io"},
	{"scaledobjects.keda.sh", "scaledjobs.keda.sh", "triggerauthentications.keda.sh"},
	{"servicemonitors.monitoring.coreos.com", "podmonitors.monitoring.coreos.com", "prometheusrules.monitoring.coreos.com"},
}

// kinds gives the kind of each type a group reads, by which the items of the one list kubectl prints are told apart.
var kinds = map[string]string{
	"events": "Event", "services": "Service", "endpointslices.discovery.k8s.io": "EndpointSlice",
	"ingresses.networking.k8s.io": "Ingress", "deployments.apps": "Deployment", "replicasets.apps": "ReplicaSet",
	"statefulsets.apps": "StatefulSet", "daemonsets.apps": "DaemonSet", "jobs.batch": "Job", "cronjobs.batch": "CronJob",
	"horizontalpodautoscalers.autoscaling": "HorizontalPodAutoscaler", "poddisruptionbudgets.policy": "PodDisruptionBudget",
	"persistentvolumeclaims": "PersistentVolumeClaim", "networkpolicies.networking.k8s.io": "NetworkPolicy",
	"resourcequotas": "ResourceQuota", "serviceaccounts": "ServiceAccount",
	"roles.rbac.authorization.k8s.io": "Role", "rolebindings.rbac.authorization.k8s.io": "RoleBinding",
	"nodes": "Node", "persistentvolumes": "PersistentVolume", "namespaces": "Namespace",
	"storageclasses.storage.k8s.io": "StorageClass", "ingressclasses.networking.k8s.io": "IngressClass",
	"runtimeclasses.node.k8s.io": "RuntimeClass", "priorityclasses.scheduling.k8s.io": "PriorityClass",
	"gateways.gateway.networking.k8s.io": "Gateway", "httproutes.gateway.networking.k8s.io": "HTTPRoute",
	"referencegrants.gateway.networking.k8s.io": "ReferenceGrant",
	"certificates.cert-manager.io":              "Certificate", "issuers.cert-manager.io": "Issuer",
	"externalsecrets.external-secrets.io": "ExternalSecret", "secretstores.external-secrets.io": "SecretStore",
	"resourceclaims.resource.k8s.io": "ResourceClaim", "resourceclaimtemplates.resource.k8s.io": "ResourceClaimTemplate",
	"localqueues.kueue.x-k8s.io": "LocalQueue", "workloads.kueue.x-k8s.io": "Workload",
	"clusterqueues.kueue.x-k8s.io": "ClusterQueue", "resourceflavors.kueue.x-k8s.io": "ResourceFlavor",
	"admissionchecks.kueue.x-k8s.io": "AdmissionCheck",
	"scaledobjects.keda.sh":          "ScaledObject", "scaledjobs.keda.sh": "ScaledJob", "triggerauthentications.keda.sh": "TriggerAuthentication",
	"servicemonitors.monitoring.coreos.com": "ServiceMonitor", "podmonitors.monitoring.coreos.com": "PodMonitor",
	"prometheusrules.monitoring.coreos.com": "PrometheusRule",
}

// grouped is a Runner that answers `get TYPE -o json SCOPE` from one read of the type's whole group, made when the
// first of the group is asked for, and runs every other command as it is. It also holds the commands that run at once
// to maxParallel, so that a read which waits for its group takes no place.
type grouped struct {
	r    Runner
	sem  chan struct{}
	mu   sync.Mutex
	read map[string]*groupRead
}

type groupRead struct {
	once  sync.Once
	lists map[string][]byte // by type; nil when the group could not be read as one
	err   error             // why not
}

func newGrouped(r Runner) *grouped {
	return &grouped{r: r, sem: make(chan struct{}, maxParallel), read: map[string]*groupRead{}}
}

func (g *grouped) run(ctx context.Context, args ...string) ([]byte, error) {
	g.sem <- struct{}{}
	defer func() { <-g.sem }()
	return g.r.Run(ctx, args...)
}

func (g *grouped) Run(ctx context.Context, args ...string) ([]byte, error) {
	types := groupOf(args)
	if types == nil {
		return g.run(ctx, args...)
	}
	scope := args[4:]
	key := strings.Join(types, ",") + " " + strings.Join(scope, " ")
	g.mu.Lock()
	gr := g.read[key]
	if gr == nil {
		gr = &groupRead{}
		g.read[key] = gr
	}
	g.mu.Unlock()
	gr.once.Do(func() {
		var b []byte
		if b, gr.err = g.run(ctx, append([]string{"get", strings.Join(types, ","), "-o", "json"}, scope...)...); gr.err == nil {
			gr.lists, gr.err = split(b, types)
		}
	})
	if b, ok := gr.lists[args[1]]; ok {
		return b, nil
	}
	// The cluster does not serve this very type: asking for it alone would be told the same.
	if gr.err != nil && notServed(gr.err) && namesType(gr.err, args[1]) {
		return nil, gr.err
	}
	return g.run(ctx, args...)
}

// groupOf returns the group a command's type is read with, or nil for a command that is no plain list of one.
func groupOf(args []string) []string {
	if len(args) < 4 || args[0] != "get" || args[2] != "-o" || args[3] != "json" {
		return nil
	}
	for _, types := range groups {
		for _, t := range types {
			if t == args[1] {
				return types
			}
		}
	}
	return nil
}

// namesType reports whether kubectl's `doesn't have a resource type "scaledobjects" in group "keda.sh"` is about t.
func namesType(err error, t string) bool {
	name, _, _ := strings.Cut(t, ".")
	return strings.Contains(err.Error(), fmt.Sprintf("resource type %q", name)) || strings.Contains(err.Error(), fmt.Sprintf("resource type %q", t))
}

// split takes the one list of several types apart into a list of each. An item of a type that was not asked for means
// the list is not what this expects, and is an error.
func split(b []byte, types []string) (map[string][]byte, error) {
	var l struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	items := make(map[string][]json.RawMessage, len(types))
	for _, raw := range l.Items {
		var is struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
		}
		if err := json.Unmarshal(raw, &is); err != nil {
			return nil, err
		}
		t := typeOf(is.APIVersion, is.Kind, types)
		if t == "" {
			return nil, fmt.Errorf("kubectl get %s: an item is of %s %s", strings.Join(types, ","), is.APIVersion, is.Kind)
		}
		items[t] = append(items[t], raw)
	}
	lists := make(map[string][]byte, len(types))
	for _, t := range types {
		list := struct {
			Items []json.RawMessage `json:"items"`
		}{items[t]}
		if list.Items == nil {
			list.Items = []json.RawMessage{}
		}
		out, err := json.Marshal(list)
		if err != nil {
			return nil, err
		}
		lists[t] = out
	}
	return lists, nil
}

func typeOf(apiVersion, kind string, types []string) string {
	group, _, ok := strings.Cut(apiVersion, "/")
	if !ok {
		group = "" // v1, the core group
	}
	for _, t := range types {
		_, of, _ := strings.Cut(t, ".")
		if kinds[t] == kind && (of == group || of == "" && group == "events.k8s.io") {
			return t
		}
	}
	return ""
}
