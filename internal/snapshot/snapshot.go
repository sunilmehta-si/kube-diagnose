// Package snapshot is everything kube-diagnose read from a cluster, in one file. A diagnosis is a pure function of a
// snapshot, so `kube-diagnose record` on one machine and `kube-diagnose --snapshot` on another give the same answer,
// and the tests run on recorded clusters.
package snapshot

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// SchemaVersion changes when a field is renamed or its meaning changes; adding a field does not change it.
const SchemaVersion = 1

// Log is the tail of one container's log, as `kubectl logs` printed it.
type Log struct {
	Pod       kube.Ref `json:"pod"`
	Container string   `json:"container"`
	Previous  bool     `json:"previous"` // the log of the last terminated instance, not the running one
	Lines     []string `json:"lines"`
}

// Gap is something the collector could not read, usually for lack of RBAC permission. A diagnosis that needed it
// says so instead of guessing.
type Gap struct {
	Resource  string `json:"resource"`
	Namespace string `json:"namespace,omitempty"`
	Error     string `json:"error"`
}

type Snapshot struct {
	SchemaVersion int       `json:"schemaVersion"`
	Tool          string    `json:"tool"`
	CollectedAt   time.Time `json:"collectedAt"`
	Context       string    `json:"context,omitempty"`
	ServerVersion string    `json:"serverVersion,omitempty"`
	// Namespaces read; empty means all namespaces.
	Namespaces []string `json:"namespaces,omitempty"`
	Redacted   bool     `json:"redacted,omitempty"`

	Pods           []kube.Pod           `json:"pods"`
	Events         []kube.Event         `json:"events"`
	Nodes          []kube.Node          `json:"nodes"`
	Services       []kube.Service       `json:"services"`
	EndpointSlices []kube.EndpointSlice `json:"endpointSlices"`
	Ingresses      []kube.Ingress       `json:"ingresses"`
	IngressClasses []kube.IngressClass  `json:"ingressClasses"`
	// The Gateway API's objects: empty when the cluster does not serve it, and in snapshots recorded before 0.14.0.
	Gateways        []kube.Gateway        `json:"gateways,omitempty"`
	GatewayClasses  []kube.GatewayClass   `json:"gatewayClasses,omitempty"`
	Routes          []kube.Route          `json:"routes,omitempty"`
	ReferenceGrants []kube.ReferenceGrant `json:"referenceGrants,omitempty"`
	// KueueAPI is "served" when the cluster serves Kueue's API and its LocalQueues were read, "absent" when it does
	// not serve it, and empty when that is not known (snapshots recorded before 0.17.0, or a read that failed).
	KueueAPI    string            `json:"kueueAPI,omitempty"`
	LocalQueues []kube.LocalQueue `json:"localQueues,omitempty"`
	// Kueue's Workloads in the namespace and its ClusterQueues and ResourceFlavors in the cluster, where Kueue is
	// served: empty in snapshots recorded before 0.25.0.
	QueuedWorkloads []kube.QueuedWorkload `json:"queuedWorkloads,omitempty"`
	ClusterQueues   []kube.ClusterQueue   `json:"clusterQueues,omitempty"`
	ResourceFlavors []kube.ResourceFlavor `json:"resourceFlavors,omitempty"`
	// AdmissionChecks are the cluster's Kueue AdmissionChecks: the gates a ClusterQueue adds after quota.
	AdmissionChecks []kube.AdmissionCheck `json:"admissionChecks,omitempty"`
	// KEDA's objects: the namespace's ScaledObjects, ScaledJobs and TriggerAuthentications, and the cluster's
	// ClusterTriggerAuthentications. Empty when the cluster does not serve KEDA's API, and in snapshots recorded
	// before 0.26.0.
	ScaledObjects                 []kube.ScaledObject          `json:"scaledObjects,omitempty"`
	ScaledJobs                    []kube.ScaledJob             `json:"scaledJobs,omitempty"`
	TriggerAuthentications        []kube.TriggerAuthentication `json:"triggerAuthentications,omitempty"`
	ClusterTriggerAuthentications []kube.TriggerAuthentication `json:"clusterTriggerAuthentications,omitempty"`
	// The Prometheus Operator's objects. MonitoringAPI is "served" when the cluster serves them, "absent" when it
	// does not, and empty when that is not known (snapshots recorded before 0.27.0). The monitors and rules are those
	// of the namespaces asked for. MonitoringWide says the Prometheus objects of every namespace were read, not
	// only those of the namespaces asked for: then a monitor that no Prometheus selects is known to be selected by
	// none.
	MonitoringAPI   string                `json:"monitoringAPI,omitempty"`
	MonitoringWide  bool                  `json:"monitoringWide,omitempty"`
	Prometheuses    []kube.Prometheus     `json:"prometheuses,omitempty"`
	ServiceMonitors []kube.ServiceMonitor `json:"serviceMonitors,omitempty"`
	PodMonitors     []kube.PodMonitor     `json:"podMonitors,omitempty"`
	PrometheusRules []kube.PrometheusRule `json:"prometheusRules,omitempty"`
	// OutsideServiceMonitors and OutsidePodMonitors are the monitors of namespaces that were not read which look
	// into the ones that were (namespaceSelector any, or naming one), by name, labels, selector and where they
	// look. They are read only when pods ask by annotation to be scraped and it must be known whether a monitor
	// anywhere selects them; OutsideMonitorsRead says that the read was made.
	OutsideServiceMonitors []kube.ServiceMonitor `json:"outsideServiceMonitors,omitempty"`
	OutsidePodMonitors     []kube.PodMonitor     `json:"outsidePodMonitors,omitempty"`
	OutsideMonitorsRead    bool                  `json:"outsideMonitorsRead,omitempty"`
	// PrometheusAccess is what RBAC grants the Prometheus objects' ServiceAccounts across the cluster; nil when it
	// was not read (no Prometheus, no monitor to judge, or the ClusterRoleBindings may not be listed).
	PrometheusAccess *kube.ClusterAccess `json:"prometheusAccess,omitempty"`
	// BackendTLSPolicies: empty in snapshots recorded before 0.17.0.
	BackendTLSPolicies []kube.BackendTLSPolicy `json:"backendTLSPolicies,omitempty"`
	// cert-manager's and External Secrets Operator's objects: empty when the cluster does not serve them, and in
	// snapshots recorded before 0.22.0. The issuers and stores are kept by name and readiness.
	Certificates        []kube.Certificate    `json:"certificates,omitempty"`
	Issuers             []kube.Provider       `json:"issuers,omitempty"`
	ClusterIssuers      []kube.Provider       `json:"clusterIssuers,omitempty"`
	ExternalSecrets     []kube.ExternalSecret `json:"externalSecrets,omitempty"`
	SecretStores        []kube.Provider       `json:"secretStores,omitempty"`
	ClusterSecretStores []kube.Provider       `json:"clusterSecretStores,omitempty"`
	// Dynamic resource allocation's objects (resource.k8s.io). ResourceAllocationRead says they were read: the
	// cluster serves the API, and the snapshot was recorded by 0.15.0 or later.
	ResourceAllocationRead bool                           `json:"resourceAllocationRead,omitempty"`
	ResourceClaims         []kube.ResourceClaim           `json:"resourceClaims,omitempty"`
	ResourceClaimTemplates []kube.ResourceClaimTemplate   `json:"resourceClaimTemplates,omitempty"`
	DeviceClasses          []kube.DeviceClass             `json:"deviceClasses,omitempty"`
	ResourceSlices         []kube.ResourceSlice           `json:"resourceSlices,omitempty"`
	Workloads              []kube.Workload                `json:"workloads"`
	Jobs                   []kube.Job                     `json:"jobs"`
	CronJobs               []kube.CronJob                 `json:"cronJobs"`
	HPAs                   []kube.HorizontalPodAutoscaler `json:"horizontalPodAutoscalers"`
	PDBs                   []kube.PodDisruptionBudget     `json:"podDisruptionBudgets"`
	PVCs                   []kube.PersistentVolumeClaim   `json:"persistentVolumeClaims"`
	PVs                    []kube.PersistentVolume        `json:"persistentVolumes"`
	// NamespaceObjects holds the name and labels of every namespace of the cluster, read to judge namespace
	// selectors; empty in snapshots recorded before 0.12.0 and when namespaces could not be listed.
	NamespaceObjects []kube.Namespace    `json:"namespaceObjects,omitempty"`
	StorageClasses   []kube.StorageClass `json:"storageClasses"`
	// RuntimeClasses of the cluster; empty in snapshots recorded before 0.16.0.
	RuntimeClasses []kube.RuntimeClass `json:"runtimeClasses,omitempty"`
	// PriorityClasses of the cluster, their names and values; empty in snapshots recorded before 0.18.0.
	PriorityClasses []kube.PriorityClass  `json:"priorityClasses,omitempty"`
	NetworkPolicies []kube.NetworkPolicy  `json:"networkPolicies"`
	ResourceQuotas  []kube.ResourceQuota  `json:"resourceQuotas"`
	ServiceAccounts []kube.ServiceAccount `json:"serviceAccounts"`
	// Roles and RoleBindings of the namespaces read, and the names of the cluster's ClusterRoles (a RoleBinding may
	// grant one); all empty in snapshots recorded before 0.12.0.
	Roles        []kube.Role        `json:"roles,omitempty"`
	RoleBindings []kube.RoleBinding `json:"roleBindings,omitempty"`
	ClusterRoles []string           `json:"clusterRoles,omitempty"`
	ConfigMaps   []kube.KeySet      `json:"configMaps"`
	Secrets      []kube.KeySet      `json:"secrets"`
	Logs         []Log              `json:"logs"`
	Gaps         []Gap              `json:"gaps,omitempty"`
}

// Read loads a snapshot written by Write; a name ending in .gz is gunzipped.
func Read(path string) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		defer gz.Close()
		r = gz
	}
	return Decode(r)
}

// Decode reads a snapshot from JSON.
func Decode(r io.Reader) (*Snapshot, error) {
	var s Snapshot
	dec := json.NewDecoder(r)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("not a kube-diagnose snapshot: %w", err)
	}
	if s.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("snapshot schema %d; this kube-diagnose reads schema %d", s.SchemaVersion, SchemaVersion)
	}
	return &s, nil
}

// Write saves the snapshot as indented JSON, gzipped when the name ends in .gz. The file is readable by the owner
// only: it holds object names, labels and log lines.
func Write(path string, s *Snapshot) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	// The mode above applies only to a new file: one that existed keeps its own, often readable by everyone.
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	var w io.Writer = f
	var gz *gzip.Writer
	if strings.HasSuffix(path, ".gz") {
		gz = gzip.NewWriter(f)
		w = gz
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", " ")
	err = enc.Encode(s)
	if gz != nil {
		if cerr := gz.Close(); err == nil {
			err = cerr
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
