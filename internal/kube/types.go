// Package kube holds the parts of Kubernetes objects that kube-diagnose reads, decoded from `kubectl get -o json`.
// Only the fields a rule uses are declared; everything else in the API response is ignored.
package kube

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Ref names one object. Namespace is empty for cluster-scoped kinds.
type Ref struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

func (r Ref) String() string {
	if r.Namespace == "" {
		return r.Kind + " " + r.Name
	}
	return r.Kind + " " + r.Namespace + "/" + r.Name
}

type OwnerReference struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller *bool  `json:"controller,omitempty"`
}

type ObjectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	OwnerReferences   []OwnerReference  `json:"ownerReferences,omitempty"`
	CreationTimestamp time.Time         `json:"creationTimestamp"`
	DeletionTimestamp *time.Time        `json:"deletionTimestamp,omitempty"`
	// Finalizers must all be removed before a deleted object goes away.
	Finalizers []string `json:"finalizers,omitempty"`
}

// LastApplied is the annotation kubectl apply keeps on an object: a copy of the whole manifest as it was applied.
const LastApplied = "kubectl.kubernetes.io/last-applied-configuration"

// UnmarshalJSON reads an object's metadata and leaves out kubectl's last-applied-configuration annotation: no rule
// reads it, it repeats the object's spec, and a snapshot should not hold a second copy of every manifest.
func (m *ObjectMeta) UnmarshalJSON(b []byte) error {
	type plain ObjectMeta
	if err := json.Unmarshal(b, (*plain)(m)); err != nil {
		return err
	}
	delete(m.Annotations, LastApplied)
	if len(m.Annotations) == 0 {
		m.Annotations = nil
	}
	return nil
}

// Controller returns the owner that controls the object, if any.
func (m ObjectMeta) Controller() (OwnerReference, bool) {
	for _, o := range m.OwnerReferences {
		if o.Controller != nil && *o.Controller {
			return o, true
		}
	}
	return OwnerReference{}, false
}

type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	Message            string    `json:"message,omitempty"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

// FindCondition returns the condition of the given type.
func FindCondition(cs []Condition, typ string) (Condition, bool) {
	for _, c := range cs {
		if c.Type == typ {
			return c, true
		}
	}
	return Condition{}, false
}

// IntOrString is a port or a named port, as the API writes it: a JSON number or a string.
type IntOrString struct {
	Int    int32
	Str    string
	IsName bool
}

func (v *IntOrString) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if n, err := strconv.Atoi(s); err == nil {
			v.Int = int32(n)
			return nil
		}
		v.Str, v.IsName = s, true
		return nil
	}
	return json.Unmarshal(b, &v.Int)
}

func (v IntOrString) MarshalJSON() ([]byte, error) {
	if v.IsName {
		return json.Marshal(v.Str)
	}
	return json.Marshal(v.Int)
}

func (v IntOrString) String() string {
	if v.IsName {
		return v.Str
	}
	return strconv.Itoa(int(v.Int))
}

type LabelSelectorRequirement struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"`
	Values   []string `json:"values,omitempty"`
}

type LabelSelector struct {
	MatchLabels      map[string]string          `json:"matchLabels,omitempty"`
	MatchExpressions []LabelSelectorRequirement `json:"matchExpressions,omitempty"`
}

// ---- Pods ----

type ContainerPort struct {
	Name          string `json:"name,omitempty"`
	ContainerPort int32  `json:"containerPort"`
	HostPort      int32  `json:"hostPort,omitempty"`
	Protocol      string `json:"protocol,omitempty"`
}

type KeyRef struct {
	Name     string `json:"name"`
	Key      string `json:"key"`
	Optional *bool  `json:"optional,omitempty"`
}

type EnvVarSource struct {
	ConfigMapKeyRef *KeyRef `json:"configMapKeyRef,omitempty"`
	SecretKeyRef    *KeyRef `json:"secretKeyRef,omitempty"`
	// FieldRef is the downward API: a field of the pod, metadata.labels['version'] for one.
	FieldRef *struct {
		FieldPath string `json:"fieldPath"`
	} `json:"fieldRef,omitempty"`
}

type EnvVar struct {
	Name      string        `json:"name"`
	Value     string        `json:"value,omitempty"`
	ValueFrom *EnvVarSource `json:"valueFrom,omitempty"`
}

type NameRef struct {
	Name     string `json:"name"`
	Optional *bool  `json:"optional,omitempty"`
}

type EnvFromSource struct {
	// Prefix is put before each key's name to make the variable's name.
	Prefix       string   `json:"prefix,omitempty"`
	ConfigMapRef *NameRef `json:"configMapRef,omitempty"`
	SecretRef    *NameRef `json:"secretRef,omitempty"`
}

type Resources struct {
	Requests map[string]string `json:"requests,omitempty"`
	Limits   map[string]string `json:"limits,omitempty"`
}

// quantity reads a resource quantity as text. The API server writes a built-in object's quantities as strings, but
// keeps a custom resource as its author wrote it, so the pod template of a KEDA ScaledJob (cpu: 1) and a Kueue
// ClusterQueue's quota (nominalQuota: 9) hold bare numbers.
type quantity string

func (q *quantity) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && (b[0] == '-' || b[0] >= '0' && b[0] <= '9') {
		*q = quantity(b)
		return nil
	}
	return json.Unmarshal(b, (*string)(q))
}

func quantities(m map[string]quantity) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = string(v)
	}
	return out
}

// UnmarshalJSON reads requests and limits whose quantities are strings or bare numbers.
func (r *Resources) UnmarshalJSON(b []byte) error {
	var raw struct {
		Requests map[string]quantity `json:"requests"`
		Limits   map[string]quantity `json:"limits"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	r.Requests, r.Limits = quantities(raw.Requests), quantities(raw.Limits)
	return nil
}

type HTTPGetAction struct {
	// Host is the address the kubelet connects to; empty means the pod's IP.
	Host   string      `json:"host,omitempty"`
	Path   string      `json:"path,omitempty"`
	Port   IntOrString `json:"port"`
	Scheme string      `json:"scheme,omitempty"`
}

type TCPSocketAction struct {
	// Host is the address the kubelet connects to; empty means the pod's IP.
	Host string      `json:"host,omitempty"`
	Port IntOrString `json:"port"`
}

// GRPCAction calls the gRPC health service (grpc.health.v1.Health) on a port of the container.
type GRPCAction struct {
	Port    int32   `json:"port"`
	Service *string `json:"service,omitempty"`
}

type ExecAction struct {
	Command []string `json:"command,omitempty"`
}

type Probe struct {
	HTTPGet             *HTTPGetAction   `json:"httpGet,omitempty"`
	TCPSocket           *TCPSocketAction `json:"tcpSocket,omitempty"`
	Exec                *ExecAction      `json:"exec,omitempty"`
	GRPC                *GRPCAction      `json:"grpc,omitempty"`
	InitialDelaySeconds int32            `json:"initialDelaySeconds,omitempty"`
	PeriodSeconds       int32            `json:"periodSeconds,omitempty"`
	TimeoutSeconds      int32            `json:"timeoutSeconds,omitempty"`
	FailureThreshold    int32            `json:"failureThreshold,omitempty"`
}

type LifecycleHandler struct {
	Exec    *ExecAction    `json:"exec,omitempty"`
	HTTPGet *HTTPGetAction `json:"httpGet,omitempty"`
	// Sleep pauses for a number of seconds, without a command in the image.
	Sleep *struct {
		Seconds int64 `json:"seconds"`
	} `json:"sleep,omitempty"`
}

type Lifecycle struct {
	PostStart *LifecycleHandler `json:"postStart,omitempty"`
	PreStop   *LifecycleHandler `json:"preStop,omitempty"`
}

type SecurityContext struct {
	// Privileged runs the container with the node's devices and without the kernel's confinement; an init container
	// that writes a node-wide sysctl needs it.
	Privileged             *bool  `json:"privileged,omitempty"`
	ReadOnlyRootFilesystem *bool  `json:"readOnlyRootFilesystem,omitempty"`
	RunAsNonRoot           *bool  `json:"runAsNonRoot,omitempty"`
	RunAsUser              *int64 `json:"runAsUser,omitempty"`
	RunAsGroup             *int64 `json:"runAsGroup,omitempty"`
	// Capabilities adds to or drops from the Linux capabilities the runtime grants a container by default.
	Capabilities *Capabilities `json:"capabilities,omitempty"`
	// AppArmorProfile confines the container: RuntimeDefault, Unconfined, or Localhost with a profile loaded on the
	// node.
	AppArmorProfile *AppArmorProfile `json:"appArmorProfile,omitempty"`
}

type AppArmorProfile struct {
	Type             string `json:"type"`
	LocalhostProfile string `json:"localhostProfile,omitempty"`
}

// Capabilities lists Linux capabilities by name, without the CAP_ prefix; ALL names every one.
type Capabilities struct {
	Add  []string `json:"add,omitempty"`
	Drop []string `json:"drop,omitempty"`
}

// PodSecurityContext holds the pod-wide user and group settings; a container's own securityContext overrides them.
type PodSecurityContext struct {
	RunAsUser  *int64 `json:"runAsUser,omitempty"`
	RunAsGroup *int64 `json:"runAsGroup,omitempty"`
	FSGroup    *int64 `json:"fsGroup,omitempty"`
	// AppArmorProfile is every container's, unless a container sets its own.
	AppArmorProfile *AppArmorProfile `json:"appArmorProfile,omitempty"`
	// Sysctls set kernel parameters of the pod's namespaces, net.ipv4.ip_unprivileged_port_start for one.
	Sysctls []Sysctl `json:"sysctls,omitempty"`
}

type Sysctl struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// VolumeMount places a pod volume in a container's filesystem.
type VolumeMount struct {
	Name      string `json:"name"`
	MountPath string `json:"mountPath"`
	SubPath   string `json:"subPath,omitempty"`
	// SubPathExpr is a subPath with $(VAR) of the container's env in it.
	SubPathExpr string `json:"subPathExpr,omitempty"`
	ReadOnly    bool   `json:"readOnly,omitempty"`
}

type Container struct {
	Name            string   `json:"name"`
	Image           string   `json:"image"`
	ImagePullPolicy string   `json:"imagePullPolicy,omitempty"`
	Command         []string `json:"command,omitempty"`
	Args            []string `json:"args,omitempty"`
	// WorkingDir replaces the image's WORKDIR.
	WorkingDir string `json:"workingDir,omitempty"`
	// Stdin and TTY keep a shell open, as kubectl run -it does.
	Stdin           bool             `json:"stdin,omitempty"`
	TTY             bool             `json:"tty,omitempty"`
	Ports           []ContainerPort  `json:"ports,omitempty"`
	Env             []EnvVar         `json:"env,omitempty"`
	EnvFrom         []EnvFromSource  `json:"envFrom,omitempty"`
	Resources       Resources        `json:"resources,omitempty"`
	LivenessProbe   *Probe           `json:"livenessProbe,omitempty"`
	ReadinessProbe  *Probe           `json:"readinessProbe,omitempty"`
	StartupProbe    *Probe           `json:"startupProbe,omitempty"`
	SecurityContext *SecurityContext `json:"securityContext,omitempty"`
	Lifecycle       *Lifecycle       `json:"lifecycle,omitempty"`
	VolumeMounts    []VolumeMount    `json:"volumeMounts,omitempty"`
	// RestartPolicy is Always on a sidecar: an init container that keeps running beside the app containers.
	RestartPolicy string `json:"restartPolicy,omitempty"`
}

type KeyToPath struct {
	Key  string `json:"key"`
	Path string `json:"path,omitempty"`
	Mode *int32 `json:"mode,omitempty"`
}

type ConfigMapVolumeSource struct {
	Name        string      `json:"name"`
	Items       []KeyToPath `json:"items,omitempty"`
	Optional    *bool       `json:"optional,omitempty"`
	DefaultMode *int32      `json:"defaultMode,omitempty"`
}

type SecretVolumeSource struct {
	SecretName  string      `json:"secretName"`
	Items       []KeyToPath `json:"items,omitempty"`
	Optional    *bool       `json:"optional,omitempty"`
	DefaultMode *int32      `json:"defaultMode,omitempty"`
}

type HostPathVolumeSource struct {
	Path string `json:"path"`
	Type string `json:"type,omitempty"`
}

type EmptyDirVolumeSource struct {
	Medium    string `json:"medium,omitempty"`
	SizeLimit string `json:"sizeLimit,omitempty"`
}

type PVCVolumeSource struct {
	ClaimName string `json:"claimName"`
}

type ProjectedSource struct {
	ConfigMap *ConfigMapVolumeSource `json:"configMap,omitempty"`
	Secret    *struct {
		Name     string      `json:"name"`
		Items    []KeyToPath `json:"items,omitempty"`
		Optional *bool       `json:"optional,omitempty"`
	} `json:"secret,omitempty"`
	// The other sources put files of their own in the volume; only that they are there matters here.
	DownwardAPI *struct{} `json:"downwardAPI,omitempty"`
	// ServiceAccountToken is a token minted for the audience named (the API server's own when empty), at path.
	ServiceAccountToken *struct {
		Audience string `json:"audience,omitempty"`
		Path     string `json:"path"`
	} `json:"serviceAccountToken,omitempty"`
	ClusterTrustBundle *struct{} `json:"clusterTrustBundle,omitempty"`
}

type ProjectedVolumeSource struct {
	Sources     []ProjectedSource `json:"sources,omitempty"`
	DefaultMode *int32            `json:"defaultMode,omitempty"`
}

type Volume struct {
	Name                  string                 `json:"name"`
	ConfigMap             *ConfigMapVolumeSource `json:"configMap,omitempty"`
	Secret                *SecretVolumeSource    `json:"secret,omitempty"`
	PersistentVolumeClaim *PVCVolumeSource       `json:"persistentVolumeClaim,omitempty"`
	Projected             *ProjectedVolumeSource `json:"projected,omitempty"`
	HostPath              *HostPathVolumeSource  `json:"hostPath,omitempty"`
	EmptyDir              *EmptyDirVolumeSource  `json:"emptyDir,omitempty"`
	DownwardAPI           *struct{}              `json:"downwardAPI,omitempty"`
}

type Toleration struct {
	Key      string `json:"key,omitempty"`
	Operator string `json:"operator,omitempty"`
	Value    string `json:"value,omitempty"`
	Effect   string `json:"effect,omitempty"`
}

type LocalObjectReference struct {
	Name string `json:"name"`
}

type PodSpec struct {
	// Resources are pod-level requests and limits (PodLevelResources), shared by all the pod's containers.
	Resources   *Resources `json:"resources,omitempty"`
	NodeName    string     `json:"nodeName,omitempty"`
	HostNetwork bool       `json:"hostNetwork,omitempty"`
	DNSPolicy   string     `json:"dnsPolicy,omitempty"`
	// DNSConfig adds to the pod's resolv.conf; with dnsPolicy None it is all of it.
	DNSConfig *struct {
		Nameservers []string `json:"nameservers,omitempty"`
		Searches    []string `json:"searches,omitempty"`
	} `json:"dnsConfig,omitempty"`
	// HostAliases are lines the kubelet writes into the pod's /etc/hosts, which the resolver reads before DNS.
	HostAliases []struct {
		IP        string   `json:"ip"`
		Hostnames []string `json:"hostnames,omitempty"`
	} `json:"hostAliases,omitempty"`
	SecurityContext    *PodSecurityContext    `json:"securityContext,omitempty"`
	SchedulerName      string                 `json:"schedulerName,omitempty"`
	NodeSelector       map[string]string      `json:"nodeSelector,omitempty"`
	ServiceAccountName string                 `json:"serviceAccountName,omitempty"`
	InitContainers     []Container            `json:"initContainers,omitempty"`
	Containers         []Container            `json:"containers"`
	Volumes            []Volume               `json:"volumes,omitempty"`
	Tolerations        []Toleration           `json:"tolerations,omitempty"`
	ImagePullSecrets   []LocalObjectReference `json:"imagePullSecrets,omitempty"`
	Affinity           json.RawMessage        `json:"affinity,omitempty"`
	PriorityClassName  string                 `json:"priorityClassName,omitempty"`
	// TopologySpreadConstraints spread the pods a selector picks over the domains a node label names: nodes,
	// zones, racks.
	TopologySpreadConstraints []TopologySpreadConstraint `json:"topologySpreadConstraints,omitempty"`
	// OS says which operating system the pod's containers are built for; the kubelet refuses a pod for another OS.
	OS *struct {
		Name string `json:"name"`
	} `json:"os,omitempty"`
	// TerminationGracePeriodSeconds is how long the kubelet waits, preStop hooks included, before it kills the
	// containers of a pod being deleted; 30 when unset.
	TerminationGracePeriodSeconds *int64 `json:"terminationGracePeriodSeconds,omitempty"`
	// RuntimeClassName names the RuntimeClass whose handler the node's container runtime runs the pod with.
	RuntimeClassName string `json:"runtimeClassName,omitempty"`
	// AutomountServiceAccountToken false leaves the ServiceAccount token out of the pod's containers.
	AutomountServiceAccountToken *bool `json:"automountServiceAccountToken,omitempty"`
	// EnableServiceLinks false keeps the kubelet from giving containers a set of variables for each Service of
	// the namespace (FOO_SERVICE_HOST, FOO_PORT and so on); they are added when it is unset.
	EnableServiceLinks *bool `json:"enableServiceLinks,omitempty"`
	// ReadinessGates are extra conditions, set by a controller, that must be True for the pod to be Ready.
	ReadinessGates []PodReadinessGate `json:"readinessGates,omitempty"`
	// SchedulingGates hold the pod back from the scheduler until whatever set each gate removes it.
	SchedulingGates []SchedulingGate `json:"schedulingGates,omitempty"`
	// Hostname and Subdomain give the pod the DNS name hostname.subdomain.namespace.svc, which exists only while a
	// headless Service named subdomain selects the pod.
	Hostname  string `json:"hostname,omitempty"`
	Subdomain string `json:"subdomain,omitempty"`
	// ActiveDeadlineSeconds is how long the kubelet lets the pod run, from its start, before it stops it.
	ActiveDeadlineSeconds *int64 `json:"activeDeadlineSeconds,omitempty"`
	// ResourceClaims are the devices the pod asks for through dynamic resource allocation: each names a
	// ResourceClaim, or a ResourceClaimTemplate from which a claim is made for the pod.
	ResourceClaims []PodResourceClaim `json:"resourceClaims,omitempty"`
}

// PodResourceClaim is one entry of a pod's resourceClaims: exactly one of the two names is set.
type PodResourceClaim struct {
	Name                      string `json:"name"`
	ResourceClaimName         string `json:"resourceClaimName,omitempty"`
	ResourceClaimTemplateName string `json:"resourceClaimTemplateName,omitempty"`
}

type PodReadinessGate struct {
	ConditionType string `json:"conditionType"`
}

type SchedulingGate struct {
	Name string `json:"name"`
}

type ContainerStateWaiting struct {
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
}

type ContainerStateRunning struct {
	StartedAt time.Time `json:"startedAt"`
}

type ContainerStateTerminated struct {
	ExitCode   int32     `json:"exitCode"`
	Signal     int32     `json:"signal,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Message    string    `json:"message,omitempty"`
	StartedAt  time.Time `json:"startedAt"`
	FinishedAt time.Time `json:"finishedAt"`
}

type ContainerState struct {
	Waiting    *ContainerStateWaiting    `json:"waiting,omitempty"`
	Running    *ContainerStateRunning    `json:"running,omitempty"`
	Terminated *ContainerStateTerminated `json:"terminated,omitempty"`
}

type ContainerStatus struct {
	Name                 string         `json:"name"`
	Ready                bool           `json:"ready"`
	Started              *bool          `json:"started,omitempty"`
	RestartCount         int32          `json:"restartCount"`
	Image                string         `json:"image"`
	State                ContainerState `json:"state"`
	LastTerminationState ContainerState `json:"lastState"`
}

type PodStatus struct {
	Phase                 string            `json:"phase,omitempty"`
	Reason                string            `json:"reason,omitempty"`
	Message               string            `json:"message,omitempty"`
	Conditions            []Condition       `json:"conditions,omitempty"`
	InitContainerStatuses []ContainerStatus `json:"initContainerStatuses,omitempty"`
	ContainerStatuses     []ContainerStatus `json:"containerStatuses,omitempty"`
	StartTime             *time.Time        `json:"startTime,omitempty"`
	// PodIP is the pod's address, which a probe without host connects to.
	PodIP string `json:"podIP,omitempty"`
	// ResourceClaimStatuses name the claims made for the pod from its ResourceClaimTemplates.
	ResourceClaimStatuses []struct {
		Name              string `json:"name"`
		ResourceClaimName string `json:"resourceClaimName,omitempty"`
	} `json:"resourceClaimStatuses,omitempty"`
}

type Pod struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     PodSpec    `json:"spec"`
	Status   PodStatus  `json:"status"`
}

func (p Pod) Ref() Ref {
	return Ref{Kind: "Pod", Namespace: p.Metadata.Namespace, Name: p.Metadata.Name}
}

// IsSidecar reports whether the named container is a sidecar: an init container with restartPolicy Always, which
// starts before the app containers and keeps running beside them instead of finishing.
func (p Pod) IsSidecar(name string) bool {
	for _, c := range p.Spec.InitContainers {
		if c.Name == name {
			return c.RestartPolicy == "Always"
		}
	}
	return false
}

// Mount is a path's place in a container's filesystem: the volume mount it is under and the volume behind it.
type Mount struct {
	VolumeMount
	Volume Volume
	// Rel is the path below the mount point, without a leading slash; empty when the path is the mount point.
	Rel string
}

// InVolume is the path's place inside the volume: the mount's subPath, then the path below the mount point. A
// ConfigMap mounted with subPath run.sh at /scripts/run.sh holds the file as key run.sh, though Rel is empty.
func (m Mount) InVolume() string {
	if m.SubPath == "" {
		return m.Rel
	}
	return strings.TrimSuffix(strings.TrimSuffix(m.SubPath, "/")+"/"+m.Rel, "/")
}

// Key is the first part of the path inside the volume: the key of a ConfigMap or Secret, or the item's path.
func (m Mount) Key() string {
	return strings.SplitN(m.InVolume(), "/", 2)[0]
}

// MountAt finds the volume mount of the named container that holds path: the one with the longest mount path that
// is the path or one of its parent directories.
func (p Pod) MountAt(container, path string) (Mount, bool) {
	var best Mount
	found := false
	for _, c := range append(append([]Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
		if c.Name != container {
			continue
		}
		for _, m := range c.VolumeMounts {
			mp := strings.TrimRight(m.MountPath, "/")
			if path != mp && !strings.HasPrefix(path, mp+"/") || found && len(mp) <= len(strings.TrimRight(best.MountPath, "/")) {
				continue
			}
			for _, v := range p.Spec.Volumes {
				if v.Name == m.Name {
					best, found = Mount{VolumeMount: m, Volume: v, Rel: strings.TrimPrefix(strings.TrimPrefix(path, mp), "/")}, true
				}
			}
		}
	}
	return best, found
}

// Source names what a volume is: "ConfigMap app-config", "emptyDir", "hostPath /var/lib/x" and so on.
func (v Volume) Source() string {
	switch {
	case v.ConfigMap != nil:
		return "ConfigMap " + v.ConfigMap.Name
	case v.Secret != nil:
		return "Secret " + v.Secret.SecretName
	case v.PersistentVolumeClaim != nil:
		return "PersistentVolumeClaim " + v.PersistentVolumeClaim.ClaimName
	case v.Projected != nil:
		return "projected volume"
	case v.HostPath != nil:
		return "hostPath " + v.HostPath.Path
	case v.EmptyDir != nil:
		return "emptyDir"
	case v.DownwardAPI != nil:
		return "downwardAPI volume"
	}
	return "volume"
}

// AlwaysReadOnly reports whether the kubelet mounts the volume read-only whatever the mount says: ConfigMap, Secret,
// projected and downward API volumes are.
func (v Volume) AlwaysReadOnly() bool {
	return v.ConfigMap != nil || v.Secret != nil || v.Projected != nil || v.DownwardAPI != nil
}

// RunAsUser is the user ID the named container runs as when the pod or container sets one; the container's own
// setting wins.
func (p Pod) RunAsUser(container string) (int64, bool) {
	for _, c := range append(append([]Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
		if c.Name == container && c.SecurityContext != nil && c.SecurityContext.RunAsUser != nil {
			return *c.SecurityContext.RunAsUser, true
		}
	}
	if p.Spec.SecurityContext != nil && p.Spec.SecurityContext.RunAsUser != nil {
		return *p.Spec.SecurityContext.RunAsUser, true
	}
	return 0, false
}

// Ready reports whether the pod's Ready condition is True.
func (p Pod) Ready() bool {
	c, ok := FindCondition(p.Status.Conditions, "Ready")
	return ok && c.Status == "True"
}

// ---- Events ----

type EventSeries struct {
	Count            int32     `json:"count"`
	LastObservedTime time.Time `json:"lastObservedTime"`
}

type Event struct {
	Metadata       ObjectMeta `json:"metadata"`
	InvolvedObject struct {
		Kind      string `json:"kind"`
		Namespace string `json:"namespace,omitempty"`
		Name      string `json:"name"`
		UID       string `json:"uid,omitempty"`
		FieldPath string `json:"fieldPath,omitempty"`
	} `json:"involvedObject"`
	Reason         string       `json:"reason,omitempty"`
	Message        string       `json:"message,omitempty"`
	Type           string       `json:"type,omitempty"`
	Count          int32        `json:"count,omitempty"`
	FirstTimestamp *time.Time   `json:"firstTimestamp,omitempty"`
	LastTimestamp  *time.Time   `json:"lastTimestamp,omitempty"`
	EventTime      *time.Time   `json:"eventTime,omitempty"`
	Series         *EventSeries `json:"series,omitempty"`
}

// Last is when the event was last seen, from whichever timestamp the reporter filled in.
func (e Event) Last() time.Time {
	switch {
	case e.Series != nil && !e.Series.LastObservedTime.IsZero():
		return e.Series.LastObservedTime
	case e.LastTimestamp != nil && !e.LastTimestamp.IsZero():
		return *e.LastTimestamp
	case e.EventTime != nil && !e.EventTime.IsZero():
		return *e.EventTime
	case e.FirstTimestamp != nil:
		return *e.FirstTimestamp
	}
	return e.Metadata.CreationTimestamp
}

// Times is how often the event happened.
func (e Event) Times() int32 {
	if e.Series != nil && e.Series.Count > 0 {
		return e.Series.Count
	}
	if e.Count > 0 {
		return e.Count
	}
	return 1
}

// ---- Nodes ----

type Taint struct {
	Key    string `json:"key"`
	Value  string `json:"value,omitempty"`
	Effect string `json:"effect"`
}

type Node struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Taints        []Taint `json:"taints,omitempty"`
		Unschedulable bool    `json:"unschedulable,omitempty"`
	} `json:"spec"`
	Status struct {
		Conditions  []Condition       `json:"conditions,omitempty"`
		Allocatable map[string]string `json:"allocatable,omitempty"`
		Capacity    map[string]string `json:"capacity,omitempty"`
		// NodeInfo.ContainerRuntimeVersion names the runtime the kubelet uses, such as containerd://2.1.4;
		// KernelVersion the node's Linux kernel, such as 6.19.2-generic.
		NodeInfo struct {
			ContainerRuntimeVersion string `json:"containerRuntimeVersion,omitempty"`
			KernelVersion           string `json:"kernelVersion,omitempty"`
			OSImage                 string `json:"osImage,omitempty"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

// ---- Services and endpoints ----

type ServicePort struct {
	Name       string      `json:"name,omitempty"`
	Port       int32       `json:"port"`
	TargetPort IntOrString `json:"targetPort"`
	Protocol   string      `json:"protocol,omitempty"`
}

type Service struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Type string `json:"type,omitempty"`
		// LoadBalancerClass names the load balancer implementation a LoadBalancer Service is for; with it set, the
		// cluster's default implementation leaves the Service alone.
		LoadBalancerClass *string           `json:"loadBalancerClass,omitempty"`
		Selector          map[string]string `json:"selector,omitempty"`
		Ports             []ServicePort     `json:"ports,omitempty"`
		ClusterIP         string            `json:"clusterIP,omitempty"`
		ExternalName      string            `json:"externalName,omitempty"`
		// PublishNotReadyAddresses gives pods DNS records before they are ready, which peers that find each other by
		// name while they start need.
		PublishNotReadyAddresses bool `json:"publishNotReadyAddresses,omitempty"`
		// InternalTrafficPolicy Local sends a pod's calls to the Service only to the Service's pods on the caller's
		// node; with none there, kube-proxy drops them.
		InternalTrafficPolicy string `json:"internalTrafficPolicy,omitempty"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []struct {
				IP       string `json:"ip,omitempty"`
				Hostname string `json:"hostname,omitempty"`
			} `json:"ingress,omitempty"`
		} `json:"loadBalancer,omitempty"`
	} `json:"status,omitempty"`
}

func (s Service) Ref() Ref {
	return Ref{Kind: "Service", Namespace: s.Metadata.Namespace, Name: s.Metadata.Name}
}

type EndpointConditions struct {
	Ready       *bool `json:"ready,omitempty"`
	Serving     *bool `json:"serving,omitempty"`
	Terminating *bool `json:"terminating,omitempty"`
}

type Endpoint struct {
	Addresses  []string           `json:"addresses"`
	Conditions EndpointConditions `json:"conditions"`
	TargetRef  *struct {
		Kind      string `json:"kind"`
		Namespace string `json:"namespace,omitempty"`
		Name      string `json:"name"`
	} `json:"targetRef,omitempty"`
}

type EndpointSlice struct {
	Metadata  ObjectMeta `json:"metadata"`
	Endpoints []Endpoint `json:"endpoints"`
	Ports     []struct {
		Name *string `json:"name,omitempty"`
		Port *int32  `json:"port,omitempty"`
	} `json:"ports"`
}

// ServiceName is the Service the slice belongs to.
func (e EndpointSlice) ServiceName() string { return e.Metadata.Labels["kubernetes.io/service-name"] }

type IngressServiceBackend struct {
	Name string `json:"name"`
	Port struct {
		Name   string `json:"name,omitempty"`
		Number int32  `json:"number,omitempty"`
	} `json:"port"`
}

type IngressBackend struct {
	Service *IngressServiceBackend `json:"service,omitempty"`
}

type HTTPIngressPath struct {
	Path     string         `json:"path,omitempty"`
	PathType string         `json:"pathType,omitempty"`
	Backend  IngressBackend `json:"backend"`
}

type IngressRule struct {
	Host string `json:"host,omitempty"`
	HTTP *struct {
		Paths []HTTPIngressPath `json:"paths"`
	} `json:"http,omitempty"`
}

type IngressTLS struct {
	Hosts      []string `json:"hosts,omitempty"`
	SecretName string   `json:"secretName,omitempty"`
}

type Ingress struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		IngressClassName *string         `json:"ingressClassName,omitempty"`
		DefaultBackend   *IngressBackend `json:"defaultBackend,omitempty"`
		Rules            []IngressRule   `json:"rules,omitempty"`
		TLS              []IngressTLS    `json:"tls,omitempty"`
	} `json:"spec"`
}

func (i Ingress) Ref() Ref {
	return Ref{Kind: "Ingress", Namespace: i.Metadata.Namespace, Name: i.Metadata.Name}
}

type IngressClass struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Controller string `json:"controller"`
	} `json:"spec"`
}

// IsDefault reports whether the class is marked as the cluster default.
func (c IngressClass) IsDefault() bool {
	return c.Metadata.Annotations["ingressclass.kubernetes.io/is-default-class"] == "true"
}

// ---- Workloads ----

type PodTemplate struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     PodSpec    `json:"spec"`
}

type WorkloadStatus struct {
	Replicas               int32       `json:"replicas,omitempty"`
	ReadyReplicas          int32       `json:"readyReplicas,omitempty"`
	AvailableReplicas      int32       `json:"availableReplicas,omitempty"`
	UpdatedReplicas        int32       `json:"updatedReplicas,omitempty"`
	UnavailableReplicas    int32       `json:"unavailableReplicas,omitempty"`
	DesiredNumberScheduled int32       `json:"desiredNumberScheduled,omitempty"`
	NumberReady            int32       `json:"numberReady,omitempty"`
	NumberUnavailable      int32       `json:"numberUnavailable,omitempty"`
	Conditions             []Condition `json:"conditions,omitempty"`
	// A StatefulSet's revisions: its pods are of currentRevision until each is replaced by one of updateRevision.
	CurrentRevision string `json:"currentRevision,omitempty"`
	UpdateRevision  string `json:"updateRevision,omitempty"`
	// UpdatedNumberScheduled counts a DaemonSet's pods of its current template.
	UpdatedNumberScheduled int32 `json:"updatedNumberScheduled,omitempty"`
}

// Workload is a Deployment, ReplicaSet, StatefulSet or DaemonSet: the parts they share.
type Workload struct {
	Kind     string     `json:"kind"`
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Replicas *int32         `json:"replicas,omitempty"`
		Selector *LabelSelector `json:"selector,omitempty"`
		Template PodTemplate    `json:"template"`
		// ServiceName is a StatefulSet's governing Service, which gives its pods their DNS names.
		ServiceName string `json:"serviceName,omitempty"`
		// MinReadySeconds is how long a pod must stay ready before it counts as available.
		MinReadySeconds int32 `json:"minReadySeconds,omitempty"`
		// Paused stops a Deployment's rollouts until it is resumed.
		Paused bool `json:"paused,omitempty"`
		// ProgressDeadlineSeconds is how long a Deployment's rollout may go without progress before it is reported
		// as failed (ProgressDeadlineExceeded); 600 when unset.
		ProgressDeadlineSeconds *int32 `json:"progressDeadlineSeconds,omitempty"`
		// PodManagementPolicy is a StatefulSet's: OrderedReady (the default) creates pod n only once pod n-1 is ready.
		PodManagementPolicy string `json:"podManagementPolicy,omitempty"`
		// Strategy is a Deployment's: RollingUpdate (the default) or Recreate, which stops the old pods first.
		Strategy struct {
			Type          string `json:"type,omitempty"`
			RollingUpdate *struct {
				MaxUnavailable *IntOrString `json:"maxUnavailable,omitempty"`
				MaxSurge       *IntOrString `json:"maxSurge,omitempty"`
			} `json:"rollingUpdate,omitempty"`
		} `json:"strategy,omitempty"`
		// UpdateStrategy is a StatefulSet's or DaemonSet's: RollingUpdate (the default) or OnDelete, which replaces
		// a pod with the new template only when the pod is deleted.
		UpdateStrategy struct {
			Type string `json:"type,omitempty"`
			// RollingUpdate.Partition is a StatefulSet's: only pods with an ordinal at or above it get a new template.
			RollingUpdate *struct {
				Partition *int32 `json:"partition,omitempty"`
			} `json:"rollingUpdate,omitempty"`
		} `json:"updateStrategy,omitempty"`
	} `json:"spec"`
	Status WorkloadStatus `json:"status"`
}

func (w Workload) Ref() Ref {
	return Ref{Kind: w.Kind, Namespace: w.Metadata.Namespace, Name: w.Metadata.Name}
}

// Desired is the number of replicas the workload asks for (DaemonSets: the nodes it should run on).
func (w Workload) Desired() int32 {
	if w.Kind == "DaemonSet" {
		return w.Status.DesiredNumberScheduled
	}
	if w.Spec.Replicas == nil {
		return 1
	}
	return *w.Spec.Replicas
}

// Ready is the number of ready replicas.
func (w Workload) Ready() int32 {
	if w.Kind == "DaemonSet" {
		return w.Status.NumberReady
	}
	return w.Status.ReadyReplicas
}

type Job struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		BackoffLimit          *int32 `json:"backoffLimit,omitempty"`
		Completions           *int32 `json:"completions,omitempty"`
		Parallelism           *int32 `json:"parallelism,omitempty"`
		ActiveDeadlineSeconds *int64 `json:"activeDeadlineSeconds,omitempty"`
		Suspend               *bool  `json:"suspend,omitempty"`
		// ManagedBy names the controller that runs the Job; the Job controller (kubernetes.io/job-controller) leaves
		// any other value to that controller.
		ManagedBy string      `json:"managedBy,omitempty"`
		Template  PodTemplate `json:"template"`
		// CompletionMode Indexed gives each pod an index; BackoffLimitPerIndex gives each index its own retries, and
		// MaxFailedIndexes ends the Job early once that many indexes have failed.
		CompletionMode       string `json:"completionMode,omitempty"`
		BackoffLimitPerIndex *int32 `json:"backoffLimitPerIndex,omitempty"`
		MaxFailedIndexes     *int32 `json:"maxFailedIndexes,omitempty"`
	} `json:"spec"`
	Status struct {
		// FailedIndexes lists, as ranges ("1,3-5"), the indexes that used up their retries.
		FailedIndexes *string     `json:"failedIndexes,omitempty"`
		StartTime     *time.Time  `json:"startTime,omitempty"`
		Active        int32       `json:"active,omitempty"`
		Succeeded     int32       `json:"succeeded,omitempty"`
		Failed        int32       `json:"failed,omitempty"`
		Conditions    []Condition `json:"conditions,omitempty"`
	} `json:"status"`
}

func (j Job) Ref() Ref {
	return Ref{Kind: "Job", Namespace: j.Metadata.Namespace, Name: j.Metadata.Name}
}

// CronJob creates a Job on a schedule.
type CronJob struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Schedule          string  `json:"schedule"`
		TimeZone          *string `json:"timeZone,omitempty"`
		ConcurrencyPolicy string  `json:"concurrencyPolicy,omitempty"`
		Suspend           *bool   `json:"suspend,omitempty"`
		// StartingDeadlineSeconds is how late after its scheduled time a run may still start.
		StartingDeadlineSeconds *int64 `json:"startingDeadlineSeconds,omitempty"`
		// FailedJobsHistoryLimit is how many failed Jobs the controller keeps (1 when unset); 0 deletes each at once.
		FailedJobsHistoryLimit *int32 `json:"failedJobsHistoryLimit,omitempty"`
		JobTemplate            struct {
			Spec struct {
				Template PodTemplate `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
	Status struct {
		Active []struct {
			Name string `json:"name"`
		} `json:"active,omitempty"`
		LastScheduleTime   *time.Time `json:"lastScheduleTime,omitempty"`
		LastSuccessfulTime *time.Time `json:"lastSuccessfulTime,omitempty"`
	} `json:"status"`
}

func (c CronJob) Ref() Ref {
	return Ref{Kind: "CronJob", Namespace: c.Metadata.Namespace, Name: c.Metadata.Name}
}

// ---- Autoscaling ----

type HorizontalPodAutoscaler struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		ScaleTargetRef struct {
			APIVersion string `json:"apiVersion,omitempty"`
			Kind       string `json:"kind"`
			Name       string `json:"name"`
		} `json:"scaleTargetRef"`
		MinReplicas *int32 `json:"minReplicas,omitempty"`
		MaxReplicas int32  `json:"maxReplicas"`
		// Metrics are what the HPA scales on; absent in snapshots recorded before 0.19.0.
		Metrics []HPAMetric `json:"metrics,omitempty"`
	} `json:"spec"`
	Status struct {
		CurrentReplicas int32       `json:"currentReplicas,omitempty"`
		DesiredReplicas int32       `json:"desiredReplicas,omitempty"`
		Conditions      []Condition `json:"conditions,omitempty"`
	} `json:"status"`
}

// HPAMetric is one metric of an HPA; of its sources only the one that names a container is kept in full.
type HPAMetric struct {
	Type              string `json:"type"`
	ContainerResource *struct {
		Name      string `json:"name"`
		Container string `json:"container"`
	} `json:"containerResource,omitempty"`
}

func (h HorizontalPodAutoscaler) Ref() Ref {
	return Ref{Kind: "HorizontalPodAutoscaler", Namespace: h.Metadata.Namespace, Name: h.Metadata.Name}
}

type PodDisruptionBudget struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		MinAvailable   *IntOrString   `json:"minAvailable,omitempty"`
		MaxUnavailable *IntOrString   `json:"maxUnavailable,omitempty"`
		Selector       *LabelSelector `json:"selector,omitempty"`
	} `json:"spec"`
	Status struct {
		DisruptionsAllowed int32 `json:"disruptionsAllowed"`
		CurrentHealthy     int32 `json:"currentHealthy"`
		DesiredHealthy     int32 `json:"desiredHealthy"`
		ExpectedPods       int32 `json:"expectedPods"`
	} `json:"status"`
}

func (p PodDisruptionBudget) Ref() Ref {
	return Ref{Kind: "PodDisruptionBudget", Namespace: p.Metadata.Namespace, Name: p.Metadata.Name}
}

// ---- Storage ----

type PersistentVolumeClaim struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		StorageClassName *string  `json:"storageClassName,omitempty"`
		AccessModes      []string `json:"accessModes,omitempty"`
		VolumeName       string   `json:"volumeName,omitempty"`
		// VolumeMode is Filesystem (the default) or Block; a claim binds only to a volume of the same mode.
		VolumeMode string `json:"volumeMode,omitempty"`
		// Selector narrows the PersistentVolumes the claim may bind to by their labels.
		Selector *LabelSelector `json:"selector,omitempty"`
		// DataSource and DataSourceRef name what a new volume is filled from: another claim (a clone) or a
		// VolumeSnapshot. The API keeps the two in step; DataSourceRef may also name another namespace.
		DataSource    *DataSource `json:"dataSource,omitempty"`
		DataSourceRef *DataSource `json:"dataSourceRef,omitempty"`
		Resources     struct {
			Requests map[string]string `json:"requests,omitempty"`
		} `json:"resources,omitempty"`
	} `json:"spec"`
	Status struct {
		Phase      string            `json:"phase,omitempty"`
		Capacity   map[string]string `json:"capacity,omitempty"`
		Conditions []Condition       `json:"conditions,omitempty"`
	} `json:"status"`
}

// DataSource is what a claim's volume is to be filled from.
type DataSource struct {
	APIGroup  *string `json:"apiGroup,omitempty"`
	Kind      string  `json:"kind"`
	Name      string  `json:"name"`
	Namespace *string `json:"namespace,omitempty"`
}

func (p PersistentVolumeClaim) Ref() Ref {
	return Ref{Kind: "PersistentVolumeClaim", Namespace: p.Metadata.Namespace, Name: p.Metadata.Name}
}

type StorageClass struct {
	Metadata          ObjectMeta `json:"metadata"`
	Provisioner       string     `json:"provisioner"`
	VolumeBindingMode string     `json:"volumeBindingMode,omitempty"`
	// AllowVolumeExpansion lets a bound claim of the class be made larger; absent in snapshots recorded before 0.19.0.
	AllowVolumeExpansion *bool `json:"allowVolumeExpansion,omitempty"`
}

// IsDefault reports whether the class is marked as the cluster default.
func (s StorageClass) IsDefault() bool {
	return s.Metadata.Annotations["storageclass.kubernetes.io/is-default-class"] == "true"
}

// ClaimReference is the claim a PersistentVolume is bound or reserved to. UID is set once it binds; a volume whose
// claim was deleted keeps the old UID, which stops a new claim of the same name from binding.
type ClaimReference struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid,omitempty"`
}

type PersistentVolume struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		StorageClassName string            `json:"storageClassName,omitempty"`
		Capacity         map[string]string `json:"capacity,omitempty"`
		AccessModes      []string          `json:"accessModes,omitempty"`
		ClaimRef         *ClaimReference   `json:"claimRef,omitempty"`
		VolumeMode       string            `json:"volumeMode,omitempty"`
		// PersistentVolumeReclaimPolicy says what happens to the volume when its claim is deleted: Retain keeps it,
		// Released, until someone clears its claimRef.
		PersistentVolumeReclaimPolicy string `json:"persistentVolumeReclaimPolicy,omitempty"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase,omitempty"`
	} `json:"status"`
}

// TopologySpreadConstraint keeps the pods its selector picks within maxSkew of each other across the values of a
// node label. With whenUnsatisfiable DoNotSchedule, a node without the label cannot run the pod.
type TopologySpreadConstraint struct {
	MaxSkew           int32          `json:"maxSkew"`
	TopologyKey       string         `json:"topologyKey"`
	WhenUnsatisfiable string         `json:"whenUnsatisfiable"`
	LabelSelector     *LabelSelector `json:"labelSelector,omitempty"`
	MinDomains        *int32         `json:"minDomains,omitempty"`
}

// Namespace is a namespace reduced to its name and labels: what a NetworkPolicy's namespaceSelector is matched
// against. The collector keeps nothing else of it.
type Namespace struct {
	Metadata ObjectMeta `json:"metadata"`
	// Status is kept for a namespace that is being deleted: its conditions say what the deletion waits for.
	Status *NamespaceStatus `json:"status,omitempty"`
}

type NamespaceStatus struct {
	Phase      string      `json:"phase,omitempty"`
	Conditions []Condition `json:"conditions,omitempty"`
}

// ---- Policy and quota ----

type NetworkPolicyPeer struct {
	PodSelector       *LabelSelector `json:"podSelector,omitempty"`
	NamespaceSelector *LabelSelector `json:"namespaceSelector,omitempty"`
	IPBlock           *IPBlock       `json:"ipBlock,omitempty"`
}

// IPBlock admits the addresses of a CIDR block, less the blocks in except.
type IPBlock struct {
	CIDR   string   `json:"cidr"`
	Except []string `json:"except,omitempty"`
}

type NetworkPolicyPort struct {
	// Protocol is TCP, UDP or SCTP: the entry allows that protocol only. The API server fills in TCP when a policy
	// gives none, so it is empty only in a snapshot recorded before kube-diagnose kept it; then it is not known.
	Protocol string       `json:"protocol,omitempty"`
	Port     *IntOrString `json:"port,omitempty"`
	// EndPort makes a numbered port the start of a range that ends here.
	EndPort *int32 `json:"endPort,omitempty"`
}

// Admits reports whether the entry lets a TCP connection through to a pod's port: no port means every port, a name
// is the container port of that name, and a number with endPort is the start of a range.
func (p NetworkPolicyPort) Admits(port int32, name string) bool {
	return p.AdmitsProtocol("TCP", port, name)
}

// AdmitsProtocol is Admits for traffic of the given protocol. An entry whose protocol is not known (an older
// snapshot) is taken to admit any, so that no block is claimed that may not be there.
func (p NetworkPolicyPort) AdmitsProtocol(protocol string, port int32, name string) bool {
	if p.Protocol != "" && p.Protocol != protocol {
		return false
	}
	switch {
	case p.Port == nil:
		return true
	case p.Port.IsName:
		return name != "" && p.Port.Str == name
	case p.EndPort != nil:
		return port >= p.Port.Int && port <= *p.EndPort
	}
	return p.Port.Int == port
}

type NetworkPolicyRule struct {
	From  []NetworkPolicyPeer `json:"from,omitempty"`
	To    []NetworkPolicyPeer `json:"to,omitempty"`
	Ports []NetworkPolicyPort `json:"ports,omitempty"`
}

type NetworkPolicy struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		PodSelector LabelSelector       `json:"podSelector"`
		PolicyTypes []string            `json:"policyTypes,omitempty"`
		Ingress     []NetworkPolicyRule `json:"ingress,omitempty"`
		Egress      []NetworkPolicyRule `json:"egress,omitempty"`
	} `json:"spec"`
}

func (n NetworkPolicy) Ref() Ref {
	return Ref{Kind: "NetworkPolicy", Namespace: n.Metadata.Namespace, Name: n.Metadata.Name}
}

// AppliesToIngress reports whether the policy restricts ingress, following the API's defaulting: a policy with no
// policyTypes restricts ingress, and egress too when it has egress rules.
func (n NetworkPolicy) AppliesToIngress() bool {
	if len(n.Spec.PolicyTypes) == 0 {
		return true
	}
	for _, t := range n.Spec.PolicyTypes {
		if t == "Ingress" {
			return true
		}
	}
	return false
}

// AppliesToEgress reports whether the policy restricts egress: it lists Egress in policyTypes, or it has no
// policyTypes and has egress rules.
func (n NetworkPolicy) AppliesToEgress() bool {
	if len(n.Spec.PolicyTypes) == 0 {
		return len(n.Spec.Egress) > 0
	}
	for _, t := range n.Spec.PolicyTypes {
		if t == "Egress" {
			return true
		}
	}
	return false
}

type ResourceQuota struct {
	Metadata ObjectMeta `json:"metadata"`
	Status   struct {
		Hard map[string]string `json:"hard,omitempty"`
		Used map[string]string `json:"used,omitempty"`
	} `json:"status"`
}

type ServiceAccount struct {
	Metadata                     ObjectMeta `json:"metadata"`
	AutomountServiceAccountToken *bool      `json:"automountServiceAccountToken,omitempty"`
	// ImagePullSecrets are copied into every pod that runs as the ServiceAccount and names none of its own.
	ImagePullSecrets []LocalObjectReference `json:"imagePullSecrets,omitempty"`
}

// Role is a namespaced set of RBAC rules.
type Role struct {
	Metadata ObjectMeta   `json:"metadata"`
	Rules    []PolicyRule `json:"rules,omitempty"`
}

// PolicyRule grants verbs on resources.
type PolicyRule struct {
	APIGroups     []string `json:"apiGroups,omitempty"`
	Resources     []string `json:"resources,omitempty"`
	ResourceNames []string `json:"resourceNames,omitempty"`
	Verbs         []string `json:"verbs,omitempty"`
}

// RoleBinding grants a Role of its namespace, or a ClusterRole, to its subjects within its namespace.
type RoleBinding struct {
	Metadata ObjectMeta `json:"metadata"`
	Subjects []Subject  `json:"subjects,omitempty"`
	RoleRef  struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	} `json:"roleRef"`
}

func (b RoleBinding) Ref() Ref {
	return Ref{Kind: "RoleBinding", Namespace: b.Metadata.Namespace, Name: b.Metadata.Name}
}

// Subject is who a binding grants to: a ServiceAccount (with its namespace), a User or a Group.
type Subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// KeySet is a ConfigMap or Secret reduced to its name and key names. kube-diagnose never reads values: the
// collector asks kubectl for key names only, so Secret data never reaches this process.
type KeySet struct {
	Namespace string   `json:"namespace"`
	Name      string   `json:"name"`
	Type      string   `json:"type,omitempty"`
	Keys      []string `json:"keys"`
}

// Has reports whether the key exists.
func (k KeySet) Has(key string) bool {
	for _, x := range k.Keys {
		if x == key {
			return true
		}
	}
	return false
}

// List is the shape of `kubectl get <kind> -o json`.
type List[T any] struct {
	Items []T `json:"items"`
}

// ---- KEDA ----

// ScaleTrigger is one trigger of a KEDA ScaledObject or ScaledJob: the event source it scales on. Its metadata is the
// scaler's own settings (an address, a query, a threshold), all strings.
type ScaleTrigger struct {
	Type              string            `json:"type"`
	Name              string            `json:"name,omitempty"`
	Metadata          map[string]string `json:"metadata,omitempty"`
	AuthenticationRef *struct {
		Name string `json:"name"`
		// Kind is TriggerAuthentication, the default, or ClusterTriggerAuthentication.
		Kind string `json:"kind,omitempty"`
	} `json:"authenticationRef,omitempty"`
}

// AuthKind is the kind of the trigger's authentication object, and AuthName its name; both are "" without one.
func (t ScaleTrigger) AuthKind() string {
	switch {
	case t.AuthenticationRef == nil || t.AuthenticationRef.Name == "":
		return ""
	case t.AuthenticationRef.Kind == "":
		return "TriggerAuthentication"
	}
	return t.AuthenticationRef.Kind
}

func (t ScaleTrigger) AuthName() string {
	if t.AuthenticationRef == nil {
		return ""
	}
	return t.AuthenticationRef.Name
}

// ScaledHealth is what KEDA keeps for one metric of a ScaledObject: Happy, or Failing with a count of failures.
type ScaledHealth struct {
	NumberOfFailures int32  `json:"numberOfFailures,omitempty"`
	Status           string `json:"status,omitempty"`
}

// ScaledObject is KEDA's autoscaler for a workload: KEDA makes an HPA for it, feeds that HPA the triggers' metrics,
// and itself scales the workload between zero and one.
type ScaledObject struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		ScaleTargetRef struct {
			APIVersion string `json:"apiVersion,omitempty"`
			Kind       string `json:"kind,omitempty"`
			Name       string `json:"name"`
			// EnvSourceContainerName is the container whose environment the triggers' ...FromEnv settings read;
			// the first container when it is not set.
			EnvSourceContainerName string `json:"envSourceContainerName,omitempty"`
		} `json:"scaleTargetRef"`
		MinReplicaCount  *int32 `json:"minReplicaCount,omitempty"`
		MaxReplicaCount  *int32 `json:"maxReplicaCount,omitempty"`
		IdleReplicaCount *int32 `json:"idleReplicaCount,omitempty"`
		Fallback         *struct {
			FailureThreshold int32 `json:"failureThreshold"`
			Replicas         int32 `json:"replicas"`
		} `json:"fallback,omitempty"`
		Triggers []ScaleTrigger `json:"triggers,omitempty"`
	} `json:"spec"`
	Status struct {
		Conditions []Condition             `json:"conditions,omitempty"`
		Health     map[string]ScaledHealth `json:"health,omitempty"`
		HPAName    string                  `json:"hpaName,omitempty"`
		// PausedReplicaCount is the count KEDA holds the workload at while the ScaledObject is paused at one.
		PausedReplicaCount *int32     `json:"pausedReplicaCount,omitempty"`
		LastActiveTime     *time.Time `json:"lastActiveTime,omitempty"`
	} `json:"status"`
}

func (s ScaledObject) Ref() Ref {
	return Ref{Kind: "ScaledObject", Namespace: s.Metadata.Namespace, Name: s.Metadata.Name}
}

// TargetKind is the kind of the workload the ScaledObject scales: Deployment when it names none.
func (s ScaledObject) TargetKind() string {
	if s.Spec.ScaleTargetRef.Kind == "" {
		return "Deployment"
	}
	return s.Spec.ScaleTargetRef.Kind
}

// Min is the fewest replicas the ScaledObject scales its workload to: 0 when it sets none.
func (s ScaledObject) Min() int32 {
	if s.Spec.MinReplicaCount == nil {
		return 0
	}
	return *s.Spec.MinReplicaCount
}

// Max is the most replicas the ScaledObject scales its workload to: 100 when it sets none.
func (s ScaledObject) Max() int32 {
	if s.Spec.MaxReplicaCount == nil {
		return 100
	}
	return *s.Spec.MaxReplicaCount
}

// ScaledJob is KEDA's autoscaler for work done by Jobs: it starts a Job from its template for the events a trigger
// counts.
type ScaledJob struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		JobTargetRef struct {
			Template PodTemplate `json:"template"`
		} `json:"jobTargetRef"`
		EnvSourceContainerName string         `json:"envSourceContainerName,omitempty"`
		MaxReplicaCount        *int32         `json:"maxReplicaCount,omitempty"`
		Triggers               []ScaleTrigger `json:"triggers,omitempty"`
	} `json:"spec"`
	Status struct {
		Conditions     []Condition `json:"conditions,omitempty"`
		LastActiveTime *time.Time  `json:"lastActiveTime,omitempty"`
	} `json:"status"`
}

func (s ScaledJob) Ref() Ref {
	return Ref{Kind: "ScaledJob", Namespace: s.Metadata.Namespace, Name: s.Metadata.Name}
}

// AuthTargetRef is one parameter a TriggerAuthentication reads from a key of a Secret or ConfigMap.
type AuthTargetRef struct {
	Parameter string `json:"parameter"`
	Name      string `json:"name"`
	Key       string `json:"key"`
}

// TriggerAuthentication is where a KEDA trigger takes its credentials from: keys of Secrets and ConfigMaps,
// variables of the scaled workload's container, or the identity of KEDA's own pod. A ClusterTriggerAuthentication is
// the same for every namespace, and reads its Secrets from KEDA's namespace.
type TriggerAuthentication struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		SecretTargetRef    []AuthTargetRef `json:"secretTargetRef,omitempty"`
		ConfigMapTargetRef []AuthTargetRef `json:"configMapTargetRef,omitempty"`
		Env                []struct {
			Parameter     string `json:"parameter"`
			Name          string `json:"name"`
			ContainerName string `json:"containerName,omitempty"`
		} `json:"env,omitempty"`
		PodIdentity *struct {
			Provider string `json:"provider"`
		} `json:"podIdentity,omitempty"`
	} `json:"spec"`
}

// ---- Gateway API ----

// GatewayClass is read for its name and the controller that implements it.
type GatewayClass struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		ControllerName string `json:"controllerName,omitempty"`
	} `json:"spec"`
}

type Gateway struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		GatewayClassName string     `json:"gatewayClassName"`
		Listeners        []Listener `json:"listeners,omitempty"`
	} `json:"spec"`
}

func (g Gateway) Ref() Ref {
	return Ref{Kind: "Gateway", Namespace: g.Metadata.Namespace, Name: g.Metadata.Name}
}

type Listener struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname,omitempty"`
	Port     int32  `json:"port"`
	Protocol string `json:"protocol"`
	TLS      *struct {
		Mode            string `json:"mode,omitempty"`
		CertificateRefs []struct {
			Group     string `json:"group,omitempty"`
			Kind      string `json:"kind,omitempty"`
			Name      string `json:"name"`
			Namespace string `json:"namespace,omitempty"`
		} `json:"certificateRefs,omitempty"`
	} `json:"tls,omitempty"`
	AllowedRoutes *struct {
		Namespaces *struct {
			From     string         `json:"from,omitempty"`
			Selector *LabelSelector `json:"selector,omitempty"`
		} `json:"namespaces,omitempty"`
		Kinds []struct {
			Group string `json:"group,omitempty"`
			Kind  string `json:"kind"`
		} `json:"kinds,omitempty"`
	} `json:"allowedRoutes,omitempty"`
}

// ParentRef is a route's reference to the Gateway it attaches to. Empty Group and Kind mean a Gateway; an empty
// Namespace, the route's own.
type ParentRef struct {
	Group       string `json:"group,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name"`
	SectionName string `json:"sectionName,omitempty"`
	Port        *int32 `json:"port,omitempty"`
}

// BackendRef is where a route rule sends traffic. Empty Group and Kind mean a Service.
type BackendRef struct {
	Group     string `json:"group,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Port      *int32 `json:"port,omitempty"`
	// Weight is the share of the rule's requests this backend gets, among the rule's backends; 1 when unset.
	Weight *int32 `json:"weight,omitempty"`
}

// Route is an HTTPRoute or a GRPCRoute: the two share what is read of them. Kind is set by the collector.
type Route struct {
	Kind     string     `json:"kind"`
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		ParentRefs []ParentRef `json:"parentRefs,omitempty"`
		Hostnames  []string    `json:"hostnames,omitempty"`
		Rules      []RouteRule `json:"rules,omitempty"`
	} `json:"spec"`
}

// RouteRule is one rule of a route: the requests it matches, and where it sends them.
type RouteRule struct {
	Matches     []RouteMatch `json:"matches,omitempty"`
	BackendRefs []BackendRef `json:"backendRefs,omitempty"`
}

// RouteMatch is an HTTPRoute match. Headers and query parameters are only counted: a match that has any is narrower
// than its path.
type RouteMatch struct {
	Path *struct {
		Type  string `json:"type,omitempty"`
		Value string `json:"value,omitempty"`
	} `json:"path,omitempty"`
	Headers     []any  `json:"headers,omitempty"`
	QueryParams []any  `json:"queryParams,omitempty"`
	Method      string `json:"method,omitempty"`
}

func (r Route) Ref() Ref {
	return Ref{Kind: r.Kind, Namespace: r.Metadata.Namespace, Name: r.Metadata.Name}
}

// ReferenceGrant lets objects of other namespaces refer to objects of its own: a route in namespace web to a Service
// here, for one.
type ReferenceGrant struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		From []struct {
			Group     string `json:"group"`
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
		} `json:"from"`
		To []struct {
			Group string `json:"group"`
			Kind  string `json:"kind"`
			Name  string `json:"name,omitempty"`
		} `json:"to"`
	} `json:"spec"`
}

// LocalQueue is Kueue's queue in a namespace, which a Job names in its kueue.x-k8s.io/queue-name label; it feeds a
// ClusterQueue, which holds the quota.
type LocalQueue struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		ClusterQueue string `json:"clusterQueue"`
		// StopPolicy Hold or HoldAndDrain stops the queue admitting workloads; None, or nothing, lets it.
		StopPolicy string `json:"stopPolicy,omitempty"`
	} `json:"spec"`
	Status struct {
		Conditions []Condition `json:"conditions,omitempty"`
	} `json:"status"`
}

// QueuedWorkload is Kueue's Workload (workloads.kueue.x-k8s.io): the unit Kueue admits. Kueue makes one for each Job
// (or JobSet, RayJob, pod group...) it manages, owned by that object, and writes on it why the Job is not admitted.
type QueuedWorkload struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		QueueName string `json:"queueName,omitempty"`
		// Active false deactivates the workload: Kueue evicts it and does not admit it again.
		Active  *bool `json:"active,omitempty"`
		PodSets []struct {
			Name  string `json:"name"`
			Count int32  `json:"count"`
		} `json:"podSets,omitempty"`
	} `json:"spec"`
	Status struct {
		// Conditions: QuotaReserved, Admitted, Evicted, Preempted, Requeued, PodsReady, Finished.
		Conditions []Condition `json:"conditions,omitempty"`
		Admission  *struct {
			ClusterQueue string `json:"clusterQueue"`
			// PodSetAssignments say which flavor each pod set got for each resource; Kueue adds that flavor's
			// nodeLabels to the pods' node selector.
			PodSetAssignments []struct {
				Name    string            `json:"name"`
				Flavors map[string]string `json:"flavors,omitempty"`
			} `json:"podSetAssignments,omitempty"`
		} `json:"admission,omitempty"`
		AdmissionChecks []struct {
			Name    string `json:"name"`
			State   string `json:"state"`
			Message string `json:"message,omitempty"`
		} `json:"admissionChecks,omitempty"`
		RequeueState *struct {
			Count *int32 `json:"count,omitempty"`
		} `json:"requeueState,omitempty"`
	} `json:"status"`
}

// Ref names the Workload by its API resource, as kubectl needs it: "workload" alone is not a core kind.
func (w QueuedWorkload) Ref() Ref {
	return Ref{Kind: "Workload", Namespace: w.Metadata.Namespace, Name: w.Metadata.Name}
}

// Flavors are the ResourceFlavors Kueue assigned the admitted Workload, without repeats, sorted.
func (w QueuedWorkload) Flavors() []string {
	var out []string
	if w.Status.Admission == nil {
		return nil
	}
	for _, a := range w.Status.Admission.PodSetAssignments {
		for _, f := range a.Flavors {
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		}
	}
	slices.Sort(out)
	return out
}

// Owner is the object Kueue made the Workload for: its controller owner, or its first owner.
func (w QueuedWorkload) Owner() (OwnerReference, bool) {
	for _, o := range w.Metadata.OwnerReferences {
		if o.Controller != nil && *o.Controller {
			return o, true
		}
	}
	if len(w.Metadata.OwnerReferences) > 0 {
		return w.Metadata.OwnerReferences[0], true
	}
	return OwnerReference{}, false
}

// ClusterQueue is Kueue's cluster-wide queue: the quota, per resource and flavor, that the LocalQueues pointing at
// it share, the namespaces it admits from, and whether it is active.
type ClusterQueue struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		ResourceGroups []ResourceGroup `json:"resourceGroups,omitempty"`
		// NamespaceSelector nil admits from no namespace; the empty selector admits from all.
		NamespaceSelector *LabelSelector `json:"namespaceSelector,omitempty"`
		StopPolicy        string         `json:"stopPolicy,omitempty"`
		// The cohort the queue borrows from: cohortName in v1beta2, cohort before.
		CohortName string `json:"cohortName,omitempty"`
		Cohort     string `json:"cohort,omitempty"`
		// The AdmissionChecks a workload must pass after it has quota: a strategy with rules, or, before v1beta2, a
		// plain list of names.
		AdmissionChecksStrategy *struct {
			AdmissionChecks []struct {
				Name string `json:"name"`
			} `json:"admissionChecks,omitempty"`
		} `json:"admissionChecksStrategy,omitempty"`
		AdmissionChecks []string `json:"admissionChecks,omitempty"`
	} `json:"spec"`
	Status struct {
		// Conditions: Active, whose reason and message say why the queue admits nothing.
		Conditions        []Condition `json:"conditions,omitempty"`
		PendingWorkloads  int32       `json:"pendingWorkloads,omitempty"`
		AdmittedWorkloads int32       `json:"admittedWorkloads,omitempty"`
	} `json:"status"`
}

// CheckNames are the AdmissionChecks the ClusterQueue names, in either form, without repeats.
func (c ClusterQueue) CheckNames() []string {
	var out []string
	add := func(n string) {
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if c.Spec.AdmissionChecksStrategy != nil {
		for _, r := range c.Spec.AdmissionChecksStrategy.AdmissionChecks {
			add(r.Name)
		}
	}
	for _, n := range c.Spec.AdmissionChecks {
		add(n)
	}
	return out
}

// AdmissionCheck is a gate a ClusterQueue puts after quota: a controller outside Kueue's core (a ProvisioningRequest
// for the cluster autoscaler, MultiKueue) must mark each Workload Ready before Kueue admits it.
type AdmissionCheck struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		// ControllerName is the controller that answers the check, such as kueue.x-k8s.io/provisioning-request.
		ControllerName string `json:"controllerName"`
		Parameters     *struct {
			APIGroup string `json:"apiGroup,omitempty"`
			Kind     string `json:"kind"`
			Name     string `json:"name"`
		} `json:"parameters,omitempty"`
	} `json:"spec"`
	Status struct {
		// Conditions: Active, False while the check's controller has not taken it or its parameters are wrong.
		Conditions []Condition `json:"conditions,omitempty"`
	} `json:"status"`
}

// ResourceGroup is a set of resources a ClusterQueue gives quota for together, in each of its flavors in turn.
type ResourceGroup struct {
	CoveredResources []string       `json:"coveredResources,omitempty"`
	Flavors          []FlavorQuotas `json:"flavors,omitempty"`
}

// FlavorQuotas is a ClusterQueue's quota in one ResourceFlavor.
type FlavorQuotas struct {
	Name      string `json:"name"`
	Resources []struct {
		Name           string  `json:"name"`
		NominalQuota   string  `json:"nominalQuota,omitempty"`
		BorrowingLimit *string `json:"borrowingLimit,omitempty"`
	} `json:"resources,omitempty"`
}

// UnmarshalJSON reads quotas written as strings or as bare numbers (nominalQuota: 9), as Kueue's own examples are.
func (f *FlavorQuotas) UnmarshalJSON(b []byte) error {
	var raw struct {
		Name      string `json:"name"`
		Resources []struct {
			Name           string    `json:"name"`
			NominalQuota   quantity  `json:"nominalQuota"`
			BorrowingLimit *quantity `json:"borrowingLimit"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	*f = FlavorQuotas{Name: raw.Name}
	for _, r := range raw.Resources {
		f.Resources = append(f.Resources, struct {
			Name           string  `json:"name"`
			NominalQuota   string  `json:"nominalQuota,omitempty"`
			BorrowingLimit *string `json:"borrowingLimit,omitempty"`
		}{r.Name, string(r.NominalQuota), (*string)(r.BorrowingLimit)})
	}
	return nil
}

// ResourceFlavor is a kind of node Kueue's quota is counted in: the labels its nodes carry, which Kueue adds to an
// admitted Job's node selector, and the taints the Job must tolerate to use it.
type ResourceFlavor struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		NodeLabels map[string]string `json:"nodeLabels,omitempty"`
		NodeTaints []Taint           `json:"nodeTaints,omitempty"`
	} `json:"spec"`
}

// BackendTLSPolicy tells a Gateway to speak TLS to a Service's pods, and how to check the certificate they present:
// against the CA bundle in a ConfigMap (key ca.crt), or the system's well-known CAs.
type BackendTLSPolicy struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		TargetRefs []struct {
			Group       string `json:"group"`
			Kind        string `json:"kind"`
			Name        string `json:"name"`
			SectionName string `json:"sectionName,omitempty"`
		} `json:"targetRefs"`
		Validation struct {
			CACertificateRefs []struct {
				Group string `json:"group"`
				Kind  string `json:"kind"`
				Name  string `json:"name"`
			} `json:"caCertificateRefs,omitempty"`
			WellKnownCACertificates string `json:"wellKnownCACertificates,omitempty"`
			Hostname                string `json:"hostname"`
		} `json:"validation"`
	} `json:"spec"`
}

func (b BackendTLSPolicy) Ref() Ref {
	return Ref{Kind: "BackendTLSPolicy", Namespace: b.Metadata.Namespace, Name: b.Metadata.Name}
}

// Certificate is cert-manager's request for a certificate: its issuer signs one and cert-manager writes it, with its
// key, to the Secret spec.secretName. Until it is issued, that Secret does not exist.
type Certificate struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		SecretName string   `json:"secretName"`
		DNSNames   []string `json:"dnsNames,omitempty"`
		IssuerRef  struct {
			Name  string `json:"name"`
			Kind  string `json:"kind,omitempty"`
			Group string `json:"group,omitempty"`
		} `json:"issuerRef"`
	} `json:"spec"`
	Status struct {
		Conditions []Condition `json:"conditions,omitempty"`
		// NotAfter is when the certificate in the Secret expires, RenewalTime when cert-manager means to renew it.
		NotAfter               *time.Time `json:"notAfter,omitempty"`
		RenewalTime            *time.Time `json:"renewalTime,omitempty"`
		LastFailureTime        *time.Time `json:"lastFailureTime,omitempty"`
		FailedIssuanceAttempts int        `json:"failedIssuanceAttempts,omitempty"`
	} `json:"status"`
}

func (c Certificate) Ref() Ref {
	return Ref{Kind: "Certificate", Namespace: c.Metadata.Namespace, Name: c.Metadata.Name}
}

// IssuerKind is the kind of the issuer a Certificate names: Issuer when it says none.
func (c Certificate) IssuerKind() string {
	if c.Spec.IssuerRef.Kind == "" {
		return "Issuer"
	}
	return c.Spec.IssuerRef.Kind
}

// ExternalSecret is External Secrets Operator's copy of a secret held outside the cluster (a vault, a cloud secret
// manager): the operator reads it through a SecretStore and writes it to the Secret spec.target.name, or to a Secret
// of the ExternalSecret's own name when the target names none.
type ExternalSecret struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		SecretStoreRef struct {
			Name string `json:"name"`
			Kind string `json:"kind,omitempty"`
		} `json:"secretStoreRef"`
		Target struct {
			Name string `json:"name,omitempty"`
		} `json:"target"`
		RefreshInterval string `json:"refreshInterval,omitempty"`
		// Data and DataFrom are the keys it asks the store for: names, not values.
		Data []struct {
			RemoteRef RemoteRef `json:"remoteRef"`
		} `json:"data,omitempty"`
		DataFrom []struct {
			Extract *RemoteRef `json:"extract,omitempty"`
		} `json:"dataFrom,omitempty"`
	} `json:"spec"`
	Status struct {
		Conditions []Condition `json:"conditions,omitempty"`
		// RefreshTime is when the operator last wrote the Secret.
		RefreshTime *time.Time `json:"refreshTime,omitempty"`
	} `json:"status"`
}

func (e ExternalSecret) Ref() Ref {
	return Ref{Kind: "ExternalSecret", Namespace: e.Metadata.Namespace, Name: e.Metadata.Name}
}

// RemoteRef is a secret in the provider an ExternalSecret reads from.
type RemoteRef struct {
	Key string `json:"key"`
}

// RemoteKeys are the provider's keys the ExternalSecret asks for, each once, in the order it lists them.
func (e ExternalSecret) RemoteKeys() []string {
	var out []string
	add := func(r RemoteRef) {
		if r.Key != "" && !slices.Contains(out, r.Key) {
			out = append(out, r.Key)
		}
	}
	for _, d := range e.Spec.Data {
		add(d.RemoteRef)
	}
	for _, d := range e.Spec.DataFrom {
		if d.Extract != nil {
			add(*d.Extract)
		}
	}
	return out
}

// TargetName is the Secret the ExternalSecret writes.
func (e ExternalSecret) TargetName() string {
	if e.Spec.Target.Name != "" {
		return e.Spec.Target.Name
	}
	return e.Metadata.Name
}

// StoreKind is the kind of the store an ExternalSecret reads through: SecretStore when it says none.
func (e ExternalSecret) StoreKind() string {
	if e.Spec.SecretStoreRef.Kind == "" {
		return "SecretStore"
	}
	return e.Spec.SecretStoreRef.Kind
}

// Provider is what a Certificate or ExternalSecret names to do its work: a cert-manager Issuer or ClusterIssuer, or
// an External Secrets SecretStore or ClusterSecretStore. Only its name and whether it is ready are kept.
type Provider struct {
	Metadata ObjectMeta `json:"metadata"`
	Status   struct {
		Conditions []Condition `json:"conditions,omitempty"`
	} `json:"status"`
}

// Dynamic resource allocation (resource.k8s.io): a pod asks for devices, a GPU for one, through a ResourceClaim;
// each request names a DeviceClass, and the scheduler picks devices for it from those a driver publishes in
// ResourceSlices. The fields read are those of resource.k8s.io/v1; v1beta1 put a request's class, count and
// selectors on the request itself, and those are read too.

// DeviceSelector is a CEL expression a device must satisfy.
type DeviceSelector struct {
	CEL *struct {
		Expression string `json:"expression"`
	} `json:"cel,omitempty"`
}

// ExactDeviceRequest asks for devices of one class: count of them (ExactCount, the default), or All.
type ExactDeviceRequest struct {
	DeviceClassName string           `json:"deviceClassName,omitempty"`
	AllocationMode  string           `json:"allocationMode,omitempty"`
	Count           int64            `json:"count,omitempty"`
	Selectors       []DeviceSelector `json:"selectors,omitempty"`
}

// DeviceRequest is one request of a claim: exactly one kind of device, or the first of a list that can be had.
type DeviceRequest struct {
	Name           string              `json:"name"`
	Exactly        *ExactDeviceRequest `json:"exactly,omitempty"`
	FirstAvailable []struct {
		Name string `json:"name"`
		ExactDeviceRequest
	} `json:"firstAvailable,omitempty"`
	// v1beta1 kept these on the request.
	ExactDeviceRequest
}

// Alternatives returns what the request asks for: one choice, or each of its firstAvailable choices in order.
func (r DeviceRequest) Alternatives() []ExactDeviceRequest {
	if r.Exactly != nil {
		return []ExactDeviceRequest{*r.Exactly}
	}
	if len(r.FirstAvailable) > 0 {
		out := make([]ExactDeviceRequest, len(r.FirstAvailable))
		for i, a := range r.FirstAvailable {
			out[i] = a.ExactDeviceRequest
		}
		return out
	}
	return []ExactDeviceRequest{r.ExactDeviceRequest}
}

type ResourceClaimSpec struct {
	Devices struct {
		Requests []DeviceRequest `json:"requests,omitempty"`
	} `json:"devices"`
}

// ResourceClaim is a request for devices, made by hand or from a pod's ResourceClaimTemplate.
type ResourceClaim struct {
	Metadata ObjectMeta        `json:"metadata"`
	Spec     ResourceClaimSpec `json:"spec"`
	Status   struct {
		// Allocation is set once the scheduler has picked the devices: one result per device.
		Allocation *struct {
			Devices struct {
				Results []struct {
					Request string `json:"request"`
					Driver  string `json:"driver"`
					Pool    string `json:"pool"`
					Device  string `json:"device"`
				} `json:"results,omitempty"`
			} `json:"devices"`
		} `json:"allocation,omitempty"`
		ReservedFor []struct {
			Resource string `json:"resource"`
			Name     string `json:"name"`
		} `json:"reservedFor,omitempty"`
	} `json:"status"`
}

func (c ResourceClaim) Ref() Ref {
	return Ref{Kind: "ResourceClaim", Namespace: c.Metadata.Namespace, Name: c.Metadata.Name}
}

// ResourceClaimTemplate is the claim made for each pod that names it.
type ResourceClaimTemplate struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Spec ResourceClaimSpec `json:"spec"`
	} `json:"spec"`
}

func (t ResourceClaimTemplate) Ref() Ref {
	return Ref{Kind: "ResourceClaimTemplate", Namespace: t.Metadata.Namespace, Name: t.Metadata.Name}
}

// DeviceClass is a kind of device a request can name; its selectors pick the devices of that kind, usually by
// driver.
type DeviceClass struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Selectors []DeviceSelector `json:"selectors,omitempty"`
	} `json:"spec"`
}

// ResourceSlice is a driver's list of the devices in one pool, on one node or on the nodes its selector picks. Of
// each device only the name is kept.
type ResourceSlice struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Driver       string          `json:"driver"`
		NodeName     string          `json:"nodeName,omitempty"`
		NodeSelector json.RawMessage `json:"nodeSelector,omitempty"`
		AllNodes     bool            `json:"allNodes,omitempty"`
		Pool         struct {
			Name string `json:"name"`
		} `json:"pool"`
		Devices []struct {
			Name string `json:"name"`
		} `json:"devices,omitempty"`
	} `json:"spec"`
}

// BaseImages are the official images whose default command reads a script from its input: busybox's and alpine's
// sh, the distributions' bash, and the language images' interpreters (python's python3, node's node, ruby's irb). Run
// with no command, no terminal and no input, each reads end of input at once and exits 0. Their names are public, so
// redaction keeps them.
var BaseImages = map[string]string{"busybox": "sh", "alpine": "sh", "ubuntu": "bash", "debian": "bash", "centos": "bash",
	"fedora": "bash", "rockylinux": "bash", "almalinux": "bash", "amazonlinux": "bash", "archlinux": "bash",
	"oraclelinux": "bash", "photon": "bash",
	"python": "python3", "pypy": "pypy3", "node": "node", "ruby": "irb", "php": "php -a"}

// OfficialBaseImage returns the base image a repository names, when it is one of Docker Hub's official base images
// (busybox, docker.io/library/busybox), and "" otherwise.
func OfficialBaseImage(repo string) string {
	for _, p := range []string{"docker.io/library/", "index.docker.io/library/", "library/"} {
		repo = strings.TrimPrefix(repo, p)
	}
	if BaseImages[repo] != "" {
		return repo
	}
	return ""
}

// PriorityClass is a name pods take their scheduling priority from; only its name and value are read.
type PriorityClass struct {
	Metadata ObjectMeta `json:"metadata"`
	Value    int32      `json:"value"`
}

// RuntimeClass names a container runtime handler (gVisor's runsc, Kata). Its scheduling section is merged into every
// pod that uses it at admission: its nodeSelector into the pod's, its tolerations into the pod's.
type RuntimeClass struct {
	Metadata   ObjectMeta `json:"metadata"`
	Handler    string     `json:"handler"`
	Scheduling *struct {
		NodeSelector map[string]string `json:"nodeSelector,omitempty"`
		Tolerations  []Toleration      `json:"tolerations,omitempty"`
	} `json:"scheduling,omitempty"`
}
