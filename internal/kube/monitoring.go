package kube

// The Prometheus Operator's objects (monitoring.coreos.com). A Prometheus object is one Prometheus server the
// operator runs; what that server scrapes is not written on it but picked up by label: it selects ServiceMonitors
// and PodMonitors (what to scrape) and PrometheusRules (what to alert on and record) with a label selector and a
// namespace selector each. A monitor in turn selects Services or pods by label. So an app is scraped only when four
// selections all match, and none of them fails loudly.

// MonitorNamespaces is where a monitor looks for the Services or pods it selects: every namespace, the ones it
// names, or its own when it says nothing.
type MonitorNamespaces struct {
	Any        bool     `json:"any,omitempty"`
	MatchNames []string `json:"matchNames,omitempty"`
}

// SecretOrConfigMap is a value a monitor reads from a key of a Secret or of a ConfigMap in its own namespace.
type SecretOrConfigMap struct {
	Secret    *KeyRef `json:"secret,omitempty"`
	ConfigMap *KeyRef `json:"configMap,omitempty"`
}

// ScrapeEndpoint is one endpoint of a ServiceMonitor or PodMonitor: the port to scrape and how to sign in to it.
type ScrapeEndpoint struct {
	// Port is the name of the Service's port (ServiceMonitor) or of the container's port (PodMonitor).
	Port string `json:"port,omitempty"`
	// TargetPort is the pod's port, by name or number, where the Service's port has no name to give.
	TargetPort *IntOrString `json:"targetPort,omitempty"`
	// PortNumber is the pod's port by number, of a PodMonitor.
	PortNumber int32  `json:"portNumber,omitempty"`
	Path       string `json:"path,omitempty"`
	Scheme     string `json:"scheme,omitempty"`
	BasicAuth  *struct {
		Username *KeyRef `json:"username,omitempty"`
		Password *KeyRef `json:"password,omitempty"`
	} `json:"basicAuth,omitempty"`
	Authorization *struct {
		Type        string  `json:"type,omitempty"`
		Credentials *KeyRef `json:"credentials,omitempty"`
	} `json:"authorization,omitempty"`
	BearerTokenSecret *KeyRef `json:"bearerTokenSecret,omitempty"`
	OAuth2            *struct {
		ClientID     SecretOrConfigMap `json:"clientId"`
		ClientSecret *KeyRef           `json:"clientSecret,omitempty"`
	} `json:"oauth2,omitempty"`
	// Relabelings rewrite a target's labels before the scrape, MetricRelabelings the series' labels after it.
	Relabelings       []RelabelConfig `json:"relabelings,omitempty"`
	MetricRelabelings []RelabelConfig `json:"metricRelabelings,omitempty"`
	TLSConfig         *struct {
		CA        SecretOrConfigMap `json:"ca"`
		Cert      SecretOrConfigMap `json:"cert"`
		KeySecret *KeyRef           `json:"keySecret,omitempty"`
	} `json:"tlsConfig,omitempty"`
}

// RelabelConfig is one relabelling step: Prometheus matches Regex, anchored at both ends, against the values of
// the source labels joined by the separator.
type RelabelConfig struct {
	SourceLabels []string `json:"sourceLabels,omitempty"`
	Regex        string   `json:"regex,omitempty"`
	Action       string   `json:"action,omitempty"`
	TargetLabel  string   `json:"targetLabel,omitempty"`
}

// MonitorBinding is what the operator writes on a monitor or rule for each Prometheus that selects it (operators
// that keep this status; older ones write nothing): whether that Prometheus accepted it, and why not.
type MonitorBinding struct {
	Resource   string      `json:"resource,omitempty"`
	Namespace  string      `json:"namespace,omitempty"`
	Name       string      `json:"name,omitempty"`
	Conditions []Condition `json:"conditions,omitempty"`
}

// MonitorStatus is the status of a ServiceMonitor, PodMonitor or PrometheusRule.
type MonitorStatus struct {
	Bindings []MonitorBinding `json:"bindings,omitempty"`
}

// ServiceMonitor has Prometheus scrape the pods behind the Services it selects.
type ServiceMonitor struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Selector          LabelSelector     `json:"selector"`
		NamespaceSelector MonitorNamespaces `json:"namespaceSelector"`
		Endpoints         []ScrapeEndpoint  `json:"endpoints,omitempty"`
		ScrapeClass       string            `json:"scrapeClass,omitempty"`
	} `json:"spec"`
	Status MonitorStatus `json:"status"`
}

func (m ServiceMonitor) Ref() Ref {
	return Ref{Kind: "ServiceMonitor", Namespace: m.Metadata.Namespace, Name: m.Metadata.Name}
}

// PodMonitor has Prometheus scrape the pods it selects, with no Service between.
type PodMonitor struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Selector            LabelSelector     `json:"selector"`
		NamespaceSelector   MonitorNamespaces `json:"namespaceSelector"`
		PodMetricsEndpoints []ScrapeEndpoint  `json:"podMetricsEndpoints,omitempty"`
		ScrapeClass         string            `json:"scrapeClass,omitempty"`
	} `json:"spec"`
	Status MonitorStatus `json:"status"`
}

func (m PodMonitor) Ref() Ref {
	return Ref{Kind: "PodMonitor", Namespace: m.Metadata.Namespace, Name: m.Metadata.Name}
}

// PrometheusRule holds groups of alerting and recording rules for the Prometheus servers that select it.
type PrometheusRule struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		Groups []RuleGroup `json:"groups,omitempty"`
	} `json:"spec"`
	Status MonitorStatus `json:"status"`
}

func (r PrometheusRule) Ref() Ref {
	return Ref{Kind: "PrometheusRule", Namespace: r.Metadata.Namespace, Name: r.Metadata.Name}
}

// RuleGroup is one group of a PrometheusRule.
type RuleGroup struct {
	Name     string        `json:"name"`
	Interval string        `json:"interval,omitempty"`
	Rules    []MetricsRule `json:"rules,omitempty"`
}

// MetricsRule is an alerting rule (Alert) or a recording rule (Record). Expr is PromQL, which the API also takes
// as a bare number.
type MetricsRule struct {
	Alert  string      `json:"alert,omitempty"`
	Record string      `json:"record,omitempty"`
	Expr   IntOrString `json:"expr"`
	For    string      `json:"for,omitempty"`
	// Labels and Annotations of an alerting rule are templates, which Prometheus parses when it loads the rule.
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

// ScrapeClass is a named set of scrape settings (TLS, authorization, relabelling) that a Prometheus defines and
// monitors name; the default one applies to monitors that name none.
type ScrapeClass struct {
	Name    string `json:"name"`
	Default bool   `json:"default,omitempty"`
}

// Prometheus is one Prometheus server the operator runs. A nil label selector selects nothing; a nil namespace
// selector selects the Prometheus's own namespace only; an empty one of either selects all.
type Prometheus struct {
	Metadata ObjectMeta `json:"metadata"`
	Spec     struct {
		ServiceMonitorSelector          *LabelSelector `json:"serviceMonitorSelector,omitempty"`
		ServiceMonitorNamespaceSelector *LabelSelector `json:"serviceMonitorNamespaceSelector,omitempty"`
		PodMonitorSelector              *LabelSelector `json:"podMonitorSelector,omitempty"`
		PodMonitorNamespaceSelector     *LabelSelector `json:"podMonitorNamespaceSelector,omitempty"`
		RuleSelector                    *LabelSelector `json:"ruleSelector,omitempty"`
		RuleNamespaceSelector           *LabelSelector `json:"ruleNamespaceSelector,omitempty"`
		ServiceAccountName              string         `json:"serviceAccountName,omitempty"`
		Replicas                        *int32         `json:"replicas,omitempty"`
		Paused                          bool           `json:"paused,omitempty"`
		// IgnoreNamespaceSelectors makes every monitor look only in its own namespace, whatever it says.
		IgnoreNamespaceSelectors bool `json:"ignoreNamespaceSelectors,omitempty"`
		// ServiceDiscoveryRole is what Prometheus reads to find a Service's pods: Endpoints (the default) or
		// EndpointSlice.
		ServiceDiscoveryRole string        `json:"serviceDiscoveryRole,omitempty"`
		ScrapeClasses        []ScrapeClass `json:"scrapeClasses,omitempty"`
		// AdditionalScrapeConfigs is a Secret key with scrape configuration written by hand, which the operator
		// appends as it is: what it scrapes cannot be known from the objects.
		AdditionalScrapeConfigs *KeyRef `json:"additionalScrapeConfigs,omitempty"`
		// ScrapeConfigSelector picks up ScrapeConfig objects, which hold scrape jobs of any kind; nil picks none.
		ScrapeConfigSelector *LabelSelector `json:"scrapeConfigSelector,omitempty"`
		Alerting             *struct {
			Alertmanagers []struct {
				Namespace string      `json:"namespace,omitempty"`
				Name      string      `json:"name"`
				Port      IntOrString `json:"port"`
			} `json:"alertmanagers,omitempty"`
		} `json:"alerting,omitempty"`
	} `json:"spec"`
	Status struct {
		Conditions        []Condition `json:"conditions,omitempty"`
		Replicas          int32       `json:"replicas,omitempty"`
		AvailableReplicas int32       `json:"availableReplicas,omitempty"`
	} `json:"status"`
}

func (p Prometheus) Ref() Ref {
	return Ref{Kind: "Prometheus", Namespace: p.Metadata.Namespace, Name: p.Metadata.Name}
}

// ServiceAccount is the ServiceAccount the Prometheus pods run as: "default" when the object names none.
func (p Prometheus) ServiceAccount() string {
	if p.Spec.ServiceAccountName == "" {
		return "default"
	}
	return p.Spec.ServiceAccountName
}

// selectsIn reports whether an object with these labels, in a namespace with those labels, is selected by a label
// selector and a namespace selector of the Prometheus.
func (p Prometheus) selectsIn(sel, nsSel *LabelSelector, labels map[string]string, ns string, nsLabels map[string]string) bool {
	return sel != nil && sel.Matches(labels) && p.LooksIn(nsSel, ns, nsLabels)
}

// LooksIn reports whether one of the Prometheus's namespace selectors takes in a namespace: its own when the
// selector is nil, else those whose labels match.
func (p Prometheus) LooksIn(nsSel *LabelSelector, ns string, nsLabels map[string]string) bool {
	if nsSel == nil {
		return ns == p.Metadata.Namespace
	}
	return nsSel.Matches(nsLabels)
}

// SelectsServiceMonitor, SelectsPodMonitor and SelectsRule report whether the Prometheus picks up an object with
// these labels in that namespace.
func (p Prometheus) SelectsServiceMonitor(labels map[string]string, ns string, nsLabels map[string]string) bool {
	return p.selectsIn(p.Spec.ServiceMonitorSelector, p.Spec.ServiceMonitorNamespaceSelector, labels, ns, nsLabels)
}

func (p Prometheus) SelectsPodMonitor(labels map[string]string, ns string, nsLabels map[string]string) bool {
	return p.selectsIn(p.Spec.PodMonitorSelector, p.Spec.PodMonitorNamespaceSelector, labels, ns, nsLabels)
}

func (p Prometheus) SelectsRule(labels map[string]string, ns string, nsLabels map[string]string) bool {
	return p.selectsIn(p.Spec.RuleSelector, p.Spec.RuleNamespaceSelector, labels, ns, nsLabels)
}

// LooksInNamespace reports whether a monitor in namespace own looks for its Services or pods in namespace ns.
func (m MonitorNamespaces) LooksInNamespace(own, ns string) bool {
	if m.Any {
		return true
	}
	if len(m.MatchNames) == 0 {
		return ns == own
	}
	return contains(m.MatchNames, ns)
}

// ClusterGrant is a ClusterRoleBinding as far as it concerns one subject: the ClusterRole it grants that subject in
// every namespace.
type ClusterGrant struct {
	Binding     string  `json:"binding"`
	ClusterRole string  `json:"clusterRole"`
	Subject     Subject `json:"subject"`
}

// ClusterAccess is what the cluster's RBAC grants the ServiceAccounts the Prometheus objects run as: the
// ClusterRoleBindings that name them, or a group every ServiceAccount is in, and the rules of the ClusterRoles
// those bindings and the namespaces' RoleBindings grant them. A Prometheus finds what to scrape by listing a
// namespace's Services, Endpoints and pods, and is refused where nothing grants that.
type ClusterAccess struct {
	Grants []ClusterGrant `json:"grants,omitempty"`
	Roles  []Role         `json:"roles,omitempty"`
}

// NamesAccount reports whether a binding's subject is ServiceAccount ns/name, or a group that account is in.
// bindingNS is the namespace of a RoleBinding, which a ServiceAccount subject without a namespace is in.
func (s Subject) NamesAccount(bindingNS, ns, name string) bool {
	switch s.Kind {
	case "ServiceAccount":
		sns := s.Namespace
		if sns == "" {
			sns = bindingNS
		}
		return s.Name == name && sns == ns
	case "Group":
		return s.Name == "system:serviceaccounts" || s.Name == "system:authenticated" || s.Name == "system:serviceaccounts:"+ns
	case "User":
		return s.Name == "system:serviceaccount:"+ns+":"+name
	}
	return false
}
