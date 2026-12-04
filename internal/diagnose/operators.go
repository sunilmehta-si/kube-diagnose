package diagnose

import (
	"fmt"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// An operator may be what writes a Secret: cert-manager writes a Certificate's signed certificate to its secretName,
// External Secrets Operator copies a secret held outside the cluster to an ExternalSecret's target. When such a Secret
// is missing, the Secret is not what to fix: KD420 and on say which object should have written it and why it has not.

// unwritten is why a missing Secret has not been written, by the object that should write it.
type unwritten struct {
	rule, title string
	why         string // the clause after "which does not exist"
	fix         string
	ev          []Evidence
}

// providerState says whether the issuer or store an object names exists and is ready: "" when it is, or when that
// is not known; else what is wrong, as a clause.
func providerState(read bool, have []kube.Provider, kind, name string) string {
	if !read {
		return ""
	}
	var names []string
	for _, x := range have {
		if x.Metadata.Name != name {
			names = append(names, x.Metadata.Name)
			continue
		}
		if c, ok := kube.FindCondition(x.Status.Conditions, "Ready"); ok && c.Status == "False" {
			return fmt.Sprintf("%s %s is not ready (%s): %q", kind, name, c.Reason, clip(c.Message, 200))
		}
		return ""
	}
	why := fmt.Sprintf("%s %s does not exist", kind, name)
	if meant := nearestName(name, names); meant != "" {
		why += fmt.Sprintf("; there is a %s %s, which differs by a letter or its spelling", kind, meant)
	}
	return why
}

// unreadyState is an object's Ready condition when it is False, or, when it has no conditions at all, a note that its
// controller has not acted on it.
func unreadyState(conds []kube.Condition, controller string) (string, bool) {
	if len(conds) == 0 {
		return fmt.Sprintf("it has no status at all, so %s has not acted on it: it is not running, or does not watch this namespace", controller), true
	}
	c, ok := kube.FindCondition(conds, "Ready")
	if !ok || c.Status != "False" {
		return "", false
	}
	return fmt.Sprintf("it is not ready (%s): %q", c.Reason, clip(c.Message, 200)), true
}

// secretUnwritten finds the Certificate or ExternalSecret that should have written a missing Secret, and why it has
// not; nil when none does, or when the one that does reports itself ready.
func secretUnwritten(ix *index, ns, name string) *unwritten {
	for _, c := range ix.s.Certificates {
		if c.Metadata.Namespace != ns || c.Spec.SecretName != name {
			continue
		}
		state, bad := unreadyState(c.Status.Conditions, "cert-manager")
		if !bad {
			continue
		}
		u := &unwritten{rule: "KD420", title: "Secret is missing because its cert-manager Certificate is not issued",
			ev: []Evidence{{Object: c.Ref(), What: fmt.Sprintf("Certificate %s writes Secret %s, and %s", c.Metadata.Name, name, state),
				Command: cmdGet("certificate", ns, c.Metadata.Name, `{.spec.issuerRef}{"\n"}{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}`)}}}
		u.why = fmt.Sprintf("cert-manager's Certificate %s writes it once its issuer signs the certificate, and %s", c.Metadata.Name, state)
		u.fix = fmt.Sprintf("kubectl describe certificate %s -n %s shows where issuance stands, and its CertificateRequest and, for ACME, its Order and Challenges why it stops.", c.Metadata.Name, ns)
		kind, issuer := c.IssuerKind(), c.Spec.IssuerRef.Name
		if g := c.Spec.IssuerRef.Group; g == "" || g == "cert-manager.io" {
			var bad string
			if kind == "ClusterIssuer" {
				bad = providerState(ix.read("clusterissuers.cert-manager.io"), ix.s.ClusterIssuers, kind, issuer)
			} else {
				bad = providerState(ix.read("issuers.cert-manager.io") && ix.nsRead(ns), issuersIn(ix.s.Issuers, ns), kind, issuer)
			}
			if bad != "" {
				u.why += "; the issuer it names is the cause: " + bad
				u.fix = fmt.Sprintf("Fix the issuer: point the Certificate's issuerRef at an %s that exists and is ready, or create %s %s and see that it becomes ready (kubectl describe %s %s).", kind, kind, issuer, strings.ToLower(kind), issuer)
				if kind == "Issuer" {
					u.fix += " An Issuer serves only its own namespace; a ClusterIssuer serves all."
				}
			}
		}
		if strings.Contains(state, "no status") {
			u.fix = "Check that cert-manager runs (kubectl get pods -n cert-manager) and that its controller's log names this Certificate; a cert-manager limited to some namespaces (--namespace) does not see others."
		}
		return u
	}
	for _, e := range ix.s.ExternalSecrets {
		if e.Metadata.Namespace != ns || e.TargetName() != name {
			continue
		}
		state, bad := unreadyState(e.Status.Conditions, "External Secrets Operator")
		if !bad {
			continue
		}
		u := &unwritten{rule: "KD421", title: "Secret is missing because its ExternalSecret does not sync",
			ev: []Evidence{{Object: e.Ref(), What: fmt.Sprintf("ExternalSecret %s writes Secret %s, and %s", e.Metadata.Name, name, state),
				Command: cmdGet("externalsecret", ns, e.Metadata.Name, `{.spec.secretStoreRef}{"\n"}{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}`)}}}
		u.why = fmt.Sprintf("ExternalSecret %s writes it from %s %s, and %s", e.Metadata.Name, e.StoreKind(), e.Spec.SecretStoreRef.Name, state)
		u.fix = fmt.Sprintf("kubectl describe externalsecret %s -n %s shows the provider's error: a key that does not exist there (remoteRef), or a store whose credentials may not read it.", e.Metadata.Name, ns)
		kind, store := e.StoreKind(), e.Spec.SecretStoreRef.Name
		var storeBad string
		if kind == "ClusterSecretStore" {
			storeBad = providerState(ix.read("clustersecretstores.external-secrets.io"), ix.s.ClusterSecretStores, kind, store)
		} else {
			storeBad = providerState(ix.read("secretstores.external-secrets.io") && ix.nsRead(ns), issuersIn(ix.s.SecretStores, ns), kind, store)
		}
		if storeBad != "" {
			u.why += "; the store it reads through is the cause: " + storeBad
			u.fix = fmt.Sprintf("Fix the store: point secretStoreRef at a %s that exists and is ready, or create %s %s and see that it becomes ready (kubectl describe %s %s): its provider address and the credentials it reads with.", kind, kind, store, strings.ToLower(kind), store)
		}
		if strings.Contains(state, "no status") {
			u.fix = "Check that External Secrets Operator runs (kubectl get pods -n external-secrets) and that its log names this ExternalSecret."
		}
		return u
	}
	return nil
}

// issuersIn are the namespaced issuers or stores of one namespace.
func issuersIn(have []kube.Provider, ns string) []kube.Provider {
	var out []kube.Provider
	for _, x := range have {
		if x.Metadata.Namespace == ns {
			out = append(out, x)
		}
	}
	return out
}
