package diagnose

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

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

// otherKind says that what an object names by the wrong kind exists as the other one: the kind left out of an issuerRef
// or a secretStoreRef means the one that serves only its own namespace. It is "" when there is no such object, or the
// list of them was not read.
func otherKind(read bool, have []kube.Provider, kind, name string) string {
	for _, x := range have {
		if read && x.Metadata.Name == name {
			return fmt.Sprintf("; there is a %s %s, and a reference that does not say kind: %s is not to it", kind, name, kind)
		}
	}
	return ""
}

// fixProvider is the fix for an issuer or store in the state providerState gives: one that exists is to be made ready,
// one that does not is to be created, or another named (point).
func fixProvider(bad, kind, ns, name, point string) string {
	describe := fmt.Sprintf("kubectl describe %s %s", strings.ToLower(kind), word(name))
	if !strings.HasPrefix(kind, "Cluster") {
		describe += " -n " + word(ns)
	}
	if strings.Contains(bad, "is not ready") {
		return fmt.Sprintf("Fix %s %s, which exists and is not ready: its condition says what it lacks (%s).", kind, name, describe)
	}
	return fmt.Sprintf("%s at one that exists and is ready, or create %s %s and see that it becomes ready (%s).", point, kind, name, describe)
}

// issuerTrouble is why the issuer a Certificate names cannot sign for it: it does not exist, or is not ready; with the
// fix. Both are "" when it is fine, belongs to another API group, or was not read.
func issuerTrouble(ix *index, c kube.Certificate) (bad, fix string) {
	ns, kind, issuer := c.Metadata.Namespace, c.IssuerKind(), c.Spec.IssuerRef.Name
	if g := c.Spec.IssuerRef.Group; g != "" && g != "cert-manager.io" {
		return "", ""
	}
	if kind == "ClusterIssuer" {
		bad = providerState(ix.read("clusterissuers.cert-manager.io"), ix.s.ClusterIssuers, kind, issuer)
	} else {
		bad = providerState(ix.read("issuers.cert-manager.io") && ix.nsRead(ns), issuersIn(ix.s.Issuers, ns), kind, issuer)
	}
	if bad == "" {
		return "", ""
	}
	if kind == "Issuer" && strings.Contains(bad, "does not exist") {
		if other := otherKind(ix.read("clusterissuers.cert-manager.io"), ix.s.ClusterIssuers, "ClusterIssuer", issuer); other != "" {
			return bad + other, fmt.Sprintf("Set kind: ClusterIssuer in Certificate %s's issuerRef: without a kind it means an Issuer of the Certificate's own namespace.", c.Metadata.Name)
		}
	}
	fix = fixProvider(bad, kind, ns, issuer, "Point the Certificate's issuerRef")
	if kind == "Issuer" {
		fix += " An Issuer serves only its own namespace; a ClusterIssuer serves all."
	}
	return bad, fix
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
		u.fix = fmt.Sprintf("kubectl describe certificate %s -n %s shows where issuance stands, and its CertificateRequest and, for ACME, its Order and Challenges why it stops.", word(c.Metadata.Name), word(ns))
		if bad, fix := issuerTrouble(ix, c); bad != "" {
			u.why += "; the issuer it names is the cause: " + bad
			u.fix = fix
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
		if keys := e.RemoteKeys(); len(keys) > 0 && strings.Contains(state, "from provider") {
			u.why += "; it asks the store for " + clip(strings.Join(keys, ", "), 200)
		}
		u.fix = "See that the store has each key the ExternalSecret asks for (remoteRef), spelled the same, and that the store's credentials may read it. " + providersError(e)
		kind, store := e.StoreKind(), e.Spec.SecretStoreRef.Name
		var storeBad string
		if kind == "ClusterSecretStore" {
			storeBad = providerState(ix.read("clustersecretstores.external-secrets.io"), ix.s.ClusterSecretStores, kind, store)
		} else {
			storeBad = providerState(ix.read("secretstores.external-secrets.io") && ix.nsRead(ns), issuersIn(ix.s.SecretStores, ns), kind, store)
		}
		other := ""
		if kind == "SecretStore" && strings.Contains(storeBad, "does not exist") {
			other = otherKind(ix.read("clustersecretstores.external-secrets.io"), ix.s.ClusterSecretStores, "ClusterSecretStore", store)
		}
		if other != "" {
			u.why += "; the store it reads through is the cause: " + storeBad + other
			u.fix = fmt.Sprintf("Set kind: ClusterSecretStore in ExternalSecret %s's secretStoreRef: without a kind it means a SecretStore of the ExternalSecret's own namespace.", e.Metadata.Name)
		} else if storeBad != "" {
			u.why += "; the store it reads through is the cause: " + storeBad
			u.fix = fixProvider(storeBad, kind, ns, store, "Point secretStoreRef") + " A store needs its provider's address and credentials that may read."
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

// certificateConsumers names what serves or mounts a Certificate's Secret: Ingresses, Gateway listeners, pods.
func certificateConsumers(ix *index, ns, secret string) []string {
	var out []string
	for _, ing := range ix.s.Ingresses {
		for _, t := range ing.Spec.TLS {
			if ing.Metadata.Namespace == ns && t.SecretName == secret {
				out = append(out, "Ingress "+ing.Metadata.Name)
				break
			}
		}
	}
	for _, gw := range ix.s.Gateways {
		for _, l := range gw.Spec.Listeners {
			if l.TLS == nil {
				continue
			}
			for _, c := range l.TLS.CertificateRefs {
				refNS := c.Namespace
				if refNS == "" {
					refNS = gw.Metadata.Namespace
				}
				if refNS == ns && c.Name == secret {
					out = append(out, fmt.Sprintf("listener %s of Gateway %s", l.Name, gw.Metadata.Name))
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, p := range ix.s.Pods {
		for _, v := range p.Spec.Volumes {
			if p.Metadata.Namespace == ns && v.Secret != nil && v.Secret.SecretName == secret {
				r := ix.owner(p)
				if o := r.Kind + " " + r.Name; !seen[o] {
					seen[o] = true
					out = append(out, o)
				}
			}
		}
	}
	return out
}

// providersError says where External Secrets Operator writes what the provider answered. Its condition says only that it
// could not get the data, and so does the event of a 2.x release: the answer may carry the secret (markAsFailed in
// pkg/controllers/externalsecret). An older release wrote it in the event, which is not quoted here for that reason.
func providersError(e kube.ExternalSecret) string {
	return fmt.Sprintf("The provider's own error is in the operator's log (kubectl logs -n external-secrets deployment/external-secrets, by the names its Helm chart gives); an older release also writes it in an event: kubectl describe externalsecret %s -n %s.",
		word(e.Metadata.Name), word(e.Metadata.Namespace))
}

// certificateNotRenewed is KD422: a Certificate whose certificate has expired, or is past the time cert-manager meant
// to renew it, and whose renewal fails. The Secret still holds the old certificate, so nothing else notices until it
// expires: then every client that checks certificates refuses the servers that serve it.
func certificateNotRenewed(ix *index) []Finding {
	var out []Finding
	now := ix.s.CollectedAt
	for _, c := range ix.s.Certificates {
		st := c.Status
		if st.NotAfter == nil || now.IsZero() {
			continue
		}
		expired := now.After(*st.NotAfter)
		overdue := st.RenewalTime != nil && now.Sub(*st.RenewalTime) > time.Hour && (st.LastFailureTime != nil || st.FailedIssuanceAttempts > 0)
		if !expired && !overdue {
			continue
		}
		ns := c.Metadata.Namespace
		users := certificateConsumers(ix, ns, c.Spec.SecretName)
		served := "nothing in the namespace serves it yet"
		if len(users) > 0 {
			served = "it is served by " + strings.Join(users, ", ")
		}
		why := "cert-manager has not renewed it"
		if cond, ok := kube.FindCondition(st.Conditions, "Issuing"); ok && cond.Message != "" {
			// True while cert-manager is at it, for as long as the issuer does not sign; False once an attempt has failed.
			why = fmt.Sprintf("its renewal fails (%s): %q", cond.Reason, clipStart(cond.Message, 240))
			if cond.Status == "True" {
				why = fmt.Sprintf("its renewal has started and does not finish (%s): %q", cond.Reason, clipStart(cond.Message, 240))
			}
		} else if cond, ok := kube.FindCondition(st.Conditions, "Ready"); ok && cond.Status == "False" {
			why = fmt.Sprintf("it is not ready (%s): %q", cond.Reason, clip(cond.Message, 200))
		}
		if st.FailedIssuanceAttempts > 0 {
			why += fmt.Sprintf("; %d issuance attempts have failed, and cert-manager waits longer before each retry", st.FailedIssuanceAttempts)
		}
		issuerBad, issuerFix := issuerTrouble(ix, c)
		if issuerBad != "" {
			why += "; the issuer it names is the cause: " + issuerBad
		}
		f := Finding{Rule: "KD422", Title: "Certificate is not renewed", Severity: Warning, Object: c.Ref(),
			Evidence: []Evidence{{Object: c.Ref(), What: fmt.Sprintf("Certificate %s writes Secret %s, and %s", c.Metadata.Name, c.Spec.SecretName, why),
				Command: cmdGet("certificate", ns, c.Metadata.Name, `{.status.notAfter} {.status.renewalTime} {.status.failedIssuanceAttempts}{"\n"}{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}`)}},
			Fix: fmt.Sprintf("kubectl describe certificate %s -n %s and its latest CertificateRequest (and, for ACME, Order and Challenges) say why issuance fails; fix that, then kubectl cert-manager renew %s -n %s (or delete the failed CertificateRequest) to retry at once.", word(c.Metadata.Name), word(ns), word(c.Metadata.Name), word(ns))}
		if issuerBad != "" {
			f.Fix = issuerFix + fmt.Sprintf(" cert-manager then renews the certificate; kubectl cert-manager renew %s -n %s has it try at once.", word(c.Metadata.Name), word(ns))
		}
		if expired {
			f.Cause = fmt.Sprintf("the certificate in Secret %s expired at %s, and %s, so clients that check certificates refuse it; %s", c.Spec.SecretName, st.NotAfter.UTC().Format(time.RFC3339), why, served)
			if len(users) > 0 {
				f.Severity = Critical
			}
		} else {
			f.Cause = fmt.Sprintf("cert-manager meant to renew the certificate in Secret %s at %s, and %s; it expires at %s, %s after this diagnosis, and then clients that check certificates refuse it; %s",
				c.Spec.SecretName, st.RenewalTime.UTC().Format(time.RFC3339), why, st.NotAfter.UTC().Format(time.RFC3339), inDays(st.NotAfter.Sub(now)), served)
		}
		out = append(out, f)
	}
	return out
}

// clipStart keeps the end of a long message, where cert-manager and many controllers put the cause after the
// layers that wrap it.
func clipStart(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		i := len(s) - n
		for i < len(s) && !utf8.RuneStart(s[i]) {
			i++
		}
		return "…" + s[i:]
	}
	return s
}

// inDays says a duration of two days or more in days, a shorter one in hours, and one under two hours in minutes.
func inDays(d time.Duration) string {
	if d < 2*time.Hour {
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	return fmt.Sprintf("%d hours", int(d.Hours()))
}

// externalSecretStale is KD423: an ExternalSecret that no longer syncs while its Secret exists. The Secret keeps the
// last copy the operator wrote, so a password or key rotated in the provider does not reach the cluster, and the
// apps that read it fail when the old one stops working.
func externalSecretStale(ix *index) []Finding {
	var out []Finding
	for _, e := range ix.s.ExternalSecrets {
		ns, name := e.Metadata.Namespace, e.TargetName()
		if _, exists, known := ix.keySet("secret", ns, name); !known || !exists {
			continue // a missing Secret is KD421's, from what needs it
		}
		cond, ok := kube.FindCondition(e.Status.Conditions, "Ready")
		if !ok || cond.Status != "False" {
			continue
		}
		since := "it last wrote the Secret at a time it does not say"
		if t := e.Status.RefreshTime; t != nil {
			since = fmt.Sprintf("it last wrote the Secret at %s, %s before this diagnosis", t.UTC().Format(time.RFC3339), inDays(ix.s.CollectedAt.Sub(*t)))
		}
		cause := fmt.Sprintf("ExternalSecret %s no longer syncs Secret %s from %s %s (%s): %q; %s, so a value changed in the provider since, a rotated password for one, has not reached the cluster",
			e.Metadata.Name, name, e.StoreKind(), e.Spec.SecretStoreRef.Name, cond.Reason, clipStart(cond.Message, 200), since)
		if keys := e.RemoteKeys(); len(keys) > 0 && strings.Contains(cond.Message, "from provider") {
			cause += "; it asks the store for " + clip(strings.Join(keys, ", "), 200)
		}
		kind, store := e.StoreKind(), e.Spec.SecretStoreRef.Name
		var bad string
		if kind == "ClusterSecretStore" {
			bad = providerState(ix.read("clustersecretstores.external-secrets.io"), ix.s.ClusterSecretStores, kind, store)
		} else {
			bad = providerState(ix.read("secretstores.external-secrets.io") && ix.nsRead(ns), issuersIn(ix.s.SecretStores, ns), kind, store)
		}
		if bad != "" {
			cause += "; the store it reads through is the cause: " + bad
		}
		out = append(out, Finding{Rule: "KD423", Title: "ExternalSecret no longer syncs its Secret", Severity: Warning, Object: e.Ref(), Cause: cause,
			Evidence: []Evidence{{Object: e.Ref(), What: fmt.Sprintf("ExternalSecret %s's Ready condition and last refresh", e.Metadata.Name),
				Command: cmdGet("externalsecret", ns, e.Metadata.Name, `{.status.refreshTime}{"\n"}{range .status.conditions[*]}{.type}={.status} {.reason}: {.message}{"\n"}{end}`)}},
			Fix: fmt.Sprintf("Fix the store's credentials or the key the ExternalSecret reads, and the operator writes the Secret again at its next refresh, or at once after kubectl annotate externalsecret %s -n %s force-sync=$(date +%%s) --overwrite. Pods read env only when they start: restart those that take it as env. %s", word(e.Metadata.Name), word(ns), providersError(e))})
	}
	return out
}

// shimAsked is what an Ingress's or Gateway's cert-manager annotation asks for, when no Certificate writes the Secret
// it names: the clause to add to the cause, and the fix; "" when the object asks cert-manager for nothing, a
// Certificate writes the Secret, or Certificates were not read. cert-manager's ingress-shim makes a Certificate for
// each annotated Ingress's tls entry; its gateway-shim does so only when cert-manager runs with the Gateway API
// enabled, which it does not by default.
func shimAsked(ix *index, kind string, annotations map[string]string, ns, secret string) (string, string) {
	key := "cert-manager.io/cluster-issuer"
	issuer := annotations[key]
	if issuer == "" {
		key = "cert-manager.io/issuer"
		issuer = annotations[key]
	}
	if issuer == "" || !ix.read("certificates.cert-manager.io") || !ix.nsRead(ns) {
		return "", ""
	}
	for _, c := range ix.s.Certificates {
		if c.Metadata.Namespace == ns && c.Spec.SecretName == secret {
			return "", ""
		}
	}
	clause := fmt.Sprintf("; the %s asks cert-manager for it (annotation %s: %s), and no Certificate writes it: cert-manager is not installed or does not watch this namespace", kind, key, issuer)
	fix := "Install cert-manager, or check that it runs and watches this namespace (kubectl get pods -n cert-manager); its ingress-shim then makes the Certificate."
	if kind == "Gateway" {
		clause += ", or runs without the Gateway API enabled, which its gateway-shim needs and which is off by default"
		fix = "Enable the Gateway API in cert-manager (the controller's --enable-gateway-api flag, or enableGatewayAPI: true in its configuration file) and restart it, so its gateway-shim makes the Certificate; or create the Certificate yourself, with secretName " + secret + "."
	}
	return clause, fix
}
