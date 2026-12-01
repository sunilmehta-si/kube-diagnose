package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// The annotations and label that link a ServiceAccount to a cloud identity: an IAM role on EKS (IRSA), a Google
// service account on GKE (Workload Identity), a managed identity or app registration on AKS (Workload Identity).
const (
	awsRoleAnnotation    = "eks.amazonaws.com/role-arn"
	gcpAccountAnnotation = "iam.gke.io/gcp-service-account"
	azureClientIDAnnot   = "azure.workload.identity/client-id"
	azureUseLabel        = "azure.workload.identity/use"
)

// An SDK that walked its whole credential chain and found nothing, per cloud.
var reNoCloudCredentials = []struct {
	cloud string
	re    *regexp.Regexp
}{
	{"aws", regexp.MustCompile(`Unable to locate credentials|NoCredentialProviders|no EC2 IMDS role found|failed to (?:retrieve|refresh cached) credentials|Could not load credentials from any providers|Unable to load (?:AWS )?credentials from any (?:of the )?providers? in the chain|CredentialsProviderError`)},
	{"gcp", regexp.MustCompile(`could not find default credentials|Your default credentials were not found|DefaultCredentialsError|Could not load the default credentials`)},
	{"azure", regexp.MustCompile(`DefaultAzureCredential failed to retrieve a token|(?:WorkloadIdentity|ManagedIdentity)Credential(?: authentication)? (?:authentication )?unavailable|EnvironmentCredential authentication unavailable`)},
}

// serviceAccountOf returns the ServiceAccount a pod runs as: the one its spec names, or default.
func (ix *index) serviceAccountOf(p kube.Pod) (name string, sa *kube.ServiceAccount) {
	name = p.Spec.ServiceAccountName
	if name == "" {
		name = "default"
	}
	for i := range ix.s.ServiceAccounts {
		if x := &ix.s.ServiceAccounts[i]; x.Metadata.Namespace == p.Metadata.Namespace && x.Metadata.Name == name {
			return name, x
		}
	}
	return name, nil
}

// hasEnv reports whether a container's env sets a variable, by value or from a source.
func hasEnv(c kube.Container, name string) bool {
	for _, e := range c.Env {
		if e.Name == name {
			return true
		}
	}
	return false
}

// noCloudCredentials is KD347: the app's cloud SDK finds no credentials, and the pod is not linked to a cloud
// identity. On each cloud a pod gets its identity through its ServiceAccount: an annotation there names the role or
// account, and an admission webhook, at the moment the pod is created, adds the token and the variables the SDK
// reads. A pod created before the annotation was set has neither.
func noCloudCredentials(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	cloud, line := "", ""
	for i := len(lines) - 1; i >= 0 && cloud == ""; i-- {
		for _, c := range reNoCloudCredentials {
			if c.re.MatchString(lines[i]) {
				cloud, line = c.cloud, lines[i]
				break
			}
		}
	}
	if cloud == "" || !ix.read("serviceaccounts") {
		return nil
	}
	name, sa := ix.serviceAccountOf(p)
	if sa == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	ns := p.Metadata.Namespace
	ann := sa.Metadata.Annotations
	ev = append(ev, Evidence{Object: kube.Ref{Kind: "ServiceAccount", Namespace: ns, Name: name}, What: fmt.Sprintf("the pod runs as ServiceAccount %s; its annotations", name),
		Command: cmdGet("serviceaccount", ns, name, "{.metadata.annotations}")})
	head := fmt.Sprintf("container %s exits because its cloud SDK finds no credentials", cs.Name)
	restart := "Then recreate the pods (kubectl rollout restart): the token and the variables are added when a pod is created, not to one that runs."
	var cause, fix string
	switch cloud {
	case "aws":
		switch {
		case ann[awsRoleAnnotation] == "":
			cause = fmt.Sprintf("%s: ServiceAccount %s, which the pod runs as, names no IAM role (it has no %s annotation), so nothing gives the pod an AWS identity", head, name, awsRoleAnnotation)
			fix = fmt.Sprintf("Annotate ServiceAccount %s with %s: the ARN of a role whose trust policy admits system:serviceaccount:%s:%s (or make an EKS Pod Identity association for it). %s", name, awsRoleAnnotation, ns, name, restart)
		case !hasEnv(c, "AWS_WEB_IDENTITY_TOKEN_FILE"):
			cause = fmt.Sprintf("%s: ServiceAccount %s names an IAM role (%s), but the pod has none of what the pod identity webhook adds for it (AWS_ROLE_ARN, AWS_WEB_IDENTITY_TOKEN_FILE and the token volume): the pod was created before the annotation was set, or the webhook is not running", head, name, ann[awsRoleAnnotation])
			fix = "Recreate the pods (kubectl rollout restart) so the webhook can add the token and the variables; if a new pod still lacks them, the pod identity webhook is not installed or does not see this namespace."
		default:
			return nil
		}
	case "gcp":
		if ann[gcpAccountAnnotation] != "" {
			return nil
		}
		cause = fmt.Sprintf("%s: ServiceAccount %s, which the pod runs as, is linked to no Google service account (it has no %s annotation), so the pod has no identity of its own", head, name, gcpAccountAnnotation)
		fix = fmt.Sprintf("Annotate ServiceAccount %s with %s: the Google service account to act as, which must grant roles/iam.workloadIdentityUser to PROJECT.svc.id.goog[%s/%s]; the node pool needs Workload Identity (the GKE metadata server) turned on.", name, gcpAccountAnnotation, ns, name)
	case "azure":
		switch {
		case p.Metadata.Labels[azureUseLabel] != "true":
			cause = fmt.Sprintf("%s: the pod does not carry the label %s: \"true\", and the workload identity webhook adds the token and the AZURE_ variables only to pods that do", head, azureUseLabel)
			fix = fmt.Sprintf("Add the label %s: \"true\" to the pod template (the label goes on the pod, not on the ServiceAccount).", azureUseLabel)
		case ann[azureClientIDAnnot] == "":
			cause = fmt.Sprintf("%s: ServiceAccount %s, which the pod runs as, names no identity (it has no %s annotation)", head, name, azureClientIDAnnot)
			fix = fmt.Sprintf("Annotate ServiceAccount %s with %s: the client ID of the managed identity or app registration, which needs a federated credential for system:serviceaccount:%s:%s. %s", name, azureClientIDAnnot, ns, name, restart)
		default:
			return nil
		}
	}
	return newProblem(p, cs.Name, "KD347", "App finds no cloud credentials: the pod is not linked to a cloud identity", Critical,
		fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "nocloud|"+cloud+"|"+name, fix, ev...)
}

// The cloud's identity service refusing to exchange the pod's ServiceAccount token for the role or account the
// ServiceAccount names.
var (
	reAWSAssumeDenied = regexp.MustCompile(`(?i)sts:AssumeRoleWithWebIdentity|AssumeRoleWithWebIdentity[^"]*(?:AccessDenied|InvalidIdentityToken)|(?:AccessDenied|InvalidIdentityToken)[^"]*AssumeRoleWithWebIdentity`)
	reAWSNoProvider   = regexp.MustCompile(`(?i)No OpenIDConnect provider found`)
	reGCPTokenDenied  = regexp.MustCompile(`iam\.serviceAccounts\.getAccessToken|Unable to generate access token; IAM returned 403`)
	reAzureFederation = regexp.MustCompile(`AADSTS(70021|700016|700211|700213|70025)`)
	reGCPAccount      = regexp.MustCompile(`^[^@]+@([a-z0-9-]+)\.iam\.gserviceaccount\.com$`)
)

// cloudIdentityRefused is KD348: the pod is linked to a cloud identity and the cloud refuses the link. The pod
// presents its ServiceAccount token; the role, the Google service account or the Azure identity must name that
// very ServiceAccount, by namespace and name, as one it trusts. A role copied from another namespace or cluster
// names another.
func cloudIdentityRefused(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	name, sa := ix.serviceAccountOf(p)
	ns := p.Metadata.Namespace
	ann := map[string]string{}
	if sa != nil {
		ann = sa.Metadata.Annotations
	}
	subject := fmt.Sprintf("system:serviceaccount:%s:%s", ns, name)
	var cause, fix, cloud, line string
	if l, m := lastMatch(lines, reAWSAssumeDenied); m != nil {
		cloud, line = "aws", l
		role := ann[awsRoleAnnotation]
		if role == "" {
			role = "the role in AWS_ROLE_ARN"
		}
		cause = fmt.Sprintf("container %s exits because AWS refuses to let the pod assume %s: the role's trust policy does not admit the pod's ServiceAccount, which presents itself as %s", cs.Name, role, subject)
		fix = fmt.Sprintf("In the role's trust policy, allow sts:AssumeRoleWithWebIdentity for the cluster's OIDC provider with the condition that its sub claim is %s (and aud is sts.amazonaws.com). A role written for another namespace, ServiceAccount or cluster names another subject or provider.", subject)
		if reAWSNoProvider.MatchString(strings.Join(lines, " ")) {
			cause = fmt.Sprintf("container %s exits because AWS refuses the pod's ServiceAccount token: the cluster's OIDC issuer is not registered as an identity provider in the AWS account, so no role can trust tokens from this cluster", cs.Name)
			fix = "Register the cluster's OIDC issuer as an IAM identity provider in the account (eksctl utils associate-iam-oidc-provider, or the console), then check the role's trust policy names that provider."
		}
	} else if l, m := lastMatch(lines, reGCPTokenDenied); m != nil {
		cloud, line = "gcp", l
		gsa := ann[gcpAccountAnnotation]
		member := fmt.Sprintf("serviceAccount:PROJECT.svc.id.goog[%s/%s]", ns, name)
		if pm := reGCPAccount.FindStringSubmatch(gsa); pm != nil {
			member = fmt.Sprintf("serviceAccount:%s.svc.id.goog[%s/%s]", pm[1], ns, name)
		}
		who := "the Google service account its ServiceAccount names"
		if gsa != "" {
			who = "Google service account " + gsa
		}
		cause = fmt.Sprintf("container %s exits because Google Cloud refuses to let the pod act as %s: that account does not grant the Workload Identity User role to the pod's ServiceAccount, %s/%s", cs.Name, who, ns, name)
		fix = fmt.Sprintf("Grant roles/iam.workloadIdentityUser on the Google service account to the member %s (the project there is the cluster's, which sets the workload pool). A binding written for another namespace or ServiceAccount names another member.", member)
	} else if l, m := lastMatch(lines, reAzureFederation); m != nil {
		cloud, line = "azure", l
		id := ann[azureClientIDAnnot]
		who := "the identity its ServiceAccount names"
		if id != "" {
			who = "the identity with client ID " + id
		}
		cause = fmt.Sprintf("container %s exits because Microsoft Entra refuses to let the pod act as %s: no federated credential of that identity matches the pod's ServiceAccount token, whose subject is %s", cs.Name, who, subject)
		fix = fmt.Sprintf("Add a federated credential to the identity with subject %s, the cluster's OIDC issuer URL as issuer and api://AzureADTokenExchange as audience; all three must match exactly.", subject)
		if m[1] == "700016" {
			cause = fmt.Sprintf("container %s exits because Microsoft Entra does not know %s in this tenant: the client ID in the ServiceAccount's %s annotation is wrong, or belongs to another tenant", cs.Name, who, azureClientIDAnnot)
			fix = fmt.Sprintf("Set %s on ServiceAccount %s to the client ID of the managed identity or app registration (not its object ID), and azure.workload.identity/tenant-id if it is in another tenant; then recreate the pods.", azureClientIDAnnot, name)
		}
	} else {
		return nil
	}
	ev = append(ev, Evidence{Object: kube.Ref{Kind: "ServiceAccount", Namespace: ns, Name: name}, What: fmt.Sprintf("the pod runs as ServiceAccount %s; its annotations", name),
		Command: cmdGet("serviceaccount", ns, name, "{.metadata.annotations}")})
	return newProblem(p, cs.Name, "KD348", "Cloud identity does not trust the pod's ServiceAccount", Critical,
		fmt.Sprintf("%s; its log says: %q", cause, clip(line, 220)), "cloudtrust|"+cloud+"|"+name, fix, ev...)
}
