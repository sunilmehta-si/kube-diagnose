package diagnose

import (
	"fmt"
	"regexp"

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
