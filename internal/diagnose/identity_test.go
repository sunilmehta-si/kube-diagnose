package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// cloudApp is Deployment web, crash-looping with the given log, running as ServiceAccount web.
func cloudApp(log ...string) *snapshot.Snapshot {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	p.Spec.ServiceAccountName = "web"
	crashed(&p, 1, "Error", 5)
	s.Pods = []kube.Pod{p}
	s.ServiceAccounts = []kube.ServiceAccount{{Metadata: kube.ObjectMeta{Name: "default", Namespace: "shop"}}, {Metadata: kube.ObjectMeta{Name: "web", Namespace: "shop"}}}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: log}}
	return s
}

func TestAppFindsNoCloudCredentials(t *testing.T) {
	// AWS: the ServiceAccount names no role.
	s := cloudApp("botocore.exceptions.NoCredentialsError: Unable to locate credentials")
	f := only(t, Diagnose(s))
	expect(t, f, "KD347", "Deployment shop/web", "its cloud SDK finds no credentials", "ServiceAccount web, which the pod runs as, names no IAM role (it has no eks.amazonaws.com/role-arn annotation)")
	if !strings.Contains(f.Fix, "system:serviceaccount:shop:web") || !strings.Contains(f.Fix, "kubectl rollout restart") {
		t.Errorf("fix %q", f.Fix)
	}
	// It names one, and the pod was created before it did: the webhook's variables are not there.
	s.ServiceAccounts[1].Metadata.Annotations = map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/shop-web"}
	for _, l := range []string{
		"NoCredentialProviders: no valid providers in chain. Deprecated.",
		"operation error S3: GetObject, get identity: get credentials: failed to refresh cached credentials, no EC2 IMDS role found",
		"com.amazonaws.SdkClientException: Unable to load AWS credentials from any provider in the chain",
	} {
		s.Logs[0].Lines = []string{l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD347", "Deployment shop/web", "names an IAM role (arn:aws:iam::111122223333:role/shop-web), but the pod has none of what the pod identity webhook adds")
	}
	// With the webhook's variables in place the cause is elsewhere.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "AWS_ROLE_ARN", Value: "arn:aws:iam::111122223333:role/shop-web"}, {Name: "AWS_WEB_IDENTITY_TOKEN_FILE", Value: "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"}}
	if f = only(t, Diagnose(s)); f.Rule == "KD347" {
		t.Errorf("identity in place: %s", f.Cause)
	}
	// Google Cloud.
	s = cloudApp("google.auth.exceptions.DefaultCredentialsError: Your default credentials were not found.")
	f = only(t, Diagnose(s))
	expect(t, f, "KD347", "Deployment shop/web", "is linked to no Google service account (it has no iam.gke.io/gcp-service-account annotation)")
	if !strings.Contains(f.Fix, "PROJECT.svc.id.goog[shop/web]") {
		t.Errorf("fix %q", f.Fix)
	}
	// Azure: the label goes on the pod, the client ID on the ServiceAccount.
	s = cloudApp("azure.identity._exceptions.CredentialUnavailableError: DefaultAzureCredential failed to retrieve a token from the included credentials.")
	f = only(t, Diagnose(s))
	expect(t, f, "KD347", "Deployment shop/web", `the pod does not carry the label azure.workload.identity/use: "true"`)
	s.Pods[0].Metadata.Labels["azure.workload.identity/use"] = "true"
	f = only(t, Diagnose(s))
	expect(t, f, "KD347", "Deployment shop/web", "names no identity (it has no azure.workload.identity/client-id annotation)")
	// A pod that names no ServiceAccount runs as default.
	s = cloudApp("Unable to locate credentials")
	s.Pods[0].Spec.ServiceAccountName = ""
	expect(t, only(t, Diagnose(s)), "KD347", "Deployment shop/web", "ServiceAccount default, which the pod runs as")
}

func TestCloudIdentityDoesNotTrustThePodsServiceAccount(t *testing.T) {
	// AWS: the role's trust policy names another subject.
	s := cloudApp("An error occurred (AccessDenied) when calling the AssumeRoleWithWebIdentity operation: Not authorized to perform sts:AssumeRoleWithWebIdentity")
	s.ServiceAccounts[1].Metadata.Annotations = map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/shop-web"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD348", "Deployment shop/web", "AWS refuses to let the pod assume arn:aws:iam::111122223333:role/shop-web", "presents itself as system:serviceaccount:shop:web")
	if !strings.Contains(f.Fix, "its sub claim is system:serviceaccount:shop:web") {
		t.Errorf("fix %q", f.Fix)
	}
	// The cluster's issuer is not a provider in the account at all.
	s.Logs[0].Lines = []string{"WebIdentityErr: failed to retrieve credentials caused by: InvalidIdentityToken: No OpenIDConnect provider found in your account for https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE, calling AssumeRoleWithWebIdentity"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD348", "Deployment shop/web", "the cluster's OIDC issuer is not registered as an identity provider in the AWS account")
	// Google Cloud: the member to bind carries the project of the account, the namespace and the ServiceAccount.
	s = cloudApp("google.auth.exceptions.RefreshError: ('Unable to acquire impersonated credentials', '{\"error\": {\"code\": 403, \"message\": \"Permission 'iam.serviceAccounts.getAccessToken' denied on resource (or it may not exist).\"}}')")
	s.ServiceAccounts[1].Metadata.Annotations = map[string]string{"iam.gke.io/gcp-service-account": "shop-web@acme-prod.iam.gserviceaccount.com"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD348", "Deployment shop/web", "refuses to let the pod act as Google service account shop-web@acme-prod.iam.gserviceaccount.com", "the pod's ServiceAccount, shop/web")
	if !strings.Contains(f.Fix, "serviceAccount:acme-prod.svc.id.goog[shop/web]") {
		t.Errorf("fix %q", f.Fix)
	}
	// Azure: no federated credential for this subject, and a client ID the tenant does not know.
	s = cloudApp("azure.core.exceptions.ClientAuthenticationError: AADSTS70021: No matching federated identity record found for presented assertion.")
	s.Pods[0].Metadata.Labels["azure.workload.identity/use"] = "true"
	s.ServiceAccounts[1].Metadata.Annotations = map[string]string{"azure.workload.identity/client-id": "5f3c1a2b-0000-4000-8000-9d8e7f6a5b4c"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD348", "Deployment shop/web", "no federated credential of that identity matches the pod's ServiceAccount token, whose subject is system:serviceaccount:shop:web")
	s.Logs[0].Lines = []string{"AADSTS700016: Application with identifier '5f3c1a2b-0000-4000-8000-9d8e7f6a5b4c' was not found in the directory 'Acme'."}
	f = only(t, Diagnose(s))
	expect(t, f, "KD348", "Deployment shop/web", "does not know the identity with client ID 5f3c1a2b-0000-4000-8000-9d8e7f6a5b4c in this tenant")
}

func TestAppActsAsTheNodesCloudIdentity(t *testing.T) {
	s := cloudApp("botocore.exceptions.ClientError: An error occurred (AccessDenied) when calling the GetObject operation: User: arn:aws:sts::111122223333:assumed-role/eks-node-group-role/i-0abc123def4567890 is not authorized to perform: s3:GetObject on resource: arn:aws:s3:::shop-assets/logo.png")
	f := only(t, Diagnose(s))
	expect(t, f, "KD349", "Deployment shop/web", "the caller AWS names is the node (role eks-node-group-role, instance i-0abc123def4567890), not the pod", "ServiceAccount web, which the pod runs as, names no IAM role")
	if !strings.Contains(f.Fix, "Do not add the permission to the node's role") {
		t.Errorf("fix %q", f.Fix)
	}
	// The ServiceAccount names a role the pod was created before.
	s.ServiceAccounts[1].Metadata.Annotations = map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/shop-web"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD349", "Deployment shop/web", "the pod was created before that, or the pod identity webhook is not running")
	// The pod has the variables, and the app still calls as the node.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "AWS_WEB_IDENTITY_TOKEN_FILE", Value: "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD349", "Deployment shop/web", "the app's SDK is not using them")
	// A refusal that names the pod's own role is a missing permission, and no finding of this rule.
	s.Logs[0].Lines = []string{"An error occurred (AccessDenied) when calling the GetObject operation: User: arn:aws:sts::111122223333:assumed-role/shop-web/botocore-session-1764490000 is not authorized to perform: s3:GetObject"}
	if f = only(t, Diagnose(s)); f.Rule == "KD349" {
		t.Errorf("the pod's own role: %s", f.Cause)
	}
	// Google Cloud: the Compute Engine default account is the node's.
	s = cloudApp("google.api_core.exceptions.Forbidden: 403 GET https://storage.googleapis.com/storage/v1/b/shop-assets/o/logo.png: 123456789012-compute@developer.gserviceaccount.com does not have storage.objects.get access to the Google Cloud Storage object.")
	f = only(t, Diagnose(s))
	expect(t, f, "KD349", "Deployment shop/web", "the caller it names is 123456789012-compute@developer.gserviceaccount.com, the Compute Engine default account the node runs as", "is linked to no Google service account")
	s.ServiceAccounts[1].Metadata.Annotations = map[string]string{"iam.gke.io/gcp-service-account": "shop-web@acme-prod.iam.gserviceaccount.com"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD349", "Deployment shop/web", "Workload Identity is not in effect for this pod")
}

// EKS Pod Identity links a pod to a role by an association, with no annotation on the ServiceAccount: the pod then
// carries AWS_CONTAINER_CREDENTIALS_FULL_URI, and is not a pod that "names no IAM role".
func TestPodWithAnEKSPodIdentityAssociationIsLinked(t *testing.T) {
	env := []kube.EnvVar{{Name: "AWS_CONTAINER_CREDENTIALS_FULL_URI", Value: "http://169.254.170.23/v1/credentials"},
		{Name: "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", Value: "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token"}}
	s := cloudApp("botocore.exceptions.ClientError: An error occurred (AccessDenied) when calling the GetObject operation: User: arn:aws:sts::111122223333:assumed-role/eks-node-group-role/i-0abc123def4567890 is not authorized to perform: s3:GetObject on resource: arn:aws:s3:::shop-assets/logo.png")
	s.Pods[0].Spec.Containers[0].Env = env
	f := only(t, Diagnose(s))
	expect(t, f, "KD349", "Deployment shop/web", "the caller AWS names is the node", "the pod has an EKS Pod Identity association (AWS_CONTAINER_CREDENTIALS_FULL_URI is set), so the app's SDK is not using it")
	if strings.Contains(f.Cause, "names no IAM role") || strings.Contains(f.Fix, "annotate ServiceAccount") || !strings.Contains(f.Fix, "Do not add the permission to the node's role") {
		t.Errorf("cause %q fix %q", f.Cause, f.Fix)
	}
	// No credentials at all: the pod is linked, so this is not the rule for a pod that is not.
	s = cloudApp("botocore.exceptions.NoCredentialsError: Unable to locate credentials")
	s.Pods[0].Spec.Containers[0].Env = env
	if f := only(t, Diagnose(s)); f.Rule == "KD347" {
		t.Errorf("a pod with a Pod Identity association: %s", f.Cause)
	}
}
