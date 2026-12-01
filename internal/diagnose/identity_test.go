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
