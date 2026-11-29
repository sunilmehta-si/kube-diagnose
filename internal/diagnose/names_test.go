package diagnose

import "testing"

func TestNearestName(t *testing.T) {
	for _, c := range []struct {
		want string
		have []string
		got  string
	}{
		{"app-configs", []string{"kube-root-ca.crt", "app-config"}, "app-config"},
		{"db_creds", []string{"db-creds", "db-cred"}, "db-creds"},
		{"standart", []string{"standard", "premium"}, "standard"},
		{"web", []string{"api", "db"}, ""},
		{"api", []string{"api"}, ""},
		{"payments", []string{"payment-gateway"}, ""},
		{"pubilc", []string{"private", "public"}, "public"},
	} {
		if got := nearestName(c.want, c.have); got != c.got {
			t.Errorf("nearestName(%q, %v) = %q; want %q", c.want, c.have, got, c.got)
		}
	}
}
