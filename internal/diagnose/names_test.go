package diagnose

import (
	"strings"
	"testing"
	"unicode/utf8"
)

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

// TestClipCutsBetweenCharacters: a log line in another script, or with an emoji, is cut at a character boundary, so
// the report's quoted line and its JSON stay valid UTF-8.
func TestClipCutsBetweenCharacters(t *testing.T) {
	line := strings.Repeat("é", 10) + " 接続が拒否されました 🚫"
	for n := 1; n < len(line); n++ {
		if got := clip(line, n); !utf8.ValidString(got) || len(got) > n+len("…") {
			t.Fatalf("clip(%d) = %q", n, got)
		}
		if got := clipStart(line, n); !utf8.ValidString(got) || len(got) > n+len("…") {
			t.Fatalf("clipStart(%d) = %q", n, got)
		}
	}
	if clip("short", 10) != "short" || clipStart("short", 10) != "short" {
		t.Error("a short line is kept whole")
	}
}
