package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestWebFrameworkHasNoSecretKey(t *testing.T) {
	s := limitApp("Traceback (most recent call last):",
		`  File "/usr/local/lib/python3.13/site-packages/django/conf/__init__.py", line 228, in __init__`,
		`    raise ImproperlyConfigured("The SECRET_KEY setting must not be empty.")`,
		"django.core.exceptions.ImproperlyConfigured: The SECRET_KEY setting must not be empty.")
	f := only(t, Diagnose(s))
	expect(t, f, "KD455", "Deployment shop/web", "Django's SECRET_KEY setting is empty")
	if !strings.Contains(f.Fix, "secrets.token_urlsafe") || !strings.Contains(f.Fix, "same across replicas") {
		t.Errorf("fix %q", f.Fix)
	}
	// A Secret of the namespace has the key, and the container does not load it.
	s.Secrets = []kube.KeySet{keys("shop", "web-secrets", "DJANGO_SECRET_KEY")}
	f = only(t, Diagnose(s))
	expect(t, f, "KD455", "Deployment shop/web", "Secret web-secrets of the namespace has key DJANGO_SECRET_KEY, and the container does not load it")

	for l, want := range map[string]string{
		"/usr/local/bundle/gems/railties-8.1.1/lib/rails/application.rb:470:in 'Rails::Application#secret_key_base': Missing `secret_key_base` for 'production' environment, set this string with `bin/rails credentials:edit` (ArgumentError)": "no secret_key_base for its production environment",
		"Missing encryption key to decrypt file with. Ask your team for your master key and write it to /rails/config/master.key or put it in the ENV['RAILS_MASTER_KEY'].":                                                                     "there is no master key",
		"/usr/local/bundle/gems/activesupport-8.1.1/lib/active_support/message_encryptor.rb:259:in 'ActiveSupport::MessageEncryptor#_decrypt': ActiveSupport::MessageEncryptor::InvalidMessage":                                                 "RAILS_MASTER_KEY is not the key",
		"[2026-12-06 08:00:01] production.ERROR: No application encryption key has been specified. {\"exception\":\"[object] (Illuminate\\\\Encryption\\\\MissingAppKeyException(code: 0)":                                                      "Laravel has no APP_KEY",
	} {
		s.Logs[0].Lines = []string{l}
		expect(t, only(t, Diagnose(s)), "KD455", "Deployment shop/web", want)
	}
	// A variable of another name is named.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "SECRET_KEY_BASE_PROD", Value: "x"}}
	s.Logs[0].Lines = []string{"Missing `secret_key_base` for 'production' environment, set this string with `bin/rails credentials:edit` (ArgumentError)"}
	expect(t, only(t, Diagnose(s)), "KD455", "Deployment shop/web", "the container sets SECRET_KEY_BASE_PROD, which the framework does not read")
}
