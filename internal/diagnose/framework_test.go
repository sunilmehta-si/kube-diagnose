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

func TestAppServerCannotImportTheApp(t *testing.T) {
	s := limitApp("INFO:     Will watch for changes in these directories: ['/']",
		`ERROR:    Error loading ASGI app. Could not import module "main".`)
	c := &s.Pods[0].Spec.Containers[0]
	c.Command = []string{"uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD458", "Deployment shop/web", "cannot import module main: Python looks for it from the image's working directory (WORKDIR)", "the command names main:app")
	if !strings.Contains(f.Fix, "--app-dir") || !strings.Contains(f.Fix, "app.main:app") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{`ERROR:    Error loading ASGI app. Attribute "app" not found in module "main".`}
	expect(t, only(t, Diagnose(s)), "KD458", "Deployment shop/web", "imports module main and finds no app in it")

	// gunicorn: Python's own ModuleNotFoundError for the module the command names is this, not a missing package.
	c.Command, c.WorkingDir = []string{"gunicorn", "-b", "0.0.0.0:8000", "shop.wsgi:application"}, "/srv"
	s.Logs[0].Lines = []string{"[2026-12-06 08:00:00 +0000] [7] [ERROR] Exception in worker process",
		`  File "/usr/local/lib/python3.13/site-packages/gunicorn/util.py", line 370, in import_app`,
		"ModuleNotFoundError: No module named 'shop'"}
	expect(t, only(t, Diagnose(s)), "KD458", "Deployment shop/web", "cannot import module shop.wsgi: Python looks for it from workingDir /srv")
	s.Logs[0].Lines = []string{"Failed to find attribute 'application' in 'shop.wsgi'."}
	expect(t, only(t, Diagnose(s)), "KD458", "Deployment shop/web", "finds no application in it")
	// Another module missing is still KD401.
	s.Logs[0].Lines = []string{"ModuleNotFoundError: No module named 'psycopg'"}
	expect(t, only(t, Diagnose(s)), "KD401", "Deployment shop/web", "Python module psycopg")
}

func TestPackageManagerFindsNoPackageJSONOrScript(t *testing.T) {
	s := limitApp("npm error code ENOENT",
		"npm error syscall open",
		"npm error path /package.json",
		"npm error errno -2",
		"npm error enoent Could not read package.json: Error: ENOENT: no such file or directory, open '/package.json'",
		"npm error enoent This is related to npm not being able to find a file.")
	s.Pods[0].Spec.Containers[0].Command = []string{"npm", "start"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD466", "Deployment shop/web", "looks for package.json in /, its working directory, and there is none", "sets no workingDir", `runs "npm start"`)
	s.Logs[0].Lines = []string{`npm error Missing script: "start"`, "npm error", "npm error Did you mean one of these?", "npm error   npm run serve # run the \"serve\" package script", "npm error   npm run build # run the \"build\" package script"}
	expect(t, only(t, Diagnose(s)), "KD466", "Deployment shop/web", `package.json has no script "start"`, "it has serve, build")
	s.Logs[0].Lines = []string{"ERR_PNPM_NO_SCRIPT  Missing script: start"}
	expect(t, only(t, Diagnose(s)), "KD466", "Deployment shop/web", `no script "start"`)
	s.Logs[0].Lines = []string{`error Couldn't find a package.json file in "/srv"`}
	expect(t, only(t, Diagnose(s)), "KD466", "Deployment shop/web", "looks for package.json in /srv")
}
