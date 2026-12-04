package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestProgramCannotFindTheScriptItWasToldToRun(t *testing.T) {
	// python3 manage.py with no workingDir: python names the absolute path, which shows the working directory.
	s := limitApp("python3: can't open file '/manage.py': [Errno 2] No such file or directory")
	c := &s.Pods[0].Spec.Containers[0]
	c.Command = []string{"python3", "manage.py", "runserver", "0.0.0.0:8000"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD400", "Deployment shop/web", "found no file at manage.py", "read from the working directory, which is /: workingDir is unset, so it is the image's WORKDIR")
	if !strings.Contains(f.Fix, "set workingDir") {
		t.Errorf("fix %q", f.Fix)
	}

	// With workingDir set, that is the directory named.
	c.WorkingDir = "/srv"
	s.Logs[0].Lines = []string{"python3: can't open file '/srv/manage.py': [Errno 2] No such file or directory"}
	expect(t, only(t, Diagnose(s)), "KD400", "Deployment shop/web", "read from the container's workingDir, /srv")

	// node, java, ruby, php and the shells say it in their own words.
	for _, tc := range []struct {
		argv []string
		line string
	}{
		{[]string{"node", "/app/server.js"}, "Error: Cannot find module '/app/server.js'"},
		{[]string{"java", "-jar", "app.jar"}, "Error: Unable to access jarfile app.jar"},
		{[]string{"ruby", "app.rb"}, "ruby: No such file or directory -- app.rb (LoadError)"},
		{[]string{"php", "index.php"}, "Could not open input file: index.php"},
		{[]string{"sh", "/scripts/start.sh"}, "sh: can't open '/scripts/start.sh': No such file or directory"},
		{[]string{"bash", "/scripts/start.sh"}, "bash: /scripts/start.sh: No such file or directory"},
	} {
		c.Command, c.WorkingDir = tc.argv, ""
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD400", "Deployment shop/web", "the script it was told to run")
	}

	// A volume mounted over the script's directory hides the image's file; with no command it is the image's own.
	c.Command = nil
	c.VolumeMounts = []kube.VolumeMount{{Name: "data", MountPath: "/app"}}
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "data", EmptyDir: &kube.EmptyDirVolumeSource{}}}
	s.Logs[0].Lines = []string{"python3: can't open file '/app/main.py': [Errno 2] No such file or directory"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD400", "Deployment shop/web", "found no file at /app/main.py", "volume data (emptyDir) is mounted at /app and replaces what the image has there")
	if !strings.Contains(f.Fix, "subPath") || !strings.Contains(f.Evidence[len(f.Evidence)-1].What, "the image's own command") {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence)
	}

	// A module the script loads, reported in the same words, is not the script the command names.
	c.VolumeMounts, s.Pods[0].Spec.Volumes = nil, nil
	c.Command = []string{"node", "/app/server.js"}
	s.Logs[0].Lines = []string{"Error: Cannot find module '/app/lib/db.js'", "Require stack:", "- /app/server.js"}
	if f := only(t, Diagnose(s)); f.Rule == "KD400" {
		t.Errorf("blamed the command for a module its script loads: %s", f.Cause)
	}
}

func TestAppsModuleOrLibraryIsNotInTheImage(t *testing.T) {
	s := limitApp(
		"Traceback (most recent call last):",
		`  File "/app/main.py", line 3, in <module>`,
		"    import requests",
		"ModuleNotFoundError: No module named 'requests'")
	f := only(t, Diagnose(s))
	expect(t, f, "KD401", "Deployment shop/web", "needs Python module requests, which the image does not have")
	if !strings.Contains(f.Fix, "requirements.txt") || !strings.Contains(f.Fix, "a running pod cannot be given it") {
		t.Errorf("fix %q", f.Fix)
	}

	// Node's main file on a volume mounted over /app: the image's node_modules is hidden.
	c := &s.Pods[0].Spec.Containers[0]
	c.VolumeMounts = []kube.VolumeMount{{Name: "src", MountPath: "/app"}}
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "src", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "src"}}}
	s.Logs[0].Lines = []string{"node:internal/modules/cjs/loader:1228", "Error: Cannot find module 'express'", "Require stack:", "- /app/server.js"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD401", "Deployment shop/web", "Node package express", "/app/server.js, is on volume src (PersistentVolumeClaim src) mounted at /app", "node_modules")
	if !strings.Contains(f.Fix, "Mount volume src where the image keeps no files") {
		t.Errorf("fix %q", f.Fix)
	}
	// Code from a ConfigMap hides no packages.
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "src", ConfigMap: &kube.ConfigMapVolumeSource{Name: "src"}}}
	if f := only(t, Diagnose(s)); f.Rule != "KD401" || strings.Contains(f.Cause, "mounted at") {
		t.Errorf("ConfigMap volume: %s %s", f.Rule, f.Cause)
	}
	c.VolumeMounts, s.Pods[0].Spec.Volumes = nil, nil

	// ES modules, Ruby, Java, and the dynamic loader.
	for _, tc := range []struct{ line, has string }{
		{"Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'pg' imported from /app/db.js", "Node package pg"},
		{"/usr/local/lib/ruby/3.4.0/bundled_gems.rb:82:in 'require': cannot load such file -- pg (LoadError)", "Ruby library pg"},
		{"Exception in thread \"main\" java.lang.NoClassDefFoundError: org/slf4j/LoggerFactory", "Java class org.slf4j.LoggerFactory"},
		{"/usr/local/bin/server: error while loading shared libraries: libssl.so.3: cannot open shared object file: No such file or directory", "dynamic loader finds no libssl.so.3"},
		{"ImportError: libGL.so.1: cannot open shared object file: No such file or directory", "shared library libGL.so.1"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD401", "Deployment shop/web", tc.has)
	}

	// PYTHONPATH changes where Python looks, so it is named.
	c.Env = []kube.EnvVar{{Name: "PYTHONPATH", Value: "/srv/lib"}}
	s.Logs[0].Lines = []string{"ModuleNotFoundError: No module named 'shop.settings'"}
	expect(t, only(t, Diagnose(s)), "KD401", "Deployment shop/web", "shop.settings", "sets PYTHONPATH=/srv/lib")
}
