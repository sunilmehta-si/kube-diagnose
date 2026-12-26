package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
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

func TestAppCannotParseAConfigFileFromAConfigMap(t *testing.T) {
	s := limitApp(`time=2026-12-04T08:00:01Z level=ERROR msg="load config" path=/etc/shop/config.yaml err="yaml: line 7: found character that cannot start any token"`)
	c := &s.Pods[0].Spec.Containers[0]
	c.VolumeMounts = []kube.VolumeMount{{Name: "config", MountPath: "/etc/shop"}}
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "config", ConfigMap: &kube.ConfigMapVolumeSource{Name: "shop-config"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD402", "Deployment shop/web", "cannot parse /etc/shop/config.yaml, which is key config.yaml of ConfigMap shop-config mounted from volume config", "at line 7")
	if !strings.Contains(f.Fix, "restart the pods") || !strings.Contains(f.Evidence[len(f.Evidence)-1].Command, `{.data.config\.yaml}`) {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence[len(f.Evidence)-1])
	}

	// A Python traceback names the path in the open() call, a few lines above the error; items map path to key.
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "config", Secret: &kube.SecretVolumeSource{SecretName: "shop-settings",
		Items: []kube.KeyToPath{{Key: "settings", Path: "settings.json"}}}}}
	s.Logs[0].Lines = []string{
		"Traceback (most recent call last):",
		`  File "/app/main.py", line 9, in <module>`,
		`    cfg = json.load(open("/etc/shop/settings.json"))`,
		"json.decoder.JSONDecodeError: Expecting property name enclosed in double quotes: line 4 column 1 (char 61)",
	}
	expect(t, only(t, Diagnose(s)), "KD402", "Deployment shop/web", "key settings of Secret shop-settings", "at line 4")

	// A subPath mount is the key the subPath names.
	c.VolumeMounts = []kube.VolumeMount{{Name: "config", MountPath: "/app/config.json", SubPath: "config.json"}}
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "config", ConfigMap: &kube.ConfigMapVolumeSource{Name: "web"}}}
	s.Logs[0].Lines = []string{"SyntaxError: /app/config.json: Unexpected token } in JSON at position 120"}
	expect(t, only(t, Diagnose(s)), "KD402", "Deployment shop/web", "key config.json of ConfigMap web")

	// nginx, HAProxy, INI and XML, each with its own way to check the file.
	c.VolumeMounts = []kube.VolumeMount{{Name: "config", MountPath: "/etc/nginx/conf.d"}}
	for _, tc := range []struct {
		lines      []string
		has, check string
	}{
		{[]string{`2026/12/04 08:00:01 [emerg] 1#1: directive "proxy_pass" is not terminated by ";" in /etc/nginx/conf.d/default.conf:12`}, "key default.conf of ConfigMap web mounted from volume config: the file is the key's text as stored, and the parser stops at line 12", "nginx -t"},
		{[]string{`[ALERT]    (1) : config : parsing [/etc/nginx/conf.d/haproxy.cfg:7] : unknown keyword 'bakend' out of section.`}, "key haproxy.cfg of ConfigMap web", "haproxy -c -f"},
		{[]string{"configparser.MissingSectionHeaderError: File contains no section headers.", "file: '/etc/nginx/conf.d/app.ini', line: 1"}, "at line 1", "[section]"},
		{[]string{`  File "/app/main.py", line 3, in <module>`, `    tree = ET.parse("/etc/nginx/conf.d/rules.xml")`, "xml.etree.ElementTree.ParseError: mismatched tag: line 5, column 2"}, "key rules.xml of ConfigMap web", "xmllint"},
	} {
		s.Logs[0].Lines = tc.lines
		f := only(t, Diagnose(s))
		expect(t, f, "KD402", "Deployment shop/web", tc.has)
		if !strings.Contains(f.Fix, tc.check) {
			t.Errorf("%s: fix %q", tc.has, f.Fix)
		}
	}

	// A file that is not on a ConfigMap or Secret volume, or a certificate that does not parse, is not this rule.
	s.Logs[0].Lines = []string{"failed to parse /etc/app/config.yaml: yaml: line 2: mapping values are not allowed in this context"}
	if f := only(t, Diagnose(s)); f.Rule == "KD402" {
		t.Errorf("blamed a file the image has: %s", f.Cause)
	}
	c.VolumeMounts = []kube.VolumeMount{{Name: "config", MountPath: "/etc/tls"}}
	s.Logs[0].Lines = []string{"failed to parse certificate /etc/tls/tls.crt: x509: malformed certificate"}
	if f := only(t, Diagnose(s)); f.Rule == "KD402" {
		t.Errorf("took a certificate for a config file: %s", f.Cause)
	}
}

func TestAppListensOnAnotherPortThanItsProbeChecks(t *testing.T) {
	s := snap()
	p := pod("web-5c7d9-qwert", "web")
	notReady(&p)
	c := &p.Spec.Containers[0]
	c.Command = []string{"python3", "-u", "-m", "http.server", "8000"}
	c.ReadinessProbe = &kube.Probe{HTTPGet: &kube.HTTPGetAction{Path: "/", Port: named("http")}}
	s.Pods = []kube.Pod{p}
	s.Events = []kube.Event{event("Pod", p.Metadata.Name, "Unhealthy", `Readiness probe failed: Get "http://10.244.0.9:8080/": dial tcp 10.244.0.9:8080: connect: connection refused`, time.Minute)}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Lines: []string{"Serving HTTP on 0.0.0.0 port 8000 (http://0.0.0.0:8000/) ..."}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD403", "ReplicaSet shop/web-rs", "refused on port 8080 because the app listens on port 8000", "never becomes ready")
	if !strings.Contains(f.Fix, "Point the probe at port 8000") {
		t.Errorf("fix %q", f.Fix)
	}

	// A PORT variable that set the app's port is named; a liveness probe restarts the container.
	c.Command, c.Env = []string{"node", "server.js"}, []kube.EnvVar{{Name: "PORT", Value: "3000"}}
	c.ReadinessProbe, c.LivenessProbe = nil, &kube.Probe{TCPSocket: &kube.TCPSocketAction{Port: port(8080)}}
	crashed(&p, 137, "Error", 4)
	s.Pods = []kube.Pod{p}
	s.Events = []kube.Event{event("Pod", p.Metadata.Name, "Unhealthy", `Liveness probe failed: dial tcp 10.244.0.9:8080: connect: connection refused`, time.Minute),
		event("Pod", p.Metadata.Name, "Killing", "Container web failed liveness probe, will be restarted", time.Minute)}
	s.Logs[0].Lines = []string{"server listening at http://0.0.0.0:3000"}
	expect(t, only(t, Diagnose(s)), "KD403", "ReplicaSet shop/web-rs", "listens on port 3000", "sets PORT=3000")

	// A log that also names the probe's port, or names only a loopback address, is not this rule.
	s.Logs[0].Lines = []string{"metrics listening on :9090", "http server listening on :8080"}
	if f := only(t, Diagnose(s)); f.Rule == "KD403" {
		t.Errorf("blamed the port while the app listens on the probe's: %s", f.Cause)
	}
	s.Logs[0].Lines = []string{"Server listening on http://127.0.0.1:3000"}
	if f := only(t, Diagnose(s)); f.Rule == "KD403" {
		t.Errorf("took a loopback address for another port: %s", f.Cause)
	}
}

func TestAppNeedsAVariableTheContainerDoesNotSet(t *testing.T) {
	s := limitApp("Traceback (most recent call last):", `  File "/app/main.py", line 4, in <module>`, "KeyError: 'DATABASE_URL'")
	c := &s.Pods[0].Spec.Containers[0]
	c.Env = []kube.EnvVar{{Name: "DATABASE_URI", Value: "postgres://db/shop"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD404", "Deployment shop/web", "DATABASE_URL is not set, and nothing sets it", "it does set DATABASE_URI, which differs by a letter")
	if !strings.Contains(f.Fix, "Rename DATABASE_URI to DATABASE_URL") {
		t.Errorf("fix %q", f.Fix)
	}

	// Set in the pod's other container only.
	c.Env = nil
	s.Pods[0].Spec.Containers = append(s.Pods[0].Spec.Containers, kube.Container{Name: "migrate", Env: []kube.EnvVar{{Name: "DATABASE_URL", Value: "x"}}})
	s.Logs[0].Lines = []string{"fatal: missing required environment variable: DATABASE_URL"}
	expect(t, only(t, Diagnose(s)), "KD404", "Deployment shop/web", "container migrate of the same pod sets it")
	s.Pods[0].Spec.Containers = s.Pods[0].Spec.Containers[:1]
	c = &s.Pods[0].Spec.Containers[0]

	// A ConfigMap of the namespace has the key, and the container does not load it.
	s.ConfigMaps = []kube.KeySet{keys("shop", "web-env", "DATABASE_URL", "LOG_LEVEL")}
	s.Logs[0].Lines = []string{"error: DATABASE_URL is not set"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD404", "Deployment shop/web", "ConfigMap web-env of the namespace has key DATABASE_URL, and the container does not load it")
	if !strings.Contains(f.Fix, "Load ConfigMap web-env in container web") {
		t.Errorf("fix %q", f.Fix)
	}

	// Loaded with envFrom, it is set: the app's complaint is about something else.
	c.EnvFrom = []kube.EnvFromSource{{ConfigMapRef: &kube.NameRef{Name: "web-env"}}}
	if f := only(t, Diagnose(s)); f.Rule == "KD404" {
		t.Errorf("said a variable envFrom sets is unset: %s", f.Cause)
	}
	// An envFrom whose keys were not read could set it, so nothing is claimed.
	s.Gaps = []snapshot.Gap{{Resource: "configmaps"}}
	if f := only(t, Diagnose(s)); f.Rule == "KD404" {
		t.Errorf("claimed absence from keys it never read: %s", f.Cause)
	}
}

func TestLogLevelIsNotAVariableTheAppNeeds(t *testing.T) {
	// A line's level, in capitals before a message that starts "missing" or "required", is not a variable's name.
	for _, line := range []string{
		"ERROR missing configuration file /etc/app/config.yaml",
		"2026-11-13T10:00:00Z ERROR required flag --listen was not given",
		"FATAL undefined method `connect' for nil:NilClass",
		"WARN empty reply from upstream",
	} {
		s := limitApp(line)
		if f := only(t, Diagnose(s)); f.Rule == "KD404" {
			t.Errorf("%q: %s", line, f.Cause)
		}
	}
	// The variable a line names after its level is still read.
	s := limitApp("ERROR missing settings; DATABASE_URL is not set")
	expect(t, only(t, Diagnose(s)), "KD404", "Deployment shop/web", "DATABASE_URL is not set, and nothing sets it")
	s = limitApp("FATAL required environment variable API_TOKEN is missing")
	expect(t, only(t, Diagnose(s)), "KD404", "Deployment shop/web", "API_TOKEN is not set, and nothing sets it")
}

func TestNonRootServerCannotBindALowPort(t *testing.T) {
	for _, tc := range []struct{ line string }{
		{"2026/12/04 10:00:00 listen tcp :80: bind: permission denied"},
		{"Error: listen EACCES: permission denied 0.0.0.0:80"},
		{"Error: listen EACCES: permission denied :::80"},
		{`nginx: [emerg] bind() to 0.0.0.0:80 failed (13: Permission denied)`},
		{"ERROR:    [Errno 13] error while attempting to bind on address ('0.0.0.0', 80): permission denied"},
	} {
		s := limitApp(tc.line)
		f := only(t, Diagnose(s))
		expect(t, f, "KD405", "Deployment shop/web", "running as a user other than root (the image's USER), may not bind port 80", "ip_unprivileged_port_start")
		if !strings.Contains(f.Fix, "keep 80 as the Service's port") {
			t.Errorf("fix %q", f.Fix)
		}
	}

	// The tail of a Node.js 24 server's log starts below the line that says it.
	s := limitApp("    at listenInCluster (node:net:2499:12)", "Emitted 'error' event on Server instance at:", "    at process.processTicksAndRejections (node:internal/process/task_queues:90:21) {",
		"  code: 'EACCES',", "  errno: -13,", "  syscall: 'listen',", "  address: '0.0.0.0',", "  port: 80", "}", "", "Node.js v24.22.3")
	expect(t, only(t, Diagnose(s)), "KD405", "Deployment shop/web", "may not bind port 80", "code: 'EACCES', syscall: 'listen', port: 80")
	s.Logs[0].Lines[3] = "  code: 'EADDRINUSE',"
	if f := only(t, Diagnose(s)); f.Rule == "KD405" {
		t.Errorf("a port in use: %s", f.Cause)
	}

	// The pod sets the sysctl, the container runs as 101 and adds NET_BIND_SERVICE.
	s = limitApp("listen tcp :443: bind: permission denied")
	uid := int64(101)
	s.Pods[0].Spec.SecurityContext = &kube.PodSecurityContext{RunAsUser: &uid, Sysctls: []kube.Sysctl{{Name: "net.ipv4.ip_unprivileged_port_start", Value: "1024"}}}
	s.Pods[0].Spec.Containers[0].SecurityContext = &kube.SecurityContext{Capabilities: &kube.Capabilities{Add: []string{"NET_BIND_SERVICE"}}}
	expect(t, only(t, Diagnose(s)), "KD405", "Deployment shop/web", "running as user 101, may not bind port 443: the pod sets net.ipv4.ip_unprivileged_port_start to 1024",
		"adds NET_BIND_SERVICE, which a process of a user other than root does not get")

	// Root, or a port of 1024 and above: not this.
	root := int64(0)
	s.Pods[0].Spec.SecurityContext.RunAsUser = &root
	if f := only(t, Diagnose(s)); f.Rule == "KD405" {
		t.Errorf("root: %s", f.Cause)
	}
	s = limitApp("listen tcp :8080: bind: permission denied")
	if f := only(t, Diagnose(s)); f.Rule == "KD405" {
		t.Errorf("port 8080: %s", f.Cause)
	}
}

func TestBundlerGemNotInTheImage(t *testing.T) {
	s := limitApp("/usr/local/bundle/gems/bundler-2.6.2/lib/bundler/definition.rb:691:in 'Bundler::Definition#materialize': Could not find pg-1.5.9, puma-6.5.0 in locally installed gems (Bundler::GemNotFound)")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "BUNDLE_WITHOUT", Value: "development:test:production"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD401", "Deployment shop/web", "needs Ruby gem pg, which the image does not have: Bundler finds it in the Gemfile.lock and not among the gems installed", "BUNDLE_WITHOUT=development:test:production")
	if !strings.Contains(f.Fix, "bundle install in the image build") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"Could not find gem 'sidekiq' in locally installed gems."}
	expect(t, only(t, Diagnose(s)), "KD401", "Deployment shop/web", "needs Ruby gem sidekiq")
}
