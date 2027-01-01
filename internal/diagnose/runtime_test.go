package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func TestImagesJavaRuntimeIsOlderThanTheClasses(t *testing.T) {
	s := limitApp(`Exception in thread "main" java.lang.UnsupportedClassVersionError: com/example/shop/App has been compiled by a more recent version of the Java Runtime (class file version 65.0), this version of the Java Runtime only recognizes class file versions up to 61.0`)
	s.Pods[0].Spec.Containers[0].Image = "eclipse-temurin:17-jre"
	f := only(t, Diagnose(s))
	expect(t, f, "KD406", "Deployment shop/web", "compiled for Java 21 (class file version 65)", "the image's Java runtime is Java 17", "the image is eclipse-temurin:17-jre")
	if !strings.Contains(f.Fix, "eclipse-temurin:21-jre") || !strings.Contains(f.Fix, "javac --release 17") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestProgramNeedsACLibraryTheImageDoesNotHave(t *testing.T) {
	s := limitApp("/app/server: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.38' not found (required by /app/server)")
	s.Pods[0].Spec.Containers[0].Image = "docker.io/library/debian:bookworm-slim@sha256:0123"
	f := only(t, Diagnose(s))
	expect(t, f, "KD407", "Deployment shop/web", "/app/server was built against glibc 2.38 or newer", "whose tag names bookworm, has glibc 2.36")
	if !strings.Contains(f.Fix, "multi-stage") || !strings.Contains(f.Fix, "CGO_ENABLED=0") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Image = "registry.example.com/shop/server:1.4"
	expect(t, only(t, Diagnose(s)), "KD407", "Deployment shop/web", "(the image is registry.example.com/shop/server:1.4)")

	s.Pods[0].Spec.Containers[0].Image = "alpine:3.23"
	for _, l := range []string{
		"Error relocating /app/server: __memcpy_chk: symbol not found",
		"Error loading shared library ld-linux-x86-64.so.2: No such file or directory (needed by /app/server)",
	} {
		s.Logs[0].Lines = []string{l}
		f := only(t, Diagnose(s))
		expect(t, f, "KD407", "Deployment shop/web", "/app/server was built against glibc and the image is built on musl (Alpine)")
		if !strings.Contains(f.Fix, "gcompat") {
			t.Errorf("fix %q", f.Fix)
		}
	}
}

func TestImageGlibc(t *testing.T) {
	for image, want := range map[string]string{
		"python:3.12-slim-bookworm": "2.36", "ubuntu:24.04": "2.39", "debian:trixie-slim@sha256:ab": "2.41",
		"registry.access.redhat.com/ubi9/ubi-minimal:9.6": "2.34", "golang:1.27": "",
	} {
		if got, _ := imageGlibc(image); got != want {
			t.Errorf("imageGlibc(%q) = %q, want %q", image, got, want)
		}
	}
}

func TestCompiledModuleBuiltForAnotherPlatform(t *testing.T) {
	s := limitApp("Error: The module '/app/node_modules/bcrypt/lib/binding/napi-v3/bcrypt_lib.node'",
		"was compiled against a different Node.js version using",
		"NODE_MODULE_VERSION 108. This version of Node.js requires",
		"NODE_MODULE_VERSION 127. Please try re-compiling or re-installing")
	s.Pods[0].Spec.Containers[0].Image = "node:22-slim"
	f := only(t, Diagnose(s))
	expect(t, f, "KD408", "Deployment shop/web", "compiled for NODE_MODULE_VERSION 108 (Node.js 18) and the image runs NODE_MODULE_VERSION 127 (Node.js 22)", "the image is node:22-slim")
	if !strings.Contains(f.Fix, ".dockerignore") || !strings.Contains(f.Fix, "npm rebuild") {
		t.Errorf("fix %q", f.Fix)
	}
	// NODE_MODULE_VERSION as src/node_version.h of v25.0.0 and v26.0.0 defines it.
	s.Logs[0].Lines[2], s.Logs[0].Lines[3] = "NODE_MODULE_VERSION 141. This version of Node.js requires", "NODE_MODULE_VERSION 147. Please try re-compiling or re-installing"
	expect(t, only(t, Diagnose(s)), "KD408", "Deployment shop/web", "NODE_MODULE_VERSION 141 (Node.js 25) and the image runs NODE_MODULE_VERSION 147 (Node.js 26)")
	for _, tc := range []struct{ line, has string }{
		{"Error: /app/node_modules/bcrypt/lib/binding/napi-v3/bcrypt_lib.node: invalid ELF header", "is not a Linux binary (invalid ELF header)"},
		{"Error: Error loading shared library /app/node_modules/bcrypt/lib/binding/napi-v3/bcrypt_lib.node: Exec format error", "bcrypt_lib.node is not a Linux binary (Exec format error, as musl says it)"},
		{`Error: Could not load the "sharp" module using the linux-x64 runtime`, "the sharp module has no binary for the image's platform, linux-x64"},
		{"ImportError: /app/.venv/lib/python3.12/site-packages/_cffi_backend.so: wrong ELF class: ELFCLASS32", "built for another word size (ELFCLASS32)"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD408", "Deployment shop/web", tc.has)
	}
}

func TestJVMCannotFindTheAppsMainClass(t *testing.T) {
	s := limitApp("Error: Could not find or load main class com.example.shop.App", "Caused by: java.lang.ClassNotFoundException: com.example.shop.App")
	s.Pods[0].Spec.Containers[0].Command = []string{"java", "-cp", "/app/lib/*.jar", "com.example.shop.App"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD409", "Deployment shop/web", "finds no class com.example.shop.App on its classpath (-cp /app/lib/*.jar)", `the container runs "java -cp /app/lib/*.jar com.example.shop.App"`)
	if !strings.Contains(f.Fix, "grep App") || !strings.Contains(f.Fix, "-cp '/app/lib/*'") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Command = []string{"java", "-jar", "/app/shop-0.1.0-plain.jar"}
	s.Logs[0].Lines = []string{"no main manifest attribute, in /app/shop-0.1.0-plain.jar"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD409", "Deployment shop/web", "names no Main-Class in its manifest", "it is the plain jar Spring Boot's Gradle build writes")
	if !strings.Contains(f.Fix, "repackage") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestNodeBuildNeedsAHashOpenSSL3NoLongerHas(t *testing.T) {
	s := limitApp("Starting the development server...",
		"Error: error:0308010C:digital envelope routines::unsupported",
		"    at new Hash (node:internal/crypto/hash:79:19)",
		"  code: 'ERR_OSSL_EVP_UNSUPPORTED'",
		"Node.js v20.19.5")
	c := &s.Pods[0].Spec.Containers[0]
	c.Image = "node:20-alpine"
	c.Command = []string{"npm", "start"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD448", "Deployment shop/web", "asks OpenSSL for the MD4 hash, and Node.js 20, built on OpenSSL 3, has none", `the container runs "npm start"`)
	if !strings.Contains(f.Fix, "webpack 5") || !strings.Contains(f.Fix, "--openssl-legacy-provider is a stopgap") {
		t.Errorf("fix %q", f.Fix)
	}
	c.Image = "registry.example.com/shop/web:2.1"
	c.Env = append(c.Env, kube.EnvVar{Name: "NODE_OPTIONS", Value: "--max-old-space-size=512"})
	expect(t, only(t, Diagnose(s)), "KD448", "Deployment shop/web", "Node.js 17 or newer", `NODE_OPTIONS is "--max-old-space-size=512"`)
}

func TestGunicornKillsItsWorkersBeforeTheyAnswer(t *testing.T) {
	// Liveness kills the container; the log shows each worker killed while it loads the app.
	s := snap()
	deployment(s, "api", 1, 0)
	p := pod("api-rs-a", "api")
	c := &p.Spec.Containers[0]
	c.Command = []string{"gunicorn", "app:create_app()", "-b", "0.0.0.0:8000", "-w", "2"}
	c.LivenessProbe = &kube.Probe{HTTPGet: &kube.HTTPGetAction{Path: "/healthz", Port: port(8000)}}
	crashed(&p, 137, "Error", 4)
	s.Pods = []kube.Pod{p}
	s.Events = []kube.Event{event("Pod", p.Metadata.Name, "Unhealthy", "Liveness probe failed: Get \"http://10.244.0.9:8000/healthz\": context deadline exceeded", time.Minute),
		event("Pod", p.Metadata.Name, "Killing", "Container web failed liveness probe, will be restarted", time.Minute)}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: []string{
		"[2026-12-06 08:00:00 +0000] [1] [INFO] Starting gunicorn 21.2.0",
		"[2026-12-06 08:00:00 +0000] [7] [INFO] Booting worker with pid: 7",
		"[2026-12-06 08:00:00 +0000] [8] [INFO] Booting worker with pid: 8",
		"[2026-12-06 08:00:31 +0000] [1] [CRITICAL] WORKER TIMEOUT (pid:7)",
		"[2026-12-06 08:00:31 +0000] [1] [CRITICAL] WORKER TIMEOUT (pid:8)",
		"[2026-12-06 08:00:32 +0000] [1] [ERROR] Worker (pid:7) was sent SIGKILL! Perhaps out of memory?",
	}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD449", "Deployment shop/api", "kills its workers that do not report in within its default of 30 seconds: 2 worker(s) killed", "killed while it loads the app")
	if !strings.Contains(f.Fix, "--preload") {
		t.Errorf("fix %q", f.Fix)
	}
	// From 22.0 on a worker that still loads is not held to the timeout, so the same log is of a blocked request.
	starts := s.Logs[0].Lines[0]
	s.Logs[0].Lines[0] = strings.Replace(starts, "21.2.0", "27.0.1", 1)
	f = only(t, Diagnose(s))
	expect(t, f, "KD449", "Deployment shop/api", "Gunicorn 27 holds a worker to it only once the app has loaded, so each one is blocked on a request")
	if strings.Contains(f.Cause, "while it loads") || strings.Contains(f.Fix, "--preload") || !strings.Contains(f.Fix, "Find what the request waits for") {
		t.Errorf("cause %q, fix %q", f.Cause, f.Fix)
	}
	s.Logs[0].Lines[0] = starts
	// A set timeout, and a worker that served requests before: a slow request.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "GUNICORN_CMD_ARGS", Value: "--timeout 60 --workers 2"}}
	s.Logs[0].Lines = append(s.Logs[0].Lines, `10.244.0.1 - - [06/Dec/2026:08:01:00 +0000] "GET /orders HTTP/1.1" 200 512`, "[2026-12-06 08:02:01 +0000] [1] [CRITICAL] WORKER TIMEOUT (pid:9)")
	expect(t, only(t, Diagnose(s)), "KD449", "Deployment shop/api", "within 60 seconds (--timeout): 3 worker(s)", "blocked on a slow request")

	// The log of a kind node's gunicorn 27.0.1: it names the request, and its traceback the line of the app. That line
	// says GET, and no request was answered.
	s.Logs[0].Lines = []string{
		"[2027-01-01 07:00:47 +0000] [46] [INFO] Booting worker with pid: 46",
		"[2027-01-01 07:00:57 +0000] [1] [CRITICAL] WORKER TIMEOUT (pid:46)",
		"[2027-01-01 07:00:57 +0000] [46] [ERROR] Error handling request GET /",
		"Traceback (most recent call last):",
		`  File "/deps/gunicorn/workers/sync.py", line 184, in handle_request`,
		"    respiter = self.wsgi(environ, resp.start_response)",
		`  File "/app/main.py", line 5, in app`,
		"    time.sleep(300)  # works out the report",
		`  File "/deps/gunicorn/workers/base.py", line 200, in handle_abort`,
		"SystemExit: 1",
	}
	f = only(t, Diagnose(s))
	expect(t, f, "KD449", "Deployment shop/api", "The worker was still at request GET / (at /app/main.py, line 5) when it was killed")
	if strings.Contains(f.Cause, "served requests") || !strings.Contains(f.Fix, "Find what the request waits for") {
		t.Errorf("cause %q, fix %q", f.Cause, f.Fix)
	}

	// Not ready, never restarted: the readiness probe fails for the same reason.
	q := pod("api-rs-b", "api")
	notReady(&q)
	q.Spec.Containers[0].ReadinessProbe = &kube.Probe{HTTPGet: &kube.HTTPGetAction{Path: "/ready", Port: port(8000)}}
	s.Pods = []kube.Pod{q}
	s.Events = []kube.Event{event("Pod", q.Metadata.Name, "Unhealthy", "Readiness probe failed: Get \"http://10.244.0.9:8000/ready\": context deadline exceeded", time.Minute)}
	s.Logs = []snapshot.Log{{Pod: q.Ref(), Container: "web", Lines: []string{"[2026-12-06 08:00:31 +0000] [1] [CRITICAL] WORKER TIMEOUT (pid:7)"}}}
	expect(t, only(t, Diagnose(s)), "KD449", "Deployment shop/api", "1 worker(s) killed", "blocked on its first one, or, with a gunicorn older than 22, still loads the app")
}

// TestGunicornStillLoadsTheApp is the log of a kind node's gunicorn 27.0.1 with --timeout 10 whose app sleeps as it is
// imported: two and a half minutes on, no worker has been killed, and every readiness probe connected and timed out.
func TestGunicornStillLoadsTheApp(t *testing.T) {
	s := snap()
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	notReady(&p)
	p.Spec.Containers[0].ReadinessProbe = &kube.Probe{HTTPGet: &kube.HTTPGetAction{Path: "/", Port: port(8000)}}
	s.Pods = []kube.Pod{p}
	s.Events = []kube.Event{event("Pod", p.Metadata.Name, "Unhealthy", "Readiness probe failed: Get \"http://10.244.0.30:8000/\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)", time.Minute)}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Lines: []string{
		"[2027-01-01 06:43:28 +0000] [1] [INFO] Starting gunicorn 27.0.1",
		"[2027-01-01 06:43:28 +0000] [1] [INFO] Listening at: http://0.0.0.0:8000 (1)",
		"[2027-01-01 06:43:28 +0000] [1] [INFO] Using worker: sync",
		"[2027-01-01 06:43:28 +0000] [14] [INFO] Booting worker with pid: 14",
		"[2027-01-01 06:43:29 +0000] [1] [INFO] Control socket listening at /root/.gunicorn/gunicorn.ctl",
	}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD120", "Deployment shop/web", "readiness probe times out", "its log ends where gunicorn boots its workers", "may still be loading")
	if !strings.HasPrefix(f.Fix, "See whether the app has finished loading") || !strings.Contains(f.Fix, "startupProbe") {
		t.Errorf("fix %q", f.Fix)
	}
	// The app has logged since, so it has loaded, or says itself what it is at.
	s.Logs[0].Lines = append(s.Logs[0].Lines, "INFO:shop:connected to the database")
	if f = only(t, Diagnose(s)); f.Rule != "KD120" || strings.Contains(f.Cause, "gunicorn") {
		t.Errorf("%s: %s", f.Rule, f.Cause)
	}
}

func TestAppImportsAModuleItsPythonReleaseRemoved(t *testing.T) {
	s := limitApp("Traceback (most recent call last):",
		`  File "/app/main.py", line 3, in <module>`,
		"    import celery_once",
		`  File "/usr/local/lib/python3.13/site-packages/oldlib/compat.py", line 2, in <module>`,
		"    from distutils.version import LooseVersion",
		"ModuleNotFoundError: No module named 'distutils'")
	s.Pods[0].Spec.Containers[0].Image = "python:3.13-slim"
	f := only(t, Diagnose(s))
	expect(t, f, "KD450", "Deployment shop/web", "imports distutils, a module of Python's standard library that Python 3.12 removed, and the image runs Python 3.13 (python:3.13-slim)", "installed package oldlib")
	if !strings.HasPrefix(f.Fix, "Upgrade oldlib to a release that supports Python 3.12") || !strings.Contains(f.Fix, "setuptools") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"ModuleNotFoundError: No module named 'telnetlib'"}
	s.Pods[0].Spec.Containers[0].Image = "registry.example.com/shop/web:1.2"
	expect(t, only(t, Diagnose(s)), "KD450", "Deployment shop/web", "Python 3.13 removed, and the image runs Python 3.13 or newer")
	// A module Python never had is KD401.
	s.Logs[0].Lines = []string{"ModuleNotFoundError: No module named 'requests'"}
	expect(t, only(t, Diagnose(s)), "KD401", "Deployment shop/web", "Python module requests")
}

func TestImageHasNoDotnetRuntimeTheAppTargets(t *testing.T) {
	s := limitApp("You must install or update .NET to run this application.",
		"",
		"App: /app/Shop.Api.dll",
		"Architecture: x64",
		"Framework: 'Microsoft.AspNetCore.App', version '9.0.0' (x64)",
		".NET location: /usr/share/dotnet/",
		"",
		"The following frameworks were found:",
		"  9.0.11 at [/usr/share/dotnet/shared/Microsoft.NETCore.App]",
		"",
		"Learn more:",
		"https://aka.ms/dotnet/app-launch-failed")
	s.Pods[0].Spec.Containers[0].Image = "mcr.microsoft.com/dotnet/runtime:9.0"
	f := only(t, Diagnose(s))
	expect(t, f, "KD451", "Deployment shop/web", "targets Microsoft.AspNetCore.App 9.0.0 and the image has no such runtime; it has Microsoft.NETCore.App 9.0.11", "a runtime image, which holds .NET but not ASP.NET Core")
	if !strings.Contains(f.Fix, "mcr.microsoft.com/dotnet/aspnet:9.0") || !strings.Contains(f.Fix, "--self-contained") {
		t.Errorf("fix %q", f.Fix)
	}
	// .NET 5's words, an older runtime of the same framework.
	s.Logs[0].Lines = []string{"It was not possible to find any compatible framework version",
		"The framework 'Microsoft.NETCore.App', version '10.0.0' (x64) was not found.",
		"  - The following frameworks were found:",
		"      8.0.22 at [/usr/share/dotnet/shared/Microsoft.NETCore.App]"}
	expect(t, only(t, Diagnose(s)), "KD451", "Deployment shop/web", "targets Microsoft.NETCore.App 10.0.0", "it has Microsoft.NETCore.App 8.0.22")
}

func TestImagesPHPIsNotWhatTheDependenciesNeed(t *testing.T) {
	s := limitApp(`PHP Fatal error:  Composer detected issues in your platform: Your Composer dependencies require a PHP version ">= 8.3.0". You are running 8.2.29. in /var/www/html/vendor/composer/platform_check.php on line 24`)
	s.Pods[0].Spec.Containers[0].Image = "php:8.2-fpm"
	f := only(t, Diagnose(s))
	expect(t, f, "KD452", "Deployment shop/web", "require PHP >= 8.3.0 and the image runs PHP 8.2.29; the image is php:8.2-fpm")
	if !strings.Contains(f.Fix, "config.platform.php") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{`PHP Fatal error:  Composer detected issues in your platform: Your Composer dependencies require the following PHP extensions to be installed: gd, intl. in /var/www/html/vendor/composer/platform_check.php on line 25`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD452", "Deployment shop/web", "require PHP extensions the image does not have: gd, intl")
	if !strings.Contains(f.Fix, "docker-php-ext-install gd intl") {
		t.Errorf("fix %q", f.Fix)
	}
	for l, want := range map[string]string{
		"PHP Fatal error:  Uncaught Error: Call to undefined function mysqli_connect() in /var/www/html/db.php:4": "lacks the mysqli extension",
		`PHP Fatal error:  Uncaught Error: Class "Redis" not found in /var/www/html/cache.php:3`:                  "lacks the redis extension",
		"PDOException: could not find driver in /var/www/html/vendor/laravel/framework/src/Connection.php:70":     "PDO has no driver",
	} {
		s.Logs[0].Lines = []string{l}
		expect(t, only(t, Diagnose(s)), "KD452", "Deployment shop/web", want)
	}
	// The trace PHP 8.3 prints names the data source; Laravel's message names the connection.
	for _, l := range []string{`#0 /app/worker.php(2): PDO->__construct('pgsql:host=db;d...', 'shop', Object(SensitiveParameterValue))`,
		"Illuminate\\Database\\QueryException: could not find driver (Connection: pgsql, SQL: select * from \"orders\")"} {
		s.Logs[0].Lines = []string{"PHP Fatal error:  Uncaught PDOException: could not find driver in /app/worker.php:2", l}
		f := only(t, Diagnose(s))
		expect(t, f, "KD452", "Deployment shop/web", "it opens a pgsql: data source, and the image's PHP lacks pdo_pgsql")
		if !strings.Contains(f.Fix, "docker-php-ext-install pdo_pgsql in") || !strings.Contains(f.Fix, "libpq-dev") {
			t.Errorf("fix %q", f.Fix)
		}
	}
}

func TestSpringBootAppFindsNoDatabaseURL(t *testing.T) {
	s := limitApp("***************************",
		"APPLICATION FAILED TO START",
		"***************************",
		"Description:",
		"Failed to configure a DataSource: 'url' attribute is not specified and no embedded datasource could be configured.",
		"Reason: Failed to determine a suitable driver class",
		"Action:",
		"Consider the following:",
		"\tIf you want an embedded database (H2, HSQL or Derby), please put it on the classpath.",
		"\tIf you have database settings to be loaded from a particular profile you may need to activate it (no profiles are currently active).")
	f := only(t, Diagnose(s))
	expect(t, f, "KD453", "Deployment shop/web", "Spring Boot finds no database URL", "no Spring profile is active", "sets no SPRING_DATASOURCE_URL and no SPRING_PROFILES_ACTIVE")
	// A variable of another name.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "SPRING_PROFILES_ACTIVE", Value: "prod"}, {Name: "DATASOURCE_URL", Value: "jdbc:postgresql://db:5432/shop"}}
	s.Logs[0].Lines[len(s.Logs[0].Lines)-1] = `	If you have database settings to be loaded from a particular profile you may need to activate it (the profiles "prod" are currently active).`
	f = only(t, Diagnose(s))
	expect(t, f, "KD453", "Deployment shop/web", "the active profiles are prod", "sets DATASOURCE_URL, which Spring does not read")
	if !strings.HasPrefix(f.Fix, "Rename DATASOURCE_URL to SPRING_DATASOURCE_URL") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestNodeLoadsAModuleUnderTheOtherModuleSystem(t *testing.T) {
	s := limitApp("/app/server.js:3",
		"const fetch = require('node-fetch');",
		"              ^",
		"",
		"Error [ERR_REQUIRE_ESM]: require() of ES Module /app/node_modules/node-fetch/src/index.js from /app/server.js not supported.",
		"Instead change the require of index.js in /app/server.js to a dynamic import() which is available in all CommonJS modules.",
		"    at Object.<anonymous> (/app/server.js:3:15) {",
		"  code: 'ERR_REQUIRE_ESM'",
		"}",
		"Node.js v18.20.8")
	s.Pods[0].Spec.Containers[0].Image = "node:18-slim"
	f := only(t, Diagnose(s))
	expect(t, f, "KD454", "Deployment shop/web", "/app/server.js, which is CommonJS, require()s node-fetch, a package published as ES modules only", "the image runs Node.js 18")
	if !strings.HasPrefix(f.Fix, "Pin node-fetch to its last CommonJS major") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"/app/index.js:1", "import express from 'express';", "^^^^^^", "", "SyntaxError: Cannot use import statement outside a module"}
	expect(t, only(t, Diagnose(s)), "KD454", "Deployment shop/web", `/app/index.js uses ES module syntax (import), and Node.js loads it as CommonJS`)
	s.Logs[0].Lines = []string{"file:///app/index.js:1", "const express = require('express');", "ReferenceError: require is not defined in ES module scope, you can use import instead"}
	expect(t, only(t, Diagnose(s)), "KD454", "Deployment shop/web", `/app/index.js calls require(), and Node.js loads it as an ES module`)
	s.Logs[0].Lines = []string{"node:internal/modules/cjs/loader:1428", "Error [ERR_REQUIRE_ASYNC_MODULE]: require() cannot be used on an ESM graph with top-level await. Use import() instead. To see where the top-level await comes from, use --experimental-print-required-tla.", "  code: 'ERR_REQUIRE_ASYNC_MODULE'"}
	expect(t, only(t, Diagnose(s)), "KD454", "Deployment shop/web", "require()s an ES module that uses top-level await")
}

func TestImageHasNoTimeZoneDatabase(t *testing.T) {
	s := limitApp(`2026/12/06 08:00:01 load schedule: unknown time zone Asia/Kolkata`)
	c := &s.Pods[0].Spec.Containers[0]
	c.Image = "gcr.io/distroless/static-debian13:nonroot"
	c.Env = []kube.EnvVar{{Name: "TZ", Value: "Asia/Kolkata"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD459", "Deployment shop/web", "loads time zone Asia/Kolkata and Go finds no time zone database in the image", "the container sets TZ=Asia/Kolkata")
	if !strings.Contains(f.Fix, `import _ "time/tzdata"`) {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"zoneinfo._common.ZoneInfoNotFoundError: 'No time zone found with key America/Sao_Paulo'"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD459", "Deployment shop/web", "time zone America/Sao_Paulo and Python's zoneinfo finds no time zone database")
	if !strings.Contains(f.Fix, "pip install tzdata") {
		t.Errorf("fix %q", f.Fix)
	}
	// A name that is no zone.
	s.Logs[0].Lines = []string{"load schedule: unknown time zone India/Kolkata"}
	expect(t, only(t, Diagnose(s)), "KD460", "Deployment shop/web", "time zone India/Kolkata, which is no zone of the time zone database")
	// A region that is one, and no such zone in it: Python says the same words for that as for a missing database, and
	// installing tzdata would not help.
	s.Logs[0].Lines = []string{"zoneinfo._common.ZoneInfoNotFoundError: 'No time zone found with key Asia/Bangalore'"}
	expect(t, only(t, Diagnose(s)), "KD460", "Deployment shop/web", "time zone Asia/Bangalore, which is no zone of the time zone database")
	// Node.js has the database, so a name it refuses is no zone, though its region is one.
	s.Logs[0].Lines = []string{"node:internal/process/promises:394", "RangeError: Invalid time zone specified: Asia/Bangalore", "    at new DateTimeFormat (<anonymous>)", "Node.js v24.22.3"}
	expect(t, only(t, Diagnose(s)), "KD460", "Deployment shop/web", "time zone Asia/Bangalore, which is no zone of the time zone database")
}

func TestOldTimeZoneNamesAreZonesToo(t *testing.T) {
	// US/Pacific, Canada/Eastern and their like are names the database still carries for the zones they once were:
	// an image without the database does not know them either, and that, not the name, is what is wrong.
	for _, zone := range []string{"US/Pacific", "US/Eastern", "Canada/Eastern", "Brazil/East", "Mexico/General", "Chile/Continental"} {
		s := limitApp("load schedule: unknown time zone " + zone)
		s.Pods[0].Spec.Containers[0].Image = "gcr.io/distroless/static-debian13:nonroot"
		expect(t, only(t, Diagnose(s)), "KD459", "Deployment shop/web", "loads time zone "+zone+" and Go finds no time zone database in the image")
	}
}

func TestImagesPythonIsOlderThanTheAppsCode(t *testing.T) {
	s := limitApp("Traceback (most recent call last):",
		`  File "/app/settings.py", line 2, in <module>`,
		"    import tomllib",
		"ModuleNotFoundError: No module named 'tomllib'")
	s.Pods[0].Spec.Containers[0].Image = "python:3.10-slim"
	f := only(t, Diagnose(s))
	expect(t, f, "KD465", "Deployment shop/web", "uses module tomllib, which Python 3.11 added, and the image runs Python 3.10")
	if !strings.Contains(f.Fix, "python:3.11-slim") || !strings.Contains(f.Fix, "tomli") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Image = "registry.example.com/shop/web:3"
	for l, want := range map[string]string{
		"ImportError: cannot import name 'Self' from 'typing' (/usr/local/lib/python3.10/typing.py)": "uses typing.Self, which Python 3.11 added, and the image runs Python 3.10",
		"TypeError: unsupported operand type(s) for |: 'type' and 'NoneType'":                        "the X | None union in an annotation, which Python 3.10 added",
		"ERROR: Package 'shop' requires a different Python: 3.9.21 not in '>=3.11'":                  "pip refuses a package whose Requires-Python is >=3.11, and the image runs Python 3.9.21",
	} {
		s.Logs[0].Lines = []string{l}
		expect(t, only(t, Diagnose(s)), "KD465", "Deployment shop/web", want)
	}
	// A name typing never had, and a Python that has what is missing, are not this.
	s.Logs[0].Lines = []string{"ImportError: cannot import name 'Sel' from 'typing' (/usr/local/lib/python3.12/typing.py)"}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD465" {
			t.Errorf("typing never had Sel: %s", f.Cause)
		}
	}
	s.Logs[0].Lines = []string{"ImportError: cannot import name 'Self' from 'typing' (/usr/local/lib/python3.12/typing.py)"}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD465" {
			t.Errorf("Python 3.12 has typing.Self: %s", f.Cause)
		}
	}
}

func TestPipRefusesAPackageByARequiresPythonRange(t *testing.T) {
	// Requires-Python is often a range: the release to move to is its floor, not the whole range.
	s := limitApp("ERROR: Package 'shop' requires a different Python: 3.9.21 not in '>=3.11,<4.0'")
	f := only(t, Diagnose(s))
	expect(t, f, "KD465", "Deployment shop/web", "pip refuses a package whose Requires-Python is >=3.11,<4.0, and the image runs Python 3.9.21")
	if !strings.Contains(f.Fix, "Run the app on Python 3.11 or newer") || !strings.Contains(f.Fix, "python:3.11-slim") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"ERROR: Package 'shop' requires a different Python: 3.8.10 not in '<3.13,>=3.9'"}
	if f := only(t, Diagnose(s)); !strings.Contains(f.Fix, "python:3.9-slim") {
		t.Errorf("%s: fix %q", f.Rule, f.Fix)
	}

	// Refused for being too new: the image's Python is not older than the code, so this rule has nothing to say.
	for _, l := range []string{
		"ERROR: Package 'shop' requires a different Python: 3.13.1 not in '<3.13,>=3.9'",
		"ERROR: Package 'shop' requires a different Python: 3.12.4 not in '<3.12'",
	} {
		s.Logs[0].Lines = []string{l}
		if f := only(t, Diagnose(s)); f.Rule == "KD465" {
			t.Errorf("%q: %s %s", l, f.Title, f.Cause)
		}
	}
}

func TestImagesRubyIsNotTheGemfiles(t *testing.T) {
	s := limitApp("Your Ruby version is 3.2.6, but your Gemfile specified 3.4.1")
	s.Pods[0].Spec.Containers[0].Image = "ruby:3.2-slim"
	f := only(t, Diagnose(s))
	expect(t, f, "KD467", "Deployment shop/web", "Gemfile asks for Ruby 3.4.1 and the image runs Ruby 3.2.6; the image is ruby:3.2-slim")
	if !strings.Contains(f.Fix, "ruby:3.4.1") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"Your Ruby version is 3.3.6, but your Gemfile specified ~> 3.4.0"}
	expect(t, only(t, Diagnose(s)), "KD467", "Deployment shop/web", "asks for Ruby ~> 3.4.0")
}
