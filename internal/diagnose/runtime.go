package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the names of the zones there are, for isZone

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// The app's runtime (KD406 and on): the image's JVM, C library, Node.js or Python is not the one the app was built
// for. Each fails at start, in words of its own, with a cause in how the image was built rather than in the cluster.

// reClassVersion is a JVM refusing classes compiled for a newer Java than it runs.
var reClassVersion = regexp.MustCompile(`UnsupportedClassVersionError: (\S+) has been compiled by a more recent version of the Java Runtime \(class file version (\d+)(?:\.\d+)?\), this version of the Java Runtime only recognizes class file versions up to (\d+)`)

// javaOfClass is the Java release a class file version belongs to: 52 is Java 8, 65 Java 21.
func javaOfClass(v string) string {
	n, err := strconv.Atoi(v)
	if err != nil || n < 49 {
		return "?"
	}
	return strconv.Itoa(n - 44)
}

// jvmTooOld is KD406: the image's Java runtime is older than the Java the app was compiled for.
func jvmTooOld(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reClassVersion)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	built, runs := javaOfClass(m[2]), javaOfClass(m[3])
	cause := fmt.Sprintf("container %s exits at start because its classes were compiled for Java %s (class file version %s) and the image's Java runtime is Java %s, which reads class files up to version %s; the image is %s",
		cs.Name, built, m[2], runs, m[3], c.Image)
	fix := fmt.Sprintf("Run the app on a Java %s runtime (for example an eclipse-temurin:%s-jre base image), or compile it for Java %s (javac --release %s, or the build tool's release setting).", built, built, runs, runs)
	return newProblem(p, cs.Name, "KD406", "Image's Java runtime is older than the app's classes", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 220)), "jvm|"+built+"|"+runs, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reLibc is a program that needs another C library than the image has: a newer glibc (version GLIBC_2.38 not found),
// or glibc itself in an image built on musl (Alpine), where its symbols are missing.
var reLibc = regexp.MustCompile("version [`']GLIBC_([\\d.]+)' not found \\(required by ([^)]+)\\)" +
	`|Error relocating ([^:]+): (\S+): symbol not found` +
	`|Error loading shared library (ld-linux[\w.-]*|libc\.so\.6): No such file or directory \(needed by ([^)]+)\)`)

// glibcOf is the glibc of a common base image, read from its tag: Debian and Ubuntu by release, UBI by major.
var glibcOf = []struct{ word, glibc string }{
	{"bullseye", "2.31"}, {"bookworm", "2.36"}, {"trixie", "2.41"},
	{"focal", "2.31"}, {"20.04", "2.31"}, {"jammy", "2.35"}, {"22.04", "2.35"}, {"noble", "2.39"}, {"24.04", "2.39"},
	{"ubi8", "2.28"}, {"ubi9", "2.34"},
}

// imageGlibc is the glibc an image's tag says it has, and the word that says it; "" when the tag does not.
func imageGlibc(image string) (string, string) {
	ref := strings.ToLower(image)
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	for _, g := range glibcOf {
		if strings.Contains(ref, g.word) {
			return g.glibc, g.word
		}
	}
	return "", ""
}

// libcMismatch is KD407: the program was built against a C library the image does not have.
func libcMismatch(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reLibc)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	var cause, fix, key string
	if m[1] != "" {
		key = "glibc|" + m[1]
		cause = fmt.Sprintf("container %s exits at start because %s was built against glibc %s or newer, and the image's glibc is older", cs.Name, strings.TrimSpace(m[2]), m[1])
		if g, word := imageGlibc(c.Image); g != "" {
			cause += fmt.Sprintf(" (%s, whose tag names %s, has glibc %s)", c.Image, word, g)
		} else {
			cause += fmt.Sprintf(" (the image is %s)", c.Image)
		}
		fix = "Build the program in a stage on the same base image it runs on (a multi-stage Dockerfile whose build and runtime stages share a release), or run it on a base image whose glibc is at least the one it needs; a Go program built with CGO_ENABLED=0 needs no C library at all."
	} else {
		bin := m[3] + m[6]
		key = "musl|" + bin
		cause = fmt.Sprintf("container %s exits at start because %s was built against glibc and the image is built on musl (Alpine), which lacks glibc's symbols and loader; the image is %s", cs.Name, bin, c.Image)
		fix = "Build the program on Alpine too (a build stage FROM the same alpine release), or run it on a glibc base image (debian-slim, distroless/base); a Go program built with CGO_ENABLED=0 runs on either. Adding gcompat to Alpine covers only some programs."
	}
	return newProblem(p, cs.Name, "KD407", "Program needs a C library the image does not have", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 220)), key, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reNativeModule is a compiled extension built for another platform or runtime than the image's: Node.js's
// NODE_MODULE_VERSION mismatch, an addon or Python extension that is not a Linux ELF file (built on macOS or
// Windows and copied in), sharp's prebuilt binary for another platform, and a 32/64-bit or architecture mismatch.
var reNativeModule = regexp.MustCompile(`(\S+\.(?:node|so))[:']? invalid ELF header` +
	`|Could not load the "(sharp)" module using the (\S+) runtime` +
	`|(\S+\.so): wrong ELF class: (ELFCLASS\d+)` +
	`|Error loading shared library (\S+\.(?:node|so)(?:\.[\d.]+)?): Exec format error`) // musl, on an alpine image

// reNodeABI is Node.js's NODE_MODULE_VERSION mismatch, which it prints over three lines; it is matched on the log's
// lines joined.
var reNodeABI = regexp.MustCompile(`The module '([^']+\.node)'\s+was compiled against a different Node\.js version using\s+NODE_MODULE_VERSION (\d+)\. This version of Node\.js requires\s+NODE_MODULE_VERSION (\d+)`)

// reNodeABILine is the line of that message quoted.
var reNodeABILine = regexp.MustCompile(`was compiled against a different Node\.js version`)

// nodeOfABI is the Node.js release of a NODE_MODULE_VERSION.
var nodeOfABI = map[string]string{"83": "14", "88": "15", "93": "16", "102": "17", "108": "18", "111": "19", "115": "20", "120": "21", "127": "22", "131": "23", "137": "24", "141": "25", "147": "26"}

// nativeModule is KD408: a compiled module in the image was built for another platform or Node.js version.
func nativeModule(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	var abi []string
	line, m := lastMatch(lines, reNativeModule)
	if m == nil {
		if abi = reNodeABI.FindStringSubmatch(strings.Join(lines, " ")); abi == nil {
			return nil
		}
		line, _ = lastMatch(lines, reNodeABILine)
	}
	c, _ := containerSpec(p, cs.Name)
	fix := "Install dependencies inside the image build, on the image the app runs on (npm ci or pip install in the Dockerfile), and keep the local node_modules or virtualenv out of the build context (.dockerignore); npm rebuild recompiles addons for the runtime that runs them."
	var cause, key string
	switch {
	case abi != nil:
		built, runs := nodeOfABI[abi[2]], nodeOfABI[abi[3]]
		key = "nodeabi|" + abi[2] + "|" + abi[3]
		cause = fmt.Sprintf("container %s exits at start because the addon %s was compiled for NODE_MODULE_VERSION %s", cs.Name, abi[1], abi[2])
		if built != "" {
			cause += " (Node.js " + built + ")"
		}
		cause += fmt.Sprintf(" and the image runs NODE_MODULE_VERSION %s", abi[3])
		if runs != "" {
			cause += " (Node.js " + runs + ")"
		}
		cause += ": it was built with another Node.js than the image's"
	case m[1] != "" || m[6] != "":
		key = "elf|" + m[1] + m[6]
		said := "invalid ELF header"
		if m[6] != "" {
			said = "Exec format error, as musl says it"
		}
		cause = fmt.Sprintf("container %s exits at start because %s is not a Linux binary (%s): it was built on another operating system, macOS or Windows, and copied into the image with the app's files", cs.Name, m[1]+m[6], said)
	case m[2] != "":
		key = "sharp|" + m[3]
		cause = fmt.Sprintf("container %s exits at start because the sharp module has no binary for the image's platform, %s: the dependencies were installed for another platform and copied into the image", cs.Name, m[3])
		fix = "Install dependencies in the image build, for the platform the image runs on (npm ci in the Dockerfile; npm install --os=linux --cpu=<arch> sharp when installing elsewhere), and keep the local node_modules out of the build context (.dockerignore)."
	default:
		key = "elfclass|" + m[4]
		cause = fmt.Sprintf("container %s exits at start because %s is built for another word size (%s) than the image's runtime", cs.Name, m[4], m[5])
	}
	cause += "; the image is " + c.Image
	return newProblem(p, cs.Name, "KD408", "Compiled module was built for another platform or runtime", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 220)), key, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reJavaMain is a JVM that starts and cannot run the app: the main class is not on the classpath, or the jar it was
// given names none (no Main-Class in its manifest).
var reJavaMain = regexp.MustCompile(`Error: Could not find or load main class (\S+)|no main manifest attribute, in (\S+)`)

// javaMain is KD409: the JVM cannot find the app's main class.
func javaMain(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reJavaMain)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	cmd := strings.TrimSpace(strings.Join(append(append([]string{}, c.Command...), c.Args...), " "))
	var cause, fix, key string
	if m[1] != "" {
		key = "javamain|" + m[1]
		cause = fmt.Sprintf("container %s exits at start because the JVM finds no class %s on its classpath", cs.Name, m[1])
		fix = fmt.Sprintf("Check that %s is the main class's full name (package and class, as in the jar: jar tf app.jar | grep %s), and that the classpath holds the jar or directory with it; a classpath wildcard must reach java unexpanded (-cp '/app/lib/*', quoted in a shell), or run the app's jar with -jar.", m[1], m[1][strings.LastIndexAny(m[1], "./")+1:])
		for _, flag := range []string{"-cp", "-classpath", "--class-path"} {
			if cp, ok := argValue(c, flag); ok && cp != "" {
				cause += fmt.Sprintf(" (%s %s)", flag, cp)
				break
			}
		}
	} else {
		key = "javamanifest|" + m[2]
		cause = fmt.Sprintf("container %s exits at start because %s names no Main-Class in its manifest, so java -jar cannot run it", cs.Name, m[2])
		fix = "Copy the runnable jar into the image: Spring Boot's Gradle build also writes a plain jar (*-plain.jar) without its dependencies or a launcher, and a Maven build needs the spring-boot-maven-plugin's repackage goal (or the jar plugin's mainClass) to write the Main-Class. Or run java -cp app.jar <main class>."
		if strings.Contains(m[2], "-plain") {
			cause += ": it is the plain jar Spring Boot's Gradle build writes beside the runnable one"
		}
	}
	if cmd != "" {
		cause += fmt.Sprintf("; the container runs %q", clip(cmd, 160))
	}
	return newProblem(p, cs.Name, "KD409", "JVM cannot find the app's main class", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reOpenSSLLegacy is Node.js 17 and newer, built on OpenSSL 3, refusing the MD4 hash that webpack 4 (and the
// react-scripts 4 and Vue CLI 4 that bundle it) asks for: digital envelope routines unsupported.
var reOpenSSLLegacy = regexp.MustCompile(`error:0308010C:digital envelope routines::unsupported|ERR_OSSL_EVP_UNSUPPORTED`)

// reNodeMajor is the Node.js major release an image's tag names: node:18-alpine, node:20.11.1-bookworm-slim.
var reNodeMajor = regexp.MustCompile(`(?:^|/)node:(\d+)`)

// nodeOpenSSL is KD448: a webpack 4 build that Node.js 17 or newer cannot run, because OpenSSL 3 has no MD4.
func nodeOpenSSL(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reOpenSSLLegacy)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	runs := "Node.js 17 or newer"
	if n := reNodeMajor.FindStringSubmatch(c.Image); n != nil {
		runs = "Node.js " + n[1]
	}
	cause := fmt.Sprintf("container %s exits because a build it runs at start asks OpenSSL for the MD4 hash, and %s, built on OpenSSL 3, has none: webpack 4, or the react-scripts 4 or Vue CLI 4 that bundle it, hashes modules with MD4; the image is %s", cs.Name, runs, c.Image)
	if opts := envValue(c, "NODE_OPTIONS"); opts != "" {
		cause += fmt.Sprintf("; NODE_OPTIONS is %q", clip(opts, 80))
	}
	cmd := strings.TrimSpace(strings.Join(append(append([]string{}, c.Command...), c.Args...), " "))
	if cmd != "" {
		cause += fmt.Sprintf("; the container runs %q", clip(cmd, 120))
	}
	fix := "Upgrade to webpack 5 (react-scripts 5, Vue CLI 5), which uses a hash OpenSSL 3 has. Better still, build the app when the image is built and serve the files it writes, rather than building or running a dev server in the pod. NODE_OPTIONS=--openssl-legacy-provider is a stopgap that re-enables the old algorithms."
	return newProblem(p, cs.Name, "KD448", "Node.js build needs a hash OpenSSL 3 no longer has", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "openssl3|"+runs, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reWorkerTimeout is gunicorn's master killing a worker that has not reported in within its timeout.
var reWorkerTimeout = regexp.MustCompile(`\[CRITICAL\] WORKER TIMEOUT \(pid:(\d+)\)`)

// reGunicornTimeout is a --timeout (or -t) in GUNICORN_CMD_ARGS or one argument.
var reGunicornTimeout = regexp.MustCompile(`(?:--timeout|-t)[= ](\d+)`)

// What gunicorn's log says of requests: one answered, as its access log or uvicorn's writes it; the one a killed worker
// was at; and the frames of the traceback that follows, where it was in it.
var (
	reRequestAnswered = regexp.MustCompile(`"(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) \S+ HTTP/[\d.]+" \d{3}\b`)
	reRequestAborted  = regexp.MustCompile(`\[ERROR\] Error handling request (\S+ \S+|\S+)`)
	rePythonFrame     = regexp.MustCompile(`^\s+File "([^"]+)", line (\d+), in `)
)

// reGunicornStarts is the version gunicorn logs as it starts.
var reGunicornStarts = regexp.MustCompile(`Starting gunicorn (\d+)\.`)

// gunicornLoading adds to a readiness probe that times out what gunicorn's log says of it: the master takes connections
// before a worker has loaded the app, so the probe connects and waits, and from 22.0 on gunicorn never kills a worker
// for loading too long (see gunicornTimeout). The log shows the worker booting and nothing after it. Both are "" when
// the log says anything else.
func gunicornLoading(ix *index, p kube.Pod, container string) (note, tip string) {
	major, booting := 0, false
	for _, l := range ix.logs[logKey{p.Metadata.Namespace, p.Metadata.Name, container}].Lines {
		m := reGunicornStarts.FindStringSubmatch(l)
		switch {
		case m != nil:
			major, _ = strconv.Atoi(m[1])
			booting = false
		case strings.Contains(l, "[INFO] Booting worker with pid"):
			booting = true
		case strings.Contains(l, "[INFO] Listening at") || strings.Contains(l, "[INFO] Using worker") || strings.Contains(l, "[INFO] Control socket"):
		default:
			return "", "" // the app, or gunicorn, has said something since
		}
	}
	if major < 22 || !booting {
		return "", ""
	}
	return "; its log ends where gunicorn boots its workers, and gunicorn takes connections before a worker has loaded the app, so the app may still be loading (a model, a large import, a connection that hangs) with each probe waiting for it",
		"See whether the app has finished loading: run its import by hand in the container (python -c 'import <module>') or read where the worker stands with py-spy dump. If it only takes long, give it a startupProbe whose failureThreshold times periodSeconds covers it; a longer timeoutSeconds does not help there. If it is loaded:"
}

// gunicornTimeout is KD449: gunicorn kills its workers at its timeout, so the app never answers, or stops answering,
// and its probes fail or the container exits.
func gunicornTimeout(ix *index, p kube.Pod, cs kube.ContainerStatus, ev []Evidence) *problem {
	lines := ix.logs[logKey{p.Metadata.Namespace, p.Metadata.Name, cs.Name}].Lines
	var line string
	pids := map[string]bool{}
	for _, l := range lines {
		if m := reWorkerTimeout.FindStringSubmatch(l); m != nil {
			line, pids[m[1]] = l, true
		}
	}
	if line == "" {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	timeout := "its default of 30 seconds"
	all := strings.Join(append(append(append([]string{}, c.Command...), c.Args...), envValue(c, "GUNICORN_CMD_ARGS")), " ")
	if m := reGunicornTimeout.FindStringSubmatch(all); m != nil {
		timeout = m[1] + " seconds (--timeout)"
	}
	// From 22.0 on a worker is held to the timeout only once it has loaded the app and reported in: the heartbeat file
	// is as old as the wall clock until then, and the master compares it with the monotonic clock
	// (gunicorn/workers/workertmp.py, Arbiter.murder_workers). Before that, loading counted.
	booted, major, blockedOn, frame := false, 0, "", ""
	for _, l := range lines {
		if m := reGunicornStarts.FindStringSubmatch(l); m != nil {
			major, _ = strconv.Atoi(m[1])
		}
		booted = booted || strings.Contains(l, "Application startup complete") || reRequestAnswered.MatchString(l)
		if m := reRequestAborted.FindStringSubmatch(l); m != nil {
			blockedOn, frame = m[1], ""
		} else if m := rePythonFrame.FindStringSubmatch(l); m != nil && blockedOn != "" && !strings.Contains(m[1], "/gunicorn/") {
			frame = fmt.Sprintf(" (at %s, line %s)", m[1], m[2])
		}
	}
	cause := fmt.Sprintf("gunicorn in container %s kills its workers that do not report in within %s: %d worker(s) killed in the log's last %d lines", cs.Name, timeout, len(pids), len(lines))
	fix := "Raise gunicorn's --timeout above how long a worker takes to load the app or answer its slowest request, or load the app once in the master with --preload; for requests that wait on I/O, a gthread or async worker class (or uvicorn's) keeps the worker reporting in. The probe then has a worker to answer it."
	if booted || blockedOn != "" || major >= 22 {
		fix = "Find what the request waits for (a query, a call to another service with no timeout of its own) and bound it below gunicorn's --timeout, or raise the timeout above the slowest request; for requests that wait on I/O, a gthread or async worker class (or uvicorn's) keeps the worker reporting in. Keep the probe's path off that work, so it is answered meanwhile."
	}
	switch {
	case blockedOn != "":
		cause += fmt.Sprintf(". The worker was still at request %s%s when it was killed: a sync worker handles one request at a time and cannot report in meanwhile", blockedOn, frame)
	case booted:
		cause += ". The app served requests, so a worker is blocked on a slow request (a sync worker handles one at a time and cannot report in meanwhile)"
	case major >= 22:
		cause += fmt.Sprintf(". Gunicorn %d holds a worker to it only once the app has loaded, so each one is blocked on a request (a sync worker handles one at a time and cannot report in meanwhile), and the log shows none answered", major)
	case major > 0:
		cause += ". No request was served, so each worker is killed while it loads the app (a model, a large import, a connection at start) before it can answer"
	default:
		cause += ". The log shows no request served: a worker is blocked on its first one, or, with a gunicorn older than 22, still loads the app"
	}
	cause += fmt.Sprintf("; its log says: %q", clip(line, 160))
	return newProblem(p, cs.Name, "KD449", "Gunicorn kills its workers before they answer", Critical, cause, "gunicorn|"+cs.Name, fix, append(ev, envEvidence(p, cs.Name))...)
}

// pyRemoved is the standard-library modules a Python release removed (PEP 594 and PEP 632), by the release that
// removed them.
var pyRemoved = map[string]string{
	"distutils": "3.12", "imp": "3.12", "asynchat": "3.12", "asyncore": "3.12", "smtpd": "3.12",
	"aifc": "3.13", "audioop": "3.13", "cgi": "3.13", "cgitb": "3.13", "chunk": "3.13", "crypt": "3.13", "imghdr": "3.13",
	"lib2to3": "3.13", "mailcap": "3.13", "msilib": "3.13", "nis": "3.13", "nntplib": "3.13", "ossaudiodev": "3.13",
	"pipes": "3.13", "sndhdr": "3.13", "spwd": "3.13", "sunau": "3.13", "telnetlib": "3.13", "uu": "3.13", "xdrlib": "3.13",
}

// pyReplacement is what to use instead, where there is one to name.
var pyReplacement = map[string]string{
	"distutils": "setuptools (which ships a distutils of its own) or packaging and sysconfig",
	"imp":       "importlib",
	"asyncore":  "asyncio", "asynchat": "asyncio", "smtpd": "aiosmtpd",
	"cgi": "the email package or multipart, for parsing forms", "crypt": "passlib or bcrypt", "imghdr": "filetype or Pillow",
	"pipes": "shlex.quote", "telnetlib": "telnetlib3", "audioop": "audioop-lts",
}

// rePyVersion is the Python release an image's tag names: python:3.13-slim, python:3.12.8-bookworm.
var rePyVersion = regexp.MustCompile(`(?:^|/)python:(3\.\d+)`)

// reSitePackage is a traceback frame in an installed package.
var reSitePackage = regexp.MustCompile(`File "[^"]*/site-packages/([A-Za-z0-9_]+)/`)

// pyModuleRemoved is KD450: the app, or a package it installs, imports a standard-library module that the image's
// Python release removed.
func pyModuleRemoved(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, rePyModule)
	if m == nil {
		return nil
	}
	mod := strings.SplitN(m[1], ".", 2)[0]
	gone, ok := pyRemoved[mod]
	if !ok {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	runs := "Python " + gone + " or newer"
	if v := rePyVersion.FindStringSubmatch(c.Image); v != nil {
		runs = "Python " + v[1]
	}
	cause := fmt.Sprintf("container %s exits because the app imports %s, a module of Python's standard library that Python %s removed, and the image runs %s (%s)", cs.Name, mod, gone, runs, c.Image)
	pkg := ""
	for _, l := range lines {
		if s := reSitePackage.FindStringSubmatch(l); s != nil {
			pkg = s[1]
		}
	}
	if pkg != "" {
		cause += fmt.Sprintf("; the import is in the installed package %s", pkg)
	}
	fix := fmt.Sprintf("Upgrade what imports %s to a release that supports Python %s, or run the app on a Python before %s until it does", mod, gone, gone)
	if pkg != "" {
		fix = fmt.Sprintf("Upgrade %s to a release that supports Python %s, or run the app on a Python before %s until it does", pkg, gone, gone)
	}
	if r := pyReplacement[mod]; r != "" {
		fix += fmt.Sprintf("; code of the app's own replaces %s with %s", mod, r)
	}
	fix += ". Pin the Python release in the image's tag (python:3.11-slim, not python:3-slim) so a rebuild does not move it."
	return newProblem(p, cs.Name, "KD450", "App imports a module its Python release removed", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "pyremoved|"+mod, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reDotnetFramework is the .NET host finding no shared framework of the version the app targets, in today's words
// and in .NET 5's.
var (
	reDotnetFramework = regexp.MustCompile(`Framework: '([\w.]+)', version '([\d.]+)'|The framework '([\w.]+)', version '([\d.]+)' \([^)]*\) was not found`)
	reDotnetFound     = regexp.MustCompile(`^\s*([\d.]+) at \[[^\]]*/shared/([\w.]+)\]`)
	reDotnetMissing   = regexp.MustCompile(`You must install or update \.NET to run this application|It was not possible to find any compatible framework version`)
)

// dotnetFramework is KD451: the image has no .NET runtime of the framework and version the app targets.
func dotnetFramework(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDotnetMissing)
	if m == nil {
		return nil
	}
	var fw, ver string
	var found []string
	for _, l := range lines {
		if f := reDotnetFramework.FindStringSubmatch(l); f != nil {
			fw, ver = f[1]+f[3], f[2]+f[4]
		}
		if f := reDotnetFound.FindStringSubmatch(l); f != nil {
			found = append(found, f[2]+" "+f[1])
		}
	}
	if fw == "" {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	major := strings.SplitN(ver, ".", 2)[0]
	cause := fmt.Sprintf("container %s exits at start because the app targets %s %s and the image has no such runtime", cs.Name, fw, ver)
	if len(found) > 0 {
		cause += "; it has " + strings.Join(found, ", ")
	} else {
		cause += "; it has no shared framework at all"
	}
	cause += "; the image is " + c.Image
	image := "mcr.microsoft.com/dotnet/runtime:" + major + ".0"
	if fw == "Microsoft.AspNetCore.App" {
		image = "mcr.microsoft.com/dotnet/aspnet:" + major + ".0"
		hasCore := false
		for _, f := range found {
			hasCore = hasCore || strings.HasPrefix(f, "Microsoft.NETCore.App ")
		}
		if hasCore && !strings.Contains(strings.Join(found, " "), "Microsoft.AspNetCore.App") {
			cause += ": it is a runtime image, which holds .NET but not ASP.NET Core"
		}
	}
	fix := fmt.Sprintf("Run the app on an image with %s %s (%s), the release the project's TargetFramework names; or publish it self-contained (dotnet publish --self-contained), which carries its runtime with it.", fw, major, image)
	return newProblem(p, cs.Name, "KD451", "Image has no .NET runtime the app targets", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 160)), "dotnet|"+fw+"|"+major, fix, append(ev, envEvidence(p, cs.Name))...)
}

// rePHPPlatform is Composer's platform check, which vendor/autoload.php runs: the image's PHP is older than the
// dependencies require, or lacks extensions they need. Undefined mysqli or pdo functions are an extension missing
// without the check.
var (
	rePHPPlatform  = regexp.MustCompile(`Your Composer dependencies require a PHP version "([^"]+)"\. You are running (\d+(?:\.\d+)*)|Your Composer dependencies require the following PHP extensions to be installed: ([\w, -]+?)\.?(?:\s+in\s|$)`)
	rePHPExtension = regexp.MustCompile(`Call to undefined function (mysqli_connect|pg_connect|imagecreatefrom\w+|curl_init|mb_\w+|intl\w*)\(\)|Class "(PDO|Redis|Memcached|IntlDateFormatter|NumberFormatter|ZipArchive|SoapClient)" not found|could not find driver`)
)

// phpExtensionOf is the extension a missing function or class belongs to.
func phpExtensionOf(name string) string {
	switch {
	case strings.HasPrefix(name, "mysqli"):
		return "mysqli"
	case strings.HasPrefix(name, "pg_"):
		return "pgsql"
	case strings.HasPrefix(name, "image"):
		return "gd"
	case strings.HasPrefix(name, "curl"):
		return "curl"
	case strings.HasPrefix(name, "mb_"):
		return "mbstring"
	case name == "Redis":
		return "redis"
	case name == "Memcached":
		return "memcached"
	case name == "ZipArchive":
		return "zip"
	case name == "SoapClient":
		return "soap"
	case name == "PDO":
		return "pdo"
	case name == "could not find driver":
		return "the database's PDO driver (pdo_mysql, pdo_pgsql)"
	}
	return "intl"
}

// rePDODriver is the driver a PDO data source name asks for, in the stack trace PHP prints (PDO->__construct('pgsql:...)
// or in Laravel's message (Connection: pgsql, ...).
var rePDODriver = regexp.MustCompile(`PDO(?:->|::)(?:__construct|connect)\('(mysql|pgsql|sqlite|sqlsrv|dblib|oci|odbc|firebird):|\(Connection: (mysql|pgsql|sqlite|sqlsrv),`)

// phpPlatform is KD452: the image's PHP is not the release, or lacks the extensions, the app needs.
func phpPlatform(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	var cause, fix, key string
	line, m := lastMatch(lines, rePHPPlatform)
	switch {
	case m != nil && m[1] != "":
		key = "phpversion|" + m[1]
		cause = fmt.Sprintf("container %s exits because the app's Composer dependencies require PHP %s and the image runs PHP %s; the image is %s", cs.Name, m[1], m[2], c.Image)
		fix = fmt.Sprintf("Run the app on a PHP image that meets %s (the php image's tag names the release), or lock the dependencies for the PHP the image has (config.platform.php in composer.json, then composer update).", m[1])
	case m != nil:
		exts := strings.TrimSpace(m[3])
		key = "phpext|" + exts
		cause = fmt.Sprintf("container %s exits because the app's Composer dependencies require PHP extensions the image does not have: %s; the image is %s", cs.Name, exts, c.Image)
		fix = fmt.Sprintf("Install the extensions in the image (docker-php-ext-install %s in the php image, or the distribution's php packages), and rebuild.", strings.ReplaceAll(exts, ",", ""))
	default:
		line, m = lastMatch(lines, rePHPExtension)
		if m == nil {
			return nil
		}
		name := m[1] + m[2]
		if name == "" {
			name = "could not find driver"
		}
		ext := phpExtensionOf(name)
		key = "phpext|" + ext
		cause = fmt.Sprintf("container %s fails because the image's PHP lacks the %s extension: %s is not defined; the image is %s", cs.Name, ext, name, c.Image)
		if name == "could not find driver" {
			cause = fmt.Sprintf("container %s fails because PDO has no driver for the app's database: the image's PHP lacks %s; the image is %s", cs.Name, ext, c.Image)
			ext = "pdo_mysql (or pdo_pgsql)"
			if _, d := lastMatch(lines, rePDODriver); d != nil {
				driver := d[1] + d[2]
				ext = "pdo_" + driver
				key = "phpext|" + ext
				cause = fmt.Sprintf("container %s fails because PDO has no driver for the app's database: it opens a %s: data source, and the image's PHP lacks %s; the image is %s", cs.Name, driver, ext, c.Image)
			}
		}
		fix = fmt.Sprintf("Install the extension in the image (docker-php-ext-install %s in the php image, pecl install for redis and memcached), and rebuild.", ext)
		if ext == "pdo_pgsql" || ext == "pgsql" {
			fix += " It is compiled against PostgreSQL's client library: install postgresql-dev (alpine) or libpq-dev (Debian) first."
		}
	}
	return newProblem(p, cs.Name, "KD452", "Image's PHP is not what the app's dependencies need", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 220)), key, fix, append(ev, envEvidence(p, cs.Name))...)
}

// Spring Boot's report that it has no database to connect to: no spring.datasource.url and no embedded database on
// the classpath, with the profiles that were active.
var (
	reSpringDataSource = regexp.MustCompile(`Failed to configure a DataSource: 'url' attribute is not specified`)
	reSpringProfiles   = regexp.MustCompile(`\((no profiles are currently active|the profiles? "?([^)"]+?)"? (?:is|are) currently active)\)`)
)

// springDataSource is KD453: a Spring Boot app finds no database URL, so it does not start.
func springDataSource(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reSpringDataSource)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	cause := fmt.Sprintf("container %s exits because Spring Boot finds no database URL: spring.datasource.url is not set (SPRING_DATASOURCE_URL as a variable) and no embedded database is on the classpath", cs.Name)
	fix := "Set SPRING_DATASOURCE_URL (with SPRING_DATASOURCE_USERNAME and SPRING_DATASOURCE_PASSWORD) in the container's env, from a ConfigMap or Secret, or activate the profile whose properties hold the datasource (SPRING_PROFILES_ACTIVE)."
	key := "springds"
	if _, pm := lastMatch(lines, reSpringProfiles); pm != nil {
		if pm[2] == "" {
			cause += "; no Spring profile is active"
		} else {
			cause += fmt.Sprintf("; the active profiles are %s", pm[2])
		}
	}
	names, known := envNames(ix, p, c)
	var near []string
	for _, n := range names {
		u := strings.ToUpper(n)
		if u == "SPRING_DATASOURCE_URL" {
			continue
		}
		if strings.Contains(u, "DATASOURCE") || strings.HasSuffix(u, "JDBC_URL") || u == "DB_URL" || u == "DATABASE_URL" {
			near = append(near, n)
		}
	}
	switch {
	case len(near) > 0:
		cause += fmt.Sprintf("; the container sets %s, which Spring does not read as spring.datasource.url", strings.Join(near, ", "))
		fix = fmt.Sprintf("Rename %s to SPRING_DATASOURCE_URL (Spring maps it to spring.datasource.url), or reference it in application properties (spring.datasource.url=${%s}).", near[0], near[0])
		key += "|" + near[0]
	case known && envValue(c, "SPRING_PROFILES_ACTIVE") == "" && !slices.Contains(names, "SPRING_PROFILES_ACTIVE"):
		cause += "; the container sets no SPRING_DATASOURCE_URL and no SPRING_PROFILES_ACTIVE"
	}
	return newProblem(p, cs.Name, "KD453", "Spring Boot app finds no database URL", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 160)), key, fix, append(ev, envEvidence(p, cs.Name))...)
}

// Node.js's two module systems meeting the wrong way: CommonJS code that require()s a package that is ES modules
// only, ES module syntax in a file Node.js loads as CommonJS, and require() in a file it loads as an ES module.
var (
	reRequireESM   = regexp.MustCompile(`ERR_REQUIRE_ESM\]?:? require\(\) of ES Module (\S+) from (\S+) not supported`)
	reImportInCJS  = regexp.MustCompile(`SyntaxError: Cannot use import statement outside a module`)
	reRequireInESM = regexp.MustCompile(`ReferenceError: require is not defined in ES module scope`)
	reRequireTLA   = regexp.MustCompile(`ERR_REQUIRE_ASYNC_MODULE|require\(\) cannot be used on an ESM graph with top-level await`)
	reNodeFile     = regexp.MustCompile(`^(?:file://)?(/\S+\.(?:c|m)?js):\d+`)
	reNodePackage  = regexp.MustCompile(`node_modules/((?:@[^/]+/)?[^/]+)/`)
)

// nodeModuleSystem is KD454: CommonJS and ES modules meet the wrong way, so the app exits at start.
func nodeModuleSystem(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	file := ""
	for _, l := range lines {
		if m := reNodeFile.FindStringSubmatch(l); m != nil && file == "" {
			file = m[1]
		}
	}
	var cause, fix, key, line string
	if l, m := lastMatch(lines, reRequireESM); m != nil {
		line = l
		pkg := m[1]
		if n := reNodePackage.FindStringSubmatch(m[1]); n != nil {
			pkg = n[1]
		}
		key = "esm|" + pkg
		runs := ""
		if n := reNodeMajor.FindStringSubmatch(c.Image); n != nil {
			runs = " (the image runs Node.js " + n[1] + ")"
		}
		cause = fmt.Sprintf("container %s exits at start because %s, which is CommonJS, require()s %s, a package published as ES modules only, which this Node.js cannot require%s", cs.Name, m[2], pkg, runs)
		fix = fmt.Sprintf("Pin %s to its last CommonJS major in package.json, load it with await import() instead of require(), or move to Node.js 20.19 or 22.12 and newer, which can require() ES modules.", pkg)
	} else if l, m := lastMatch(lines, reRequireTLA); m != nil {
		line, key = l, "requiretla"
		cause = fmt.Sprintf("container %s exits at start because %s require()s an ES module that uses top-level await, which require() cannot load: it loads ES modules only when they finish loading at once", cs.Name, orFile(file))
		fix = "Load that module with await import() instead of require(), or move its top-level await into a function the app calls; node --experimental-print-required-tla names the await."
	} else if l, m := lastMatch(lines, reImportInCJS); m != nil {
		line, key = l, "importcjs"
		cause = fmt.Sprintf("container %s exits at start because %s uses ES module syntax (import), and Node.js loads it as CommonJS: the nearest package.json has no \"type\": \"module\" and the file is not .mjs", cs.Name, orFile(file))
		fix = "Add \"type\": \"module\" to the app's package.json (or name the file .mjs), or run what the TypeScript or Babel build writes, not its source; a package.json left out of the image (COPY of the code only) has the same effect."
	} else if l, m := lastMatch(lines, reRequireInESM); m != nil {
		line, key = l, "requireesm"
		cause = fmt.Sprintf("container %s exits at start because %s calls require(), and Node.js loads it as an ES module: the nearest package.json says \"type\": \"module\"", cs.Name, orFile(file))
		fix = "Use import in that file, or name it .cjs so Node.js loads it as CommonJS; createRequire from node:module gives an ES module a require()."
	} else {
		return nil
	}
	return newProblem(p, cs.Name, "KD454", "Node.js loads a module under the other module system", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix, append(ev, envEvidence(p, cs.Name))...)
}

// orFile is the app's file a Node.js error names, or words for it.
func orFile(f string) string {
	if f == "" {
		return "the app's code"
	}
	return f
}

// reNoZoneinfo is an app that loads a time zone by name and finds no time zone database in the image: Go's
// time.LoadLocation and Python's zoneinfo read /usr/share/zoneinfo, which scratch, distroless/static and Alpine
// images (without tzdata) do not have.
//
// The third form is Node.js's, which carries a database of its own in every build, so a zone it does not find is a
// name that is no zone, whatever region the name begins with.
var reNoZoneinfo = regexp.MustCompile(`unknown time zone ([A-Za-z_]+/[A-Za-z_/+-]+)|ZoneInfoNotFoundError: 'No time zone found with key ([^']+)'|RangeError: Invalid time zone specified: (\S+)`)

// zoneRegions is what a zone's name begins with in the time zone database: its regions, and the countries whose old
// names (US/Pacific, Canada/Eastern) it still carries as links to today's.
var zoneRegions = []string{"Africa", "America", "Antarctica", "Arctic", "Asia", "Atlantic", "Australia", "Europe", "Indian", "Pacific", "Etc",
	"US", "Canada", "Brazil", "Mexico", "Chile"}

// isZone reports whether the time zone database has a zone of this name. The binary carries Go's copy of the database,
// for a machine that has none. The region is looked at first, since a file system that ignores case (macOS's) would find
// europe/berlin.
func isZone(name string) bool {
	region, _, _ := strings.Cut(name, "/")
	if !slices.Contains(zoneRegions, region) {
		return false
	}
	_, err := time.LoadLocation(name)
	return err == nil
}

// noZoneinfo is KD459: the image has no time zone database for the zone the app loads.
func noZoneinfo(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reNoZoneinfo)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	zone := m[1] + m[2] + m[3]
	lang, fix := "Go", "Embed the database in the program (import _ \"time/tzdata\", or build with -tags timetzdata), or copy /usr/share/zoneinfo into the image from the build stage."
	if m[2] != "" {
		lang, fix = "Python's zoneinfo", "Add the tzdata package to the app's dependencies (pip install tzdata), which zoneinfo falls back to, or install the system's tzdata in the image (apt-get install tzdata, apk add tzdata)."
	}
	if m[3] != "" || !isZone(zone) {
		return newProblem(p, cs.Name, "KD460", "App names a time zone that does not exist", Critical,
			fmt.Sprintf("container %s exits because the app loads time zone %s, which is no zone of the time zone database: its names begin with a region (Europe/Berlin, America/New_York, Asia/Kolkata, Etc/UTC); its log says: %q", cs.Name, zone, clip(line, 200)),
			"zonename|"+zone, "Use the zone's name as the database spells it, Region/City (timedatectl list-timezones, or the tz database's list).", append(ev, envEvidence(p, cs.Name))...)
	}
	cause := fmt.Sprintf("container %s exits because the app loads time zone %s and %s finds no time zone database in the image (/usr/share/zoneinfo), which scratch, distroless/static, slim and Alpine images leave out; the image is %s", cs.Name, zone, lang, c.Image)
	if tz := envValue(c, "TZ"); tz != "" {
		cause += fmt.Sprintf("; the container sets TZ=%s", tz)
	}
	return newProblem(p, cs.Name, "KD459", "Image has no time zone database", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "zoneinfo", fix, append(ev, envEvidence(p, cs.Name))...)
}

// pyAdded is what newer Pythons added that code written for them imports, by the release that added it.
var pyAdded = map[string]string{
	"tomllib": "3.11", "typing.Self": "3.11", "typing.Never": "3.11", "typing.LiteralString": "3.11", "typing.assert_never": "3.11",
	"typing.TypeAlias": "3.10", "typing.ParamSpec": "3.10", "typing.Concatenate": "3.10", "typing.TypeGuard": "3.10",
	"typing.override": "3.12", "typing.TypeIs": "3.13", "typing.ReadOnly": "3.13", "enum.StrEnum": "3.11", "datetime.UTC": "3.11",
	"itertools.batched": "3.12", "itertools.pairwise": "3.10", "ExceptionGroup": "3.11",
}

// rePyTooOld is code that a Python older than it was written for cannot run: a module or name it added, the X | None
// union of 3.10 in an annotation, and pip refusing a package whose Requires-Python the interpreter does not meet.
var rePyTooOld = regexp.MustCompile(`No module named '(tomllib)'` +
	`|ImportError: cannot import name '(\w+)' from '(typing|enum|datetime|itertools)'` +
	`|NameError: name '(ExceptionGroup)' is not defined` +
	`|(TypeError: unsupported operand type\(s\) for \|: '(?:type|types\.GenericAlias|_GenericAlias)' and '(?:NoneType|type)')` +
	`|requires a different Python: ([\d.]+) not in '([^']+)'`)

// rePyLib is the interpreter's own library directory in a traceback, which says its release.
var rePyLib = regexp.MustCompile(`/lib/python(3\.\d+)/`)

// rePyRelease is the release at the head of a version: 3.9 of 3.9.21.
var rePyRelease = regexp.MustCompile(`^\d+(?:\.\d+)?`)

// pyFloor is the oldest release a Requires-Python specifier allows (3.9 of ">=3.9,<4.0"), "" when it names none.
func pyFloor(spec string) string {
	for _, clause := range strings.Split(spec, ",") {
		clause = strings.TrimSpace(clause)
		for _, op := range []string{">=", "~=", "==", ">"} {
			if v, ok := strings.CutPrefix(clause, op); ok {
				return rePyRelease.FindString(strings.TrimSpace(v))
			}
		}
	}
	return ""
}

// pyTooOld is KD465: the image's Python is older than the release the app's code, or a package it installs, needs.
func pyTooOld(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, rePyTooOld)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	runs := ""
	if v := rePyVersion.FindStringSubmatch(c.Image); v != nil {
		runs = v[1]
	}
	for _, l := range lines {
		if v := rePyLib.FindStringSubmatch(l); v != nil && runs == "" {
			runs = v[1]
		}
	}
	var what, needs string
	switch {
	case m[1] != "":
		what, needs = "module tomllib", pyAdded["tomllib"]
	case m[2] != "":
		name := m[3] + "." + m[2]
		if needs = pyAdded[name]; needs == "" {
			return nil // a name the module never had: the app's own mistake, or another library's
		}
		what = name
	case m[4] != "":
		what, needs = "ExceptionGroup", pyAdded["ExceptionGroup"]
	case m[5] != "":
		what, needs = "the X | None union in an annotation", "3.10"
	default:
		// Requires-Python is often a range (>=3.9,<4.0), and pip refuses a Python above it as well as one below: only
		// one below its floor is an image whose Python is too old.
		runs = m[6]
		if needs = pyFloor(m[7]); needs == "" || releaseAtLeast(rePyRelease.FindString(runs), needs) {
			return nil
		}
		what = "a package whose Requires-Python is " + m[7]
	}
	if runs != "" && needs != "" && m[6] == "" && releaseAtLeast(runs, needs) {
		return nil // the image's Python has it, so the cause is elsewhere
	}
	cause := fmt.Sprintf("container %s exits because the app uses %s, which Python %s added, and the image runs", cs.Name, what, needs)
	if m[6] != "" {
		cause = fmt.Sprintf("container %s exits because pip refuses %s, and the image runs", cs.Name, what)
	}
	if runs != "" {
		cause += " Python " + runs
	} else {
		cause += " an older Python"
	}
	cause += "; the image is " + c.Image
	fix := fmt.Sprintf("Run the app on Python %s or newer (pin it in the image's tag: python:%s-slim), or keep the code and its dependencies to what the image's Python has (typing_extensions and tomli backport most of it).", needs, needs)
	return newProblem(p, cs.Name, "KD465", "Image's Python is older than the app's code", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "pyold|"+needs, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reRubyVersion is Bundler refusing to run because the image's Ruby is not the one the Gemfile names.
var reRubyVersion = regexp.MustCompile(`Your Ruby version is ([\d.]+), but your Gemfile specified ([\d.~>= ]+)`)

// rubyVersion is KD467: the image's Ruby is not the release the app's Gemfile asks for.
func rubyVersion(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reRubyVersion)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	want := strings.TrimSpace(m[2])
	cause := fmt.Sprintf("container %s exits because Bundler refuses to run: the app's Gemfile asks for Ruby %s and the image runs Ruby %s; the image is %s", cs.Name, want, m[1], c.Image)
	fix := fmt.Sprintf("Build the image FROM the Ruby the Gemfile names (ruby:%s), or change the Gemfile's ruby line (and .ruby-version) to the image's Ruby and bundle again.", strings.TrimLeft(want, "~>= "))
	return newProblem(p, cs.Name, "KD467", "Image's Ruby is not the Gemfile's", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "ruby|"+want, fix, append(ev, envEvidence(p, cs.Name))...)
}
