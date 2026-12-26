package diagnose

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// What an app finds missing or wrong in its own image and files as it starts (KD400 and on). The runtime started
// the container's program; what fails is the interpreter or the app, and only its log says why.

// initNote is what a failing init container holds up: a cause of the rules below ends with it.
func initNote(p kube.Pod, container string) string {
	if isInit(p, container) && !p.IsSidecar(container) {
		return "; it is an init container, so the pod's app containers do not start until it succeeds"
	}
	return ""
}

// reScriptMissing is an interpreter that started and found no script at the path it was given, as python, node,
// java, ruby, php and the shells say it. The first group that matched is the path.
var reScriptMissing = regexp.MustCompile(`(?:python[0-9.]*: can't open file '([^']+)': \[Errno 2\] No such file or directory` +
	`|Error: Cannot find module '(/[^']+)'` +
	`|Error: Unable to access jarfile (\S+)` +
	`|ruby[0-9.]*: No such file or directory -- (\S+) \(LoadError\)` +
	`|Could not open input file: (\S+)` +
	`|^(?:ba|da|z|k)?sh: (?:0: )?(?:cannot open |can't open )'?([^':]+)'?(?:: No such file|$|: No such)` +
	`|^(?:ba|z|k)?sh: (/[^:]+): No such file or directory$)`)

// scriptNotFound is KD400: the container's interpreter runs and exits at once because the script or archive it was
// told to run is not where the command says. A relative path is read from the container's working directory, which
// is the image's WORKDIR unless workingDir sets another.
func scriptNotFound(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	var line, file string
	for i := len(lines) - 1; i >= 0 && file == ""; i-- {
		if m := reScriptMissing.FindStringSubmatch(strings.TrimSpace(lines[i])); m != nil {
			for _, g := range m[1:] {
				if g != "" {
					line, file = lines[i], g
					break
				}
			}
		}
	}
	if file == "" {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	ns := p.Metadata.Namespace
	argv := append(append([]string{}, c.Command...), c.Args...)
	// The file has to be one the command names: an interpreter reports a module or file its script loads in the
	// same words. With no command or args the image's own command ran, and what it names is unknown.
	given := ""
	for _, a := range argv {
		if a == file || path.IsAbs(file) && !path.IsAbs(a) && strings.HasSuffix(file, "/"+strings.TrimPrefix(a, "./")) {
			given = a
			break
		}
	}
	if given == "" && len(argv) > 0 {
		return nil
	}
	ran := strings.Join(argv, " ")
	if given == "" {
		given, ran = file, "the image's own command (it sets no command or args)"
	}
	where := ""
	switch {
	case !path.IsAbs(given) && c.WorkingDir != "":
		where = fmt.Sprintf("; %s is a relative path, read from the container's workingDir, %s", given, c.WorkingDir)
	case !path.IsAbs(given) && given != file && path.IsAbs(file):
		where = fmt.Sprintf("; %s is a relative path, read from the working directory, which is %s: workingDir is unset, so it is the image's WORKDIR", given, path.Dir(file))
	case !path.IsAbs(given):
		where = fmt.Sprintf("; %s is a relative path, read from the working directory: workingDir is unset, so it is the image's WORKDIR", given)
	}
	abs := file
	if !path.IsAbs(abs) && c.WorkingDir != "" {
		abs = path.Join(c.WorkingDir, file)
	}
	if m, ok := p.MountAt(cs.Name, abs); ok && path.IsAbs(abs) {
		where += fmt.Sprintf("; volume %s (%s) is mounted at %s and replaces what the image has there", m.Name, m.Volume.Source(), m.MountPath)
	}
	cause := fmt.Sprintf("container %s exits because its program found no file at %s, the script it was told to run%s%s; its log says: %q", cs.Name, given, where, initNote(p, cs.Name), clip(line, 200))
	fix := "Point the command or args at the path where the image has the file (list it with docker run --rm --entrypoint ls IMAGE DIR), or set workingDir to the directory a relative path is meant from."
	if strings.Contains(where, "is mounted at") {
		fix = "Mount the volume where the image keeps no files, or use subPath for only what the app writes, so the image's script stays visible; or point the command at where the file is."
	}
	return newProblem(p, cs.Name, "KD400", "Program cannot find the script it was told to run", Critical, cause, "script|"+given, fix,
		append(ev, Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s runs %s", cs.Name, ran),
			Command: cmdGet("pod", ns, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].command}{" "}{.spec.containers[?(@.name=="%s")].args}{" "}{.spec.containers[?(@.name=="%s")].workingDir}`, cs.Name, cs.Name, cs.Name))})...)
}

// What an app's import or the dynamic loader says when a module, package, class or shared library is not there.
var (
	rePyModule   = regexp.MustCompile(`ModuleNotFoundError: No module named '([^']+)'`)
	reNodeModule = regexp.MustCompile(`Error: Cannot find module '([^./'][^']*)'|ERR_MODULE_NOT_FOUND\]: Cannot find package '([^']+)' imported from (\S+)`)
	reRubyGem    = regexp.MustCompile(`cannot load such file -- (\S+) \(LoadError\)`)
	reBundlerGem = regexp.MustCompile(`Could not find (?:gem '([^']+)'|([\w.-]+?)-\d[\w.]*)(?:,[^(]*)? in (?:locally installed gems|any of the (?:gem )?sources)`)
	reJavaClass  = regexp.MustCompile(`(?:ClassNotFoundException|NoClassDefFoundError): ([\w./$]+)`)
	reSharedLib  = regexp.MustCompile(`error while loading shared libraries: ([^:]+): cannot open shared object file|ImportError: ([^:\s]+\.so[.\d]*): cannot open shared object file`)
	reRequirer   = regexp.MustCompile(`^\s*- (/\S+)$`)
	reTraceFile  = regexp.MustCompile(`File "(/[^"]+)"`)
)

// moduleMissing is KD401: the app starts and exits because something it imports is not in the image: a Python
// module, a Node package, a Ruby gem, a Java class, or a shared library the loader looks for. Kubernetes cannot
// install it; the image has to have it. A volume mounted over the app's directory is named, since it hides what
// the image installed there (node_modules, a virtualenv).
func moduleMissing(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	var line, what, name, from string
	for i := len(lines) - 1; i >= 0 && name == ""; i-- {
		l := lines[i]
		if m := rePyModule.FindStringSubmatch(l); m != nil {
			line, what, name = l, "Python module", m[1]
		} else if m := reNodeModule.FindStringSubmatch(l); m != nil {
			line, what, name, from = l, "Node package", m[1]+m[2], m[3]
			for _, n := range lines[i+1:] {
				if r := reRequirer.FindStringSubmatch(n); r != nil && from == "" {
					from = r[1]
				}
			}
		} else if m := reRubyGem.FindStringSubmatch(l); m != nil {
			line, what, name = l, "Ruby library", m[1]
		} else if m := reBundlerGem.FindStringSubmatch(l); m != nil {
			line, what, name = l, "Ruby gem", m[1]+m[2]
		} else if m := reSharedLib.FindStringSubmatch(l); m != nil {
			line, what, name = l, "shared library", m[1]+m[2]
		} else if m := reJavaClass.FindStringSubmatch(l); m != nil {
			line, what, name = l, "Java class", strings.ReplaceAll(m[1], "/", ".")
		}
	}
	if name == "" {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	cause := fmt.Sprintf("container %s exits because the app needs %s %s, which the image does not have", cs.Name, what, name)
	fix := fmt.Sprintf("Install %s in the image (add it to the app's dependencies, requirements.txt, package.json, Gemfile or the build's classpath, and rebuild), then roll out the new image; a running pod cannot be given it.", name)
	switch what {
	case "shared library":
		cause += ": the dynamic loader finds no " + name + ", which a program or native extension was linked against. A binary built on a full distribution and copied into a slim or Alpine image meets this"
		fix = fmt.Sprintf("Install the package that provides %s in the image (apt-get install, apk add), or build the program in the image it runs in.", name)
	case "Ruby gem":
		cause += ": Bundler finds it in the Gemfile.lock and not among the gems installed in the image"
		fix = "Run bundle install in the image build, with the same BUNDLE_PATH and BUNDLE_WITHOUT the container runs with, and rebuild."
		for _, v := range []string{"BUNDLE_WITHOUT", "BUNDLE_PATH", "GEM_HOME", "BUNDLE_DEPLOYMENT"} {
			if e := envValue(c, v); e != "" {
				cause += fmt.Sprintf("; the container sets %s=%s", v, e)
			}
		}
	case "Java class":
		cause += " on its classpath: the jar that holds it is not in the image, or not on the classpath the command gives"
		fix = fmt.Sprintf("Add the jar with %s to the image and the classpath (a shaded or fat jar, or -cp), and rebuild.", name)
	}
	if from == "" {
		for _, l := range lines {
			if r := reTraceFile.FindStringSubmatch(l); r != nil && !strings.Contains(r[1], "/site-packages/") && !strings.Contains(r[1], "/lib/python") {
				from = r[1]
			}
		}
	}
	key := "module|" + name
	if from != "" {
		// Only a volume that can stand for the app's directory (a claim, a host path, an emptyDir filled by an init
		// container) is named: a ConfigMap or Secret of code never held packages to hide.
		if m, ok := p.MountAt(cs.Name, from); ok && m.Volume.ConfigMap == nil && m.Volume.Secret == nil && m.Volume.Projected == nil {
			cause += fmt.Sprintf("; the code that imports it, %s, is on volume %s (%s) mounted at %s, which replaces what the image has there, the packages it installed beside the code (node_modules, a virtualenv) among them", from, m.Name, m.Volume.Source(), m.MountPath)
			fix = fmt.Sprintf("Mount volume %s where the image keeps no files, or keep the image's packages visible (a separate volume or subPath for the code only, or packages installed outside %s).", m.Name, m.MountPath)
			ev = append(ev, mountEvidence(p, cs.Name, m))
		}
	}
	for _, e := range c.Env {
		if e.Name == "PYTHONPATH" || e.Name == "NODE_PATH" || e.Name == "LD_LIBRARY_PATH" || e.Name == "CLASSPATH" {
			cause += fmt.Sprintf("; the container sets %s=%s, which changes where it is looked for", e.Name, shown(e.Value))
		}
	}
	return newProblem(p, cs.Name, "KD401", "App's module or library is not in the image", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix, ev...)
}

// reParseError is a parser's complaint about a config file's text: YAML (Go and PyYAML), JSON (Go, Python, Node),
// TOML and INI, and the generic words servers wrap them in.
var reParseError = regexp.MustCompile(`(?i)yaml: (?:line \d+|unmarshal errors|did not find expected|mapping values are not allowed|found character that cannot start)` +
	`|json: cannot unmarshal|invalid character '.' (?:looking for|after|in)|unexpected end of JSON input|JSONDecodeError|Expecting (?:value|property name|',' delimiter|':' delimiter)` +
	`|Unexpected token .{1,20} in JSON|SyntaxError: .*JSON|toml: (?:line \d+|expected)|ScannerError|ParserError|while (?:parsing|scanning) a` +
	`|(?:parse|parsing|syntax) error|cannot parse|could not parse|failed to parse|invalid config` +
	`|\[emerg\] (?:\d+#\d+: )?(?:unexpected|unknown directive|directive "[^"]+" is not terminated|invalid (?:number of arguments|parameter)|"[^"]+" directive is not allowed here)` +
	`|\[ALERT\].*parsing \[|MissingSectionHeaderError|Source contains parsing errors|ElementTree\.ParseError|XMLSyntaxError|SAXParseException`)

// fileKey names the ConfigMap or Secret key behind a file of a ConfigMap or Secret volume: the item that projects
// it, else the key of the file's name. A subPath mount is the key its subPath names.
func fileKey(m kube.Mount) (kind, name, key string, ok bool) {
	var items []kube.KeyToPath
	switch v := m.Volume; {
	case v.ConfigMap != nil:
		kind, name, items = "ConfigMap", v.ConfigMap.Name, v.ConfigMap.Items
	case v.Secret != nil:
		kind, name, items = "Secret", v.Secret.SecretName, v.Secret.Items
	default:
		return "", "", "", false
	}
	rel := m.Rel
	if m.SubPath != "" {
		rel = strings.TrimSuffix(m.SubPath+"/"+rel, "/")
	}
	first := strings.SplitN(rel, "/", 2)[0]
	if first == "" {
		return "", "", "", false
	}
	if len(items) == 0 {
		return kind, name, first, true
	}
	for _, it := range items {
		if it.Path == rel || it.Path == first {
			return kind, name, it.Key, true
		}
	}
	return "", "", "", false
}

// configUnparsable is KD402: the app exits because it cannot parse a config file it reads from a ConfigMap or
// Secret volume. The file is the key's text as stored, so the mistake is in the object: a stray tab in YAML, a
// trailing comma in JSON, a block scalar that changed the indentation.
func configUnparsable(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	for i := len(lines) - 1; i >= 0; i-- {
		// A certificate or key that does not parse is the TLS rules' (KD337), whatever words it comes in.
		if !reParseError.MatchString(lines[i]) || reCertWords.MatchString(lines[i]) {
			continue
		}
		// The path is on the error's line, on one of the few before it (a traceback's open() call, a "loading
		// config from" line), or on the one after it (configparser's "file: '...', line: 1").
		for j := min(i+1, len(lines)-1); j >= 0 && j >= i-8; j-- {
			for _, pm := range rePath.FindAllStringSubmatch(lines[j], -1) {
				m, ok := p.MountAt(cs.Name, pm[1])
				if !ok {
					continue
				}
				kind, name, key, ok := fileKey(m)
				if !ok {
					continue
				}
				where := ""
				for _, l := range []string{lines[i], lines[j]} {
					if lm := reLineNo.FindStringSubmatch(l); lm != nil && where == "" && (l == lines[i] || j > i) {
						where = fmt.Sprintf(" at line %s", lm[1]+lm[2]+lm[3])
					}
				}
				cause := fmt.Sprintf("container %s exits because it cannot parse %s, which is key %s of %s %s mounted from volume %s: the file is the key's text as stored, and the parser stops%s%s; its log says: %q",
					cs.Name, pm[1], key, kind, name, m.Name, where, initNote(p, cs.Name), clip(lines[i], 200))
				check := "a YAML or JSON parser, such as yq or jq"
				switch {
				case strings.Contains(lines[i], "[emerg]"):
					check = "nginx -t, in the same image"
				case strings.Contains(lines[i], "[ALERT]"):
					check = "haproxy -c -f, in the same image"
				case strings.Contains(lines[i], "SectionHeader") || strings.Contains(lines[i], "Source contains parsing errors"):
					check = "Python's configparser: an INI file needs a [section] line before its keys"
				case strings.Contains(lines[i], "XML") || strings.Contains(lines[i], "ElementTree") || strings.Contains(lines[i], "SAX"):
					check = "an XML parser, such as xmllint --noout"
				}
				fix := fmt.Sprintf("Correct key %s of %s %s (check it with %s, before applying), then restart the pods: they do not restart when the %s changes, and an app reads its config file once.", key, kind, name, check, kind)
				obj := strings.ToLower(kind)
				return newProblem(p, cs.Name, "KD402", "App cannot parse a config file from a ConfigMap or Secret", Critical, cause, "config|"+name+"|"+key, fix,
					append(ev, mountEvidence(p, cs.Name, m),
						Evidence{Object: kube.Ref{Kind: kind, Namespace: p.Metadata.Namespace, Name: name}, What: fmt.Sprintf("the text of key %s", key),
							Command: cmdGet(obj, p.Metadata.Namespace, name, fmt.Sprintf(`{.data.%s}`, strings.ReplaceAll(key, ".", `\.`)))})...)
			}
		}
	}
	return nil
}

// reCertWords marks a parse error about a certificate or key rather than a config file.
var reCertWords = regexp.MustCompile(`(?i)certificate|x509|\bPEM\b|private key|\btls\b|\.crt\b|\.pem\b|\.key\b`)

// reLineNo is the line a parser names: "line 4", "line 4 column 1".
var reLineNo = regexp.MustCompile(`(?i)\bline:? +(\d+)|lineNumber: (\d+)|\.(?:conf|cfg):(\d+)\b`)

// reListenPort is a server's line saying where it listens, with the port: "Listening on :8000", "Uvicorn running on
// http://0.0.0.0:8000", "Serving HTTP on 0.0.0.0 port 8000", "server started on port 3000".
var reListenPort = regexp.MustCompile(`(?i)\b(?:listen(?:s|ing)?|running|serving|started|bound|available|accepting connections)\b[^\n]*?(?:(?:0\.0\.0\.0|\[::\]|::|\*|[\w.-]*)?:(\d{2,5})\b|\bport[ =:]+(\d{2,5})\b)`)

// probeOtherPort is KD403: a probe is refused because the app listens on another port than the one the probe
// checks, as the app's own log says. Usually one side was changed (the image's default port, a PORT variable) and
// the other was not.
func probeOtherPort(ix *index, p kube.Pod, cs kube.ContainerStatus, kind string) *problem {
	c, _ := containerSpec(p, cs.Name)
	n := probePort(c, kind)
	if n == 0 {
		return nil
	}
	e, ok := probeEvent(ix, p, cs.Name, kind, reProbeRefused)
	if !ok {
		return nil
	}
	lines := ix.logs[logKey{p.Metadata.Namespace, p.Metadata.Name, cs.Name}].Lines
	line, at := "", ""
	for i := len(lines) - 1; i >= 0; i-- {
		m := reListenPort.FindStringSubmatch(lines[i])
		if m == nil || reLoopbackLog.MatchString(lines[i]) {
			continue
		}
		q := m[1] + m[2]
		if q == fmt.Sprint(n) {
			return nil // it does say it listens on the probe's port: refused for another reason
		}
		if line == "" {
			line, at = lines[i], q
		}
	}
	if line == "" {
		return nil
	}
	cause := fmt.Sprintf("container %s's %s probe is refused on port %d because the app listens on port %s, as its log says: %q; nothing listens on %d, %s",
		cs.Name, kind, n, at, clip(line, 160), n, probeEffect(kind, cs.RestartCount))
	for _, ev := range c.Env {
		if ev.Name == "PORT" || strings.HasSuffix(ev.Name, "_PORT") && !strings.Contains(ev.Name, "_SERVICE_") {
			if ev.Value == at {
				cause += fmt.Sprintf("; the container sets %s=%s, which the app follows", ev.Name, ev.Value)
			}
		}
	}
	return newProblem(p, cs.Name, "KD403", "App listens on another port than its probe checks", Critical, cause, "otherport|"+at,
		fmt.Sprintf("Point the probe at port %s (and the containerPort and any Service targetPort with it), or have the app listen on %d: its port flag or variable.", at, n),
		eventEvidence(p.Ref(), e), probeSpecEvidence(p, cs.Name, kind),
		Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's log says where it listens", cs.Name), Detail: line, Command: cmdLogs(p, cs.Name, false)})
}

// reNeedVar is an app saying it cannot run without a variable: "DATABASE_URL is not set", "missing required
// environment variable: API_KEY", Python's KeyError: 'API_KEY' from os.environ[...]. The name is upper case, as
// environment variables are.
var reNeedVar = regexp.MustCompile(`\b([A-Z][A-Z0-9_]{2,})\b['"]?\s+(?:environment variable\s+)?(?:is\s+)?(?:not set|unset|required|missing|must be (?:set|provided|defined)|is empty|empty|not defined|undefined|not provided)\b` +
	`|(?i:(?:missing|required|undefined|unset|no)\s+(?:required\s+)?(?:env(?:ironment)?\s+)?(?:variable|var|setting)s?:?\s+)['"]?([A-Z][A-Z0-9_]{2,})\b` +
	`|KeyError: '([A-Z][A-Z0-9_]{2,})'` +
	`|(?i:environment variable)\s+['"]?([A-Z][A-Z0-9_]{2,})['"]?\s+(?i:is not set|not set|is missing|is required|not found)`)

// logLevels is the words a log line gives its level in, which stand where reNeedVar looks for a variable's name.
var logLevels = []string{"TRACE", "DEBUG", "INFO", "NOTICE", "WARN", "WARNING", "ERR", "ERROR", "CRITICAL", "FATAL", "PANIC", "SEVERE"}

// envNames is the variables a container sets, from env and from the ConfigMaps and Secrets it loads with envFrom;
// known is false when an envFrom's keys are not known.
func envNames(ix *index, p kube.Pod, c kube.Container) (names []string, known bool) {
	for _, e := range c.Env {
		names = append(names, e.Name)
	}
	for _, src := range c.EnvFrom {
		kind, ref := "configmap", src.ConfigMapRef
		if ref == nil {
			kind, ref = "secret", src.SecretRef
		}
		if ref == nil {
			continue
		}
		ks, exists, ok := ix.keySet(kind, p.Metadata.Namespace, ref.Name)
		if !ok || !exists {
			return names, false
		}
		for _, k := range ks.Keys {
			names = append(names, src.Prefix+k)
		}
	}
	return names, true
}

// varNeverSet is KD404: the app exits because a variable it needs is not set, and nothing in the container's env
// or envFrom sets it. Where it most likely went is named: a variable of a similar name the container does set,
// another container of the pod that sets it (each container has its own environment), or a ConfigMap or Secret of
// the namespace with that key which the container does not load.
func varNeverSet(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	ns := p.Metadata.Namespace
	var name, line string
	for i := len(lines) - 1; i >= 0 && name == ""; i-- {
		for _, m := range reNeedVar.FindAllStringSubmatch(lines[i], -1) {
			// A line's level, in capitals before a message that begins "missing" or "required", is no variable.
			if n := m[1] + m[2] + m[3] + m[4]; !slices.Contains(logLevels, n) {
				name, line = n, lines[i]
				break
			}
		}
	}
	if name == "" || definesVar(c, name) || strings.HasPrefix(name, "KUBERNETES_") || serviceLinkVar(ix, ns, name) {
		return nil
	}
	// What the container does have, from env and from every envFrom; an envFrom whose keys are unknown, or a missing
	// object (KD130, KD131, KD235), could hold it.
	have, known := envNames(ix, p, c)
	if !known {
		return nil
	}
	if slices.Contains(have, name) {
		return nil
	}
	exits := "exits"
	if t := lastExit(cs); t != nil && t.ExitCode != 0 {
		exits = fmt.Sprintf("exits with code %d", t.ExitCode)
	}
	cause := fmt.Sprintf("container %s %s because %s is not set, and nothing sets it: no env entry of the container names it, and no ConfigMap or Secret it loads with envFrom has the key", cs.Name, exits, name)
	fix := fmt.Sprintf("Set %s in the container's env (a value, or valueFrom a ConfigMap or Secret key), or load a ConfigMap or Secret that has it with envFrom.", name)
	key := "needvar|" + name
	switch other, otherC, src := nearestName(name, have), otherContainerSetting(p, cs.Name, name), namespaceKeyHolder(ix, ns, name); {
	case other != "":
		cause += fmt.Sprintf("; it does set %s, which differs by a letter or its spelling", other)
		fix = fmt.Sprintf("Rename %s to %s in the container's env (or the key in the ConfigMap or Secret it comes from), the name the app reads.", other, name)
	case otherC != "":
		cause += fmt.Sprintf("; container %s of the same pod sets it, and each container has only its own env", otherC)
		fix = fmt.Sprintf("Set %s in container %s's env as well; containers of a pod do not share variables.", name, cs.Name)
	case src != "":
		cause += fmt.Sprintf("; %s of the namespace has key %s, and the container does not load it", src, name)
		fix = fmt.Sprintf("Load %s in container %s: envFrom, or an env entry with valueFrom for key %s.", src, cs.Name, name)
	}
	return newProblem(p, cs.Name, "KD404", "App needs a variable the container does not set", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix,
		append(ev, Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's env and envFrom", cs.Name),
			Command: cmdGet("pod", ns, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].env[*].name}{" "}{.spec.containers[?(@.name=="%s")].envFrom}`, cs.Name, cs.Name))})...)
}

// otherContainerSetting names another container of the pod whose env sets the variable.
func otherContainerSetting(p kube.Pod, container, name string) string {
	for _, c := range append(append([]kube.Container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
		if c.Name != container && definesVar(c, name) {
			return c.Name
		}
	}
	return ""
}

// namespaceKeyHolder names a ConfigMap or Secret of the namespace that has the key, "ConfigMap shop-env".
func namespaceKeyHolder(ix *index, ns, key string) string {
	for _, l := range []struct {
		kind string
		ks   []kube.KeySet
	}{{"ConfigMap", ix.s.ConfigMaps}, {"Secret", ix.s.Secrets}} {
		for _, k := range l.ks {
			if k.Namespace == ns && k.Has(key) {
				return l.kind + " " + k.Name
			}
		}
	}
	return ""
}

// reBindDenied is a server refused the port it binds: Go's bind: permission denied, Node's listen EACCES, nginx's
// bind() failed (13: Permission denied), uvicorn's and Python's error while attempting to bind, busybox httpd's.
var reBindDenied = regexp.MustCompile(`listen tcp4? [^:\s]*:(\d+): bind: permission denied` +
	`|listen EACCES: permission denied \S*:(\d+)` +
	`|bind\(\) to [^\s]*:(\d+) failed \(13: Permission denied\)` +
	`|error while attempting to bind on address \('[^']*', (\d+)\): \[?(?:Errno 13\]? )?[Pp]ermission denied`)

// reErrorField is a field of the error object Node.js prints below a stack.
var reErrorField = regexp.MustCompile(`^\s*(code|syscall|port): '?(\w+)'?,?$`)

// nodeListenDenied reads the port a Node.js server may not bind from the error object at the end of its output. The
// sentence that says it comes first, and the stack below it is long enough to push it out of the log's tail.
func nodeListenDenied(lines []string) (int, string) {
	fields := map[string]string{}
	for _, l := range lines {
		if m := reErrorField.FindStringSubmatch(l); m != nil {
			fields[m[1]] = m[2]
		}
	}
	if fields["code"] != "EACCES" || fields["syscall"] != "listen" {
		return 0, ""
	}
	port, _ := strconv.Atoi(fields["port"])
	return port, fmt.Sprintf("code: 'EACCES', syscall: 'listen', port: %d", port)
}

// privilegedPort is KD405: a server that runs as a user other than root cannot bind a port below 1024, because the
// pod's network namespace keeps net.ipv4.ip_unprivileged_port_start at 1024 (runtimes before containerd 2.0 and
// Docker 20.10 leave it there, as does a pod that sets it). Adding NET_BIND_SERVICE does not help a user other than
// root, which gets no capabilities from the container's set.
func privilegedPort(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	var port int
	line, m := lastMatch(lines, reBindDenied)
	if m != nil {
		port, _ = strconv.Atoi(m[1] + m[2] + m[3] + m[4])
	} else {
		port, line = nodeListenDenied(lines)
	}
	if port == 0 || port >= 1024 {
		return nil
	}
	uid, known := p.RunAsUser(cs.Name)
	if known && uid == 0 {
		return nil // root may bind it: something else refuses
	}
	user := "a user other than root (the image's USER)"
	if known {
		user = fmt.Sprintf("user %d", uid)
	}
	cause := fmt.Sprintf("container %s exits because its server, running as %s, may not bind port %d: ports below 1024 are for root unless the pod's net.ipv4.ip_unprivileged_port_start is lowered, and on this node it is not", cs.Name, user, port)
	if sc := p.Spec.SecurityContext; sc != nil {
		for _, x := range sc.Sysctls {
			if x.Name == "net.ipv4.ip_unprivileged_port_start" {
				if v, err := strconv.Atoi(x.Value); err == nil && v > port {
					cause = fmt.Sprintf("container %s exits because its server, running as %s, may not bind port %d: the pod sets net.ipv4.ip_unprivileged_port_start to %d, so ports below that are for root", cs.Name, user, port, v)
				}
			}
		}
	}
	if c, ok := containerSpec(p, cs.Name); ok && c.SecurityContext != nil && c.SecurityContext.Capabilities != nil && slices.Contains(c.SecurityContext.Capabilities.Add, "NET_BIND_SERVICE") {
		cause += "; the container adds NET_BIND_SERVICE, which a process of a user other than root does not get (Kubernetes sets no ambient capabilities)"
	}
	fix := fmt.Sprintf("Have the server listen on a port of 1024 or above (8080) and keep %d as the Service's port, with targetPort the new one; or set net.ipv4.ip_unprivileged_port_start to 0 in the pod's securityContext.sysctls (a safe sysctl, allowed by default).", port)
	return newProblem(p, cs.Name, "KD405", "Server running as a user other than root cannot bind a port below 1024", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), fmt.Sprintf("privport|%d", port), fix,
		append(ev, Evidence{Object: p.Ref(), What: "the user the container runs as and the pod's sysctls",
			Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, `{.spec.securityContext}{"\n"}{.spec.containers[*].securityContext}`)})...)
}
