package diagnose

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// A web framework's settings that it will not start without, and whose messages name no variable that a generic
// rule could read.

// reSecretKey is a framework that refuses to start without the key it signs sessions and encrypts with: Django's
// SECRET_KEY, Rails' secret_key_base (or the master key that decrypts its credentials), Laravel's APP_KEY.
var reSecretKey = regexp.MustCompile(`(The SECRET_KEY setting must not be empty)` +
	"|(Missing [`']?secret_key_base[`']? for '(\\w+)' environment)" +
	`|(Missing encryption key to decrypt file with)` +
	`|(ActiveSupport::MessageEncryptor::InvalidMessage)` +
	`|(No application encryption key has been specified)`)

// frameworkKey is what each framework reads its key from, by default.
var frameworkKey = []struct{ framework, variable, generate string }{
	{"Django", "DJANGO_SECRET_KEY", "python -c 'import secrets; print(secrets.token_urlsafe(50))'"},
	{"Rails", "SECRET_KEY_BASE", "bin/rails secret"},
	{"Rails", "RAILS_MASTER_KEY", "the config/master.key the credentials were encrypted with"},
	{"Rails", "RAILS_MASTER_KEY", "the config/master.key the credentials were encrypted with"}, // a wrong key
	{"Laravel", "APP_KEY", "php artisan key:generate --show"},
}

// secretKeyMissing is KD455: a web framework will not start without its secret key, or with the wrong one.
func secretKeyMissing(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reSecretKey)
	if m == nil {
		return nil
	}
	which := 0
	for i, g := range []string{m[1], m[2], m[4], m[5], m[6]} {
		if g != "" {
			which = i
		}
	}
	k := frameworkKey[which]
	c, _ := containerSpec(p, cs.Name)
	var cause, fix string
	switch which {
	case 0:
		cause = fmt.Sprintf("container %s exits because Django's SECRET_KEY setting is empty: the settings read it from the environment (often %s or SECRET_KEY), and the container does not set it", cs.Name, k.variable)
	case 1:
		cause = fmt.Sprintf("container %s exits because Rails has no secret_key_base for its %s environment: it reads SECRET_KEY_BASE, or the credentials file that RAILS_MASTER_KEY decrypts, and the container sets neither", cs.Name, m[3])
	case 2:
		cause = fmt.Sprintf("container %s exits because Rails cannot decrypt its credentials: there is no master key, neither RAILS_MASTER_KEY nor config/master.key, which is kept out of the image", cs.Name)
	case 3:
		cause = fmt.Sprintf("container %s exits because Rails cannot decrypt its credentials with the master key it was given: RAILS_MASTER_KEY is not the key config/credentials.yml.enc was encrypted with", cs.Name)
	default:
		cause = fmt.Sprintf("container %s fails because Laravel has no APP_KEY, the key it encrypts sessions and cookies with", cs.Name)
	}
	fix = fmt.Sprintf("Put the key in a Secret and set %s from it (env valueFrom secretKeyRef, or envFrom); generate one with %s. Keep it out of the image, and the same across replicas and rollouts, or sessions break.", k.variable, k.generate)
	if which == 3 {
		fix = "Set RAILS_MASTER_KEY from a Secret holding the config/master.key that matches the credentials file in the image (or the environment's key for config/credentials/<env>.yml.enc); re-encrypt the credentials if that key is lost."
	}
	names, known := envNames(ix, p, c)
	var set []string
	for _, n := range names {
		u := strings.ToUpper(n)
		if strings.Contains(u, "SECRET_KEY") || u == "RAILS_MASTER_KEY" || u == "APP_KEY" {
			set = append(set, n)
		}
	}
	switch {
	case which == 3:
	case len(set) > 0:
		cause += fmt.Sprintf("; the container sets %s, which the framework does not read (or which is empty)", strings.Join(set, ", "))
	case known:
		if src := namespaceKeyHolder(ix, p.Metadata.Namespace, k.variable); src != "" {
			cause += fmt.Sprintf("; %s of the namespace has key %s, and the container does not load it", src, k.variable)
			fix = fmt.Sprintf("Load %s in container %s: an env entry with valueFrom for key %s, or envFrom.", src, cs.Name, k.variable)
		}
	}
	return newProblem(p, cs.Name, "KD455", "Web framework has no secret key to start with", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "secretkey|"+k.framework, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reAppImport is a Python app server that cannot load the app its command names: uvicorn's Error loading ASGI app,
// gunicorn's attribute not found, Flask's CLI finding no application.
var reAppImport = regexp.MustCompile(`Error loading ASGI app\. Could not import module "([^"]+)"` +
	`|Error loading ASGI app\. Attribute "([^"]+)" not found in module "([^"]+)"` +
	`|Failed to find attribute '([^']+)' in '([^']+)'` +
	`|Error: Could not import '([^']+)'` +
	`|Failed to find Flask application or factory in module '([^']+)'`)

// reAppSpec is an app server's module:attribute argument (main:app, app.main:create_app()).
var reAppSpec = regexp.MustCompile(`^([A-Za-z_][\w.]*):([A-Za-z_][\w]*(?:\(\))?)$`)

// appServerImport is KD458: the app server starts and cannot import the app module or attribute its command names.
func appServerImport(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	args := append(append([]string{}, c.Command...), c.Args...)
	spec, mod := "", ""
	for _, a := range args {
		if m := reAppSpec.FindStringSubmatch(a); m != nil {
			spec, mod = a, m[1]
		}
	}
	line, m := lastMatch(lines, reAppImport)
	var attr string
	switch {
	case m != nil:
		mod = m[1] + m[3] + m[5] + m[6] + m[7]
		attr = m[2] + m[4]
	case mod != "":
		// gunicorn's worker fails on the import itself, with Python's own words.
		l, pm := lastMatch(lines, rePyModule)
		if pm == nil || (pm[1] != mod && !strings.HasPrefix(mod, pm[1]+".")) {
			return nil
		}
		line = l
	default:
		return nil
	}
	dir := c.WorkingDir
	where := "the image's working directory (WORKDIR)"
	if dir != "" {
		where = "workingDir " + dir
	}
	var cause, fix string
	if attr != "" {
		cause = fmt.Sprintf("container %s exits because its app server imports module %s and finds no %s in it", cs.Name, mod, attr)
		fix = fmt.Sprintf("Name the object the module defines (the variable that holds the app, or its factory with parentheses: %s:create_app()) in the server's command.", mod)
	} else {
		cause = fmt.Sprintf("container %s exits because its app server cannot import module %s: Python looks for it from %s and on its path, and it is not there", cs.Name, mod, where)
		fix = fmt.Sprintf("Set workingDir to the directory that holds %s.py (or the %s package), give the server that directory (gunicorn --chdir, uvicorn --app-dir), or name the module by its full path from the working directory (app.main:app for /app/app/main.py).", strings.ReplaceAll(mod, ".", "/"), strings.SplitN(mod, ".", 2)[0])
	}
	if spec != "" {
		cause += fmt.Sprintf("; the command names %s", spec)
	}
	return newProblem(p, cs.Name, "KD458", "App server cannot import the app its command names", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "appimport|"+mod+"|"+attr, fix, ev...)
}

// Node.js package managers that find no package.json where they run, or no script by the name the command gives:
// npm (ERR! before npm 10, error since), yarn and pnpm.
var (
	reNoPackageJSON = regexp.MustCompile(`Could not read package\.json: Error: ENOENT: no such file or directory, open '([^']+)'` +
		`|Couldn't find a package\.json file in "([^"]+)"` +
		`|No package\.json \(or package\.yaml, or package\.json5\) was found in "([^"]+)"`)
	reNoScript   = regexp.MustCompile(`Missing script: "?([\w:.-]+)"?|error Command "([\w:.-]+)" not found`)
	reDidYouMean = regexp.MustCompile(`^npm (?:error|ERR!)\s+npm run ([\w:.-]+)\s+#`)
)

// npmNoScript is KD466: the package manager finds no package.json in its working directory, or no script by the name
// the container's command runs.
func npmNoScript(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	cmd := strings.TrimSpace(strings.Join(append(append([]string{}, c.Command...), c.Args...), " "))
	dir := c.WorkingDir
	if line, m := lastMatch(lines, reNoPackageJSON); m != nil {
		path := m[1] + m[2] + m[3]
		where := strings.TrimSuffix(path, "/package.json")
		if where == "" {
			where = "/"
		}
		cause := fmt.Sprintf("container %s exits because its package manager looks for package.json in %s, its working directory, and there is none", cs.Name, where)
		if dir == "" {
			cause += ": the container sets no workingDir and the image's WORKDIR is not where the app is"
		}
		if cmd != "" {
			cause += fmt.Sprintf("; the container runs %q", clip(cmd, 120))
		}
		return newProblem(p, cs.Name, "KD466", "Package manager finds no package.json or script to run", Critical,
			fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "nopkgjson|"+where,
			"Set workingDir to the directory the image keeps the app in (the Dockerfile's WORKDIR, where package.json is), or run node on the app's entry file by its full path.", append(ev, envEvidence(p, cs.Name))...)
	}
	line, m := lastMatch(lines, reNoScript)
	if m == nil {
		return nil
	}
	script := m[1] + m[2]
	var has []string
	for _, l := range lines {
		if d := reDidYouMean.FindStringSubmatch(l); d != nil {
			has = append(has, d[1])
		}
	}
	cause := fmt.Sprintf("container %s exits because the app's package.json has no script %q, which its command runs", cs.Name, script)
	if len(has) > 0 {
		cause += fmt.Sprintf("; it has %s", strings.Join(has, ", "))
	}
	if cmd != "" {
		cause += fmt.Sprintf("; the container runs %q", clip(cmd, 120))
	}
	fix := fmt.Sprintf("Run a script the package.json defines, or add %q to its scripts; or run node on the app's entry file (node server.js), which also keeps npm out of the way of the container's signals.", script)
	return newProblem(p, cs.Name, "KD466", "Package manager finds no package.json or script to run", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "noscript|"+script, fix, append(ev, envEvidence(p, cs.Name))...)
}
