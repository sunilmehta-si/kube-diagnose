package diagnose

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// What an app finds missing or wrong in its own image and files as it starts (KD400 and on). The runtime started
// the container's program; what fails is the interpreter or the app, and only its log says why.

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
	cause := fmt.Sprintf("container %s exits because its program found no file at %s, the script it was told to run%s; its log says: %q", cs.Name, given, where, clip(line, 200))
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
	return newProblem(p, cs.Name, "KD401", "App's module or library is not in the image", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), key, fix, ev...)
}
