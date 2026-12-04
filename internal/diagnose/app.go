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
