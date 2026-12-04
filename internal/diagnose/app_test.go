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
