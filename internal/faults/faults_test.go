package faults

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/diagnose"
)

func TestTheSuiteLoadsAndEveryScenarioIsWellFormed(t *testing.T) {
	ss, err := Load("../../faults")
	if err != nil {
		t.Fatal(err)
	}
	healthy := 0
	kinds := map[string]bool{} // what the healthy controls hold between them
	kind := regexp.MustCompile(`(?m)^kind: (\S+)`)
	pinned := regexp.MustCompile(`image: (\S+)`)
	placeholder := regexp.MustCompile(`\{[A-Z_]+\}`)
	for _, s := range ss {
		m, err := os.ReadFile(filepath.Join("../../faults", s.Name, "manifest.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if s.Healthy() {
			healthy++
			for _, k := range kind.FindAllStringSubmatch(string(m), -1) {
				kinds[k[1]] = true
			}
		} else {
			if _, ok := diagnose.RuleByID(s.Rule); !ok {
				t.Errorf("%s: unknown rule %s", s.Name, s.Rule)
			}
			if !strings.Contains(s.Object, "/") {
				t.Errorf("%s: object %q should be Kind/name", s.Name, s.Object)
			}
		}
		if !strings.Contains(string(m), "namespace: "+s.Namespace) || !strings.Contains(string(m), "name: "+s.Namespace) {
			t.Errorf("%s: manifest does not create and use namespace %s", s.Name, s.Namespace)
		}
		// A template's placeholder left in a manifest makes kubectl apply fail, and stops the whole run.
		if p := placeholder.FindString(string(m)); p != "" {
			t.Errorf("%s: manifest holds the placeholder %s", s.Name, p)
		}
		for _, img := range pinned.FindAllStringSubmatch(string(m), -1) {
			// Working images are pinned by digest; a broken reference is the fault itself and names this project.
			if !strings.Contains(img[1], "@sha256:") && !strings.Contains(img[1], "kube-diagnose-missing") {
				t.Errorf("%s: image %s is not pinned by digest", s.Name, img[1])
			}
		}
	}
	// A false-alarm rate says something only over many kinds of healthy namespace: these are the ones the README names.
	if healthy < 20 || len(ss)-healthy < 20 {
		t.Errorf("%d scenarios, %d healthy", len(ss), healthy)
	}
	for _, k := range []string{"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service", "Ingress", "Gateway", "HTTPRoute", "NetworkPolicy",
		"ConfigMap", "Secret", "Role", "RoleBinding", "ServiceAccount", "PersistentVolumeClaim", "PodDisruptionBudget", "ResourceQuota", "LimitRange",
		"ScaledObject", "ServiceMonitor", "PrometheusRule", "LocalQueue", "ValidatingWebhookConfiguration", "Certificate", "ExternalSecret"} {
		if !kinds[k] {
			t.Errorf("no healthy control has a %s", k)
		}
	}
}

// TestLoadTellsControlsFromFaults holds a control to its name: a fault that lost its rule must not pass for one.
func TestLoadTellsControlsFromFaults(t *testing.T) {
	for _, c := range []struct{ name, expect, want string }{
		{"healthy-job", `{"namespace":"kd-healthy-job","rule":""}`, ""},
		{"bad-image", `{"namespace":"kd-bad-image","rule":"KD101","object":"Deployment/web","keywords":[["tag"]]}`, ""},
		{"bad-image", `{"namespace":"kd-bad-image","rule":""}`, "healthy control is named"},
		{"healthy-job", `{"namespace":"kd-healthy-job","rule":"KD101","keywords":[["tag"]]}`, "healthy control is named"},
		{"healthy-job", `{"namespace":"kd-healthy-job","rule":"","keywords":[["tag"]]}`, "no object or keywords"},
		{"bad-image", `{"namespace":"kd-bad-image","rule":"KD101"}`, "needs keywords"},
	} {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, c.name), 0o755)
		os.WriteFile(filepath.Join(dir, c.name, "expect.json"), []byte(c.expect), 0o644)
		_, err := Load(dir)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s %s: %v, want %q", c.name, c.expect, err, c.want)
		}
	}
}

func TestPick(t *testing.T) {
	ss := []Scenario{{Name: "healthy"}, {Name: "healthy-job"}, {Name: "oomkilled"}}
	names := func(only string) string {
		got, err := Pick(ss, only)
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, s := range got {
			out = append(out, s.Name)
		}
		return strings.Join(out, " ")
	}
	for only, want := range map[string]string{"": "healthy healthy-job oomkilled", "healthy*": "healthy healthy-job", "oomkilled, healthy": "healthy oomkilled",
		"oom": `no scenario is named "oom"`, "[": `"[": syntax error in pattern`} {
		if got := names(only); got != want {
			t.Errorf("Pick(%q) = %q, want %q", only, got, want)
		}
	}
}

// clusterImage is a pin in versions.env of what the suite's cluster runs, which no scenario's manifest names.
var clusterImage = regexp.MustCompile(`^(?:KIND|KUEUE|KEDA|PROMETHEUS_OPERATOR|PROMETHEUS_CONFIG_RELOADER|CERT_MANAGER|EXTERNAL_SECRETS)_`)

// TestManifestsUseThePinnedImages holds every working image in the scenarios to the digests in faults/versions.env, and
// every digest there to a scenario that runs it.
func TestManifestsUseThePinnedImages(t *testing.T) {
	env, err := os.ReadFile("../../faults/versions.env")
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]bool{} // and whether a scenario uses it
	promVersion := ""
	for _, line := range strings.Split(string(env), "\n") {
		// Prometheus's own image is the cluster's and a scenario's: the suite runs one, and a scenario may ask the operator for another.
		if k, v, ok := strings.Cut(line, "="); ok && strings.HasSuffix(k, "_IMAGE") && !clusterImage.MatchString(k) {
			pins[v] = false
		}
		if k, v, ok := strings.Cut(line, "="); ok && k == "PROMETHEUS_VERSION" {
			promVersion = v
		}
	}
	if len(pins) == 0 || promVersion == "" {
		t.Fatalf("versions.env image pins: %v, Prometheus %q", pins, promVersion)
	}
	paths, _ := filepath.Glob("../../faults/*/manifest.yaml")
	re := regexp.MustCompile(`image: (\S+@sha256:\S+)`)
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			if _, ok := pins[m[1]]; !ok {
				t.Errorf("%s: image %s is not one of the pinned images", p, m[1])
				continue
			}
			pins[m[1]] = true
		}
		// A Prometheus object tells the operator its version beside the image, and the two must agree.
		for _, doc := range strings.Split(string(b), "\n---") {
			if !strings.Contains(doc, "\nkind: Prometheus\n") {
				continue
			}
			if !strings.Contains(doc, "\n  version: "+promVersion+"\n") || !regexp.MustCompile(`\n  image: \S+/prometheus:`+regexp.QuoteMeta(promVersion)+`@sha256:`).MatchString(doc) {
				t.Errorf("%s: its Prometheus should run the pinned image and name version %s", p, promVersion)
			}
		}
	}
	for image, used := range pins {
		if !used {
			t.Errorf("versions.env pins %s, and no scenario runs it", image)
		}
	}
}

// TestTheSuitesPrometheusIsPinned holds the suite's Prometheus Operator and Prometheus to faults/versions.env: each
// image by digest and of the version beside it, the bundle by checksum, and hack/faults.sh and the Prometheus's
// manifest reading them from there and nowhere else.
func TestTheSuitesPrometheusIsPinned(t *testing.T) {
	env, _ := os.ReadFile("../../faults/versions.env")
	pin := map[string]string{}
	for _, line := range strings.Split(string(env), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.HasPrefix(k, "PROMETHEUS") {
			pin[k] = v
		}
	}
	if len(pin) != 6 || len(pin["PROMETHEUS_OPERATOR_SHA256"]) != 64 {
		t.Fatalf("versions.env: %v", pin)
	}
	for image, version := range map[string]string{"PROMETHEUS_OPERATOR_IMAGE": "PROMETHEUS_OPERATOR_VERSION", "PROMETHEUS_CONFIG_RELOADER_IMAGE": "PROMETHEUS_OPERATOR_VERSION", "PROMETHEUS_IMAGE": "PROMETHEUS_VERSION"} {
		if !regexp.MustCompile(`^quay\.io/[a-z/-]+:` + regexp.QuoteMeta(pin[version]) + `@sha256:[0-9a-f]{64}$`).MatchString(pin[image]) {
			t.Errorf("%s=%s is not version %s by digest", image, pin[image], pin[version])
		}
	}
	script, _ := os.ReadFile("../../hack/faults.sh")
	for k := range pin {
		if !strings.Contains(string(script), "$"+k) {
			t.Errorf("hack/faults.sh does not use %s", k)
		}
	}
	manifest, _ := os.ReadFile("../../hack/faults-prometheus.yaml")
	for _, want := range []string{"image: PROMETHEUS_IMAGE\n", "version: PROMETHEUS_VERSION\n", "release: kd\n", "monitoring: enabled\n", "serviceAccountName: prometheus-k8s\n",
		// The scenarios' apps send no Content-Type, and without this every target is down whatever the scenario.
		"default: true\n      fallbackScrapeProtocol: PrometheusText0.0.4\n"} {
		if !strings.Contains(string(manifest), want) {
			t.Errorf("hack/faults-prometheus.yaml lacks %q", want)
		}
	}
	if strings.Contains(string(manifest), "quay.io") || regexp.MustCompile(`@sha256:[0-9a-f]{8}`).Match(script) {
		t.Error("an image is written outside faults/versions.env")
	}
}

// TestTheSuitesSecretWritersArePinned holds the operators that write Secrets to faults/versions.env: each image by
// digest and of the version beside it, the manifest by checksum, and hack/faults.sh reading them from there.
func TestTheSuitesSecretWritersArePinned(t *testing.T) {
	env, _ := os.ReadFile("../../faults/versions.env")
	script, _ := os.ReadFile("../../hack/faults.sh")
	for _, op := range []struct {
		prefix, image string
		images        int
	}{{"CERT_MANAGER", `quay\.io/jetstack/cert-manager-[a-z]+`, 4},
		{"EXTERNAL_SECRETS", `ghcr\.io/external-secrets/external-secrets`, 1}} {
		pin := map[string]string{}
		for _, line := range strings.Split(string(env), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok && strings.HasPrefix(k, op.prefix+"_") {
				pin[k] = v
			}
		}
		version, images := pin[op.prefix+"_VERSION"], 0
		for k, v := range pin {
			if !strings.Contains(string(script), "$"+k) {
				t.Errorf("hack/faults.sh does not use %s", k)
			}
			if strings.HasSuffix(k, "_IMAGE") {
				images++
				if !regexp.MustCompile(`^` + op.image + `:` + regexp.QuoteMeta(version) + `@sha256:[0-9a-f]{64}$`).MatchString(v) {
					t.Errorf("%s=%s is not version %s by digest", k, v, version)
				}
			}
		}
		if images != op.images || len(pin) != op.images+2 || len(pin[op.prefix+"_SHA256"]) != 64 {
			t.Errorf("versions.env: %v", pin)
		}
	}
}

// TestPackagesAScenarioInstallsAreHashed: an app that needs a package fetches it as the scenario starts, from an index
// that could serve another file tomorrow. Each is one version and its wheel's hash, or two where the wheel is compiled,
// for amd64 and for arm64, and brings nothing else with it.
func TestPackagesAScenarioInstallsAreHashed(t *testing.T) {
	paths, _ := filepath.Glob("../../faults/*/manifest.yaml")
	install := regexp.MustCompile(`"pip", "install".*`)
	list := regexp.MustCompile(`(?m)^  requirements\.txt: \|\n((?:    .*\n)+)`)
	pinned := regexp.MustCompile(`^    [a-z0-9-]+==[0-9][0-9a-z.]*(?: --hash=sha256:[0-9a-f]{64}){1,2}$`)
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "npm install") || strings.Contains(string(b), "gem install") || strings.Contains(string(b), "pip3 install") {
			t.Errorf("%s installs a package this test does not hold to a hash", p)
		}
		commands := install.FindAllString(string(b), -1)
		if strings.Count(string(b), "pip install") > strings.Count(string(b), "RUN pip install") {
			t.Errorf("%s runs pip install in a shell; write it as a list", p)
		}
		for _, c := range commands {
			for _, flag := range []string{`"--no-deps"`, `"--only-binary", ":all:"`, `"--require-hashes"`} {
				if !strings.Contains(c, flag) {
					t.Errorf("%s: %s lacks %s", p, c, flag)
				}
			}
		}
		lists := list.FindAllStringSubmatch(string(b), -1)
		if len(lists) != len(commands) {
			t.Errorf("%s has %d pip installs and %d lists of requirements", p, len(commands), len(lists))
		}
		for _, l := range lists {
			for _, line := range strings.Split(strings.TrimSuffix(l[1], "\n"), "\n") {
				if !pinned.MatchString(line) {
					t.Errorf("%s: %q is not one version by hash", p, strings.TrimSpace(line))
				}
			}
		}
	}
}

// TestReadmeNamesThePinnedVersions holds the versions the README gives for the committed run to faults/versions.env:
// the run is of what the file pins, and a pin that moves without a new run leaves the README wrong.
func TestReadmeNamesThePinnedVersions(t *testing.T) {
	env, err := os.ReadFile("../../faults/versions.env")
	if err != nil {
		t.Fatal(err)
	}
	pin := map[string]string{}
	for _, line := range strings.Split(string(env), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(k, "#") {
			pin[k] = v
		}
	}
	node := regexp.MustCompile(`^kindest/node:(v[0-9.]+)@`).FindStringSubmatch(pin["KIND_NODE_IMAGE"])
	if node == nil || pin["KIND_VERSION"] == "" || pin["KUEUE_VERSION"] == "" || pin["KEDA_VERSION"] == "" || pin["PROMETHEUS_OPERATOR_VERSION"] == "" || pin["PROMETHEUS_VERSION"] == "" || pin["K8SGPT_VERSION"] == "" {
		t.Fatalf("versions.env lacks a pin the README names: %v", pin)
	}
	want := fmt.Sprintf("Kubernetes %s on kind %s with Kueue %s, KEDA v%s, the Prometheus Operator %s (Prometheus %s), cert-manager %s and External Secrets Operator %s, k8sgpt %s)",
		node[1], pin["KIND_VERSION"], pin["KUEUE_VERSION"], pin["KEDA_VERSION"], pin["PROMETHEUS_OPERATOR_VERSION"], pin["PROMETHEUS_VERSION"], pin["CERT_MANAGER_VERSION"], pin["EXTERNAL_SECRETS_VERSION"], pin["K8SGPT_VERSION"])
	readme, _ := os.ReadFile("../../README.md")
	if !strings.Contains(strings.Join(strings.Fields(string(readme)), " "), want) {
		t.Errorf("README's committed run should say %q", want)
	}
}

func TestNames(t *testing.T) {
	s := Scenario{Keywords: [][]string{{"liveness"}, {"9090"}}}
	if !s.Names("Container web fails its LIVENESS probe (GET / on port 9090)") {
		t.Error("both groups present, any case")
	}
	if s.Names("Back-off restarting failed container web") {
		t.Error("the symptom alone does not name the cause")
	}
	if (Scenario{}).Names("anything") {
		t.Error("the control names nothing")
	}
	// The namespace is named for its fault. Repeating its name is not naming the cause; saying the word is.
	oom := Scenario{Namespace: "kd-oomkilled", Keywords: [][]string{{"oom"}}}
	if oom.Names("ConfigMap kd-oomkilled/kube-root-ca.crt is not used by any pods in the namespace") {
		t.Error("the namespace's own name satisfied the keywords")
	}
	if !oom.Names("Deployment kd-oomkilled/web: the last termination reason is OOMKilled") {
		t.Error("the cause, said next to the namespace's name")
	}
}

const kdJSON = `{"findings":[{"rule":"KD112","title":"Liveness probe kills the container","severity":"critical",
 "object":{"kind":"Deployment","namespace":"kd-x","name":"web"},
 "cause":"container web fails its liveness probe (GET / on port 9090, but the container declares port 8080)",
 "evidence":[{"object":{"kind":"Pod","name":"p"},"what":"event","detail":"9090 liveness","command":"kubectl get pods"}]}]}`

const k8sgptJSON = `{"provider":"","errors":null,"status":"ProblemDetected","problems":1,
 "results":[{"kind":"Pod","name":"kd-x/web-1","error":[{"Text":"the last termination reason is Error container=web pod=web-1","KubernetesDoc":"","Sensitive":[]}],"details":"","parentObject":"Deployment/web"}]}`

func TestScore(t *testing.T) {
	dir := t.TempDir()
	write := func(tool, name, body string) {
		os.MkdirAll(filepath.Join(dir, tool), 0o755)
		os.WriteFile(filepath.Join(dir, tool, name), []byte(body), 0o644)
	}
	write("kube-diagnose", "kd-x.json", kdJSON)
	write("k8sgpt", "kd-x.json", k8sgptJSON)
	write("kube-diagnose", "kd-healthy.json", `{"findings":[]}`)
	write("k8sgpt", "kd-healthy.json", k8sgptJSON)
	write("k8sgpt", "kd-y.err", "k8sgpt exited 1")
	write("kube-diagnose", "kd-healthy-job.json", strings.ReplaceAll(kdJSON, "kd-x", "kd-healthy-job"))
	write("k8sgpt", "kd-healthy-job.json", `{"results":null}`)
	write("kube-diagnose", "kd-healthy-pdb.err", "kubectl: timed out\n")
	write("k8sgpt", "kd-healthy-pdb.json", `{"results":null}`)
	ss := []Scenario{
		{Name: "x", Namespace: "kd-x", Description: "wrong liveness port", Rule: "KD112", Object: "Deployment/web", Keywords: [][]string{{"liveness"}, {"9090"}}},
		{Name: "y", Namespace: "kd-y", Description: "another", Rule: "KD101", Object: "Deployment/web", Keywords: [][]string{{"tag"}}},
		{Name: "healthy", Namespace: "kd-healthy", Description: "control"},
		{Name: "healthy-job", Namespace: "kd-healthy-job", Description: "a finished Job"},
		{Name: "healthy-pdb", Namespace: "kd-healthy-pdb", Description: "a budget"},
	}
	r, err := Score(ss, dir)
	if err != nil {
		t.Fatal(err)
	}
	kd, gpt, holmes := r.Totals["kube-diagnose"], r.Totals["k8sgpt"], r.Totals["holmesgpt"]
	if kd.Named != 1 || kd.First != 1 || kd.Exact != 1 || kd.Faults != 2 || kd.Ran != 1 {
		t.Errorf("kube-diagnose %+v", kd)
	}
	if gpt.Named != 0 || gpt.FalseAlarms != 1 || gpt.Extra != 1 || gpt.Ran != 2 {
		t.Errorf("k8sgpt %+v", gpt)
	}
	// A finding on a healthy namespace and a run that failed on one are both not clean, and only the first is a false alarm.
	if kd.HealthyTotal != 3 || kd.HealthyRan != 3 || kd.HealthyClean != 1 || kd.FalseAlarms != 1 || kd.CleanPercent() != 33 {
		t.Errorf("kube-diagnose on the healthy controls %+v", kd)
	}
	if gpt.HealthyClean != 2 || gpt.CleanPercent() != 66 {
		t.Errorf("k8sgpt on the healthy controls %+v", gpt)
	}
	if holmes.Ran != 0 || holmes.HealthyRan != 0 || holmes.HealthyClean != 0 {
		t.Errorf("holmesgpt did not run: %+v", holmes)
	}
	md := Markdown(r)
	for _, want := range []string{"**kube-diagnose: 1/2 faults diagnosed · 1/3 healthy namespaces clean (1 false alarm)**",
		"| kube-diagnose | 1 of 2 (exact rule and object: 1) | 1 of 3 (33%) | 1 | 1 | 0 |", "| holmesgpt | not run |",
		"| healthy-job | a finished Job | ⚠️ 1 | ✅ quiet | – |", "| healthy-pdb | a budget | error | ✅ quiet | – |",
		"- kube-diagnose on kd-healthy-job: KD112 on Deployment/web\n", "- kube-diagnose on kd-healthy-pdb: the run failed: kubectl: timed out\n",
		"- k8sgpt on kd-healthy: Pod kd-x/web-1: the last termination reason is Error container=web pod=web-1\n",
		"| x | wrong liveness port | ✅ | ❌ | – |", "| y | another | – | error | – |", "| healthy | control | ✅ quiet | ⚠️ 1 | – |"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	if _, err := Score(ss, "/nonexistent"); err != nil {
		t.Errorf("no output at all is not an error: %v", err)
	}
}

func TestEvidenceDoesNotCountForKubeDiagnose(t *testing.T) {
	items, _, err := KubeDiagnoseItems([]byte(strings.Replace(kdJSON, "fails its liveness probe (GET / on port 9090, but the container declares port 8080)", "keeps crashing", 1)))
	if err != nil {
		t.Fatal(err)
	}
	s := Scenario{Keywords: [][]string{{"9090"}}}
	if Judge(s, items).Named {
		t.Error("a cause that does not name the port must not pass because the evidence quotes it")
	}
}

func TestMissedSaysWhatWasReportedInstead(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "kube-diagnose"), 0o755)
	for name, body := range map[string]string{"kd-named.json": kdJSON, "kd-wrong.json": kdJSON, "kd-quiet.json": `{"findings":[]}`,
		"kd-failed.err": "kubectl:\n timed out\n", "kd-healthy.json": kdJSON} {
		os.WriteFile(filepath.Join(dir, "kube-diagnose", name), []byte(body), 0o644)
	}
	fault := func(name, keyword string) Scenario {
		return Scenario{Name: name, Namespace: "kd-" + name, Rule: "KD101", Object: "Deployment/web", Keywords: [][]string{{keyword}}}
	}
	r, err := Score([]Scenario{fault("named", "9090"), fault("wrong", "tag"), fault("quiet", "tag"), fault("failed", "tag"), fault("absent", "tag"),
		{Name: "healthy", Namespace: "kd-healthy"}}, dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"wrong: KD101 on Deployment/web expected, it reported KD112 on Deployment/web", "quiet: KD101 on Deployment/web expected, it reported nothing",
		"failed: KD101 on Deployment/web expected, the run failed: kubectl: timed out", "absent: KD101 on Deployment/web expected, it did not run"}
	if got := Missed(r); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if md := Markdown(r); !strings.Contains(md, "\nFaults kube-diagnose did not name:\n\n- "+want[0]+"\n") {
		t.Errorf("markdown does not list what was missed:\n%s", md)
	}
	if md := Markdown(Result{Totals: map[string]Totals{}}); strings.Contains(md, "did not name:") {
		t.Errorf("nothing was missed:\n%s", md)
	}
}

// TestReadmeDescribesTheSuite holds the README's numbers about the fault suite to the scenarios and the runner.
func TestReadmeDescribesTheSuite(t *testing.T) {
	ss, err := Load("../../faults")
	if err != nil {
		t.Fatal(err)
	}
	broken, healthy := 0, 0
	covered := map[string]bool{}
	for _, s := range ss {
		if s.Healthy() {
			healthy++
		} else {
			broken++
			covered[s.Rule] = true
		}
	}
	readme, _ := os.ReadFile("../../README.md")
	for _, want := range []string{fmt.Sprintf("breaks a kind cluster in %d ways", broken), fmt.Sprintf("holds %d broken namespaces and %d healthy ones", broken, healthy),
		fmt.Sprintf("%d of the %d rules are the answer to at least one of them", len(covered), len(diagnose.Rules)),
		"deals them out over two machines", "happened in any broken one for 90 seconds, and at most 15 minutes", "the Prometheus Operator with one Prometheus\nfor those about scraping and alerts",
		"cert-manager and External Secrets Operator for those whose Secret they write"} {
		if !strings.Contains(string(readme), want) {
			t.Errorf("README lacks %q", want)
		}
	}
	runner, _ := os.ReadFile("../../cmd/faultsuite/main.go")
	if !strings.Contains(string(runner), `fs.Duration("quiet", 90*time.Second`) || !strings.Contains(string(runner), `fs.Duration("max-wait", 15*time.Minute`) {
		t.Error("the README's 90 seconds and 15 minutes are faultsuite's defaults")
	}
	workflow, _ := os.ReadFile("../../.github/workflows/faults.yml")
	for _, want := range []string{"part: [1, 2]", "FAULTS_PART: ${{ matrix.part }}/2", ".faults/parts/faults-part-1 .faults/parts/faults-part-2", "--max-wait 10m"} {
		if !strings.Contains(string(workflow), want) {
			t.Errorf("faults.yml runs the suite in two parts, and joins both: it lacks %q", want)
		}
	}
	// The README's limit on misses, and that nothing but a healthy control's silence is clean, are the scorer's.
	scorer, _ := os.ReadFile("../../hack/score-faults.sh")
	if !strings.Contains(string(readme), "misses more than four\nof the faults") || !strings.Contains(string(scorer), "max_missed=4\n") || !strings.Contains(string(scorer), "--require-clean") {
		t.Error("the README says the suite fails on more than four missed faults and on any false alarm, and score-faults.sh should")
	}
	// The README says kube-diagnose's result is of the recording: the runner records, then diagnoses the snapshot.
	rec, diag := strings.Index(string(runner), `*kd, "record", "-n", ns, "-o", snap)`), strings.Index(string(runner), `*kd, "--snapshot", snap, "-o", "json")`)
	if !strings.Contains(string(readme), "reads each namespace once into a snapshot (`record`) and diagnoses the snapshot") || rec < 0 || diag < rec {
		t.Error("the README says the runner records each namespace and diagnoses the recording, and the runner should")
	}
}

// TestNoScenarioCountsOnANamespaceTheSuiteMakes holds the scenarios whose fault is a namespace that does not exist
// to one that does not: the suite's cluster gains namespaces as it gains operators (monitoring came with the
// Prometheus Operator's Prometheus, and a KEDA scenario had counted on its absence).
// TestAWebhooksServiceIsInItsManifest: a webhook configuration belongs to no namespace, and k8sgpt reports one whose
// Service or pods are missing in every namespace it looks at. One scenario would then count against it hundreds of
// times, and leave it no healthy namespace that is clean.
func TestAWebhooksServiceIsInItsManifest(t *testing.T) {
	paths, _ := filepath.Glob("../../faults/*/manifest.yaml")
	service := regexp.MustCompile(`(?m)^      service:\n        name: (\S+)$`)
	found := 0
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		for _, doc := range strings.Split(string(b), "\n---") {
			if !regexp.MustCompile(`(?m)^kind: (?:Validating|Mutating)WebhookConfiguration$`).MatchString(doc) {
				continue
			}
			m := service.FindStringSubmatch(doc)
			if m == nil {
				t.Errorf("%s: the test finds no Service in its webhook configuration", p)
				continue
			}
			found++
			for _, kind := range []string{"Service", "Deployment"} {
				if !strings.Contains(string(b), "\nkind: "+kind+"\nmetadata:\n  name: "+m[1]+"\n") {
					t.Errorf("%s: its webhook calls Service %s, and the manifest has no %s of that name", p, m[1], kind)
				}
			}
			if !strings.Contains(doc, "namespaceSelector:") {
				t.Errorf("%s: its webhook has no namespaceSelector, so it is asked about every namespace of the suite", p)
			}
		}
	}
	if found == 0 {
		t.Error("no scenario has a webhook: has the manifests' form changed?")
	}
}

func TestNoScenarioCountsOnANamespaceTheSuiteMakes(t *testing.T) {
	// What the cluster has before any scenario: Kubernetes's and kind's own, those of the manifests faults.sh
	// installs (it waits on Kueue in kueue-system, on KEDA in keda and on cert-manager in its own), and those of the suite's own manifests.
	made := map[string]bool{"default": true, "kube-system": true, "kube-public": true, "kube-node-lease": true, "local-path-storage": true, "kueue-system": true, "keda": true, "cert-manager": true}
	script, err := os.ReadFile("../../hack/faults.sh")
	if err != nil {
		t.Fatal(err)
	}
	for ns := range made {
		if ns == "kueue-system" || ns == "keda" || ns == "cert-manager" {
			if !strings.Contains(string(script), "-n "+ns+" ") {
				t.Errorf("faults.sh no longer waits on anything in %s: is it still a namespace of the suite's cluster?", ns)
			}
		}
	}
	own, _ := filepath.Glob("../../hack/*.yaml")
	reNS := regexp.MustCompile(`(?m)^kind: Namespace\nmetadata:\n(?:  .*\n)*?  name: (\S+)`)
	for _, f := range own {
		b, _ := os.ReadFile(f)
		for _, m := range reNS.FindAllStringSubmatch(string(b), -1) {
			made[m[1]] = true
		}
	}
	if !made["monitoring"] {
		t.Fatalf("the suite's Prometheus should be in namespace monitoring: %v", made)
	}
	scenarios, err := Load("../../faults")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range scenarios {
		made[s.Namespace] = true
	}
	reNone := regexp.MustCompile(`(?:has no|is no|no such) namespace ([a-z0-9-]+)`)
	found := 0
	for _, s := range scenarios {
		for _, m := range reNone.FindAllStringSubmatch(s.Description, -1) {
			found++
			if made[m[1]] {
				t.Errorf("%s says the cluster has no namespace %s, and the suite's cluster has one", s.Name, m[1])
			}
		}
	}
	if found == 0 {
		t.Error("no scenario's description says a namespace does not exist: has the wording changed?")
	}
}
