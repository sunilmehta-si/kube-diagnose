package diagnose

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var updateDocs = flag.Bool("update-docs", false, "rewrite docs/rules.md from the rule catalogue")

// TestCatalogMatchesTheCode holds the catalogue to the rule IDs the code can emit, both ways.
func TestCatalogMatchesTheCode(t *testing.T) {
	used := map[string]bool{}
	files, _ := os.ReadDir(".")
	re := regexp.MustCompile(`"(KD\d{3})"`)
	for _, f := range files {
		if strings.HasSuffix(f.Name(), "_test.go") || f.Name() == "catalog.go" || !strings.HasSuffix(f.Name(), ".go") {
			continue
		}
		b, _ := os.ReadFile(f.Name())
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			used[m[1]] = true
		}
	}
	listed := map[string]bool{}
	var prev string
	for _, r := range Rules {
		if r.ID <= prev {
			t.Errorf("catalogue out of order or duplicated at %s", r.ID)
		}
		prev = r.ID
		listed[r.ID] = true
		if !used[r.ID] {
			t.Errorf("%s is in the catalogue but no code emits it", r.ID)
		}
		if r.Title == "" || r.Detects == "" || r.Evidence == "" {
			t.Errorf("%s is not fully documented", r.ID)
		}
	}
	for id := range used {
		if !listed[id] {
			t.Errorf("%s is emitted but missing from the catalogue", id)
		}
	}
}

func rulesDoc() string {
	b := &strings.Builder{}
	b.WriteString("# Rules\n\nEvery finding names one of these rules. IDs are stable: a rule is retired, never renumbered. ")
	b.WriteString("`kube-diagnose rules KD101` prints one. This file is generated from `internal/diagnose/catalog.go` ")
	b.WriteString("(`make docs`).\n\nThe tens digit says where the problem is: x00-x29 pulling the image and running the container, ")
	b.WriteString("x30-x39 its configuration and volumes, x40-x49 scheduling, x50-x59 storage, x60-x69 Services and ")
	b.WriteString("networking, x70-x79 creating pods, x80-x89 workloads and x90-x99 nodes, and pods, namespaces and objects that are being removed. KD2xx continues an area once its KD1xx ")
	b.WriteString("numbers are used up, and two areas ran past their ten there: KD270-KD274 and KD278 are Services and ")
	b.WriteString("networking, and KD290-KD298 are workloads. KD3xx continues an area whose KD2xx numbers are used up: KD300 ")
	b.WriteString("and on are running the container, KD360 and on Services and networking (KD380 is creating pods). KD320-KD330 are an area of ")
	b.WriteString("their own: a pod's device claims (dynamic resource allocation), from the claim to the node's driver. KD331 and on are a container's calls to a server: the TLS handshake, and a proxy in between. KD340 and on are model servers and their GPUs. KD347 to KD349 are a pod's identity in the cloud it runs in, and KD350 and on what a container meets on its node: its limits, its disk, its runtime's settings. KD390 and on continue scheduling: what decides whether a pod gets a node at all, the cluster autoscaler and preemption. KD400 and on are the app itself: what it finds missing or wrong in its own image and files as it starts, and from KD410 the databases it calls. KD420 and on are Secrets an operator writes: cert-manager's certificates and External Secrets Operator's copies. KD470 and on are Kueue: why it has not admitted a Job, from the Job's Workload, its LocalQueue and ClusterQueue, the queue's flavors and admission checks.\n\n| Rule | Title | Severity | Detects | Evidence |\n|---|---|---|---|---|\n")
	ids := make([]string, 0, len(Rules))
	for _, r := range Rules {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r, _ := RuleByID(id)
		esc := strings.NewReplacer("|", `\|`).Replace
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n", r.ID, esc(r.Title), r.Severity, esc(r.Detects), esc(r.Evidence))
	}
	return b.String()
}

func TestRulesDocIsCurrent(t *testing.T) {
	path := "../../docs/rules.md"
	want := rulesDoc()
	if *updateDocs {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Fatalf("docs/rules.md is stale: run make docs")
	}
}

func TestReadmeCountsTheRules(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), fmt.Sprintf("It knows %d rules", len(Rules))) {
		t.Errorf("README should say it knows %d rules", len(Rules))
	}
}
