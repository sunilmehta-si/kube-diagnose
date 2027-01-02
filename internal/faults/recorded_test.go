package faults

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/diagnose"
	"github.com/sunilmehta-si/kube-diagnose/internal/report"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// namedSecond are the scenarios whose fault is not in the first finding, each with the reason. The README says so too.
var namedSecond = map[string]string{
	"dra-devices-all-in-use": "the pods that did get a device wait for a driver the suite's cluster does not run, KD326",
	"keda-hpa-added-later":   "the HPA someone added has a trouble of its own, KD176: the suite's cluster has no metrics server",
}

// TestRecordedFaultsAreDiagnosed replays every namespace the fault suite recorded on kind through today's code:
// each fault's first finding must be the expected rule on the expected object and name the cause, and each healthy
// namespace must have no finding, and must have been healthy when it was recorded. It is the fault suite without a cluster.
func TestRecordedFaultsAreDiagnosed(t *testing.T) {
	ss, err := Load("../../faults")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		t.Run(s.Name, func(t *testing.T) {
			path := filepath.Join("../../testdata/faults", s.Namespace+".snapshot.json.gz")
			if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) && !s.Healthy() {
				t.Skip("no recording yet: a scenario is recorded by the fault suite's next run in CI")
			}
			snap, err := snapshot.Read(path)
			if err != nil {
				t.Fatal(err)
			}
			r := diagnose.Diagnose(snap)
			if s.Healthy() {
				for _, f := range r.Findings {
					t.Errorf("false alarm: %s on %s/%s: %s", f.Rule, f.Object.Kind, f.Object.Name, f.Cause)
				}
				for _, u := range Unsettled(snap) {
					t.Errorf("the control was not healthy when it was recorded: %s", u)
				}
				var js, text strings.Builder
				if err := errors.Join(report.JSON(&js, r), report.Text(&text, r, report.Style{})); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(js.String(), `"findings": []`) || !strings.Contains(text.String(), "No problems found in ") {
					t.Errorf("a clean report should say so: %s\n%s", js.String(), text.String())
				}
				return
			}
			b, _ := json.Marshal(r)
			items, back, err := KubeDiagnoseItems(b)
			if err != nil {
				t.Fatal(err)
			}
			o := Judge(s, items)
			why, second := namedSecond[s.Name]
			if second && o.First {
				t.Errorf("it is named first now: take it out of namedSecond (%s) and correct the README", why)
			}
			if second && len(back.Findings) > 1 {
				back.Findings = back.Findings[1:] // the first is why's
			}
			if !o.Named || !o.First && !second || !Exact(s, back) {
				var got []string
				for _, it := range items {
					got = append(got, it.Text)
				}
				t.Errorf("want %s on %s naming %v; got:\n%s", s.Rule, s.Object, s.Keywords, strings.Join(got, "\n"))
			}
		})
	}
}

// TestReadmeShowsTheCommittedRun holds the README's results table to the tool outputs committed from that run.
func TestReadmeShowsTheCommittedRun(t *testing.T) {
	ss, err := Load("../../faults")
	if err != nil {
		t.Fatal(err)
	}
	// The committed run covers the scenarios that existed when it ran; newer ones join at the next committed run.
	var inRun []Scenario
	for _, s := range ss {
		if _, err := os.Stat(filepath.Join("../../results/faults/kube-diagnose", s.Namespace+".json")); err == nil {
			inRun = append(inRun, s)
		}
	}
	r, err := Score(inRun, "../../results/faults")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		if _, err := os.Stat(filepath.Join("../../results/faults/kube-diagnose", s.Namespace+".json")); s.Healthy() && err != nil {
			t.Errorf("the committed run lacks the healthy control %s: %v", s.Name, err)
		}
	}
	if r.Totals["kube-diagnose"].Ran != r.Totals["kube-diagnose"].Faults || r.Totals["k8sgpt"].Ran != r.Totals["k8sgpt"].Faults {
		t.Fatalf("the committed run is incomplete: %+v", r.Totals)
	}
	readme, _ := os.ReadFile("../../README.md")
	if !strings.Contains(string(readme[:min(len(readme), 1500)]), "**"+Headline(r)+"**") {
		t.Errorf("README should open with the committed run's score, faults and healthy namespaces side by side: %s", Headline(r))
	}
	if !strings.Contains(string(readme), Markdown(r)) {
		t.Errorf("README's fault-suite table is stale; it should read:\n%s", Markdown(r))
	}
}

// TestReadmeDescribesK8sGPTsOutput checks what the README says k8sgpt reported, against its committed output.
func TestReadmeDescribesK8sGPTsOutput(t *testing.T) {
	text := func(ns string) (string, int) {
		b, err := os.ReadFile(filepath.Join("../../results/faults/k8sgpt", ns+".json"))
		if err != nil {
			t.Fatal(err)
		}
		items, err := K8sGPTItems(b)
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, it := range items {
			all = append(all, it.Text)
		}
		return strings.Join(all, "\n"), len(items)
	}
	if got, _ := text("kd-crashloop-missing-env"); !strings.Contains(got, "termination reason is Error") || strings.Contains(got, "DATABASE_URL") {
		t.Errorf("crash: %s", got)
	}
	// k8sgpt's answer for the liveness probe flips run to run: nothing, or the termination reason. The README says
	// which the committed run gave; it never names the probe.
	readme, _ := os.ReadFile("../../README.md")
	flat := strings.Join(strings.Fields(string(readme)), " ")
	switch got, n := text("kd-liveness-wrong-port"); {
	case strings.Contains(strings.ToLower(got), "probe"):
		t.Errorf("liveness: k8sgpt named the probe, and the README says it never does: %s", got)
	case n == 0 && !strings.Contains(flat, "for the liveness probe on the wrong port it reported nothing this time"):
		t.Error("liveness: k8sgpt reported nothing; the README should say so")
	case n > 0 && (!strings.Contains(got, "the last termination reason is Error") || !strings.Contains(flat, "for the liveness probe on the wrong port it said only that the last termination reason")):
		t.Errorf("liveness: the README should say k8sgpt gave only the termination reason: %s", got)
	}
	sel, _ := text("kd-node-selector")
	if !strings.Contains(sel, "didn't match Pod's node affinity/selector") || strings.Contains(sel, "disktype") {
		t.Errorf("node selector: %s", sel)
	}
	gateway, _ := filepath.Glob("../../results/faults/k8sgpt/kd-gateway-*.json")
	if len(gateway) != 19 {
		t.Errorf("the README says nineteen Gateway API scenarios; results hold %d", len(gateway))
	}
	// The device-claim scenarios: k8sgpt names the Deployment short of replicas, and nothing of the claim.
	dra, _ := filepath.Glob("../../results/faults/k8sgpt/kd-dra-*.json")
	if len(dra) != 10 {
		t.Errorf("the README says ten device-claim scenarios; results hold %d", len(dra))
	}
	scheduler := map[string]string{"kd-dra-no-driver": "cannot allocate all claims", "kd-dra-selector-no-match": "cannot allocate all claims",
		"kd-dra-too-many-devices": "cannot allocate all claims", "kd-dra-claim-being-deleted": "cannot allocate all claims", "kd-dra-devices-all-in-use": "cannot allocate all claims", "kd-dra-device-class-missing": "device class gpu.nvidia.com does not exist"}
	for _, f := range dra {
		ns := strings.TrimSuffix(filepath.Base(f), ".json")
		got, n := text(ns)
		if !strings.Contains(got, " replicas but 0 are available") {
			t.Errorf("%s: the README says k8sgpt gave no replica available: %s", ns, got)
		}
		if want, ok := scheduler[ns]; ok && (n != 2 || !strings.Contains(got, want)) {
			t.Errorf("%s: the README says k8sgpt quoted the scheduler's %q: %s", ns, want, got)
		} else if !ok && n != 1 {
			t.Errorf("%s: the README says k8sgpt said nothing more: %s", ns, got)
		}
	}
	// For the backend TLS policies k8sgpt names only the CA ConfigMap, as one no pod uses.
	nss := []string{"kd-networkpolicy-deny-all"}
	for _, f := range gateway {
		ns := strings.TrimSuffix(filepath.Base(f), ".json")
		if ns == "kd-gateway-class-name-near" {
			if got, n := text(ns); n != 1 || !strings.Contains(got, "kube-root-ca.crt is not used by any pods") {
				t.Errorf("%s: the README says k8sgpt named only the namespace's kube-root-ca.crt: %s", ns, got)
			}
			continue
		}
		if strings.HasPrefix(ns, "kd-gateway-backend-tls-") {
			if got, n := text(ns); n != 1 || !strings.Contains(got, "is not used by any pods") {
				t.Errorf("%s: the README says k8sgpt said only that the CA ConfigMap is not used by any pods: %s", ns, got)
			}
			continue
		}
		nss = append(nss, ns)
	}
	for _, ns := range nss {
		if _, n := text(ns); n != 0 {
			t.Errorf("%s: k8sgpt reported %d results; the README says none", ns, n)
		}
	}
}
