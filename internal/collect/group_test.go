package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// TestGroupsNameEachTypeOnceWithItsKind: a type in two groups would be read twice, one without a kind never found in
// the list, and two of one kind and API group could not be told apart.
func TestGroupsNameEachTypeOnceWithItsKind(t *testing.T) {
	seen := map[string]bool{}
	for _, types := range groups {
		for _, typ := range types {
			if seen[typ] {
				t.Errorf("%s is in two groups", typ)
			}
			seen[typ] = true
			_, group, _ := strings.Cut(typ, ".")
			version := "v1"
			if group != "" {
				version = group + "/v1beta1"
			}
			if got := typeOf(version, kinds[typ], types); got != typ || kinds[typ] == "" {
				t.Errorf("an item of %s %q is taken for %q, not %s", version, kinds[typ], got, typ)
			}
		}
	}
	for typ := range kinds {
		if !seen[typ] {
			t.Errorf("%s has a kind and no group", typ)
		}
	}
}

// TestCollectReadsTheTypesOfAGroupTogether counts the kubectl processes: the types of a group take one.
func TestCollectReadsTheTypesOfAGroupTogether(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get services":         `{"items":[{"metadata":{"name":"web","namespace":"shop"}}]}`,
		"get deployments.apps": `{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"replicas":2}}]}`,
		"get daemonsets.apps":  `{"items":[{"metadata":{"name":"agent","namespace":"shop"}}]}`,
		"get events":           `{"items":[{"metadata":{"name":"e","namespace":"shop"},"message":"first"},{"metadata":{"name":"f","namespace":"shop"},"message":"second"}]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Services) != 1 || len(s.Events) != 2 || s.Events[0].Message != "first" || len(s.Workloads) != 2 ||
		s.Workloads[0].Kind != "Deployment" || *s.Workloads[0].Spec.Replicas != 2 || s.Workloads[1].Kind != "DaemonSet" || len(s.Gaps) != 0 {
		t.Errorf("services %+v events %+v workloads %+v gaps %+v", s.Services, s.Events, s.Workloads, s.Gaps)
	}
	asked := map[string]int{}
	for _, c := range f.calls {
		if c[0] == "get" {
			for _, typ := range strings.Split(c[1], ",") {
				asked[typ+" "+c[len(c)-1]]++
			}
		}
	}
	for typ, n := range asked {
		if n > 1 {
			t.Errorf("%s was read %d times", typ, n)
		}
	}
	if len(f.calls) > 30 {
		t.Errorf("%d kubectl processes for one namespace", len(f.calls))
	}
}

// refusing is a kubectl that fails any read a type of refused is in, with the type's own message.
type refusing struct {
	fake
	refused map[string]string
}

func (r *refusing) Run(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) > 1 {
		for _, typ := range strings.Split(args[1], ",") {
			if msg, ok := r.refused[typ]; ok {
				r.mu.Lock()
				r.calls = append(r.calls, args)
				r.mu.Unlock()
				return nil, &CommandError{Args: args, Message: msg}
			}
		}
	}
	return r.fake.Run(ctx, args...)
}

// TestCollectReadsAGroupTypeByTypeWhenOneIsRefused: what may be read still is, and the gap is about the one type.
func TestCollectReadsAGroupTypeByTypeWhenOneIsRefused(t *testing.T) {
	denied := `Error from server (Forbidden): cronjobs.batch is forbidden: User "dev" cannot list resource "cronjobs"`
	r := &refusing{refused: map[string]string{"cronjobs.batch": denied}, fake: fake{answers: map[string]string{
		"get jobs.batch":     `{"items":[{"metadata":{"name":"import","namespace":"shop"}}]}`,
		"get resourcequotas": `{"items":[{"metadata":{"name":"q","namespace":"shop"}}]}`,
	}}}
	s, err := Collect(context.Background(), r, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Jobs) != 1 || len(s.ResourceQuotas) != 1 {
		t.Errorf("jobs %+v quotas %+v", s.Jobs, s.ResourceQuotas)
	}
	if len(s.Gaps) != 1 || s.Gaps[0].Resource != "cronjobs.batch" || strings.Contains(s.Gaps[0].Error, "jobs.batch,cronjobs.batch") {
		t.Errorf("gaps %+v", s.Gaps)
	}
}

// TestCollectAsksOnceForATypeTheClusterDoesNotServe: kubectl names the first type of the group it does not know, and
// that answer stands for the type. The others are asked for, as an older release of an operator may lack just one.
func TestCollectAsksOnceForATypeTheClusterDoesNotServe(t *testing.T) {
	r := &refusing{refused: map[string]string{"scaledobjects.keda.sh": `error: the server doesn't have a resource type "scaledobjects" in group "keda.sh"`},
		fake: fake{answers: map[string]string{"get scaledjobs.keda.sh": `{"items":[{"metadata":{"name":"j","namespace":"shop"}}]}`}}}
	s, err := Collect(context.Background(), r, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.ScaledJobs) != 1 || len(s.ScaledObjects) != 0 || len(s.Gaps) != 0 {
		t.Errorf("jobs %+v objects %+v gaps %+v", s.ScaledJobs, s.ScaledObjects, s.Gaps)
	}
	if n := len(slices.DeleteFunc(slices.Clone(r.calls), func(c []string) bool {
		return len(c) < 2 || !strings.Contains(c[1], "scaledobjects")
	})); n != 1 {
		t.Errorf("scaledobjects was asked for %d times", n)
	}
}

// TestSplitRefusesAnItemOfAnotherType: a list that is not what was asked for is not half believed.
func TestSplitRefusesAnItemOfAnotherType(t *testing.T) {
	types := []string{"jobs.batch", "services"}
	for _, item := range []string{`{"apiVersion":"v1","kind":"Pod"}`, `{"apiVersion":"example.com/v1","kind":"Job"}`, `{"metadata":{"name":"x"}}`, `7`} {
		if _, err := split([]byte(fmt.Sprintf(`{"items":[%s]}`, item)), types); err == nil {
			t.Errorf("%s was taken", item)
		}
	}
	lists, err := split([]byte(`{"items":[{"apiVersion":"v1","kind":"Service","metadata":{"name":"a"}}]}`), types)
	if err != nil || string(lists["jobs.batch"]) != `{"items":[]}` || !json.Valid(lists["services"]) || !strings.Contains(string(lists["services"]), `"a"`) {
		t.Errorf("%s %v", lists, err)
	}
}

// TestCollectIsTheSameReadInGroupsOrTypeByType compares the two ways on one cluster.
func TestCollectIsTheSameReadInGroupsOrTypeByType(t *testing.T) {
	read := func(single bool) string {
		answers := map[string]string{}
		for typ := range kinds {
			answers["get "+typ] = fmt.Sprintf(`{"items":[{"metadata":{"name":"%s-1","namespace":"shop"}},{"metadata":{"name":"%s-2","namespace":"shop"}}]}`, kinds[typ], kinds[typ])
		}
		var r Runner = &fake{answers: answers}
		if single {
			r = oneAtATime{r}
		}
		s, err := Collect(context.Background(), r, Options{Namespace: "shop"})
		if err != nil {
			t.Fatal(err)
		}
		s.CollectedAt = snapshot.Snapshot{}.CollectedAt
		b, _ := json.Marshal(s)
		return string(b)
	}
	if a, b := read(false), read(true); a != b {
		t.Errorf("in groups:\n%s\ntype by type:\n%s", a, b)
	}
}

type oneAtATime struct{ r Runner }

func (o oneAtATime) Run(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) > 1 && strings.Contains(args[1], ",") {
		return nil, &CommandError{Args: args, Message: "Error from server (Forbidden)"}
	}
	return o.r.Run(ctx, args...)
}
