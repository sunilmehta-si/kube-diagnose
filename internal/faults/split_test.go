package faults

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// TestSplitDealsOutTheSuite holds the split of the suite itself to what the workflow counts on: between them the
// parts run every scenario once, they are about as large, and scenarios that share an object of the cluster are together.
func TestSplitDealsOutTheSuite(t *testing.T) {
	ss, err := Load("../../faults")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 2, 3} {
		parts, err := Split(ss, "../../faults", n)
		if err != nil || len(parts) != n {
			t.Fatalf("%d parts: %d, %v", n, len(parts), err)
		}
		in := map[string]int{}
		for p, part := range parts {
			for _, s := range part {
				if first, again := in[s.Name]; again {
					t.Errorf("%s is in part %d and in part %d", s.Name, first+1, p+1)
				}
				in[s.Name] = p
			}
			if want := len(ss) / n; len(part) < want || len(part) > want+1 {
				t.Errorf("part %d of %d has %d of the %d scenarios", p+1, n, len(part), len(ss))
			}
		}
		if len(in) != len(ss) {
			t.Errorf("%d parts run %d of the %d scenarios", n, len(in), len(ss))
		}
		owner := map[string]string{}
		shared := 0
		for _, s := range ss {
			b, err := os.ReadFile(filepath.Join("../../faults", s.Name, "manifest.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range clusterObjects(string(b)) {
				if first, ok := owner[o]; !ok {
					owner[o] = s.Name
				} else if shared++; in[first] != in[s.Name] {
					t.Errorf("%s and %s both apply %s, in two parts", first, s.Name, o)
				}
			}
		}
		if shared == 0 || owner["GatewayClass/kd-faults"] == "" || owner["IngressClass/kd-faults"] == "" {
			t.Errorf("the suite's shared classes were not seen: %d shared, %d objects", shared, len(owner))
		}
		again, _ := Split(ss, "../../faults", n)
		if !reflect.DeepEqual(parts, again) {
			t.Error("two machines would split the suite differently")
		}
	}
}

func TestSplitKeepsTogetherWhatSharesTheCluster(t *testing.T) {
	dir := t.TempDir()
	var ss []Scenario
	add := func(name, manifest string) {
		os.MkdirAll(filepath.Join(dir, name), 0o755)
		os.WriteFile(filepath.Join(dir, name, "manifest.yaml"), []byte("kind: Namespace\nmetadata:\n  name: kd-"+name+"\n---\n"+manifest), 0o644)
		ss = append(ss, Scenario{Name: name})
	}
	pod := "kind: Pod\nmetadata:\n  name: app\n  namespace: kd-x\n"
	add("a", "kind: StorageClass\nmetadata:\n  labels:\n    app: fast\n  name: fast\n")
	add("b", pod)
	add("c", "kind: StorageClass\nmetadata: {name: slow}\n")
	add("d", "kind: PersistentVolumeClaim\nmetadata:\n  name: data\n  namespace: kd-d\nspec:\n  storageClassName: fast\n") // only names a's
	add("e", "kind: StorageClass\nmetadata:\n  name: slow\n")
	add("f", "kind: ConfigMap\nmetadata: {name: fast-cache, namespace: kd-f}\n") // another word
	parts, err := Split(ss, dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	var got [][]string
	for _, p := range parts {
		var names []string
		for _, s := range p {
			names = append(names, s.Name)
		}
		got = append(got, names)
	}
	if want := [][]string{{"a", "b", "d"}, {"c", "e", "f"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// A single scenario leaves a part with none.
	parts, err = Split(ss[:1], dir, 2)
	if err != nil || len(parts[0]) != 1 || len(parts[1]) != 0 {
		t.Errorf("one scenario in two parts: %v, %v", parts, err)
	}
	if _, err := Split(ss, dir, 0); err == nil {
		t.Error("no parts is not a split")
	}
	if got := clusterObjects("kind: Foo\nmetadata:\n  labels: {a: b}\n\n  name: x\nspec:\n  namespace: y\n"); !slices.Equal(got, []string{"Foo/x"}) {
		t.Errorf("a namespace in the spec is not the object's: %v", got)
	}
}
