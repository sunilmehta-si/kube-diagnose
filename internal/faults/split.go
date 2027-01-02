package faults

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	reDocument  = regexp.MustCompile(`(?m)^---.*$`)
	reKind      = regexp.MustCompile(`(?m)^kind: *(\S+)`)
	reMetadata  = regexp.MustCompile(`(?m)^metadata: *(?:\{.*\}|(?:\n(?: .*|#.*)?)*)`)
	reName      = regexp.MustCompile(`(?:^|[\s{,])name: *["']?([\w.:-]+)`)
	reNamespace = regexp.MustCompile(`(?:^|[\s{,])namespace: *["']?([\w.-]+)`)
	reToken     = regexp.MustCompile(`[A-Za-z0-9][\w.:-]*`)
)

// clusterObjects lists the objects of a manifest that belong to no namespace, as Kind/name: what a scenario shares
// with the rest of its cluster. Its own Namespace is not one.
func clusterObjects(manifest string) []string {
	var out []string
	for _, doc := range reDocument.Split(manifest, -1) {
		kind := reKind.FindStringSubmatch(doc)
		if kind == nil || kind[1] == "Namespace" {
			continue
		}
		meta := reMetadata.FindString(doc)
		if name := reName.FindStringSubmatch(meta); name != nil && !reNamespace.MatchString(meta) {
			out = append(out, kind[1]+"/"+name[1])
		}
	}
	return out
}

// Split deals the scenarios out into n parts of nearly equal size, each for a cluster of its own. Scenarios that share
// a cluster-wide object stay together: those that apply the same one, and one whose manifest only mentions the name of
// another's. It reads nothing but the manifests, so every machine makes the same parts.
func Split(ss []Scenario, dir string, n int) ([][]Scenario, error) {
	if n < 1 {
		return nil, fmt.Errorf("cannot split the suite into %d parts", n)
	}
	group := make([]int, len(ss)) // a union-find forest over the scenarios
	for i := range group {
		group[i] = i
	}
	root := func(i int) int {
		for group[i] != i {
			i = group[i]
		}
		return i
	}
	join := func(a, b int) {
		if a, b = root(a), root(b); a != b {
			group[max(a, b)] = min(a, b)
		}
	}
	manifests := make([]string, len(ss))
	owners := map[string]int{} // the first scenario to apply a cluster-wide object of this name, whatever its kind
	for i, s := range ss {
		b, err := os.ReadFile(filepath.Join(dir, s.Name, "manifest.yaml"))
		if err != nil {
			return nil, err
		}
		manifests[i] = string(b)
		for _, o := range clusterObjects(manifests[i]) {
			_, name, _ := strings.Cut(o, "/")
			if first, ok := owners[name]; ok {
				join(first, i)
			} else {
				owners[name] = i
			}
		}
	}
	for i, m := range manifests {
		for _, word := range reToken.FindAllString(m, -1) {
			if first, ok := owners[word]; ok {
				join(first, i)
			}
		}
	}
	members := map[int][]int{}
	for i := range ss {
		members[root(i)] = append(members[root(i)], i)
	}
	groups := make([][]int, 0, len(members))
	for _, g := range members {
		groups = append(groups, g)
	}
	// The largest first, then by name, each to the part with the fewest: the many that stand alone then alternate, and
	// a family of like scenarios (kafka-*, model-*) is shared out.
	sort.Slice(groups, func(a, b int) bool {
		if len(groups[a]) != len(groups[b]) {
			return len(groups[a]) > len(groups[b])
		}
		return groups[a][0] < groups[b][0]
	})
	parts := make([][]int, n)
	for _, g := range groups {
		least := 0
		for p := range parts {
			if len(parts[p]) < len(parts[least]) {
				least = p
			}
		}
		parts[least] = append(parts[least], g...)
	}
	out := make([][]Scenario, n)
	for p, idx := range parts {
		sort.Ints(idx)
		for _, i := range idx {
			out[p] = append(out[p], ss[i])
		}
	}
	return out, nil
}
