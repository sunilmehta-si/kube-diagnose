package diagnose

import (
	"fmt"
	"sort"
	"strings"
)

// near reports whether two names differ only in case and separators, by a letter or two in names long enough to
// tell (ssd and sdd, gpu-pool and gpupool), or by two letters swapped (pubilc and public).
func near(a, b string) bool {
	if a == b {
		return false
	}
	if normalKey(a) == normalKey(b) {
		return true
	}
	if len(a) < 3 || len(b) < 3 {
		return false
	}
	la, lb := strings.ToLower(a), strings.ToLower(b)
	return editDistance(la, lb) <= 1+min(len(a), len(b))/8 || swapped(la, lb)
}

// nearestName returns the name, of those that exist, that a name nothing has was most likely meant to be: one that
// differs only in case and separators, or by a letter or two. Ties go to the first in sorted order, so the answer does
// not depend on the order the API listed the objects in.
func nearestName(want string, have []string) string {
	sorted := append([]string(nil), have...)
	sort.Strings(sorted)
	for _, h := range sorted {
		if h != want && normalKey(h) == normalKey(want) {
			return h
		}
	}
	for _, h := range sorted {
		if near(h, want) {
			return h
		}
	}
	return ""
}

// serviceNames lists the Services of a namespace by name.
func (ix *index) serviceNames(ns string) []string {
	var names []string
	for _, s := range ix.s.Services {
		if s.Metadata.Namespace == ns {
			names = append(names, s.Metadata.Name)
		}
	}
	return names
}

// meantServices says which Service of the namespace a missing one was most likely meant to be, for a cause, and the
// corrections for a fix ("payments-svc to payments").
func meantServices(ix *index, ns string, missing []string) (note string, corrections []string) {
	var notes []string
	for _, m := range missing {
		name := m
		if i := strings.LastIndex(m, "/"); i >= 0 {
			name = m[i+1:]
		}
		if meant := nearestName(name, ix.serviceNames(ns)); meant != "" {
			notes = append(notes, fmt.Sprintf("Service %s, which differs from %s by a letter or its spelling", meant, name))
			corrections = append(corrections, name+" to "+meant)
		}
	}
	if len(notes) > 0 {
		note = "; the namespace has " + strings.Join(notes, " and ")
	}
	return note, corrections
}
