package diagnose

import (
	"sort"
	"strings"
)

// near reports whether two names differ only in case and separators, or by a letter or two in names long enough to
// tell (ssd and sdd, gpu-pool and gpupool).
func near(a, b string) bool {
	if a == b {
		return false
	}
	if normalKey(a) == normalKey(b) {
		return true
	}
	return len(a) >= 3 && len(b) >= 3 && editDistance(strings.ToLower(a), strings.ToLower(b)) <= 1+min(len(a), len(b))/8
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
