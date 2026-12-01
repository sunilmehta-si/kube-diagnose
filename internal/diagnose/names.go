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

// elsewhere returns the namespaces, other than ns, that hold an object of a kind and name the snapshot knows:
// a ConfigMap, Secret, Service, ServiceAccount or PersistentVolumeClaim. It answers only from what was read, so with
// one namespace collected it finds nothing, and a finding says nothing of other namespaces.
func (ix *index) elsewhere(kind, ns, name string) []string {
	seen := map[string]bool{}
	add := func(objNS, objName string) {
		if objName == name && objNS != ns && objNS != "" {
			seen[objNS] = true
		}
	}
	switch strings.ToLower(kind) {
	case "configmap":
		for _, k := range ix.s.ConfigMaps {
			add(k.Namespace, k.Name)
		}
	case "secret":
		for _, k := range ix.s.Secrets {
			add(k.Namespace, k.Name)
		}
	case "service":
		for _, x := range ix.s.Services {
			add(x.Metadata.Namespace, x.Metadata.Name)
		}
	case "serviceaccount":
		for _, x := range ix.s.ServiceAccounts {
			add(x.Metadata.Namespace, x.Metadata.Name)
		}
	case "persistentvolumeclaim":
		for _, x := range ix.s.PVCs {
			add(x.Metadata.Namespace, x.Metadata.Name)
		}
	}
	return sortedKeys(seen)
}

// inNamespaces writes "namespace a" or "namespaces a, b and c".
func inNamespaces(nss []string) string {
	switch len(nss) {
	case 1:
		return "namespace " + nss[0]
	case 2:
		return "namespaces " + nss[0] + " and " + nss[1]
	}
	return fmt.Sprintf("namespaces %s and %d more", strings.Join(nss[:2], ", "), len(nss)-2)
}

// serviceElsewhere finds, for the first of some missing Service names that another namespace of the snapshot has,
// the name and the namespaces that hold it.
func serviceElsewhere(ix *index, ns string, missing []string) (name string, nss []string) {
	for _, m := range missing {
		if strings.Contains(m, "/") {
			continue // named with its namespace already
		}
		if found := ix.elsewhere("service", ns, m); len(found) > 0 {
			return m, found
		}
	}
	return "", nil
}
