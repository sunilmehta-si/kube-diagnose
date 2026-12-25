package diagnose

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// storageFindings checks claims that are not bound: a StorageClass that does not exist, no default class, or a
// provisioner that fails or never answers.
func storageFindings(ix *index) []Finding {
	var out []Finding
	for _, pvc := range ix.s.PVCs {
		if f := resizeFailed(ix, pvc); f != nil {
			out = append(out, *f)
		}
		if f := dataSourceIgnored(ix, pvc); f != nil {
			out = append(out, *f)
			continue
		}
		if pvc.Status.Phase == "Lost" {
			out = append(out, lostClaim(ix, pvc))
		}
		if pvc.Status.Phase != "Pending" {
			continue
		}
		if f := dataSourceMissing(ix, pvc); f != nil {
			out = append(out, *f)
			continue
		}
		if f := pendingClaim(ix, pvc); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

func pendingClaim(ix *index, pvc kube.PersistentVolumeClaim) *Finding {
	for _, p := range ix.s.Pods {
		if bypassesScheduler(ix, p, pvc) {
			return nil // the pod's finding (KD159) is the cause
		}
	}
	ns, name := pvc.Metadata.Namespace, pvc.Metadata.Name
	ref := pvc.Ref()
	state := Evidence{Object: ref, What: "PersistentVolumeClaim is Pending", Command: cmdGet("pvc", ns, name, "{.status.phase}")}
	classesKnown := ix.read("storageclasses.storage.k8s.io")
	if pvc.Spec.VolumeName != "" {
		if f := namedVolume(ix, pvc, state); f != nil {
			return f
		}
	}
	if f, static := noVolumeFits(ix, pvc, state); static {
		return f
	}
	switch {
	case pvc.Spec.StorageClassName != nil && *pvc.Spec.StorageClassName != "":
		class := *pvc.Spec.StorageClassName
		sc, ok := ix.classes[class]
		if !ok && classesKnown && !pvOfClass(ix, class) {
			names := classNames(ix)
			have := "there are no StorageClasses"
			if len(names) > 0 {
				have = "the cluster has " + strings.Join(names, ", ")
			}
			cause := fmt.Sprintf("PersistentVolumeClaim %s asks for StorageClass %s, which does not exist (%s)", name, class, have)
			fix := "Set storageClassName to a class that exists, or create StorageClass " + class + ". A claim's class cannot be changed: recreate the claim."
			var bare []string
			for _, c := range ix.s.StorageClasses {
				bare = append(bare, c.Metadata.Name)
			}
			if meant := nearestName(class, bare); meant != "" {
				cause += fmt.Sprintf("; %s, which differs by a letter or its spelling, was most likely meant", meant)
				fix = fmt.Sprintf("Recreate the claim with storageClassName: %s (a claim's class cannot be changed), or create StorageClass %s if it is another.", meant, class)
			}
			return &Finding{Rule: "KD150", Title: "StorageClass does not exist", Severity: Critical, Object: ref,
				Cause: cause,
				Evidence: []Evidence{state,
					{Object: ref, What: "claim asks for storageClassName " + class, Command: cmdGet("pvc", ns, name, "{.spec.storageClassName}")},
					{Object: kube.Ref{Kind: "StorageClass", Name: class}, What: "no StorageClass is named " + class + "; " + have,
						Command: "kubectl get storageclasses"}},
				Fix: fix}
		}
		if ok && sc.VolumeBindingMode == "WaitForFirstConsumer" && !claimUsed(ix, pvc) {
			return nil // binds when a pod uses it; nothing is wrong yet
		}
	case pvc.Spec.StorageClassName == nil && classesKnown && defaultClass(ix) == "":
		names := classNames(ix)
		have := "there are no StorageClasses"
		if len(names) > 0 {
			have = "the cluster has " + strings.Join(names, ", ") + ", none marked default"
		}
		if staticMatch(ix, pvc) {
			return nil
		}
		return &Finding{Rule: "KD151", Title: "No default StorageClass", Severity: Critical, Object: ref,
			Cause:    fmt.Sprintf("PersistentVolumeClaim %s names no StorageClass and the cluster has no default one, so nothing provisions a volume (%s)", name, have),
			Evidence: []Evidence{state, {Object: kube.Ref{Kind: "StorageClass", Name: "*"}, What: have, Command: "kubectl get storageclasses"}},
			Fix:      "Set storageClassName on the claim, or mark a StorageClass as default (annotation storageclass.kubernetes.io/is-default-class=true)."}
	}
	evs := ix.eventsFor(ref, "ProvisioningFailed", "ExternalProvisioning", "FailedBinding")
	if len(evs) == 0 {
		return nil
	}
	for _, e := range evs {
		if e.Reason != "ProvisioningFailed" || pvc.Spec.Selector == nil || !reSelectorUnsupported.MatchString(e.Message) {
			continue
		}
		class := "its StorageClass"
		if pvc.Spec.StorageClassName != nil && *pvc.Spec.StorageClassName != "" {
			class = "StorageClass " + *pvc.Spec.StorageClassName
		} else if d := defaultClass(ix); d != "" {
			class = "the default StorageClass " + d
		}
		sel := formatSelector(*pvc.Spec.Selector)
		return &Finding{Rule: "KD253", Title: "Claim's selector stops its StorageClass provisioning a volume", Severity: Critical, Object: ref,
			Cause: fmt.Sprintf("PersistentVolumeClaim %s has a selector, %s, and the provisioner of %s does not provision a volume for a claim with one: a selector picks among PersistentVolumes that already exist, and no volume with those labels does; the provisioner says: %s",
				name, sel, class, clip(e.Message, 200)),
			Evidence: []Evidence{state, {Object: ref, What: "claim selects volumes labelled " + sel, Command: cmdGet("pvc", ns, name, "{.spec.selector}")}, eventEvidence(ref, e)},
			Fix:      "Remove the selector to have the class provision a volume (a claim's selector cannot be changed: recreate the claim), or create a PersistentVolume with those labels and the claim's storageClassName for it to bind to."}
	}
	for _, e := range evs {
		if e.Reason != "ProvisioningFailed" || !reAccessMode.MatchString(e.Message) {
			continue
		}
		class := "its StorageClass"
		if pvc.Spec.StorageClassName != nil && *pvc.Spec.StorageClassName != "" {
			class = "StorageClass " + *pvc.Spec.StorageClassName
		} else if d := defaultClass(ix); d != "" {
			class = "the default StorageClass " + d
		}
		modes := strings.Join(pvc.Spec.AccessModes, ", ")
		return &Finding{Rule: "KD156", Title: "StorageClass cannot provide the access mode", Severity: Critical, Object: ref,
			Cause:    fmt.Sprintf("PersistentVolumeClaim %s asks for access mode %s, which the provisioner of %s cannot provide: %s", name, modes, class, clip(e.Message, 200)),
			Evidence: []Evidence{state, {Object: ref, What: "claim asks for access modes " + modes, Command: cmdGet("pvc", ns, name, "{.spec.accessModes}")}, eventEvidence(ref, e)},
			Fix:      "Ask for an access mode the class supports (usually ReadWriteOnce), or use a StorageClass whose storage can be shared (NFS, CephFS, a cloud file store) for ReadWriteMany. A claim's access modes cannot be changed: recreate it."}
	}
	// The provisioner's own error says why. The controller's ExternalProvisioning says only that it waits, and is
	// written again every few seconds, so it is often the newer one.
	e := evs[0]
	if failed := ix.eventsFor(ref, "ProvisioningFailed"); len(failed) > 0 {
		e = failed[0]
	}
	cause := fmt.Sprintf("PersistentVolumeClaim %s is not bound: %s", name, e.Message)
	fix := "Check that the StorageClass's provisioner runs in the cluster and read its logs; for static volumes, create a PersistentVolume that matches the claim."
	sc := classOf(ix, pvc)
	switch {
	case e.Reason == "ExternalProvisioning" && sc != nil && sc.Provisioner != "":
		cause = fmt.Sprintf("PersistentVolumeClaim %s waits for provisioner %s, StorageClass %s's, to create a volume, and none has been created", name, sc.Provisioner, sc.Metadata.Name)
		fix = fmt.Sprintf("Check that %s runs in the cluster (a CSI driver is listed by kubectl get csidrivers) and read its logs; if this cluster has another storage driver, recreate the claim with a StorageClass of that one.", sc.Provisioner)
	case e.Reason == "ExternalProvisioning":
		cause = fmt.Sprintf("PersistentVolumeClaim %s waits for its provisioner to create a volume, and none has been created", name)
	case strings.Contains(e.Message, "no node was specified") && sc != nil && sc.VolumeBindingMode != "WaitForFirstConsumer":
		cause += fmt.Sprintf(". StorageClass %s binds at once (volumeBindingMode Immediate), before a pod says which node the volume is for, and provisioner %s makes volumes on a node's own disk", sc.Metadata.Name, sc.Provisioner)
		fix = fmt.Sprintf("Recreate StorageClass %s with volumeBindingMode: WaitForFirstConsumer (a class's binding mode cannot be changed), then recreate the claim.", sc.Metadata.Name)
	}
	return &Finding{Rule: "KD152", Title: "Volume is not provisioned", Severity: Critical, Object: ref, Cause: cause,
		Evidence: []Evidence{state, eventEvidence(ref, e)},
		Fix:      fix}
}

// reSelectorUnsupported is a provisioner refusing a claim with a selector: external-provisioner's and
// local-path-provisioner's words.
var reSelectorUnsupported = regexp.MustCompile(`(?i)selector is not supported|selector not supported`)

var reAccessMode = regexp.MustCompile(`(?i)access ?modes?\b|ReadWriteMany|ReadOnlyMany|ReadWriteOncePod`)

func classNames(ix *index) []string {
	var out []string
	for _, c := range ix.s.StorageClasses {
		n := c.Metadata.Name
		if c.IsDefault() {
			n += " (default)"
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func defaultClass(ix *index) string {
	for _, c := range ix.s.StorageClasses {
		if c.IsDefault() {
			return c.Metadata.Name
		}
	}
	return ""
}

func claimUsed(ix *index, pvc kube.PersistentVolumeClaim) bool {
	for _, p := range ix.s.Pods {
		if p.Metadata.Namespace != pvc.Metadata.Namespace {
			continue
		}
		for _, v := range p.Spec.Volumes {
			if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == pvc.Metadata.Name {
				return true
			}
		}
	}
	return false
}

// staticMatch reports whether an Available PersistentVolume without a class could bind the claim.
func staticMatch(ix *index, pvc kube.PersistentVolumeClaim) bool {
	for _, pv := range ix.s.PVs {
		if pv.Status.Phase == "Available" && pv.Spec.StorageClassName == "" {
			return true
		}
	}
	return false
}

// pvOfClass reports whether a PersistentVolume carries the class name: static volumes may use a class name that no
// StorageClass object has, as a label that pairs them with their claims.
func pvOfClass(ix *index, class string) bool {
	for _, pv := range ix.s.PVs {
		if pv.Spec.StorageClassName == class {
			return true
		}
	}
	return false
}

// namedVolume explains a pending claim that names its PersistentVolume (spec.volumeName) and cannot bind to it. The
// PersistentVolume controller writes no event for most of these: the claim just stays Pending.
func namedVolume(ix *index, pvc kube.PersistentVolumeClaim, state Evidence) *Finding {
	if !ix.read("persistentvolumes") {
		return nil
	}
	ns, name, vol := pvc.Metadata.Namespace, pvc.Metadata.Name, pvc.Spec.VolumeName
	var pv *kube.PersistentVolume
	for i := range ix.s.PVs {
		if ix.s.PVs[i].Metadata.Name == vol {
			pv = &ix.s.PVs[i]
		}
	}
	f := &Finding{Rule: "KD157", Title: "Claim names a volume it cannot bind to", Severity: Critical, Object: pvc.Ref(),
		Evidence: []Evidence{state, {Object: pvc.Ref(), What: "claim names PersistentVolume " + vol, Command: cmdGet("pvc", ns, name, "{.spec.volumeName}")}}}
	pvEv := func(what, path string) Evidence {
		return Evidence{Object: kube.Ref{Kind: "PersistentVolume", Name: vol}, What: what, Command: cmdGet("pv", "", vol, path)}
	}
	if pv == nil {
		f.Cause = fmt.Sprintf("PersistentVolumeClaim %s names PersistentVolume %s, which does not exist, so it waits for it", name, vol)
		f.Evidence = append(f.Evidence, Evidence{Object: kube.Ref{Kind: "PersistentVolume", Name: vol}, What: "there is no PersistentVolume " + vol, Command: "kubectl get pv"})
		f.Fix = fmt.Sprintf("Create PersistentVolume %s, or recreate the claim without volumeName so its StorageClass provisions one.", vol)
		return f
	}
	cr := pv.Spec.ClaimRef
	switch {
	case cr != nil && (cr.Namespace != ns || cr.Name != name):
		f.Cause = fmt.Sprintf("PersistentVolumeClaim %s names PersistentVolume %s, which is reserved for claim %s/%s (%s), so it cannot bind", name, vol, cr.Namespace, cr.Name, pv.Status.Phase)
		f.Evidence = append(f.Evidence, pvEv(fmt.Sprintf("PersistentVolume %s is %s with claimRef %s/%s", vol, pv.Status.Phase, cr.Namespace, cr.Name), "{.status.phase} {.spec.claimRef}"))
		f.Fix = fmt.Sprintf("If %s/%s is gone and its data is meant for this claim, clear the volume's claimRef (kubectl patch pv %s --type=json -p '[{\"op\":\"remove\",\"path\":\"/spec/claimRef\"}]'); otherwise point the claim at a free volume.", cr.Namespace, cr.Name, word(vol))
	case cr != nil && pv.Status.Phase == "Released" && cr.UID != "" && cr.UID != pvc.Metadata.UID:
		f.Cause = fmt.Sprintf("PersistentVolumeClaim %s names PersistentVolume %s, which is Released: it still holds the UID of the deleted claim of the same name, so the new claim cannot bind", name, vol)
		f.Evidence = append(f.Evidence, pvEv(fmt.Sprintf("PersistentVolume %s is Released, its claimRef UID %s is not the claim's", vol, cr.UID), "{.status.phase} {.spec.claimRef.uid}"))
		f.Fix = fmt.Sprintf("Remove the old UID so the volume binds to the new claim, keeping its data: kubectl patch pv %s --type=json -p '[{\"op\":\"remove\",\"path\":\"/spec/claimRef/uid\"}]'.", word(vol))
	case pvc.Spec.StorageClassName != nil && *pvc.Spec.StorageClassName != pv.Spec.StorageClassName:
		f.Cause = fmt.Sprintf("PersistentVolumeClaim %s names PersistentVolume %s, but asks for StorageClass %q and the volume has %q, so it cannot bind", name, vol, *pvc.Spec.StorageClassName, pv.Spec.StorageClassName)
		f.Evidence = append(f.Evidence, pvEv("PersistentVolume's storageClassName is "+fmt.Sprintf("%q", pv.Spec.StorageClassName), "{.spec.storageClassName}"))
		f.Fix = "Give the claim the volume's storageClassName (an empty string for none). A claim's class cannot be changed: recreate it."
	default:
		if want, have := pvc.Spec.Resources.Requests["storage"], pv.Spec.Capacity["storage"]; want != "" && have != "" {
			w, errw := kube.ParseQuantity(want)
			h, errh := kube.ParseQuantity(have)
			if errw == nil && errh == nil && h < w {
				f.Cause = fmt.Sprintf("PersistentVolumeClaim %s names PersistentVolume %s, which holds %s, less than the %s the claim asks for, so it cannot bind", name, vol, have, want)
				f.Evidence = append(f.Evidence, pvEv("PersistentVolume's capacity is "+have, "{.spec.capacity.storage}"))
				f.Fix = fmt.Sprintf("Ask for at most %s in the claim, or point it at a larger volume.", have)
				return f
			}
		}
		return nil
	}
	return f
}

// resizeFailed finds a bound claim that was grown and whose volume was not: the claim asks for more than it has and
// the resizer reports a failure. The claim stays Bound, so nothing else looks wrong until the disk fills.
func resizeFailed(ix *index, pvc kube.PersistentVolumeClaim) *Finding {
	want, have := pvc.Spec.Resources.Requests["storage"], pvc.Status.Capacity["storage"]
	if pvc.Status.Phase != "Bound" || want == "" || have == "" {
		return nil
	}
	w, errw := kube.ParseQuantity(want)
	h, errh := kube.ParseQuantity(have)
	if errw != nil || errh != nil || w <= h {
		return nil
	}
	evs := ix.eventsFor(pvc.Ref(), "VolumeResizeFailed", "FileSystemResizeFailed")
	if len(evs) == 0 {
		return nil
	}
	ns, name := pvc.Metadata.Namespace, pvc.Metadata.Name
	return &Finding{Rule: "KD158", Title: "Volume resize failed", Severity: Warning, Object: pvc.Ref(),
		Cause: fmt.Sprintf("PersistentVolumeClaim %s asks for %s but its volume still has %s: resizing it failed (%s)", name, want, have, clip(evs[0].Message, 200)),
		Evidence: []Evidence{{Object: pvc.Ref(), What: fmt.Sprintf("claim requests %s, capacity is %s", want, have), Command: cmdGet("pvc", ns, name, "{.spec.resources.requests.storage} {.status.capacity.storage} {.status.conditions}")},
			eventEvidence(pvc.Ref(), evs[0])},
		Fix: "Read the resize error in the evidence: the StorageClass must allow volume expansion and its CSI driver must support it; some volumes can only grow while detached or only once in a few hours. A claim cannot be shrunk back."}
}

// claimClass is the StorageClass a claim gets: its storageClassName, or the default class when it names none.
func claimClass(ix *index, pvc kube.PersistentVolumeClaim) (*kube.StorageClass, bool) {
	name := defaultClass(ix)
	if pvc.Spec.StorageClassName != nil {
		name = *pvc.Spec.StorageClassName
	}
	sc, ok := ix.classes[name]
	return sc, ok
}

const selectedNodeAnnotation = "volume.kubernetes.io/selected-node"

// bypassesScheduler reports whether pod p waits for claim pvc that will never bind because of p: the claim's class
// binds when the scheduler places its first consumer (WaitForFirstConsumer), the scheduler records that node on
// the claim, and p sets nodeName, so the scheduler never places it.
func bypassesScheduler(ix *index, p kube.Pod, pvc kube.PersistentVolumeClaim) bool {
	if p.Status.Phase != "Pending" || p.Spec.NodeName == "" || pvc.Status.Phase != "Pending" ||
		pvc.Metadata.Annotations[selectedNodeAnnotation] != "" || p.Metadata.Namespace != pvc.Metadata.Namespace {
		return false
	}
	sc, ok := claimClass(ix, pvc)
	if !ok || sc.VolumeBindingMode != "WaitForFirstConsumer" {
		return false
	}
	for _, v := range p.Spec.Volumes {
		if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == pvc.Metadata.Name {
			return true
		}
	}
	return false
}

// claimWaitsForBypass finds the pods for which bypassesScheduler holds, for a pod's claims.
func claimWaitsForBypass(ix *index, p kube.Pod) *problem {
	for _, v := range p.Spec.Volumes {
		if v.PersistentVolumeClaim == nil {
			continue
		}
		pvc, ok := ix.pvcs[nsName{p.Metadata.Namespace, v.PersistentVolumeClaim.ClaimName}]
		if !ok || !bypassesScheduler(ix, p, *pvc) {
			continue
		}
		sc, _ := claimClass(ix, *pvc)
		ns, claim := pvc.Metadata.Namespace, pvc.Metadata.Name
		ev := []Evidence{
			{Object: p.Ref(), What: fmt.Sprintf("pod sets spec.nodeName %s", p.Spec.NodeName), Command: cmdGet("pod", ns, p.Metadata.Name, "{.spec.nodeName}")},
			{Object: pvc.Ref(), What: fmt.Sprintf("claim %s is Pending, with no %s annotation", claim, selectedNodeAnnotation),
				Command: cmdGet("pvc", ns, claim, "{.status.phase}{\" \"}{.metadata.annotations}")},
			{Object: kube.Ref{Kind: "StorageClass", Name: sc.Metadata.Name}, What: fmt.Sprintf("StorageClass %s has volumeBindingMode WaitForFirstConsumer", sc.Metadata.Name),
				Command: kubectl("get", "storageclass", sc.Metadata.Name, "-o", "jsonpath={.volumeBindingMode}")},
		}
		return newProblem(p, "", "KD159", "Claim waits for a pod that bypasses the scheduler", Critical,
			fmt.Sprintf("claim %s's StorageClass %s provisions a volume only once the scheduler places the pod that uses it, and the pod sets nodeName %s, which bypasses the scheduler, so the claim never binds and the pod never starts", claim, sc.Metadata.Name, p.Spec.NodeName),
			"bypass|"+claim, "Remove nodeName from the pod template and use a nodeSelector on kubernetes.io/hostname instead, so the scheduler places the pod and the claim binds on that node.", ev...)
	}
	return nil
}

// claimBeingDeleted finds a pod the scheduler will not place because a PersistentVolumeClaim it mounts is being
// deleted. A claim deleted while pods still use it stays, Terminating, until the last of them stops (the
// kubernetes.io/pvc-protection finalizer); a new pod cannot use it in the meantime: a rollout restart, a rescheduled
// replica. When the last old pod goes, the claim goes, and its volume with it if the reclaim policy is Delete.
func claimBeingDeleted(ix *index, p kube.Pod) *problem {
	if p.Spec.NodeName != "" || p.Status.Phase != "Pending" {
		return nil
	}
	ns := p.Metadata.Namespace
	for _, v := range p.Spec.Volumes {
		if v.PersistentVolumeClaim == nil {
			continue
		}
		pvc := ix.pvcs[nsName{ns, v.PersistentVolumeClaim.ClaimName}]
		if pvc == nil || pvc.Metadata.DeletionTimestamp == nil {
			continue
		}
		name := pvc.Metadata.Name
		var users []string
		for _, q := range ix.s.Pods {
			if q.Metadata.Namespace != ns || q.Spec.NodeName == "" || q.Status.Phase == "Succeeded" || q.Status.Phase == "Failed" {
				continue
			}
			for _, qv := range q.Spec.Volumes {
				if qv.PersistentVolumeClaim != nil && qv.PersistentVolumeClaim.ClaimName == name {
					users = append(users, q.Metadata.Name)
				}
			}
		}
		ago := ix.s.CollectedAt.Sub(*pvc.Metadata.DeletionTimestamp).Round(time.Minute)
		cause := fmt.Sprintf("the pod mounts PersistentVolumeClaim %s, which was deleted %s ago and is kept only until the pods using it stop, so the scheduler will not place a new pod that needs it", name, ago)
		if len(users) > 0 {
			who, last := "pod "+users[0]+" still uses", "it"
			if len(users) > 1 {
				who, last = "pods "+strings.Join(users, ", ")+" still use", "the last of them"
			}
			cause = fmt.Sprintf("the pod mounts PersistentVolumeClaim %s, which was deleted %s ago and is kept only while %s it (the kubernetes.io/pvc-protection finalizer), so the scheduler will not place a new pod that needs it; when %s stops, the claim goes",
				name, ago, who, last)
		}
		ev := []Evidence{{Object: pvc.Ref(), What: fmt.Sprintf("PersistentVolumeClaim %s has a deletionTimestamp (%s) and finalizers %s", name,
			pvc.Metadata.DeletionTimestamp.UTC().Format(time.RFC3339), strings.Join(pvc.Metadata.Finalizers, ", ")),
			Command: cmdGet("pvc", ns, name, `{.metadata.deletionTimestamp}{" "}{.metadata.finalizers}`)}}
		if e, ok := schedulerEvent(ix, p, "is being deleted"); ok {
			ev = append(ev, eventEvidence(p.Ref(), e))
		}
		fix := fmt.Sprintf("A deletion cannot be undone. To keep the data, set the claim's PersistentVolume to persistentVolumeReclaimPolicy: Retain before the last pod using %s stops; then create the claim again (bound to that volume) and the pod can start. If the delete was meant, remove the pod's use of the claim.", name)
		return newProblem(p, "", "KD254", "Claim is being deleted while pods still use it", Critical, cause, "pvcdeleting|"+name, fix, ev...)
	}
	return nil
}

// reSnapshotMissing is a provisioner that looked for the claim's VolumeSnapshot and did not find it, or found no
// snapshot API in the cluster at all.
var reSnapshotMissing = regexp.MustCompile(`(?i)(?:volumesnapshot|snapshot)[^"]*"?([a-z0-9.-]+)"? not found|error getting snapshot ([a-z0-9.-]+) from api server|could not find the requested resource \(get volumesnapshots`)

// dataSourceMissing is KD255: a pending claim is to be filled from another claim (a clone) or from a
// VolumeSnapshot, and that source does not exist, so the provisioner creates nothing and the claim waits for
// good. A restore manifest applied to the wrong namespace, or after the snapshot was pruned, does it.
func dataSourceMissing(ix *index, pvc kube.PersistentVolumeClaim) *Finding {
	src := pvc.Spec.DataSourceRef
	if src == nil {
		src = pvc.Spec.DataSource
	}
	if src == nil || src.Name == "" {
		return nil
	}
	ns, name := pvc.Metadata.Namespace, pvc.Metadata.Name
	srcNS := ns
	if src.Namespace != nil && *src.Namespace != "" {
		srcNS = *src.Namespace
	}
	ref := pvc.Ref()
	state := Evidence{Object: ref, What: fmt.Sprintf("PersistentVolumeClaim %s is Pending and names %s %s as its data source", name, src.Kind, src.Name),
		Command: cmdGet("pvc", ns, name, "{.status.phase}{\" \"}{.spec.dataSourceRef}")}
	f := &Finding{Rule: "KD255", Title: "Claim's data source does not exist", Severity: Critical, Object: ref}
	switch {
	case src.Kind == "PersistentVolumeClaim" && (src.APIGroup == nil || *src.APIGroup == ""):
		if !ix.read("persistentvolumeclaims") || !ix.nsRead(srcNS) || ix.pvcs[nsName{srcNS, src.Name}] != nil {
			return nil
		}
		f.Cause = fmt.Sprintf("PersistentVolumeClaim %s is to be a copy of claim %s (its dataSource), and no claim of that name exists in namespace %s, so the provisioner has nothing to copy and creates no volume", name, src.Name, srcNS)
		f.Fix = "Create the claim again with the name of the claim to copy (a claim's data source cannot be changed), or without a dataSource if an empty volume is what is wanted. A clone is made from a claim of the same namespace and StorageClass."
		var have []string
		for _, c := range ix.s.PVCs {
			if c.Metadata.Namespace == srcNS && c.Metadata.Name != name {
				have = append(have, c.Metadata.Name)
			}
		}
		if meant := nearestName(src.Name, have); meant != "" {
			f.Cause += fmt.Sprintf("; the namespace has claim %s, which differs by a letter or its spelling", meant)
			f.Fix = fmt.Sprintf("Create the claim again with dataSource name %s (a claim's data source cannot be changed).", meant)
		}
		f.Evidence = []Evidence{state, {Object: kube.Ref{Kind: "PersistentVolumeClaim", Namespace: srcNS, Name: src.Name},
			What: fmt.Sprintf("there is no PersistentVolumeClaim %s in namespace %s", src.Name, srcNS), Command: cmdGet("pvc", srcNS, src.Name, "")}}
		return f
	case src.Kind == "VolumeSnapshot":
		// Snapshots are not read: the provisioner's own event says when the one named is not there.
		for _, e := range ix.eventsFor(ref, "ProvisioningFailed") {
			if !reSnapshotMissing.MatchString(e.Message) {
				continue
			}
			f.Cause = fmt.Sprintf("PersistentVolumeClaim %s is to be restored from VolumeSnapshot %s (its dataSource), and the provisioner finds no such snapshot in namespace %s, so it creates no volume", name, src.Name, srcNS)
			f.Fix = fmt.Sprintf("Check the snapshot's name and that it is in namespace %s and ready (kubectl get volumesnapshot -n %s): a restore reads a snapshot of the claim's own namespace. Then create the claim again; its data source cannot be changed.", srcNS, word(srcNS))
			if strings.Contains(e.Message, "could not find the requested resource") {
				f.Cause = fmt.Sprintf("PersistentVolumeClaim %s is to be restored from VolumeSnapshot %s, and the cluster does not serve VolumeSnapshots at all: the snapshot CRDs and controller are not installed", name, src.Name)
				f.Fix = "Install the external-snapshotter CRDs and controller (and a CSI driver that supports snapshots), then create the snapshot and the claim again."
			}
			f.Evidence = []Evidence{state, eventEvidence(ref, e)}
			return f
		}
	}
	return nil
}

// copies reports whether a provisioner can fill a new volume from another claim or a snapshot. Only CSI drivers can;
// the provisioners built into Kubernetes and the host-path ones of local clusters cannot, and do not refuse either:
// they ignore the data source and hand over an empty volume.
func copies(provisioner string) bool {
	switch provisioner {
	case "rancher.io/local-path", "k8s.io/minikube-hostpath", "docker.io/hostpath", "microk8s.io/hostpath":
		return false
	}
	return !strings.HasPrefix(provisioner, "kubernetes.io/")
}

// classOf returns the StorageClass that provisions a claim: the one it names, or the cluster's default.
func classOf(ix *index, pvc kube.PersistentVolumeClaim) *kube.StorageClass {
	name := defaultClass(ix)
	if pvc.Spec.StorageClassName != nil {
		name = *pvc.Spec.StorageClassName
	}
	return ix.classes[name]
}

// dataSourceIgnored is KD257: a claim asks to be a copy of another claim, or a restore of a snapshot, and its
// StorageClass's provisioner cannot copy. Nothing fails: the claim binds to a new, empty volume, and the app that
// mounts it finds no data. A restore or clone manifest moved to a cluster with another storage driver, a local one
// most of all, does this.
func dataSourceIgnored(ix *index, pvc kube.PersistentVolumeClaim) *Finding {
	src := pvc.Spec.DataSourceRef
	if src == nil {
		src = pvc.Spec.DataSource
	}
	sc := classOf(ix, pvc)
	if src == nil || src.Name == "" || sc == nil || copies(sc.Provisioner) || (src.Kind != "PersistentVolumeClaim" && src.Kind != "VolumeSnapshot") {
		return nil
	}
	ns, name := pvc.Metadata.Namespace, pvc.Metadata.Name
	verb, what := "a copy of claim", "copy volumes"
	if src.Kind == "VolumeSnapshot" {
		verb, what = "restored from VolumeSnapshot", "restore snapshots"
	}
	state := "it will bind to a new, empty volume"
	if pvc.Status.Phase == "Bound" {
		state = fmt.Sprintf("it is bound to a new, empty volume (%s)", pvc.Spec.VolumeName)
	}
	var users []kube.Ref
	for _, p := range ix.s.Pods {
		for _, v := range p.Spec.Volumes {
			if p.Metadata.Namespace == ns && v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName == name {
				users = append(users, p.Ref())
			}
		}
	}
	return &Finding{Rule: "KD257", Title: "Claim's data source is ignored: its provisioner cannot copy", Severity: Warning, Object: pvc.Ref(),
		Cause: fmt.Sprintf("PersistentVolumeClaim %s is to be %s %s (its dataSource), and StorageClass %s is provisioned by %s, which cannot %s: it ignores the data source without an error, so %s and whatever mounts it finds no data",
			name, verb, src.Name, sc.Metadata.Name, sc.Provisioner, what, state),
		Evidence: []Evidence{{Object: pvc.Ref(), What: fmt.Sprintf("PersistentVolumeClaim %s names %s %s as its data source and is %s", name, src.Kind, src.Name, pvc.Status.Phase),
			Command: cmdGet("pvc", ns, name, `{.spec.dataSourceRef}{" "}{.status.phase}{" "}{.spec.volumeName}`)},
			{Object: kube.Ref{Kind: "StorageClass", Name: sc.Metadata.Name}, What: fmt.Sprintf("StorageClass %s's provisioner is %s", sc.Metadata.Name, sc.Provisioner),
				Command: cmdGet("storageclass", "", sc.Metadata.Name, "{.provisioner}")}},
		Fix:     fmt.Sprintf("Use a StorageClass whose CSI driver supports %s, or copy the data yourself: a Job that mounts both claims and copies from one to the other. The claim's data source cannot be changed, and deleting the claim deletes only the empty volume.", map[string]string{"copy volumes": "cloning", "restore snapshots": "snapshots"}[what]),
		Affects: users}
}
