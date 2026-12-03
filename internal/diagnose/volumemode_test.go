package diagnose

import (
	"strings"
	"testing"
	"time"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestContainerUsesAVolumeAgainstItsMode(t *testing.T) {
	s := snap()
	deployment(s, "db", 1, 0)
	p := creating("db-rs-a", "db")
	p.Spec.Volumes = []kube.Volume{{Name: "data", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "db-data"}}}
	s.Pods = []kube.Pod{p}
	msg := "Unable to attach or mount volumes: unmounted volumes=[data], unattached volumes=[], failed to process volumes=[data]: volume data has volumeMode Block, but is specified in volumeMounts"
	s.Events = []kube.Event{event("Pod", "db-rs-a", "FailedMount", msg, time.Minute)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD258", "Deployment shop/db", "volume data (claim db-data) has volumeMode Block, and a container lists it under volumeMounts")
	if !strings.HasPrefix(f.Fix, "List data under the container's volumeDevices (devicePath) instead, or, if the container needs a filesystem, use a claim of volumeMode Filesystem") {
		t.Errorf("fix %q", f.Fix)
	}
	if e := f.Evidence[len(f.Evidence)-1]; e.Command != "kubectl get pvc db-data -n shop -o jsonpath='{.spec.volumeMode}'" {
		t.Errorf("evidence %+v", e)
	}

	s.Events[0].Message = "volume data has volumeMode Filesystem, but is specified in volumeDevices"
	f = only(t, Diagnose(s))
	expect(t, f, "KD258", "Deployment shop/db", "has volumeMode Filesystem, and a container lists it under volumeDevices")
	if !strings.Contains(f.Fix, "volumeMounts (mountPath)") || !strings.Contains(f.Fix, "raw block device, use a claim of volumeMode Block") {
		t.Errorf("fix %q", f.Fix)
	}
}
