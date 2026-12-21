package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func uid(n int64) *int64 { return &n }

// volumePod is a crash-looping pod of Deployment web that mounts volume data at mountPath, with the given log.
func volumePod(s *snapshot.Snapshot, v kube.Volume, mountPath string, readOnly bool, log ...string) *kube.Pod {
	deployment(s, "web", 1, 0)
	p := pod("web-rs-a", "web")
	v.Name = "data"
	p.Spec.Volumes = []kube.Volume{v}
	p.Spec.Containers[0].VolumeMounts = []kube.VolumeMount{{Name: "data", MountPath: mountPath, ReadOnly: readOnly}}
	crashed(&p, 1, "Error", 4)
	s.Pods = []kube.Pod{p}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "web", Previous: true, Lines: log}}
	return &s.Pods[0]
}

func TestVolumeAccessDenied(t *testing.T) {
	s := snap()
	p := volumePod(s, kube.Volume{HostPath: &kube.HostPathVolumeSource{Path: "/var/lib/app", Type: "DirectoryOrCreate"}}, "/data", false,
		"starting", "touch: /data/ready: Permission denied")
	p.Spec.SecurityContext = &kube.PodSecurityContext{RunAsUser: uid(1000), FSGroup: uid(1000)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD137", "Deployment shop/web", "runs as user 1000", "/data/ready", "hostPath /var/lib/app", "fsGroup does not change its owner")
	if !strings.Contains(f.Fix, "init container") || !strings.Contains(f.Evidence[len(f.Evidence)-1].What, "mounts volume data (hostPath /var/lib/app) at /data") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}

	s = snap()
	volumePod(s, kube.Volume{PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "db"}}, "/var/lib/db", false,
		`level=fatal msg="open /var/lib/db/LOCK: permission denied"`)
	f = only(t, Diagnose(s))
	expect(t, f, "KD137", "Deployment shop/web", "the image's user", "PersistentVolumeClaim db", "sets no fsGroup")
	if !strings.Contains(f.Fix, "fsGroup") {
		t.Errorf("fix should set fsGroup: %q", f.Fix)
	}

	s = snap()
	p = volumePod(s, kube.Volume{PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "db"}}, "/var/lib/db", false,
		`PermissionError: [Errno 13] Permission denied: '/var/lib/db/data'`)
	p.Spec.SecurityContext = &kube.PodSecurityContext{FSGroup: uid(2000)}
	expect(t, only(t, Diagnose(s)), "KD137", "Deployment shop/web", "/var/lib/db/data", "fsGroup 2000")

	s = snap()
	volumePod(s, kube.Volume{Secret: &kube.SecretVolumeSource{SecretName: "tls"}}, "/etc/tls", false,
		"cat: can't open '/etc/tls/tls.key': Permission denied")
	f = only(t, Diagnose(s))
	expect(t, f, "KD137", "Deployment shop/web", "/etc/tls/tls.key", "Secret tls", "mode 0644 (the default mode, as no defaultMode is set) and belong to root, and the pod sets no fsGroup")
	if !strings.Contains(f.Fix, "defaultMode") {
		t.Errorf("a Secret's fix is its mode: %q", f.Fix)
	}

	// A path outside every mount is not a volume problem.
	s = snap()
	volumePod(s, kube.Volume{EmptyDir: &kube.EmptyDirVolumeSource{}}, "/data", false, "open /etc/shadow: permission denied")
	expect(t, only(t, Diagnose(s)), "KD110", "Deployment shop/web")
}

func TestWritesToAReadOnlyVolume(t *testing.T) {
	s := snap()
	volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "app"}}, "/etc/app", false,
		"sh: can't create /etc/app/app.conf: Read-only file system")
	f := only(t, Diagnose(s))
	expect(t, f, "KD138", "Deployment shop/web", "/etc/app/app.conf", "always mounts a ConfigMap volume read-only")
	if !strings.Contains(f.Fix, "emptyDir") {
		t.Errorf("fix %q", f.Fix)
	}

	s = snap()
	volumePod(s, kube.Volume{PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "reports"}}, "/data", true,
		"OSError: [Errno 30] Read-only file system: '/data/out.csv'")
	f = only(t, Diagnose(s))
	expect(t, f, "KD138", "Deployment shop/web", "/data/out.csv", "sets readOnly: true")
	if !strings.Contains(f.Fix, "Remove readOnly: true") {
		t.Errorf("fix %q", f.Fix)
	}

	// A write outside the mounts, with a read-only root filesystem, is still KD118.
	s = snap()
	p := volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "app"}}, "/etc/app", false,
		"touch: /tmp/x: Read-only file system")
	p.Spec.Containers[0].SecurityContext = &kube.SecurityContext{ReadOnlyRootFilesystem: yes()}
	expect(t, only(t, Diagnose(s)), "KD118", "Deployment shop/web")
}

func TestFileMissingFromAConfigMapVolume(t *testing.T) {
	s := snap()
	volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "app"}}, "/etc/app", false,
		"cat: can't open '/etc/app/config.yaml': No such file or directory")
	s.ConfigMaps = []kube.KeySet{keys("shop", "app", "config.yml")}
	f := only(t, Diagnose(s))
	expect(t, f, "KD230", "Deployment shop/web", "/etc/app/config.yaml does not exist", "ConfigMap app, mounted at /etc/app, has no key config.yaml (it has config.yml)")
	if !strings.Contains(f.Fix, "Add key config.yaml to ConfigMap app") {
		t.Errorf("fix %q", f.Fix)
	}

	// Items project only some keys.
	s = snap()
	volumePod(s, kube.Volume{Secret: &kube.SecretVolumeSource{SecretName: "tls", Items: []kube.KeyToPath{{Key: "tls.crt", Path: "cert.pem"}}}},
		"/etc/tls", false, "open /etc/tls/key.pem: no such file or directory")
	s.Secrets = []kube.KeySet{keys("shop", "tls", "tls.crt", "tls.key")}
	f = only(t, Diagnose(s))
	expect(t, f, "KD230", "Deployment shop/web", "projects only the items cert.pem, not key.pem")
	if !strings.Contains(f.Fix, "items") {
		t.Errorf("fix %q", f.Fix)
	}

	// The file is there: something else is wrong, so this is no volume finding.
	s = snap()
	volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "app"}}, "/etc/app", false,
		"open /etc/app/config.yaml/extra: no such file or directory")
	s.ConfigMaps = []kube.KeySet{keys("shop", "app", "config.yaml")}
	expect(t, only(t, Diagnose(s)), "KD110", "Deployment shop/web")

	// Keys not read: no claim about what the ConfigMap lacks.
	s = snap()
	volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "app"}}, "/etc/app", false,
		"cat: can't open '/etc/app/config.yaml': No such file or directory")
	s.Gaps = []snapshot.Gap{{Resource: "configmaps", Namespace: "shop", Error: "forbidden"}}
	expect(t, only(t, Diagnose(s)), "KD110", "Deployment shop/web")
}

func TestCommandMissingFromAConfigMapVolume(t *testing.T) {
	s := snap()
	p := volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "scripts"}}, "/scripts", false)
	p.Spec.Containers[0].Command = []string{"/scripts/start.sh"}
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated = &kube.ContainerStateTerminated{ExitCode: 128, Reason: "StartError",
		Message: `failed to create containerd task: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: exec: "/scripts/start.sh": stat /scripts/start.sh: no such file or directory: unknown`}
	s.ConfigMaps = []kube.KeySet{keys("shop", "scripts", "run.sh")}
	expect(t, only(t, Diagnose(s)), "KD230", "Deployment shop/web", "runs /scripts/start.sh, which does not exist", "has no key start.sh (it has run.sh)")
}

func TestCommandNotExecutable(t *testing.T) {
	startErr := func(path string) *kube.ContainerStateTerminated {
		return &kube.ContainerStateTerminated{ExitCode: 128, Reason: "StartError",
			Message: `failed to create containerd task: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: exec: "` + path + `": permission denied: unknown`}
	}
	s := snap()
	p := volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "scripts"}}, "/scripts", false)
	p.Spec.Containers[0].Command = []string{"/scripts/run.sh"}
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated = startErr("/scripts/run.sh")
	s.ConfigMaps = []kube.KeySet{keys("shop", "scripts", "run.sh")}
	f := only(t, Diagnose(s))
	expect(t, f, "KD200", "Deployment shop/web", "runs /scripts/run.sh from ConfigMap scripts, whose files have mode 0644 (the default mode")
	if !strings.Contains(f.Fix, "defaultMode: 0755 on volume data") {
		t.Errorf("fix %q", f.Fix)
	}

	// An item's own mode wins over defaultMode.
	mode, def := int32(0o640), int32(0o755)
	p.Spec.Volumes[0].ConfigMap.DefaultMode = &def
	p.Spec.Volumes[0].ConfigMap.Items = []kube.KeyToPath{{Key: "run.sh", Path: "run.sh", Mode: &mode}}
	expect(t, only(t, Diagnose(s)), "KD200", "Deployment shop/web", "mode 0640 (the item's mode)")

	// The script mounted on its own with subPath keeps its item's mode.
	p.Spec.Containers[0].VolumeMounts[0].MountPath, p.Spec.Containers[0].VolumeMounts[0].SubPath = "/scripts/run.sh", "run.sh"
	expect(t, only(t, Diagnose(s)), "KD200", "Deployment shop/web", "mode 0640 (the item's mode)")

	// A file in the image: the fix is in the image.
	s = snap()
	p = volumePod(s, kube.Volume{EmptyDir: &kube.EmptyDirVolumeSource{}}, "/data", false)
	p.Spec.Containers[0].Command = []string{"/app/server"}
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated = startErr("/app/server")
	f = only(t, Diagnose(s))
	expect(t, f, "KD200", "Deployment shop/web", "command /app/server is not executable")
	if !strings.Contains(f.Fix, "chmod +x") {
		t.Errorf("fix %q", f.Fix)
	}

	// A shell running the script exits 126.
	s = snap()
	p = volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "scripts"}}, "/scripts", false, "sh: /scripts/run.sh: Permission denied")
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated.ExitCode = 126
	s.ConfigMaps = []kube.KeySet{keys("shop", "scripts", "run.sh")}
	expect(t, only(t, Diagnose(s)), "KD200", "Deployment shop/web", "whose files have mode 0644", "sh: /scripts/run.sh: Permission denied")
}

func TestFileMissingFromAProjectedVolume(t *testing.T) {
	projected := func(sources ...kube.ProjectedSource) kube.Volume {
		return kube.Volume{Projected: &kube.ProjectedVolumeSource{Sources: sources}}
	}
	cm := kube.ProjectedSource{ConfigMap: &kube.ConfigMapVolumeSource{Name: "app"}}
	s := snap()
	volumePod(s, projected(cm), "/etc/app", false, "cat: can't open '/etc/app/config.yaml': No such file or directory")
	s.ConfigMaps = []kube.KeySet{keys("shop", "app", "config.yml")}
	f := only(t, Diagnose(s))
	expect(t, f, "KD230", "Deployment shop/web", "projected volume of ConfigMap app, mounted at /etc/app, has no key config.yaml (it has config.yml)")
	if !strings.Contains(f.Fix, "one of the ConfigMaps or Secrets") {
		t.Errorf("fix %q", f.Fix)
	}

	// A ServiceAccount token source adds files the spec does not list: no claim about what is missing.
	s = snap()
	volumePod(s, projected(cm, kube.ProjectedSource{ServiceAccountToken: &struct {
		Audience string `json:"audience,omitempty"`
		Path     string `json:"path"`
	}{Path: "token"}}), "/etc/app", false,
		"cat: can't open '/etc/app/config.yaml': No such file or directory")
	s.ConfigMaps = []kube.KeySet{keys("shop", "app", "config.yml")}
	expect(t, only(t, Diagnose(s)), "KD110", "Deployment shop/web")

	// A script from a projected volume takes the item's mode, else the volume's defaultMode.
	s = snap()
	mode := int32(0o600)
	withItem := kube.ProjectedSource{ConfigMap: &kube.ConfigMapVolumeSource{Name: "scripts", Items: []kube.KeyToPath{{Key: "run.sh", Path: "run.sh", Mode: &mode}}}}
	p := volumePod(s, projected(withItem), "/scripts", false, "sh: /scripts/run.sh: Permission denied")
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated.ExitCode = 126
	expect(t, only(t, Diagnose(s)), "KD200", "Deployment shop/web", "whose files have mode 0600 (the item's mode)")
}

func TestSubPathNamesAFileTheVolumeLacks(t *testing.T) {
	s := snap()
	p := volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "app-config"}}, "/etc/app/config.yaml", false,
		"cat: read error: Is a directory")
	p.Spec.Containers[0].VolumeMounts[0].SubPath = "config.yaml"
	s.ConfigMaps = []kube.KeySet{keys("shop", "app-config", "config.yml")}
	f := only(t, Diagnose(s))
	expect(t, f, "KD234", "Deployment shop/web", "subPath config.yaml", "ConfigMap app-config has no such key (it has config.yml)",
		"empty directory", "finds a directory at /etc/app/config.yaml")
	if !strings.Contains(f.Fix, "delete the pod") {
		t.Errorf("the fix should say the directory stays until the pod is replaced: %s", f.Fix)
	}

	// Over a file the image has, the runtime refuses the mount and the container never starts.
	s = snap()
	p = volumePod(s, kube.Volume{ConfigMap: &kube.ConfigMapVolumeSource{Name: "app-config"}}, "/etc/group", false)
	p.Spec.Containers[0].VolumeMounts[0].SubPath = "groups"
	crashed(p, 128, "StartError", 3)
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated.Message = `failed to create containerd task: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: error mounting "/var/lib/kubelet/pods/0b6c/volume-subpaths/data/web/0" to rootfs at "/etc/group": mount src=/var/lib/kubelet/pods/0b6c/volume-subpaths/data/web/0, dst=/etc/group, dstFd=/proc/thread-self/fd/8, flags=MS_BIND|MS_REC: not a directory: unknown: Are you trying to mount a directory onto a file (or vice-versa)? Check if the specified host path exists and is the expected type`
	s.ConfigMaps = []kube.KeySet{keys("shop", "app-config", "group")}
	expect(t, only(t, Diagnose(s)), "KD234", "Deployment shop/web", "subPath groups", "(it has group)", "cannot mount that directory over the file /etc/group")

	// A subPath the ConfigMap has is fine; the crash is someone else's.
	s.ConfigMaps = []kube.KeySet{keys("shop", "app-config", "groups")}
	if f := only(t, Diagnose(s)); f.Rule == "KD234" {
		t.Errorf("a subPath the ConfigMap has is not missing: %s", f.Cause)
	}
}

func TestVolumeIsFull(t *testing.T) {
	// A memory-backed emptyDir is a tmpfs of its sizeLimit.
	s := snap()
	volumePod(s, kube.Volume{EmptyDir: &kube.EmptyDirVolumeSource{Medium: "Memory", SizeLimit: "16Mi"}}, "/cache", false,
		"downloading model", "dd: error writing '/cache/model.bin': No space left on device")
	f := only(t, Diagnose(s))
	expect(t, f, "KD249", "Deployment shop/web", "its write to /cache/model.bin finds no space", "volume data is a memory-backed emptyDir with sizeLimit 16Mi, a tmpfs of exactly that size")
	if !strings.Contains(f.Fix, "Raise volume data's sizeLimit") {
		t.Errorf("fix %q", f.Fix)
	}
	// A claim is as large as its volume; the fix depends on the class.
	s = snap()
	volumePod(s, kube.Volume{PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "models"}}, "/models", false,
		"OSError: [Errno 28] No space left on device: '/models/hub/blobs/3f1a.incomplete'")
	claim := kube.PersistentVolumeClaim{Metadata: kube.ObjectMeta{Name: "models", Namespace: "shop"}}
	claim.Spec.StorageClassName, claim.Status.Phase, claim.Status.Capacity = strp("fast"), "Bound", map[string]string{"storage": "20Gi"}
	s.PVCs = []kube.PersistentVolumeClaim{claim}
	s.StorageClasses = []kube.StorageClass{{Metadata: kube.ObjectMeta{Name: "fast"}, Provisioner: "ebs.csi.aws.com"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD249", "Deployment shop/web", "PersistentVolumeClaim models, of 20Gi, is full")
	if !strings.Contains(f.Fix, "if its StorageClass sets allowVolumeExpansion: true, else copy the data") {
		t.Errorf("fix %q", f.Fix)
	}
	s.StorageClasses[0].AllowVolumeExpansion = yes()
	if f = only(t, Diagnose(s)); !strings.Contains(f.Fix, "(StorageClass fast allows expansion)") {
		t.Errorf("fix %q", f.Fix)
	}
	// A disk-backed emptyDir is the node's disk.
	s = snap()
	volumePod(s, kube.Volume{EmptyDir: &kube.EmptyDirVolumeSource{}}, "/tmp/work", false, "write /tmp/work/part-0007: no space left on device")
	expect(t, only(t, Diagnose(s)), "KD249", "Deployment shop/web", "volume data (emptyDir) is on the disk of node node-1, and that filesystem is full")
	// A path outside every volume, or a ConfigMap, is not a full volume.
	s = snap()
	volumePod(s, kube.Volume{EmptyDir: &kube.EmptyDirVolumeSource{}}, "/tmp/work", false, "write /var/log/app.log: no space left on device")
	if f := only(t, Diagnose(s)); f.Rule == "KD249" {
		t.Errorf("outside the volume: %s", f.Cause)
	}
}

func TestVolumeMountHidesTheScriptTheCommandRuns(t *testing.T) {
	s := snap()
	p := volumePod(s, kube.Volume{EmptyDir: &kube.EmptyDirVolumeSource{}}, "/app", false,
		"python3: can't open file '/app/main.py': [Errno 2] No such file or directory")
	p.Spec.Containers[0].Command = []string{"python3", "/app/main.py"}
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated.ExitCode = 2
	f := only(t, Diagnose(s))
	expect(t, f, "KD214", "Deployment shop/web", "runs /app/main.py, but volume data (an emptyDir, which starts empty) is mounted at /app and replaces everything the image has there", "its log says")
	if !strings.Contains(f.Fix, "a subdirectory such as /app/data") {
		t.Errorf("fix %q", f.Fix)
	}
	// Node, a jar and a script named inside sh -c.
	for _, c := range []struct {
		cmd  []string
		line string
		file string
	}{
		{[]string{"node", "/app/server.js"}, "Error: Cannot find module '/app/server.js'", "/app/server.js"},
		{[]string{"java", "-jar", "/app/service.jar"}, "Error: Unable to access jarfile /app/service.jar", "/app/service.jar"},
		{[]string{"sh", "-c", "exec /app/bin/start.sh --port 8080"}, "sh: /app/bin/start.sh: No such file or directory", "/app/bin/start.sh"},
	} {
		p.Spec.Containers[0].Command = c.cmd
		s.Logs[0].Lines = []string{c.line}
		expect(t, only(t, Diagnose(s)), "KD214", "Deployment shop/web", "runs "+c.file)
	}
	// A file the command does not name, or a volume mounted beside the program, is not this.
	s.Logs[0].Lines = []string{"FileNotFoundError: [Errno 2] No such file or directory: '/app/cache/index.db'"}
	if f := only(t, Diagnose(s)); f.Rule == "KD214" {
		t.Errorf("a file the command does not name: %s", f.Cause)
	}
	p.Spec.Containers[0].Command = []string{"python3", "/srv/main.py"}
	s.Logs[0].Lines = []string{"python3: can't open file '/srv/main.py': [Errno 2] No such file or directory"}
	if f := only(t, Diagnose(s)); f.Rule == "KD214" {
		t.Errorf("no volume over /srv: %s", f.Cause)
	}
}
