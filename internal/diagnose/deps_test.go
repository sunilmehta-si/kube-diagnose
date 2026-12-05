package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// redisPod is the namespace's own Redis, behind Service cache, with the command line given.
func redisPod(args ...string) kube.Pod {
	r := pod("cache-0", "")
	r.Metadata.Labels = map[string]string{"app": "cache"}
	r.Spec.Containers = []kube.Container{{Name: "redis", Image: "docker.io/library/redis:8.10.3-alpine@sha256:0123", Args: args,
		Resources:    kube.Resources{Limits: map[string]string{"memory": "64Mi"}},
		VolumeMounts: []kube.VolumeMount{{Name: "data", MountPath: "/data", ReadOnly: true}}}}
	r.Spec.Volumes = []kube.Volume{{Name: "data"}}
	r.Status.ContainerStatuses[0].Name = "redis"
	return r
}

func TestRedisRefusesTheAppsWrites(t *testing.T) {
	s := limitApp(`redis.exceptions.OutOfMemoryError: OOM command not allowed when used memory > 'maxmemory'.`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "REDIS_URL", Value: "redis://cache:6379/0"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD418", "Deployment shop/web", "Redis refuses its write", "noeviction, the default")
	if !strings.Contains(f.Fix, "allkeys-lru") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods = append(s.Pods, redisPod("--maxmemory", "2mb"))
	s.Services = []kube.Service{service("cache", map[string]string{"app": "cache"}, port(6379))}
	s.EndpointSlices = []kube.EndpointSlice{slice("cache", 1)}
	f = only(t, Diagnose(s))
	expect(t, f, "KD418", "Deployment shop/web", "the Redis pod cache-0 runs with --maxmemory 2mb and no eviction policy, so noeviction, in a memory limit of 64Mi")
	if !hasEvidence(f, "Pod shop/cache-0") {
		t.Errorf("evidence %+v", f.Evidence)
	}
	s.Pods[1].Spec.Containers[0].Args = []string{"redis-server --maxmemory=2mb --maxmemory-policy noeviction"}
	expect(t, only(t, Diagnose(s)), "KD418", "Deployment shop/web", "runs with --maxmemory 2mb and --maxmemory-policy noeviction")

	// A failed snapshot, to a read-only mount.
	s.Logs[0].Lines = []string{"ReplyError: MISCONF Redis is configured to save RDB snapshots, but it's currently unable to persist to disk. Commands that may modify the data set are disabled, because this instance is configured to report errors during writes if RDB snapshotting fails (stop-writes-on-bgsave-error option). Please check the Redis logs for details about the RDB error."}
	s.Pods[1].Spec.Containers[0].Args = []string{"--save", "1 1"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD418", "Deployment shop/web", "its last snapshot to disk failed", "saves to /data, where it mounts volume data read-only")
	if !strings.HasPrefix(f.Fix, "Mount volume data writable at /data") {
		t.Errorf("fix %q", f.Fix)
	}
	// A Redis the app does not name is not blamed.
	s.Pods[0].Spec.Containers[0].Env = nil
	if f := only(t, Diagnose(s)); strings.Contains(f.Cause, "cache-0") {
		t.Errorf("blamed a Redis the app does not call: %s", f.Cause)
	}
}

func TestServerFlag(t *testing.T) {
	c := kube.Container{Command: []string{"redis-server"}, Args: []string{"--maxmemory 64mb", "--maxmemory-policy=allkeys-lru", "--dir", "/var/lib/redis"}}
	for name, want := range map[string]string{"maxmemory": "64mb", "maxmemory-policy": "allkeys-lru", "dir": "/var/lib/redis", "save": ""} {
		if got := serverFlag(c, name); got != want {
			t.Errorf("serverFlag(%s) = %q; want %q", name, got, want)
		}
	}
}
