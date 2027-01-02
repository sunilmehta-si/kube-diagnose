package collect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

func TestCheckReadOnly(t *testing.T) {
	ok := [][]string{
		{"get", "pods", "-o", "json", "-A"}, {"logs", "web-1", "-n", "shop", "-c", "web", "--tail=20", "--previous"},
		{"version", "-o", "json"}, {"config", "current-context"}, strings.Fields(CurrentNamespace),
		{"get", "pods", "-nkube-system", "-ojson"}, {"logs", "x", "-p", "-cweb"}, {"get", "pods", "-Ao", "json"},
	}
	for _, a := range ok {
		if err := CheckReadOnly(a); err != nil {
			t.Errorf("CheckReadOnly(%v) = %v; want allowed", a, err)
		}
	}
	refused := [][]string{
		{}, {"delete", "pod", "x"}, {"apply", "-f", "x.yaml"}, {"edit", "deploy", "x"}, {"exec", "x", "--", "sh"},
		{"patch", "deploy", "x"}, {"scale", "deploy", "x", "--replicas=0"}, {"rollout", "restart", "deploy/x"},
		{"label", "pod", "x", "a=b"}, {"annotate", "pod", "x", "a=b"}, {"cordon", "n1"}, {"drain", "n1"},
		{"taint", "nodes", "n1", "k=v:NoSchedule"}, {"create", "ns", "x"}, {"replace", "-f", "x"}, {"set", "image", "x"},
		{"debug", "x"}, {"cp", "x:/a", "b"}, {"port-forward", "x", "80"}, {"proxy"}, {"auth", "reconcile"},
		{"config", "use-context", "prod"}, {"config", "set-context", "x"}, {"config", "current-context", "extra"},
		{"config", "view", "--raw"}, {"config", "view", "--minify", "-o", "jsonpath={.users}"},
		{"get", "pods", "-w"}, {"get", "pods", "--watch"}, {"get", "--raw", "/api"}, {"get", "-f", "x.yaml"},
		{"logs", "x", "-f"}, {"logs", "x", "--follow"}, {"get", "-k", "dir"}, {"get", "pods", "--watch-only=true"},
		// short flags grouped or with an attached value, as kubectl's parser reads them
		{"get", "pods", "-Aw"}, {"get", "pods", "-w=true"}, {"get", "-f=x.yaml"}, {"get", "-fx.yaml"}, {"get", "-k=dir"},
		{"logs", "x", "-pf"}, {"logs", "x", "-f=true"},
	}
	for _, a := range refused {
		if err := CheckReadOnly(a); !errors.Is(err, ErrNotReadOnly) {
			t.Errorf("CheckReadOnly(%v) = %v; want refused", a, err)
		}
	}
}

func TestKubectlRefusesBeforeRunningAnything(t *testing.T) {
	k := Kubectl{Path: "/nonexistent/kubectl-must-not-run"}
	if _, err := k.Run(context.Background(), "delete", "pod", "x"); !errors.Is(err, ErrNotReadOnly) {
		t.Fatalf("Run(delete) = %v; want ErrNotReadOnly", err)
	}
	if _, err := k.Run(context.Background(), "get", "pods"); err == nil || errors.Is(err, ErrNotReadOnly) {
		t.Fatalf("an allowed command should reach exec and fail there, got %v", err)
	}
}

// fake answers kubectl commands from a table keyed by the first three arguments.
type fake struct {
	answers map[string]string
	errs    map[string]error
	mu      sync.Mutex // the collector runs several reads at once
	calls   [][]string
}

func (f *fake) Run(_ context.Context, args ...string) ([]byte, error) {
	if err := CheckReadOnly(args); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.calls = append(f.calls, args)
	f.mu.Unlock()
	key := strings.Join(args[:min(2, len(args))], " ")
	if len(args) > 1 && strings.Contains(args[1], ",") {
		return f.several(strings.Split(args[1], ","))
	}
	if args[0] == "logs" {
		key = "logs " + args[1] + " " + args[5]
	}
	if err, ok := f.errs[key]; ok {
		return nil, err
	}
	if out, ok := f.answers[key]; ok {
		return []byte(out), nil
	}
	return []byte(`{"items":[]}`), nil
}

// several answers a read of more than one type as kubectl does: one list, each item with its apiVersion and kind, and
// an error when any of the types gives one.
func (f *fake) several(types []string) ([]byte, error) {
	all := []map[string]any{}
	for _, t := range types {
		if err, ok := f.errs["get "+t]; ok {
			return nil, err
		}
		var l struct{ Items []map[string]any }
		if out, ok := f.answers["get "+t]; ok {
			if err := json.Unmarshal([]byte(out), &l); err != nil {
				return nil, err
			}
		}
		for _, item := range l.Items {
			item["kind"], item["apiVersion"] = kinds[t], "v1"
			if _, group, ok := strings.Cut(t, "."); ok {
				item["apiVersion"] = group + "/v1"
			}
			all = append(all, item)
		}
	}
	return json.Marshal(map[string]any{"items": all})
}

const pods = `{"items":[
 {"metadata":{"name":"web-1","namespace":"shop"},"spec":{"containers":[{"name":"web","image":"nginx"}]},
  "status":{"phase":"Running","containerStatuses":[{"name":"web","restartCount":3,
   "state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1,"reason":"Error"}}}]}},
 {"metadata":{"name":"ok-1","namespace":"shop"},"spec":{"containers":[{"name":"ok","image":"nginx"}]},
  "status":{"phase":"Running","containerStatuses":[{"name":"ok","ready":true,"restartCount":0,"state":{"running":{}}}]}}]}`

// clusterWide are the types read without a namespace: those that have none, and the Prometheus objects, which pick up
// monitors from other namespaces.
var clusterWide = map[string]bool{
	"nodes": true, "persistentvolumes": true, "namespaces": true, "storageclasses.storage.k8s.io": true,
	"ingressclasses.networking.k8s.io": true, "runtimeclasses.node.k8s.io": true, "priorityclasses.scheduling.k8s.io": true,
	"clusterroles.rbac.authorization.k8s.io": true, "gatewayclasses.gateway.networking.k8s.io": true,
	"deviceclasses.resource.k8s.io": true, "resourceslices.resource.k8s.io": true,
	"clusterissuers.cert-manager.io": true, "clustersecretstores.external-secrets.io": true,
	"clusterqueues.kueue.x-k8s.io": true, "resourceflavors.kueue.x-k8s.io": true, "admissionchecks.kueue.x-k8s.io": true,
	"clustertriggerauthentications.keda.sh": true, "prometheuses.monitoring.coreos.com": true,
}

func TestCollect(t *testing.T) {
	f := &fake{
		answers: map[string]string{
			"config current-context":                     "kind-faults\n",
			"version -o":                                 `{"serverVersion":{"gitVersion":"v1.37.0"}}`,
			"get pods":                                   pods,
			"get deployments.apps":                       `{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"replicas":2}}]}`,
			"get ingresses.networking.k8s.io":            `{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"ingressClassName":"nginx","rules":[{"host":"shop.example.com","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"web","port":{"number":80}}}}]}}]}}]}`,
			"get ingressclasses.networking.k8s.io":       `{"items":[{"metadata":{"name":"nginx","annotations":{"ingressclass.kubernetes.io/is-default-class":"true"}},"spec":{"controller":"k8s.io/ingress-nginx"}}]}`,
			"get poddisruptionbudgets.policy":            `{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"minAvailable":"100%"},"status":{"disruptionsAllowed":0,"currentHealthy":2,"desiredHealthy":2,"expectedPods":2}}]}`,
			"get horizontalpodautoscalers.autoscaling":   `{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"scaleTargetRef":{"kind":"Deployment","name":"web"},"maxReplicas":5},"status":{"conditions":[{"type":"ScalingActive","status":"False","reason":"FailedGetResourceMetric"}]}}]}`,
			"get cronjobs.batch":                         `{"items":[{"metadata":{"name":"nightly","namespace":"shop"},"spec":{"schedule":"0 2 * * *","concurrencyPolicy":"Forbid","suspend":false},"status":{"active":[{"kind":"Job","name":"nightly-29001"}],"lastScheduleTime":"2026-11-13T02:00:00Z"}}]}`,
			"get configmaps":                             "shop\tapp-config\t\tLOG_LEVEL,PORT,\nshop\tempty\t\t\n",
			"get rolebindings.rbac.authorization.k8s.io": `{"items":[{"metadata":{"name":"read-config","namespace":"shop"},"subjects":[{"kind":"ServiceAccount","name":"app","namespace":"shop"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"config-reader"}}]}`,
			"get roles.rbac.authorization.k8s.io":        `{"items":[{"metadata":{"name":"config-reader","namespace":"shop"},"rules":[{"apiGroups":[""],"resources":["configmaps"],"verbs":["get","list"]}]}]}`,
			"get clusterroles.rbac.authorization.k8s.io": "view\nedit\nadmin\n",
			"get namespaces":                             `{"items":[{"metadata":{"name":"shop","uid":"1f0c","labels":{"kubernetes.io/metadata.name":"shop","team":"web"},"annotations":{"owner":"someone@example.com"}}},{"metadata":{"name":"kube-system","labels":{"kubernetes.io/metadata.name":"kube-system"}}},{"metadata":{"name":"old","deletionTimestamp":"2026-11-30T08:00:00Z"},"spec":{"finalizers":["kubernetes"]},"status":{"phase":"Terminating","conditions":[{"type":"NamespaceFinalizersRemaining","status":"True","reason":"SomeFinalizersRemain","message":"Some content in the namespace has finalizers remaining: example.com/hold in 1 resource instances"}]}}]}`,
			"get secrets":                                "shop\tdb\tOpaque\tpassword,user,\n",
			"logs web-1 web":                             "\x1b[31mstarting\x1b[0m\nerror: DATABASE_URL is not set\n",
		},
		errs: map[string]error{
			"get nodes": &CommandError{Args: []string{"get", "nodes"}, Message: `Error from server (Forbidden): nodes is forbidden: User "dev" cannot list resource "nodes"`},
		},
	}
	at := time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	s, err := Collect(context.Background(), f, Options{Namespace: "shop", Tool: "test", Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	if s.Context != "kind-faults" || s.ServerVersion != "v1.37.0" || !s.CollectedAt.Equal(at) || s.Namespaces[0] != "shop" {
		t.Errorf("header: %+v", s)
	}
	if len(s.Ingresses) != 1 || s.Ingresses[0].Spec.Rules[0].HTTP.Paths[0].Backend.Service.Port.Number != 80 ||
		len(s.IngressClasses) != 1 || !s.IngressClasses[0].IsDefault() {
		t.Errorf("ingresses %+v classes %+v", s.Ingresses, s.IngressClasses)
	}
	if len(s.PDBs) != 1 || s.PDBs[0].Spec.MinAvailable.Str != "100%" || s.PDBs[0].Status.ExpectedPods != 2 {
		t.Errorf("pdbs %+v", s.PDBs)
	}
	if len(s.HPAs) != 1 || s.HPAs[0].Spec.MaxReplicas != 5 || s.HPAs[0].Spec.ScaleTargetRef.Name != "web" {
		t.Errorf("hpas %+v", s.HPAs)
	}
	if len(s.CronJobs) != 1 || s.CronJobs[0].Spec.ConcurrencyPolicy != "Forbid" || s.CronJobs[0].Status.Active[0].Name != "nightly-29001" ||
		s.CronJobs[0].Status.LastScheduleTime == nil {
		t.Errorf("cronjobs %+v", s.CronJobs)
	}
	if len(s.Pods) != 2 || len(s.Workloads) != 1 || s.Workloads[0].Kind != "Deployment" {
		t.Errorf("pods %d workloads %+v", len(s.Pods), s.Workloads)
	}
	if len(s.ConfigMaps) != 2 || !s.ConfigMaps[0].Has("PORT") || len(s.ConfigMaps[1].Keys) != 0 {
		t.Errorf("configmaps %+v", s.ConfigMaps)
	}
	if len(s.Secrets) != 1 || s.Secrets[0].Type != "Opaque" || !s.Secrets[0].Has("password") {
		t.Errorf("secrets %+v", s.Secrets)
	}
	if len(s.Gaps) != 1 || s.Gaps[0].Resource != "nodes" || !strings.Contains(s.Gaps[0].Error, "forbidden") {
		t.Errorf("gaps %+v", s.Gaps)
	}
	if len(s.Roles) != 1 || s.Roles[0].Rules[0].Verbs[1] != "list" || len(s.RoleBindings) != 1 || s.RoleBindings[0].Subjects[0].Name != "app" ||
		s.RoleBindings[0].RoleRef.Kind != "Role" || s.RoleBindings[0].RoleRef.Name != "config-reader" || strings.Join(s.ClusterRoles, ",") != "admin,edit,view" {
		t.Errorf("rbac: %+v %+v %v", s.Roles, s.RoleBindings, s.ClusterRoles)
	}
	// Namespaces are kept as a name and labels, nothing else, but for one that is being deleted: when, and why not yet.
	if old := s.NamespaceObjects[2]; old.Metadata.DeletionTimestamp == nil || old.Status == nil || old.Status.Conditions[0].Type != "NamespaceFinalizersRemaining" || s.NamespaceObjects[0].Status != nil {
		t.Errorf("deleted namespace %+v", old)
	}
	if len(s.NamespaceObjects) != 3 || s.NamespaceObjects[0].Metadata.Labels["team"] != "web" || s.NamespaceObjects[0].Metadata.UID != "" || len(s.NamespaceObjects[0].Metadata.Annotations) != 0 {
		t.Errorf("namespaces %+v", s.NamespaceObjects)
	}
	if len(s.Logs) != 1 || !s.Logs[0].Previous || s.Logs[0].Lines[0] != "starting" || len(s.Logs[0].Lines) != 2 {
		t.Errorf("logs %+v", s.Logs)
	}
	for _, c := range f.calls {
		if c[0] != "get" {
			continue
		}
		for _, typ := range strings.Split(c[1], ",") {
			if (typ == "secrets" || typ == "configmaps") && !strings.HasPrefix(c[3], "go-template=") {
				t.Errorf("%s must be read as key names only: %v", typ, c)
			}
			if !clusterWide[typ] && !(c[len(c)-2] == "-n" && c[len(c)-1] == "shop") {
				t.Errorf("namespaced read not scoped to the namespace: %v", c)
			}
		}
	}
}

func TestCollectFailsWhenTheClusterIsUnreachable(t *testing.T) {
	f := &fake{errs: map[string]error{"get pods": &CommandError{Message: "dial tcp 127.0.0.1:6443: connect: connection refused"}}}
	if _, err := Collect(context.Background(), f, Options{AllNamespaces: true}); err == nil || !strings.Contains(err.Error(), "cannot read the cluster") {
		t.Fatalf("err = %v", err)
	}
	if _, err := Collect(context.Background(), &fake{}, Options{}); err == nil {
		t.Fatal("no namespace and not all namespaces should be an error")
	}
}

func TestCollectCapsLogReads(t *testing.T) {
	two := strings.Replace(pods, `"name":"ok","ready":true,"restartCount":0`, `"name":"ok","ready":false,"restartCount":2`, 1)
	f := &fake{answers: map[string]string{"get pods": two}}
	s, err := Collect(context.Background(), f, Options{AllNamespaces: true, MaxLogs: 1, LogLines: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Logs) != 1 || len(s.Gaps) != 1 || !strings.Contains(s.Gaps[0].Error, "1 of the 2 containers") {
		t.Errorf("logs %d gaps %+v", len(s.Logs), s.Gaps)
	}
	for _, c := range f.calls {
		if c[0] == "logs" && c[6] != "--tail=5" {
			t.Errorf("tail flag %v", c)
		}
	}
}

func TestCollectReadsTheLogOfARunningContainerThatIsNotReady(t *testing.T) {
	// The ok container runs and fails its readiness probe: its current log is read, not a previous one.
	unready := strings.Replace(pods, `"name":"ok","ready":true,"restartCount":0`, `"name":"ok","ready":false,"restartCount":0`, 1)
	f := &fake{answers: map[string]string{"get pods": unready}}
	if _, err := Collect(context.Background(), f, Options{AllNamespaces: true}); err != nil {
		t.Fatal(err)
	}
	var read []string
	for _, c := range f.calls {
		if c[0] == "logs" {
			read = append(read, strings.Join(c, " "))
		}
	}
	if !slices.ContainsFunc(read, func(c string) bool { return strings.Contains(c, "-c ok ") && !strings.Contains(c, "--previous") }) {
		t.Errorf("log reads %q", read)
	}
	// A ready container's log is not read.
	f = &fake{answers: map[string]string{"get pods": pods}}
	Collect(context.Background(), f, Options{AllNamespaces: true})
	for _, c := range f.calls {
		if c[0] == "logs" && slices.Contains(c, "ok") {
			t.Errorf("read a ready container's log: %v", c)
		}
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	f := &fake{answers: map[string]string{"get pods": pods}}
	s, err := Collect(context.Background(), f, Options{AllNamespaces: true, Tool: "v0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"s.json", "s.json.gz"} {
		path := filepath.Join(t.TempDir(), name)
		if err := snapshot.Write(path, s); err != nil {
			t.Fatal(err)
		}
		back, err := snapshot.Read(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(back.Pods) != 2 || back.Tool != "v0" || back.Pods[0].Status.ContainerStatuses[0].RestartCount != 3 {
			t.Errorf("%s: %+v", name, back)
		}
	}
	if _, err := snapshot.Decode(strings.NewReader(`{"schemaVersion":99}`)); err == nil {
		t.Error("a future schema should be refused")
	}
}

// TestLogsOfAJustExitedContainer reads the current log (the run that failed), and falls back to the other instance
// when the kubelet says a log is gone, as it did for every crashed container in the fault suite's first run.
func TestLogsOfAJustExitedContainer(t *testing.T) {
	exited := strings.Replace(pods, `"state":{"waiting":{"reason":"CrashLoopBackOff"}}`, `"state":{"terminated":{"exitCode":1,"reason":"Error"}}`, 1)
	f := &fake{answers: map[string]string{"get pods": exited, "logs web-1 web": "error: DATABASE_URL is not set\n"}}
	s, err := Collect(context.Background(), f, Options{AllNamespaces: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Logs) != 1 || s.Logs[0].Previous || s.Logs[0].Lines[0] != "error: DATABASE_URL is not set" {
		t.Errorf("logs %+v", s.Logs)
	}
	for _, c := range f.calls {
		if c[0] == "logs" && c[len(c)-1] == "--previous" {
			t.Errorf("a just-exited container's log is the current one: %v", c)
		}
	}

	gone := &goneLog{fake: fake{answers: map[string]string{"get pods": pods}}}
	s, err = Collect(context.Background(), gone, Options{AllNamespaces: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Logs) != 1 || s.Logs[0].Previous || s.Logs[0].Lines[0] != "the current run's log" {
		t.Errorf("fallback: %+v", s.Logs)
	}

	// The kubelet is between two instances: neither has a log now, and the new one does a moment later.
	defer func(d time.Duration) { logRetryWait = d }(logRetryWait)
	logRetryWait = 0
	gone.until = 3
	gone.reads = 0
	s, _ = Collect(context.Background(), gone, Options{AllNamespaces: true})
	if len(s.Logs) != 1 || len(s.Gaps) != 0 || s.Logs[0].Lines[0] != "the current run's log" {
		t.Errorf("a log a moment later: logs %+v gaps %+v", s.Logs, s.Gaps)
	}

	gone.always = true
	s, _ = Collect(context.Background(), gone, Options{AllNamespaces: true})
	if len(s.Logs) != 0 || len(s.Gaps) != 1 || !strings.Contains(s.Gaps[0].Error, "unable to retrieve") {
		t.Errorf("both gone: logs %+v gaps %+v", s.Logs, s.Gaps)
	}
}

// goneLog answers --previous with the kubelet's note that the log is gone, and the current log normally (or never).
type goneLog struct {
	fake
	always bool
	until  int // reads that find no log's file, before one that does
	reads  int
}

func (g *goneLog) Run(ctx context.Context, args ...string) ([]byte, error) {
	if args[0] == "logs" {
		if g.reads++; g.reads < g.until {
			return []byte(`failed to try resolving symlinks in path "/var/log/pods/shop_web-1_8fefce00/web/10.log": lstat /var/log/pods/shop_web-1_8fefce00/web/10.log: no such file or directory`), nil
		}
		if args[len(args)-1] == "--previous" || g.always {
			return []byte("unable to retrieve container logs for containerd://81d11b66\n"), nil
		}
		return []byte("the current run's log\n"), nil
	}
	return g.fake.Run(ctx, args...)
}

// restarted is a container that had just failed when the pods were read and runs again when its log is.
type restarted struct {
	fake
	current, previous string
}

func (c *restarted) Run(ctx context.Context, args ...string) ([]byte, error) {
	if args[0] != "logs" {
		return c.fake.Run(ctx, args...)
	}
	if args[len(args)-1] == "--previous" {
		return []byte(c.previous), nil
	}
	return []byte(c.current), nil
}

func TestLogOfAContainerThatRestartsMeanwhile(t *testing.T) {
	pods := `{"items":[{"metadata":{"name":"web-1","namespace":"shop"},"spec":{"containers":[{"name":"web","image":"web"}]},
  "status":{"phase":"Running","containerStatuses":[{"name":"web","restartCount":3,"state":{"terminated":{"exitCode":1,"reason":"Error"}},"lastState":{"terminated":{"exitCode":1,"reason":"Error"}}}]}}]}`
	for _, tc := range []struct {
		current, previous string
		want              string
		wantPrevious      bool
	}{
		{"", "ValueError: no such model\n", "ValueError: no such model", true}, // the new run has said nothing yet
		{"ValueError: no such model\n", "an older run\n", "ValueError: no such model", false},
		{"", "", "", false}, // an app that fails without a word
		{"", "unable to retrieve container logs for containerd://81d11b66\n", "", false},
	} {
		c := &restarted{fake: fake{answers: map[string]string{"get pods": pods}}, current: tc.current, previous: tc.previous}
		s, err := Collect(context.Background(), c, Options{AllNamespaces: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Logs) != 1 || strings.Join(s.Logs[0].Lines, "|") != tc.want || s.Logs[0].Previous != tc.wantPrevious {
			t.Errorf("current %q, previous %q: %+v", tc.current, tc.previous, s.Logs)
		}
	}
}

// TestLogsOfARunningInitContainer reads the current log of an init container that has not finished, the one place
// that says what it waits for.
func TestLogsOfARunningInitContainer(t *testing.T) {
	waiting := `{"items":[{"metadata":{"name":"web-1","namespace":"shop"},"spec":{"initContainers":[{"name":"wait-for-db","image":"busybox"}],"containers":[{"name":"web","image":"nginx"}]},
  "status":{"phase":"Pending","initContainerStatuses":[{"name":"wait-for-db","restartCount":0,"state":{"running":{}}}],
   "containerStatuses":[{"name":"web","restartCount":0,"state":{"waiting":{"reason":"PodInitializing"}}}]}}]}`
	f := &fake{answers: map[string]string{"get pods": waiting, "logs web-1 wait-for-db": "waiting for db:5432\n"}}
	s, err := Collect(context.Background(), f, Options{AllNamespaces: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Logs) != 1 || s.Logs[0].Container != "wait-for-db" || s.Logs[0].Previous || s.Logs[0].Lines[0] != "waiting for db:5432" {
		t.Errorf("logs %+v", s.Logs)
	}
}

// TestLogsSkipARunningSidecar leaves a sidecar's log unread: it is meant to keep running, so its log says nothing
// about why the pod waits, and reading it would use up the log budget.
func TestLogsSkipARunningSidecar(t *testing.T) {
	waiting := `{"items":[{"metadata":{"name":"web-1","namespace":"shop"},"spec":{"initContainers":[{"name":"proxy","image":"envoy","restartPolicy":"Always"},{"name":"wait-for-db","image":"busybox"}],"containers":[{"name":"web","image":"nginx"}]},
  "status":{"phase":"Pending","initContainerStatuses":[{"name":"proxy","restartCount":0,"state":{"running":{}}},{"name":"wait-for-db","restartCount":0,"state":{"running":{}}}],
   "containerStatuses":[{"name":"web","restartCount":0,"state":{"waiting":{"reason":"PodInitializing"}}}]}}]}`
	f := &fake{answers: map[string]string{"get pods": waiting, "logs web-1 wait-for-db": "waiting for db:5432\n", "logs web-1 proxy": "listening\n"}}
	s, err := Collect(context.Background(), f, Options{AllNamespaces: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Logs) != 1 || s.Logs[0].Container != "wait-for-db" {
		t.Errorf("logs %+v", s.Logs)
	}
}

// slow is a kubectl whose every read takes a moment; it counts how many run at once and refuses two resources.
type slow struct {
	mu       sync.Mutex
	inFlight int
	most     int
}

func (s *slow) Run(_ context.Context, args ...string) ([]byte, error) {
	s.mu.Lock()
	s.inFlight++
	if s.inFlight > s.most {
		s.most = s.inFlight
	}
	s.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	s.mu.Lock()
	s.inFlight--
	s.mu.Unlock()
	if len(args) > 1 && (args[1] == "secrets" || slices.Contains(strings.Split(args[1], ","), "jobs.batch")) {
		return nil, &CommandError{Args: args, Message: "Error from server (Forbidden): " + args[1] + " is forbidden"}
	}
	if args[0] == "get" && strings.HasPrefix(args[3], "go-template=") {
		return nil, nil
	}
	return []byte(`{"items":[]}`), nil
}

// TestCollectReadsSeveralAtOnce holds the collector to running a few kubectl reads at a time, never more than
// maxParallel, and to a snapshot that does not depend on which finished first: gaps come out in the order of the reads.
func TestCollectReadsSeveralAtOnce(t *testing.T) {
	for i := 0; i < 20; i++ {
		r := &slow{}
		s, err := Collect(context.Background(), r, Options{Namespace: "shop"})
		if err != nil {
			t.Fatal(err)
		}
		if r.most < 2 || r.most > maxParallel {
			t.Fatalf("reads at once: %d; want 2 to %d", r.most, maxParallel)
		}
		if len(s.Gaps) != 2 || s.Gaps[0].Resource != "jobs.batch" || s.Gaps[1].Resource != "secrets" {
			t.Fatalf("gaps %+v", s.Gaps)
		}
	}
}

func TestCollectReadsCertManagerAndExternalSecretsWhenServed(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get certificates.cert-manager.io":            `{"items":[{"metadata":{"name":"shop-tls","namespace":"shop"},"spec":{"secretName":"shop-tls","dnsNames":["shop.example.com"],"issuerRef":{"name":"letsencrypt","kind":"ClusterIssuer"}},"status":{"conditions":[{"type":"Ready","status":"False","reason":"DoesNotExist","message":"Issuing certificate as Secret does not exist"}]}}]}`,
		"get issuers.cert-manager.io":                 `{"items":[{"metadata":{"name":"selfsigned","namespace":"shop"},"spec":{"selfSigned":{}},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`,
		"get clusterissuers.cert-manager.io":          `{"items":[{"metadata":{"name":"letsencrypt"},"spec":{"acme":{"server":"https://acme-v02.api.letsencrypt.org/directory"}}}]}`,
		"get externalsecrets.external-secrets.io":     `{"items":[{"metadata":{"name":"db","namespace":"shop"},"spec":{"secretStoreRef":{"name":"vault","kind":"SecretStore"},"target":{"name":"db-credentials"},"refreshInterval":"1h"}}]}`,
		"get secretstores.external-secrets.io":        `{"items":[{"metadata":{"name":"vault","namespace":"shop"},"spec":{"provider":{"vault":{"server":"https://vault.example.com"}}}}]}`,
		"get clustersecretstores.external-secrets.io": `{"items":[]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if c := s.Certificates; len(c) != 1 || c[0].Spec.SecretName != "shop-tls" || c[0].IssuerKind() != "ClusterIssuer" || c[0].Status.Conditions[0].Reason != "DoesNotExist" {
		t.Errorf("certificates %+v", c)
	}
	if len(s.Issuers) != 1 || len(s.ClusterIssuers) != 1 || s.ClusterIssuers[0].Metadata.Name != "letsencrypt" {
		t.Errorf("issuers %+v %+v", s.Issuers, s.ClusterIssuers)
	}
	if e := s.ExternalSecrets; len(e) != 1 || e[0].TargetName() != "db-credentials" || e[0].StoreKind() != "SecretStore" || len(s.SecretStores) != 1 {
		t.Errorf("external secrets %+v stores %+v", e, s.SecretStores)
	}
	// The issuers' and stores' specs are not kept: an ACME account, a vault address.
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), "acme") || strings.Contains(string(b), "vault.example.com") {
		t.Errorf("provider spec kept: %s", b)
	}

	// A cluster without either operator: nothing read, and no gap reported.
	notServed := errors.New(`error: the server doesn't have a resource type "certificates"`)
	f = &fake{errs: map[string]error{}}
	for _, r := range []string{"certificates.cert-manager.io", "issuers.cert-manager.io", "clusterissuers.cert-manager.io",
		"externalsecrets.external-secrets.io", "secretstores.external-secrets.io", "clustersecretstores.external-secrets.io"} {
		f.errs["get "+r] = notServed
	}
	if s, _ = Collect(context.Background(), f, Options{Namespace: "shop"}); len(s.Gaps) != 0 {
		t.Errorf("gaps %+v", s.Gaps)
	}
	// Served, but forbidden: a gap.
	f = &fake{errs: map[string]error{"get externalsecrets.external-secrets.io": errors.New(`Error from server (Forbidden): externalsecrets.external-secrets.io is forbidden`)}}
	if s, _ = Collect(context.Background(), f, Options{Namespace: "shop"}); len(s.Gaps) != 1 || s.Gaps[0].Resource != "externalsecrets.external-secrets.io" {
		t.Errorf("gaps %+v", s.Gaps)
	}
}

func TestCollectReadsTheGatewayAPIWhenTheClusterServesIt(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get gateways.gateway.networking.k8s.io":           `{"items":[{"metadata":{"name":"public","namespace":"shop"},"spec":{"gatewayClassName":"envoy","listeners":[{"name":"http","port":80,"protocol":"HTTP"}]}}]}`,
		"get gatewayclasses.gateway.networking.k8s.io":     `{"items":[{"metadata":{"name":"envoy"},"spec":{"controllerName":"gateway.envoyproxy.io/gatewayclass-controller"}}]}`,
		"get httproutes.gateway.networking.k8s.io":         `{"items":[{"metadata":{"name":"shop","namespace":"shop"},"spec":{"parentRefs":[{"name":"public"}],"rules":[{"backendRefs":[{"name":"storefront","port":80}]}]}}]}`,
		"get grpcroutes.gateway.networking.k8s.io":         `{"items":[{"metadata":{"name":"orders","namespace":"shop"},"spec":{"parentRefs":[{"name":"public"}]}}]}`,
		"get referencegrants.gateway.networking.k8s.io":    `{"items":[{"metadata":{"name":"from-web","namespace":"shop"},"spec":{"from":[{"group":"gateway.networking.k8s.io","kind":"HTTPRoute","namespace":"web"}],"to":[{"group":"","kind":"Service"}]}}]}`,
		"get backendtlspolicies.gateway.networking.k8s.io": `{"items":[{"metadata":{"name":"auth-tls","namespace":"shop"},"spec":{"targetRefs":[{"group":"","kind":"Service","name":"auth"}],"validation":{"caCertificateRefs":[{"group":"","kind":"ConfigMap","name":"auth-ca"}],"hostname":"auth.shop.svc"}}}]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Gateways) != 1 || s.Gateways[0].Spec.Listeners[0].Name != "http" || len(s.GatewayClasses) != 1 {
		t.Errorf("gateways %+v classes %+v", s.Gateways, s.GatewayClasses)
	}
	if len(s.ReferenceGrants) != 1 || s.ReferenceGrants[0].Spec.From[0].Namespace != "web" {
		t.Errorf("reference grants %+v", s.ReferenceGrants)
	}
	if b := s.BackendTLSPolicies; len(b) != 1 || b[0].Spec.TargetRefs[0].Name != "auth" || b[0].Spec.Validation.CACertificateRefs[0].Name != "auth-ca" {
		t.Errorf("backend TLS policies %+v", b)
	}
	if len(s.Routes) != 2 || s.Routes[0].Kind != "HTTPRoute" || s.Routes[1].Kind != "GRPCRoute" || *s.Routes[0].Spec.Rules[0].BackendRefs[0].Port != 80 {
		t.Errorf("routes %+v", s.Routes)
	}

	// A cluster without the Gateway API: nothing read, and no gap reported.
	notServed := errors.New(`kubectl: error: the server doesn't have a resource type "gateways"`)
	f = &fake{errs: map[string]error{
		"get gateways.gateway.networking.k8s.io": notServed, "get gatewayclasses.gateway.networking.k8s.io": notServed,
		"get httproutes.gateway.networking.k8s.io": notServed, "get grpcroutes.gateway.networking.k8s.io": notServed,
		"get referencegrants.gateway.networking.k8s.io": notServed, "get backendtlspolicies.gateway.networking.k8s.io": notServed,
	}}
	s, err = Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Gaps) != 0 || len(s.Gateways)+len(s.Routes)+len(s.GatewayClasses) != 0 {
		t.Errorf("gaps %+v", s.Gaps)
	}

	// Served, but forbidden: a gap, as for any other resource.
	f = &fake{errs: map[string]error{"get httproutes.gateway.networking.k8s.io": errors.New(`Error from server (Forbidden): httproutes.gateway.networking.k8s.io is forbidden`)}}
	s, _ = Collect(context.Background(), f, Options{Namespace: "shop"})
	if len(s.Gaps) != 1 || s.Gaps[0].Resource != "httproutes.gateway.networking.k8s.io" {
		t.Errorf("gaps %+v", s.Gaps)
	}
}

func TestCollectReadsDynamicResourceAllocationWhenTheClusterServesIt(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get deviceclasses.resource.k8s.io":          `{"items":[{"metadata":{"name":"gpu.example.com"},"spec":{"selectors":[{"cel":{"expression":"device.driver == 'gpu.example.com'"}}]}}]}`,
		"get resourceclaims.resource.k8s.io":         `{"items":[{"metadata":{"name":"train-gpu","namespace":"shop"},"spec":{"devices":{"requests":[{"name":"gpu","exactly":{"deviceClassName":"gpu.example.com","count":2}}]}}}]}`,
		"get resourceclaimtemplates.resource.k8s.io": `{"items":[{"metadata":{"name":"one-gpu","namespace":"shop"},"spec":{"spec":{"devices":{"requests":[{"name":"gpu","deviceClassName":"gpu.example.com"}]}}}}]}`,
		"get resourceslices.resource.k8s.io":         `{"items":[{"metadata":{"name":"node-1-gpu"},"spec":{"driver":"gpu.example.com","nodeName":"node-1","pool":{"name":"node-1"},"devices":[{"name":"gpu-0","attributes":{"model":{"string":"L4"}}}]}}]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.ResourceAllocationRead || len(s.DeviceClasses) != 1 || len(s.ResourceSlices) != 1 || s.ResourceSlices[0].Spec.Devices[0].Name != "gpu-0" {
		t.Errorf("read %v classes %+v slices %+v", s.ResourceAllocationRead, s.DeviceClasses, s.ResourceSlices)
	}
	// Of a slice, the driver, its nodes and the device names are kept, as the README says; not the attributes.
	if b, _ := json.Marshal(s.ResourceSlices); strings.Contains(string(b), "attributes") || strings.Contains(string(b), "L4") {
		t.Errorf("slice keeps more than it should: %s", b)
	}
	readme, _ := os.ReadFile("../../README.md")
	if !strings.Contains(strings.Join(strings.Fields(string(readme)), " "), "ResourceSlices in the cluster, keeping of each slice its driver, nodes and device names") {
		t.Error("README should say what is read of ResourceSlices")
	}
	// A v1 request and a v1beta1 one read alike.
	if a := s.ResourceClaims[0].Spec.Devices.Requests[0].Alternatives(); len(a) != 1 || a[0].DeviceClassName != "gpu.example.com" || a[0].Count != 2 {
		t.Errorf("claim %+v", a)
	}
	if a := s.ResourceClaimTemplates[0].Spec.Spec.Devices.Requests[0].Alternatives(); len(a) != 1 || a[0].DeviceClassName != "gpu.example.com" {
		t.Errorf("template %+v", a)
	}

	// A cluster that does not serve the API: nothing read, no gap, and the snapshot says so.
	notServed := errors.New(`kubectl: error: the server doesn't have a resource type "deviceclasses"`)
	f = &fake{errs: map[string]error{"get deviceclasses.resource.k8s.io": notServed}}
	s, err = Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if s.ResourceAllocationRead || len(s.Gaps) != 0 {
		t.Errorf("read %v gaps %+v", s.ResourceAllocationRead, s.Gaps)
	}
	for _, c := range f.calls {
		if c[0] == "get" && strings.HasSuffix(c[1], ".resource.k8s.io") && c[1] != "deviceclasses.resource.k8s.io" {
			t.Errorf("read %v from a cluster without the API", c)
		}
	}

	// Served, but claims are forbidden: a gap.
	f = &fake{errs: map[string]error{"get resourceclaims.resource.k8s.io": errors.New(`Error from server (Forbidden): resourceclaims.resource.k8s.io is forbidden`)}}
	s, _ = Collect(context.Background(), f, Options{Namespace: "shop"})
	if !s.ResourceAllocationRead || len(s.Gaps) != 1 || s.Gaps[0].Resource != "resourceclaims.resource.k8s.io" {
		t.Errorf("gaps %+v", s.Gaps)
	}
}

func TestCollectReadsRuntimeClassesAndTheirScheduling(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get runtimeclasses.node.k8s.io": `{"items":[{"metadata":{"name":"gvisor"},"handler":"runsc","scheduling":{"nodeSelector":{"sandbox":"gvisor"},"tolerations":[{"key":"sandbox","operator":"Exists"}]}}]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.RuntimeClasses) != 1 || s.RuntimeClasses[0].Handler != "runsc" || s.RuntimeClasses[0].Scheduling.NodeSelector["sandbox"] != "gvisor" {
		t.Errorf("runtime classes %+v", s.RuntimeClasses)
	}
}

func TestCollectReadsPriorityClasses(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get priorityclasses.scheduling.k8s.io": `{"items":[{"metadata":{"name":"high-priority"},"value":100000,"description":"for checkout"}]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.PriorityClasses) != 1 || s.PriorityClasses[0].Metadata.Name != "high-priority" || s.PriorityClasses[0].Value != 100000 {
		t.Errorf("priority classes %+v", s.PriorityClasses)
	}
}

func TestCollectReadsKueuesLocalQueuesAndWhetherKueueIsServed(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get localqueues.kueue.x-k8s.io": `{"items":[{"metadata":{"name":"team-a","namespace":"shop"},"spec":{"clusterQueue":"gpus"}}]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if s.KueueAPI != "served" || len(s.LocalQueues) != 1 || s.LocalQueues[0].Spec.ClusterQueue != "gpus" {
		t.Errorf("%q %+v", s.KueueAPI, s.LocalQueues)
	}
	// Kueue's Workloads of the namespace, and the cluster's ClusterQueues and ResourceFlavors.
	f.answers["get workloads.kueue.x-k8s.io"] = `{"items":[{"metadata":{"name":"job-train-0a1b2","namespace":"shop","ownerReferences":[{"kind":"Job","name":"train","controller":true}]},
		"spec":{"queueName":"team-a","podSets":[{"name":"main","count":2}]},
		"status":{"conditions":[{"type":"QuotaReserved","status":"False","reason":"Misconfigured","message":"ClusterQueue gpus doesn't exist"}]}}]}`
	f.answers["get clusterqueues.kueue.x-k8s.io"] = `{"items":[{"metadata":{"name":"cpus"},
		"spec":{"namespaceSelector":{},"stopPolicy":"Hold","cohortName":"all","admissionChecksStrategy":{"admissionChecks":[{"name":"scale-up"}]},"admissionChecks":["scale-up","budget"],"resourceGroups":[{"coveredResources":["cpu"],"flavors":[{"name":"default","resources":[{"name":"cpu","nominalQuota":"8"}]}]}]},
		"status":{"conditions":[{"type":"Active","status":"False","reason":"Stopped","message":"Can't admit new workloads: is stopped."}],"pendingWorkloads":3}}]}`
	f.answers["get resourceflavors.kueue.x-k8s.io"] = `{"items":[{"metadata":{"name":"default"},"spec":{"nodeLabels":{"pool":"gpu"},"nodeTaints":[{"key":"gpu","value":"true","effect":"NoSchedule"}]}}]}`
	f.answers["get admissionchecks.kueue.x-k8s.io"] = `{"items":[{"metadata":{"name":"scale-up"},"spec":{"controllerName":"kueue.x-k8s.io/provisioning-request","parameters":{"apiGroup":"kueue.x-k8s.io","kind":"ProvisioningRequestConfig","name":"gpu-nodes"}},
		"status":{"conditions":[{"type":"Active","status":"False","reason":"BadParametersRef","message":"missing parameters"}]}}]}`
	if s, err = Collect(context.Background(), f, Options{Namespace: "shop"}); err != nil {
		t.Fatal(err)
	}
	if ac := s.AdmissionChecks; len(ac) != 1 || ac[0].Spec.ControllerName != "kueue.x-k8s.io/provisioning-request" || ac[0].Spec.Parameters.Name != "gpu-nodes" || ac[0].Status.Conditions[0].Status != "False" {
		t.Errorf("admission checks %+v", ac)
	}
	if len(s.QueuedWorkloads) != 1 || len(s.ClusterQueues) != 1 || len(s.ResourceFlavors) != 1 || len(s.Gaps) != 0 {
		t.Fatalf("%+v %+v %+v %+v", s.QueuedWorkloads, s.ClusterQueues, s.ResourceFlavors, s.Gaps)
	}
	w, cq, rf := s.QueuedWorkloads[0], s.ClusterQueues[0], s.ResourceFlavors[0]
	if o, ok := w.Owner(); !ok || o.Kind != "Job" || o.Name != "train" || w.Spec.QueueName != "team-a" || w.Spec.PodSets[0].Count != 2 || w.Status.Conditions[0].Reason != "Misconfigured" {
		t.Errorf("workload %+v", w)
	}
	if cq.Spec.NamespaceSelector == nil || cq.Spec.StopPolicy != "Hold" || cq.Spec.CohortName != "all" || cq.Spec.ResourceGroups[0].Flavors[0].Resources[0].NominalQuota != "8" || cq.Status.PendingWorkloads != 3 {
		t.Errorf("cluster queue %+v", cq)
	}
	if got := cq.CheckNames(); len(got) != 2 || got[0] != "scale-up" || got[1] != "budget" {
		t.Errorf("check names %v", got)
	}
	if rf.Spec.NodeLabels["pool"] != "gpu" || rf.Spec.NodeTaints[0].Effect != "NoSchedule" {
		t.Errorf("flavor %+v", rf)
	}
	// ClusterQueues the user may not read are a gap, and the rest is still read.
	f.errs = map[string]error{"get clusterqueues.kueue.x-k8s.io": errors.New(`Error from server (Forbidden): clusterqueues.kueue.x-k8s.io is forbidden`)}
	if s, _ = Collect(context.Background(), f, Options{Namespace: "shop"}); len(s.Gaps) != 1 || s.Gaps[0].Resource != "clusterqueues.kueue.x-k8s.io" || len(s.QueuedWorkloads) != 1 || len(s.ResourceFlavors) != 1 {
		t.Errorf("%+v", s.Gaps)
	}
	// No Kueue: noted, and no gap.
	f = &fake{errs: map[string]error{"get localqueues.kueue.x-k8s.io": errors.New(`kubectl: error: the server doesn't have a resource type "localqueues"`)}}
	if s, _ = Collect(context.Background(), f, Options{Namespace: "shop"}); s.KueueAPI != "absent" || len(s.Gaps) != 0 {
		t.Errorf("%q %+v", s.KueueAPI, s.Gaps)
	}
	// Forbidden: a gap, and nothing known.
	f = &fake{errs: map[string]error{"get localqueues.kueue.x-k8s.io": errors.New(`Error from server (Forbidden): localqueues.kueue.x-k8s.io is forbidden`)}}
	if s, _ = Collect(context.Background(), f, Options{Namespace: "shop"}); s.KueueAPI != "" || len(s.Gaps) != 1 {
		t.Errorf("%q %+v", s.KueueAPI, s.Gaps)
	}
}

func TestCollectReadsKEDAsObjects(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get scaledobjects.keda.sh": `{"items":[{"metadata":{"name":"worker","namespace":"shop","annotations":{"autoscaling.keda.sh/paused-replicas":"0"}},
			"spec":{"scaleTargetRef":{"name":"worker","envSourceContainerName":"app"},"minReplicaCount":0,"maxReplicaCount":5,"fallback":{"failureThreshold":3,"replicas":2},
				"triggers":[{"type":"redis","name":"backlog","metadata":{"address":"redis.shop.svc:6379","listName":"jobs","passwordFromEnv":"REDIS_PASSWORD"},"authenticationRef":{"name":"redis-auth"}}]},
			"status":{"hpaName":"keda-hpa-worker","pausedReplicaCount":0,"health":{"s0-redis-jobs":{"numberOfFailures":4,"status":"Failing"}},
				"conditions":[{"type":"Ready","status":"False","reason":"TriggerError","message":"Triggers defined in ScaledObject are not working correctly"}]}}]}`,
		"get scaledjobs.keda.sh": `{"items":[{"metadata":{"name":"resize","namespace":"shop"},
			"spec":{"jobTargetRef":{"template":{"spec":{"containers":[{"name":"resize","image":"resize:1"}]}}},"maxReplicaCount":10,
				"triggers":[{"type":"rabbitmq","metadata":{"queueName":"images"},"authenticationRef":{"name":"amqp","kind":"ClusterTriggerAuthentication"}}]},
			"status":{"conditions":[{"type":"Ready","status":"True","reason":"ScaledJobReady"}]}}]}`,
		"get triggerauthentications.keda.sh": `{"items":[{"metadata":{"name":"redis-auth","namespace":"shop"},
			"spec":{"secretTargetRef":[{"parameter":"password","name":"redis","key":"password"}],"env":[{"parameter":"username","name":"REDIS_USER","containerName":"app"}]}}]}`,
		"get clustertriggerauthentications.keda.sh": `{"items":[{"metadata":{"name":"amqp"},"spec":{"podIdentity":{"provider":"aws"}}}]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.ScaledObjects) != 1 || len(s.ScaledJobs) != 1 || len(s.TriggerAuthentications) != 1 || len(s.ClusterTriggerAuthentications) != 1 || len(s.Gaps) != 0 {
		t.Fatalf("%+v %+v %+v %+v %+v", s.ScaledObjects, s.ScaledJobs, s.TriggerAuthentications, s.ClusterTriggerAuthentications, s.Gaps)
	}
	so, sj, ta, cta := s.ScaledObjects[0], s.ScaledJobs[0], s.TriggerAuthentications[0], s.ClusterTriggerAuthentications[0]
	if so.TargetKind() != "Deployment" || so.Spec.ScaleTargetRef.EnvSourceContainerName != "app" || so.Min() != 0 || so.Max() != 5 || so.Spec.Fallback.Replicas != 2 ||
		so.Status.HPAName != "keda-hpa-worker" || *so.Status.PausedReplicaCount != 0 || so.Status.Health["s0-redis-jobs"].Status != "Failing" || so.Status.Conditions[0].Reason != "TriggerError" {
		t.Errorf("scaled object %+v", so)
	}
	if tr := so.Spec.Triggers[0]; tr.Type != "redis" || tr.Name != "backlog" || tr.Metadata["passwordFromEnv"] != "REDIS_PASSWORD" || tr.AuthKind() != "TriggerAuthentication" || tr.AuthName() != "redis-auth" {
		t.Errorf("trigger %+v", tr)
	}
	if tr := sj.Spec.Triggers[0]; sj.Spec.JobTargetRef.Template.Spec.Containers[0].Name != "resize" || *sj.Spec.MaxReplicaCount != 10 || tr.AuthKind() != "ClusterTriggerAuthentication" || tr.AuthName() != "amqp" {
		t.Errorf("scaled job %+v", sj)
	}
	if ta.Spec.SecretTargetRef[0].Key != "password" || ta.Spec.Env[0].ContainerName != "app" || cta.Spec.PodIdentity.Provider != "aws" {
		t.Errorf("trigger authentications %+v %+v", ta, cta)
	}
	// A ScaledObject that names no bounds scales between KEDA's defaults, and a trigger without a reference has no
	// authentication.
	var bare kube.ScaledObject
	if bare.Min() != 0 || bare.Max() != 100 || (kube.ScaleTrigger{}).AuthKind() != "" || (kube.ScaleTrigger{}).AuthName() != "" {
		t.Errorf("defaults %d %d", bare.Min(), bare.Max())
	}
	// No KEDA: nothing read, and no gap.
	f = &fake{errs: map[string]error{}}
	for _, r := range []string{"scaledobjects", "scaledjobs", "triggerauthentications", "clustertriggerauthentications"} {
		f.errs["get "+r+".keda.sh"] = errors.New(`error: the server doesn't have a resource type "` + r + `"`)
	}
	if s, _ = Collect(context.Background(), f, Options{Namespace: "shop"}); len(s.Gaps) != 0 || len(s.ScaledObjects) != 0 {
		t.Errorf("%+v", s.Gaps)
	}
	// ScaledObjects the user may not read are a gap.
	f = &fake{errs: map[string]error{"get scaledobjects.keda.sh": errors.New(`Error from server (Forbidden): scaledobjects.keda.sh is forbidden`)}}
	if s, _ = Collect(context.Background(), f, Options{Namespace: "shop"}); len(s.Gaps) != 1 || s.Gaps[0].Resource != "scaledobjects.keda.sh" {
		t.Errorf("%+v", s.Gaps)
	}
}

func TestCollectReadsThePrometheusOperatorsObjects(t *testing.T) {
	f := &fake{answers: map[string]string{
		"get prometheuses.monitoring.coreos.com": `{"items":[{"metadata":{"name":"k8s","namespace":"monitoring","labels":{"team":"platform"},"annotations":{"owner":"sre"}},
			"spec":{"serviceAccountName":"prometheus-k8s","serviceMonitorSelector":{"matchLabels":{"release":"prom"}},"serviceMonitorNamespaceSelector":{},
				"ruleSelector":{"matchLabels":{"role":"alert-rules"}},"scrapeClasses":[{"name":"mtls","default":true}],
				"alerting":{"alertmanagers":[{"namespace":"monitoring","name":"alertmanager-main","port":"web"}]}},
			"status":{"availableReplicas":1,"conditions":[{"type":"Reconciled","status":"True"}]}}]}`,
		"get servicemonitors.monitoring.coreos.com": `{"items":[{"metadata":{"name":"web","namespace":"shop","labels":{"release":"prom"}},
			"spec":{"selector":{"matchLabels":{"app":"web"}},"namespaceSelector":{"matchNames":["shop"]},"endpoints":[{"port":"metrics","path":"/metrics","authorization":{"credentials":{"name":"scrape","key":"token"}}}]}}]}`,
		"get podmonitors.monitoring.coreos.com": `{"items":[{"metadata":{"name":"worker","namespace":"shop"},
			"spec":{"selector":{"matchLabels":{"app":"worker"}},"podMetricsEndpoints":[{"port":"metrics"},{"portNumber":9100}]}}]}`,
		"get prometheusrules.monitoring.coreos.com": `{"items":[{"metadata":{"name":"web","namespace":"shop","labels":{"role":"alert-rules"}},
			"spec":{"groups":[{"name":"web","rules":[{"alert":"WebDown","expr":"up{job=\"web\"} == 0","for":"5m"},{"record":"one","expr":1}]}]}}]}`,
	}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if s.MonitoringAPI != "served" || !s.MonitoringWide || len(s.Prometheuses) != 1 || len(s.ServiceMonitors) != 1 || len(s.PodMonitors) != 1 || len(s.PrometheusRules) != 1 || len(s.Gaps) != 0 {
		t.Fatalf("%q %v %+v", s.MonitoringAPI, s.MonitoringWide, s.Gaps)
	}
	p, sm, pm, pr := s.Prometheuses[0], s.ServiceMonitors[0], s.PodMonitors[0], s.PrometheusRules[0]
	if p.ServiceAccount() != "prometheus-k8s" || !p.SelectsServiceMonitor(sm.Metadata.Labels, "shop", nil) || p.SelectsPodMonitor(pm.Metadata.Labels, "shop", nil) ||
		!p.Spec.ScrapeClasses[0].Default || p.Spec.Alerting.Alertmanagers[0].Port.Str != "web" || p.Status.AvailableReplicas != 1 {
		t.Errorf("prometheus %+v", p)
	}
	// A Prometheus of another namespace is kept by name and by what it selects, not by its labels and annotations.
	if p.Metadata.Namespace != "monitoring" || len(p.Metadata.Labels) != 0 || len(p.Metadata.Annotations) != 0 {
		t.Errorf("prometheus metadata %+v", p.Metadata)
	}
	if e := sm.Spec.Endpoints[0]; e.Port != "metrics" || e.Authorization.Credentials.Key != "token" || !sm.Spec.NamespaceSelector.LooksInNamespace("monitoring", "shop") {
		t.Errorf("service monitor %+v", sm)
	}
	if e := pm.Spec.PodMetricsEndpoints; e[0].Port != "metrics" || e[1].PortNumber != 9100 {
		t.Errorf("pod monitor %+v", pm)
	}
	if g := pr.Spec.Groups[0]; g.Rules[0].Alert != "WebDown" || g.Rules[0].For != "5m" || g.Rules[1].Record != "one" || g.Rules[1].Expr.Int != 1 {
		t.Errorf("rule %+v", pr)
	}
	readme, _ := os.ReadFile("../../README.md")
	if !strings.Contains(string(readme), "the Prometheus objects\nof every namespace, the one namespaced kind it reads outside the namespace asked for") || !strings.Contains(string(readme), "only its name, its namespace and its spec and conditions are kept") {
		t.Error("README should say that the Prometheus objects of every namespace are read, and what is kept of them")
	}
	// The Prometheus objects are the one namespaced kind read in every namespace; the monitors and rules are read
	// where asked.
	for _, c := range f.calls {
		if c[0] != "get" || !strings.HasSuffix(c[1], ".monitoring.coreos.com") {
			continue
		}
		if wide := c[len(c)-1] == "-A"; wide != (c[1] == "prometheuses.monitoring.coreos.com") {
			t.Errorf("read in the wrong scope: %v", c)
		}
	}
	// No operator: one read to learn it, nothing more, and no gap.
	f = &fake{errs: map[string]error{"get prometheuses.monitoring.coreos.com": errors.New(`error: the server doesn't have a resource type "prometheuses"`)}}
	if s, _ = Collect(context.Background(), f, Options{Namespace: "shop"}); s.MonitoringAPI != "absent" || len(s.Gaps) != 0 {
		t.Errorf("%q %+v", s.MonitoringAPI, s.Gaps)
	}
	for _, c := range f.calls {
		if c[0] == "get" && strings.HasSuffix(c[1], ".monitoring.coreos.com") && c[1] != "prometheuses.monitoring.coreos.com" {
			t.Errorf("read on a cluster without the operator: %v", c)
		}
	}
	// A user who may not list the Prometheus objects of every namespace: a gap, those of the namespace asked for,
	// and the snapshot says the others were not read.
	scoped := &fakeScoped{fake: fake{answers: map[string]string{"get prometheuses.monitoring.coreos.com": `{"items":[{"metadata":{"name":"own","namespace":"shop"},"spec":{}}]}`}}}
	if s, _ = Collect(context.Background(), scoped, Options{Namespace: "shop"}); s.MonitoringAPI != "served" || s.MonitoringWide || len(s.Prometheuses) != 1 || len(s.Gaps) != 1 || s.Gaps[0].Resource != "prometheuses.monitoring.coreos.com" {
		t.Errorf("%q %v %+v %+v", s.MonitoringAPI, s.MonitoringWide, s.Prometheuses, s.Gaps)
	}
}

// fakeScoped refuses the Prometheus objects of every namespace, as a Role in one namespace does.
type fakeScoped struct{ fake }

func (f *fakeScoped) Run(ctx context.Context, args ...string) ([]byte, error) {
	if len(args) > 1 && args[1] == "prometheuses.monitoring.coreos.com" && args[len(args)-1] == "-A" {
		return nil, &CommandError{Message: `Error from server (Forbidden): prometheuses.monitoring.coreos.com is forbidden: User "dev" cannot list resource "prometheuses" at the cluster scope`}
	}
	return f.fake.Run(ctx, args...)
}

func TestCollectReadsWhatRBACGrantsThePrometheusAccounts(t *testing.T) {
	answers := map[string]string{
		"get prometheuses.monitoring.coreos.com":    `{"items":[{"metadata":{"name":"k8s","namespace":"monitoring"},"spec":{"serviceAccountName":"prometheus-k8s","serviceMonitorSelector":{}}}]}`,
		"get servicemonitors.monitoring.coreos.com": `{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"selector":{},"endpoints":[{"port":"metrics"}]}}]}`,
		"get rolebindings.rbac.authorization.k8s.io": `{"items":[
			{"metadata":{"name":"prom-view","namespace":"shop"},"roleRef":{"kind":"ClusterRole","name":"view"},"subjects":[{"kind":"ServiceAccount","name":"prometheus-k8s","namespace":"monitoring"}]},
			{"metadata":{"name":"ci-edit","namespace":"shop"},"roleRef":{"kind":"ClusterRole","name":"edit"},"subjects":[{"kind":"ServiceAccount","name":"ci"}]}]}`,
		"get clusterrolebindings.rbac.authorization.k8s.io": `{"items":[
			{"metadata":{"name":"prometheus-k8s"},"roleRef":{"kind":"ClusterRole","name":"prometheus-k8s"},"subjects":[{"kind":"ServiceAccount","name":"prometheus-k8s","namespace":"monitoring"}]},
			{"metadata":{"name":"cluster-admins"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"User","name":"alice@example.com"}]},
			{"metadata":{"name":"system:basic-user"},"roleRef":{"kind":"ClusterRole","name":"system:basic-user"},"subjects":[{"kind":"Group","name":"system:authenticated"}]},
			{"metadata":{"name":"other-prom"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"ServiceAccount","name":"prometheus-k8s","namespace":"staging"}]}]}`,
		"get clusterroles.rbac.authorization.k8s.io": `{"items":[
			{"metadata":{"name":"prometheus-k8s","labels":{"app":"prometheus"}},"rules":[{"apiGroups":[""],"resources":["nodes/metrics"],"verbs":["get"]},{"nonResourceURLs":["/metrics"],"verbs":["get"]}]},
			{"metadata":{"name":"system:basic-user"},"rules":[{"apiGroups":["authorization.k8s.io"],"resources":["selfsubjectaccessreviews"],"verbs":["create"]}]},
			{"metadata":{"name":"view"},"rules":[{"apiGroups":[""],"resources":["pods","services","endpoints"],"verbs":["get","list","watch"]}]}]}`,
	}
	f := &fake{answers: answers}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	a := s.PrometheusAccess
	if a == nil || len(a.Grants) != 2 || a.Grants[0].Binding != "prometheus-k8s" || a.Grants[0].ClusterRole != "prometheus-k8s" || a.Grants[1].Subject.Name != "system:authenticated" {
		t.Fatalf("grants %+v", a)
	}
	// Bindings that name other people and other accounts are not kept: a snapshot is shared.
	b, _ := json.Marshal(s)
	for _, leak := range []string{"alice@example.com", "cluster-admins", "other-prom"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("%q kept in the snapshot", leak)
		}
	}
	if len(a.Roles) != 3 || a.Roles[0].Rules[0].Resources[0] != "nodes/metrics" || len(a.Roles[0].Metadata.Labels) != 0 {
		t.Errorf("roles %+v", a.Roles)
	}
	// The ClusterRoles are asked for by name: those the bindings grant the accounts, cluster-wide or through a
	// RoleBinding of the namespace, and no others.
	var asked []string
	for _, c := range f.calls {
		if c[0] == "get" && c[1] == "clusterroles.rbac.authorization.k8s.io" && len(c) > 4 {
			asked = c[2 : len(c)-3]
		}
	}
	if strings.Join(asked, " ") != "prometheus-k8s system:basic-user view" {
		t.Errorf("asked for %v", asked)
	}
	// Pods that ask by annotation are reason enough without a monitor: whether a Prometheus with scrape jobs of
	// its own may list them decides whether it could be reading the annotations.
	saved := answers["get servicemonitors.monitoring.coreos.com"]
	delete(answers, "get servicemonitors.monitoring.coreos.com")
	answers["get pods"] = `{"items":[{"metadata":{"name":"web-1","namespace":"shop","annotations":{"prometheus.io/scrape":"true"}},"spec":{"containers":[{"name":"web","image":"nginx"}]},"status":{"phase":"Running"}}]}`
	f = &fake{answers: answers}
	if s, err = Collect(context.Background(), f, Options{Namespace: "shop"}); err != nil || s.PrometheusAccess == nil {
		t.Fatalf("pods that ask: %v %+v", err, s.PrometheusAccess)
	}
	delete(answers, "get pods")
	answers["get servicemonitors.monitoring.coreos.com"] = saved
	// No monitor to judge: nothing more is read.
	delete(answers, "get servicemonitors.monitoring.coreos.com")
	f = &fake{answers: answers}
	if s, err = Collect(context.Background(), f, Options{Namespace: "shop"}); err != nil || s.PrometheusAccess != nil {
		t.Fatalf("%v %+v", err, s.PrometheusAccess)
	}
	for _, c := range f.calls {
		if c[1] == "clusterrolebindings.rbac.authorization.k8s.io" {
			t.Errorf("read without a monitor: %v", c)
		}
	}
	// A user who may not list ClusterRoleBindings gets a gap, and no claim about what Prometheus may do.
	answers["get servicemonitors.monitoring.coreos.com"] = `{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"selector":{}}}]}`
	f = &fake{answers: answers, errs: map[string]error{"get clusterrolebindings.rbac.authorization.k8s.io": errors.New(`Error from server (Forbidden): clusterrolebindings.rbac.authorization.k8s.io is forbidden: User "dev" cannot list resource`)}}
	if s, err = Collect(context.Background(), f, Options{Namespace: "shop"}); err != nil || s.PrometheusAccess != nil || len(s.Gaps) != 1 || s.Gaps[0].Resource != "clusterrolebindings.rbac.authorization.k8s.io" {
		t.Fatalf("%v %+v %+v", err, s.PrometheusAccess, s.Gaps)
	}
	readme, _ := os.ReadFile("../../README.md")
	if !strings.Contains(string(readme), "the ClusterRoleBindings that name a Prometheus's ServiceAccount") {
		t.Error("README should say that ClusterRoleBindings are read, and which are kept")
	}
}

func TestCollectReadsTheMonitorsThatLookInFromOutside(t *testing.T) {
	annotated := `{"items":[{"metadata":{"name":"web-1","namespace":"shop","annotations":{"prometheus.io/scrape":"true"}},"spec":{"containers":[{"name":"web","image":"nginx"}]},"status":{"phase":"Running"}}]}`
	answers := map[string]string{
		"get pods":                               annotated,
		"get prometheuses.monitoring.coreos.com": `{"items":[{"metadata":{"name":"k8s","namespace":"monitoring"},"spec":{"serviceMonitorSelector":{}}}]}`,
		"get servicemonitors.monitoring.coreos.com": `{"items":[
			{"metadata":{"name":"everything","namespace":"monitoring","labels":{"release":"prom"},"annotations":{"owner":"sre"}},"spec":{"selector":{"matchLabels":{"metrics":"yes"}},"namespaceSelector":{"any":true},
			 "endpoints":[{"port":"metrics","basicAuth":{"username":{"name":"fleet-login","key":"user"}}}]}},
			{"metadata":{"name":"shop-and-pay","namespace":"monitoring"},"spec":{"selector":{},"namespaceSelector":{"matchNames":["pay","shop"]}}},
			{"metadata":{"name":"pay-only","namespace":"pay"},"spec":{"selector":{}}},
			{"metadata":{"name":"local","namespace":"shop"},"spec":{"selector":{}}}]}`,
		"get podmonitors.monitoring.coreos.com": `{"items":[{"metadata":{"name":"agents","namespace":"monitoring"},"spec":{"selector":{},"namespaceSelector":{"any":true},"podMetricsEndpoints":[{"port":"metrics"}]}}]}`,
	}
	f := &fake{answers: answers}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.OutsideMonitorsRead || len(s.OutsideServiceMonitors) != 2 || len(s.OutsidePodMonitors) != 1 {
		t.Fatalf("%v %+v %+v", s.OutsideMonitorsRead, s.OutsideServiceMonitors, s.OutsidePodMonitors)
	}
	// Kept: who it is, what it selects, where it looks. Not kept: how it scrapes, and with what.
	m := s.OutsideServiceMonitors[0]
	if m.Metadata.Name != "everything" || m.Metadata.Labels["release"] != "prom" || m.Spec.Selector.MatchLabels["metrics"] != "yes" || !m.Spec.NamespaceSelector.Any ||
		len(m.Spec.Endpoints) != 0 || len(m.Metadata.Annotations) != 0 || s.OutsideServiceMonitors[1].Metadata.Name != "shop-and-pay" || len(s.OutsidePodMonitors[0].Spec.PodMetricsEndpoints) != 0 {
		t.Errorf("kept %+v", s.OutsideServiceMonitors)
	}
	if b, _ := json.Marshal(s.OutsideServiceMonitors); strings.Contains(string(b), "fleet-login") || strings.Contains(string(b), "pay-only") {
		t.Errorf("kept too much: %s", b)
	}
	// No pod asks by annotation: the monitors of other namespaces are not read at all.
	answers["get pods"] = strings.Replace(annotated, `"prometheus.io/scrape":"true"`, `"team":"shop"`, 1)
	f = &fake{answers: answers}
	if s, err = Collect(context.Background(), f, Options{Namespace: "shop"}); err != nil || s.OutsideMonitorsRead {
		t.Fatalf("%v %v", err, s.OutsideMonitorsRead)
	}
	for _, c := range f.calls {
		if (c[1] == "servicemonitors.monitoring.coreos.com" || c[1] == "podmonitors.monitoring.coreos.com") && c[len(c)-1] == "-A" {
			t.Errorf("read without a pod that asks: %v", c)
		}
	}
	readme, _ := os.ReadFile("../../README.md")
	if !strings.Contains(string(readme), "the monitors of other namespaces that look into this one") {
		t.Error("README should say that monitors of other namespaces are read, when, and what is kept")
	}
}

// cutOff is a read that is stopped, by Ctrl-C or the collector's own time limit, once it has reached the logs:
// kubectl is killed, as exec.CommandContext does.
type cutOff struct {
	*fake
	stop context.CancelFunc
}

func (c *cutOff) Run(ctx context.Context, args ...string) ([]byte, error) {
	if args[0] == "logs" {
		c.stop()
		return nil, errors.New("signal: killed")
	}
	return c.fake.Run(ctx, args...)
}

// TestCollectCutOffWhileReadingLogsIsNoSnapshot: a read stopped during the lists is an error, and so is one stopped
// during the logs. It used to come back as a snapshot without the logs and without a gap that says so, and the
// crash it was asked about was diagnosed from the exit code alone.
func TestCollectCutOffWhileReadingLogsIsNoSnapshot(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	f := &cutOff{fake: &fake{answers: map[string]string{"get pods": pods}}, stop: stop}
	s, err := Collect(ctx, f, Options{Namespace: "shop"})
	if !errors.Is(err, context.Canceled) || s != nil {
		t.Fatalf("Collect = %v, snapshot %v; want the read's cancellation as its error and no snapshot", err, s != nil)
	}
}

// TestCollectCutsLongLinesBetweenCharacters: a log line is kept to 400 bytes and an error to 300, and a line in
// another script has characters of two to four bytes: a cut inside one leaves invalid UTF-8, which the snapshot's
// JSON then holds as U+FFFD.
func TestCollectCutsLongLinesBetweenCharacters(t *testing.T) {
	long := strings.Repeat("世", 200) // 600 bytes, and neither 400 nor 300 is the start of a character
	f := &fake{answers: map[string]string{"get pods": pods, "logs web-1 web": "started\n" + long + "\n"},
		errs: map[string]error{"get services": &CommandError{Message: "Error from server (Forbidden): " + long}}}
	s, err := Collect(context.Background(), f, Options{Namespace: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Logs) != 1 || len(s.Logs[0].Lines) != 2 || len(s.Gaps) != 1 {
		t.Fatalf("logs %+v gaps %+v", s.Logs, s.Gaps)
	}
	for what, got := range map[string]string{"log line": s.Logs[0].Lines[1], "gap": s.Gaps[0].Error} {
		if !utf8.ValidString(got) || !strings.HasSuffix(got, "世…") || len(got) > 410 {
			t.Errorf("%s is cut inside a character, or not cut: %d bytes, %q", what, len(got), got)
		}
	}
}
