package diagnose

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// postgresPod is the namespace's own database: postgres with its data on claim data-db-0.
func postgresPod(env ...kube.EnvVar) kube.Pod {
	db := pod("db-0", "")
	db.Metadata.Labels = map[string]string{"app": "db"}
	db.Spec.Containers = []kube.Container{{Name: "postgres", Image: "docker.io/library/postgres:18.1@sha256:0123", Env: env,
		VolumeMounts: []kube.VolumeMount{{Name: "data", MountPath: "/var/lib/postgresql"}}}}
	db.Spec.Volumes = []kube.Volume{{Name: "data", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "data-db-0"}}}
	db.Status.ContainerStatuses[0].Name = "postgres"
	return db
}

func TestDatabaseRefusesTheAppsCredentials(t *testing.T) {
	s := limitApp(`psycopg.OperationalError: connection failed: connection to server at "10.96.12.4", port 5432 failed: FATAL:  password authentication failed for user "shop"`)
	c := &s.Pods[0].Spec.Containers[0]
	c.Env = []kube.EnvVar{{Name: "DB_HOST", Value: "db"}, {Name: "DB_PASSWORD", ValueFrom: &kube.EnvVarSource{SecretKeyRef: &kube.KeyRef{Name: "db", Key: "password"}}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD410", "Deployment shop/web", "PostgreSQL refuses user shop's password", "so this is not the network", "DB_PASSWORD (Secret db key password)")
	if !strings.Contains(f.Fix, "trailing newline") {
		t.Errorf("fix %q", f.Fix)
	}

	// The namespace's own postgres, behind Service db the app names, keeps its data on a claim: the image set the
	// password once, at initialisation.
	s.Pods = append(s.Pods, postgresPod())
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	s.EndpointSlices = []kube.EndpointSlice{slice("db", 1)}
	f = only(t, Diagnose(s))
	expect(t, f, "KD410", "Deployment shop/web", "pod db-0", "claim data-db-0", "only when it initialises an empty data directory")
	if !strings.Contains(f.Fix, "ALTER USER") {
		t.Errorf("fix %q", f.Fix)
	}
	// A database the app does not name is not blamed.
	c.Env[0].Value = "pg.example.com"
	if f := only(t, Diagnose(s)); strings.Contains(f.Cause, "db-0") {
		t.Errorf("blamed a database the app does not call: %s", f.Cause)
	}
	s.Pods, s.Services, s.EndpointSlices = s.Pods[:1], nil, nil

	// The Secret comes from an ExternalSecret that no longer syncs: the password was rotated in the provider. KD423
	// reports the ExternalSecret too.
	var es kube.ExternalSecret
	es.Metadata = kube.ObjectMeta{Name: "db", Namespace: "shop"}
	es.Spec.SecretStoreRef.Name = "vault"
	es.Status.Conditions = []kube.Condition{{Type: "Ready", Status: "False", Reason: "SecretSyncedError", Message: "permission denied"}}
	s.ExternalSecrets = []kube.ExternalSecret{es}
	s.Secrets = []kube.KeySet{keys("shop", "db", "password")}
	r := Diagnose(s)
	if len(r.Findings) != 2 {
		t.Fatalf("findings %+v", r.Findings)
	}
	expect(t, r.Findings[0], "KD410", "Deployment shop/web", "Secret db is written by ExternalSecret db, which no longer syncs (SecretSyncedError)")
	if !strings.Contains(r.Findings[0].Fix, "Fix ExternalSecret db's sync") || r.Findings[1].Rule != "KD423" {
		t.Errorf("fix %q, then %s", r.Findings[0].Fix, r.Findings[1].Rule)
	}
	s.ExternalSecrets, s.Secrets = nil, nil

	// MySQL with no password sent, Redis, MongoDB and RabbitMQ.
	s.Logs[0].Lines = []string{"ERROR 1045 (28000): Access denied for user 'shop'@'10.244.1.7' (using password: NO)"}
	expect(t, only(t, Diagnose(s)), "KD410", "Deployment shop/web", "MySQL requires a password and the app sent none")
	for _, tc := range []struct{ line, has string }{
		{"redis.exceptions.AuthenticationError: WRONGPASS invalid username-password pair or user is disabled.", "Redis refuses"},
		{"ReplyError: NOAUTH Authentication required.", "Redis requires a password and the app sent none"},
		{"MongoServerError: Authentication failed.", "MongoDB refuses"},
		{"amqp.exceptions.AccessRefused: ACCESS_REFUSED - Login was refused using authentication mechanism PLAIN", "RabbitMQ refuses"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD410", "Deployment shop/web", tc.has)
	}
}

func TestDatabaseTheAppNamesDoesNotExist(t *testing.T) {
	s := limitApp(`sqlalchemy.exc.OperationalError: (psycopg2.OperationalError) connection to server at "db" (10.96.12.4), port 5432 failed: FATAL:  database "shop" does not exist`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD411", "Deployment shop/web", "PostgreSQL has no database shop", "accepts the login")
	// The namespace's postgres, behind Service db, created another one.
	s.Pods = append(s.Pods, postgresPod(kube.EnvVar{Name: "POSTGRES_DB", Value: "shopdb"}))
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	s.EndpointSlices = []kube.EndpointSlice{slice("db", 1)}
	f = only(t, Diagnose(s))
	expect(t, f, "KD411", "Deployment shop/web", "pod db-0 creates database shopdb (POSTGRES_DB=shopdb)")
	if !strings.Contains(f.Fix, "Point the app at database shopdb") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods, s.Services, s.EndpointSlices = s.Pods[:1], nil, nil
	s.Logs[0].Lines = []string{"ERROR 1049 (42000): Unknown database 'orders'"}
	expect(t, only(t, Diagnose(s)), "KD411", "Deployment shop/web", "MySQL has no database orders")
}

func TestDatabaseHasNoConnectionsLeft(t *testing.T) {
	s := limitApp(`FATAL:  sorry, too many clients already`)
	*s.Workloads[0].Spec.Replicas = 12
	c := &s.Pods[0].Spec.Containers[0]
	c.Env = []kube.EnvVar{{Name: "DB_POOL_SIZE", Value: "10"}}
	var h kube.HorizontalPodAutoscaler
	h.Metadata = kube.ObjectMeta{Name: "web", Namespace: "shop"}
	h.Spec.ScaleTargetRef.Kind, h.Spec.ScaleTargetRef.Name, h.Spec.MaxReplicas = "Deployment", "web", 30
	s.HPAs = []kube.HorizontalPodAutoscaler{h}
	f := only(t, Diagnose(s))
	expect(t, f, "KD412", "Deployment shop/web", "PostgreSQL has no connections left (max_connections, 100 by default)",
		"runs 12 replicas and each opens up to 10 (DB_POOL_SIZE=10), 120 connections in all", "HPA web may scale it to 30 replicas, 300 connections")
	if !strings.Contains(f.Fix, "PgBouncer") {
		t.Errorf("fix %q", f.Fix)
	}
	for _, l := range []string{"FATAL:  remaining connection slots are reserved for roles with the SUPERUSER attribute", "ERROR 1040 (HY000): Too many connections", "ERR max number of clients reached"} {
		s.Logs[0].Lines = []string{l}
		expect(t, only(t, Diagnose(s)), "KD412", "Deployment shop/web", "no connections left")
	}
}

func TestDatabaseRefusalInAnInitContainer(t *testing.T) {
	s := snap()
	p := pod("web", "")
	p.Spec.InitContainers = []kube.Container{{Name: "migrate", Image: "registry.example.com/shop/migrate:3"}}
	p.Status.Phase = "Pending"
	notReady(&p)
	p.Status.InitContainerStatuses = []kube.ContainerStatus{{Name: "migrate", RestartCount: 4,
		State:                kube.ContainerState{Waiting: &kube.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
		LastTerminationState: kube.ContainerState{Terminated: &kube.ContainerStateTerminated{ExitCode: 2, Reason: "Error"}}}}
	p.Status.ContainerStatuses[0].State = kube.ContainerState{Waiting: &kube.ContainerStateWaiting{Reason: "PodInitializing"}}
	s.Pods = []kube.Pod{p}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "migrate", Previous: true, Lines: []string{"migrating", "FATAL: password authentication failed for user \"app\""}}}
	expect(t, only(t, Diagnose(s)), "KD410", "Pod shop/web", "container migrate exits because PostgreSQL refuses user app's password",
		"it is an init container, so the pod's app containers do not start until it succeeds")
}

func TestDatabaseRefusesTheAppsAddress(t *testing.T) {
	s := limitApp(`psql: error: connection to server at "db" (10.96.12.4), port 5432 failed: FATAL:  no pg_hba.conf entry for host "10.244.1.7", user "shop", database "shop", no encryption`)
	s.Pods[0].Status.PodIP = "10.244.1.7"
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "PGHOST", Value: "db"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD413", "Deployment shop/web", "pg_hba.conf has no line that lets user shop connect to database shop from 10.244.1.7, the pod's own address, which changes with every new pod",
		"the connection is unencrypted")
	if !strings.Contains(f.Fix, "host shop shop <pod CIDR> scram-sha-256") || !strings.Contains(f.Fix, "sslmode=require") {
		t.Errorf("fix %q", f.Fix)
	}

	// The database pod behind Service db reads pg_hba.conf from a ConfigMap.
	db := postgresPod()
	db.Spec.Volumes = append(db.Spec.Volumes, kube.Volume{Name: "hba", ConfigMap: &kube.ConfigMapVolumeSource{Name: "db-config"}})
	s.Pods = append(s.Pods, db)
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	s.EndpointSlices = []kube.EndpointSlice{slice("db", 1)}
	s.ConfigMaps = []kube.KeySet{keys("shop", "db-config", "pg_hba.conf", "postgresql.conf")}
	f = only(t, Diagnose(s))
	expect(t, f, "KD413", "Deployment shop/web", "the database pod db-0 reads pg_hba.conf from ConfigMap db-config")
	if !strings.Contains(f.Fix, "key pg_hba.conf of ConfigMap db-config") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods, s.Services, s.EndpointSlices, s.ConfigMaps = s.Pods[:1], nil, nil, nil

	for _, tc := range []struct{ line, has, fix string }{
		{"ERROR 1130 (HY000): Host '10.244.1.7' is not allowed to connect to this MySQL server", "MySQL has the user only at host patterns that 10.244.1.7, the pod's own address", "'%'"},
		{"ERROR 1129 (HY000): Host '10.244.3.2' is blocked because of many connection errors; unblock with 'mysqladmin flush-hosts'", "MySQL has blocked address 10.244.3.2", "FLUSH HOSTS"},
		{`psql: error: connection to server at "db" (10.96.12.4), port 5432 failed: server does not support SSL, but SSL was required`, "asks PostgreSQL for TLS", "sslmode=prefer"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		f := only(t, Diagnose(s))
		expect(t, f, "KD413", "Deployment shop/web", tc.has)
		if !strings.Contains(f.Fix, tc.fix) {
			t.Errorf("%s: fix %q", tc.has, f.Fix)
		}
	}
}

func TestAppWritesToAReadOnlyReplica(t *testing.T) {
	s := limitApp("redis.exceptions.ReadOnlyError: READONLY You can't write against a read only replica.")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "REDIS_HOST", Value: "redis-replicas"}}
	s.Services = []kube.Service{service("redis-replicas", map[string]string{"app": "redis", "role": "replica"}, named("http")),
		service("redis-master", map[string]string{"app": "redis", "role": "master"}, named("http"))}
	for i, role := range []string{"master", "replica", "replica"} {
		r := pod(fmt.Sprintf("redis-%d", i), "")
		r.Metadata.Labels = map[string]string{"app": "redis", "role": role}
		s.Pods = append(s.Pods, r)
	}
	s.EndpointSlices = []kube.EndpointSlice{slice("redis-replicas", 2), slice("redis-master", 1)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD414", "Deployment shop/web", "Redis refuses its write: the server it reached is a read-only replica", "the app calls Service redis-replicas, which by its name serves the replicas", "Service redis-master serves the primary")
	if !strings.Contains(f.Fix, "Point the app's writes at Service redis-master, the primary's, in place of redis-replicas") {
		t.Errorf("fix %q", f.Fix)
	}

	// One Service over the primary and the replicas alike.
	s.Pods[0].Spec.Containers[0].Env[0].Value = "redis"
	s.Services = []kube.Service{service("redis", map[string]string{"app": "redis"}, named("http"))}
	s.EndpointSlices = []kube.EndpointSlice{slice("redis", 3)}
	expect(t, only(t, Diagnose(s)), "KD414", "Deployment shop/web", "Service redis, which selects 3 pods, the primary and the replicas alike")
	s.Pods, s.Services, s.EndpointSlices = s.Pods[:1], nil, nil

	for _, tc := range []struct{ line, has, fix string }{
		{"pymongo.errors.NotPrimaryError: not primary, full error: {'errmsg': 'not primary', 'code': 10107, 'codeName': 'NotWritablePrimary'}", "MongoDB refuses its write", "replicaSet=rs0"},
		{`psycopg.errors.ReadOnlySqlTransaction: cannot execute INSERT in a read-only transaction`, "a standby, or sets default_transaction_read_only", "Point the app's writes at the primary"},
		{"ERROR 1290 (HY000): The MySQL server is running with the --super-read-only option so it cannot execute this statement", "MySQL refuses its write", "the primary"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		f := only(t, Diagnose(s))
		expect(t, f, "KD414", "Deployment shop/web", tc.has)
		if !strings.Contains(f.Fix, tc.fix) {
			t.Errorf("%s: fix %q", tc.has, f.Fix)
		}
	}
}
