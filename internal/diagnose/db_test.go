package diagnose

import (
	"fmt"
	"strings"
	"testing"
	"time"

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
		{`elasticsearch.AuthenticationException: AuthenticationException(401, 'security_exception', 'unable to authenticate user [app] for REST request [/orders/_doc]')`, "Elasticsearch refuses user app's password"},
		{`{"error":{"root_cause":[{"type":"security_exception","reason":"missing authentication credentials for REST request [/_bulk]"}]},"status":401}`, "Elasticsearch requires a password and the app sent none"},
		{"org.apache.kafka.common.errors.SaslAuthenticationException: Authentication failed during authentication due to invalid credentials with SASL mechanism SCRAM-SHA-512", "Kafka refuses"},
		{"nats: Authorization Violation", "NATS refuses"},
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

// "too many connections for role" is the role's own CONNECTION LIMIT, reached while the server has slots to spare:
// max_connections is not the limit to look at, and raising it changes nothing.
func TestRoleHasNoConnectionsLeft(t *testing.T) {
	s := limitApp(`FATAL:  too many connections for role "shop_app"`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD412", "Deployment shop/web", `PostgreSQL allows role shop_app no more connections (the role's CONNECTION LIMIT)`, "by the clients that log in as it")
	if strings.Contains(f.Cause, "max_connections") || !strings.Contains(f.Fix, "ALTER ROLE shop_app CONNECTION LIMIT") || !strings.Contains(f.Fix, "PgBouncer") {
		t.Errorf("cause %q fix %q", f.Cause, f.Fix)
	}
	s.Logs[0].Lines = []string{`psycopg2.OperationalError: FATAL:  too many connections for database "orders"`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD412", "Deployment shop/web", `PostgreSQL allows database orders no more connections (the database's CONNECTION LIMIT)`)
	if strings.Contains(f.Cause, "max_connections") || !strings.Contains(f.Fix, "ALTER DATABASE orders CONNECTION LIMIT") {
		t.Errorf("cause %q fix %q", f.Cause, f.Fix)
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
		{"2026/12/06 08:00:01 ping db: pq: SSL is not enabled on the server", "asks PostgreSQL for TLS", "sslmode=prefer"},
		{"failed to connect to `user=shop database=shop`: 10.96.12.4:5432 (db): server refused TLS connection", "asks PostgreSQL for TLS", "sslmode=prefer"},
		{"org.postgresql.util.PSQLException: The server does not support SSL.", "asks PostgreSQL for TLS", "sslmode=prefer"},
		{"Error: The server does not support SSL connections", "asks PostgreSQL for TLS", "sslmode=prefer"},
		{"ERROR 3159 (HY000): Connections using insecure transport are prohibited while --require_secure_transport=ON.", "MySQL requires TLS (require_secure_transport=ON) and the app connects without it", "ssl-mode=REQUIRED"},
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

func TestAppQueriesATableTheDatabaseDoesNotHave(t *testing.T) {
	s := limitApp(`ERROR:  relation "orders" does not exist`, `LINE 1: select count(*) from orders`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD415", "Deployment shop/web", "PostgreSQL has no table orders", "nothing in the namespace runs migrations")
	if !strings.Contains(f.Fix, "pre-install and pre-upgrade hook") {
		t.Errorf("fix %q", f.Fix)
	}

	// The migration Job failed, has not finished, or succeeded against something else.
	var j kube.Job
	j.Metadata = kube.ObjectMeta{Name: "shop-migrate", Namespace: "shop"}
	j.Spec.Template.Spec.Containers = []kube.Container{{Name: "migrate", Command: []string{"alembic", "upgrade", "head"}}}
	j.Status.Failed = 6
	s.Jobs = []kube.Job{j}
	f = only(t, Diagnose(s))
	expect(t, f, "KD415", "Deployment shop/web", "Job shop-migrate, which runs the migrations, failed")
	if !strings.Contains(f.Fix, "kubectl logs job/") || !hasEvidence(f, "Job shop/shop-migrate") {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence)
	}
	s.Jobs[0].Status.Failed, s.Jobs[0].Status.Active = 1, 1
	expect(t, only(t, Diagnose(s)), "KD415", "Deployment shop/web", "has not finished: the app started before its schema was made")
	s.Jobs[0].Status.Active, s.Jobs[0].Status.Succeeded = 0, 1
	expect(t, only(t, Diagnose(s)), "KD415", "Deployment shop/web", "succeeded, so it migrated a database or schema other than the one the app queries")
	// A Job that runs something else is not a migration.
	s.Jobs[0].Metadata.Name, s.Jobs[0].Spec.Template.Spec.Containers[0].Command = "report", []string{"python3", "report.py"}
	expect(t, only(t, Diagnose(s)), "KD415", "Deployment shop/web", "nothing in the namespace runs migrations")
	s.Jobs = nil

	for _, tc := range []struct{ line, has string }{
		{"pymysql.err.ProgrammingError: (1146, \"Table 'shop.orders' doesn't exist\")", "MySQL has no table orders"},
		{"sqlite3.OperationalError: no such table: orders", "SQLite has no table orders"},
		{`django.db.utils.ProgrammingError: relation "shop_order" does not exist`, "PostgreSQL has no table shop_order"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD415", "Deployment shop/web", tc.has)
	}
}

func TestAppQueriesAColumnTheDatabaseDoesNotHave(t *testing.T) {
	s := limitApp(`psycopg.errors.UndefinedColumn: column "discount" of relation "orders" does not exist`, `LINE 1: select id, discount from orders`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD419", "Deployment shop/web", "PostgreSQL's table orders has no column discount", "is behind the code the image runs", "nothing in the namespace runs migrations")
	if !strings.Contains(f.Fix, "roll the image back") {
		t.Errorf("fix %q", f.Fix)
	}

	// An init container ran the migrations: they reached another database, or an older revision.
	s.Pods[0].Spec.InitContainers = []kube.Container{{Name: "migrate", Command: []string{"flyway", "migrate"}}}
	expect(t, only(t, Diagnose(s)), "KD419", "Deployment shop/web", "init container migrate runs the migrations", "a revision without this column")
	s.Pods[0].Spec.InitContainers = nil

	for _, tc := range []struct{ line, has string }{
		{`pymysql.err.OperationalError: (1054, "Unknown column 'discount' in 'field list'")`, "the table it queries in MySQL has no column discount"},
		{"sqlite3.OperationalError: no such column: discount", "the table it queries in SQLite has no column discount"},
		{"sqlite3.OperationalError: table orders has no column named discount", "SQLite's table orders has no column discount"},
		{`ERROR:  column "discount" does not exist`, "the table it queries in PostgreSQL has no column discount"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD419", "Deployment shop/web", tc.has)
	}
}

func hasEvidence(f Finding, object string) bool {
	for _, e := range f.Evidence {
		if e.Object.String() == object {
			return true
		}
	}
	return false
}

func TestDatabaseRefusesTheAppsUserAStatement(t *testing.T) {
	s := limitApp(`ERROR:  permission denied for schema public`, `LINE 1: create table orders (id int)`)
	c := &s.Pods[0].Spec.Containers[0]
	c.Env = []kube.EnvVar{{Name: "PGHOST", Value: "db"}, {Name: "PGUSER", Value: "app"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD416", "Deployment shop/web", "PostgreSQL refuses user app (PGUSER) a statement on schema public", "since PostgreSQL 15 only the database's owner may create in schema public")
	if !strings.Contains(f.Fix, "ALTER DATABASE ... OWNER TO app") {
		t.Errorf("fix %q", f.Fix)
	}
	// The namespace's postgres made another user the owner.
	s.Pods = append(s.Pods, postgresPod(kube.EnvVar{Name: "POSTGRES_USER", Value: "shop"}))
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	s.EndpointSlices = []kube.EndpointSlice{slice("db", 1)}
	expect(t, only(t, Diagnose(s)), "KD416", "Deployment shop/web", "the database pod db-0's image made shop (POSTGRES_USER) the owner")
	s.Pods, s.Services, s.EndpointSlices = s.Pods[:1], nil, nil

	for _, tc := range []struct{ line, has string }{
		{`psycopg.errors.InsufficientPrivilege: permission denied for table orders`, "a statement on table orders"},
		{`ERROR:  must be owner of table orders`, "on table orders, which only its owner may change"},
		{"ERROR 1142 (42000): INSERT command denied to user 'app'@'10.244.1.7' for table 'orders'", "MySQL refuses user app the INSERT statement on table orders"},
		{"ERROR 1044 (42000): Access denied for user 'app'@'%' to database 'shop'", "MySQL lets user app log in and refuses it database shop"},
		{"MongoServerError: not authorized on shop to execute command { insert: \"orders\", documents: [ { _id: 1 } ] }", "MongoDB refuses it the insert command on database shop"},
		{"redis.exceptions.NoPermissionError: NOPERM User app has no permissions to run the 'flushdb' command", "Redis refuses ACL user app the flushdb command"},
		{"ReplyError: NOPERM this user has no permissions to access one of the keys used as arguments", "Redis refuses its ACL user a command"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD416", "Deployment shop/web", tc.has)
	}
	// MySQL's wrong password stays KD410.
	s.Logs[0].Lines = []string{"ERROR 1045 (28000): Access denied for user 'app'@'10.244.1.7' (using password: YES)"}
	expect(t, only(t, Diagnose(s)), "KD410", "Deployment shop/web")
}

func TestDatabaseDataFromAnotherVersion(t *testing.T) {
	s := limitApp(`2026-12-05 09:12:44.101 UTC [1] FATAL:  database files are incompatible with server`,
		`2026-12-05 09:12:44.101 UTC [1] DETAIL:  The data directory was initialized by PostgreSQL version 17, which is not compatible with this version 18.6.`)
	db := &s.Pods[0]
	db.Spec.Containers[0].Image = "docker.io/library/postgres:18.6-alpine@sha256:0123"
	db.Spec.Containers[0].VolumeMounts = []kube.VolumeMount{{Name: "data", MountPath: "/var/lib/postgresql"}}
	db.Spec.Volumes = []kube.Volume{{Name: "data", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "data-db-0"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD417", "Deployment shop/web", "made by PostgreSQL 17 and the image runs 18.6", "claim data-db-0 (volume data)", "the image is docker.io/library/postgres:18.6-alpine")
	if !strings.Contains(f.Fix, "postgres:17") || !strings.Contains(f.Fix, "pg_upgrade") {
		t.Errorf("fix %q", f.Fix)
	}

	// PostgreSQL 18's image with the volume at the old path, empty.
	s.Logs[0].Lines = strings.Split(`Error: in 18+, these Docker images are configured to store database data in a
       format which is compatible with "pg_ctlcluster" (specifically, using
       major-version-specific directory names).  This better reflects how
       PostgreSQL itself works, and how upgrades are to be performed.

       See also https://github.com/docker-library/postgres/pull/1259

       Counter to that, there appears to be PostgreSQL data in:
         /var/lib/postgresql/data (unused mount/volume)

       This is usually the result of upgrading the Docker image without`, "\n")
	db.Spec.Containers[0].VolumeMounts[0].MountPath = "/var/lib/postgresql/data"
	f = only(t, Diagnose(s))
	expect(t, f, "KD417", "Deployment shop/web", "keeps its data under /var/lib/postgresql/18/docker", "it found /var/lib/postgresql/data (unused mount/volume)", "mounts claim data-db-0 (volume data) at /var/lib/postgresql/data")
	if !strings.HasPrefix(f.Fix, "Mount the volume at /var/lib/postgresql instead") {
		t.Errorf("fix %q", f.Fix)
	}
	// With an older major's data there.
	s.Logs[0].Lines[8] = "         /var/lib/postgresql/data"
	if f := only(t, Diagnose(s)); !strings.Contains(f.Fix, "run that major's image until it is upgraded") {
		t.Errorf("fix %q", f.Fix)
	}

	s.Logs[0].Lines = []string{"2026-12-05T09:12:44.101Z 0 [ERROR] [MY-014061] [InnoDB] Invalid MySQL server downgrade: Cannot downgrade from 90500 to 80406. Downgrade is only permitted between patch releases."}
	f = only(t, Diagnose(s))
	expect(t, f, "KD417", "Deployment shop/web", "written by MySQL 90500 and the image runs the older 80406")
	if !strings.Contains(f.Fix, "floats") {
		t.Errorf("fix %q", f.Fix)
	}
	// Only the notice's tail is in the log the collector keeps.
	s.Logs[0].Lines = strings.Split(`       Counter to that, there appears to be PostgreSQL data in:
         /var/lib/postgresql/data (unused mount/volume)
       This is usually the result of upgrading the Docker image without
       upgrading the underlying database using "pg_upgrade" (which requires both
       versions).`, "\n")
	f = only(t, Diagnose(s))
	expect(t, f, "KD417", "Deployment shop/web", "PostgreSQL 18's image keeps its data under /var/lib/postgresql/18/docker", "it found /var/lib/postgresql/data (unused mount/volume)")
	if !strings.Contains(f.Fix, "Mount the volume at /var/lib/postgresql instead") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestImageMajor(t *testing.T) {
	for in, want := range map[string]string{"postgres:18.6-alpine@sha256:01": "18", "postgres": "", "registry:5000/postgres:9.6": "9", "mysql:latest": "", "registry:5000/pg": ""} {
		if got := imageMajor(in); got != want {
			t.Errorf("imageMajor(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestDatabaseClientInTheImageCannotTalkToTheServer(t *testing.T) {
	s := limitApp(`psycopg2.OperationalError: SCRAM authentication requires libpq version 10 or above`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "PGHOST", Value: "db"}}
	s.Pods = append(s.Pods, postgresPod())
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	s.EndpointSlices = []kube.EndpointSlice{slice("db", 1)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD440", "Deployment shop/web", "the default since PostgreSQL 14", "older than 10", "the server is pod db-0, image docker.io/library/postgres:18.1")
	if !strings.Contains(f.Fix, "Upgrade libpq in the image") || !hasEvidence(f, "Pod shop/db-0") {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence)
	}
	s.Pods, s.Services, s.EndpointSlices = s.Pods[:1], nil, nil

	for _, tc := range []struct{ line, has, fix string }{
		{"Error: ER_NOT_SUPPORTED_AUTH_MODE: Client does not support authentication protocol requested by server; consider upgrading MySQL client", "Node's mysql package does not support caching_sha2_password", "mysql2"},
		{"SQLSTATE[HY000] [2054] The server requested authentication method unknown to the client [caching_sha2_password]", "cannot load the caching_sha2_password authentication plugin", "mysqlnd"},
		{"ERROR 2059 (HY000): Authentication plugin 'caching_sha2_password' cannot be loaded: /usr/lib/mysql/plugin/caching_sha2_password.so: cannot open shared object file", "the default for users since MySQL 8.0", "MySQL 9 removes"},
		{"RuntimeError: 'cryptography' package is required for sha256_password or caching_sha2_password auth methods", "PyMySQL needs the cryptography package", "PyMySQL[rsa]"},
		{"pq: unknown authentication response: 10", "github.com/lib/pq is older than 1.1", "pgx"},
		{"java.sql.SQLNonTransientConnectionException: Public Key Retrieval is not allowed", "Connector/J may not fetch that key", "allowPublicKeyRetrieval=true"},
		{"MongoServerSelectionError: Server at db:27017 reports maximum wire version 6, but this version of the Node.js Driver requires at least 7 (MongoDB 4.0)", "Node.js Driver needs at least 7: the server is older", "Upgrade the MongoDB server"},
		{"pymongo.errors.ConfigurationError: Server at db:27017 reports wire version 5, but this version of PyMongo requires at least 6 (MongoDB 3.6).", "PyMongo needs at least 6", "Upgrade the MongoDB server"},
		{"MongoCompatibilityError: Server at db:27017 reports minimum wire version 21, but this version of the Node.js Driver requires at most 13 (MongoDB 5.0)", "the driver in the image is older than this server supports", "Upgrade Node.js Driver in the image"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		f := only(t, Diagnose(s))
		expect(t, f, "KD440", "Deployment shop/web", tc.has)
		if !strings.Contains(f.Fix, tc.fix) {
			t.Errorf("%s: fix %q", tc.has, f.Fix)
		}
	}
}

func TestAppGivesUpOnADatabaseThatIsStillStarting(t *testing.T) {
	s := limitApp(`psql: error: connection to server at "db" (10.96.0.40), port 5432 failed: FATAL:  the database system is starting up`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "PGHOST", Value: "db"}}
	s.Pods = append(s.Pods, postgresPod())
	s.Pods[1].Status.ContainerStatuses[0].Ready = true
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	s.EndpointSlices = []kube.EndpointSlice{slice("db", 1)}
	// A database without a readiness probe is Ready as soon as it runs: that says nothing of the server.
	f := only(t, Diagnose(s))
	expect(t, f, "KD442", "Deployment shop/web", "the database pod db-0 has not restarted, and it has no readiness probe")
	if strings.Contains(f.Cause, "is ready now") || !strings.Contains(f.Fix, "readinessProbe (pg_isready)") {
		t.Errorf("cause %q, fix %q", f.Cause, f.Fix)
	}

	s.Pods[1].Spec.Containers[0].ReadinessProbe = &kube.Probe{Exec: &kube.ExecAction{Command: []string{"pg_isready"}}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD442", "Deployment shop/web", "PostgreSQL answered that it is starting up and the app gives up", "the database pod db-0 is ready now and has not restarted")
	if !strings.Contains(f.Fix, "init container that waits") || !hasEvidence(f, "Pod shop/db-0") {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence)
	}

	// The database keeps restarting: that is what to fix. Its own crash is reported as well.
	st := &s.Pods[1].Status.ContainerStatuses[0]
	st.Ready, st.RestartCount = false, 4
	st.LastTerminationState.Terminated = &kube.ContainerStateTerminated{Reason: "OOMKilled", ExitCode: 137}
	var got *Finding
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD442" {
			got = &f
		}
	}
	if got == nil {
		t.Fatalf("no KD442")
	}
	expect(t, *got, "KD442", "Deployment shop/web", "has restarted 4 times, last OOMKilled with exit code 137")
	if !strings.Contains(got.Fix, "Find why database pod db-0 restarts") {
		t.Errorf("fix %q", got.Fix)
	}
	s.Pods, s.Services, s.EndpointSlices = s.Pods[:1], nil, nil

	for _, tc := range []struct{ line, has string }{
		{"redis.exceptions.BusyLoadingError: LOADING Redis is loading the dataset in memory", "Redis answered that it is loading its dataset into memory"},
		{`FATAL:  the database system is in recovery mode`, "PostgreSQL answered that it is in recovery mode"},
		{`sqlalchemy.exc.OperationalError: (psycopg2.OperationalError) FATAL:  the database system is shutting down`, "it is shutting down"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD442", "Deployment shop/web", tc.has)
	}

	// Not "not yet": a standby with hot_standby off never takes a connection, so waiting is no advice
	// (src/backend/tcop/backend_startup.c, CAC_NOTHOTSTANDBY).
	s.Logs[0].Lines = []string{`psql: error: connection to server at "db" (10.96.0.40), port 5432 failed: FATAL:  the database system is not accepting connections`, `DETAIL:  Hot standby mode is disabled.`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD442", "Deployment shop/web", "is a standby with hot_standby off")
	if f.Severity != Critical || strings.Contains(f.Cause, "trying again") || !strings.Contains(f.Fix, "Point the app at the primary") {
		t.Errorf("severity %s, cause %q, fix %q", f.Severity, f.Cause, f.Fix)
	}
}

func TestDatabaseHasNoRoleByTheNameAClientUses(t *testing.T) {
	// The postgres image's init script, as the faults run caught it: psql's default role is postgres.
	s := limitApp("server started", "CREATE DATABASE",
		"/usr/local/bin/docker-entrypoint.sh: sourcing /docker-entrypoint-initdb.d/10-app-user.sh",
		`2026-12-05 05:45:47.049 UTC [81] FATAL:  role "postgres" does not exist`,
		`psql: error: connection to server on socket "/var/run/postgresql/.s.PGSQL.5432" failed: FATAL:  role "postgres" does not exist`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "POSTGRES_USER", Value: "shop"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD445", "Deployment shop/web", "init script /docker-entrypoint-initdb.d/10-app-user.sh logs in as role postgres", "the image created only shop (POSTGRES_USER)")
	if !strings.Contains(f.Fix, `--username "$POSTGRES_USER" --dbname "$POSTGRES_DB"`) || !strings.Contains(f.Fix, "each start begins empty") {
		t.Errorf("fix %q", f.Fix)
	}
	// A readiness probe's pg_isready asked for database shop before the entrypoint had made it, as a slow start of
	// the faults run caught it: the server logs the refusal, and it is not why the container exits.
	early := limitApp("server started",
		`2026-12-08 07:53:58.697 UTC [104] FATAL:  database "shop" does not exist`,
		"CREATE DATABASE",
		"/usr/local/bin/docker-entrypoint.sh: sourcing /docker-entrypoint-initdb.d/10-app-user.sh",
		`2026-12-08 07:53:58.894 UTC [106] FATAL:  role "postgres" does not exist`,
		`psql: error: connection to server on socket "/var/run/postgresql/.s.PGSQL.5432" failed: FATAL:  role "postgres" does not exist`)
	early.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "POSTGRES_USER", Value: "shop"}}
	expect(t, only(t, Diagnose(early)), "KD445", "Deployment shop/web", "init script /docker-entrypoint-initdb.d/10-app-user.sh logs in as role postgres")
	// The same refusal with nothing made after it is the fault itself: an app's log that quotes the server's line.
	early = limitApp(`2026-12-08 07:53:58.697 UTC [104] FATAL:  database "shop" does not exist`)
	expect(t, only(t, Diagnose(early)), "KD411", "Deployment shop/web", "PostgreSQL has no database shop")
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "data", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "data-db-0"}}}
	if f := only(t, Diagnose(s)); !strings.Contains(f.Fix, "initialised data directory on claim data-db-0") {
		t.Errorf("fix %q", f.Fix)
	}

	// An app logging in as a role the database pod did not make.
	s = limitApp(`psycopg.OperationalError: connection failed: FATAL:  role "shop_app" does not exist`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "PGHOST", Value: "db"}, {Name: "PGUSER", Value: "shop_app"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD445", "Deployment shop/web", "PostgreSQL has no role shop_app", "(PGUSER=shop_app)")
	s.Pods = append(s.Pods, postgresPod(kube.EnvVar{Name: "POSTGRES_USER", Value: "shop"}))
	s.Services = []kube.Service{service("db", map[string]string{"app": "db"}, port(5432))}
	s.EndpointSlices = []kube.EndpointSlice{slice("db", 1)}
	f = only(t, Diagnose(s))
	expect(t, f, "KD445", "Deployment shop/web", "the database pod db-0's image makes shop (POSTGRES_USER)")
	if !strings.Contains(f.Fix, "Log in as shop") {
		t.Errorf("fix %q", f.Fix)
	}
	// The database pod's POSTGRES_USER is the role, set after its data was made on a claim.
	s.Pods[1] = postgresPod(kube.EnvVar{Name: "POSTGRES_USER", Value: "shop_app"})
	f = only(t, Diagnose(s))
	expect(t, f, "KD445", "Deployment shop/web", "with its data on claim data-db-0", "only when it initialises an empty data directory")
}

func TestMigrationIsBlockedByWhatAnEarlierRunLeft(t *testing.T) {
	// Liquibase in an init container, waiting for a lock that a deleted pod took.
	s := snap()
	deployment(s, "web", 3, 0)
	p := pod("web-rs-a", "web")
	p.Spec.InitContainers = []kube.Container{{Name: "migrate", Image: "liquibase/liquibase:4.33"}}
	p.Status.Phase = "Pending"
	waiting(&p, "PodInitializing", "")
	p.Status.InitContainerStatuses = []kube.ContainerStatus{{Name: "migrate", State: kube.ContainerState{Running: &kube.ContainerStateRunning{StartedAt: t0.Add(-8 * time.Minute)}}}}
	s.Pods = []kube.Pod{p}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "migrate", Lines: []string{"Waiting for changelog lock....", "Waiting for changelog lock...."}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD447", "Deployment shop/web", "Liquibase's changelog lock (table DATABASECHANGELOGLOCK) is held", "Deployment web runs 3 replicas, and each runs the migrations as it starts")
	if !strings.Contains(f.Fix, "liquibase releaseLocks") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"liquibase.exception.LockException: Could not acquire change log lock.  Currently locked by web-rs-old (10.244.0.12) since 12/6/26, 4:01 AM"}
	expect(t, only(t, Diagnose(s)), "KD447", "Deployment shop/web", "by web-rs-old (10.244.0.12) since 12/6/26, 4:01 AM", "no running pod in namespace shop is web-rs-old")

	// A lock row that names no holder (LOCKEDBY left empty by whoever set it by hand) is still a held lock.
	s.Logs[0].Lines = []string{"liquibase.exception.LockException: Could not acquire change log lock.  Currently locked by   since 12/6/26, 4:01 AM"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD447", "Deployment shop/web", "Liquibase's changelog lock (table DATABASECHANGELOGLOCK) is held since 12/6/26, 4:01 AM")
	if strings.Contains(f.Cause, "no running pod") {
		t.Errorf("a lock with no holder named: %s", f.Cause)
	}

	// The tools that mark a failed run and stop, in a crashing container.
	c := limitApp("error: Dirty database version 3. Fix and force version.")
	for _, tc := range []struct{ line, has, fix string }{
		{"error: Dirty database version 3. Fix and force version.", "golang-migrate marked the database dirty at version 3", "migrate force 3"},
		{"Detected failed migration to version 3 (add discount).", "Flyway's history records migration 3 as failed", "flyway repair"},
		{"Error: P3009 migrate found failed migrations in the target database, new migrations will not be applied.", "Prisma's history records a failed migration (P3009)", "prisma migrate resolve"},
		{"ActiveRecord::ConcurrentMigrationError: Cannot run migrations because another migration process is currently running.", "another migration holds Rails' advisory lock", "from a Job"},
	} {
		c.Logs[0].Lines = []string{tc.line}
		f := only(t, Diagnose(c))
		expect(t, f, "KD447", "Deployment shop/web", tc.has)
		if !strings.Contains(f.Fix, tc.fix) {
			t.Errorf("%s: fix %q", tc.has, f.Fix)
		}
	}
}
