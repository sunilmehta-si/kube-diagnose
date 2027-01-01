package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// The databases an app calls (KD410 and on): what PostgreSQL, MySQL and MariaDB, Redis, MongoDB and RabbitMQ answer
// when they refuse it, in the words their servers and client libraries print. These reach the database and are
// refused by it, so they are not network or DNS problems, and restarting the app does not change the answer.

var (
	reDBAuth = regexp.MustCompile(`password authentication failed for user "([^"]+)"` +
		`|Access denied for user '([^']+)'@'[^']*' \(using password: (YES|NO)\)` +
		`|(WRONGPASS) invalid username-password pair|(NOAUTH) Authentication required` +
		`|(AuthenticationFailed|Authentication failed\.)` +
		`|(ACCESS_REFUSED) - Login was refused` +
		`|(security_exception)[^\n]*?(?:unable to authenticate user \[([^\]]+)\]|(missing authentication credentials))` +
		`|(SaslAuthenticationException): Authentication failed during authentication due to invalid credentials` +
		`|(?i:nats: (authorization violation))`)
	reDBMissing = regexp.MustCompile(`database "([^"]+)" does not exist|Unknown database '([^']+)'`)
	reDBFull    = regexp.MustCompile(`(?i)sorry, too many clients already|remaining connection slots are reserved|too many connections for (?:role|database) "[^"]+"|\bToo many connections\b|max number of clients reached`)
	// reDBOwnLimit is PostgreSQL refusing a connection under a role's or a database's own CONNECTION LIMIT, which is
	// reached while the server still has slots.
	reDBOwnLimit = regexp.MustCompile(`too many connections for (role|database) "([^"]+)"`)
)

// dbKind names the database a refusal comes from, by its words.
func dbKind(line string) string {
	switch {
	case strings.Contains(line, "security_exception"):
		return "Elasticsearch"
	case strings.Contains(line, "SaslAuthenticationException"):
		return "Kafka"
	case strings.Contains(strings.ToLower(line), "nats: authorization violation"):
		return "NATS"
	case strings.Contains(line, "WRONGPASS") || strings.Contains(line, "NOAUTH") || strings.Contains(line, "max number of clients"):
		return "Redis"
	case strings.Contains(line, "Access denied for user") || strings.Contains(line, "Unknown database") || strings.Contains(line, "Too many connections"):
		return "MySQL"
	case strings.Contains(line, "Authentication failed") || strings.Contains(line, "AuthenticationFailed"):
		return "MongoDB"
	case strings.Contains(line, "ACCESS_REFUSED"):
		return "RabbitMQ"
	}
	return "PostgreSQL"
}

// dbImages are the image names of the servers these rules know, by the name of their kind.
var dbImages = map[string][]string{"PostgreSQL": {"postgres", "postgresql"}, "MySQL": {"mysql", "mariadb", "percona"},
	"Redis": {"redis", "valkey"}, "MongoDB": {"mongo", "mongodb"}, "RabbitMQ": {"rabbitmq"}}

// dbPod finds the pod of the namespace that runs the database the app calls, by its image, and the container that
// does. The app has to name a Service that selects that pod, in its env or the log line, so that a database the app
// does not use is never blamed.
func dbPod(ix *index, app kube.Pod, line, kind string) (kube.Pod, kube.Container, bool) {
	ns := app.Metadata.Namespace
	said := []string{line}
	for _, ac := range app.Spec.Containers {
		for _, e := range ac.Env {
			said = append(said, e.Value)
		}
	}
	named := func(p kube.Pod) bool {
		for _, svc := range ix.s.Services {
			if svc.Metadata.Namespace != ns || len(svc.Spec.Selector) == 0 || !kube.MatchesMap(svc.Spec.Selector, p.Metadata.Labels) {
				continue
			}
			for _, t := range said {
				if wordIn(t, svc.Metadata.Name) {
					return true
				}
			}
		}
		return false
	}
	for _, p := range ix.s.Pods {
		if p.Metadata.Namespace != ns || !named(p) {
			continue
		}
		for _, c := range p.Spec.Containers {
			repo := c.Image
			if i := strings.IndexAny(repo, "@"); i >= 0 {
				repo = repo[:i]
			}
			if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
				repo = repo[:i]
			}
			base := repo[strings.LastIndex(repo, "/")+1:]
			for _, name := range dbImages[kind] {
				if base == name {
					return p, c, true
				}
			}
		}
	}
	return kube.Pod{}, kube.Container{}, false
}

// dbInitOnly is what the official images do with their settings: they create the user, password and database only
// when they initialise an empty data directory. A database pod whose data lives on a claim kept the first ones.
func dbInitOnly(ix *index, app kube.Pod, line, kind string) string {
	p, c, ok := dbPod(ix, app, line, kind)
	if !ok || kind != "PostgreSQL" && kind != "MySQL" {
		return ""
	}
	for _, m := range c.VolumeMounts {
		for _, v := range p.Spec.Volumes {
			if v.Name == m.Name && v.PersistentVolumeClaim != nil {
				return fmt.Sprintf("; the database runs in pod %s (image %s) with its data on claim %s, and that image sets its user, password and database only when it initialises an empty data directory: changing its variables or the Secret later changes nothing in the database",
					p.Metadata.Name, c.Image, v.PersistentVolumeClaim.ClaimName)
			}
		}
	}
	return ""
}

// credentialVars names the container's variables that carry a password or a connection URL, and where each comes
// from: "DB_PASSWORD (Secret db key password)".
func credentialVars(c kube.Container) []string {
	var out []string
	for _, e := range c.Env {
		u := strings.ToUpper(e.Name)
		if !strings.Contains(u, "PASS") && !strings.Contains(u, "PWD") && !strings.HasSuffix(u, "_URL") && !strings.HasSuffix(u, "_URI") && !strings.HasSuffix(u, "_DSN") {
			continue
		}
		switch {
		case e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil:
			out = append(out, fmt.Sprintf("%s (Secret %s key %s)", e.Name, e.ValueFrom.SecretKeyRef.Name, e.ValueFrom.SecretKeyRef.Key))
		case e.ValueFrom != nil && e.ValueFrom.ConfigMapKeyRef != nil:
			out = append(out, fmt.Sprintf("%s (ConfigMap %s key %s)", e.Name, e.ValueFrom.ConfigMapKeyRef.Name, e.ValueFrom.ConfigMapKeyRef.Key))
		case e.Value != "":
			out = append(out, e.Name+" (a literal value in the pod spec)")
		}
	}
	return out
}

// dbAuthRefused is KD410: the database answers, and refuses the app's user and password.
func dbAuthRefused(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBAuth)
	if m == nil {
		return nil
	}
	kind := dbKind(line)
	c, _ := containerSpec(p, cs.Name)
	user := m[1] + m[2] + m[9]
	who := "the app's credentials"
	if user != "" {
		who = "user " + user + "'s password"
	}
	cause := fmt.Sprintf("container %s exits because %s refuses %s: the app reaches the database, and the database says no, so this is not the network", cs.Name, kind, who)
	if m[3] == "NO" || m[5] == "NOAUTH" || m[10] != "" {
		cause = fmt.Sprintf("container %s exits because %s requires a password and the app sent none: the variable or file it takes the password from is empty or unset", cs.Name, kind)
	}
	if vars := credentialVars(c); len(vars) > 0 {
		cause += "; the container takes its credentials from " + strings.Join(vars, ", ")
	}
	cause += dbInitOnly(ix, p, line, kind)
	fix := "Compare the password the app sends with the database's: read the Secret's value (a value saved with a trailing newline, as echo without -n makes, is another password), and set the database user's password to match, or the Secret to the database's. Pods read env only when they start: restart them after changing the Secret."
	if es, cond, ok := staleCredentials(ix, p.Metadata.Namespace, c); ok {
		cause += fmt.Sprintf("; Secret %s is written by ExternalSecret %s, which no longer syncs (%s): a password rotated in the provider does not reach the Secret, which keeps the old one", es.TargetName(), es.Metadata.Name, cond.Reason)
		fix = fmt.Sprintf("Fix ExternalSecret %s's sync (kubectl describe externalsecret %s -n %s gives the provider's error), so the Secret gets the current password; then restart the app's pods.", es.Metadata.Name, word(es.Metadata.Name), word(p.Metadata.Namespace))
	}
	if strings.Contains(cause, "initialises an empty data directory") {
		fix = "Set the password inside the database (ALTER USER ... PASSWORD, or ALTER USER ... IDENTIFIED BY for MySQL) to the one in the Secret, or the Secret back to the password the database was first created with; then restart the app's pods."
	}
	return newProblem(p, cs.Name, "KD410", "Database refuses the app's credentials", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbauth|"+kind+"|"+user, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reServerLog is a line of PostgreSQL's own log: a timestamp, its time zone and the backend's pid before the level.
var reServerLog = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)? \S+ \[\d+\] `)

// askedBeforeInit reports whether a "database does not exist" line is the server's own, written while its image
// was still initialising: the entrypoint makes the database (CREATE DATABASE) or runs an init script after it. A
// client that asks in that window, as a readiness probe's pg_isready does, is refused in the server's log, and the
// refusal is not why the container exits: what the entrypoint logs afterwards is.
func askedBeforeInit(lines []string, line string) bool {
	if !reServerLog.MatchString(line) {
		return false
	}
	at := slices.Index(lines, line)
	for _, l := range lines[at+1:] {
		if l == "CREATE DATABASE" || reInitScript.MatchString(l) {
			return true
		}
	}
	return false
}

// dbMissing is KD411: the database server answers, and has no database of the name the app asks for.
func dbMissing(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBMissing)
	if m == nil || askedBeforeInit(lines, line) {
		return nil
	}
	name, kind := m[1]+m[2], dbKind(line)
	cause := fmt.Sprintf("container %s exits because %s has no database %s: the server answers and accepts the login, and the database the app names was never created there", cs.Name, kind, name)
	fix := fmt.Sprintf("Create database %s on the server (CREATE DATABASE), or point the app at the database that exists.", name)
	if dp, dc, ok := dbPod(ix, p, line, kind); ok {
		for _, e := range dc.Env {
			if (e.Name == "POSTGRES_DB" || e.Name == "MYSQL_DATABASE" || e.Name == "MARIADB_DATABASE") && e.Value != "" && e.Value != name {
				cause += fmt.Sprintf("; the database pod %s creates database %s (%s=%s)", dp.Metadata.Name, e.Value, e.Name, e.Value)
				fix = fmt.Sprintf("Point the app at database %s, the one %s creates, or create %s on the server; %s creates its database only when it initialises an empty data directory, so changing it later creates nothing.", e.Value, e.Name, name, e.Name)
			}
		}
	}
	return newProblem(p, cs.Name, "KD411", "Database the app names does not exist", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbmissing|"+name, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// rePoolVar is a variable that sets how many connections the app keeps open.
var rePoolVar = regexp.MustCompile(`(?i)(?:POOL_?SIZE|MAX_?(?:DB_?)?CONN(?:ECTION)?S|DB_?POOL|CONN(?:ECTION)?_?LIMIT|MAX_OPEN_CONNS)$`)

// dbFull is KD412: the database refuses new connections because all of its are taken. Every replica of every
// client keeps its own pool, so scaling the app out multiplies the connections it holds.
func dbFull(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBFull)
	if m == nil {
		return nil
	}
	kind := dbKind(line)
	if strings.Contains(line, "too many clients") || strings.Contains(line, "connection slots") || strings.Contains(line, "for role") {
		kind = "PostgreSQL"
	}
	limit := map[string]string{"PostgreSQL": "max_connections, 100 by default", "MySQL": "max_connections, 151 by default", "Redis": "maxclients"}[kind]
	cause := fmt.Sprintf("container %s exits because %s has no connections left (%s): every one is taken, by this app's pools and the database's other clients", cs.Name, kind, limit)
	under, raise := "the database's limit", "a higher limit on the database, which costs memory per connection"
	if own := reDBOwnLimit.FindStringSubmatch(line); own != nil {
		kind = "PostgreSQL"
		users := "the clients that log in as it"
		if own[1] == "database" {
			users = "the clients that connect to it"
		}
		cause = fmt.Sprintf("container %s exits because PostgreSQL allows %s %s no more connections (the %s's CONNECTION LIMIT): every one it allows is taken, by %s, while the server itself has slots left",
			cs.Name, own[1], own[2], own[1], users)
		under, raise = "the "+own[1]+"'s limit", fmt.Sprintf("a higher limit (ALTER %s %s CONNECTION LIMIT <n>; -1 removes it)", strings.ToUpper(own[1]), own[2])
	}
	owner := ix.owner(p)
	replicas := int32(0)
	if w, ok := ix.workloads[owner]; ok && w.Spec.Replicas != nil {
		replicas = *w.Spec.Replicas
	}
	c, _ := containerSpec(p, cs.Name)
	for _, e := range c.Env {
		if !rePoolVar.MatchString(e.Name) {
			continue
		}
		if n, err := strconv.Atoi(e.Value); err == nil && replicas > 0 {
			cause += fmt.Sprintf("; %s runs %s and each opens up to %d (%s=%s), %d connections in all", owner, plural(int(replicas), "replica"), n, e.Name, e.Value, int(replicas)*n)
			for _, h := range ix.s.HPAs {
				if h.Metadata.Namespace == owner.Namespace && h.Spec.ScaleTargetRef.Kind == owner.Kind && h.Spec.ScaleTargetRef.Name == owner.Name {
					cause += fmt.Sprintf(", and HPA %s may scale it to %d replicas, %d connections", h.Metadata.Name, h.Spec.MaxReplicas, int(h.Spec.MaxReplicas)*n)
				}
			}
		}
		break
	}
	fix := "Make the connections the clients may open, replicas times pool size for each, fit under " + under + ": smaller pools, a connection pooler in front (PgBouncer, ProxySQL), or " + raise + "."
	return newProblem(p, cs.Name, "KD412", "Database has no connections left", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbfull|"+kind, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reDBHost is a database that turns the connection away before any password: PostgreSQL's pg_hba.conf has no line
// for the client's address, user, database and encryption; MySQL knows the user at no host pattern the address
// matches, or has blocked the address; the client (libpq, lib/pq, pgx, JDBC, node-postgres, asyncpg) wants TLS from
// a server that has none.
var reDBHost = regexp.MustCompile(`no pg_hba\.conf entry for host "([^"]+)", user "([^"]+)", database "([^"]+)"(?:, (SSL off|SSL on|no encryption|SSL encryption|GSS encryption))?` +
	`|Host '([^']+)' is not allowed to connect to this (?:MySQL|MariaDB) server` +
	`|Host '([^']+)' is (blocked) because of many connection errors` +
	`|(server does not support SSL, but SSL was required|pq: SSL is not enabled on the server|server refused TLS connection|The server does not support SSL(?: connections)?|rejected SSL upgrade)` +
	`|(Connections using insecure transport are prohibited while --require_secure_transport=ON)`)

// dbRefusesHost is KD413: a container exits because the database refuses connections from its address, or of its
// kind (unencrypted, or encrypted where the server has no TLS), before it looks at a password.
func dbRefusesHost(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBHost)
	if m == nil {
		return nil
	}
	ns := p.Metadata.Namespace
	addr := func(a string) string {
		if a == p.Status.PodIP && a != "" {
			return a + ", the pod's own address, which changes with every new pod"
		}
		return a
	}
	var cause, fix, key string
	switch {
	case m[1] != "":
		key = "pghba"
		cause = fmt.Sprintf("container %s exits because PostgreSQL's pg_hba.conf has no line that lets user %s connect to database %s from %s", cs.Name, m[2], m[3], addr(m[1]))
		where := "pg_hba.conf"
		if dp, _, ok := dbPod(ix, p, line, "PostgreSQL"); ok {
			for _, v := range dp.Spec.Volumes {
				if v.ConfigMap == nil {
					continue
				}
				if ks, ok, _ := ix.keySet("configmap", ns, v.ConfigMap.Name); ok && slices.Contains(ks.Keys, "pg_hba.conf") {
					cause += fmt.Sprintf("; the database pod %s reads pg_hba.conf from ConfigMap %s", dp.Metadata.Name, v.ConfigMap.Name)
					where = fmt.Sprintf("key pg_hba.conf of ConfigMap %s (a ConfigMap volume is updated in place within a minute, a subPath mount never)", v.ConfigMap.Name)
					break
				}
			}
		}
		fix = fmt.Sprintf("Add a line to %s for the pod network's address range, not one pod's address (host %s %s <pod CIDR> scram-sha-256), and reload the server (SELECT pg_reload_conf()).", where, m[3], m[2])
		if enc := m[4]; enc == "no encryption" || enc == "SSL off" {
			cause += "; the connection is unencrypted, and where the lines that match are hostssl, the server takes only TLS from there"
			fix += " If the server is meant to take TLS only, have the app ask for it: sslmode=require in its connection string, or PGSSLMODE=require."
		}
	case m[5] != "":
		key = "myhost"
		cause = fmt.Sprintf("container %s exits because MySQL has the user only at host patterns that %s does not match: MySQL accounts are user@host, and one made for localhost or another network does not let a pod in", cs.Name, addr(m[5]))
		fix = "Create the account for the pod network (CREATE USER 'app'@'10.%' ... or '%') and grant it what the app needs; the image's MYSQL_USER is created at '%'."
	case m[7] == "blocked":
		key = "myblocked"
		cause = fmt.Sprintf("container %s exits because MySQL has blocked address %s after more failed connections from it than max_connect_errors allows: an earlier client there failed again and again, so the server refuses everything from it", cs.Name, addr(m[6]))
		fix = "Unblock it with FLUSH HOSTS (or mysqladmin flush-hosts; TRUNCATE performance_schema.host_cache in MySQL 8.0.23 and on) and fix what failed; a probe or a load balancer health check that opens a TCP connection and closes it without a handshake counts as a failure, so raise max_connect_errors or point it elsewhere."
	case m[9] != "":
		key = "mytls"
		cause = fmt.Sprintf("container %s exits because MySQL requires TLS (require_secure_transport=ON) and the app connects without it", cs.Name)
		fix = "Have the app connect over TLS (ssl-mode=REQUIRED, or the driver's tls or useSSL setting, with the server's CA to verify it), or turn require_secure_transport off if the connection need not be encrypted inside the cluster."
	default:
		key = "pgssl"
		cause = fmt.Sprintf("container %s exits because it asks PostgreSQL for TLS (sslmode require or stricter) and the server has no TLS: ssl is off there", cs.Name)
		fix = "Turn TLS on in the server (ssl = on, with ssl_cert_file and ssl_key_file), or set sslmode=prefer (or disable) in the app's connection string or PGSSLMODE if the connection need not be encrypted inside the cluster."
	}
	return newProblem(p, cs.Name, "KD413", "Database refuses the app's address or connection type", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reDBReadOnly is a write refused because the server is a read-only replica (or set read-only): Redis's READONLY,
// MongoDB's not primary, PostgreSQL's read-only transaction (a standby, or default_transaction_read_only), MySQL's
// --read-only.
var reDBReadOnly = regexp.MustCompile(`READONLY You can't write against a read only replica` +
	`|\b(?:NotWritablePrimary|NotPrimaryNoSecondaryOk|NotMasterNoSlaveOk)\b|MongoServerError: not primary|not master and (?:slaveOk|secondaryOk)=false` +
	`|cannot execute [A-Z]+(?: [A-Z]+)? in a read-only transaction` +
	`|is running with the --(?:super-)?read-only option so it cannot execute this statement`)

// rePrimaryName and reReplicaName tell a database's Services apart by the names operators and charts give them:
// redis-master and redis-replicas (Bitnami), shop-rw and shop-ro (CloudNativePG), shop and shop-repl (Zalando).
var (
	rePrimaryName = regexp.MustCompile(`(?:^|-)(?:master|primary|leader|rw|writer)(?:-|$)`)
	reReplicaName = regexp.MustCompile(`(?:^|-)(?:replicas?|slaves?|ro|r|repl|readers?|read|standby|secondary)(?:-|$)`)
)

// dbReplicaWrite is KD414: a container exits because the database refuses its write as a replica: the app reaches a
// read-only server, through a Service that selects replicas, or the replicas with the primary.
func dbReplicaWrite(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBReadOnly)
	if m == nil {
		return nil
	}
	kind := "MongoDB"
	switch {
	case strings.Contains(line, "READONLY"):
		kind = "Redis"
	case strings.Contains(line, "read-only option"):
		kind = "MySQL"
	case strings.Contains(line, "read-only transaction"):
		kind = "PostgreSQL"
	}
	ns := p.Metadata.Namespace
	said := []string{line}
	if c, ok := containerSpec(p, cs.Name); ok {
		for _, e := range c.Env {
			said = append(said, e.Value)
		}
	}
	var called *kube.Service
	var primaries []string
	for i, svc := range ix.s.Services {
		if svc.Metadata.Namespace != ns {
			continue
		}
		for _, t := range said {
			if called == nil && wordIn(t, svc.Metadata.Name) {
				called = &ix.s.Services[i]
			}
		}
		if rePrimaryName.MatchString(svc.Metadata.Name) {
			primaries = append(primaries, svc.Metadata.Name)
		}
	}
	cause := fmt.Sprintf("container %s exits because %s refuses its write: the server it reached is a read-only replica", cs.Name, kind)
	fix := "Point the app's writes at the primary: the Service that selects it alone, not the replicas'."
	if kind == "PostgreSQL" {
		cause = fmt.Sprintf("container %s exits because PostgreSQL refuses its write in a read-only transaction: the server it reached is a standby, or sets default_transaction_read_only", cs.Name)
	}
	if called != nil {
		n := 0
		for _, q := range ix.s.Pods {
			if q.Metadata.Namespace == ns && len(called.Spec.Selector) > 0 && kube.MatchesMap(called.Spec.Selector, q.Metadata.Labels) {
				n++
			}
		}
		switch {
		case reReplicaName.MatchString(called.Metadata.Name):
			cause += fmt.Sprintf("; the app calls Service %s, which by its name serves the replicas", called.Metadata.Name)
		case n > 1 && !rePrimaryName.MatchString(called.Metadata.Name):
			cause += fmt.Sprintf("; the app calls Service %s, which selects %d pods, the primary and the replicas alike, so its connections land on a replica in turn", called.Metadata.Name, n)
		default:
			cause += fmt.Sprintf("; the app calls Service %s", called.Metadata.Name)
		}
		if len(primaries) > 0 && !slices.Contains(primaries, called.Metadata.Name) {
			cause += fmt.Sprintf("; Service %s serves the primary", primaries[0])
			fix = fmt.Sprintf("Point the app's writes at Service %s, the primary's, in place of %s; send reads to the replicas only from a connection of their own.", primaries[0], called.Metadata.Name)
		}
	}
	if kind == "MongoDB" {
		fix += " For MongoDB, give the driver the replica set (mongodb://host-0,host-1,host-2/?replicaSet=rs0), so it finds the primary itself, rather than one member's address."
	}
	return newProblem(p, cs.Name, "KD414", "App writes to a database replica that is read-only", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbreadonly|"+kind, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// staleCredentials finds an ExternalSecret that writes a Secret the container takes variables from and no longer
// syncs it.
func staleCredentials(ix *index, ns string, c kube.Container) (kube.ExternalSecret, kube.Condition, bool) {
	var names []string
	for _, e := range c.Env {
		if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
			names = append(names, e.ValueFrom.SecretKeyRef.Name)
		}
	}
	for _, f := range c.EnvFrom {
		if f.SecretRef != nil {
			names = append(names, f.SecretRef.Name)
		}
	}
	for _, e := range ix.s.ExternalSecrets {
		if e.Metadata.Namespace != ns || !slices.Contains(names, e.TargetName()) {
			continue
		}
		if cond, ok := kube.FindCondition(e.Status.Conditions, "Ready"); ok && cond.Status == "False" {
			return e, cond, true
		}
	}
	return kube.ExternalSecret{}, kube.Condition{}, false
}

// envEvidence cites the container's env: literal values, and the ConfigMap and Secret keys the rest come from.
func envEvidence(p kube.Pod, container string) Evidence {
	return Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's variables and where they come from", container),
		Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].env}`, container))}
}

// reDBNoTable is a query for a table the database does not have: PostgreSQL's relation does not exist (psql, and
// psycopg's UndefinedTable), MySQL's Table 'db.t' doesn't exist (1146), SQLite's no such table.
var reDBNoTable = regexp.MustCompile(`relation "([^"]+)" does not exist|Table '[^'.]+\.([^']+)' doesn't exist|no such table: ([\w.]+)`)

// reMigrates is a command that runs a schema migration tool.
var reMigrates = regexp.MustCompile(`(?i)\bmigrat|\balembic\b|\bflyway\b|\bliquibase\b|\bgoose\b|db:migrate|\bdbmate\b|\batlas\b schema|\bsqitch\b`)

// migrationRunner says what in the namespace runs the app's schema migrations and how it went: a Job, by its name or
// command, or one of the pod's init containers. found is false when nothing does.
func migrationRunner(ix *index, p kube.Pod, what string) (said string, ev *Evidence, found bool) {
	ns := p.Metadata.Namespace
	for _, c := range p.Spec.InitContainers {
		if reMigrates.MatchString(c.Name + " " + strings.Join(c.Command, " ") + " " + strings.Join(c.Args, " ")) {
			return fmt.Sprintf("init container %s runs the migrations and finished before the app started, so it migrated a database or schema other than the one the app queries, or a revision without this %s", c.Name, what), nil, true
		}
	}
	for _, j := range ix.s.Jobs {
		if j.Metadata.Namespace != ns {
			continue
		}
		cmd := j.Metadata.Name
		for _, c := range j.Spec.Template.Spec.Containers {
			cmd += " " + strings.Join(c.Command, " ") + " " + strings.Join(c.Args, " ")
		}
		if !reMigrates.MatchString(cmd) {
			continue
		}
		e := Evidence{Object: j.Ref(), What: fmt.Sprintf("Job %s's state", j.Metadata.Name), Command: cmdGet("job", ns, j.Metadata.Name, "{.status}")}
		switch {
		case j.Status.Succeeded > 0:
			return fmt.Sprintf("Job %s ran the migrations and succeeded, so it migrated a database or schema other than the one the app queries, or a revision without this %s", j.Metadata.Name, what), &e, true
		case j.Status.Failed > 0 && j.Status.Active == 0:
			return fmt.Sprintf("Job %s, which runs the migrations, failed", j.Metadata.Name), &e, true
		default:
			return fmt.Sprintf("Job %s, which runs the migrations, has not finished: the app started before its schema was made", j.Metadata.Name), &e, true
		}
	}
	return "", nil, false
}

// dbNoTable is KD415: the app queries a table the database does not have: its schema was never migrated, or was
// migrated somewhere else.
func dbNoTable(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBNoTable)
	if m == nil {
		return nil
	}
	table := m[1] + m[2] + m[3]
	kind := "PostgreSQL"
	switch {
	case m[2] != "":
		kind = "MySQL"
	case m[3] != "":
		kind = "SQLite"
	}
	cause := fmt.Sprintf("container %s exits because %s has no table %s: the app reaches the database and logs in, and the schema it expects was never made there", cs.Name, kind, table)
	fix := "Run the app's migrations against the database it queries before the app starts: a Job (a Helm pre-install and pre-upgrade hook, or an Argo CD PreSync hook) or an init container that runs the migration tool."
	said, jev, found := migrationRunner(ix, p, "table")
	switch {
	case found:
		cause += "; " + said
		if jev != nil {
			ev = append(ev, *jev)
			fix = "Read the migration Job's log (kubectl logs job/<name>), fix what it ran against or why it failed, and run it again before the app; compare the database it connects to with the app's."
		}
	default:
		cause += "; nothing in the namespace runs migrations: no Job and no init container whose name or command does"
	}
	return newProblem(p, cs.Name, "KD415", "App queries a table its database does not have", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbnotable|"+table, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reDBNoColumn is a query for a column a table does not have: PostgreSQL's column "c" (of relation "t") does not
// exist, MySQL's Unknown column 'c' in 'field list' (1054), SQLite's no such column and table t has no column named c.
var reDBNoColumn = regexp.MustCompile(`column "([^"]+)"(?: of relation "([^"]+)")? does not exist` +
	`|Unknown column '([^']+)' in '[^']+'` +
	`|no such column: ([\w.]+)|table (\w+) has no column named (\w+)`)

// dbNoColumn is KD419: the table is there and lacks a column the app's code queries: the schema is a migration behind
// the code, or the migrations ran against another database.
func dbNoColumn(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBNoColumn)
	if m == nil {
		return nil
	}
	column, table := m[1]+m[3]+m[4]+m[6], m[2]+m[5]
	kind := "PostgreSQL"
	switch {
	case m[3] != "":
		kind = "MySQL"
	case m[4] != "" || m[6] != "":
		kind = "SQLite"
	}
	where := "the table it queries in " + kind
	if table != "" {
		where = kind + "'s table " + table
	}
	cause := fmt.Sprintf("container %s exits because %s has no column %s: the table exists, so the schema was migrated once, and is behind the code the image runs", cs.Name, where, column)
	fix := "Run the migration that adds the column before the new code starts (a Job as a Helm pre-upgrade or Argo CD PreSync hook, or an init container), or roll the image back to the version the schema matches."
	said, jev, found := migrationRunner(ix, p, "column")
	switch {
	case found:
		cause += "; " + said
		if jev != nil {
			ev = append(ev, *jev)
		}
	default:
		cause += "; nothing in the namespace runs migrations, so a new image's schema changes reach the database only by hand"
	}
	return newProblem(p, cs.Name, "KD419", "App queries a column its database does not have", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbnocolumn|"+table+"."+column, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reDBDenied is a statement the database refuses the app's user: PostgreSQL's permission denied for a schema, table,
// sequence or database, or must be owner; MySQL's command denied (1142) and access denied to a database (1044).
var reDBDenied = regexp.MustCompile(`permission denied for (schema|table|relation|sequence|database|function|view) "?([\w.]+)"?` +
	`|must be owner of ((?:table|relation|schema|database) [\w.]+)` +
	`|([A-Z]+) command denied to user '([^']+)'@'[^']*' for table '([^']+)'` +
	`|Access denied for user '([^']+)'@'[^']*' to database '([^']+)'` +
	`|not authorized on (\w+) to execute command \{ ?(\w+)` +
	`|NOPERM (?:User (\S+) has no permissions to run the '([^']+)' command|this user has no permissions to access one of the keys)`)

// dbUser is the user name the container's env gives the database, and the variable it is in.
func dbUser(c kube.Container) (string, string) {
	for _, e := range c.Env {
		u := strings.ToUpper(e.Name)
		if e.Value != "" && (strings.HasSuffix(u, "_USER") || strings.HasSuffix(u, "_USERNAME") || u == "PGUSER") {
			return e.Value, e.Name
		}
	}
	return "", ""
}

// dbPrivilege is KD416: the database lets the app in and refuses a statement: the user it logs in as lacks a grant.
func dbPrivilege(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBDenied)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	user, userVar := dbUser(c)
	var cause, fix, key string
	switch {
	case m[1] != "" || m[3] != "":
		object := m[1] + " " + m[2]
		if m[3] != "" {
			object = m[3] + ", which only its owner may change"
		}
		who := "the user it logs in as"
		if user != "" {
			who = fmt.Sprintf("user %s (%s)", user, userVar)
		}
		key = "pgdenied|" + m[2] + m[3]
		cause = fmt.Sprintf("container %s exits because PostgreSQL refuses %s a statement on %s: the login works and the user lacks the grant", cs.Name, who, object)
		owner := user
		if owner == "" {
			owner = "<user>"
		}
		fix = fmt.Sprintf("Grant the user what the app does there (GRANT USAGE, CREATE ON SCHEMA ...; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ...; and ALTER DEFAULT PRIVILEGES for tables made later), or make it the owner (ALTER DATABASE ... OWNER TO %s).", owner)
		if m[1] == "schema" && strings.TrimPrefix(m[2], `"`) == "public" {
			cause += "; since PostgreSQL 15 only the database's owner may create in schema public, and a user made by an init script is not the owner"
		}
		if dp, dc, ok := dbPod(ix, p, line, "PostgreSQL"); ok {
			for _, e := range dc.Env {
				if e.Name == "POSTGRES_USER" && e.Value != "" && e.Value != user {
					cause += fmt.Sprintf("; the database pod %s's image made %s (POSTGRES_USER) the owner", dp.Metadata.Name, e.Value)
				}
			}
		}
	case m[4] != "":
		key = "mydenied|" + m[6]
		cause = fmt.Sprintf("container %s exits because MySQL refuses user %s the %s statement on table %s: the login works and the account lacks the grant", cs.Name, m[5], m[4], m[6])
		fix = fmt.Sprintf("GRANT %s ON <database>.%s TO '%s'@'%%' (or on <database>.* for the app's own database); an account is user@host, so grant it at the host pattern the app logs in from.", m[4], m[6], m[5])
	case m[9] != "":
		key = "mongodenied|" + m[9]
		cause = fmt.Sprintf("container %s exits because MongoDB refuses it the %s command on database %s: the login works and the user's roles do not cover it", cs.Name, m[10], m[9])
		fix = fmt.Sprintf("Grant the user a role on database %s that allows %s (readWrite for an app's own data: db.grantRolesToUser(\"<user>\", [{role: \"readWrite\", db: \"%s\"}])); a user made in admin has roles only where they were given, and the authSource the app logs in with must be the database the user was made in.", m[9], m[10], m[9])
	case strings.Contains(line, "NOPERM"):
		key = "redisnoperm|" + m[12]
		who := "its ACL user"
		if m[11] != "" {
			who = "ACL user " + m[11]
		}
		cause = fmt.Sprintf("container %s exits because Redis refuses %s a command: the login works and the user's ACL rules do not allow it", cs.Name, who)
		if m[12] != "" {
			cause = fmt.Sprintf("container %s exits because Redis refuses %s the %s command: the login works and the user's ACL rules do not allow it", cs.Name, who, m[12])
		}
		fix = "Give the user the commands and keys it needs (ACL SETUSER <user> +@write ~<prefix>:*, or the users file the server loads; ACL LOG shows what was refused), or have the app use the keys its rules allow."
	default:
		key = "mydbdenied|" + m[8]
		cause = fmt.Sprintf("container %s exits because MySQL lets user %s log in and refuses it database %s: the account has no grant on it", cs.Name, m[7], m[8])
		fix = fmt.Sprintf("GRANT ALL ON %s.* TO '%s'@'%%' (or the statements the app needs); the image's MYSQL_USER gets grants only on MYSQL_DATABASE.", m[8], m[7])
	}
	return newProblem(p, cs.Name, "KD416", "Database refuses the app's user a statement", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// The database server's own start (KD417): data written by another major version than the image runs.
var (
	rePGIncompatible = regexp.MustCompile(`initialized by PostgreSQL version (\d+), which is not compatible with this version (\d+(?:\.\d+)*)`)
	// The notice is longer than the log lines kept, so its line naming the old data is matched as well as its first.
	rePG18Layout  = regexp.MustCompile(`in 18\+, these Docker images are configured to store database data in a|Counter to that, there appears to be PostgreSQL data in:`)
	reMyDowngrade = regexp.MustCompile(`Cannot downgrade from (\d+) to (\d+)|Cannot boot server version (\d+) on data directory built by version (\d+)`)
)

// dataMount names the volume a container mounts at the path, and its claim if it has one: "claim data-db-0 (volume
// data)" or "volume data (emptyDir)".
func dataMount(p kube.Pod, c kube.Container, path string) (string, bool) {
	for _, m := range c.VolumeMounts {
		if strings.TrimSuffix(m.MountPath, "/") != path {
			continue
		}
		for _, v := range p.Spec.Volumes {
			if v.Name != m.Name {
				continue
			}
			if v.PersistentVolumeClaim != nil {
				return fmt.Sprintf("claim %s (volume %s)", v.PersistentVolumeClaim.ClaimName, v.Name), true
			}
			return fmt.Sprintf("volume %s", v.Name), true
		}
	}
	return "", false
}

// imageMajor is the version an image's tag starts with, "18" of postgres:18.6-alpine, or "" with no tag.
func imageMajor(image string) string {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	i := strings.LastIndex(image, ":")
	if i < strings.LastIndex(image, "/") || i < 0 {
		return ""
	}
	tag := image[i+1:]
	n := 0
	for n < len(tag) && tag[n] >= '0' && tag[n] <= '9' {
		n++
	}
	return tag[:n]
}

// dbDataVersion is KD417: the database server exits at start because its data directory was written by another
// major version than its image runs: an image upgraded without upgrading the data, or PostgreSQL 18's images, which
// keep data under /var/lib/postgresql/18/docker, finding a volume at the old path /var/lib/postgresql/data.
func dbDataVersion(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	var cause, fix, key, said string
	if line, m := lastMatch(lines, rePGIncompatible); m != nil {
		said, key = line, "pgmajor|"+m[1]
		cause = fmt.Sprintf("container %s exits at start because its data directory was made by PostgreSQL %s and the image runs %s: a major version cannot read another's data files, so the image was upgraded without upgrading the data", cs.Name, m[1], m[2])
		if where, ok := dataMount(p, c, pgData(c)); ok {
			cause += "; the data is on " + where
		}
		fix = fmt.Sprintf("Run the image of the data's version again (postgres:%s) so the database starts, then upgrade the data: pg_upgrade with both versions' binaries, or pg_dumpall from %s and a restore into a new %s volume. An operator (CloudNativePG, Zalando) can do the major upgrade.", m[1], m[1], strings.SplitN(m[2], ".", 2)[0])
	} else if i := lineIndex(lines, rePG18Layout); i >= 0 {
		said, key = lines[i], "pg18layout"
		found := ""
		for j := i; j < len(lines) && j < i+12; j++ {
			if strings.Contains(lines[j], "appears to be PostgreSQL data in:") && j+1 < len(lines) {
				found = strings.TrimSpace(lines[j+1])
			}
		}
		cause = fmt.Sprintf("container %s exits at start because PostgreSQL 18's image keeps its data under /var/lib/postgresql/18/docker and refuses to start while there is data, or a volume, at the old path /var/lib/postgresql/data", cs.Name)
		if found != "" {
			cause += ": it found " + found
		}
		if where, ok := dataMount(p, c, "/var/lib/postgresql/data"); ok {
			cause += "; the container mounts " + where + " at /var/lib/postgresql/data"
		}
		fix = "Mount the data volume at /var/lib/postgresql (the image keeps each major version's data in its own directory there, which pg_upgrade --link needs). If the volume holds an older major's data, run that major's image until it is upgraded (pg_upgrade, or dump and restore); to keep 18's data at the old path, set PGDATA=/var/lib/postgresql/data."
		if strings.Contains(found, "unused mount/volume") {
			fix = "Mount the volume at /var/lib/postgresql instead of /var/lib/postgresql/data: the volume is empty, and PostgreSQL 18's image puts its data in /var/lib/postgresql/18/docker under it. Or set PGDATA=/var/lib/postgresql/data to keep the old layout."
		}
	} else if line, m := lastMatch(lines, reMyDowngrade); m != nil {
		from, to := m[1]+m[4], m[2]+m[3]
		said, key = line, "mydowngrade"
		cause = fmt.Sprintf("container %s exits at start because its data directory was written by MySQL %s and the image runs the older %s: MySQL cannot go back to an earlier version on the same data", cs.Name, from, to)
		fix = "Run the image of the data's version (or newer) again: an image tag that floats (mysql:8, mysql:latest) or a rollback moved it back. Pin the image by version and digest; to go back for real, dump with the newer version and restore into a new volume."
	} else {
		return nil
	}
	cause += fmt.Sprintf("; the image is %s", c.Image)
	return newProblem(p, cs.Name, "KD417", "Database's data is from another version than its image", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(said, 200)), key, fix,
		append(ev, Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's image and where its data volume is mounted", cs.Name),
			Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].image}{"\n"}{.spec.containers[?(@.name=="%s")].volumeMounts}`, cs.Name, cs.Name))})...)
}

// pgData is where the container keeps PostgreSQL's data: its PGDATA, or the path the images use.
func pgData(c kube.Container) string {
	for _, e := range c.Env {
		if e.Name == "PGDATA" && e.Value != "" {
			return strings.TrimSuffix(e.Value, "/")
		}
	}
	if maj, err := strconv.Atoi(imageMajor(c.Image)); err == nil && maj >= 18 {
		return "/var/lib/postgresql"
	}
	return "/var/lib/postgresql/data"
}

// lineIndex is the index of the last line the pattern matches, or -1.
func lineIndex(lines []string, re *regexp.Regexp) int {
	for i := len(lines) - 1; i >= 0; i-- {
		if re.MatchString(lines[i]) {
			return i
		}
	}
	return -1
}

// reDBClientOld is a database client in the image too old, or built without what it needs, for the way the server
// authenticates or the protocol it speaks: MySQL 8's caching_sha2_password to a client that cannot load it, Node's
// mysql package (ER_NOT_SUPPORTED_AUTH_MODE), PyMySQL without cryptography; PostgreSQL's SCRAM (the default password
// method since 14) to libpq before 10 or an old lib/pq; and a MongoDB driver whose wire versions the server's do
// not overlap; and Connector/J refusing to fetch the server's RSA key over plain text.
var reDBClientOld = regexp.MustCompile(`(?:Authentication plugin '|authentication method unknown to the client \[)(caching_sha2_password|sha256_password)` +
	`|(ER_NOT_SUPPORTED_AUTH_MODE|Client does not support authentication protocol requested by server)` +
	`|'(cryptography)' package is required for sha256_password or caching_sha2_password` +
	`|(SCRAM) authentication requires libpq version 10` +
	`|pq: unknown authentication response: (10)` +
	`|reports (?:(maximum|minimum) )?wire version (\d+), but this version of (?:the )?([\w.-]+(?: Driver)?) requires at (?:least|most) (\d+)` +
	`|(Public Key Retrieval is not allowed)`)

// dbClientOld is KD440: the server is up and the credentials may be right, and the client library in the app's image
// cannot speak to it.
func dbClientOld(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBClientOld)
	if m == nil {
		return nil
	}
	kind, cause, fix := "MySQL", "", ""
	switch {
	case m[1] != "":
		cause = fmt.Sprintf("the MySQL client library in its image cannot load the %s authentication plugin, the default for users since MySQL 8.0", m[1])
		fix = "Use a client library that supports caching_sha2_password (libmysqlclient 8.0 or later, PHP 7.4's mysqlnd or later, MySQL Connector/J 8); creating the user WITH mysql_native_password is a stopgap that MySQL 8.4 disables by default and MySQL 9 removes."
	case m[2] != "":
		cause = "Node's mysql package does not support caching_sha2_password, the default authentication plugin since MySQL 8.0"
		fix = "Replace the mysql package with mysql2, which supports caching_sha2_password and has the same API; creating the user WITH mysql_native_password is a stopgap that MySQL 8.4 disables by default and MySQL 9 removes."
	case m[3] != "":
		cause = "PyMySQL needs the cryptography package for MySQL 8's caching_sha2_password when the connection is not TLS, and the image does not have it"
		fix = "Install PyMySQL with its rsa extra (pip install 'PyMySQL[rsa]'), which brings cryptography, or connect over TLS."
	case m[4] != "":
		kind = "PostgreSQL"
		cause = "the server stores the password as SCRAM-SHA-256, the default since PostgreSQL 14, and the libpq in the app's image is older than 10, which cannot do SCRAM"
		fix = "Upgrade libpq in the image (or the driver that bundles it, such as psycopg2-binary) to 10 or later; setting the server's password_encryption to md5 and the password again is a stopgap that PostgreSQL 18 deprecates."
	case m[5] != "":
		kind = "PostgreSQL"
		cause = "the server asks for SCRAM-SHA-256 (authentication request 10), the default since PostgreSQL 14, and the app's github.com/lib/pq is older than 1.1, which cannot do SCRAM"
		fix = "Upgrade github.com/lib/pq to 1.1 or later (go get github.com/lib/pq@latest), or move to pgx."
	case m[10] != "":
		cause = "MySQL's caching_sha2_password sends the password over a plain connection only encrypted with the server's RSA key, and MySQL Connector/J may not fetch that key unless allowPublicKeyRetrieval is set"
		fix = "Connect over TLS (sslMode=REQUIRED), or add allowPublicKeyRetrieval=true to the JDBC URL, which trusts the key the server sends; logging in once over TLS also caches the password on the server until it restarts."
	default:
		kind = "MongoDB"
		if m[6] != "minimum" {
			cause = fmt.Sprintf("the server's newest wire version is %s and %s needs at least %s: the server is older than this driver supports", m[7], m[8], m[9])
			fix = fmt.Sprintf("Upgrade the MongoDB server to a version %s supports, or pin a driver release that still supports this server.", m[8])
		} else {
			cause = fmt.Sprintf("the server's oldest wire version is %s and %s speaks at most %s: the driver in the image is older than this server supports", m[7], m[8], m[9])
			fix = fmt.Sprintf("Upgrade %s in the image to a release that supports this server's version (the driver's compatibility table lists them).", m[8])
		}
	}
	if dp, dc, ok := dbPod(ix, p, line, kind); ok {
		cause += fmt.Sprintf("; the server is pod %s, image %s", dp.Metadata.Name, dc.Image)
		ev = append(ev, Evidence{Object: dp.Ref(), What: "the database's image", Command: cmdGet("pod", dp.Metadata.Namespace, dp.Metadata.Name, "{.spec.containers[*].image}")})
	}
	return newProblem(p, cs.Name, "KD440", "Database client in the image cannot talk to the server", Critical,
		fmt.Sprintf("container %s exits because %s: the %s server answers, so it is not the network or, as far as it got, the credentials%s; its log says: %q", cs.Name, cause, kind, initNote(p, cs.Name), clip(line, 200)),
		"dbclient|"+kind, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reDBStarting is a database that answers and is not ready to serve: PostgreSQL starting up, in recovery or shutting
// down (57P03); Redis loading its dataset into memory.
var reDBStarting = regexp.MustCompile(`the database system is (starting up|in recovery mode|not yet accepting connections|not accepting connections|shutting down)` +
	`|(LOADING) (?:Redis|Valkey) is loading the dataset in memory`)

// dbStarting is KD442: the app reached its database while the server was starting or stopping, and exits on that
// one refusal instead of trying again; when the database pod keeps restarting, that is the cause to fix.
func dbStarting(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBStarting)
	if m == nil {
		return nil
	}
	kind, state := "PostgreSQL", m[1]
	if m[2] != "" {
		kind, state = "Redis", "loading its dataset into memory"
	}
	cause := fmt.Sprintf("container %s exits because %s answered that it is %s and the app gives up on that one refusal instead of trying again", cs.Name, kind, state)
	fix := "Have the app retry its first connection with backoff (most pools and ORMs have a setting for it), or hold it back with an init container that waits for the server (pg_isready -h <host>, redis-cli -h <host> ping until PONG); the database's readinessProbe does not delay other pods."
	key := "dbstarting|" + kind
	if state == "not accepting connections" {
		// The one state that no wait ends: PostgreSQL says it of a standby with hot_standby off, and only of that.
		cause = fmt.Sprintf("container %s exits because the PostgreSQL server it reaches is a standby with hot_standby off, which takes no connections at all while it is a standby", cs.Name)
		fix = "Point the app at the primary (its Service, or the operator's read-write one); or, to read from this server, set hot_standby = on, the default, in its configuration and restart it. Trying again does not help."
		return newProblem(p, cs.Name, "KD442", "Database is a standby that takes no connections", Critical,
			fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key+"|standby", fix, append(ev, envEvidence(p, cs.Name))...)
	}
	if dp, dc, ok := dbPod(ix, p, line, kind); ok {
		e := Evidence{Object: dp.Ref(), What: "the database pod's restarts and readiness", Command: cmdGet("pod", dp.Metadata.Namespace, dp.Metadata.Name, "{.status.containerStatuses}")}
		for _, ds := range dp.Status.ContainerStatuses {
			if ds.Name != dc.Name {
				continue
			}
			switch {
			case ds.RestartCount > 0:
				why := ""
				if t := ds.LastTerminationState.Terminated; t != nil && t.Reason != "" {
					why = fmt.Sprintf(", last %s with exit code %d", t.Reason, t.ExitCode)
				}
				cause += fmt.Sprintf("; the database pod %s has restarted %d times%s, and each restart is a window in which it turns the app away", dp.Metadata.Name, ds.RestartCount, why)
				fix = fmt.Sprintf("Find why database pod %s restarts (its own finding, or kubectl logs --previous) and fix that first; then have the app retry its first connection with backoff.", dp.Metadata.Name)
				key += "|restarts"
			case !ds.Ready:
				cause += fmt.Sprintf("; the database pod %s is not ready yet", dp.Metadata.Name)
			case dc.ReadinessProbe == nil:
				// Without a probe a container is ready the moment it runs, whatever the server in it says.
				probe := "pg_isready"
				if kind == "Redis" {
					probe = "redis-cli ping"
				}
				cause += fmt.Sprintf("; the database pod %s has not restarted, and it has no readiness probe, so Kubernetes calls it ready whether or not the server takes connections yet", dp.Metadata.Name)
				fix += fmt.Sprintf(" Give the database pod a readinessProbe (%s), so its state says when it can be used; its log says what it is still doing.", probe)
			default:
				cause += fmt.Sprintf("; the database pod %s is ready now and has not restarted, so the app started before it was", dp.Metadata.Name)
			}
		}
		ev = append(ev, e)
	}
	return newProblem(p, cs.Name, "KD442", "App gives up on a database that is still starting", Warning,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix, append(ev, envEvidence(p, cs.Name))...)
}

var (
	// reDBNoRole is PostgreSQL refusing a login as a role it does not have.
	reDBNoRole = regexp.MustCompile(`FATAL: +role "([^"]+)" does not exist`)
	// reInitScript is the postgres image's entrypoint running a script from /docker-entrypoint-initdb.d.
	reInitScript = regexp.MustCompile(`(?:sourcing|running) (/docker-entrypoint-initdb\.d/\S+)`)
)

// dbNoRole is KD445: PostgreSQL has no role by the name a client logs in as. In the postgres image's own init
// scripts that is psql's default, postgres, which the image does not create when POSTGRES_USER names another; in an
// app, a user that was never created, or was created by a variable changed after the data directory was made.
func dbNoRole(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBNoRole)
	if m == nil {
		return nil
	}
	role := m[1]
	c, _ := containerSpec(p, cs.Name)
	script := ""
	for _, l := range lines {
		if sm := reInitScript.FindStringSubmatch(l); sm != nil {
			script = sm[1]
		}
	}
	var cause, fix string
	if su := envValue(c, "POSTGRES_USER"); script != "" && su != "" && su != role {
		cause = fmt.Sprintf("container %s exits while it initialises the database: init script %s logs in as role %s, psql's default, and the image created only %s (POSTGRES_USER), the superuser it makes in place of %s, so the script fails and the entrypoint stops", cs.Name, script, role, su, role)
		fix = "Have the script log in as the superuser the image made: psql -v ON_ERROR_STOP=1 --username \"$POSTGRES_USER\" --dbname \"$POSTGRES_DB\", as the image's documentation writes it."
		claim := ""
		for _, v := range p.Spec.Volumes {
			if v.PersistentVolumeClaim != nil {
				claim = v.PersistentVolumeClaim.ClaimName
			}
		}
		if claim != "" {
			fix += fmt.Sprintf(" The failed start left an initialised data directory on claim %s, and the image runs its scripts only on an empty one: start on an empty volume, or run the script by hand.", claim)
		} else {
			fix += " The data directory is in the container, so each start begins empty and runs the scripts again."
		}
	} else {
		cause = fmt.Sprintf("container %s exits because PostgreSQL has no role %s: the server answers, and the user the app logs in as was never created there", cs.Name, role)
		if u, v := dbUser(c); u == role {
			cause += fmt.Sprintf(" (%s=%s)", v, u)
		}
		fix = fmt.Sprintf("Create role %s on the server (CREATE ROLE %s LOGIN PASSWORD ...), from an init script or the operator that runs the database, or log in as a role that exists.", role, role)
		if dp, dc, ok := dbPod(ix, p, line, "PostgreSQL"); ok {
			if su := envValue(dc, "POSTGRES_USER"); su != "" && su != role {
				cause += fmt.Sprintf("; the database pod %s's image makes %s (POSTGRES_USER)", dp.Metadata.Name, su)
				fix = fmt.Sprintf("Log in as %s, the role the database pod's POSTGRES_USER made, or create role %s on the server.", su, role)
			}
			if su := envValue(dc, "POSTGRES_USER"); su == role {
				cause += dbInitOnly(ix, p, line, "PostgreSQL")
				fix = fmt.Sprintf("Create role %s on the server by hand (psql as the superuser that exists), or start the database on an empty volume: POSTGRES_USER takes effect only when the image initialises an empty data directory.", role)
			}
		}
	}
	return newProblem(p, cs.Name, "KD445", "Database has no role by the name a client logs in as", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbnorole|"+role, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reMigrationBlocked is a schema migration tool that will not run because an earlier run left the database locked or
// marked failed: Liquibase's changelog lock, golang-migrate's dirty version, Flyway's and Prisma's failed migration,
// and Rails' lock held by another migration.
var reMigrationBlocked = regexp.MustCompile(`Could not acquire change log lock\.\s+Currently locked by (.+?) since ([^\n]+)` +
	`|(Waiting for changelog lock)` +
	`|Dirty database version (\d+)\. Fix and force version` +
	`|Detected failed migration to version (\S+)` +
	`|(P3009) migrate found failed migrations` +
	`|(ConcurrentMigrationError)`)

// migrationBlocked is KD447: the migration tool refuses to run, or waits for ever, because of what an earlier run left.
func migrationBlocked(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reMigrationBlocked)
	if m == nil {
		return nil
	}
	var cause, fix, key string
	switch {
	case m[1] != "" || m[3] != "":
		key = "liquibaselock"
		cause = fmt.Sprintf("container %s cannot migrate because Liquibase's changelog lock (table DATABASECHANGELOGLOCK) is held", cs.Name)
		// A lock row whose LOCKEDBY is empty prints no holder between the words: there is no name to look for.
		if holder := strings.TrimSpace(m[1]); m[1] != "" && holder == "" {
			cause += fmt.Sprintf(" since %s, by a holder it does not name; a run killed while it held the lock (a deleted pod, a timeout) never releases it", strings.TrimSpace(m[2]))
		} else if m[1] != "" {
			cause += fmt.Sprintf(" by %s since %s", holder, strings.TrimSpace(m[2]))
			name := strings.Fields(holder)[0]
			alive := false
			for _, q := range ix.s.Pods {
				if q.Metadata.Namespace == p.Metadata.Namespace && (q.Metadata.Name == name || q.Status.PodIP != "" && strings.Contains(holder, "("+q.Status.PodIP+")")) && q.Status.Phase == "Running" {
					alive = true
				}
			}
			if !alive {
				cause += fmt.Sprintf(", and no running pod in namespace %s is %s: the run that took the lock was killed before it released it", p.Metadata.Namespace, name)
			}
		} else {
			cause += ", and it waits for it to be released; a run killed while it held the lock (a deleted pod, a timeout) never releases it"
		}
		fix = "Once no migration is running, release the lock (liquibase releaseLocks, or UPDATE DATABASECHANGELOGLOCK SET LOCKED=FALSE, LOCKGRANTED=NULL, LOCKEDBY=NULL WHERE ID=1) and run again; run migrations once per rollout, from a Job, rather than in every replica."
	case m[4] != "":
		key = "migratedirty|" + m[4]
		cause = fmt.Sprintf("container %s cannot migrate because golang-migrate marked the database dirty at version %s: that migration failed partway, and the tool runs nothing until someone says how far it got", cs.Name, m[4])
		fix = fmt.Sprintf("Read why version %s failed (the earlier run's log), undo or finish its changes by hand, then set the version (migrate force %s if they are applied, or the version before it if they are undone) and run again.", m[4], m[4])
	case m[5] != "":
		key = "flywayfailed|" + m[5]
		cause = fmt.Sprintf("container %s cannot migrate because Flyway's history records migration %s as failed, and validation refuses to run past it", cs.Name, m[5])
		fix = fmt.Sprintf("Fix migration %s (or undo what it did on a database without transactional DDL, such as MySQL), run flyway repair to remove the failed entry, and run again.", m[5])
	case m[6] != "":
		key = "prismafailed"
		cause = fmt.Sprintf("container %s cannot migrate because Prisma's history records a failed migration (P3009), and it applies no new one until that is resolved", cs.Name)
		fix = "Fix what the failed migration left, then mark it with prisma migrate resolve --rolled-back <name> (to run it again) or --applied <name>, and deploy again."
	default:
		key = "railslock"
		cause = fmt.Sprintf("container %s cannot migrate because another migration holds Rails' advisory lock (ConcurrentMigrationError)", cs.Name)
		fix = "Run migrations once per rollout, from a Job (or one init container of a single replica), not in every pod that starts; Rails takes an advisory lock so that two runs cannot migrate at once."
	}
	if key == "liquibaselock" || key == "railslock" {
		if o := ix.owner(p); o.Kind == "Deployment" || o.Kind == "StatefulSet" {
			if w, ok := ix.workloads[o]; ok && w.Spec.Replicas != nil && *w.Spec.Replicas > 1 {
				cause += fmt.Sprintf("; %s %s runs %d replicas, and each runs the migrations as it starts", o.Kind, o.Name, *w.Spec.Replicas)
			}
		}
	}
	return newProblem(p, cs.Name, "KD447", "Migration is blocked by what an earlier run left", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 220)), key, fix, append(ev, envEvidence(p, cs.Name))...)
}
