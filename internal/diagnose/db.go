package diagnose

import (
	"fmt"
	"regexp"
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
		`|(ACCESS_REFUSED) - Login was refused`)
	reDBMissing = regexp.MustCompile(`database "([^"]+)" does not exist|Unknown database '([^']+)'`)
	reDBFull    = regexp.MustCompile(`(?i)sorry, too many clients already|remaining connection slots are reserved|too many connections for (?:role|database) "[^"]+"|\bToo many connections\b|max number of clients reached`)
)

// dbKind names the database a refusal comes from, by its words.
func dbKind(line string) string {
	switch {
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
	user := m[1] + m[2]
	who := "the app's credentials"
	if user != "" {
		who = "user " + user + "'s password"
	}
	cause := fmt.Sprintf("container %s exits because %s refuses %s: the app reaches the database, and the database says no, so this is not the network", cs.Name, kind, who)
	if m[3] == "NO" || m[5] == "NOAUTH" {
		cause = fmt.Sprintf("container %s exits because %s requires a password and the app sent none: the variable or file it takes the password from is empty or unset", cs.Name, kind)
	}
	if vars := credentialVars(c); len(vars) > 0 {
		cause += "; the container takes its credentials from " + strings.Join(vars, ", ")
	}
	cause += dbInitOnly(ix, p, line, kind)
	fix := "Compare the password the app sends with the database's: read the Secret's value (a value saved with a trailing newline, as echo without -n makes, is another password), and set the database user's password to match, or the Secret to the database's. Pods read env only when they start: restart them after changing the Secret."
	if strings.Contains(cause, "initialises an empty data directory") {
		fix = "Set the password inside the database (ALTER USER ... PASSWORD, or ALTER USER ... IDENTIFIED BY for MySQL) to the one in the Secret, or the Secret back to the password the database was first created with; then restart the app's pods."
	}
	return newProblem(p, cs.Name, "KD410", "Database refuses the app's credentials", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbauth|"+kind+"|"+user, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// dbMissing is KD411: the database server answers, and has no database of the name the app asks for.
func dbMissing(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reDBMissing)
	if m == nil {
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
	fix := "Make the connections the clients may open, replicas times pool size for each, fit under the database's limit: smaller pools, a connection pooler in front (PgBouncer, ProxySQL), or a higher limit on the database, which costs memory per connection."
	return newProblem(p, cs.Name, "KD412", "Database has no connections left", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "dbfull|"+kind, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// envEvidence cites the container's env: literal values, and the ConfigMap and Secret keys the rest come from.
func envEvidence(p kube.Pod, container string) Evidence {
	return Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's variables and where they come from", container),
		Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].env}`, container))}
}
