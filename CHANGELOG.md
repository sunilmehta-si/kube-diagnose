# Changelog

## [Unreleased]

### Added
- The fault suite breaks its cluster in 25 more ways, for rules that had only unit tests: an admission webhook that denies
  or is not trusted, a node at its limits of processes and of inotify instances, a heap that is full, a port below 1024, a write
  to a Redis replica, an API server behind an egress policy, Kueue preemption, admission checks and time limits, and more.
  What those runs corrected in the rules is under Fixed.
- The fault suite runs 33 healthy namespaces beside the 435 broken ones, where it had one: Jobs, a CronJob, a
  StatefulSet, a DaemonSet, a Deployment at 0 replicas, sidecars, probes, a finished rollout, an Ingress with TLS, a
  Gateway, NetworkPolicies, RBAC, quotas, budgets, an HPA, KEDA, Prometheus, Kueue, cert-manager and External Secrets
  Operator, each working. The score gives the share that came back clean beside the faults named, lists each false
  alarm by namespace and rule, and the workflow fails on one. A control that was not healthy itself when it was read fails it too.
- The fault suite breaks its cluster in 29 further ways, with the real programs: a JVM, .NET, PHP, Ruby and an older
  Python that meet code built for another release, gunicorn and Django, RabbitMQ with a pika worker, golang-migrate, a
  registry that answers 429 and 503, a sysctl the kernel refuses. Its cluster also runs cert-manager v1.21.3 and
  External Secrets Operator v2.15.0, for the rules about Secrets they write (KD420 to KD423).
- Four rules, 399 in all:
  - KD427, an object store or AWS API that refuses the app's access key: one it does not know, a secret key that is not
    its own, or temporary credentials that have run out;
  - KD428, a request longer than the context of the model the app calls, with the limit, what was asked for, and the
    model server's `--max-model-len`;
  - KD429, a model API called at a path it does not have, most often for a base URL without `/v1`;
  - KD528, a download the Hugging Face Hub refuses with a rate limit, which its libraries report as a lost connection.
- The fault suite breaks its cluster in 17 further ways around a model server and an object store, with a simulator of
  vLLM's API, an S3 gateway and the openai, boto3, huggingface_hub, safetensors and transformers packages, and has four
  more healthy controls, for 37.
- `plugins/diagnose.yaml`, a Krew manifest, so `kubectl krew install --manifest-url` installs the released binaries.

### Changed
- A namespace is read with about half the kubectl processes: resource types are asked for in groups (`kubectl get a,b,c`).
  A group that fails, as where one of its types may not be read, is read one type at a time as before.
- A log whose last lines begin inside a Python traceback is read further up, for the exception that led to it: its name
  and message, up to eight lines, are kept above the tail. Python prints the first cause on top and the library's summary
  of it last.
- The fault suite reads two namespaces at once (`faultsuite run --parallel`).
- The fault suite's results list each fault kube-diagnose did not name, with what it reported instead, and its workflow
  fails when a full run misses more than four. Only a false alarm failed it before, so a rule that had stopped working
  would have passed.
- KD110: a restarted container that now runs is reported as crashing only until it has run for ten minutes and for
  longer than the run that failed. Three restarts from this morning are no crash loop; a container that fails at
  longer intervals than that is not reported between its failures.
- The text and Markdown reports print control characters in what they quote (an event message, a log line, a name)
  as `\x1b` and `\r`. They went to the terminal as they were, where they recolour or overwrite the report.
- An unknown `--output` is refused before the cluster is read, not after.

### Fixed
- KD111 names the pod-level memory limit (`spec.resources`) also when the runtime reported a container's last kill as
  `Error`, exit code 137, if another exit of that container is on record as `OOMKilled`: the run before or after, or one
  in another pod of the same controller. It was called a plain crash (KD110), and still is when nothing but the exit
  code is there, as any SIGKILL gives 137.
- **Redaction** (`record --redact`, `mcp --redact`). These were left as they were and are replaced now:
  - a credential a script or a connection string assigns (`export DB_PASSWORD=...`, `Password=...;`), and a
    credential flag's quoted value inside a script;
  - a credential in a URL's query (`?access_token=`, `&sig=`), `Authorization: Basic ...` and `curl -u user:pass`;
  - the value of a variable whose last word is `pwd` (`MYSQL_PWD`);
  - the context and the user named in the errors of what could not be read;
  - annotations people write under `kubernetes.io`: an ingress controller's, a cloud load balancer's and
    external-dns's settings, and `kubernetes.io/description`. They hold ARNs with account numbers and host names.
  - what only a workload's template names, when no pod could be made from it: its ServiceAccount, Secrets, images;
  - a name made from a workload's that is of no object in the snapshot: the pod a quota or a policy refused
    (`web-5478fd465b-2mmbf`), a StatefulSet's revision;
- `--redact` leaves times alone. With a label whose value is a number such as 30, it replaced the seconds of a time that
  ended in 30 and failed, as the snapshot could no longer be read. A recording of the fault suite found it.
- `--redact` keeps the keys of Kubernetes' own Secret types (`tls.crt`, `tls.key`, `ca.crt`, `.dockerconfigjson`). A pod
  with a volume called `tls` turned `tls.crt` into another key, and the redacted snapshot said the Ingress's Secret has
  no certificate (KD169). A healthy control of the fault suite found it.
- Evidence commands quote a name a shell would read otherwise. A RoleBinding may be named `x; touch /tmp/y`, and
  the command to paste ran the second half. The commands inside a fix's text quote their names too, and a test reads
  the rules' source and fails on one that does not.
- The command that shows what the nodes have of an extended resource (`nvidia.com/gpu`) printed `<none>` for every
  node when pasted: the shell took the backslash out of `nvidia\.com`. It is in quotes now.
- KD460 looks a zone's name up in the time zone database, and reads Node.js's `Invalid time zone specified`. Python says the
  same for a name that is no zone as for an image without the database, and `Asia/Bangalore` was answered with "install
  tzdata" (KD459).
- Rules that did not know what a real cluster says, found by breaking one for each:
  - KD154 reads the scheduler's newer wording for a volume pinned to another node (`didn't match PersistentVolume's node
    affinity`);
  - KD351 reads Node.js's `EMFILE: too many open files, watch '...'`, which was taken for the container's own limit of
    open files, and names the user whose limit it is;
  - KD405 reads the port from the error object Node.js prints last, since the sentence that says it is no longer in the
    log's last 20 lines, and reads an IPv6 address (`:::80`);
  - KD267 and the other rules about connections that time out read Node.js's `fetch`;
  - an event that stands for similar ones (`(combined from similar events): ...`) is read like the others. An exec probe
    whose command is not in the image ends in such an event after ten failures, and the missing command was then no
    longer named;
  - KD408 reads musl's `Error loading shared library ...: Exec format error`. A Node.js addon from a Mac on an alpine
    image was answered with "the image is for another CPU architecture" (KD113);
  - KD449 no longer says that gunicorn 22 or later kills a worker while it loads the app: it holds a worker to its
    timeout only once the app has loaded. KD120 says when gunicorn's app may still be loading as its probe times out;
  - KD421 and KD423 name the keys an ExternalSecret asks its store for, and send the reader to the operator's log for the
    provider's error. They said `kubectl describe` shows it, and a current release keeps it out on purpose;
  - KD422 names an issuer that is not ready as the cause, and does not call a renewal that is under way a failed one.
- The log of a container that fails and starts again while the cluster is read is no longer empty: the run that failed is
  the previous one by then, and its log is read. The crash was reported without its reason.
- CronJobs, where a slow node confused three findings: failed runs that are deleted (KD297) are named before runs that
  pile up; one run that hangs while later ones end is said to be that, not a job that outlasts its schedule (KD286);
  and a pod slow to stop (KD194) no longer hides that every run is replaced (KD280).
- A Job that was refused a pod and got one later is no longer reported as refused (KD170 to KD179 and the like). Kueue's
  webhook turns the first pod of a new Job away now and then, and it came before what was wrong with the Job.
- A CronJob that replaces its own runs (KD280) comes before the pod a replaced run left terminating (KD194).
- KD432 no longer takes a Kafka client that got no metadata for a missing topic, and KD431 reads a broker whose default
  listener advertises localhost.
- KD463 reads the words safetensors has used since 0.6 (`incomplete metadata, file not fully covered`); it knew only the
  older names. A Git LFS pointer in place of the weights was called a cut-off download.
- KD355 reads `exec ...: argument list too long` from the container's log, where newer releases of runc leave it.
- KD345 says when the mirror in `HF_ENDPOINT` is a Service that does not exist, KD437 names a model server that is not
  vLLM, and KD502 a RabbitMQ queue that nobody declared.
- Rules that gave the message and not the cause: KD100 names a registry's own failure (502, 503), KD134 the sysctl and the
  value the kernel refuses, KD139 the variable a `subPathExpr` uses and the env lacks, KD179 a StatefulSet name too long
  for its pods' label, KD420 and KD421 an issuer or store that exists as the cluster's when the reference leaves out its
  kind, and KD452 the PDO driver the app's data source asks for.
- KD442 does not say a database "is ready now" when its pod has no readiness probe, and tells a standby that takes no
  connections at all (`hot_standby` off) from a server that is starting.
- KD408 knows the addon versions of Node.js 25 and 26.
- KD152 names the provisioner a claim waits for, gives the provisioner's own error where there is one (the reminder that
  the claim waits is newer, and hid it), and says when a class that makes volumes on a node's disk binds too early.
- KD173 gives the webhook's reason in full. An image with a digest pushed it out of the cause.
- KD328 names the finalizers that keep a deleted ResourceClaim when no other pod holds it.
- KD501 no longer says the other HPA goes on scaling the workload when that HPA cannot read its metrics, and is found when
  KEDA has written no status: its webhook refuses that write too, and KD506 said the operator had not seen the object.
- A snapshot whose custom resources hold quantities as bare numbers (Kueue's `nominalQuota: 9`, `cpu: 1` in a
  KEDA ScaledJob's template) failed to decode, and the run with it.
- A read stopped while the logs were read (Ctrl-C, the time limit) is an error. It was a report without the logs,
  and exit 0.
- A cpu quantity prints as `9m`, not `9.000000000000002m`.
- MCP: `notifications/cancelled` sent with an id was answered with neither a result nor an error.
- The collector cuts a long log line or error between characters, not inside one.
- KD447 no longer panics on a Liquibase lock line that names no holder; one such line ended the diagnosis. Neither
  does a variable with an empty name in a snapshot file.
- KD140 counts what the scheduler counts: a native sidecar's request is added to the pod's, and a request on the
  pod itself (`spec.resources`) is the one used.
- KD120: a native sidecar that fails its readiness probe is reported. The pod had no finding.
- KD112 names the startup probe when it, not the liveness probe, killed the container.
- KD347 and KD349 know EKS Pod Identity: a pod with an association was told its ServiceAccount names no IAM role.
- KD499 covers `idleReplicaCount: 0`, which takes a workload to zero under any minimum.
- KD126 writes a Role name and a `--resource` kubectl takes for a subresource (`deployments.apps/scale`).
- KD412 says when the limit reached is the role's or the database's own `CONNECTION LIMIT`, not `max_connections`.
- KD465 reads a Requires-Python range by its floor: for `>=3.11,<4.0` the fix said to pin `python:3.11,<4.0-slim`,
  and a Python refused for being too new was called too old. A release with a patch part (3.13.1) is compared by
  its major and minor; it counted as 3.0.
- KD333: Go's older sentence "has expired or is not yet valid" is not read as "not valid yet, check the clocks".
- KD384 takes an IPv6 address outside the cluster for an address, not for a bare Service name.
- A CronJob's failed run whose pod was deleted before its log was read joins the finding of the runs that left one, or
  KD297 when failedJobsHistoryLimit is 0. It had a vaguer finding of its own (KD110), listed ahead of the exact one,
  when a diagnosis was made as the schedule turned over.
- The kubelet's "failed to try resolving symlinks in path ... no such file or directory", which kubectl prints in place
  of a log while a container is being replaced, is no longer read as the app's own. The log is read once more a moment
  later. KD110 had quoted that sentence as the cause.
- KD438 reads Node's `MongoNetworkError: getaddrinfo ENOTFOUND <member>` as it does MongoServerSelectionError. It was
  answered with KD121, a missing Service named for the member's pod.
- KD443 reads what MongoDB's drivers log in place of the server's "Transaction numbers are only allowed on a replica
  set member or mongos": "This MongoDB deployment does not support retryable writes". The fault suite's scenario for it
  had never run until its MongoDB started on the runner's kernel, and the rule knew the server's sentence only.
- KD446 reads the refusal of MongoDB 8.0.38 and 8.3.16 and newer, which names a range of kernels (6.19.0 through
  7.0.13), and its fix says which releases start on a newer one. It had matched the older sentence only.
- Fewer false findings:
  - KD110, and any other pod rule, for a failed pod of a Job that has completed since: a later pod did the work. The
    fault suite's new healthy controls found it on their first run;
  - KD166 on an ExternalName Service without ports, and KD271 on a Service that lists a port once per protocol;
  - KD123 in kube-system, where a podSelector does pick the DNS pods;
  - KD122 against an init container that had ended, and KD210 for a memory limit of 0, which is no limit;
  - KD102 for a missing image whose tag reads like a status code (`web:1.403.0`), which is KD101;
  - KD404 with a log line's level taken for a variable ("ERROR is not set");
  - KD460 for `US/Pacific` and the other old zone names, which are in the database (KD459);
  - KD188 from a skip before the running Job started, KD170 for a Job that has since run, and KD133 from an old
    FailedMount event on a pod whose init container fails;
  - KD437 answering Ollama's refusal with the model a vLLM pod beside it serves.

## [0.28.0] - 2026-12-22

### Added
- The release archives hold the LICENSE beside the binaries, which the Apache License asks of every copy and Krew
  requires of a plugin. `make dist` on macOS no longer adds `._` files to them.

### Fixed
- The read-only allowlist refuses `-w`, `-f` and `-k` inside a group of short flags (`get pods -Aw`, `logs x -pf`,
  `-f=x.yaml`), read the way kubectl's flag parser reads them.
- `record --redact` and `mcp --redact`: a credential flag's value is replaced also when it is the next word of the
  list (`--token`, `abc`) or inside a script under `sh -c`, and so is a bearer token in a command; a flag whose value
  is a variable reference (`--db-password=$(DB_PASSWORD)`) is kept, as such env values are. IPv6 addresses are
  replaced too, not only IPv4 ones.
- A snapshot written over an existing file is made readable by its owner only, as a new one is.
- KD215 no longer blames a loopback listener on another port (a metrics address on `127.0.0.1:8080` beside an app
  probed on port 80).
- The Service port rules (KD161, KD164, KD265, KD271) and KD217 count the ports of native sidecars, init containers
  with `restartPolicy: Always`, where Kubernetes looks up a named `targetPort` too.
- Failed connections with IPv6 addresses are read: Node's `ECONNREFUSED ::1:6379`, which a Node app prints when
  localhost resolves to `::1`, was read as host `:` and port 1; Go's unreachable and timeout lines and Node's
  `ETIMEDOUT` matched IPv4 only.
- KD267 knows EKS's API server address, `10.100.0.1`, when the snapshot has no `default/kubernetes`.
- Quoted log lines are cut between characters, not inside one, so the JSON report stays valid UTF-8.
- `-o markdown` escapes what quoted log text holds (`[text](url)`, `*`, `_`, backticks), and a code fence is longer
  than any run of backticks inside it.
- `-n` with `-A`, a namespace name the API cannot have, and an unknown `--color` are refused with exit 2.
- `--max-logs 0` reads no logs, instead of the default 40; `--log-lines` below 1 and a negative `--max-logs` are
  refused with exit 2 (kubectl reads a whole log for `--tail=-1`).
- `--redact` replaces the value of a variable or flag whose last word is key (`SIGNING_KEY`, `--encryption-key`),
  as the README says it does; a value that is a path to a key file, or a variable reference, is kept.
- NetworkPolicy ports: a range (`endPort`) allows every port in it, and a port's protocol is read. KD127 called a
  connection blocked that a range allowed, and KD123 said DNS was blocked by a policy allowing `1-1024`; KD123 now
  says when port 53 is allowed over TCP only, since lookups go over UDP.
- Python's requests and urllib3 are read: connect timeouts (KD127 and the egress rules), refused and unreachable
  connections (KD124, KD217), and failed lookups in urllib3 1.x, aiohttp and PHP (KD123 and the DNS rules).
- KD215 no longer reads a URL in the command (a wait loop's `curl http://localhost:8080`, a proxy's upstream) as an
  address the app listens on.
- KD222 and KD200 read a script mounted on its own with `subPath`: KD222 names its key, and KD200 its item's mode.

### Security
- Built with Go 1.27.5, which fixes GO-2026-7038 (excessive memory use decoding JSON in `encoding/json`),
  reachable from reading a snapshot.

## [0.27.0] - 2026-12-09

- The fault suite's committed run (48249288356): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 379 of 381 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 8 of them first.
  The two misses are the MongoDB scenarios, whose server refuses the runner's kernel (KD446). Of the 25 Prometheus
  Operator scenarios kube-diagnose names 25 and k8sgpt none.

### Added
- Where the cluster serves the Prometheus Operator's API, the collector also reads the namespace's ServiceMonitors,
  PodMonitors and PrometheusRules, and the Prometheus objects of every namespace: a Prometheus picks up monitors from
  other namespaces by label, so what decides whether an app is scraped lives outside the app's namespace. Of each
  Prometheus only the name, the namespace and the spec and conditions are kept. A cluster without the operator costs
  one read and is no gap; a user who may not list the Prometheus objects of every namespace gets those of the
  namespace asked for, and the report says the others were not read.
- `record --redact` renames them like the rest: the Prometheus objects, monitors and rules, the ServiceAccount,
  scrape classes, Alertmanagers, Secrets and ConfigMaps they name, and a rule's groups, alerts and recorded series;
  the names quoted inside a rule's expression change with them.

- Where there are ServiceMonitors or PodMonitors to judge, or pods that ask by annotation to be scraped, the collector reads what RBAC grants the ServiceAccounts
  the Prometheus objects run as: the ClusterRoleBindings that name them (or a group every ServiceAccount is in) and
  the rules of the ClusterRoles those bindings, and the namespace's RoleBindings, grant them. Bindings that name
  anyone else are not kept, and `--redact` renames the bindings, roles and accounts.
- Where pods ask to be scraped by annotation and the cluster's Prometheus is run by the operator, the collector
  reads the ServiceMonitors and PodMonitors of the other namespaces that look into the one diagnosed (a monitor may
  sit beside its Prometheus and look everywhere), keeping each one's name, labels, selector and where it looks.
- Why an app is not scraped. Where the cluster runs the Prometheus Operator, nothing fails loudly: a Prometheus
  picks up monitors by label and by namespace, a monitor picks Services or pods by label and a port by name, and a
  link that does not match leaves the app out of Prometheus's configuration with no error on any object. Each
  ServiceMonitor and PodMonitor that scrapes nothing gets a finding that names the link:
  - a ServiceMonitor or PodMonitor whose labels no Prometheus selects, with the Prometheus that takes monitors from
    its namespace, the labels that Prometheus asks for and the command that adds them (KD510);
  - a ServiceMonitor or PodMonitor in a namespace no Prometheus takes monitors from, with the label the namespace
    lacks, or that the Prometheus has no namespace selector and so looks only in its own (KD511);
  - a ServiceMonitor whose selector matches no Service where it looks, with the Service that was meant (the one in
    front of the pods that carry the selector's labels, or the nearest by its own labels) and the label to add
    (KD512);
  - a ServiceMonitor or PodMonitor whose namespaceSelector names other namespaces and so no longer looks in its own,
    where the Service or pods it matches are (KD513);
  - a ServiceMonitor endpoint that names a port its Service does not have: the port's number where its name goes, the
    container's name for the port where the Service has another, a Service whose port has no name, or a misspelling
    (KD514);
  - a PodMonitor whose selector matches no pod, with the pods that were meant and the labels they do carry (KD515);
  - a PodMonitor endpoint that names a port no container of its pods declares, which Prometheus needs although the
    app listens without it (KD516);
  - a monitor endpoint whose basic-auth, token, OAuth2 or TLS reference names a Secret or ConfigMap the namespace
    lacks, or a key it lacks, which makes the operator drop the whole monitor (KD517);
  - a monitor that names a scrape class the Prometheus which selects it does not define (KD525);
  - a monitor the operator rejected: a relabelling regex that does not compile, found from the monitor itself with
    the engine's error, or any other reason in the operator's own words from its event (KD527);
  - a monitor that a Prometheus picks up but cannot follow, because the Prometheus's ServiceAccount may not list and
    watch Services, Endpoints or pods in the namespace, with the Role that falls short or the two commands that grant
    it (KD518);
  - a monitor whose targets sit behind a NetworkPolicy that admits nothing from Prometheus's namespace on the scrape
    port, with the ingress rule to add (KD519);

- Why an alert never fires. A PrometheusRule is picked up by label and namespace like a monitor, and one that no
  Prometheus loads is never evaluated, which nobody learns until the alert was needed:
  - a PrometheusRule whose labels no Prometheus selects, with the alerts that are therefore never evaluated and the
    command that adds the label (KD520);
  - a PrometheusRule in a namespace no Prometheus loads rules from, with the label the namespace lacks (KD521);
  - a PrometheusRule the operator rejects whole for one rule, with the rule and the mistake it only calls "invalid
    rule": an unclosed bracket or quote, a template function that does not exist, a rule that is both or neither
    alert and record (KD522);

- A rejection is also read from the object's own status where the operator keeps one (status.bindings, with an
  Accepted condition for each Prometheus that selects the object, as the v0.95 CRDs define it): unlike the
  operator's event it stays as long as the fault does.
- The Prometheus objects of the namespaces read, and the workloads they should scrape, get findings of their own:
  - a Prometheus the operator cannot build the configuration of, which has no pods at all when new and silently keeps
    its old configuration otherwise, with the Secret its spec names that is missing (KD523);
  - a Prometheus told to send its alerts to a Service that does not exist, or to a port the Service lacks, so that
    its alerts fire and reach nobody (KD524);
  - pods that ask to be scraped by the prometheus.io/scrape annotation where the operator-run Prometheus reads none
    and no monitor selects them, with the PodMonitor to create (KD526);

### Fixed
- `--redact` left the names of PrometheusRules, and of the namespaces they are in, in the keys of the ConfigMap the
  operator writes a Prometheus's rule files to (`<namespace>-<name>-<uid>.yaml`): rules of namespaces the snapshot
  does not otherwise hold, when the namespace recorded is the Prometheus's. Such a key is now renamed whole.
- `--redact` renamed "default" wherever it is written, because namespace default carries its name as a label value,
  and not where it is meant without being written: a RoleBinding for ServiceAccount default no longer named the
  account of a Prometheus that sets no serviceAccountName, and the redacted snapshot got a finding (KD518) the
  original does not have. The names every cluster has are kept as label values too.
- `--redact` replaced a name inside an extended resource where a message names it: with a label value nvidia somewhere
  in the snapshot, the scheduler's "Insufficient nvidia.com/gpu" became a resource no node offers, while the pod's
  request and the node's allocatable, whose keys are kept, still said nvidia.com/gpu, and the redacted snapshot
  diagnosed a missing device plugin where the original says the resource is used up. The extended resources the
  snapshot names as keys are kept whole in text.
- `--redact` replaced an alerting rule's annotations whole, as it does other annotations, and its templated labels
  with them, so a rule Prometheus refuses for its template (a function that does not exist, an action left open) was
  no longer found at fault in the redacted snapshot. In a PrometheusRule the words between a template's actions and
  the strings its actions quote become pseudonyms, and the actions keep their shape.

### Fault suite
- The suite's cluster runs the Prometheus Operator v0.95.2, from its release bundle, and through it one Prometheus
  v3.16.0 in the namespace monitoring (`hack/faults-prometheus.yaml`), every image pinned by digest. The Prometheus
  picks up monitors and rules labelled `release: kd` from namespaces labelled `monitoring: enabled`, and its
  ServiceAccount is granted nothing cluster-wide: as with kube-prometheus, each namespace it scrapes brings a Role
  that lets it find the Services and pods there. A default scrape class tells it to read a target that sends no
  Content-Type as plain text, which the scenarios' busybox apps are, so that a target is down for its scenario's
  reason only.
- New scenarios, each named by no rule but its own:
  - three ways a monitor is not picked up by the cluster's Prometheus: a ServiceMonitor without the label the
    Prometheus selects (`prom-monitor-label-missing`), a PodMonitor with another release's label (`prom-podmonitor-
    label-wrong`), and a ServiceMonitor in a namespace that lacks the label the Prometheus looks for (`prom-namespace-
    not-labelled`);
  - three ServiceMonitors that find no Service: one that selects by the pods' labels where the Service object has none
    (`prom-selector-pod-labels`), one that asks for a label the Service lacks (`prom-selector-extra-label`), and one
    copied with another namespace's matchNames (`prom-matchnames-stale`);
  - three ServiceMonitor endpoints that name no port of the Service: the port's number (`prom-port-number`), the
    container's name for the port (`prom-port-container-name`), and a name where the Service's port has none (`prom-
    port-unnamed`);
  - two PodMonitors that scrape nothing: a selector with the recommended label the pods do not carry (`prom-
    podmonitor-selects-nothing`), and a port the container listens on and never declares (`prom-podmonitor-port-
    undeclared`);
  - four monitors the operator rejects and leaves out whole: basic auth from a Secret that does not exist (`prom-
    basic-auth-secret-missing`), a bearer token under a key the Secret lacks (`prom-token-key-missing`), a scrape
    class the Prometheus does not define (`prom-scrape-class-unknown`), and a relabelling regex with an unclosed group
    (`prom-relabel-bad-regex`);
  - three monitors that are picked up and still scrape nothing: a namespace where nothing lets Prometheus's
    ServiceAccount list Services and pods (`prom-rbac-role-missing`), a Role that grants Services and pods but not
    Endpoints (`prom-rbac-no-endpoints`), and a NetworkPolicy that admits the namespace's own pods and not Prometheus
    (`prom-scrape-behind-policy`);
  - four PrometheusRules that are never evaluated: one without the label the Prometheus selects (`prom-rule-label-
    missing`), one in a namespace it loads no rules from (`prom-rule-namespace-not-labelled`), one with an unclosed
    parenthesis in an expression (`prom-rule-bad-expression`), and one whose annotation calls a template function that
    does not exist (`prom-rule-template-error`);
  - two Prometheus objects of a team's own: one whose additionalScrapeConfigs names a Secret that does not exist, so
    the operator never creates its pods (`prom-extra-config-secret-missing`), and one told to send its alerts to an
    Alertmanager Service that is not there (`prom-alertmanager-missing`);
  - pods that ask to be scraped with the prometheus.io/scrape annotations, which the operator's Prometheus does not
    read (`prom-annotations-only`);
- keda-source-namespace-missing reads from a Service of namespace observability: its fault is a namespace that does
  not exist, and it named monitoring, which the suite's cluster has now that its Prometheus runs there (the first
  full run scored it a miss: with the namespace there, what is missing is the Service, in a namespace not read). A
  test holds every scenario of that kind to a namespace the suite does not make.
- The workflow's limit is 90 minutes, not 60: the first full run with the operator landed on a slow runner and took
  46, twice the usual, as one of 0.26.0's had.

## [0.26.1] - 2026-12-08

The same rules and the same code as 0.26.0, released because 0.26.0 could not be: only the tests changed.

### Fixed
- The release job tests the tagged commit before it builds, and on the v0.26.0 tag the tests ran out of time twice:
  under the race detector the redaction test read the 355 recordings one after another and passed Go's ten minutes
  for one package. So the v0.26.0 tag has no release page and no binaries. `make test` now runs the tests twice:
  with the race detector and `-short`, where the two tests that read every recording read one in eight, and
  without the detector, where they read them all. Each recording is its own subtest, run side by side.

## [0.26.0] - 2026-12-08

- The fault suite's committed run (48019321516): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 354 of 356 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 9 of them first.
  The two misses are the MongoDB scenarios, whose server refuses the runner's kernel (KD446). Of the 20 KEDA
  scenarios kube-diagnose names 20 and k8sgpt none.

### Added
- Where the cluster serves KEDA, the collector also reads the namespace's ScaledObjects, ScaledJobs and
  TriggerAuthentications and the cluster's ClusterTriggerAuthentications; a cluster without KEDA is no gap.
- Why KEDA does not scale a workload. Where the cluster serves KEDA, each ScaledObject and ScaledJob that KEDA cannot
  scale gets a finding with the reason, from what KEDA wrote on it and from what its triggers name:
  - a ScaledObject whose scaleTargetRef names a workload the namespace does not have, with the workload of a near
    name that was probably meant (KD490);
  - a ScaledObject that targets a DaemonSet, a Job, a CronJob, a custom resource without the scale subresource, or a
    kind the cluster does not serve (KD491);
  - a trigger whose authenticationRef names a TriggerAuthentication that does not exist, with the one of a near name,
    or the ClusterTriggerAuthentication the reference should say it is (KD492);
  - a TriggerAuthentication that reads a Secret or ConfigMap the namespace does not have, or a key the object does
    not have (KD493);
  - a trigger that reads a setting from a variable the workload's container does not set, or from a container the
    workload does not have (KD494);
  - a trigger KEDA cannot build from its settings: a required one is missing (or spelled in another case), a value
    does not parse, a time zone is no zone, or the type is no scaler (KD497);
  - a trigger whose address is the DNS name of a Service that does not exist, or of one in a namespace the cluster
    does not have (KD495);
  - a trigger that names a Service of its namespace by its short name, which KEDA's operator resolves in its own
    namespace (KD503);
  - a trigger whose source refuses KEDA's login, with where the trigger takes its credentials from, or that it gives
    none (KD496);
  - a trigger whose source answers with nothing to scale on: a 404, a query that matches no series or several, an
    answer without a number at valueLocation (KD498);
  - a trigger that reads a port its Service does not expose, with the Service's ports and the address to write
    (KD504);
  - a trigger whose source sits behind a NetworkPolicy that admits no traffic from KEDA's namespace, with the ingress
    rule to add (KD505);
  - a workload that KEDA holds at zero, as its idle triggers say, while a container of the namespace calls its
    Service and is refused; the callers are listed under the ScaledObject's finding in place of their own (KD499);
  - a ScaledObject left paused with its workload at zero while a container calls its Service, with the command that
    removes the annotation (KD500);
  - a ScaledObject whose workload an HPA of someone's making already scales, with how to keep one or hand the HPA to
    KEDA (KD501);
  - any other failure KEDA reports on a trigger, quoted, with a Service behind the trigger's address that has no
    ready pods named when that is why (KD502);
  - a ScaledObject or ScaledJob that KEDA's operator has not picked up, minutes after its creation: the operator is
    down, not installed, or watches other namespaces (KD506).

### Changed
- The HPA rules know the HPAs KEDA makes. One at zero replicas is no longer reported as switched off (KD290): KEDA
  itself scales between zero and one. One that cannot read its metric because a trigger fails is left to the
  ScaledObject's finding, which says why; when KEDA reports the triggers as working, KD176 points at KEDA's metrics
  server. One held at its maximum (KD177) is fixed by maxReplicaCount on the ScaledObject, and the fix says so.
- `--redact` covers KEDA's objects: the names of ScaledObjects, ScaledJobs, TriggerAuthentications and the Secrets
  they read, and a credential written into a trigger's settings (password, apiKey, the password of a connection
  URL). A setting that names a variable of the container (passwordFromEnv) is kept, since the rules compare it.

### Fault suite
- The suite's cluster runs KEDA v2.21.1, pinned by its manifest's checksum and its three images' digests, and waits
  for KEDA's webhook and its metrics API before it applies a scenario.
- New scenarios:
  - targets: keda-target-missing (KD490), keda-target-daemonset (KD491);
  - credentials: keda-auth-missing (KD492), keda-auth-secret-missing and keda-auth-key-missing (KD493),
    keda-env-missing (KD494), keda-source-wrong-password (KD496);
  - sources KEDA cannot reach: keda-source-service-missing and keda-source-namespace-missing (KD495),
    keda-source-short-name (KD503), keda-source-port (KD504), keda-source-behind-policy (KD505);
  - settings and answers: keda-cron-timezone and keda-trigger-setting-missing (KD497), keda-prometheus-empty,
    keda-metrics-api-not-found and keda-fallback-running (KD498);
  - held at zero: keda-scaled-to-zero (KD499), keda-paused-at-zero (KD500);
  - a ScaledJob: keda-scaledjob-auth-missing (KD492).
- The runner reads each namespace once: it records the snapshot and diagnoses the recording, where it read the
  namespace twice, once for each. The committed result is now of the committed recording, read at one moment, and
  the cluster is asked half as much. A full run with KEDA's twenty namespaces added had landed on a slow runner and
  was cut off at 60 minutes with 292 scenarios done.

### Fixed
- A PostgreSQL container that exits while its image initialises is no longer diagnosed from a client that asked too
  early. A readiness probe's pg_isready that names the database before the entrypoint has made it is refused in the
  server's log ("database does not exist"), and KD411 took that line for the cause when the start was slow enough
  for the probe to land there; the cause is what the entrypoint logs afterwards, here the init script of KD445.

## [0.25.0] - 2026-12-07

- The fault suite's committed run (47766359648): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 334 of 336 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 9 of them first.
  The two misses are the MongoDB scenarios, whose server refuses the runner's kernel (KD446).

### Added
- 15 rules, 360 in all (`docs/rules.md`).
- Why Kueue has not admitted a Job. Where the cluster serves Kueue, the collector also reads the namespace's
  Workloads and the cluster's ClusterQueues, ResourceFlavors and AdmissionChecks, and a suspended Job that waits
  for Kueue gets the reason from them instead of "read the Job's Workload":
  - a LocalQueue that feeds a ClusterQueue the cluster does not have, with the ClusterQueue of a near name that
    was probably meant (KD470);
  - a ClusterQueue made inactive by a ResourceFlavor it names and the cluster does not have, with the flavor of a
    near name (KD471);
  - a LocalQueue or ClusterQueue stopped by its stopPolicy, and what HoldAndDrain does to Jobs that ran (KD472);
  - a ClusterQueue inactive for an AdmissionCheck that is missing (with the check of a near name) or not active
    (with the controller that should answer it and what that controller says), a missing Topology, a cohort cycle,
    or because it is being deleted (KD473);
  - a ClusterQueue whose namespaceSelector does not select the namespace, or that has none and so selects no
    namespace, with the label to add (KD474);
  - a Job whose pods request a resource the ClusterQueue has no quota for, with what the queue covers (KD475);
  - a Job that asks for more than the ClusterQueue could give with nothing else running, with the request, the most
    the queue gives and its nominal quota (KD476);
  - a Job that only waits for quota others hold: what is short in each flavor, how many workloads the queue has
    admitted and pending, and which objects hold the quota (KD477);
  - a Job whose pods no flavor takes: a flavor taint they do not tolerate, with the toleration to add, or a node
    selector that contradicts the flavor's labels (KD478);
  - a Workload Kueue has deactivated, and for what: retries used up waiting for ready pods, the maximum execution
    time, a rejecting admission check, or a hand (KD479);
  - a Job that Kueue admits and evicts again because its pods are not ready within the waitForPodsReady timeout, with
    how often it has happened (KD480);
  - a Job that Kueue preempted, with why (priority in the queue, quota reclaimed in the cohort, fair sharing) and
    which Job got the quota (KD481);
  - a Job whose quota is reserved and which an admission check still holds, with each check, its controller, its
    state and its message (KD482);
  - a queued Job that Kueue has made no Workload for, and whether Kueue's controller is down, absent, or running
    without managing the kind (KD483);
  - a JobSet, RayJob or other job of a kind the tool does not read that waits for Kueue: found from its Workload and
    reported on the owner, with the reason a Job would get or Kueue's own sentence (KD484).
  With rights in one namespace only, where ClusterQueues, ResourceFlavors and AdmissionChecks cannot be read, the
  same rules work from what Kueue wrote on the Workload and the LocalQueue, claim nothing about the queue they did
  not see, and say what someone with cluster-wide read access should look at.

### Changed
- The fault suite's cluster now runs Kueue (v0.20.7, pinned by checksum and image digest), so the scenario of a Job
  queued on a cluster without Kueue, kueue-not-installed, is retired: it cannot be staged beside the others. The
  rule keeps its unit test. kueue-localqueue-missing takes its place in the suite.
- KD141, a pod no node's labels match: when the labels are the nodeLabels of the ResourceFlavor that Kueue assigned
  on admission, the finding says so and names the flavor. Kueue admitted the Job, its pods stay Pending, and the
  selector is nowhere in the Job's template.
- KD146, a pod held by Kueue's scheduling gate (a plain pod, or the pods of a Deployment or StatefulSet that Kueue
  manages), now gets the same reasons as a suspended Job, read from its queues and its own Workload: a missing or
  stopped queue, a missing flavor, an inactive ClusterQueue, a namespace the queue does not admit, a resource
  without quota, a request above the quota, a flavor that does not fit, or quota others hold.
- KD187, a Job that waits for Kueue for a reason no rule here knows, now quotes what Kueue wrote on the Job's
  Workload and gives that Workload as evidence, in place of a list of the namespace's Workloads.

### Fault suite
- Kueue v0.20.7 is installed in the suite's cluster, pinned by the checksum of its manifests and the digest of its
  image. New scenarios: kueue-clusterqueue-missing (KD470), kueue-flavor-missing (KD471), kueue-localqueue-stopped
  and kueue-clusterqueue-stopped (KD472), kueue-admission-check-missing and kueue-admission-check-inactive (KD473),
  kueue-namespace-not-selected (KD474), kueue-resource-not-covered (KD475), kueue-request-exceeds-quota (KD476),
  kueue-quota-in-use (KD477), kueue-flavor-taint-untolerated (KD478), kueue-localqueue-missing (KD187),
  kueue-deployment-queue-stopped and kueue-pod-exceeds-quota (KD146), kueue-flavor-labels-no-node (KD141).
- k8sgpt runs on eight namespaces at a time, each run timed by itself: with Kueue's webhooks in the cluster one run
  takes 16.6 s where it took 0.07 s, and in sequence the suite passed its 60 minutes. A full run takes 28 minutes.
- The runner logs each scenario with the seconds each tool took and writes the timings as it goes, so a run that is
  cut off shows where the time went. `FAULTS_ONLY`, the workflow's `only` input, runs a few scenarios.

### Fixed
- `--redact` no longer rewrites the names Kubernetes projects define under k8s.io, x-k8s.io and kubernetes.io (a
  scheduling gate, an API group, a finalizer) when a label value in the snapshot is one of their words. A pod behind
  Kueue's gate, recorded beside pods labelled app.kubernetes.io/name: kueue, lost the gate's name and was diagnosed
  as held by an unknown gate. Replaying the fault suite's recordings through redaction caught it.

## [0.24.0] - 2026-12-06

- The fault suite's committed run (47625014557): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 320 of 322 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 12 of them first.
  The two misses are the MongoDB scenarios, whose server refuses the runner's kernel (KD446).

### Added
- 26 rules, 345 in all (`docs/rules.md`).
- Rules for the app's runtime, when the image is not what the app was built for:
  - a Java runtime older than the app's classes, with both Java releases (KD406);
  - a program that needs a newer glibc than the image's, with the glibc of the image's release, or glibc on an Alpine
    (musl) image (KD407);
  - a compiled module built for another platform or runtime: a Node.js addon for another NODE_MODULE_VERSION, a
    binary built on macOS or Windows, sharp for another platform, another word size (KD408);
  - a JVM that cannot find the app's main class on its classpath, or a jar with no Main-Class, as Spring Boot's plain
    jar (KD409).
- A migration blocked by what an earlier run left: Liquibase's changelog lock and whether its holder still runs,
  golang-migrate's dirty version, Flyway's and Prisma's failed migration, Rails' ConcurrentMigrationError; replicas
  that each migrate at start are named (KD447).
- Elasticsearch's or OpenSearch's bootstrap check finding a limit too low: vm.max_map_count on the node (and an
  init container that sets it without privilege), or the runtime's open files, threads or locked memory (KD356). A
  container's securityContext.privileged is now read.
- A webpack 4 build that Node.js 17 and newer refuse for its MD4 hash (error:0308010C), with the image's Node.js
  release (KD448).
- Gunicorn killing its workers at its timeout, so probes fail: the timeout, the workers killed, and whether they were
  loading the app or blocked on a slow request (KD449).
- An import of a standard-library module the image's Python removed (distutils and imp in 3.12, PEP 594's in 3.13),
  with the image's Python and the package that imports it (KD450); a module Python never had stays KD401.
- A .NET app on an image without the framework it targets: the version it needs and the ones the image has, and a
  runtime image that lacks ASP.NET Core (KD451).
- A PHP image older than the app's Composer dependencies require, or without the extensions they or the code need
  (KD452).
- A Spring Boot app with no database URL: the active profiles, and a variable set under another name than
  SPRING_DATASOURCE_URL (KD453).
- A Node.js app whose CommonJS and ES modules meet the wrong way: an ES-only package require()d (ERR_REQUIRE_ESM), or
  one with top-level await (ERR_REQUIRE_ASYNC_MODULE), import in a CommonJS file, require() in an ES module (KD454).
- A web framework with no secret key: Django's SECRET_KEY, Rails' secret_key_base or master key (and a master key
  that does not decrypt), Laravel's APP_KEY; a Secret with the key that the container does not load is named (KD455).
- A GPU image whose CUDA is newer than the node's NVIDIA driver supports, from PyTorch, the CUDA runtime or the
  container toolkit's refusal to start it, with the nodes whose driver supports it (KD456).
- A framework build with no CUDA kernels for the node's GPU (no kernel image is available), with the GPU, its compute
  capability and the ones the build supports (KD457).
- A Python app server that cannot import the module:attribute its command names (uvicorn, gunicorn, Flask), with the
  working directory Python looks from; a ModuleNotFoundError for that module is no longer read as a missing package
  (KD458).
- An image with no time zone database for the zone the app loads, from Go and Python's zoneinfo, with the TZ variable
  (KD459), and a zone name that is no zone of the database (KD460).
- A model in bfloat16 on a GPU older than Ampere, with the GPU and its compute capability (KD461).
- A model server whose tensor and pipeline parallel sizes need more GPUs than the container requests, or do not
  divide the model's attention heads (KD462).
- A model file left incomplete by a cut-off download, with the volume that keeps it (KD463).
- A model server whose release does not know the model's architecture (vLLM, Transformers), with the model and image
  (KD464).
- An image whose Python is older than the app's code (tomllib, typing.Self, X | None, pip's Requires-Python), with
  both releases (KD465).
- npm, yarn or pnpm finding no package.json in the working directory, or no script by the name the command runs
  (KD466).
- A Ruby image whose release is not the one the Gemfile names, with both (KD467).

### Changed
- KD401 reads Bundler's GemNotFound, with the container's BUNDLE_WITHOUT and BUNDLE_PATH.
- KD413 reads a PostgreSQL server without TLS as lib/pq, pgx, JDBC, node-postgres and asyncpg report it, not only
  libpq, and MySQL refusing a connection without TLS (require_secure_transport).
- A probe answered 400 or 403 because the app refuses its Host header, the pod's IP, names the framework from the
  log: Django's ALLOWED_HOSTS, Rails' host authorization, Vite's dev server (KD112, KD120).
- A name DNS does not know is read as nginx (its upstreams and resolver), HAProxy, MySQL's and MariaDB's clients,
  redis-py, librdkafka, the Kafka Java client and Npgsql report it, so a missing Service behind them is named (KD121
  and the rules that follow a lookup).

### Fault suite
- node 24.22.3 pinned by digest. New scenarios: python-module-removed (KD450), node-openssl-md4 (KD448),
  node-require-in-es-module and node-require-async-module (KD454), npm-no-package-json and npm-missing-script
  (KD466).
- The fault job may run 60 minutes, not 40: with 322 scenarios it took 19 to 35, and two runs (one on main on
  2026-12-05) were cancelled at 40 before they scored.

## [0.23.0] - 2026-12-05

- The fault suite's committed run (47487536222): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 314 of 316 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 10 of them first.
  The two misses are the MongoDB scenarios, whose server refused the runner's kernel (now KD446).

### Added
- 22 rules, 319 in all (`docs/rules.md`). Rules for the app's database beyond its login (KD415 to KD419) and for the other services it calls (KD430 to
  KD446):
  - a table the database does not have, with the Job or init container that should have migrated it: failed, not
    finished, or done against another database (KD415);
  - a column a table lacks, a schema one migration behind the image that runs (KD419);
  - a statement the database refuses the app's user: PostgreSQL 15's schema public, a table or sequence, MySQL's
    grants, MongoDB's roles, Redis's ACL (KD416);
  - a database server whose data is from another version than its image: PostgreSQL's incompatible data files, the
    postgres 18 image finding a volume at the old path /var/lib/postgresql/data, MySQL's refused downgrade (KD417);
  - Redis refusing writes: full under maxmemory with noeviction, or after a failed snapshot, with the Redis pod's
    settings (KD418);
  - an object storage bucket that does not exist or is in another region (KD430);
  - a Kafka broker that advertises an address the app cannot reach, and a topic that does not exist (KD431, KD432);
  - an Elasticsearch or OpenSearch index made read-only at the flood-stage disk watermark (KD433), and one that does
    not exist (KD439);
  - a MongoDB replica set whose configuration lists members the app cannot reach, as localhost (KD438);
  - a RabbitMQ queue, exchange or vhost that does not exist, or that the app's user is refused (KD434, KD435);
  - a language-model API that refuses the app's key or has no quota left, with the key cut from the quoted line, and a
    model server asked for a model it does not serve, with vLLM's served names (KD436, KD437);
  - a database client in the image that cannot talk to the server: MySQL 8's caching_sha2_password to an old client,
    Node's mysql package, PyMySQL without cryptography or Connector/J without public key retrieval, PostgreSQL's SCRAM
    to libpq before 10 or lib/pq before 1.1, a MongoDB driver and server with no wire version in common (KD440);
  - a Redis client and server in different modes: a plain client redirected by a cluster (MOVED, ASK), keys of one
    command in different slots (CROSSSLOT), a cluster client against a standalone server, a cluster never created
    (CLUSTERDOWN) (KD441);
  - an app that exits on its database's answer that it is still starting (PostgreSQL's starting up or in recovery,
    Redis's LOADING), with the database pod's restarts when those are the cause (KD442);
  - an app that needs a MongoDB replica set for transactions (Prisma's writes among them) or change streams and
    reaches a standalone server (KD443);
  - an app that declares a RabbitMQ queue or exchange that exists with another durable, type or x-queue-type (KD444);
  - PostgreSQL with no role by the name a client logs in as: an init script that assumes role postgres when
    POSTGRES_USER names another, or an app's user never created (KD445);
  - a server that refuses to run on the node's kernel: MongoDB 8 on Linux 6.19 and newer, with the node's kernel
    and the nodes whose kernel is older (KD446). Nodes' kernel version and OS image are now read.

### Changed
- KD410 knows Elasticsearch's security_exception, Kafka's SASL authentication failure and NATS's Authorization
  Violation as refused credentials.

### Fault suite
- Redis 8.10.3, MongoDB 8.3.13 and Apache Kafka 4.4.0 pinned by digest. 13 new scenarios: database-table-not-migrated,
  database-column-not-migrated, database-user-lacks-grant, postgres-init-script-default-role,
  postgres-18-old-data-path, postgres-data-from-older-major, redis-out-of-memory, redis-snapshot-fails,
  redis-cluster-never-created, mongo-replica-set-unreachable-members, mongo-transaction-on-standalone,
  kafka-advertises-localhost, kafka-topic-missing.

## [0.22.0] - 2026-12-04

- The fault suite's committed run (47280089974): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 303 of 303 faults and raises no false alarm; k8sgpt v0.4.41 names 37, 10 of them first.

### Added
- 18 rules, 297 in all (`docs/rules.md`). KD400 and on are the app itself, from KD410 the databases it calls, and
  from KD420 the Secrets an operator writes:
  - an interpreter that cannot find the script its command names, with the working directory and any volume over
    the path (KD400);
  - a Python module, Node package, Ruby library, Java class or shared library the image does not have, with the
    volume that hides the image's packages (KD401);
  - a config file from a ConfigMap or Secret that does not parse (YAML, JSON, TOML, INI, XML, nginx, HAProxy),
    named down to the key, the line and the tool that checks it (KD402);
  - a probe refused on one port while the app's log says it listens on another, with the PORT variable that moved
    it (KD403);
  - a variable the app needs that nothing in its env or envFrom sets, with the near name, the other container or
    the unloaded ConfigMap that has it (KD404);
  - a server running as a user other than root that may not bind a port below 1024 (KD405);
  - a database that refuses the app's credentials, has no database of the name it asks for, has no connections
    left, turns its address away (pg_hba.conf, MySQL host patterns) or refuses its write as a read-only replica
    (PostgreSQL, MySQL, Redis, MongoDB, RabbitMQ), with the database pod behind the Service the app names, its
    init-only settings, pool sizes times replicas and the primary's Service (KD410-KD414);
  - a Secret missing because its cert-manager Certificate is not issued or its ExternalSecret does not sync, with
    the issuer or store that does not exist or is not ready (KD420, KD421); a Certificate whose renewal fails or
    that has expired, with what uses it (KD422); an ExternalSecret that no longer syncs a Secret that exists, so a
    rotated value never reaches the cluster (KD423);
  - an egress NetworkPolicy that lets nothing reach an address outside the cluster (KD384);
  - an init container whose traffic an Istio or Linkerd mesh redirects to a proxy that has not started (KD385),
    and an istio-proxy that gets no configuration from istiod (KD387).
- It reads cert-manager's Certificates, Issuers and ClusterIssuers and External Secrets Operator's ExternalSecrets,
  SecretStores and ClusterSecretStores where the cluster serves them (of an issuer or a store, only its name and
  readiness); a cluster without them is no gap.
- 10 fault scenarios, 303 broken namespaces in all, and a pinned PostgreSQL image: a script the image's working
  directory does not have, a module not in the slim image, a JSON config with a trailing comma, a probe left on the
  old port, a variable set under a near name, a password out of date, a database never created, a pool larger
  than max_connections, a pg_hba.conf for an old network, and a DNS-only egress policy.

### Changed
- KD335 reads the peer from Python requests' HTTPConnectionPool and busybox wget's Connecting line.
- KD410 names a Secret written by an ExternalSecret that no longer syncs as where an old password comes from.
- KD169 and KD370: a TLS Secret asked of cert-manager by annotation with no Certificate to write it says
  cert-manager is not installed or, for a Gateway, runs without the Gateway API, which is off by default.
- crashloop-missing-env and cronjob-fails now expect KD404, the variable nothing sets, in place of the generic
  crash.

### Fixed
- The collector reads the current log of an app container that runs and is not ready: a readiness probe refused on
  the wrong port was reported without the log line that says where the app listens.
- KD176 blamed metrics-server for a custom or external metric that no adapter serves, since such a message names
  metrics.k8s.io too; it now names the custom.metrics.k8s.io or external.metrics.k8s.io adapter, or the metric the
  adapter does not have.

## [0.21.0] - 2026-12-03

- The fault suite's committed run (47042040297): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 293 of 293 faults and raises no false alarm; k8sgpt v0.4.41 names 37, 7 of them first.

### Added
- `kube-diagnose mcp` serves kube-diagnose to an AI client (Claude Code, Claude Desktop, any Model Context Protocol
  client) over stdio, with the standard library only (`docs/mcp.md`):
  - tools: `diagnose`, which reads a namespace through the same read-only kubectl allowlist and returns the report as
    text and as `structuredContent` with an `outputSchema`, and `list_rules` and `explain_rule`; all marked read-only;
  - a `triage` prompt that has the model explain each finding and its fix and change nothing, and the rules as
    resources (`kube-diagnose://rules`, `kube-diagnose://rules/{id}`);
  - `--allow-namespaces` limits what the model may read, `--redact` replaces names before a report leaves the
    server, `--snapshot` serves a recording, `--kubectl` names kubectl for clients without the shell's PATH;
  - cancellation stops a call's kubectl commands, progress is reported when asked, a report is capped at 25
    findings by default (`max_findings`, `min_severity`), and each call is logged to stderr.
- 5 rules, 279 in all (`docs/rules.md`):
  - the cluster autoscaler or Karpenter will not add a node for a pending pod, because node groups are at their
    maximum size, in backoff after a failed scale-up or held by a cluster-wide or NodePool limit (KD390);
  - a pod's room was taken by a pod of higher priority, which is named with both priorities (KD391);
  - a Service with internalTrafficPolicy Local has no ready pod on the caller's node, so kube-proxy drops the call
    (KD383);
  - a container lists a Block claim under volumeMounts, or a Filesystem claim under volumeDevices (KD258);
  - a container's environment or arguments are too large to start (argument list too long), with the long values
    and the Service link variables of a namespace with hundreds of Services (KD355).
- 3 fault scenarios, 293 broken namespaces in all: a Deployment preempted from a node resource by a pod of higher
  priority, an Indexed Job whose shard 1 fails, and a liveness check a 20m CPU limit throttles past its timeout.

### Changed
- KD111: a container with no memory limit at all is said to have been killed by its node running out of memory,
  not to have passed a limit.
- KD110 names an Indexed Job's failed indexes and the crashed pod's index when the Job retries per index.
- KD194: a StatefulSet's pod stuck on a node that is down is critical, since no replacement starts under its name,
  and the fix is the node.kubernetes.io/out-of-service taint (non-graceful node shutdown).
- KD103: when the registry is out of reach and the node already has the image (another pod runs it), a pull policy
  of Always, set or implied by a latest or missing tag, is named as what keeps new containers from starting.
- KD112 and KD120: a probe that times out in a container with a CPU limit of 200m or less names the throttling.
- When the cluster autoscaler or Karpenter says no node group would fit a pending pod, their words join the
  scheduler's finding.
- `record --redact` gives Karpenter's NodePool names pseudonyms, and a ReplicaSet's pods keep its pseudonym with their
  generated suffix.
- A Service's internalTrafficPolicy and a Job's completionMode, backoffLimitPerIndex and failedIndexes are read.

## [0.20.0] - 2026-12-01

- The fault suite's committed run (46594174358): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 290 of 290 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 9 of them first.

### Added
- 14 rules, 274 in all (`docs/rules.md`):
  - a pod's identity in its cloud: an SDK that finds no credentials because the pod's ServiceAccount is linked to no
    IAM role, Google service account or Azure identity (KD347); an identity that does not trust the ServiceAccount,
    with the subject or member to add (KD348); an app refused a permission as the node, whose identity it fell back
    on (KD349);
  - what a container meets on its node: a JVM or Node heap that fills inside the memory limit (KD319), the pod's
    process limit (KD350), the node's inotify limits (KD351), the open file limit (KD352), a disk too full to pull
    an image (KD353), and a runtime that will not guess the registry of a short image name (KD354);
  - workloads and storage: a rolling update that waits on its own old pod for a host port, an anti-affinity rule, a
    ReadWriteOnce volume or a ReadWriteOncePod claim (KD248); a pending claim whose clone source or VolumeSnapshot
    does not exist (KD255); a pod no node takes because each is at its limit of attached volumes (KD256); a clone
    or restore whose provisioner cannot copy, which binds an empty volume without an error (KD257);
  - networking: lookups that get no answer from cluster DNS while nothing in the pod or its namespace explains it
    (KD382).
- A Deployment's update strategy, a claim's dataSource and a Service's loadBalancerClass are read.
- 5 fault scenarios, 290 broken namespaces in all: three rollouts that wait on their own old pod, a clone that
  kind's provisioner binds empty and a LoadBalancer Service of a class nothing implements. The other new rules need a
  cloud, a JVM or a node at its limits, which a kind cluster does not give, and are held by unit tests on the
  messages.

### Changed
- With more than one namespace read, a missing ConfigMap, Secret, claim, ServiceAccount or Service that exists under
  the very name in another namespace is said to be there (KD130, KD131, KD153, KD171, KD121, KD165, KD362), with the
  name that resolves from here for a Service (db.data).
- KD142 explains the taints Kubernetes, the GPU operator and autoscalers set themselves (not-ready, disk-pressure,
  control-plane, uninitialized, nvidia.com/gpu, a node being removed), most of which are not to be tolerated.
- KD168 says when a LoadBalancer Service names a loadBalancerClass that no controller implements.
- KD192 says why this pod was the one evicted: the container the kubelet measured, its use and its request.
- KD110 names more signals behind an exit code, and says what SIGILL means: a binary built for processor features
  the node lacks.
- A snapshot leaves out kubectl's last-applied-configuration annotation, a second copy of each manifest.
- `record --redact` replaces annotation values (but Kubernetes' own, numbers and booleans) and the credentials a pod
  spec holds in the clear: variables and flags named for a password, token or key, and a connection URL's password.
- Findings print a URL's password as `***`.

## [0.19.0] - 2026-11-30

- The fault suite's committed run (46403732042): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 285 of 285 faults and raises no false alarm; k8sgpt v0.4.41 names 37, 8 of them first.

### Added
- 21 rules, 260 in all (`docs/rules.md`):
  - a container's calls to a server over TLS: a certificate the container does not trust, with the CA the pod already
    mounts and does not use (KD331); a certificate issued for another name, with the name of the same Service it does
    cover when the client lists them, and a call by cluster IP (KD332); a certificate that has expired or is not yet
    valid (KD333); TLS sent to a port that serves plain text (KD334) and plain HTTP sent to one that serves TLS, by the
    server's answer, the port's name or a mesh proxy on the far side only (KD335); a server that requires a client
    certificate (KD336); a server that cannot load its own certificate or key, data that is not PEM (a Secret value
    encoded twice) or a key that is not the certificate's (KD337); proxy variables that send a call for a Service to a proxy outside the cluster, because NO_PROXY
    does not cover the name as written (KD338);
  - model servers and their GPUs: an app that looks for a GPU in a container that requests none (KD340); a GPU
    allocated without its driver in the container, with the nvidia RuntimeClass the pod does not use (KD341); the GPU's
    own memory running out, apart from the container's limit (KD342); vLLM's KV cache too small for the model's context,
    with the --max-model-len that fits (KD343); a download the Hugging Face Hub refuses for want of a token or of access
    to a gated model (KD344); a Hub the pod cannot reach, or offline mode with a cache that lacks the model (KD345); a
    model larger than the memory the container may use (KD346);
  - deletion: a namespace stuck Terminating, with the finalizer, the content or the unanswering API its conditions name
    (KD197); a deleted Deployment, Service, claim or other object that a finalizer still holds (KD198);
  - volumes: a write that finds its volume full, a memory-backed emptyDir of its sizeLimit, a claim of its capacity or
    the node's disk (KD249);
  - workloads: a StatefulSet whose failing pod is of an earlier template revision, which it does not replace with the
    changed template (KD281); an HPA whose ContainerResource metric names a container the pods do not have (KD299);
  - Services and networking: a Gateway with two listeners on one port whose protocols cannot share it (KD381).
- A deleted namespace's status, StorageClasses' allowVolumeExpansion and an HPA's metrics are read. `record --redact`
  renames an operator's finalizers (Kubernetes' own are kept), the custom resources a deleted namespace's conditions
  list and the container an HPA's metric names.
- 18 fault scenarios, 285 broken namespaces in all: one for each new rule a kind cluster can show (it has no GPU, so
  KD340 to KD346 are held by unit tests on the servers' own messages), and one each for the new causes of KD131,
  KD161, KD167 and KD214 below.

### Changed
- KD131 says when the missing Secret is a ServiceAccount's token Secret, which Kubernetes has not created since 1.24.
- KD214 also names a script, module or jar the command runs that a volume mounted over its directory hides, and is
  titled "Volume mount hides the program the container runs".
- KD369 and KD370 name the ReferenceGrant that comes near and the part that leaves the reference out: another
  namespace, another kind, a group that is not the Gateway API's, another name, or Secrets where Services are meant.
- KD167 names the IngressClass, and KD161 the pods' port, that is a letter off the one asked for.

## [0.18.0] - 2026-11-29

- The fault suite's committed run (46255049121): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 267 of 267 faults and raises no false alarm; k8sgpt v0.4.41 names 37, 8 of them first.

### Added
- 1 rule, 239 in all (`docs/rules.md`): a container that sets only args on an image with no ENTRYPOINT, so the runtime
  runs the first arg (-m, app.py) as the program; for python, node and ruby it names the interpreter args displaced
  (KD318).
- The one that was meant: where a pod, a claim, a route, a binding or an HPA names an object that does not exist, the
  finding names the one that does and is a letter off it, spelled with other separators or with two letters swapped:
  ConfigMaps and Secrets (KD130, KD131, for env and volumes), claims (KD153), StorageClasses (KD150), ServiceAccounts
  (KD171), PriorityClasses (KD175), RuntimeClasses (KD183), registry Secrets for imagePullSecrets (KD106), Services an
  Ingress, a route or an app's host name names (KD165, KD362, KD121, with the variable that holds the host), Gateways
  and GatewayClasses (KD364, KD365), Roles and a binding's ServiceAccounts (KD227, KD228) and HPA targets (KD178). The node label a nodeSelector nearly asks
  for (KD141), the toleration nearly matching a taint (KD142) and the extended resource nearly requested (KD140) too.
- PriorityClasses (names and values) and a ServiceAccount's imagePullSecrets are read; `record --redact` renames both.
- 20 fault scenarios, 267 broken namespaces in all: one for each cause above that a kind cluster can show.

### Changed
- KD230 says when a ConfigMap or Secret volume marked optional names an object that does not exist: it is mounted
  empty and the app finds no file.
- KD311 names a key file's mode written without its leading zero (defaultMode: 400 is mode 0620).
- KD115 names the sidecar an init container needs and is declared before: init containers start in the order written.
- KD106 says when the missing pull secret came from the ServiceAccount the pod runs as.
- KD370 says when a listener's certificate Secret is in another namespace that no ReferenceGrant opens to the Gateway,
  and is titled "Gateway listener cannot use its certificate Secret".
- The fault suite's kind node has a /23 pod range and takes 500 pods; at 266 namespaces the 250 of a /24 ran out.

## [0.17.0] - 2026-11-28

- The fault suite's committed run (46147236217): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 247 of 247 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 7 of them first.

### Added
- 10 rules, 238 in all (`docs/rules.md`):
  - running the container: a working directory the runtime cannot create or enter, a file in the image or a directory
    neither root nor the container's user may enter (KD237); an argument or variable written as a YAML literal block
    that kept its final newline (KD238); a pod's hostAliases that send a Service's name to an address that is not the
    Service's, for a running pod or one whose log shows the failed connection (KD317);
  - configuration: an envFrom key written db-host or dbHost where the app reads DB_HOST, which envFrom passes on under
    the key's own name (KD231); a pod whose setHostnameAsFQDN makes a hostname longer than 64 characters (KD239);
  - workloads: a Job that spec.managedBy hands to a controller that has not run it (KD298);
  - Services and networking: a BackendTLSPolicy whose CA ConfigMap is missing or has no ca.crt (KD376), or that targets
    a Service or port that does not exist (KD377); a route whose backendRef names a Deployment or Pod in place of a
    Service (KD378); a pod whose search domains or name servers are more than a resolver reads, naming the ones of its
    dnsConfig the kubelet dropped (KD379).
- BackendTLSPolicies (Gateway API) and Kueue's LocalQueues are read where the cluster serves them, and a pod's
  hostAliases with the pod.
- 18 fault scenarios, 247 broken namespaces in all: one for each new rule, and one each for the new causes of KD103,
  KD111, KD132, KD160, KD174, KD182, KD187 and KD315 below. The fault suite pins python 3.14.9-slim by digest for the
  KD315 scenario.

### Changed
- KD315 also names a language image (python, node, ruby, php, pypy) run with no command, or command python3 or node
  alone: the interpreter reads its program from empty input and exits 0.
- KD187 says when a Job waits for Kueue on a cluster that does not serve Kueue, or names a LocalQueue the namespace does
  not have.
- KD160 says when a Service's selector kept a pod-template-hash (or controller-revision-hash) from an earlier rollout,
  and KD182 when a StatefulSet's headless Service selects other pods.
- KD174 reads a LimitRange's PersistentVolumeClaim bounds refusing a StatefulSet's claims.
- KD111 names a pod-level memory limit (spec.resources) for a container with none of its own.
- KD103 names an image from registry localhost, which on a node is the node itself.
- KD132 names the key of another case or spelling (db-password for DB_PASSWORD) that the ConfigMap or Secret has.
- `record --redact` keeps Docker Hub's official language images, as it keeps busybox, and keeps a Service's name in a
  pod's hostAliases on the Service's pseudonym while renaming other hosts.
- The fault suite's readiness-delay scenario waits an hour, longer than the suite now takes.

## [0.16.0] - 2026-11-26

- The fault suite's committed run (45763138488): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 229 of 229 faults and raises no false alarm; k8sgpt v0.4.41 names 37, 10 of them first.

### Added
- 7 rules, 228 in all (`docs/rules.md`):
  - creating pods: a ValidatingAdmissionPolicy, the API server's own CEL admission, that denies a controller's pods,
    naming the policy, its binding and the expression or message (KD279); system-critical priority outside
    kube-system, refused by the quota admission in words that read like an exhausted quota (KD380);
  - running the container: an app that calls the API server with a projected token minted for another audience,
    refused with 401, which reads like RBAC and is not (KD316);
  - scheduling: an in-place resize the node cannot hold at all, which leaves the pod at its old size (KD247);
  - workloads: a StatefulSet whose rolling update stops at its partition (KD296); a Deployment whose
    progressDeadlineSeconds is shorter than its pods take to become available (KD295); a CronJob whose runs fail while
    failedJobsHistoryLimit 0 deletes each failed Job and its logs (KD297).
- RuntimeClasses are read: their handler, and the nodeSelector and tolerations they merge into the pods that use them.
- 10 fault scenarios, 229 broken namespaces in all: one for each new rule but KD380, and one each for KD123's,
  KD141's, KD112's and KD160's new causes below. KD380 is tested on the recorded message: kind's API server, as
  configured, admits system-critical priority in any namespace, while clusters that limit it to kube-system (GKE
  does) refuse it with that message.

### Changed
- KD123 says when an egress policy lets port 53 out only to kube-dns by podSelector, which without a namespaceSelector
  names pods of its own namespace.
- KD141 names the RuntimeClass whose scheduling.nodeSelector, merged into the pod, no node has.
- KD140 says when the nodes are at the kubelet's pod limit (Too many pods), not short of a resource the pod requests.
- KD112 says when a sidecar's startup probe holds back the containers after it, which never start.
- KD160 says when a Service's selector matches a workload's own labels, which its pods never get.
- KD247 also explains an in-place resize the API server refuses at once (Kubernetes 1.35 and later), in the client that
  asked for it.
- `record --redact` keeps a CronJob's runs named for it (its pseudonym and the run's scheduled-time suffix).

## [0.15.0] - 2026-11-25

- The fault suite's committed run (45650382555): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 219 of 219 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 9 of them first.

### Added
- Dynamic resource allocation (resource.k8s.io): where the cluster serves it, kube-diagnose reads ResourceClaims,
  ResourceClaimTemplates, DeviceClasses and ResourceSlices (of a slice, only its driver, nodes and device names; a
  cluster without the API is no gap), and 11 rules follow a pod's device claims from the claim to the node's driver: a
  ResourceClaim (KD320) or ResourceClaimTemplate (KD321) that does not exist, which the scheduler never even tries; a
  claim that is being deleted (KD328) or that cannot be made from its template, a ResourceQuota on claims for one
  (KD330); a request for a DeviceClass that does not exist (KD322); a class no driver offers a device of (KD323); more
  devices than any node has (KD324); CEL selectors that match none of the devices on offer (KD325); every device held
  by other claims, which are named (KD327); a shared claim allocated on a node the pod cannot use (KD329); and a node
  whose kubelet has no plugin for the driver of the devices allocated (KD326).
- 10 more rules, 221 in all (`docs/rules.md`):
  - the running container: /dev/shm full, the runtime's 64 MiB unless a memory volume is mounted there (KD313); a
    Localhost AppArmor profile the node has not loaded, or a node that cannot enforce AppArmor (KD314); a base image
    run with no command, or command sh alone, whose shell exits 0 at once (KD315); an HTTP or TCP probe aimed at a
    port declared for UDP only (KD212);
  - storage: a claim deleted while pods still use it, which keeps a new pod that needs it from being scheduled
    (KD254);
  - Services and networking: StatefulSet peers that look each other up while they start, behind a Service that
    publishes ready pods only (KD373); a route rule whose backends all have weight 0 (KD374); a route (KD375) or
    Ingress (KD278) path written as a pattern, /api/*, that PathPrefix or Prefix compares as text;
  - workloads: a StatefulSet or DaemonSet with updateStrategy OnDelete, whose template change reaches no pod (KD294).
- 18 fault scenarios, 219 broken namespaces in all, one for each new rule kind can show. The device-claim scenarios
  need no driver: their DeviceClasses and ResourceSlices are made by hand. The suite's test fails on a template
  placeholder left in a manifest.

### Changed
- KD227 says when the role a binding names exists as the other kind: a Role bound as a ClusterRole, or the reverse.
- `record --redact` keeps Docker Hub's official base images (busybox, ubuntu and the like), which name nothing of the
  cluster and which KD315 reads, and renames device claims, templates and slices; DeviceClass and driver names stay,
  like a StorageClass's. A claim made for a pod from a template (POD-ENTRY-xxxxx) is renamed with its pod, also where
  a message names it before it exists.

## [0.14.0] - 2026-11-24

- The fault suite's committed run (45381548969): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 201 of 201 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 9 of them first.

### Added
- The Gateway API. Where the cluster serves it, kube-diagnose reads Gateways, GatewayClasses, HTTPRoutes, GRPCRoutes
  and ReferenceGrants (a cluster without it is no gap), and 11 rules judge what they name, which needs no controller:
  a route rule that sends traffic to a Service that does not exist (KD362) or to a port the Service does not expose
  (KD363); a route attached to a Gateway that does not exist (KD364), to a listener the Gateway does not have
  (KD366), to listeners that do not admit it by namespace or kind (KD368), or that serve none of its hostnames
  (KD367); a route attached to no Gateway at all (KD372); a route that sends traffic to another namespace that grants
  it nothing (KD369); two HTTPRoutes that tie for a hostname and path, the older winning (KD371); and a Gateway whose
  GatewayClass (KD365) or listener certificate Secret (KD370) does not exist.
- 8 more rules, 200 in all (`docs/rules.md`):
  - RBAC: a Role that grants pods but not pods/log, which a rule must name on its own (KD307), and a permission bound
    to another ServiceAccount than the one the pod runs as, default for a pod that names none (KD308);
  - the running container: a script saved with Windows line endings, read from the carriage return in the shell's
    error (KD309); a file read where only the init container mounts the volume they share (KD310); a key file from a
    Secret volume that others may read, which ssh and PostgreSQL refuse (KD311); a runAsUser the image's /etc/passwd
    does not define, which an app looking up its user trips on (KD312);
  - configuration: a variable read through the downward API from a pod label or annotation the pods lack (KD236);
  - storage: a claim with a selector, which a dynamic provisioner refuses (KD253).
- 20 fault scenarios, 201 broken namespaces in all: one for each new rule kind can break, and one each for KD144's and
  KD122's new causes. The suite installs the Gateway API's CRDs (v1.7.0, pinned by checksum in
  `faults/versions.env`) before the scenarios; no Gateway controller runs. The control namespace has a working Gateway
  and HTTPRoute.

### Changed
- KD144 counts the topology domains a spread constraint sees and the pods it counts, and says when minDomains asks for
  more domains than the nodes form, which holds each domain to maxSkew pods.
- KD122 says when a pod on the host network takes a port of the node itself, the kubelet's 10250 among them.
- `record --redact` renames the Gateway API's objects; their hostnames are renamed label by label, so a wildcard
  listener still covers the routes under it.

## [0.13.0] - 2026-11-23

- The fault suite's committed run (45167155607): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 181 of 181 faults and raises no false alarm; k8sgpt v0.4.41 names 36, 10 of them first.

### Added
- 14 rules, 181 in all (`docs/rules.md`). KD3xx continues an area whose KD2xx numbers are used up: KD300 and on are
  running the container, KD360 and on Services and networking.
  - RBAC, each read from the API server's refusal and the Roles bound to the ServiceAccount: a Role that grants the
    resource in another API group, deployments in "" instead of apps (KD300); one that names a resource the API does
    not have, configmap for configmaps (KD301); one that grants the resource but not the verb, get and list where the
    app also watches (KD302); one that limits a list or watch by resourceNames, which those requests never match
    (KD303); a permission granted in another namespace than the one the app reads (KD304); and a RoleBinding asked
    for a cluster-wide request, across all namespaces or of nodes, which only a ClusterRoleBinding grants (KD305);
  - scheduling: a topology spread constraint over a node label no node has, topology.kubernetes.io/zone on kind or
    bare metal (KD245), and a required pod affinity to pods that do not exist (KD246);
  - volumes and configuration: a ConfigMap or Secret mounted whole where the app reads a file, without subPath
    (KD233), and a variable left unset because the optional key or envFrom object it comes from does not exist
    (KD235);
  - probes: a liveness probe that kills the app before it has started, with no startupProbe (KD306);
  - networking: a NetworkPolicy that allows a Service's cluster IP by ipBlock, which a policy never sees (KD360), and
    an app given a Service's old cluster IP in place of its name (KD361);
  - autoscaling: an HPA that names its target with a kind or apiVersion the cluster does not serve, a Deployment in
    extensions/v1beta1 (KD293).
- 21 fault scenarios, 181 broken namespaces in all: one for each new rule, a second for KD305 and KD235, and one each
  for the existing rules' new causes below. The RBAC ones run kubectl (registry.k8s.io/kubectl v1.37.2, pinned by
  digest in `faults/versions.env`), which prints the API server's refusal as client-go apps do.
- The snapshot holds a pod's topologySpreadConstraints, a node's container runtime, an HPA target's apiVersion and a
  NetworkPolicy ipBlock's except list.

### Changed
- KD141 names the expressions of a required node affinity that no node meets, with the values the nodes have, and
  says when a nodeSelector pins pods by hostname to a node that does not exist.
- KD135 says when the Docker socket is mounted on a node that runs containerd, and shows the node's container runtime
  whenever it is known.
- KD111 names the app's own memory setting when it is above the limit: -Xmx, --max-old-space-size, GOMEMLIMIT, or a
  variable such as CACHE_SIZE_MB.
- KD120 says when a readiness probe times out, as KD112 did for liveness probes.
- A NetworkPolicy ipBlock is judged against the other pod's IP; before, any ipBlock counted as allowing every pod.

### Fixed
- An out-of-memory kill that the runtime reported as Error lost the LimitRange that had set the limit from its cause.
- A Service whose pods wait for a claim was reported as a finding of its own, ahead of the claim; it is listed under
  the claim's finding now.
- A container caught between a failed postStart hook and the kubelet's back-off (waiting in PostStartHookError) gave
  no finding; it is KD116.

## [0.12.0] - 2026-11-22

- The fault suite's committed run (44996999466): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 160 of 160 faults and raises no false alarm; k8sgpt v0.4.41 names 35, 10 of them first.

### Added
- 16 rules, 167 in all (`docs/rules.md`):
  - commands: a flag and its value written as one argument, "--port 8080" (KD221); a command that is there and still
    fails with "no such file or directory", because the interpreter on its first line, or its loader, is not in the
    image (KD222); a shell operator such as && in a command that runs without a shell (KD226); and flags written
    under command, which replaces the image's entrypoint, where args is meant (KD229);
  - configuration: an app that reads REDIS_PORT as its own setting when the kubelet set it for Service redis, to
    tcp://IP:PORT (KD223), and a container run as a user other than root that is denied a path of its image (KD224);
  - connections: a Service whose ready pods refuse the port it targets, because nothing listens there and no
    readiness probe checks it (KD225);
  - storage: a claim that only a hand-made PersistentVolume can satisfy and that none fits, being too small, of
    other access modes, labels or volume mode, or taken (KD250); one whose fitting volume is Released (KD251); and a
    claim that is Lost, bound on paper to a volume that does not exist (KD252);
  - NetworkPolicy: a rule that selects namespaces by a label no namespace has (KD274);
  - RBAC: a RoleBinding that grants a Role which does not exist (KD227) or names a ServiceAccount which does not
    exist (KD228), tied to the container the API server refuses when there is one;
  - admission: a ResourceQuota on a request or limit that the pods do not set (KD275, which KD170 used to report as
    a quota used up), a LimitRange whose default limit is below the container's request (KD276), and an admission
    webhook the API server cannot reach, which refuses every pod though it rejected none (KD277).
- 19 fault scenarios, 160 broken namespaces in all: one for each new rule but KD277, a second for KD250, and one
  each for a NetworkPolicy that allows the Service's port, a probe command written as one string and a Job cut off
  by its deadline. KD277 has unit tests and no scenario: its webhook configuration is a cluster-wide object, and
  k8sgpt reported it in every namespace it scanned, the healthy one included, which would have counted against
  k8sgpt 160 times for one fault.
- The snapshot holds the names and labels of the cluster's namespaces, the Roles and RoleBindings of the namespaces
  read, the names of the cluster's ClusterRoles, a pod's enableServiceLinks, and a claim's and a volume's volumeMode,
  selector and reclaim policy. `--redact` renames all of them; the built-in ClusterRoles (view, edit, admin,
  cluster-admin, system:*) keep their names.

### Changed
- The cluster is read with up to eight kubectl calls at once, not one by one. On the fault suite's cluster a
  namespace took 1.4 to 2.3 seconds to read before, over this round's three runs, and 0.8 to 1.4 after, over its
  four (the runners differ from run to run). The snapshot is the same either way.
- NetworkPolicy rules that select by namespace are judged against the namespaces' labels when those were read;
  before, any such rule counted as allowing the connection.
- KD127 names a policy that allows the Service's port where the pods' port (the targetPort) is meant.
- KD129, KD120 and KD112 name an exec probe whose whole command line is one item, such as "cat /tmp/healthy".
- KD180 says when a Job was stopped by its own activeDeadlineSeconds: its pods were ended while running, and
  nothing crashed.

### Fixed
- A container of a long-running workload whose process keeps ending with code 0 was not reported at all when the
  snapshot caught it between an exit and the kubelet's back-off (state terminated, reason Completed). It is KD110
  now, or the rule that explains the exit.
- A pending claim's finding no longer changes once the fault is more than ten minutes old. At that point the
  scheduler stops saying which claim a pod waits for ("binding volumes: context deadline exceeded") and the
  Deployment passes its progress deadline; the first was reported as KD149 ahead of the claim, the second as a KD181
  of its own. The fault suite showed both once it had grown past ten minutes a run.
- The NetworkPolicy scenarios' clients made one request and then slept; one made it in the moment before its policy
  took effect and never failed. They call every five seconds now.

## [0.11.0] - 2026-11-21

- The fault suite's committed run (44877424146): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 141 of 141 faults and raises no false alarm; k8sgpt v0.4.41 names 33, 11 of them first.
  k8sgpt's count is lower than in earlier releases because the judge was wrong, not because k8sgpt changed (see Fixed).

### Added
- 9 rules, 151 in all (`docs/rules.md`):
  - configuration: an env value that refers to $(NAME) where NAME is defined later in the env list, or not at all, so
    the process gets the literal text (KD216);
  - connections: a container that connects to 127.0.0.1 or localhost for something a Service serves from other pods
    (KD217), or to a Service on a port it does not expose, most often the pods' targetPort (KD218);
  - security: a container that exits with "Operation not permitted" on something a Linux capability guards while its
    securityContext drops that capability or ALL (KD219);
  - init containers: one that waits for a Service whose only pods are its own workload's, so each waits for the other
    (KD220);
  - disruption: pods that more than one PodDisruptionBudget covers, which the eviction API refuses (KD289);
  - autoscaling: an HPA switched off because its target has 0 replicas (KD290), and HPAs that control the same pods,
    none of which scales (KD291);
  - Jobs: a Job that never completes because a container declared next to the work, a proxy say, keeps running
    (KD292).
- 10 fault scenarios, 141 broken namespaces in all: one for each new rule and one for a probe answered 401.
- The snapshot holds a container's securityContext.capabilities.

### Changed
- KD120 and KD112 say what the HTTP status means when an httpGet probe fails: 404 (the app does not serve the path),
  401 or 403 (the path needs credentials the kubelet does not send), 400, 405, and 5xx (the app reports itself
  unhealthy).

### Fixed
- The fault suite's judge counted the namespace's own name as naming the cause. Each namespace is named for its fault
  (kd-oomkilled) and its keywords are often words of that name, so a tool that printed only the path of an object,
  such as "ConfigMap kd-oomkilled/kube-root-ca.crt is not used", scored. The judge now takes the namespace's name out
  of the text first. Scored again, the 0.10.0 run reads: k8sgpt 32 of 131, 9 of them first (published as 48 and 27).
- That check also caught kube-diagnose once: for a StatefulSet whose claim a quota refuses, Kubernetes 1.37 writes the
  event as "Create Claim" with a capital, the rule expected a small letter, and KD170 said "cannot create pods" without
  naming the claim. It names the claim now.

## [0.10.0] - 2026-11-20

- The fault suite's committed run (44730219543): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 131 of 131 faults and raises no false alarm; k8sgpt v0.4.41 names 48, 27 of them first.

### Added
- 5 rules, 142 in all (`docs/rules.md`):
  - commands: the shell's $NAME or ${NAME} in a command that runs no shell, so the process gets the literal text
    (KD213); a volume (emptyDir, claim or hostPath) mounted on the directory that holds the command, hiding it (KD214);
  - probes: an app that listens on 127.0.0.1 or localhost only, which in a pod nothing else can reach, shown by its
    command, a bind variable in env or its own log line (KD215);
  - Services: a selector that also matches the ready pods of another workload, which do not serve the numeric target
    port, so a share of connections fails (KD273);
  - Deployments: a minReadySeconds of a minute or more that keeps ready pods from counting as available (KD288).
- 6 fault scenarios, 131 broken namespaces in all, one for each new rule and the change below.
- The snapshot holds a Deployment's minReadySeconds.

### Changed
- KD111 says when the memory limit that killed the container is a LimitRange default the pod template never set.
- `record --redact` leaves loopback addresses (127.0.0.0/8) and 0.0.0.0 as they are: they name no machine, and a
  redacted snapshot of an app bound to 127.0.0.1 lost the cause KD215 reads.

## [0.9.0] - 2026-11-20

- The fault suite's committed run (44709934332): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 125 of 125 faults and raises no false alarm; k8sgpt v0.4.41 names 46, 27 of them first.
- The fault suite's kind node takes 250 pods (`hack/kind-faults.yaml`): at 125 namespaces at once the default 110
  ran out, and scenarios showed a pod waiting for a slot instead of their fault.

### Added
- 8 rules, 137 in all (`docs/rules.md`):
  - resources: a memory limit without a unit, which Kubernetes reads as bytes, so the container dies as it starts
    (KD210);
  - probes and DNS: a readiness probe held back by an initialDelaySeconds of 5 minutes or more (KD211); a pod with
    dnsPolicy None whose dnsConfig leaves out cluster DNS (KD269); an ExternalName Service whose externalName does not
    resolve (KD270);
  - Services and Ingresses: a Service port whose protocol the pods do not declare for it, as for UDP behind a TCP
    port (KD271); an Ingress with TLS that also serves a host no TLS entry covers (KD272);
  - workloads: a multi-replica Deployment whose pods share one ReadWriteOnce claim (KD287), and a CronJob with
    concurrencyPolicy Allow whose runs outlast the schedule and pile up (KD286).
- 10 fault scenarios, 125 broken namespaces in all, one for each new rule and each change below.
- The snapshot holds a pod's dnsConfig.

### Changed
- KD140 names a cpu request written as a bare number of 100 or more (cpu: 500 is 500 cores) and the millicores it
  likely meant.
- KD110 says when a Job's podFailurePolicy matched the exit and failed the whole Job at once, without the retries its
  backoffLimit allows, and names the rule.

## [0.8.0] - 2026-11-19

- The fault suite's committed run (44485671336): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 115 of 115 faults and raises no false alarm; k8sgpt v0.4.41 names 44, 24 of them first.

### Added
- 8 rules, 129 in all (`docs/rules.md`):
  - the node and its runtime: a RuntimeClass whose handler the node's container runtime does not have, so no pod
    sandbox is created (KD196); a Localhost seccomp profile that is not on the node, which the kubelet passes on
    unchecked (KD207); a pod for another operating system, which the scheduler places and the kubelet rejects
    (KD244);
  - probes and hooks: a preStop hook that waits as long as the termination grace period, which includes it, so the
    app is killed before SIGTERM (KD208); a gRPC probe on a port that does not speak gRPC or lacks the health service
    (KD209);
  - NetworkPolicies: an egress policy that leaves the pod no way to the API server, which egress rules see at its own
    endpoints, usually on 6443 (KD267), and an ingress rule that allows a port name the pods do not declare (KD268);
  - CronJobs: a startingDeadlineSeconds under 10 seconds, so the controller misses the starts (KD285).
- 7 fault scenarios, 115 broken namespaces in all, one for each new rule but KD267: on kind's single node, which
  runs the API server too, a DNS-only egress policy did not block the pod's connection to it, so the fault does not
  happen there. Unit tests cover KD267.
- The snapshot holds a pod's spec.os, runtimeClassName and terminationGracePeriodSeconds, a preStop sleep, a gRPC
  probe, and a CronJob's startingDeadlineSeconds.

### Changed
- The fault suite's optional HolmesGPT run uses 0.46.0 (was 0.45.0; published 4 Nov, adoptable from 18 Nov), checked
  against its SHA-256. Its `ask` command takes the same arguments; the suite runs it only with a model and that
  provider's key, so the committed runs do not include it.

## [0.7.0] - 2026-11-18

- The fault suite's committed run (44296881025): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 108 of 108 faults and raises no false alarm; k8sgpt v0.4.41 names 42, 22 of them first.

### Added
- 8 rules, 121 in all (`docs/rules.md`):
  - commands and probes: a command or args using $(NAME) for a variable the container's env and envFrom do not
    define, which the kubelet passes on as the literal text, not reading the image's ENV (KD205); a probe that sets
    host, so the kubelet checks that address, the node itself for localhost, instead of the pod (KD206);
  - the kubelet: a pod that names its node in spec.nodeName, skipping the scheduler, and is rejected for the node's
    labels (KD242) or a host port another pod on it holds (KD243); a pod stopped at its own activeDeadlineSeconds,
    which in a Job's pod template fails every attempt (KD195);
  - Services and DNS: a headless Service whose targetPort differs from its port, which nothing maps (KD265), and a pod
    subdomain no headless Service serves, so an Indexed Job's workers cannot resolve each other (KD266);
  - CronJobs: a schedule that names a date that never comes, such as 30 February (KD284).
- 9 fault scenarios, 108 broken namespaces in all, one or more for each new rule and the KD264 change.
- The snapshot holds a pod's IP, hostname and subdomain and activeDeadlineSeconds, a probe's host and an envFrom
  prefix. `record --redact` gives a probe's host name a pseudonym, as it does other names.

### Changed
- KD264 names an EndpointSlice made for a selectorless Service that lacks the kubernetes.io/service-name label, the
  only link between a slice and its Service, and how to add it.
- `record --redact` gives an EndpointSlice named for its Service (the Service's name and a suffix) the Service's
  pseudonym and the suffix, so KD264 still finds a slice that lacks its label; a suffix longer than five characters
  is replaced too.
- The README's account of k8sgpt's output follows this run: for the liveness probe on the wrong port it gave the
  termination reason, as in the 0.5.0 run, where in the 0.6.0 run it reported nothing.

## [0.6.0] - 2026-11-18

- The fault suite's committed run (44269976066): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 99 of 99 faults and raises no false alarm; k8sgpt v0.4.41 names 35, 18 of them first.

### Added
- 11 rules, 113 in all (`docs/rules.md`):
  - containers: a command or args written as one string, ["sleep 3600"] for ["sleep", "3600"], with the list to write
    instead (KD201); an OOM kill caused by a memory-backed emptyDir, whose tmpfs pages count against the limit of
    the container that writes them and outlive its restarts (KD204);
  - probes: an httpGet probe with scheme HTTPS against a port that answers plain HTTP (KD202), and a probe that names
    a port the container does not declare, which the kubelet reports as errored: a readiness or startup probe never
    passes, and a liveness probe checks nothing, a warning (KD203);
  - volumes: a subPath that names a key the ConfigMap or Secret does not have, which the kubelet turns into an empty
    directory: the app finds a directory where it expects its file, or the runtime cannot mount it over a file the
    image has (KD234);
  - scheduling and the kubelet: a pod held back because another pod uses its ReadWriteOncePod claim, with the holder
    named (KD147); pods the kubelet rejects for a sysctl it does not allow (KD232) or a resource the node lacks, as when
    spec.nodeName skips the scheduler (KD241);
  - controllers that fail without a word: a CronJob whose concurrencyPolicy Replace deletes each run before it
    finishes (KD280), a DaemonSet that matches no node (KD282), and a Job with parallelism 0 (KD283).
- 12 fault scenarios, 99 broken namespaces in all, one or more for each new rule.
- The snapshot holds a probe's httpGet scheme and a Job's parallelism.

### Changed
- The README's account of k8sgpt's output follows this run: for the liveness probe on the wrong port it reported
  nothing, as in the 0.4.0 run, where in the 0.5.0 run it gave the termination reason.

## [0.5.0] - 2026-11-17

- The fault suite's committed run (44028804687): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 87 of 87 faults and raises no false alarm; k8sgpt v0.4.41 names 33, 15 of them first.

### Added
- 13 rules, 102 in all (`docs/rules.md`):
  - volumes: permission denied on a mounted volume, with the volume, the user the container runs as, and what to
    change: fsGroup, the owner of a hostPath directory (fsGroup does not apply there), or a Secret or ConfigMap
    volume's file mode (KD137); writes to a read-only volume, ConfigMap, Secret, projected and downward API volumes
    always being read-only (KD138); a file the app reads or runs that its ConfigMap or Secret volume does not have,
    with the keys it does have (KD230); a command that is not executable, with the volume's file mode when it comes
    from a ConfigMap (KD200); KD230 and KD200 read projected volumes made of ConfigMaps and Secrets too;
  - scheduling: pods bound by nodeName to a node that does not exist (KD240), and WaitForFirstConsumer claims that
    never bind because their pod bypasses the scheduler with nodeName (KD159);
  - networking: ExternalName Services set to an IP address (KD260), pods that resolve names with the node's DNS
    through dnsPolicy Default or the host network (KD261), NetworkPolicies that select no pods (KD262), Ingresses that
    send one host and path to different Services (KD263), and Services with no selector and no endpoints (KD264);
  - CronJobs: runs skipped because the last one is still running under concurrencyPolicy Forbid (KD188), and
    suspended CronJobs (KD189, a note).
- KD2xx: once an area's KD1xx numbers are used up, its rules continue at KD2xx; `docs/rules.md` says what each range
  covers.
- A pod that does not fit because of a LimitRange's default request, not one in its template, says so (KD140).
- A StatefulSet stuck on a pod that is not ready names the pods it has not created because of it (OrderedReady).
- A StatefulSet whose claim a ResourceQuota rejects is said to be unable to create that claim, not pods (KD170).
- An emptyDir volume evicted for exceeding its sizeLimit (KD193).
- 21 fault scenarios, 87 broken namespaces in all, one or more for each new rule and change above.
- `kube-diagnose rules <words>` lists the rules whose title or description mentions every word, and
  `kube-diagnose rules KD14` the rules in a range.
- The collector reads CronJobs. The snapshot holds volume mounts, volume file modes, hostPath and emptyDir sources,
  the pod's security context, hostNetwork and dnsPolicy, ingress path types, a Job's start time and a StatefulSet's
  podManagementPolicy.

### Changed
- The README's account of k8sgpt's output follows this run: for the liveness probe on the wrong port it now gives
  the termination reason, where in the 0.4.0 run it reported nothing.

### Fixed
- Redaction now covers the ConfigMaps and Secrets a projected volume names, and a namespace inside a cluster DNS name
  (api.shop.svc.cluster.local), as in a container's command.

## [0.4.0] - 2026-11-16

- The fault suite's committed run (43810509539): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 66 of 66 faults and raises no false alarm; k8sgpt v0.4.41 names 29, 12 of them first.

### Added
- 15 rules, 89 in all (`docs/rules.md`):
  - scheduling and start-up: pods held by a scheduling gate, with Kueue's admission gate named (KD146); pod
    sandboxes the network plugin cannot set up or the node has no IP address for (KD134); hostPath volumes whose
    path the node does not have (KD135); readiness gates no controller sets (KD128);
  - crashes traced to a ServiceAccount token that automounting turned off (KD125), an RBAC denial, with the Role
    and RoleBinding to create (KD126), and a NetworkPolicy that drops the connection to a Service, on the client's
    egress or the backends' ingress (KD127);
  - storage: claims that name a PersistentVolume they cannot bind to: missing, reserved for another claim, Released
    with the old claim's UID, or of another class or a smaller size (KD157); volumes whose CSI driver is not running
    (KD136); bound claims whose volume failed to grow (KD158);
  - controllers: pods rejected for a RuntimeClass that does not exist (KD183), Deployments left paused before their
    rollout finished (KD184), Jobs left suspended, or waiting for Kueue to admit them (KD187), and pods stuck
    terminating, with the finalizer or node that holds them (KD194).
- Probes whose exec command is not in the image (curl in a busybox or distroless image): a readiness probe keeps the
  pod out of its Services (KD120 says why), and a liveness or startup probe errors without ever restarting the
  container, so it silently checks nothing (KD129, a warning). The fault suite showed the second on Kubernetes 1.37;
  KD112 still names the command where a runtime reports it as a failure. A liveness finding also says when the probe
  times out, with its timeoutSeconds.
- 12 fault scenarios, 66 broken namespaces in all, one for each new cause a kind cluster can reproduce. KD134, KD126,
  KD158 and KD194 need a broken network plugin, an API client, a cloud volume or a deletion, and are tested on the
  messages Kubernetes and its clients write for them.
- A registry the node cannot reach (KD103) is told apart when its TLS certificate is not trusted (x509) or it speaks
  plain HTTP, with the containerd setting to change.
- A pod that requests an extended resource no node advertises (KD140) is said to lack its device plugin.
- An init container that never finishes (KD119) names the Service it waits for when that Service has no ready pods.
- The snapshot holds pods' scheduling gates, readiness gates, finalizers and automountServiceAccountToken, init
  containers' restartPolicy, ServiceAccounts' automountServiceAccountToken, a Deployment's paused field, a Job's
  suspend field, a claim's capacity and conditions, and a PersistentVolume's claimRef UID.

### Changed
- The report's summary counts info findings as notes, not problems: "2 problems: 1 critical, 1 warning. 1 note."

### Fixed
- An out-of-memory kill that the runtime reports as exit code 137 with reason Error, not OOMKilled, was reported as
  a crash (KD110). A SIGKILL with no probe or hook behind it, in a container with a memory limit, is now reported as
  running out of memory (KD111), and the cause says how the runtime labelled it. The fault suite caught this once on
  Kubernetes 1.37, where the kill landed as the container started.
- A claim for a class that no StorageClass object has was reported as asking for a StorageClass that does not exist
  (KD150) even when PersistentVolumes carry that class name, as static volumes do.
- A sidecar (an init container with `restartPolicy: Always`) was reported as an init container that never finishes
  (KD119) once it had run for two minutes in a pending pod, and a later init container that really was stuck went
  unnamed. Sidecars are now skipped there, a crashing sidecar is reported as a crashing container (KD110) and not
  as a failed init container (KD115), and the collector no longer reads a running sidecar's log.

## [0.3.0] - 2026-11-15

### Added
- 12 rules, 74 in all (`docs/rules.md`):
  - images: not on the node with `imagePullPolicy: Never` (KD108), and no build for the node's platform (KD109),
    which read as "does not exist" before;
  - containers: init containers that never finish, with the Service they wait for named when it is missing (KD119);
    crashes traced to a Service name that does not resolve because the Service does not exist (KD121), a port
    another container of the pod holds (KD122), an egress NetworkPolicy that blocks DNS (KD123), or a Service that
    refuses the connection because it has no ready pods (KD124);
  - storage: claims for an access mode the StorageClass cannot provide (KD156);
  - networking: LoadBalancer Services with no external address (KD168), Ingress TLS Secrets that are missing or
    hold no certificate (KD169), and an Ingress that routes to a workload scaled to zero (KD160, as a warning);
  - StatefulSets whose governing Service is missing or not headless (KD182), and PodDisruptionBudgets that select
    no pods (KD186).
- A CronJob's failing runs are one finding on the CronJob instead of one per Job.
- `--ignore KD168,...` leaves out the findings of chosen rules, and says on stderr how many it left out.
- The collector reads the current log of an init container still running in a pending pod.
- The snapshot holds containers' imagePullPolicy, Services' load balancer status, Ingress TLS entries and a
  StatefulSet's serviceName.
- 14 fault scenarios, 54 broken namespaces in all.
- The fault suite's committed run (43681868847): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 54 of 54 faults and raises no false alarm; k8sgpt v0.4.41 names 24, 13 of them first.
- KD123 and KD124 also read Go's DNS timeout and curl 8's refused-connection message.

### Fixed
- `record --redact` left the names of objects a snapshot only refers to in clear text: a missing ConfigMap, Secret,
  claim, pull secret, Ingress backend Service or HPA target, and the CronJob that owns a Job. Those are the names
  a diagnosis reports, so they are pseudonymised now.

## [0.2.0] - 2026-11-14

### Added
- 21 rules, 62 in all (`docs/rules.md`):
  - images: registry rate limits (KD105), pull secrets that do not exist (KD106) or are not of type
    `kubernetes.io/dockerconfigjson` (KD107);
  - containers: failing postStart hooks (KD116), runAsNonRoot with an image that runs as root or names a
    non-numeric user (KD117), writes to a read-only root filesystem with the path named (KD118), eviction for
    exceeding an ephemeral-storage limit (KD193), and evictions for node pressure name the resource (KD192);
  - scheduling: unsatisfiable topology spread or pod (anti-)affinity (KD144), host ports taken on every node
    (KD145), pods waiting for a scheduler that is not running (KD148), volumes pinned to a zone or node the pod
    cannot use (KD154);
  - volumes: ReadWriteOnce volumes still attached to another node (KD155);
  - admission: LimitRange (KD174) and missing PriorityClass (KD175) rejections;
  - HorizontalPodAutoscalers that cannot read their metrics (KD176), are held at maxReplicas (KD177), or target a
    workload that does not exist (KD178);
  - PodDisruptionBudgets that allow no disruptions while every pod is healthy (KD185);
  - Ingresses whose backend Service does not exist (KD165), whose backend port the Service lacks (KD166), or that no
    controller serves (KD167).
- The snapshot holds HorizontalPodAutoscalers, PodDisruptionBudgets, Ingresses and IngressClasses, and containers'
  securityContext, host ports and the pod's schedulerName.
- 17 fault scenarios, 40 broken namespaces in all, for the new rules that a one-node kind cluster can reproduce.
- `record --redact`: names, label values, image repositories and IP addresses become pseudonyms, and the context
  name and logs are dropped, so a snapshot can be attached to a public issue; it diagnoses to the same causes.
- The fault suite's committed run (43578580025): kube-diagnose names the root cause in its first finding, with the
  exact rule and object, for 40 of 40 faults and raises no false alarm; k8sgpt v0.4.41 names 21.

### Fixed (found by the fault suite on Kubernetes 1.37)
- A failing postStart hook is named from the pod spec, since the kubelet's event says only "PostStartHook failed".
- The pod-level ephemeral-storage eviction message, which ends with a space, is recognised.

## [0.1.0] - 2026-11-13

The first version: find why Kubernetes workloads are broken, with the evidence for each cause.

### Added
- `kube-diagnose` (and `kubectl diagnose`): diagnoses the current namespace, one namespace (`-n`) or all (`-A`),
  read-only through kubectl. Text for a terminal, Markdown for an issue or pull request, JSON for tools;
  `--fail-on` for CI.
- 41 rules (`docs/rules.md`): image pulls (tag not found, access denied, registry unreachable, invalid reference),
  crashes with the exit code explained and the error line from the log, out-of-memory kills, liveness and readiness
  probes (with the probe's port checked against the container's), commands missing from the image, images for
  another CPU architecture, init containers, missing ConfigMaps, Secrets and keys (by key name only), volumes that
  will not mount, pods no node can take (resources against the largest node, node selectors, taints, cordons,
  claims), StorageClasses that do not exist or no default class, Services that select nothing or target a port the
  pods do not have or declare, NetworkPolicies that close a Service, exhausted quotas, missing ServiceAccounts,
  Pod Security and webhook rejections, failed Jobs, stalled rollouts, nodes not ready or under pressure, evictions.
- Pods are checked in the order they start so the first failure is the cause; pods with the same cause become one
  finding on their owner, with the Services they break listed under it.
- `record` saves what kube-diagnose read to a snapshot, and `--snapshot` diagnoses one without a cluster.
- `rules` lists the rule catalogue or explains one rule.
- The fault suite: 23 broken namespaces and a healthy one on kind, run on every push, scoring kube-diagnose,
  k8sgpt and (by hand, with a model) HolmesGPT by the same keywords. The run committed in `results/faults`:
  kube-diagnose named the root cause in its first finding for 23 of 23, with no false alarm; k8sgpt named 14, 4 of
  them first. Its recordings are in `testdata/faults`, and `make test` replays them through the current code.

### Fixed (found by the fault suite's first run)
- A container that had just exited, before the kubelet marked it CrashLoopBackOff, matched no rule, and its log
  was read from an instance the kubelet had already removed. Both are fixed: 4 faults the first run missed.
