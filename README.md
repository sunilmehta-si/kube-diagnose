# kube-diagnose

[![ci](https://github.com/sunilmehta-si/kube-diagnose/actions/workflows/ci.yml/badge.svg)](https://github.com/sunilmehta-si/kube-diagnose/actions/workflows/ci.yml) [![faults](https://github.com/sunilmehta-si/kube-diagnose/actions/workflows/faults.yml/badge.svg)](https://github.com/sunilmehta-si/kube-diagnose/actions/workflows/faults.yml)

**452/452 faults diagnosed · 37/37 healthy namespaces clean (0 false alarms)** in the last recorded run of the [fault suite](#the-fault-suite), on a
real cluster. Of the faults that run added, the first try on a cluster named 19 of 28, and
[what it missed](#the-fault-suite) is written down there; no healthy namespace has raised an alarm in either.

**Why is this Kubernetes workload broken?** kube-diagnose reads a namespace and answers with the root cause, the
object to change, the evidence the answer rests on, and for each piece of evidence the read-only `kubectl` command
that shows it to you. It never changes anything: every kubectl command it runs is `get`, `logs` or `version`.

```text
$ kubectl diagnose -n kd-liveness-wrong-port
kube-diagnose · context kind-kd-faults · namespace kd-liveness-wrong-port · 2027-01-02 09:53 UTC
1 problem: 1 critical.

1. CRITICAL  Liveness probe kills the container  KD112
   Deployment kd-liveness-wrong-port/web
   Cause: container web fails its liveness probe (GET / on port 9090, but the container declares
          port 8080), so the kubelet restarts it (9 restarts); Deployment web has 0 of 1 replicas
          ready
   Evidence:
     [1] Pod kd-liveness-wrong-port/web-67fbcb44db-b8glf: event Unhealthy (10 times)
         │ Liveness probe failed: Get "http://10.244.1.40:9090/": dial tcp 10.244.1.40:9090: connect: connection refused
         $ kubectl get events -n kd-liveness-wrong-port --field-selector involvedObject.kind=Pod,involvedObject.name=web-67fbcb44db-b8glf
     [2] Pod kd-liveness-wrong-port/web-67fbcb44db-b8glf: event Killing (6 times)
         │ Container web failed liveness probe, will be restarted
         $ kubectl get events -n kd-liveness-wrong-port --field-selector involvedObject.kind=Pod,involvedObject.name=web-67fbcb44db-b8glf
   Fix: Point the probe at a port and path the app serves, or give it a startupProbe or longer
        initialDelaySeconds if it starts slowly.
   Affects: Pod web-67fbcb44db-b8glf
```

That is a real run: the [fault suite](#the-fault-suite)'s recording of a Deployment whose liveness probe checks the
wrong port, on kind ([`testdata/faults`](testdata/faults)). A test keeps this block identical to what the code prints for that recording.

## What it does differently

- **One root cause per problem, not one line per symptom.** A pod is checked in the order it starts (scheduling,
  volumes and configuration, image, process, probes), so the first failure is the cause and the restarts, unready
  pods and empty Services after it are its symptoms. Three replicas failing the same way are one finding on their
  Deployment, where the fix goes, with the pods and the Services they break listed under it.
- **Evidence you can check.** Each finding cites the container states, events, log lines and object fields it
  rests on, each with the kubectl command that shows it. It never claims something is missing from a list it could
  not read: what RBAC hid is reported as a gap.
- **No AI needed, and nothing leaves your machine.** The diagnosis is deterministic code over what kubectl returns.
- **An AI client gets the same answer, and no write access.** [`kube-diagnose mcp`](docs/mcp.md) serves the
  diagnosis as Model Context Protocol tools: the model is handed the computed cause and its evidence to explain,
  rather than guessing one from raw kubectl output, and the tools can only read, optionally only some namespaces and
  with names replaced. Then the report does leave your machine, for the client's model.
- **Read-only by construction.** All kubectl calls go through one allowlist ([`CheckReadOnly`](internal/collect/kubectl.go))
  that refuses anything but `get`, `logs`, `version` and two `config` reads, and the tests hold every command the
  tool prints as evidence to the same allowlist. Secrets are read as key names only, through a kubectl template, so
  their values never reach the process.
- **Measured against real broken clusters, and healthy ones.** The [fault suite](#the-fault-suite)
  breaks a kind cluster in 452 ways on every push and scores kube-diagnose, k8sgpt and HolmesGPT by the same test.
  Beside the broken namespaces it runs 33 healthy ones that look like trouble (a finished Job, a Deployment kept at 0
  replicas, a default-deny NetworkPolicy), where the right answer is no finding, and one false alarm there fails the
  build.

It knows 399 rules ([docs/rules.md](docs/rules.md)): images that do not exist, cannot be pulled, are rate-limited, have
no build for the node's platform or are not on the node with pull policy Never, pull secrets that are missing (one a ServiceAccount adds to every pod among them) or of
the wrong type, images named for registry localhost, which on a node is the node itself, commands written as one string, a flag and its value written as one argument, flags written under command
where args is meant, scripts whose interpreter the image does not have or that were saved with Windows line endings,
commands using a $(VARIABLE) the container does not define or the shell's $VARIABLE or an operator such as && with no
shell, env values that refer to a variable defined after them, volumes mounted over the command, Localhost seccomp
profiles the node does not have, AppArmor profiles it has not loaded, base and language images run with no command or with args and no entrypoint,
whose shell or interpreter (python3, node) exits at once, working directories that are a file in the image, values that
kept a YAML block's final newline, memory limits without a unit (memory: 512 is bytes), RuntimeClasses whose handler the node's runtime lacks,
crashes (with the exit code explained and the log line that reads like the error quoted, and traced to the Service the
app could not resolve or reach, the localhost address it used for a Service in another pod, the port the Service does
not expose, the Service whose ready pods do not listen on the port it targets, the service link variable that replaced
its own setting, the path of its image that a non-root user may not write, the Linux capability its securityContext
drops, the DNS policy that sends its lookups to the node's resolver or to nameservers that are not cluster DNS, the
ExternalName Service whose name does not resolve, the volume it may not write to or that is read-only, the file its
ConfigMap volume does not have, the script mounted without an executable mode, the port another container or, on the
host network, the node itself holds, the NetworkPolicy that blocks DNS or drops the connection, the RBAC permission its
ServiceAccount lacks, the Role that grants the resource in another API group, under a misspelled name, without the verb
or the subresource (pods/log) or only by resourceNames for a list, the permission granted in another namespace or by a
RoleBinding for a cluster-wide request or to another ServiceAccount than the pod's, the RoleBinding that names a Role or
a ServiceAccount that does not exist (or a Role bound as a ClusterRole), the IP address it was given in place of the
Service's name or the hostAliases line that sends the Service's name to an old address, the optional key or pod label
whose absence left a variable unset, the envFrom key written db-host for the DB_HOST it reads, the sidecar it needs declared after it, the ConfigMap
volume marked optional that mounted empty, the file its init container wrote
where it mounts the volume elsewhere, the key file whose mode lets others read it (a mode written without its leading zero among them), the user ID its image's /etc/passwd
lacks, the ConfigMap mounted as a directory where it reads a file, the /dev/shm it filled (the runtime's 64 MiB), the
API server's 401 for a projected token minted for another audience, the StatefulSet peers it could not resolve because
their Service publishes ready pods only, or the token automounting turned off), out-of-memory kills (a memory-backed
emptyDir, a LimitRange's default limit, a pod-level limit and the app's own memory setting above the limit among them), probes on the wrong
port or over TCP to a UDP port, speaking HTTPS to plain HTTP, checking a host other than the pod, refused because the
app listens on localhost only, gRPC probes on a port that does not speak gRPC or lacks the health service, liveness
probes that kill the app before it has started, sidecars whose startup probe holds back the containers after them,
probes that time out, preStop hooks that outlast the grace period, readiness probes held back by a long
initialDelaySeconds, naming a port the container does not have or running a command the image does not have or one
written as a single string (a failed HTTP probe's status, 404 or 401 say, is explained), init containers that never
finish (sidecars are told apart, and one that waits for its own pod's Service is named), readiness gates nobody sets,
failing lifecycle hooks, runAsNonRoot with a root image, writes to a read-only root filesystem, missing ConfigMaps,
Secrets and keys (with the key of another case or spelling the object has), subPaths that name a key the volume does not have, pods whose device claims (dynamic resource
allocation) name a ResourceClaim, template or DeviceClass that does not exist or is being deleted, ask for more devices
than a node has, for devices no driver offers, that other claims hold or that their selectors match none of, share a
claim allocated on another node, or wait on a node with no plugin for the driver, pods resized in place beyond what
their node can hold, pods no node can take (nodes at the kubelet's pod limit among them, with the request and the
largest node's capacity, a cpu request missing its m, or the spread rule, a spread over a node label no node has or with
more minDomains than the nodes form, pod affinity to pods that do not exist, node affinity no node meets, a
RuntimeClass's nodeSelector no node has, host port, volume zone, scheduling gate, missing scheduler or ReadWriteOncePod
claim another pod holds that stops them), pods the kubelet rejects for a sysctl it forbids or a resource the node lacks,
or, when spec.nodeName skips the scheduler, for the node's labels or a host port another pod holds, pods for another
operating system, pods stopped at their activeDeadlineSeconds, pod sandboxes the network plugin cannot set up or whose
FQDN is too long to be their hostname, DNS settings that are more than a resolver reads, hostPath
volumes the node does not have (the Docker socket on a containerd node among them), pods bound by nodeName to a node
that does not exist or past the scheduler their claim waits for, pods stuck terminating, volumes still attached to
another node, claims for StorageClasses that do not exist, access modes they cannot provide or a named volume they
cannot bind to, claims that no hand-made PersistentVolume fits (too small, other access modes, taken, or Released),
claims that have lost their volume or carry a selector their provisioner refuses, claims deleted while pods still use
them, Services and Ingresses that send traffic nowhere (a Service selecting a Deployment's own labels, not its pods',
or the pod-template-hash of an earlier rollout, among them), Services with no selector and no endpoints (or an EndpointSlice missing the label that links it), headless
Services that map a port nothing maps, Service ports whose protocol the pods do not serve, Services that also select
another workload's pods, pod subdomains no headless Service serves, ExternalName Services set to an IP address,
Ingresses that claim one host and path for different Services, Ingress TLS Secrets that are missing, Ingress hosts their
TLS does not cover or paths written as patterns their pathType compares as text, Gateway API routes that send traffic to
a Service or port that does not exist or to another namespace that grants them nothing, are attached to no Gateway, to
one or a listener that does not exist, to listeners that do not admit them or serve none of their hostnames, tie with an
older route for a hostname and path, give every backend weight 0 or write a path as a pattern (/api/*) that PathPrefix
compares as text, or name a Deployment in place of its Service, BackendTLSPolicies whose CA ConfigMap or target Service
does not exist, Gateways whose GatewayClass or listener certificate Secret does not exist, LoadBalancer Services that
never get an address, StatefulSets without their headless Service or whose headless Service selects other pods, NetworkPolicies that shut a Service off, let DNS out
only to kube-dns pods of their own namespace, cut pods off from the API server, allow the Service's port where the pods'
port is meant, allow a Service's cluster IP by ipBlock, allow a port name the pods do not declare, select no pods or
select namespaces by a label none has, exhausted quotas, quotas on a limit the pods do not set, a LimitRange default
below the container's request, LimitRange (of a StatefulSet's claims too), PriorityClass, RuntimeClass, ServiceAccount, Pod Security, webhook and
ValidatingAdmissionPolicy rejections, system-critical priority outside kube-system, admission webhooks that cannot be
reached, Deployments whose progress deadline is shorter than their pods take to become available, Deployments left
paused or holding ready pods unavailable with a long minReadySeconds, HPAs that cannot scale, name their target with an
apiVersion the cluster does not serve, are switched off by a target at 0 replicas or share their pods with another HPA,
PodDisruptionBudgets that block drains, select nothing or overlap, evictions (an emptyDir past its sizeLimit among
them), failed Jobs and CronJobs (a podFailurePolicy that failed the Job at once and a Job cut off by its
activeDeadlineSeconds are named), replicas sharing a ReadWriteOnce claim, CronJobs that skip runs, are suspended,
replace each run before it finishes pile up runs, are scheduled for a date that never comes or miss every start for a
startingDeadlineSeconds too short, Jobs left by spec.managedBy to a controller that never runs them or queued for Kueue
where it is not installed or their LocalQueue does not exist, Jobs and pods that Kueue has not admitted (the reason is
read from the Workload, its queues, their flavors and admission checks: a ClusterQueue or ResourceFlavor that does not
exist, a stopped or inactive queue, a namespace the queue does not admit, a resource without quota, a request above
the quota, quota others hold, a flavor's taint, a pending admission check, preemption, eviction for pods that were
not ready in time, a deactivated Workload, no Workload at all), DaemonSets that match no node, StatefulSets and DaemonSets whose OnDelete strategy,
or a StatefulSet partition, leaves a template change on no pod, CronJobs whose failed runs are deleted at once, Jobs
with parallelism 0 or held open by a sidecar that never exits, and nodes that are not ready.

Where a pod, a claim, a route or a binding names an object that does not exist, it also names the one that does and
was most likely meant: a ConfigMap, Secret, claim, ServiceAccount, StorageClass, PriorityClass, RuntimeClass, Service,
Gateway, GatewayClass, Role, a binding's ServiceAccount or an HPA target a letter off, spelled with other separators or with two letters swapped,
and the node label, toleration or extended resource a pod nearly asks for.

When a container exits on a failed TLS handshake with a server it calls, the finding says which failure it is, since
each has its own fix: a certificate the container does not trust (with the CA it already mounts and does not use), a
certificate issued for another name (with the name of the same Service that the certificate does cover, when the client
lists them), one that has expired, TLS sent to a port that serves plain text or plain HTTP to one that serves TLS, and a
server that requires a client certificate. The Service behind the host is named, and so is a mesh proxy that only the
server's pods run. A proxy variable that sends a call for a Service to a proxy outside the cluster, because NO_PROXY
does not cover the name as the app writes it, is found the same way.

When an app exits on an error from a server it depends on, the finding names that server, its pod and the setting on
each side. For PostgreSQL and MySQL that is a password refused, a database never created, connections used up, an
address that pg_hba.conf or a MySQL host pattern turns away, a write sent to a read-only replica, a table or column no
migration has made (with the migration Job or init container and how it ended), a grant the app's user lacks
(PostgreSQL 15 took away every user's right to create in schema public), a data directory written by an older major
version or mounted where PostgreSQL 18 no longer looks, and a client library too old for the server's password method
(MySQL 8's caching_sha2_password, PostgreSQL 14's SCRAM). A PostgreSQL or Redis server still starting, or restarting,
that the app gave up on, Redis refusing writes when it is out of memory or cannot save a snapshot, a Redis client and
server in different cluster modes, a Kafka broker that advertises an address the app cannot reach and a topic it will
not create, MongoDB replica-set members named by addresses the app cannot resolve and transactions sent to a
standalone server are found the same way, and so are the refusals of Elasticsearch, RabbitMQ, NATS, S3 buckets and
OpenAI-compatible APIs (a key refused, a quota used up, a model the server does not serve, a prompt longer than the
model's context, a base URL without its /v1). The fault suite runs PostgreSQL, Redis, MongoDB, Kafka, RabbitMQ, an S3
gateway and a simulator of vLLM's API; the rest are held by unit tests on the servers' own messages.

For model servers it tells apart what their logs run together: an app that needs a GPU in a container that requests
none, a GPU that is allocated without its driver in the container (the nvidia RuntimeClass the pod does not use is
named), the GPU's own memory running out, which no memory limit changes, vLLM's context length that does not fit in the
GPU memory left after the weights (with the --max-model-len that does), a download the Hugging Face Hub refuses for want
of a token or of access to a gated model, one it refuses with a rate limit, a Hub the pod cannot reach, and a model larger than the memory the container
may use. It names a node driver older than the image's CUDA (with the nodes whose driver supports it, from GPU feature
discovery's labels), a GPU newer than the framework was built for, bfloat16 on a GPU older than Ampere, a tensor
parallel size the container's GPUs do not fit, a model file left incomplete by a cut-off download, a Git LFS pointer in
place of the weights, and a server release older than the model's architecture. The fault suite runs those that need no
GPU, with the Hugging Face libraries the servers use; a kind cluster has none, so the others are held by unit tests on
the servers' own messages.

When an app exits because its image is not what it was built for, the finding names the two sides: a Java runtime older
than the app's classes (both Java releases), a program that needs a newer glibc than the image's release has or glibc
on Alpine, a Node.js addon or binary built for another platform or NODE_MODULE_VERSION, a .NET app on an image without
the framework it targets, a PHP image older than the Composer dependencies require or without their extensions, a
standard-library module the image's Python removed (distutils, imp, PEP 594's dead batteries) or code newer than its
Python (tomllib, typing.Self, X | None), a webpack 4 build that Node.js 17 and newer refuse for its MD4 hash, CommonJS
and ES modules that meet the wrong way, and an image with no time zone database. It also reads the settings a framework
will not start without: Spring Boot's database URL, a secret key for Django, Rails or Laravel, the module:attribute an
app server is told to serve, migrations blocked by a lock or failed run an earlier attempt left, gunicorn killing its
workers at its timeout, Elasticsearch's bootstrap check finding vm.max_map_count too low, and a probe refused for its
Host header (Django's ALLOWED_HOSTS, Rails' host authorization, Vite). The fault suite runs the Python and Node.js ones
(python-module-removed, node-openssl-md4, node-require-in-es-module, node-require-async-module, npm-no-package-json,
npm-missing-script); the rest are held by unit tests on the runtimes' own messages.

It also reports what was deleted and has not gone: a namespace stuck Terminating, with the finalizer, the content or
the unanswering API its own conditions name, and a Deployment, Service or claim that a finalizer still holds; and what
was fixed and has not arrived: a StatefulSet whose failing pod is of an earlier template, which a StatefulSet
that creates its pods in order does not replace while the pod is not Ready.

On a cloud it follows a pod's identity: an SDK that finds no credentials because the pod's ServiceAccount is linked
to no role or account (EKS, GKE and AKS each have their annotation, and AKS a pod label as well), an identity that
does not trust the ServiceAccount, with the exact subject or member to add, and an app refused a permission as the
node, because it had no identity of its own and fell back on the node's. It tells a runtime that ran out of its own
heap from a container that ran out of memory (a JVM takes a quarter of the memory limit unless told otherwise), and
names what a container meets on its node whose message misleads: inotify limits, which the kernel reports as too many
open files or no space left, the pod's process limit, the open file limit, a disk too full to pull an image, and a
runtime that will not guess the registry of a short image name. A rolling update that waits on its own old pod, for a
host port, an anti-affinity rule or a volume, is said to be that; so are a claim whose clone source or snapshot does
not exist, a clone that a provisioner which cannot copy bound to an empty volume without a word, and cluster DNS that
does not answer.

Where the cluster runs KEDA, a ScaledObject or ScaledJob that KEDA cannot scale gets a finding of its own, since KEDA
writes its reason on the object and in events that nobody reads until the queue is long. The finding says which it is:
a scaleTargetRef that names no workload, or a kind that cannot be scaled; a TriggerAuthentication, a Secret, a key or
a container's variable that the trigger reads and that is not there, with the one of a near name; settings KEDA cannot
build a scaler from; an address KEDA cannot reach from its own namespace (a Service that does not exist, a short name
that resolves only inside the workload's namespace, a port the Service does not expose, a NetworkPolicy that admits
the app's pods and not KEDA's); a source that refuses KEDA's login, or answers with nothing to scale on, as a
Prometheus query that matches no series does; and an operator that never picked the object up. A ScaledObject that
runs on its fallback is said to. A workload that KEDA holds at zero, or that was left paused there, is reported when a
container of the namespace calls its Service and is refused, in place of the caller's own finding: no call wakes a
workload that KEDA scales on something else.

Where the cluster runs the Prometheus Operator, an app that is not scraped gets a finding that names the link that
breaks, since none of them fails loudly: a ServiceMonitor or PodMonitor whose labels no Prometheus selects, or whose
namespace none looks in; a monitor that selects no Service or no pod (by the pods' labels where the Service's own
count, or with a namespace list that leaves out its own namespace); an endpoint that names a port the Service or the
container does not have, the port's number where its name goes above all; a Secret or key the endpoint signs in with
that is not there, a scrape class the Prometheus does not define, or a relabelling regex that does not compile, each
of which makes the operator drop the whole monitor; a Prometheus whose ServiceAccount may not list the namespace's
Services, Endpoints and pods; and a NetworkPolicy that admits the app's callers and not Prometheus. An alert that
can never fire is found the same way: a PrometheusRule no Prometheus loads, or one the operator rejects whole for a
single rule, with the rule and the mistake the operator only calls invalid. A Prometheus the operator cannot build
the configuration of, one that sends its alerts to an Alertmanager that is not there, and pods that ask by
annotation for a scrape the operator's Prometheus does not make, are said to be that.

With more than one namespace read, a ConfigMap, Secret, claim, ServiceAccount or Service that is missing here and
exists under the very name in another namespace is said to be there, with what follows from it: a Service one
namespace over is called as db.data, an Ingress cannot reach it, and a Gateway route can with a ReferenceGrant.

## Install

With [Krew](https://krew.sigs.k8s.io), kubectl's plugin manager, from the manifest in this repository (it is not in
Krew's own index):

```bash
kubectl krew install --manifest-url=https://raw.githubusercontent.com/sunilmehta-si/kube-diagnose/main/plugins/diagnose.yaml
```

Run `kubectl krew uninstall diagnose` before installing a newer version that way.

Or download an archive for your platform from the [releases](https://github.com/sunilmehta-si/kube-diagnose/releases),
check it, and put both binaries on your PATH; `kubectl-diagnose` makes it a kubectl plugin:

```bash
gh attestation verify kube-diagnose-<version>-linux-amd64.tar.gz --repo sunilmehta-si/kube-diagnose
tar -xzf kube-diagnose-<version>-linux-amd64.tar.gz -C ~/.local/bin kube-diagnose kubectl-diagnose
```

Or build it: `go install github.com/sunilmehta-si/kube-diagnose/cmd/kube-diagnose@latest` (Go 1.27). It needs
kubectl on the PATH and uses your current context and credentials.

## Use

```bash
kubectl diagnose                       # the current namespace
kubectl diagnose -n shop               # one namespace
kubectl diagnose -A                    # every namespace
kubectl diagnose -n shop -o markdown   # for an issue or a pull request; -o json for tools
kubectl diagnose -n shop --fail-on warning   # exit 1 when something is wrong, for CI after a deploy
kubectl diagnose -n shop --ignore KD168      # leave out a rule's findings (here: no load balancers on kind)
kubectl diagnose record -n shop -o shop.snapshot.json.gz   # save what it read
kube-diagnose --snapshot shop.snapshot.json.gz           # diagnose it later, anywhere, without a cluster
kube-diagnose rules KD161              # what a rule detects and from which evidence
kube-diagnose rules cronjob            # the rules that mention every word given
kube-diagnose rules KD14               # a range: KD14 is scheduling (docs/rules.md lists the ranges)
```

For an AI client, `kube-diagnose mcp` serves the same diagnosis as [Model Context Protocol](docs/mcp.md) tools over
stdio, read-only, optionally limited to some namespaces (`--allow-namespaces`) and with names replaced
(`--redact`):

```bash
claude mcp add kube-diagnose -- kube-diagnose mcp -n shop    # Claude Code; docs/mcp.md has Claude Desktop
```

It needs permission to `get` and `list` pods, events, Services, EndpointSlices, Ingresses, workloads, Jobs, CronJobs,
HorizontalPodAutoscalers, PodDisruptionBudgets, claims, NetworkPolicies, ResourceQuotas, ServiceAccounts, Roles,
RoleBindings, ConfigMaps and Secrets in the namespace, nodes, StorageClasses, IngressClasses, RuntimeClasses,
PriorityClasses (their names and values), PersistentVolumes, namespaces (their names and labels) and ClusterRoles (their names) in the cluster, and to read pod
logs. Where the cluster serves the Gateway API, it also reads Gateways, HTTPRoutes, GRPCRoutes, ReferenceGrants and
BackendTLSPolicies in the namespace and GatewayClasses in the cluster; a cluster without it is no gap. Where it serves dynamic resource
allocation (resource.k8s.io), it reads ResourceClaims and ResourceClaimTemplates in the namespace and DeviceClasses and
ResourceSlices in the cluster, keeping of each slice its driver, nodes and device names. It reads Kueue's LocalQueues
in the namespace, and notes when the cluster does not serve Kueue at all; where it does, it also reads Kueue's
Workloads in the namespace and its ClusterQueues, ResourceFlavors and AdmissionChecks in the cluster. Where
cert-manager runs, it reads
Certificates and Issuers in the namespace and ClusterIssuers; where External Secrets Operator does, ExternalSecrets and
SecretStores in the namespace and ClusterSecretStores (of an issuer or a store, only its name and whether it is ready); where KEDA does,
ScaledObjects, ScaledJobs and TriggerAuthentications in the namespace and ClusterTriggerAuthentications; where the
Prometheus Operator does, ServiceMonitors, PodMonitors and PrometheusRules in the namespace and the Prometheus objects
of every namespace, the one namespaced kind it reads outside the namespace asked for: a Prometheus picks up monitors
from other namespaces by label, so what decides whether an app is scraped lives beside the Prometheus (of each, only its name, its namespace and its spec and conditions are kept). Where there are monitors to judge, or pods that ask to be scraped by annotation, it also reads
the ClusterRoleBindings that name a Prometheus's ServiceAccount, or a group every ServiceAccount is in, and the rules of the
ClusterRoles they grant: a Prometheus scrapes a namespace only if it may list its Services, Endpoints and pods. Bindings that name anyone else are not kept. And where pods ask to be scraped by annotation (prometheus.io/scrape), it reads
the monitors of other namespaces that look into this one, to know whether any selects them, keeping each one's name, labels, selector and where it looks.
With less, it diagnoses from the rest and lists what it could not read.

A snapshot holds object names, labels, annotations, event messages and log lines (never Secret or ConfigMap values,
nor kubectl's last-applied-configuration annotation, which is a second copy of each manifest) and is
written readable by you only; treat it like the cluster data it came from. To share one in an issue, record it with
`--redact`: names, label values, annotation values (but Kubernetes' own, and bare numbers and booleans), image repositories (but Docker Hub's official base and language images, such as busybox,
ubuntu or python) and IP addresses, IPv4 and IPv6, become pseudonyms, as do the credentials a pod spec holds in the clear (a variable or flag named for a password, token or key, also inside a script or with its value as the next word, a bearer token in a command, and the password in a connection URL), the context name and the logs are dropped, and the redacted snapshot still diagnoses to the same causes (crash causes that only a log line
shows are lost with the logs).

## The fault suite

[`faults/`](faults) holds 452 broken namespaces and 37 healthy ones. 355 of the 399 rules are the answer to at least one of them. Each broken one is a manifest that breaks it in a
known way (an image tag that does not exist, a liveness probe on the wrong port, a Service selector that matches no
pod, a claim for a StorageClass that does not exist, a quota that is used up, an image built for another CPU
architecture, and more) and an `expect.json` with the words that name its root cause. On every push,
[`faults.yml`](.github/workflows/faults.yml) deals them out over two machines, each with a kind cluster and about half
of the scenarios; those that share a cluster-wide object, such as a GatewayClass, stay together. Each cluster also runs
Kueue for the scenarios that queue their work with it, KEDA for those it scales, the Prometheus Operator with one Prometheus
for those about scraping and alerts, and cert-manager and External Secrets Operator for those whose Secret they write.

No tool looks before the cluster has settled. The suite waits until every healthy namespace is healthy and nothing new has
happened in any broken one for 90 seconds, and at most 15 minutes. Time in which the machine had no processor to spare
does not count, since a program that fails in a second may then run for minutes before it does. The wait goes by what the cluster
says of its objects, never by what `expect.json` expects, and the log names each scenario that had not settled by the
maximum. Then each tool runs on each namespace:

- **kube-diagnose**, which reads each namespace once into a snapshot (`record`) and diagnoses the snapshot, so the
  committed result is of the committed recording;
- **k8sgpt** `analyze` with its default analyzers and no AI backend, as installed;
- **HolmesGPT** `ask`, when the workflow is started by hand with a model and the repository has that provider's key.

A tool scores a fault when what it reported for that namespace contains the words that name the cause, fixed in
`expect.json` before any run: for the liveness probe, both "liveness" and the wrong port "9090". kube-diagnose is judged
on its titles and causes only, not on the evidence, which quotes the cluster's own messages. The namespace's own name is
taken out of what a tool reported before it is judged: each namespace is named for its fault (kd-oomkilled), so a tool
that only repeats that name, as in the path of an object it lists, has named nothing.

The healthy namespaces (`faults/healthy*`) are the other half of the test: a tool that always finds a cause would score
well on the faults and be useless. Each is a pattern that works and is easy to take for a fault: Jobs whose pods have
exited, one of them after a failed first try; a CronJob's history; a Deployment kept at 0 replicas with its Service and
budget; a rollout that left an empty ReplicaSet behind; a startup probe that failed while the app warmed up; a sidecar
that is an init container; an optional ConfigMap that does not exist; scheduling preferences one node cannot meet; a
default-deny NetworkPolicy with the rules that open it again; an HPA, a KEDA ScaledObject, a ServiceMonitor and a
Kueue queue that do their work; an admission webhook that admits its pods; a Redis replica that is only read
from; a server on port 80 that is not root and may be; a certificate cert-manager has issued and a Secret External
Secrets Operator keeps in step; a gunicorn app that takes twenty seconds to load; an app that asks a model server for
the model it serves, one that writes to an object store's bucket, one that runs on the CPU where there is no GPU, and a
worker KEDA scales on a RabbitMQ queue. Whatever a tool reports there is a false alarm, a namespace counts as clean only when
it reports nothing at all, and a run that failed on one is not clean either. The suite checks from the objects' own
status that each of them was healthy when it was read, and the workflow fails if kube-diagnose reports anything on any. It also fails if kube-diagnose misses more than four
of the faults; a run that misses fewer lists each one, with what was reported instead. The two halves are joined first
and scored as one run, and a half that failed or is missing fails it. The workflow's summary also shows how long each
half waited for its turn and how long it ran, with a warning, which fails nothing, when either was long.
The cluster has no metrics server, which one of the faults needs, so the healthy HPA scales on a metric KEDA serves;
and no controller serves its Ingress and Gateway, so those two are healthy in what they name.

The workflow's summary shows the table for each run; `hack/faults.sh` runs the same suite on any
machine with Docker and Go, on its own kind cluster, and `cmd/faultsuite` refuses any kubeconfig context that is not
kind-*.

The run committed in [`results/faults`](results/faults) ([run 53278952028](https://github.com/sunilmehta-si/kube-diagnose/actions/runs/53278952028),
2 January 2027, Kubernetes v1.37.0 on kind v0.33.0 with Kueue v0.20.7, KEDA v2.21.1, the
Prometheus Operator v0.95.2 (Prometheus v3.16.0), cert-manager v1.21.3 and External Secrets Operator v2.15.0, k8sgpt
v0.4.41):

**kube-diagnose: 452/452 faults diagnosed · 37/37 healthy namespaces clean (0 false alarms)**

| Tool | Named the root cause | Healthy namespaces clean | False alarms | In its first finding | Other findings on the faults |
|---|---|---|---|---|---|
| kube-diagnose | 452 of 452 (exact rule and object: 447) | 37 of 37 (100%) | 0 | 447 | 5 |
| k8sgpt | 42 of 452 | 34 of 37 (91%) | 4 | 12 | 655 |
| holmesgpt | not run | | | | |

| Healthy namespace | What works in it | kube-diagnose | k8sgpt | holmesgpt |
|---|---|---|---|---|
| healthy-certificate | Control: a Certificate that cert-manager has issued from an Issuer of its namespace, whose Secret the web pods mount and an Ingress serves. | ✅ quiet | ✅ quiet | – |
| healthy-config | Control: a Deployment that takes settings from a ConfigMap and a Secret as variables and files, and names an optional ConfigMap that does not exist. It is ready only when all of them arrived. | ✅ quiet | ✅ quiet | – |
| healthy-cronjob | Control: a CronJob that runs every minute, whose runs succeed in a second and stay as history up to its limit. | ✅ quiet | ✅ quiet | – |
| healthy-daemonset | Control: a DaemonSet that runs on every node, tolerates every NoSchedule taint and reads the node's logs from a read-only hostPath. | ✅ quiet | ✅ quiet | – |
| healthy-egress-to-api | Control: a default-deny egress NetworkPolicy with a rule for the API server's port, and an app that calls the API server through it. | ✅ quiet | ✅ quiet | – |
| healthy-external-secret | Control: an ExternalSecret that syncs from its SecretStore every ten seconds, and an app that takes its password from the Secret it writes. | ✅ quiet | ✅ quiet | – |
| healthy-gateway | Control: a Gateway with an HTTPRoute that splits traffic 90 to 10 with a canary, matches one path by header, and keeps a retired backend at weight 0. | ✅ quiet | ✅ quiet | – |
| healthy-gpu-optional | Control: an app that looks for a GPU, finds no driver, says so in its log and goes on with the CPU. | ✅ quiet | ✅ quiet | – |
| healthy-headless | Control: three peers behind a headless Service that publishes them before they are ready; each is ready once it has looked the others up by that name. | ✅ quiet | ✅ quiet | – |
| healthy-hpa | Control: a Deployment with requests and limits under an autoscaling/v2 HPA that reads its metric and holds it at two replicas. The metric is KEDA's, as the cluster has no metrics server. | ✅ quiet | ✅ quiet | – |
| healthy-ingress-tls | Control: an Ingress with TLS for its host, routing two paths to a Service that has ready pods. A Job issued the certificate into the Secret it names. | ✅ quiet | ✅ quiet | – |
| healthy-job-retried | Control: a Job whose first pod failed and whose second succeeded, within its backoffLimit. The Job is Complete; the failed pod is history. | ✅ quiet | ⚠️ 1 | – |
| healthy-job | Control: a one-shot Job that ran three pods, two at a time, and is Complete. Its pods have exited and are not ready, as they should be. | ✅ quiet | ✅ quiet | – |
| healthy-keda-rabbitmq | Control: a worker that KEDA scales on the length of a RabbitMQ queue, which the broker's definitions declare. The queue is empty and the worker stays at its minimum of one replica. | ✅ quiet | ✅ quiet | – |
| healthy-keda | Control: a worker that KEDA scales on the length of a Redis list. The list is empty and the worker stays at its minimum of one replica, which is running. | ✅ quiet | ✅ quiet | – |
| healthy-kueue-finished | Control: a Job that a Kueue ClusterQueue with an execution time limit admitted, and that finished within it. | ✅ quiet | ✅ quiet | – |
| healthy-kueue | Control: a Job that Kueue admitted from its LocalQueue, with quota left in the ClusterQueue, and that ran to completion. | ✅ quiet | ✅ quiet | – |
| healthy-low-port | Control: a web server that runs as user 1000 and listens on port 80, which the pod's own sysctl allows. | ✅ quiet | ✅ quiet | – |
| healthy-model-client | Control: an app that asks a model server for the model by the name it answers to, gets an answer and waits for more work. | ✅ quiet | ✅ quiet | – |
| healthy-multi-port | Control: a Service with three ports, one mapped by name, one by number and one to the same number, all served by its pods; a client calls two of them. | ✅ quiet | ✅ quiet | – |
| healthy-networkpolicy | Control: a namespace closed by a default-deny policy in both directions, with rules that allow DNS and the client's calls to the api. The client is ready because its calls get through. | ✅ quiet | ✅ quiet | – |
| healthy-object-store | Control: an app that makes its bucket in the namespace's object store, uploads to it and waits for more work. | ✅ quiet | ✅ quiet | – |
| healthy-pdb | Control: three ready replicas under a PodDisruptionBudget with minAvailable 2, which leaves a drain one pod to move at a time. | ✅ quiet | ✅ quiet | – |
| healthy-probes | Control: a pod whose init container passed and whose startup probe failed a few times while the app warmed up, as it is there to do; its readiness and liveness probes pass. | ✅ quiet | ✅ quiet | – |
| healthy-prometheus | Control: a Service scraped through a ServiceMonitor the cluster's Prometheus selects, with an alerting rule it loads and the Role that lets it find the pods. | ✅ quiet | ✅ quiet | – |
| healthy-quota | Control: a namespace with a ResourceQuota that has room left and a LimitRange that gives the pods, which set no resources, their requests and limits. | ✅ quiet | ✅ quiet | – |
| healthy-rbac | Control: a pod that reads its namespace's ConfigMaps from the API server as a ServiceAccount of its own, which a Role and RoleBinding allow. It is ready only while the API server answers it. | ✅ quiet | ✅ quiet | – |
| healthy-redis-replica | Control: a Redis primary and a replica, and an app that writes to the primary's Service and reads from the replica's. | ✅ quiet | ✅ quiet | – |
| healthy-restricted | Control: a pod that meets the restricted Pod Security Standard its namespace enforces: non-root, read-only root filesystem, no capabilities, and an emptyDir for what it writes. | ✅ quiet | ⚠️ 1 | – |
| healthy-rollout | Control: a Deployment that was updated and finished rolling out: both replicas run the new template, and the old ReplicaSet stays at 0 for a rollback. | ✅ quiet | ✅ quiet | – |
| healthy-scaled-to-zero | Control: a Deployment kept at replicas 0 on purpose, with the Service and PodDisruptionBudget it has when it runs. Nothing routes to it. | ✅ quiet | ⚠️ 2 | – |
| healthy-scheduling | Control: pods with a nodeSelector and a required affinity the node meets, a toleration for a taint no node has, and preferences (spread, anti-affinity, zone) that one node cannot meet and need not. | ✅ quiet | ✅ quiet | – |
| healthy-sidecar | Control: a pod with a native sidecar (an init container that restarts always), an app and a log shipper beside it, all three running and ready. | ✅ quiet | ✅ quiet | – |
| healthy-slow-app-server | Control: a gunicorn app that takes twenty seconds to load, within the server's timeout and the startup probe's, and then answers every probe. | ✅ quiet | ✅ quiet | – |
| healthy-statefulset | Control: a StatefulSet of two replicas behind its headless Service, each writing to a claim of its own that is bound. | ✅ quiet | ✅ quiet | – |
| healthy-webhook | Control: an admission webhook that runs, whose certificate its configuration trusts, and that admits the pods of the Deployment it covers. | ✅ quiet | ✅ quiet | – |
| healthy | Control: a working Deployment and Service. Every finding here is a false alarm. | ✅ quiet | ✅ quiet | – |

| Scenario | Fault | kube-diagnose | k8sgpt | holmesgpt |
|---|---|---|---|---|
| admission-policy-denies | ValidatingAdmissionPolicy kd-faults-require-team-label, bound to the namespace, denies every pod without a team label, and the web pods have none, so none is created. | ✅ | ☑️ | – |
| app-listens-on-localhost | A web server is started with -p 127.0.0.1:8080, as on a laptop; in a pod that address is reachable only from the pod itself, so the kubelet's readiness probe is refused and the pod never becomes ready. | ✅ | ❌ | – |
| app-server-module-missing | Gunicorn is told to serve main:app and the container has no workingDir, so it looks for main.py in the image's root directory, and the app's is in /app; its worker cannot import the module and gunicorn exits. | ✅ | ❌ | – |
| app-server-still-loading | The web app takes ten minutes to load its model as gunicorn imports it, and gunicorn takes connections before its worker has loaded the app, so the readiness probe connects, waits and times out. Gunicorn 27 kills no worker for that. | ✅ | ❌ | – |
| apparmor-profile-missing | The pod runs under the Localhost AppArmor profile k8s-kd-faults-hardened, which no node has loaded, so its container cannot be created. | ✅ | ❌ | – |
| arg-trailing-newline | Deployment web passes its config path as an args item written as a YAML literal block (- |), which keeps a newline at its end, so cat looks for /etc/app/app.conf with a line break in its name and the container exits. | ✅ | ❌ | – |
| args-without-entrypoint | The web Deployment runs the python image with args -m http.server 8080, as if python were its entrypoint; the image has no ENTRYPOINT and args replaces its CMD, python3, so the runtime looks for a program named -m. | ✅ | ❌ | – |
| aws-no-identity | The app lists an S3 bucket with boto3, and the ServiceAccount its pod runs as names no IAM role, so the SDK finds no credentials anywhere and the app exits without having called AWS. | ✅ | ❌ | – |
| bad-image-tag | A Deployment's image tag does not exist. | ✅ | ☑️ | – |
| bucket-access-key-unknown | The app signs its requests with an access key from Secret uploader-s3 that the object store has never heard of, so it refuses each request with InvalidAccessKeyId and the app exits. | ✅ | ❌ | – |
| bucket-missing | The app uploads to bucket shop-uploads in the namespace's object store, which answers and accepts its key, and nobody has made the bucket, so the upload fails with NoSuchBucket and the app exits. | ✅ | ❌ | – |
| bucket-secret-key-wrong | The app signs its requests with the secret key of Secret uploader-s3, an old one, and the object store knows the access key with another, so it refuses each request and the app exits. | ✅ | ❌ | – |
| cache-size-above-limit | The cache is configured with CACHE_SIZE_MB=128 and fills it at start, and its memory limit is 64Mi, so it is OOMKilled every time. | ✅ | ❌ | – |
| capability-dropped | A container drops ALL capabilities, as the restricted Pod Security standard asks, but its start script chowns a cache directory; root without CAP_CHOWN is refused, so the container exits at every start. | ✅ | ❌ | – |
| certificate-expired-not-renewed | Secret web-tls was restored from a backup whose certificate ended on 1 January 2025, and cert-manager cannot replace it, because the CA issuer it would sign with has lost its own Secret, internal-ca; the web pods serve the old one. | ✅ | ❌ | – |
| certificate-issuer-kind-omitted | Certificate web names issuer kd-internal without a kind, which means an Issuer of its own namespace, and kd-internal is a ClusterIssuer, so cert-manager signs nothing and the Secret the web pods mount is never written. | ✅ | ❌ | – |
| claim-clone-ignored | Claim orders-copy is to be a clone of claim orders-data, and the cluster's StorageClass is provisioned by rancher.io/local-path, which cannot copy volumes: it ignores the data source, binds a new, empty volume, and the report that mounts it finds no data. | ✅ | ❌ | – |
| claim-name-typo | The db pods mount claim date; the namespace's claim is data, so the scheduler cannot place them and they stay Pending. | ✅ | ❌ | – |
| command-not-found | The container's command is not in the image. | ✅ | ☑️ | – |
| command-one-string | A Deployment's command is one string, "sleep 3600", so the runtime looks for an executable with that whole name and cannot start the container. | ✅ | ❌ | – |
| command-shell-operator-no-shell | A command is written as a list, echo starting && sleep 3600, with no shell: && is one more argument to echo, which prints it and exits, so sleep never runs and the container restarts forever. | ✅ | ❌ | – |
| command-shell-var-no-shell | A Deployment runs ["sleep", "$SLEEP_SECONDS"] with SLEEP_SECONDS in its env; there is no shell to expand $SLEEP_SECONDS, so sleep gets the literal text and exits. | ✅ | ❌ | – |
| command-undefined-var | A Deployment runs ["sleep", "$(SLEEP_SECONDS)"] but its env defines SLEEP_SECOND; the kubelet passes the literal $(SLEEP_SECONDS), and sleep exits on it. | ✅ | ❌ | – |
| config-file-unparsable | The api Deployment reads /etc/api/config.json from ConfigMap api-config, whose JSON has a trailing comma after its last member, so the app exits saying it cannot parse the file. | ✅ | ❌ | – |
| configmap-command-missing | A container runs /scripts/start.sh from a ConfigMap volume whose key is run.sh, so the runtime cannot find the command. | ✅ | ❌ | – |
| configmap-file-missing | An app reads /etc/app/config.yaml, but its ConfigMap's key is config.yml, so the file is not in the volume and the app exits. | ✅ | ❌ | – |
| configmap-mounted-as-directory | ConfigMap app-config is mounted whole at /etc/app/config.yaml, the file the app reads, without subPath, so the path is a directory holding config.yaml and the app exits. | ✅ | ❌ | – |
| configmap-name-plural | The api loads ConfigMap api-configs with envFrom; the namespace has api-config, so the kubelet cannot create the container (CreateContainerConfigError). | ✅ | ❌ | – |
| configmap-read-only | A container rewrites a file of the ConfigMap volume it mounts, which the kubelet always mounts read-only, so it exits. | ✅ | ❌ | – |
| cpu-request-no-millicores | A Deployment asks for cpu: 500, meaning half a core; without the m suffix it is 500 cores, which no node has, so the pod is never scheduled. | ✅ | ❌ | – |
| crashloop-missing-env | The app exits because an environment variable it needs is not set. | ✅ | ❌ | – |
| cronjob-fails | A CronJob runs every minute and every run fails because BACKUP_TARGET is not set. | ✅ | ❌ | – |
| cronjob-failures-deleted | CronJob backup fails every run, and its failedJobsHistoryLimit is 0, so each failed Job and its pod are deleted at once and no log is left to read. | ✅ | ❌ | – |
| cronjob-forbid-overlap | A CronJob runs every minute with concurrencyPolicy Forbid, and its first run never ends, so every later run is skipped. | ✅ | ❌ | – |
| cronjob-misses-starts | A CronJob runs every minute with startingDeadlineSeconds: 0, meant as no deadline; the controller always acts a moment after the scheduled time, so every run is missed (MissSchedule) and no Job ever starts. | ✅ | ❌ | – |
| cronjob-never-due | A CronJob is scheduled for midnight on 30 February; the API accepts the schedule, and the controller finds no next run and never starts a Job. | ✅ | ❌ | – |
| cronjob-replace-never-finishes | A CronJob runs every minute with concurrencyPolicy Replace, and each run takes an hour, so every run is deleted by the next before it can finish. | ☑️ | ❌ | – |
| cronjob-runs-pile-up | A CronJob runs a report every minute with the default concurrencyPolicy, Allow, and each report takes an hour; every minute another run starts beside the ones still going, and they pile up. | ✅ | ❌ | – |
| cronjob-suspended | A CronJob is created with suspend: true, so it never starts a Job. | ✅ | ✅ | – |
| csi-driver-missing | A database's volume belongs to a CSI driver that is registered in the API but runs on no node, so the volume never mounts and the pod stays in ContainerCreating. | ✅ | ☑️ | – |
| daemonset-no-nodes | A DaemonSet's nodeSelector asks for disktype=ssd, which no node has, so it runs no pods and nothing reports an error. | ✅ | ❌ | – |
| database-client-too-old | The api's image carries psql and libpq 9.6, which cannot do SCRAM, and the namespace's PostgreSQL 18 stores passwords as SCRAM-SHA-256, so every login fails though the password is right. | ✅ | ❌ | – |
| database-column-not-migrated | The migrate Job made table orders at an earlier revision and succeeded, and the api's image queries column discount, which a later migration adds and nothing ran, so the query fails and the app exits. | ✅ | ❌ | – |
| database-not-created | The namespace's PostgreSQL creates database shopdb (POSTGRES_DB), and the api Deployment connects to database shop, which the server does not have, so the app exits. | ✅ | ❌ | – |
| database-out-of-connections | The namespace's PostgreSQL allows 6 connections, and the worker Deployment opens a pool of 8 that hold theirs, so its next connection is refused with too many clients and the worker exits. | ✅ | ❌ | – |
| database-password-refused | The api Deployment logs in to the namespace's PostgreSQL as shop with the password in Secret app-db, which differs from the one the database was created with (Secret db-admin), so the server refuses it and the app exits. | ✅ | ❌ | – |
| database-refuses-pod-address | The namespace's PostgreSQL reads pg_hba.conf from ConfigMap db-hba, whose host lines allow only 127.0.0.1 and an old network, 10.20.0.0/24, so the server turns the api pod's connection away before any password. | ✅ | ❌ | – |
| database-still-starting | The namespace's PostgreSQL is being restored from an archive that takes its time, and answers every client that it is starting up; the api tries once, takes that for an answer and exits. | ✅ | ❌ | – |
| database-table-not-migrated | The api Deployment queries table orders in the namespace's PostgreSQL, and nothing made it: no Job or init container runs the app's migrations, so the query fails and the app exits. | ✅ | ❌ | – |
| database-user-lacks-grant | The namespace's PostgreSQL makes shop its owner and an init script adds user app with no grants; the api Deployment logs in as app and creates a table in schema public, which since PostgreSQL 15 only the owner may, so the server refuses it and the app exits. | ✅ | ❌ | – |
| deleted-deployment-finalizer | Deployment web was deleted and still carries the finalizer backups.example.com/snapshot, whose controller is not installed, so the Deployment stays, half deleted, and its pods run with nothing managing them. | ✅ | ❌ | – |
| deployment-paused | A Deployment was created paused and never resumed, so it has no ReplicaSet and no pods, and nothing reports an error. | ✅ | ❌ | – |
| device-plugin-missing | A Deployment's pods request an extended resource that no node advertises, because no device plugin provides it, so they stay Pending. | ✅ | ❌ | – |
| django-secret-key-empty | Django's settings read SECRET_KEY from DJANGO_SECRET_KEY, which Secret web-keys holds and the Deployment does not load, so the key is empty and Django refuses to sign anything with it. | ✅ | ❌ | – |
| dns-missing-service | An app calls a Service named payments that does not exist; the lookup fails and it exits. | ✅ | ❌ | – |
| dns-search-line-too-long | Deployment web lists 32 search domains in its dnsConfig, one per team, and with the cluster's own they are more than a resolver reads, so the kubelet drops the last and short names in those domains no longer resolve. | ✅ | ❌ | – |
| dnspolicy-default | A pod sets dnsPolicy Default, so it resolves with the node's DNS, cannot find the api Service, and exits. | ✅ | ❌ | – |
| dnspolicy-none | An app sets dnsPolicy None with a public nameserver and its company's search domain, to reach outside names; with None its resolv.conf has only those, so the payments Service does not resolve and the app exits. | ✅ | ❌ | – |
| docker-socket-on-containerd | The pod mounts /var/run/docker.sock as a hostPath of type Socket, and kind's node runs containerd, not Docker, so the socket does not exist and the pod stays in ContainerCreating. | ✅ | ❌ | – |
| dotnet-runtime-too-old | The api is published for .NET 10 and its image carries the .NET 8 runtime only, so the dotnet host finds no framework to run it on and exits. | ✅ | ❌ | – |
| downward-label-missing | APP_VERSION comes from the pod label app.kubernetes.io/version through the downward API, and the pods have no such label, so the variable is empty and the api exits. | ✅ | ❌ | – |
| dra-claim-being-deleted | Someone deleted ResourceClaim shared-gpu, and finalizer example.com/usage-report, which nothing removes, keeps it in deletion: the scheduler leaves a pod whose claim is being deleted out of its queue, with no event. | ✅ | ❌ | – |
| dra-claim-missing | The trainer claims its GPU through ResourceClaim train-gpu, which was never created, so the scheduler does not try the pod and it waits with no event. | ✅ | ❌ | – |
| dra-claim-quota | ResourceQuota dra-claims allows no ResourceClaims in the namespace, so the claim for the trainer pod cannot be made from its template and the pod waits. | ✅ | ❌ | – |
| dra-claim-template-missing | Each trainer pod is to get its claim from ResourceClaimTemplate single-gpu, which does not exist, so no claim is made and the pod waits. | ✅ | ❌ | – |
| dra-device-class-missing | The claim made from template one-gpu asks for DeviceClass gpu.nvidia.com, which the cluster does not have, so the scheduler cannot pick a device. | ✅ | ❌ | – |
| dra-devices-all-in-use | The driver offers two npu.example.com devices, and the Deployment runs three pods that each claim one: two of the claims hold both devices, and the third pod stays Pending. | ☑️ | ❌ | – |
| dra-driver-not-registered | The scheduler allocates a fpga.example.com device to the pod, and no kubelet plugin for that driver runs on the node, so the device is never prepared and the container never starts. | ✅ | ❌ | – |
| dra-no-driver | DeviceClass accel.example.com exists, but no ResourceSlice offers a device from its driver, so the scheduler cannot allocate the claim on any node. | ✅ | ❌ | – |
| dra-selector-no-match | The claim selects devices whose model attribute is v6e, and the driver offers two v5e devices, so its selector matches none. | ✅ | ❌ | – |
| dra-too-many-devices | The claim asks for four devices of gpu.example.com, and the driver offers two, so no node can satisfy it. | ✅ | ❌ | – |
| emptydir-memory-oom | A container writes 64 MiB into a memory-backed emptyDir with a 32 MiB memory limit; tmpfs pages count against the limit, so it is OOMKilled, and the file outlives each restart. | ✅ | ❌ | – |
| emptydir-size-limit | A container writes 20 MiB into an emptyDir with a 10 MiB sizeLimit, so the kubelet evicts its pods. | ✅ | ❌ | – |
| endpointslice-unlabelled | A Service without a selector points at an outside database through an EndpointSlice written by hand, which lacks the kubernetes.io/service-name label; nothing links the slice to the Service, so the Service has no endpoints. | ✅ | ❌ | – |
| env-name-near-miss | The api Deployment sets DATABASE_URI, and the app reads DATABASE_URL, so os.environ raises KeyError and the app exits. | ✅ | ❌ | – |
| env-too-large | Job publish-flags writes the app's feature flags to ConfigMap flags, 166 KiB of JSON in one key, and the app takes the key as a variable: Linux refuses to start a program with a variable over 128 KiB, so the container never starts. | ✅ | ❌ | – |
| env-var-defined-later | A container's API_URL is built from $(API_HOST), but API_HOST is defined below it in the env list; the kubelet expands only variables defined earlier, so the app gets the literal text and fails to resolve it. | ✅ | ❌ | – |
| envfrom-key-case | ConfigMap api-config holds db-host and db-port, and the api loads it with envFrom; envFrom keeps each key's name, so the container has db-host and no DB_HOST, and the api exits because DB_HOST is not set. | ✅ | ❌ | – |
| ephemeral-storage-limit | A container writes 50 MiB to its local disk with a 10 MiB ephemeral-storage limit and is evicted. | ✅ | ✅ | – |
| exec-format-error | The image is built for arm64 and the node is amd64 (CI's runners are amd64). | ✅ | ❌ | – |
| externalname-ip | An ExternalName Service points at an IP address, which cluster DNS turns into a CNAME that resolves to nothing. | ✅ | ❌ | – |
| externalname-unresolved | An app reaches its database through an ExternalName Service, db, that points at orders-db.invalid; the name does not resolve, so the CNAME cluster DNS answers with leads nowhere and the app exits. | ✅ | ❌ | – |
| externalsecret-key-not-in-store | ExternalSecret db asks its store for /shop/database, and the store has /shop/db, so External Secrets Operator never writes Secret db-credentials and the api container, which takes its password from it, is never created. | ✅ | ❌ | – |
| externalsecret-stopped-syncing | ExternalSecret db wrote Secret db-credentials once, and then its key was taken out of the store, so it no longer syncs: the api runs on with the last copy, and a changed password would not reach it. | ✅ | ❌ | – |
| flag-value-one-arg | A Deployment passes "--port 8080" as one item of args, so the server receives the flag and its value as a single argument, does not know a flag by that name, and exits. | ✅ | ❌ | – |
| flags-in-command | A Deployment puts its server flags under command, not args: command replaces the image entrypoint, so the runtime looks for a program named --port=8080 and the container never starts. | ✅ | ❌ | – |
| gateway-backend-tls-ca-missing | BackendTLSPolicy auth-tls checks Service auth's certificate against the CA in ConfigMap auth-ca, which holds it under ca.pem, not ca.crt, so the reference is invalid and requests through a Gateway to auth fail. | ✅ | ❌ | – |
| gateway-backend-tls-target-missing | BackendTLSPolicy payments-tls targets Service payments-svc, and the Service is named payments, so the policy applies to nothing and a Gateway would connect to payments without TLS. | ✅ | ❌ | – |
| gateway-class-missing | Gateway public names GatewayClass nginx, and the cluster has no such class, so no controller takes it. | ✅ | ❌ | – |
| gateway-class-name-near | Gateway public names GatewayClass kd-fault; the cluster's class is kd-faults, so no controller takes the Gateway. | ✅ | ❌ | – |
| gateway-hostname-mismatch | HTTPRoute shop serves shop.example.com, and the Gateway listener serves *.store.example.com only. | ✅ | ❌ | – |
| gateway-listener-missing | HTTPRoute shop attaches to listener https of Gateway public, which has an http listener only. | ✅ | ❌ | – |
| gateway-listener-protocol-conflict | Gateway public's https listener was copied from its http listener and still has port 80, and HTTP and HTTPS cannot share a port, so a controller serves neither listener and the route attached to them gets no traffic. | ✅ | ❌ | – |
| gateway-namespace-not-allowed | The Gateway listener admits routes from namespaces labelled gateway-access=public, and the route namespace has no such label. | ✅ | ❌ | – |
| gateway-parent-missing | HTTPRoute shop attaches to Gateway shop-gateway, and the Gateway is called public. | ✅ | ❌ | – |
| gateway-parent-name-swapped | HTTPRoute shop attaches to Gateway pubilc; the namespace's Gateway is public, so no Gateway serves the route. | ✅ | ❌ | – |
| gateway-route-conflict | HTTPRoutes shop and shop-canary both send shop.example.com to Gateway public, to different Services, and the older route wins the tie, so the canary gets no request. | ✅ | ❌ | – |
| gateway-route-no-parent | HTTPRoute shop has no parentRefs, so it is attached to no Gateway. | ✅ | ❌ | – |
| gateway-route-path-pattern | HTTPRoute shop matches path /api/* with type PathPrefix, which compares it as text, so no request under /api matches. | ✅ | ❌ | – |
| gateway-route-port | HTTPRoute shop sends traffic to port 8080 of Service storefront, the container port, and the Service exposes port 80. | ✅ | ❌ | – |
| gateway-route-service-missing | HTTPRoute shop sends traffic to Service storefront-v2, and the Service is called storefront. | ✅ | ❌ | – |
| gateway-route-service-name-near | HTTPRoute shop sends its requests to Service store-front; the namespace's Service is storefront, so the Gateway answers them with HTTP 500. | ✅ | ❌ | – |
| gateway-route-to-deployment | HTTPRoute shop sends its requests to Deployment storefront (group apps), not to Service storefront in front of it; a route sends traffic only to Services, so the Gateway answers with an error. | ✅ | ❌ | – |
| gateway-route-zero-weights | HTTPRoute shop sends its traffic to storefront and storefront-v2, both with weight 0, so the Gateway answers every request with a 500. | ✅ | ❌ | – |
| gateway-tls-secret-missing | The https listener of Gateway public terminates TLS with Secret shop-tls, which does not exist. | ✅ | ❌ | – |
| glibc-too-old | A program built on Debian trixie, whose glibc is 2.41, runs on an image based on Debian bookworm, whose glibc is 2.36 and lacks a version the program needs, so the loader refuses to start it. | ✅ | ❌ | – |
| gpu-not-requested | The app reads the GPU through NVML at start, and its container requests no GPU, so no driver is mounted in it and it exits: NVML Shared Library Not Found. | ✅ | ❌ | – |
| gunicorn-worker-timeout | The web app works out a report on every request, which takes five minutes, and gunicorn kills a worker that has not reported in within its timeout, set to 10 seconds, so no request is ever answered and the readiness probe, which asks for the same page, fails. | ✅ | ❌ | – |
| headless-port-remap | A headless Service (clusterIP: None) maps port 80 to targetPort 8080 for web servers on 8080; with no proxy to map it, clients that dial peers:80 reach the pods on port 80 and are refused. | ✅ | ❌ | – |
| hostalias-stale-service-ip | The api reaches the database by the name db, but its pod's hostAliases pin db to 10.96.255.250, the Service's address before it was created again; /etc/hosts is read before DNS, so the connection goes nowhere and the api exits. | ✅ | ❌ | – |
| hostnetwork-dns | A pod on the host network keeps the default dnsPolicy, so it resolves with the node's DNS, cannot find the api Service, and exits. | ✅ | ❌ | – |
| hostnetwork-port-taken | The node agent runs on the host network and listens on 10250, which the kubelet holds on every node, so the bind fails and it exits. | ✅ | ❌ | – |
| hostpath-missing | A DaemonSet mounts a hostPath of type Directory that the nodes do not have, so its pods stay in ContainerCreating. | ✅ | ☑️ | – |
| hostport-conflict | Two replicas ask for the same hostPort on a one-node cluster, so the second is never scheduled. | ✅ | ❌ | – |
| hpa-container-renamed | The HPA scales Deployment web on the CPU of container app, and the Deployment's container was renamed to web, so the HPA has nothing to measure and never scales. | ✅ | ❌ | – |
| hpa-no-metrics | An HPA scales on CPU utilization in a cluster without a metrics API, so it never scales. | ✅ | ❌ | – |
| hpa-target-missing | An HPA targets a Deployment that does not exist. | ✅ | ❌ | – |
| hpa-target-name-near | HPA checkout scales Deployment check-out; the namespace's Deployment is checkout, so the HPA scales nothing and checkout stays at one replica. | ✅ | ❌ | – |
| hpa-target-old-apiversion | The HPA's scaleTargetRef names Deployment web in apiVersion extensions/v1beta1, which the API has not served since Kubernetes 1.16, so the HPA cannot get the Deployment's scale and scales nothing. | ✅ | ❌ | – |
| hpa-target-scaled-to-zero | A Deployment under an HPA was scaled to 0 replicas; the HPA leaves a workload at zero alone, so it never comes back up, and the only sign is a condition on the HPA. | ✅ | ❌ | – |
| hpa-two-on-one-workload | Two HPAs scale the same Deployment, one on CPU and one on memory; the HPA controller does not act on pods that more than one HPA controls, so neither scales it. | ✅ | ❌ | – |
| image-localhost-registry | Deployment web runs image localhost/kube-diagnose-missing/web:dev, built with podman on a workstation, which names local builds localhost/; on the node, localhost is the node itself, where no registry answers. | ✅ | ❌ | – |
| image-never-pull | A Deployment's image is not on the node and its imagePullPolicy is Never, so the kubelet will not pull it. | ✅ | ☑️ | – |
| image-pull-rate-limited | The registry answers the pull of the web Deployment's image with 429 Too Many Requests, as Docker Hub does once an address has used up its anonymous pulls, so the image, which exists, never arrives. | ✅ | ❌ | – |
| image-reference-invalid | Deployment web's image was put together from a registry, a name and two tags (busybox:1.37.0:stable), which is no image reference, so the kubelet never asks a registry for it. | ✅ | ☑️ | – |
| image-wrong-platform | A Deployment's image is published only for arm64, and the node is amd64, so there is no build to pull. | ✅ | ☑️ | – |
| indexed-job-index-fails | Indexed Job shard runs three shards with backoffLimitPerIndex 0; shard 1 exits 3 because its input is missing, so index 1 fails and the Job fails once shards 0 and 2 finish. | ✅ | ❌ | – |
| ingress-class-missing | An Ingress asks for an IngressClass that does not exist, so no controller serves it. | ✅ | ✅ | – |
| ingress-class-name-near | The Ingress asks for IngressClass kd-fault, and the cluster's class is kd-faults, so no controller serves it. | ✅ | ❌ | – |
| ingress-host-without-tls | An Ingress has TLS for www.shop.example.com, but its rule serves shop.example.com, the name customers use; no TLS entry covers it, so HTTPS requests get the controller's default certificate. | ✅ | ❌ | – |
| ingress-missing-service | An Ingress sends traffic to a Service that does not exist. | ✅ | ✅ | – |
| ingress-path-pattern | Ingress web routes /api/* with pathType Prefix, which compares it as text, so no request under /api matches. | ✅ | ❌ | – |
| ingress-route-conflict | A second Ingress sends the same host and path as the first to a new Service, so only one of them gets the traffic. | ✅ | ❌ | – |
| ingress-scaled-to-zero | An Ingress routes to a Service whose Deployment is scaled to 0 replicas, so every request fails. | ✅ | ❌ | – |
| ingress-service-name-near | Ingress payments sends shop.example.com/pay to Service payment; the namespace's Service is payments, so the controller has no backend for those requests. | ✅ | ❌ | – |
| ingress-tls-secret-missing | An Ingress serves TLS from a Secret that does not exist, so the controller would serve its default certificate. | ✅ | ✅ | – |
| ingress-wrong-port | An Ingress sends traffic to port 8080 of a Service that exposes port 80. | ✅ | ❌ | – |
| init-before-sidecar | The migrate init container connects to the database proxy on 127.0.0.1:5432, and the proxy is a sidecar declared after it; init containers start in the order written, so the proxy has not started and migrate is refused. | ✅ | ❌ | – |
| init-container-fails | An init container fails, so the app never starts. | ✅ | ❌ | – |
| init-mount-path | Init container render writes app.conf into volume rendered at /work, and the web container mounts that volume at /etc/app but reads /work/app.conf. | ✅ | ❌ | – |
| init-never-finishes | An init container waits for a database Service that does not exist, so the app never starts and nothing reports an error. | ✅ | ❌ | – |
| init-waits-for-own-service | An init container waits until Service web answers, but the only pods behind that Service are this Deployment's own, which cannot serve until the init container exits: each waits for the other and the workload never starts. | ✅ | ❌ | – |
| inotify-instances-used-up | A log collector that runs as user 23401 holds every inotify instance the node allows that user, and the site's server, which runs as the same user and watches its files, cannot get one: the kernel says too many open files. | ✅ | ❌ | – |
| insufficient-cpu | A pod requests more CPU than any node has. | ✅ | ☑️ | – |
| interpreter-nothing-to-do | Deployment etl runs the python image with no command, meant to come from the chart's values, which left it empty; the image's default is python3, which with no program, terminal or input exits 0 at once, and the kubelet restarts it. | ✅ | ❌ | – |
| java-classes-too-new | The app's classes are compiled by a Java 25 build step and run on a Java 21 runtime image, which cannot read class files that new, so the JVM exits at start. | ✅ | ❌ | – |
| java-main-class-missing | The api container starts java with main class com.example.shop.ShopApplication and a classpath, /app/lib, that holds no such class, so the JVM exits before any of the app runs. | ✅ | ❌ | – |
| job-active-deadline | A Job has activeDeadlineSeconds: 30 and its work takes longer, so the Job controller ends its running pod at 30 seconds and fails the Job; no pod is left and nothing crashed. | ✅ | ☑️ | – |
| job-backoff | A Job's container fails until the Job hits its backoff limit. | ✅ | ❌ | – |
| job-managed-by-missing-controller | Job train has spec.managedBy batch.example.com/scheduler, copied from a cluster that runs that scheduler; Kubernetes' Job controller leaves it alone and nothing here runs it, so it never starts. | ✅ | ❌ | – |
| job-parallelism-zero | A Job sets parallelism 0, so it starts no pods and never completes, and nothing reports an error. | ✅ | ❌ | – |
| job-pod-failure-policy | A migration Job allows six retries, but its podFailurePolicy fails the Job on exit code 3, which the migrator returns when its lock table is busy; the first busy lock fails the whole Job at once, without a retry. | ✅ | ❌ | – |
| job-sidecar-keeps-running | A Job's pod runs its work next to a proxy declared as an ordinary container; the work exits 0 but the proxy keeps running, so the pod never succeeds and the Job never completes. | ✅ | ❌ | – |
| job-suspended | A Job was created suspended and never resumed, so it runs no pods and reports no error. | ✅ | ✅ | – |
| kafka-advertises-localhost | The broker runs the apache/kafka image with its defaults, which advertise PLAINTEXT://localhost:9092; the api Deployment reaches it at broker:9092, is told to send to localhost:9092, which in its own pod is nothing, and exits. | ✅ | ❌ | – |
| kafka-topic-missing | The broker does not create topics on first use (KAFKA_AUTO_CREATE_TOPICS_ENABLE=false), and nothing created topic orders, so the api Deployment's producer finds no such topic and exits. | ✅ | ❌ | – |
| keda-at-its-maximum | Sixty jobs wait in the Redis list ScaledObject worker reads, one worker takes five, and maxReplicaCount is 2, so the worker stays at two replicas with ten more needed. | ✅ | ❌ | – |
| keda-auth-key-missing | TriggerAuthentication redis-auth reads key password of Secret redis, whose key is redis-password, so KEDA logs in to Redis without a password, is refused, and ScaledObject worker does not scale. | ✅ | ❌ | – |
| keda-auth-missing | ScaledObject worker's redis trigger takes its password from TriggerAuthentication redis-auth, and the namespace's is redis-credentials, so KEDA cannot build the trigger and worker is not scaled. | ✅ | ❌ | – |
| keda-auth-secret-missing | TriggerAuthentication redis-auth reads the password from Secret redis-secret, and the namespace's Secret is redis, so KEDA logs in to Redis without a password, is refused, and ScaledObject worker does not scale. | ✅ | ❌ | – |
| keda-cron-timezone | ScaledObject api's cron trigger names time zone Asia/Calcuta, which does not exist (Asia/Calcutta, or Asia/Kolkata, does), so KEDA cannot build the trigger and api is not scaled for office hours. | ✅ | ❌ | – |
| keda-env-missing | ScaledObject worker's redis trigger reads its password from variable REDIS_PASSWORD of the worker container (passwordFromEnv), and the container sets REDIS_PASS, so KEDA logs in without a password and Redis refuses it. | ✅ | ❌ | – |
| keda-fallback-running | ScaledObject worker's metrics-api trigger reads jobs.pending from the stats server's answer, which has pending at the top level, so every read fails and KEDA holds worker at its fallback of 3 replicas whatever the queue. | ✅ | ❌ | – |
| keda-hpa-added-later | ScaledObject worker scales Deployment worker on a Redis list, and someone added HPA worker-cpu for the same Deployment afterwards, so two HPAs set its replicas against each other. | ☑️ | ❌ | – |
| keda-metrics-api-not-found | ScaledObject worker's metrics-api trigger reads http://stats.kd-keda-metrics-api-not-found.svc.cluster.local/api/queue, and the stats server serves /api/queues, so it answers 404 and KEDA has nothing to scale worker on. | ✅ | ❌ | – |
| keda-paused-at-zero | ScaledObject api carries the annotation autoscaling.keda.sh/paused-replicas: "0", left from a maintenance window, so KEDA holds Deployment api at zero replicas though its queue is long, and the client Deployment's calls to Service api are refused. | ✅ | ❌ | – |
| keda-prometheus-empty | ScaledObject api's prometheus trigger runs a query that matches no series (the metric is http_request_total, not http_requests_total), and with ignoreNullValues false KEDA treats the empty answer as an error, so api is not scaled. A static server stands in for Prometheus and answers every query with an empty result. | ✅ | ❌ | – |
| keda-rabbitmq-queue-missing | ScaledObject worker counts the messages of queue incoming in RabbitMQ's vhost orders, and nothing has declared the queue, so the broker answers NOT_FOUND and KEDA scales nothing. | ✅ | ❌ | – |
| keda-scaled-to-zero | ScaledObject api scales Deployment api on the length of a queue, with minReplicaCount 0. The queue is empty, so KEDA holds api at zero replicas, and the client Deployment, which calls Service api over HTTP, is refused: a call does not wake a workload that KEDA scales on something else. | ✅ | ❌ | – |
| keda-scaledjob-auth-missing | ScaledJob resize's redis trigger takes its password from TriggerAuthentication queue-auth, and the namespace's is redis-auth, so KEDA cannot build the trigger and starts no Job for the images that wait in the list. | ✅ | ❌ | – |
| keda-source-behind-policy | NetworkPolicy redis-clients admits to the Redis pods only the worker pods of the namespace. KEDA's operator, which reads ScaledObject worker's redis trigger from namespace keda, is dropped, so its reads time out and worker is not scaled. | ✅ | ❌ | – |
| keda-source-namespace-missing | ScaledObject api's prometheus trigger queries http://prometheus-server.observability.svc.cluster.local:9090, and the cluster has no namespace observability, so KEDA cannot read the request rate it scales api on. | ✅ | ❌ | – |
| keda-source-port | ScaledObject worker's redis trigger reads redis.kd-keda-source-port.svc.cluster.local:6380, and Service redis exposes port 6379, so KEDA's connection reaches nothing and worker is not scaled. | ✅ | ❌ | – |
| keda-source-service-missing | ScaledObject worker's redis trigger reads redis-master.kd-keda-source-service-missing.svc.cluster.local:6379, and the namespace's Service is redis, so KEDA cannot reach the list it scales on. | ✅ | ❌ | – |
| keda-source-short-name | ScaledObject worker's redis trigger reads redis:6379, the short name the worker itself uses. KEDA's operator looks the name up from its own namespace, where there is no Service redis, so the lookup fails and worker is not scaled. | ✅ | ❌ | – |
| keda-source-wrong-password | TriggerAuthentication redis-auth gives KEDA the password in Secret keda-redis, which is not the one Redis runs with (Secret redis), so Redis refuses KEDA's login and ScaledObject worker does not scale. | ✅ | ❌ | – |
| keda-target-daemonset | ScaledObject agent scales DaemonSet agent. A DaemonSet runs one pod per node and has no scale subresource, so KEDA cannot scale it. | ✅ | ❌ | – |
| keda-target-missing | ScaledObject api scales Deployment api-server, and the namespace's Deployment is api, so KEDA makes no HPA and api stays at the replicas it was applied with. | ✅ | ❌ | – |
| keda-trigger-setting-missing | ScaledObject worker's redis trigger names no list (listName is missing), so KEDA cannot build the trigger and worker is not scaled. | ✅ | ❌ | – |
| kueue-admission-check-inactive | Job train waits in LocalQueue budgeted of ClusterQueue kd-budgeted, which names AdmissionCheck kd-budget-check. The check exists, and the controller it names, kd.example.com/budget-controller, is not installed, so the check never becomes active and the ClusterQueue admits nothing. | ✅ | ❌ | – |
| kueue-admission-check-missing | Job train waits in LocalQueue burst of ClusterQueue kd-burst, which names AdmissionCheck kd-capacity-check; the cluster has no such check, so Kueue marks the ClusterQueue inactive and it admits nothing. | ✅ | ❌ | – |
| kueue-admission-check-pending | Kueue has reserved the quota of Job retrain, and ClusterQueue kd-approved has an admission check, kd-budget-approval, that has not answered, so the Job stays suspended. | ✅ | ❌ | – |
| kueue-clusterqueue-missing | Job train waits in LocalQueue research, whose spec.clusterQueue is kd-research-gpu; the cluster's ClusterQueue is kd-research-gpus, so nothing holds quota for the queue and Kueue never admits the Job. | ✅ | ❌ | – |
| kueue-clusterqueue-stopped | Job render waits in LocalQueue farm of ClusterQueue kd-render-farm, which was drained with spec.stopPolicy: HoldAndDrain and left that way, so Kueue admits nothing from it. | ✅ | ❌ | – |
| kueue-deployment-queue-stopped | Deployment web is queued in LocalQueue serving of ClusterQueue kd-serving, which was stopped with spec.stopPolicy: Hold and left that way. Kueue holds the Deployment's pod behind its scheduling gate and admits nothing from the queue, so web has no running pod and no event says why. | ✅ | ❌ | – |
| kueue-flavor-labels-no-node | Job train is queued in LocalQueue spot of ClusterQueue kd-spot-pool, whose flavor kd-spot has nodeLabels kd-pool: spot. Kueue admits the Job and adds the flavor's labels to its pod's node selector; no node carries kd-pool=spot, so the pod stays Pending for a selector that is not in the Job's template. | ✅ | ❌ | – |
| kueue-flavor-missing | Job train waits in LocalQueue batch of ClusterQueue kd-batch, which counts its quota in ResourceFlavor kd-on-demand; the cluster's flavor is kd-ondemand, so Kueue marks the ClusterQueue inactive and it admits nothing. | ✅ | ❌ | – |
| kueue-flavor-taint-untolerated | Job train waits in LocalQueue gpu of ClusterQueue kd-gpu-pool, whose only flavor kd-a100 has node taint kd-dedicated=gpu:NoSchedule; the Job's pods do not tolerate it, so Kueue passes over the flavor whatever quota is free. | ✅ | ❌ | – |
| kueue-job-preempted | Job backfill held the 200m of cpu of ClusterQueue kd-preempting when Job hotfix, of higher priority, was queued, so Kueue preempted backfill and it waits, suspended, for quota. | ✅ | ❌ | – |
| kueue-localqueue-missing | Job train carries label kueue.x-k8s.io/queue-name: team-a, written for another namespace's queue; this namespace has no LocalQueue team-a, so Kueue keeps the Job suspended and never admits it. | ✅ | ❌ | – |
| kueue-localqueue-stopped | Job train waits in LocalQueue nightly, which someone stopped for maintenance with spec.stopPolicy: Hold and never started again, so Kueue admits nothing from it. | ✅ | ❌ | – |
| kueue-namespace-not-selected | Job train waits in LocalQueue team-ml of ClusterQueue kd-team-ml, whose namespaceSelector admits only namespaces labelled kd-kueue=enabled; the Job's namespace has no such label, so the queue takes nothing from it. | ✅ | ❌ | – |
| kueue-pod-exceeds-quota | Pod solver requests 3 cpu and is queued in LocalQueue tiny of ClusterQueue kd-tiny, whose whole quota is 2 cpu. Kueue holds the pod behind its scheduling gate and can never admit it: it would not fit in an empty queue. | ✅ | ❌ | – |
| kueue-quota-in-use | ClusterQueue kd-shared has 200m of cpu. Job finetune, of higher priority, holds all of it, and Job train, which asks for 200m too, waits in LocalQueue shared until finetune finishes. | ✅ | ❌ | – |
| kueue-ran-past-its-time | Job simulate has 30 seconds to run (kueue.x-k8s.io/max-exec-time-seconds) and needs an hour, so Kueue stopped it and deactivated its Workload, and it stays suspended. | ✅ | ❌ | – |
| kueue-request-exceeds-quota | Job sweep runs 4 pods at once, each requesting 1 cpu, and waits in LocalQueue small of ClusterQueue kd-small, whose whole quota is 2 cpu: the Job would not fit in an empty queue, so Kueue never admits it. | ✅ | ❌ | – |
| kueue-resource-not-covered | Job train requests cpu and memory and waits in LocalQueue cpu-only of ClusterQueue kd-cpu-only, which has quota for cpu alone; Kueue counts every resource a pod requests, so the Job is never admitted. | ✅ | ❌ | – |
| limitrange-claim-too-small | The namespace's LimitRange sets a 1Gi minimum per PersistentVolumeClaim, and StatefulSet db's volumeClaimTemplates ask for 100Mi, so the claim of db-0 is refused and the pod is never created. | ✅ | ❌ | – |
| limitrange-default-below-request | A container requests 256Mi of memory and sets no limit; the namespace LimitRange gives it a default limit of 128Mi, below the request, so the API server calls every pod invalid and none is created. | ✅ | ❌ | – |
| limitrange-default-memory-oom | The namespace's LimitRange gives every container a default memory limit of 16Mi, and a worker that sets no limit of its own needs more, so it is OOMKilled again and again. | ✅ | ❌ | – |
| limitrange-default-request | The namespace's LimitRange gives every container a default cpu request of 64, which no node has, and the Deployment sets no request of its own. | ✅ | ❌ | – |
| limitrange-max-memory | A LimitRange caps containers at 64 MiB and the Deployment asks for a 128 MiB limit, so no pod is created. | ✅ | ❌ | – |
| liveness-cpu-throttled | The container's CPU limit is 20m, and its liveness check does half a second of work, which the throttled container cannot finish within the probe's 2s timeout, so the kubelet restarts it again and again. | ✅ | ❌ | – |
| liveness-kills-slow-start | The server needs about a minute to load before it listens on 8080, and its liveness probe, with no startupProbe, gives up after 20 seconds, so the kubelet kills it every time before it starts. | ✅ | ❌ | – |
| liveness-wrong-port | The liveness probe checks a port nothing listens on, so the kubelet keeps restarting a healthy server. | ✅ | ❌ | – |
| loadbalancer-class-unknown | Service web is of type LoadBalancer with loadBalancerClass example.com/internal-lb, a class no controller in the cluster implements, so it never gets an address. | ✅ | ❌ | – |
| loadbalancer-pending | A Service of type LoadBalancer on a cluster with no load balancer implementation never gets an external address. | ✅ | ❌ | – |
| localhost-for-service | A worker is configured to reach its cache at 127.0.0.1:6379, as on a developer's machine; in the cluster the cache runs in another pod behind a Service, so the connection to the pod's own loopback is refused. | ✅ | ❌ | – |
| low-port-not-root | The web server runs as user 1000 and listens on port 80, and the pod sets net.ipv4.ip_unprivileged_port_start to 1024, so only root may bind that port and the server exits. | ✅ | ❌ | – |
| memory-limit-no-unit | A Deployment sets memory: 512 as its limit, meaning 512 MiB; without a unit it is 512 bytes, so the runtime kills the container as it starts, every time. | ✅ | ❌ | – |
| migration-left-dirty | The api's migration 2 names a column that does not exist and fails partway, so golang-migrate marks the database dirty at version 2 and every later run of the init container refuses to do anything. | ✅ | ❌ | – |
| min-ready-seconds | A Deployment sets minReadySeconds: 3600, meant as a timeout; its pods are ready within seconds but do not count as available for an hour, so it reports no available replicas and nothing says why. | ✅ | ❌ | – |
| missing-configmap-env | A container's envFrom names a ConfigMap that does not exist. | ✅ | ☑️ | – |
| missing-configmap-volume | A volume mounts a ConfigMap that does not exist, so the pod never starts. | ✅ | ☑️ | – |
| missing-repository | A Deployment's image is in a repository that does not exist; the registry answers 403 denied. | ✅ | ☑️ | – |
| missing-scheduler | Pods name a scheduler (volcano) that is not installed, so nothing ever schedules them. | ✅ | ❌ | – |
| missing-secret-key | A container reads a key the Secret does not have. | ✅ | ☑️ | – |
| missing-serviceaccount | Pods run as a ServiceAccount that does not exist, so none is created. | ✅ | ☑️ | – |
| model-architecture-unknown | The model's config.json names a model type that the Transformers release in the image has never heard of, as when a model is newer than the image, so the model server exits at start. | ✅ | ❌ | – |
| model-base-url-without-version | The app's OPENAI_BASE_URL is http://llm:8000, without /v1, which the client does not add, so it asks the model server for a path it does not have, is answered 404 and exits. | ✅ | ❌ | – |
| model-context-too-short | The model server is started with a context of 512 tokens, --max-model-len, and the app sends it a document several times as long, which it refuses each time, so the app exits. | ✅ | ❌ | – |
| model-file-cut-off | The model server loads a safetensors file whose download was cut off halfway, so the header describes tensors that are not in the file, and it exits at start. | ✅ | ❌ | – |
| model-file-is-lfs-pointer | The model's repository was cloned without Git LFS, so its safetensors file is the pointer git keeps, three lines of text, and the model server cannot load it and exits at start. | ✅ | ❌ | – |
| model-gated-without-token | The model server downloads meta-llama/Llama-3.1-8B-Instruct, a gated model, from the Hugging Face Hub and has no token, so the Hub refuses the download and it exits at start. | ✅ | ❌ | – |
| model-hub-mirror-gone | The model server is told to download from a mirror of the model hub, HF_ENDPOINT=http://hub-mirror:8080, and no Service of that name exists, so the download fails and it exits at start. | ✅ | ❌ | – |
| model-hub-offline | The model server runs with HF_HUB_OFFLINE=1 and an empty cache: nothing has put the model there, and it may not download it, so it exits at start. | ✅ | ❌ | – |
| model-hub-rate-limited | The model hub the server downloads from answers 429 Too Many Requests, as the Hugging Face Hub does once an address has used up its requests, so the download fails and the server exits at start. The library reports a lost connection last. | ✅ | ❌ | – |
| model-name-not-served | The model server answers to llama-3.1-8b-instruct, its --served-model-name, and the app asks it for the repository's name, meta-llama/Llama-3.1-8B-Instruct, so each request is refused with 404 and the app exits. | ✅ | ❌ | – |
| module-not-in-image | The worker Deployment runs a Python script that imports requests in the python slim image, which does not have the requests package, so it exits with ModuleNotFoundError. | ✅ | ❌ | – |
| mongo-replica-set-unreachable-members | StatefulSet mongo starts a one-member replica set with rs.initiate() and no configuration, so the set lists its member by the pod's bare host name, mongo-0; the api Deployment finds the set through Service mongo and cannot resolve mongo-0, so it exits. | ✅ | ❌ | – |
| mongo-transaction-on-standalone | The namespace's MongoDB runs mongod without --replSet, a standalone server, and the api Deployment writes inside a transaction, which MongoDB allows only on a replica set or through mongos, so the write is refused and the app exits. | ✅ | ❌ | – |
| namespace-stuck-terminating | The namespace was deleted while ConfigMap tenant-settings still carries the finalizer tenants.example.com/cleanup, whose controller is not installed, so the ConfigMap is never deleted and the namespace stays Terminating. | ✅ | ❌ | – |
| netpol-blocks-outside-address | The notifier Deployment calls http://1.1.1.1, outside the cluster, and NetworkPolicy dns-only allows its pods name lookups and nothing else, so the connection times out and the app exits. | ✅ | ❌ | – |
| netpol-port-name-unknown | A NetworkPolicy lets other pods reach the web servers on port "web", but the containers name their port http; a named port matches only the selected pods' own port names, so the rule allows nothing. | ✅ | ❌ | – |
| networkpolicy-blocks-api-server | NetworkPolicy egress-inside lets the namespace's pods reach DNS and each other and nothing else, and the leader app calls the Kubernetes API server, so its connection times out and it exits. | ✅ | ❌ | – |
| networkpolicy-blocks-dns | An egress NetworkPolicy allows the app to reach only its database, which also blocks DNS, so the app cannot resolve the database's name and exits. | ✅ | ❌ | – |
| networkpolicy-blocks-service | An egress NetworkPolicy lets the app resolve names but reach nothing else, so its connection to the db Service times out and it exits. | ✅ | ❌ | – |
| networkpolicy-deny-all | A default-deny NetworkPolicy shuts off a Service's pods. | ✅ | ❌ | – |
| networkpolicy-dns-pod-selector | The web pods' egress policy allows port 53 to pods labelled k8s-app: kube-dns with no namespaceSelector, which names pods of this namespace, not kube-system's, so no lookup gets out. | ✅ | ❌ | – |
| networkpolicy-namespace-label | A NetworkPolicy admits traffic to the web pods only from namespaces labelled name=<namespace>, a label no namespace has (namespaces carry kubernetes.io/metadata.name), so the client in the same namespace is dropped. | ✅ | ❌ | – |
| networkpolicy-selects-nothing | A NetworkPolicy meant for the web pods selects app=webapp, a label no pod has, so it restricts nothing. | ✅ | ❌ | – |
| networkpolicy-service-cluster-ip | An egress NetworkPolicy allows the client to reach the web Service by its cluster IP in an ipBlock; policies are checked after the Service forwards the connection, against the web pod's IP, so it is dropped. | ✅ | ❌ | – |
| networkpolicy-service-port | An egress NetworkPolicy lets the client reach the web pods on port 80, the Service port; policies are checked against the pods own port 8080 after the Service forwards the connection, so it is dropped. | ✅ | ❌ | – |
| node-addon-from-macos | The api's node_modules were installed on a Mac and copied into the image, so the compiled addon hash.node is a macOS binary, which Node.js on Linux cannot load, and the app exits as it requires it. | ✅ | ❌ | – |
| node-affinity-no-match | The pods require node affinity kubernetes.io/arch In arm64, and kind's node is amd64, so the scheduler places them on no node. | ✅ | ❌ | – |
| node-heap-full | The export app is started with --max-old-space-size=48, builds its whole result in memory and fills that heap, so Node aborts while the container is far inside its 512Mi limit. | ✅ | ❌ | – |
| node-openssl-md4 | The web Deployment runs a build step at start that hashes with MD4, as webpack 4 does; Node.js 24 is built on OpenSSL 3, which has no MD4, so it exits with error:0308010C (ERR_OSSL_EVP_UNSUPPORTED). | ✅ | ❌ | – |
| node-require-async-module | The web Deployment's CommonJS server.js require()s ./config.mjs, an ES module that reads its settings with top-level await; require() cannot load an ES module that waits, so Node.js exits with ERR_REQUIRE_ASYNC_MODULE. | ✅ | ❌ | – |
| node-require-in-es-module | The web Deployment runs /app/server.mjs, an ES module that also calls require(); Node.js gives ES modules no require, so it exits with ReferenceError: require is not defined in ES module scope. | ✅ | ❌ | – |
| node-selector-case | The web pods' nodeSelector asks for kubernetes.io/os: Linux; node labels are case-sensitive and the nodes are labelled kubernetes.io/os=linux, so no node matches and the pods stay Pending. | ✅ | ❌ | – |
| node-selector | A pod's nodeSelector matches no node. | ✅ | ❌ | – |
| nodename-bypasses-binding | A Deployment pins its pod with nodeName and mounts a claim of the WaitForFirstConsumer class, which binds only when the scheduler places the pod, so it never binds. | ✅ | ❌ | – |
| nodename-hostport-taken | A Job runs two pods at once, pinned with nodeName to the cluster's node, and each asks for host port 8080; the kubelet admits the first and rejects the other with NodePorts, again for each replacement. | ✅ | ❌ | – |
| nodename-labels-mismatch | A Job pins its pod with nodeName to the cluster's node and also asks for a disktype=ssd label the node does not have; the scheduler is bypassed, so the kubelet itself rejects each pod with NodeAffinity until the Job gives up. | ✅ | ❌ | – |
| nodename-missing | A Deployment pins its pods with nodeName to a node the cluster does not have, so nothing runs them and nothing says why. | ✅ | ❌ | – |
| nodename-out-of-cpu | A Job pins its pod with nodeName to the cluster's node and asks for 1000 CPUs; the scheduler is bypassed, so the kubelet itself rejects each pod with OutOfcpu until the Job gives up. | ✅ | ❌ | – |
| nodeselector-node-gone | The pods are pinned with nodeSelector kubernetes.io/hostname to node kd-faults-worker-old, which does not exist, so the scheduler places them on no node. | ✅ | ❌ | – |
| nonroot-writes-image-path | A pod runs as user 1000 and its start command creates /www in the image, where only root may write, so the container exits with permission denied. | ✅ | ❌ | – |
| npm-missing-script | The web Deployment runs npm start in /app, whose package.json defines serve and build but no start script, so npm exits with Missing script: "start". | ✅ | ❌ | – |
| npm-no-package-json | The web Deployment runs npm start with no workingDir; the node image's working directory is /, which has no package.json, so npm exits with ENOENT. | ✅ | ❌ | – |
| oom-pod-level-limit | The indexer pod sets a 64Mi memory limit for the whole pod (spec.resources) and none on its containers; the indexer grows past it and is OOMKilled again and again. | ✅ | ❌ | – |
| oomkilled | A container uses more memory than its limit. | ✅ | ☑️ | – |
| open-files-limit | The merge app's start script sets ulimit -n 64, and the app opens 200 part files at once, so it is at its limit of open files and exits. | ✅ | ❌ | – |
| optional-envfrom-missing | The api takes its variables with envFrom from ConfigMap api-env, marked optional, and the ConfigMap is named app-env, so no variable is set and the api exits saying API_URL is not set. | ✅ | ❌ | – |
| optional-secret-key-missing | DATABASE_URL comes from key url of Secret db-credentials, marked optional, and the Secret holds the value under uri, so the variable is left unset and the api exits. | ✅ | ❌ | – |
| optional-volume-missing | The api mounts ConfigMap api-config at /etc/app with optional: true, and the ConfigMap was never created; the kubelet mounts the volume empty and starts the container, which exits because /etc/app/settings.yaml does not exist. | ✅ | ❌ | – |
| pdb-blocks-drain | A PodDisruptionBudget keeps 1 of 1 replica available, so draining its node never finishes. | ✅ | ❌ | – |
| pdb-overlap | Two PodDisruptionBudgets select the same pods, one by app and one by tier; each allows a disruption, but the eviction API refuses a pod with more than one budget, so a node drain fails on them. | ✅ | ❌ | – |
| pdb-selects-nothing | A PodDisruptionBudget selects app=frontend while the pods are app=web, so it protects nothing. | ✅ | ❌ | – |
| php-database-driver-missing | The worker opens its PostgreSQL database through PDO, and the image is the stock PHP image, which has PDO's SQLite driver and not pdo_pgsql, so PHP finds no driver and the app exits. | ✅ | ❌ | – |
| php-older-than-dependencies | The app's Composer dependencies were locked on PHP 8.4 and the image runs PHP 8.3, so the platform check Composer puts in vendor stops the app at its first line. | ✅ | ❌ | – |
| plain-http-to-tls-port | The app calls http://api:8443, and Service api's port 8443 (https) serves TLS, so the server drops the plain-text request and the app exits. | ✅ | ❌ | – |
| pod-active-deadline | A Job's pod template sets activeDeadlineSeconds: 10 for work that takes a minute; the kubelet stops each attempt at 10 seconds (DeadlineExceeded) until the Job gives up. | ✅ | ❌ | – |
| pod-affinity-no-match | The web pods require podAffinity to pods labelled app=cache, and the cache pods are labelled app=redis, so no node qualifies and the web pods stay Pending. | ✅ | ❌ | – |
| pod-anti-affinity | Two replicas require different nodes (pod anti-affinity) on a one-node cluster, so the second is never scheduled. | ✅ | ☑️ | – |
| pod-finalizer-nobody-removes | Pod gateway-0 carries finalizer example.com/drain-connections, whose controller was uninstalled, and was then deleted: nothing removes the finalizer, so the pod stays in Terminating. | ✅ | ❌ | – |
| pod-fqdn-too-long | StatefulSet reporting-analytics-worker sets setHostnameAsFQDN, and its pods' full names (pod, serviceName reporting-analytics, namespace, cluster domain) run past 64 characters, so the kubelet cannot make them the hostname and no pod starts. | ✅ | ❌ | – |
| pod-os-mismatch | A log agent's Pod sets spec.os.name: windows and no nodeSelector; the scheduler does not compare spec.os with nodes, so it lands on the Linux node, and the kubelet rejects it with PodOSNotSupported. | ✅ | ❌ | – |
| pod-pids-limit | The crawler starts a thread for each of 2,000 sites, and the kubelet allows a pod 1,024 processes and threads (podPidsLimit), so a thread cannot start and the app exits. | ✅ | ❌ | – |
| pod-security-restricted | The namespace enforces the restricted Pod Security level and the pods do not meet it. | ✅ | ✅ | – |
| port-in-use | A sidecar listens on the same port as the app in the same pod, so it exits with address in use. | ✅ | ❌ | – |
| postgres-18-old-data-path | The db Deployment runs PostgreSQL 18 with its volume mounted at /var/lib/postgresql/data, where images before 18 kept their data; the 18 image keeps it under /var/lib/postgresql/18/docker and refuses to start with a volume at the old path. | ✅ | ❌ | – |
| postgres-data-from-older-major | The db Deployment runs PostgreSQL 18 on a data directory that PostgreSQL 17 made (PG_VERSION 17, as an image upgrade without pg_upgrade leaves it), so the server refuses the data files and exits. | ✅ | ❌ | – |
| postgres-init-script-default-role | The db Deployment's PostgreSQL makes shop its superuser (POSTGRES_USER), and its init script runs psql with no --username, so it logs in as psql's default role postgres, which the image never created; the script fails and the server exits before it starts. | ✅ | ❌ | – |
| poststart-hook-fails | A postStart hook runs a script that is not in the image, so the kubelet kills the container each time it starts. | ✅ | ❌ | – |
| preempted-by-higher-priority | The node advertises one kd.example.com/slot; Deployment web holds it, and a minute later Deployment train, of PriorityClass kd-faults-preempt-high, asks for it, so the scheduler preempts web's pod and its replacement waits for a slot. | ✅ | ❌ | – |
| prestop-outlasts-grace | A web server's preStop hook sleeps 45 seconds to let load balancers drain, but the pod keeps the default 30-second grace period, which includes the hook; on every rollout the kubelet kills the server before it gets SIGTERM. | ✅ | ❌ | – |
| priorityclass-missing | Pods name a PriorityClass that does not exist, so none is created. | ✅ | ☑️ | – |
| priorityclass-name-swapped | The checkout pods name priorityClassName kd-faults-buisness-critical; the cluster's PriorityClass is kd-faults-business-critical, so admission refuses every pod and the ReplicaSet creates none. | ✅ | ❌ | – |
| probe-command-missing | A liveness probe runs curl, which the busybox image does not have, so every probe errors and the kubelet ignores it: the container runs with a liveness check that checks nothing. | ✅ | ❌ | – |
| probe-command-one-string | A readiness probe has its command line as one item, "cat /tmp/ready", so the kubelet looks for a program with that whole name, every probe errors, and the pod never becomes ready. | ✅ | ❌ | – |
| probe-grpc-on-http | A service that answers plain HTTP on port 8080 gets a gRPC readiness probe on that port, copied from a gRPC service's chart; nothing there speaks gRPC, so the probe never passes and the pod never becomes ready. | ✅ | ❌ | – |
| probe-host-localhost | A web server answers on port 8080, and its readiness probe sets host: 127.0.0.1; the kubelet connects to its own node's loopback, where nothing listens, so the pod never becomes ready. | ✅ | ❌ | – |
| probe-https-on-http | A web server answers plain HTTP on port 8080, and its readiness probe uses scheme HTTPS, so the probe never passes and the pod never becomes ready. | ✅ | ❌ | – |
| probe-needs-credentials | The app puts every path behind basic auth, the health path included; the kubelet's readiness probe sends no credentials and is answered 401, so the pod never becomes ready. | ✅ | ❌ | – |
| probe-port-differs-from-app | The web Deployment's server listens on port 8000, as its log says, while its containerPort and readiness probe still say 8080, so the probe is refused and the pod never becomes ready. | ✅ | ❌ | – |
| probe-port-name-missing | A readiness probe names port health, but the container declares only a port named http, so the kubelet cannot run the probe and the pod never becomes ready. | ✅ | ☑️ | – |
| probe-udp-port | The syslog receiver listens on UDP port 5514, and its readiness probe checks that port with tcpSocket, so the probe is refused and the pod never becomes ready. | ✅ | ❌ | – |
| prom-alertmanager-missing | Prometheus team is told to send its alerts to Service alertmanager-main of its own namespace, port web, and the namespace has no such Service, so the alerts its rules fire reach no Alertmanager and nobody is paged. | ✅ | ❌ | – |
| prom-annotations-only | Deployment web's pods ask to be scraped with the prometheus.io/scrape annotations, and the cluster's Prometheus is run by the Prometheus Operator, which configures scraping from ServiceMonitors and PodMonitors and reads no annotations; no monitor selects the pods, so their metrics are not scraped. | ✅ | ❌ | – |
| prom-basic-auth-secret-missing | ServiceMonitor web's endpoint signs in with the username and password of Secret metrics-auth, and the namespace's Secret is metrics-basic-auth, so the operator leaves the whole monitor out of Prometheus's configuration and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-extra-config-secret-missing | Prometheus team appends hand-written scrape configuration from key jobs.yaml of Secret extra-scrape-configs, and the namespace has no such Secret, so the operator cannot build the Prometheus's configuration and never creates its pods. | ✅ | ❌ | – |
| prom-matchnames-stale | ServiceMonitor web was copied from the staging namespace with its namespaceSelector, which names only staging; a monitor with matchNames looks in those namespaces and no longer in its own, so Service web beside it is not selected and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-monitor-label-missing | ServiceMonitor web carries no release label, and the cluster's Prometheus picks up only ServiceMonitors labelled release: kd, so Deployment web's metrics are not scraped though the monitor, the Service and the pods are all in order. | ✅ | ❌ | – |
| prom-namespace-not-labelled | ServiceMonitor web has the label the cluster's Prometheus asks for, but its namespace lacks the label monitoring: enabled, and the Prometheus looks for ServiceMonitors only in namespaces that carry it, so Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-podmonitor-label-wrong | PodMonitor worker is labelled release: prometheus, as the chart it was copied from had it, and the cluster's Prometheus picks up only PodMonitors labelled release: kd, so Deployment worker's metrics are not scraped. | ✅ | ❌ | – |
| prom-podmonitor-port-undeclared | PodMonitor worker scrapes the port named metrics, and Deployment worker's container declares no ports at all though it listens on 8080; Prometheus finds a pod's ports from what its containers declare, so it has no port of that name to scrape. | ✅ | ❌ | – |
| prom-podmonitor-selects-nothing | PodMonitor worker selects pods labelled app.kubernetes.io/name: worker, and Deployment worker's pods are labelled app: worker, so the monitor selects no pod and worker's metrics are not scraped. | ✅ | ❌ | – |
| prom-port-container-name | ServiceMonitor web's endpoint names port metrics, which is the name of the container's port; Service web calls its port http, and a ServiceMonitor's port is the Service port's name, so Prometheus keeps none of the Service's endpoints and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-port-number | ServiceMonitor web's endpoint says port: "8080", but the field takes the name of the Service's port, and Service web's port 8080 is named http-metrics, so Prometheus keeps none of the Service's endpoints and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-port-unnamed | ServiceMonitor web's endpoint names port metrics, and Service web's only port has no name, so there is no port of that name to keep and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-rbac-no-endpoints | The Role that lets Prometheus's ServiceAccount into the namespace grants Services and pods but not Endpoints, which is what Prometheus reads to find a Service's pods, so its discovery for ServiceMonitor web is refused and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-rbac-role-missing | ServiceMonitor web is picked up by the cluster's Prometheus, but nothing in the namespace lets Prometheus's ServiceAccount (prometheus-k8s of namespace monitoring) list its Services, Endpoints and pods, so Prometheus's discovery is refused and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-relabel-bad-regex | ServiceMonitor web's endpoint drops series with a metricRelabelings rule whose regex has an unclosed group, so the operator rejects the monitor and leaves it out of Prometheus's configuration; Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-rule-bad-expression | PrometheusRule web-alerts holds an alert whose expression has an opening parenthesis that is never closed. No webhook checks rules in this cluster, so the API server stored it; the operator cannot load it, and none of the object's alerts is evaluated. | ✅ | ❌ | – |
| prom-rule-label-missing | PrometheusRule web-alerts carries no release label, and the cluster's Prometheus loads only PrometheusRules labelled release: kd, so the WebDown alert is never evaluated and can never fire. | ✅ | ❌ | – |
| prom-rule-namespace-not-labelled | PrometheusRule web-alerts has the label the cluster's Prometheus asks for, but its namespace lacks the label monitoring: enabled, and the Prometheus loads rules only from namespaces that carry it, so the WebDown alert is never evaluated. | ✅ | ❌ | – |
| prom-rule-template-error | PrometheusRule web-alerts holds an alert whose summary annotation calls the template function humanizePercent, which does not exist (it is humanizePercentage). No webhook checks rules in this cluster, so the API server stored it; the operator cannot load it, and none of the object's alerts is evaluated. | ✅ | ❌ | – |
| prom-scrape-behind-policy | NetworkPolicy web-clients admits to Deployment web's pods only the pods of their own namespace. Prometheus scrapes from namespace monitoring, so its scrapes of ServiceMonitor web's targets are dropped and time out. | ✅ | ❌ | – |
| prom-scrape-class-unknown | ServiceMonitor web names the scrape class istio-mtls, as on the cluster it was written for, and the Prometheus that picks it up defines no scrape class of that name, so the operator leaves the monitor out of Prometheus's configuration and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-selector-extra-label | ServiceMonitor web selects Services labelled app: web and tier: frontend; Service web is labelled app: web only, so the monitor selects nothing and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| prom-selector-pod-labels | ServiceMonitor web selects app: web, which is the label of Deployment web's pods; Service web itself carries no labels, and a ServiceMonitor selects Services by the Service's own labels, so it selects nothing and web's metrics are not scraped. | ✅ | ❌ | – |
| prom-token-key-missing | ServiceMonitor web's endpoint reads its bearer token from key token of Secret metrics-token, and the Secret holds the token under key bearer, so the operator leaves the whole monitor out of Prometheus's configuration and Deployment web's metrics are not scraped. | ✅ | ❌ | – |
| proxy-for-cluster-service | The app's env sends HTTP through proxy.corp.example and its no_proxy lists .svc, which does not cover the bare name api it calls, so the request for Service api goes to the proxy, whose name does not resolve, and the app exits. | ✅ | ❌ | – |
| pull-secret-from-serviceaccount | The web pods run as ServiceAccount web, whose imagePullSecrets name ghcr-creds, a Secret that does not exist; the Deployment names no pull secret, and the API server copies the ServiceAccount's into each pod, so the private image is pulled without credentials. | ✅ | ❌ | – |
| pull-secret-missing | A private image is pulled with an imagePullSecret that does not exist. | ✅ | ❌ | – |
| pull-secret-name-near | The web Deployment pulls its private image with imagePullSecret ghcr-cred; the namespace's registry Secret is ghcr-creds, so the registry sees no credentials. | ✅ | ❌ | – |
| pull-secret-wrong-type | A private image is pulled with an imagePullSecret of type Opaque, which the kubelet ignores. | ✅ | ❌ | – |
| pv-access-mode-mismatch | A claim asks for ReadWriteMany from hand-made volumes of class nfs, and the only such PersistentVolume offers ReadWriteOnce, so the claim stays Pending and the pods that share it never start. | ✅ | ❌ | – |
| pv-released | A PersistentVolume kept by reclaim policy Retain still carries the reference to its deleted claim, so it is Released and the new claim that fits it stays Pending. | ✅ | ❌ | – |
| pv-reserved-elsewhere | A claim names a PersistentVolume that is reserved for another claim, so it stays Pending with no event, and the database that mounts it never starts. | ✅ | ❌ | – |
| pv-too-small | A claim asks for 5Gi from hand-made volumes of class manual, and the only such PersistentVolume holds 1Gi, so the claim stays Pending and the database that mounts it never starts. | ✅ | ❌ | – |
| pvc-access-mode | A claim asks for ReadWriteMany from kind's default StorageClass, whose node-local provisioner supports only ReadWriteOnce. | ✅ | ❌ | – |
| pvc-deleted-in-use | A clean-up Job deletes claim data while the database still uses it, then restarts the database; the new pod needs a claim that is being deleted, so it is never scheduled. | ✅ | ❌ | – |
| pvc-local-path-bound-at-once | StorageClass kd-local-now makes volumes on a node's own disk and has volumeBindingMode Immediate, so claim media is to be provisioned before a pod says which node, and the provisioner refuses: no node was specified. | ✅ | ❌ | – |
| pvc-lost | A claim copied from another cluster still carries its volumeName and bind annotation, and no such PersistentVolume exists here, so the claim is Lost and the database that mounts it is never scheduled. | ✅ | ❌ | – |
| pvc-missing-storageclass | A claim asks for a StorageClass that does not exist, and the pod waits for it. | ✅ | ☑️ | – |
| pvc-provisioner-not-installed | Claim uploads asks StorageClass kd-ebs, whose provisioner is ebs.csi.example.com, and no such driver runs in the cluster, so nothing creates the volume and the pod that mounts it stays Pending. | ✅ | ❌ | – |
| pvc-selector-dynamic | Claim data has a selector, tier=fast, and asks StorageClass standard, whose provisioner does not provision for a claim with a selector, so the claim stays Pending. | ✅ | ❌ | – |
| python-module-removed | The worker Deployment imports an installed package, legacyver, that imports distutils, which Python 3.12 removed from the standard library; the image runs Python 3.14, so it exits with ModuleNotFoundError. | ✅ | ❌ | – |
| python-older-than-code | The app imports StrEnum, which Python 3.11 added to enum, and its image runs Python 3.10, so the import fails and the app exits. | ✅ | ❌ | – |
| quota-exceeded | A ResourceQuota allows one pod and the Deployment wants three. | ✅ | ✅ | – |
| quota-requires-limits | A ResourceQuota limits limits.memory in the namespace and a Deployment sets requests only, so the API server refuses its pods for having no memory limit, though the quota is unused. | ✅ | ☑️ | – |
| rabbitmq-queue-missing | The worker consumes from queue incoming in RabbitMQ's vhost orders and only checks that it is there, and nothing has declared it, so the broker closes the channel with NOT_FOUND and the worker exits. | ✅ | ❌ | – |
| rabbitmq-queue-of-another-type | Queue incoming exists in RabbitMQ as a classic queue, and the worker declares it as a quorum queue, which the broker refuses, since a declaration must match the queue it names; the worker exits. | ✅ | ❌ | – |
| rabbitmq-vhost-refused | RabbitMQ lets user shop log in and gives it permissions in vhost orders only, and the worker opens vhost billing, so the broker refuses the connection and the worker exits. | ✅ | ❌ | – |
| rbac-all-namespaces | Role pod-reader, bound by a RoleBinding, lets the app list and watch pods in its own namespace, and the app watches the pods of all namespaces, a request at the cluster scope that only a ClusterRoleBinding grants. | ✅ | ❌ | – |
| rbac-clusterrole-rolebinding | ClusterRole node-reader, which allows reading nodes, is bound with a RoleBinding, which grants its rules only within the namespace; nodes belong to no namespace, so the API server refuses the tool. | ✅ | ❌ | – |
| rbac-nothing-granted | The inventory app lists the namespace's pods as ServiceAccount inventory, and no Role or ClusterRole is bound to that account, so the API server refuses the list. | ✅ | ❌ | – |
| rbac-other-namespace | RoleBinding app-settings-reader grants the app list and watch on ConfigMaps in its own namespace, and the app is configured to watch namespace default, where nothing grants it, so the API server refuses it. | ✅ | ❌ | – |
| rbac-other-serviceaccount | Role read-configmaps is bound to ServiceAccount config-reader, and the settings loader sets no serviceAccountName, so it runs as default and the API server refuses its watch. | ✅ | ❌ | – |
| rbac-resource-singular | Role settings-reader grants get, list and watch on "configmap", but the resource is named configmaps (lower case and plural), so the rule never matches and the API server refuses the watcher. | ✅ | ❌ | – |
| rbac-resourcenames-list | Role settings-reader grants get, list and watch on the ConfigMap named settings only (resourceNames), and the app lists and watches the namespace's ConfigMaps, which names no object, so the API server refuses it. | ✅ | ❌ | – |
| rbac-subresource-log | Role pod-reader grants get and list on pods but not pods/log, and the log shipper follows the web pods' logs, so the API server refuses it. | ✅ | ❌ | – |
| rbac-verb-missing | Role settings-reader grants get and list on configmaps but not watch, and the app follows its ConfigMaps with a watch, so the API server refuses it after the first list. | ✅ | ❌ | – |
| rbac-wrong-api-group | Role deployment-reader grants get, list and watch on deployments in the core group "", but Deployments are in API group apps, so the rule never matches and the API server refuses the watcher. | ✅ | ❌ | – |
| readiness-failing | The readiness probe asks for a path the server does not have, so the pods never get traffic. | ✅ | ☑️ | – |
| readiness-gate-unset | A Deployment's pods have a readiness gate that no controller in the cluster sets, so they run with every container ready but never become Ready, and their Service has no endpoints. | ✅ | ❌ | – |
| readiness-initial-delay | A web server is up in a second, but its readiness probe waits initialDelaySeconds: 3600 before its first check, set for a slow start; the pod stays not ready and gets no traffic for an hour after every start. | ✅ | ❌ | – |
| readiness-probe-timeout | The readiness probe runs a health check that takes about three seconds, and it gives up after its default timeoutSeconds of 1, so the pod never becomes ready. | ✅ | ☑️ | – |
| readonly-root-filesystem | A container with a read-only root filesystem creates a directory in it at start and exits. | ✅ | ❌ | – |
| redis-cluster-never-created | The namespace's Redis runs with --cluster-enabled yes and was never joined into a cluster (no redis-cli --cluster create), so no node serves a hash slot; the api Deployment's first write is refused with CLUSTERDOWN and the app exits. | ✅ | ❌ | – |
| redis-out-of-memory | The namespace's Redis runs with --maxmemory 2mb and the default noeviction policy; the api Deployment writes to it until it is full, Redis refuses the next write (OOM command not allowed), and the app exits. | ✅ | ❌ | – |
| redis-snapshot-fails | The namespace's Redis saves a snapshot every second after a write, to /data, which it mounts read-only; the save fails, Redis stops taking writes (MISCONF), and the api Deployment exits on its next write. | ✅ | ❌ | – |
| redis-write-to-replica | The api writes to Service redis-replicas, which serves the namespace's Redis replica, and a replica takes no writes; Service redis-master serves the primary. | ✅ | ❌ | – |
| registry-answers-503 | The registry that holds the web Deployment's image is up and answers every request for a manifest with 503 Service Unavailable, as one whose storage is down does, so the image cannot be pulled. | ✅ | ❌ | – |
| resize-infeasible | A Job resizes the running batch pod in place to 64 CPUs, more than its node has, and the API server refuses the resize, so the Job fails. | ☑️ | ❌ | – |
| rolebinding-role-missing | A RoleBinding grants Role config-reader to the app ServiceAccount, but the Role in the namespace is named configmap-reader, so the binding grants nothing and the API server answers the worker with 403. | ✅ | ❌ | – |
| rolebinding-role-name-near | A RoleBinding grants Role configmaps-reader to the app ServiceAccount; the namespace's Role is configmap-reader, so the binding grants nothing and the API server answers the worker with 403. | ✅ | ❌ | – |
| rolebinding-subject-missing | A RoleBinding grants its Role to ServiceAccount apps, which does not exist; the worker runs as app, which no binding names, so the API server answers it with 403. | ✅ | ❌ | – |
| rollout-blocked-by-anti-affinity | Deployment web's pods may not share a node (required anti-affinity), the cluster has one node and the old pod is on it, and the rolling update will not remove that pod until a new one is ready, so the new pod is never placed and the rollout hangs. | ✅ | ❌ | – |
| rollout-blocked-by-host-port | Deployment web's one pod holds host port 18080, and its rolling update will not remove that pod until a new one is ready, while the new pod cannot be placed until the port is free, so the rollout hangs. | ✅ | ❌ | – |
| rollout-blocked-by-rwop-claim | Deployment web's one pod mounts a ReadWriteOncePod claim, and its rolling update will not remove that pod until a new one is ready, while the scheduler will not place the new pod while another pod uses the claim, so the rollout hangs. | ✅ | ❌ | – |
| rollout-deadline-short | Deployment api allows a rollout 10 seconds without progress, and its readiness probe waits 30 before its first check, so every rollout is reported as failed though the pod comes up fine. | ✅ | ❌ | – |
| ruby-not-the-gemfiles | The app's Gemfile asks for Ruby 3.3.6 and the image runs Ruby 3.4.13, so Bundler refuses to run the app. | ✅ | ❌ | – |
| run-as-unknown-uid | The pod runs as user 10001, which busybox has no /etc/passwd entry for, and the app looks up its user name and exits. | ✅ | ❌ | – |
| runasnonroot-root-image | The pod requires a non-root user and the image runs as root, so the container is never created. | ✅ | ✅ | – |
| runtimeclass-handler-missing | A Deployment runs with RuntimeClass kd-nvidia, whose handler nvidia exists on GPU nodes only; the kind node's containerd has no such runtime, so the pod's sandbox is never created. | ✅ | ☑️ | – |
| runtimeclass-missing | A Deployment's pods name a RuntimeClass the cluster does not have, so admission rejects every pod and none is created. | ✅ | ✅ | – |
| runtimeclass-name-near | The web pods name runtimeClassName kd-faults-kata-container; the cluster's RuntimeClass is kd-faults-kata-containers, so admission refuses every pod and the ReplicaSet creates none. | ✅ | ❌ | – |
| runtimeclass-node-selector | The scanner runs under RuntimeClass kd-faults-sandboxed, whose scheduling.nodeSelector sandbox.example.com/runtime=gvisor is merged into its pods, and no node has that label. | ✅ | ❌ | – |
| rwo-claim-shared | A Deployment scaled to two replicas mounts one ReadWriteOnce claim for uploads; on kind's single node both start, but on a cluster with more nodes the replica placed elsewhere cannot attach the volume (Multi-Attach) and never starts. | ✅ | ❌ | – |
| rwop-claim-in-use | Two replicas mount one ReadWriteOncePod claim: the first runs, and the scheduler keeps the second Pending because only one pod may use the claim. | ✅ | ❌ | – |
| scheduling-gate | A Deployment's pods carry a scheduling gate that no controller removes, so they stay Pending with no events and no error. | ✅ | ❌ | – |
| script-crlf-line-endings | The worker runs start.sh from ConfigMap worker-scripts, which was saved with Windows line endings, so the shell reads cd /tmp with a carriage return and the script fails. | ✅ | ❌ | – |
| script-interpreter-missing | A start script from a ConfigMap begins with #!/bin/bash, and the image has only sh, so the kernel cannot run the script though the file is there. | ✅ | ❌ | – |
| script-not-executable | A container runs a script from a ConfigMap volume that sets no defaultMode, so the file is 0644 and the runtime cannot execute it. | ✅ | ❌ | – |
| script-not-found | The web Deployment runs python3 manage.py runserver with no workingDir; the python image's working directory is /, where there is no manage.py, so python exits at once saying it cannot open the file. | ✅ | ❌ | – |
| seccomp-profile-missing | A Deployment hardens its container with a Localhost seccomp profile, profiles/kd-hardened.json, that was never installed on the node, so containerd cannot create the container. | ✅ | ☑️ | – |
| secret-key-case | Deployment api reads key DB_PASSWORD from Secret db, written the way the variable is named; the Secret, made with --from-file, has key db-password, so the container is never created. | ✅ | ❌ | – |
| secret-key-mode-open | The deploy key comes from a Secret volume with no defaultMode, so the file is 0644, and the app refuses a private key others may read. | ✅ | ❌ | – |
| secret-mode-decimal | The deploy key's Secret volume sets defaultMode: 400, meant as 0400; without the leading zero YAML reads the decimal number 400, which is mode 0620, so the group may write the key and the app refuses it. | ✅ | ❌ | – |
| secret-mode-unreadable | A container that runs as user 1000 reads a Secret volume mounted with defaultMode 0400, so its files are readable by root only and it exits. | ✅ | ❌ | – |
| server-certificate-encoded-twice | Secret web-tls holds its certificate base64-encoded twice, so the file the server reads is base64 text, not PEM, and the server exits when it loads it. | ✅ | ❌ | – |
| service-ip-hardcoded | The api connects to the database at 10.96.0.201, set in DB_HOST, and Service db has another cluster IP, so the connection fails and the api exits. | ✅ | ❌ | – |
| service-link-env-collision | A worker keeps its cache port in CACHE_PORT, and a Service named cache makes the kubelet set CACHE_PORT=tcp://IP:6379 in every container of the namespace, so the worker gets an address where it expects a port number. | ✅ | ❌ | – |
| service-name-typo-in-env | The api connects to DB_HOST=postgress; the namespace's Service is postgres, so the name does not resolve and the api exits. | ✅ | ❌ | – |
| service-no-endpoints | A Service without a selector, meant for endpoints managed by hand, has none, so connections to it fail. | ✅ | ❌ | – |
| service-port-name | A Service's targetPort names a port the container does not declare. | ✅ | ❌ | – |
| service-port-not-exposed | A client calls Service web on 8080, the pods' own port; the Service listens on 80 and forwards to 8080, and its cluster IP answers on no other port, so the connection fails though the pods are healthy. | ✅ | ❌ | – |
| service-protocol-mismatch | A log collector listens for syslog on 5140/UDP, and its Service lists port 5140 without a protocol, which means TCP; Kubernetes forwards only TCP for it, so the UDP messages senders send to the Service never arrive. | ✅ | ❌ | – |
| service-refused | An app connects to Service db, whose Deployment is scaled to 0, so the connection is refused and the app exits. | ✅ | ❌ | – |
| service-selector-mismatch | A Service selects app=web while its pods are labelled app=webapp. | ✅ | ✅ | – |
| service-selects-deployment-labels | Service api selects app=api, the labels on Deployment api itself, while its pods carry app=api-server, so the Service selects no pod. | ✅ | ❌ | – |
| service-selects-other-workload | A queue worker shares the label app=shop with the web server, and the Service selects on that label alone with a numeric targetPort; the worker's pod becomes an endpoint too, so a share of requests reach a pod that serves nothing on 8080. | ✅ | ❌ | – |
| service-selects-pod-template-hash | Service web selects app=web and pod-template-hash=5d9f7c6b8d, copied from a pod of an earlier rollout; the pods of the current ReplicaSet carry another hash, so the Service selects no pod. | ✅ | ❌ | – |
| service-target-port-name-swapped | Service web's targetPort is the name htpp, and the pods' port is named http, so the Service has no endpoints though its pod is ready. | ✅ | ❌ | – |
| service-target-port-not-listening | A server listens on 8080 while its pod spec declares port 80 and its Service targets 80; with no readiness probe the pod is Ready, so the Service forwards clients to a port where nothing listens and they are refused. | ✅ | ❌ | – |
| service-wrong-target-port | A Service sends traffic to port 80, but the container listens on 8080. | ✅ | ❌ | – |
| serviceaccount-name-near | The web pods name serviceAccountName web-serviceaccount; the namespace's ServiceAccount is web-service-account, so the ReplicaSet cannot create a single pod. | ✅ | ❌ | – |
| serviceaccount-token-secret-missing | The pod mounts Secret builder-token, the token Secret that Kubernetes made for every ServiceAccount until 1.24 and makes no longer, so the volume cannot be mounted and the pod never starts. | ✅ | ❌ | – |
| shell-nothing-to-do | The toolbox Deployment runs busybox with no command; its default is sh, which with no terminal exits 0 at once, so the pod restarts for ever. | ✅ | ❌ | – |
| shm-too-small | The trainer stages a 128 MiB batch in /dev/shm, and nothing is mounted there, so it is the runtime's 64 MiB and the write fails. | ✅ | ❌ | – |
| sidecar-startup-probe | The proxy sidecar's startup probe checks port 15021, which it never opens, so the kubelet keeps restarting it and the web container, which starts only after the sidecar has, never starts. | ✅ | ❌ | – |
| spread-min-domains | The Deployment spreads two replicas over kubernetes.io/hostname with minDomains 3, and kind has one node, so the scheduler lets that node hold one replica and the second stays Pending. | ✅ | ❌ | – |
| spread-zone-label-missing | The Deployment spreads its pods over topology.kubernetes.io/zone with whenUnsatisfiable DoNotSchedule, and kind's node has no zone label, so the scheduler rejects it and the pods stay Pending. | ✅ | ❌ | – |
| statefulset-claim-quota | A ResourceQuota allows 100 MiB of storage and the StatefulSet's volumeClaimTemplate asks for 1 GiB, so its first claim, and so its first pod, is never created. | ✅ | ☑️ | – |
| statefulset-first-pod-unready | A three-replica StatefulSet's first pod never passes its readiness probe, so the StatefulSet never creates the other two. | ✅ | ❌ | – |
| statefulset-fix-not-applied | StatefulSet db's first template had a mistyped flag, so db-0 crash-loops; the template was then corrected, and the StatefulSet, which does nothing while a pod is not Ready, never replaces db-0 with it. | ✅ | ❌ | – |
| statefulset-missing-service | A StatefulSet names a governing Service that does not exist, so its pods have no DNS names. | ✅ | ✅ | – |
| statefulset-name-too-long | StatefulSet recommendations-feature-store-online-serving-cache-replica has a name of 58 characters; the controller adds a revision hash to it for a label on each pod, and a label may have 63, so the API server refuses every pod it creates. | ✅ | ❌ | – |
| statefulset-ondelete | A Job raises the cache size in StatefulSet cache, whose updateStrategy is OnDelete, so both pods keep the old setting until someone deletes them. | ✅ | ❌ | – |
| statefulset-partition | A Job raises the cache size in StatefulSet cache, whose rolling update has partition 2, left from a canary, so neither of its two pods gets the change. | ✅ | ❌ | – |
| statefulset-peer-dns | Each quorum member finds its peers by name before it becomes ready, and headless Service quorum publishes ready pods only, so no member ever resolves another. | ✅ | ❌ | – |
| statefulset-service-selects-others | StatefulSet db's governing Service db is headless but selects app=database, while the StatefulSet's pods carry app=db, so the pods get no DNS names and db-0.db does not resolve for their peers. | ✅ | ❌ | – |
| storageclass-name-typo | The claim asks for StorageClass standart; the cluster's class is standard, so no volume is provisioned and the pod waits for it. | ✅ | ❌ | – |
| subdomain-no-headless-service | An Indexed Job's two workers set subdomain: workers and look each other up as train-0.workers and train-1.workers, but there is no headless Service named workers, so the names never resolve and each worker exits. | ☑️ | ❌ | – |
| subpath-key-missing | A container mounts config.yaml from its ConfigMap with subPath, but the ConfigMap's key is config.yml; the kubelet makes an empty directory in its place, and the app exits reading it. | ✅ | ❌ | – |
| subpath-onto-file | A container mounts a ConfigMap key over /etc/group with subPath, but the key is not in the ConfigMap; the kubelet makes a directory in its place, and the runtime cannot mount a directory onto the image's file. | ✅ | ❌ | – |
| subpathexpr-variable-missing | Container web mounts its log directory at subPathExpr $(POD_NAME), and its env defines the pod's name as POD, so the kubelet cannot work out the path and never creates the container. | ✅ | ❌ | – |
| sysctl-forbidden | A Redis pod sets the sysctl net.core.somaxconn, which the kubelet does not allow by default, so it rejects the pod with SysctlForbidden and the pod never runs. | ✅ | ❌ | – |
| sysctl-value-invalid | The web Deployment sets the safe sysctl net.ipv4.ip_local_port_range to 1024-65535, with a hyphen where the kernel wants a space, so the kernel refuses the value and the pod's sandbox is never created. | ✅ | ☑️ | – |
| time-zone-name-unknown-python | The billing app opens its day in the time zone Asia/Bombay, which is no zone (India's is Asia/Kolkata); Python's zoneinfo says No time zone found, the words it also uses when an image has no time zone database, and this image has one. | ✅ | ❌ | – |
| time-zone-name-unknown | The scheduler reads its time zone from APP_TIMEZONE, which is Asia/Bangalore, and the time zone database has no zone of that name: India's is Asia/Kolkata. | ✅ | ❌ | – |
| tls-certificate-expired | Service api serves a certificate whose last day was 1 January 2025, so the app that calls it, which trusts the certificate, refuses it and exits. | ✅ | ❌ | – |
| tls-certificate-other-name | Service api's certificate names only api.kd-tls-certificate-other-name.svc.cluster.local, and the app, which trusts it, calls https://api:8443, a name the certificate does not cover, so the handshake fails and the app exits. | ✅ | ❌ | – |
| tls-client-certificate-required | Service api asks every client for a certificate (mutual TLS), and the app, which trusts the server, presents none, so the server ends the connection and the app exits. | ✅ | ❌ | – |
| tls-self-signed | Service api serves TLS with a certificate it issued to itself, and the app that calls it trusts only the authorities in its image, so the handshake fails and the app exits. | ✅ | ❌ | – |
| tls-to-plain-port | The app calls https://api:8080, and Service api's port 8080 serves plain HTTP, so the app's TLS handshake reads an HTTP response and the app exits. | ✅ | ❌ | – |
| token-not-mounted | A controller reads its ServiceAccount token at start, but its ServiceAccount turns token automounting off, so the token is never mounted and the container exits. | ✅ | ❌ | – |
| token-wrong-audience | The sync pod calls the API server with the ServiceAccount token it projects for Vault (audience vault), and the API server refuses it with 401 Unauthorized. | ✅ | ❌ | – |
| volume-filesystem-as-device | The indexer lists claim index under volumeDevices, as a raw device, and the claim's volumeMode is Filesystem (the default), so the kubelet refuses to set the volume up and the pod stays in ContainerCreating. | ✅ | ☑️ | – |
| volume-full | The app downloads 64 MiB into a memory-backed emptyDir whose sizeLimit is 16Mi, a tmpfs of that size, so the write finds no space left and the app exits. | ✅ | ❌ | – |
| volume-hides-command | A scratch volume is mounted at /bin, the directory that holds the container's command; the empty volume replaces everything the image has there, so /bin/sleep no longer exists and the container cannot start. | ✅ | ❌ | – |
| volume-hides-script | The container runs the web server script the image keeps at /usr/local/lib/python3.14/http/server.py, and an emptyDir mounted on that directory hides it, so python finds no file to run and exits. | ✅ | ❌ | – |
| volume-mounted-read-only | A container writes to a volume its mount sets readOnly: true, so it exits with read-only file system. | ✅ | ❌ | – |
| volume-nfs-server-unknown | The reports volume is an NFS share on nfs.corp.example.invalid, a server name that does not resolve on the node, so the mount fails and the pod stays in ContainerCreating. | ✅ | ☑️ | – |
| volume-permission-denied | A container that runs as user 1000 writes to a hostPath directory the kubelet created for root, so it exits with permission denied. | ✅ | ❌ | – |
| volume-pinned-to-a-gone-node | Claim ledger is bound to a local PersistentVolume whose nodeAffinity names node worker-3.corp.example, which has left the cluster, so no node can run the pod. | ✅ | ☑️ | – |
| webhook-certificate-untrusted | The image policy's webhook serves a certificate it signed itself, and its ValidatingWebhookConfiguration has no caBundle for it, so the API server does not trust the server, cannot ask it, and with failurePolicy Fail refuses every new pod it covers. | ✅ | ❌ | – |
| webhook-denies-pods | An admission webhook, images.policy.example.com, admits only images from registry.corp.example, and Deployment web runs one from Docker Hub, so the webhook denies every pod and none is created. | ✅ | ❌ | – |
| workdir-is-a-file | Deployment report sets workingDir to /bin/busybox, the program, not the directory that holds it; the runtime cannot create a working directory where the image has a file, so the container never starts. | ✅ | ❌ | – |

✅ named the root cause in its first finding · ☑️ named it, but not first · ❌ did not name it · ✅ quiet: nothing reported on a healthy namespace · ⚠️ N: N false alarms · – not run

False alarms:

- k8sgpt on kd-healthy-job-retried: Pod kd-healthy-job-retried/import-gvnsx: the termination reason is Error exitCode=1 container=import pod=import-gvnsx
- k8sgpt on kd-healthy-restricted: ConfigMap kd-healthy-restricted/kube-root-ca.crt: ConfigMap kube-root-ca.crt is not used by any pods in the namespace
- k8sgpt on kd-healthy-scaled-to-zero: ConfigMap kd-healthy-scaled-to-zero/kube-root-ca.crt: ConfigMap kube-root-ca.crt is not used by any pods in the namespace
- k8sgpt on kd-healthy-scaled-to-zero: Service kd-healthy-scaled-to-zero/batch-api: Service has no endpoints, expected label app=batch-api

Adding the healthy namespaces turned up four mistakes, three of them kube-diagnose's. On their first run it was
quiet on 24 of the 25: it reported a crash (KD110) on a Job that had completed, whose first pod had failed and whose
second did the work. Replaying the recordings through `--redact` found the second: a pod with a volume called `tls`
turned the Secret's key `tls.crt` into another, and the redacted snapshot said the Ingress has no certificate. The
MongoDB scenarios, whose server refused the runner's kernel until they moved to 8.3.17, then ran for the first time and
found the third: MongoDB's drivers log a sentence of their own when a transaction reaches a standalone server, and KD443
knew only the server's. The fourth was the suite's. The healthy KEDA namespace brought the Redis image to the node
early, so in keda-source-behind-policy Redis started before the node enforced the policy, KEDA kept the connection it
had made, and there was no fault to find; the run before this one counts that as a miss. Redis now opens its port after
the policy is in force.

In the run committed on 24 December two CronJob scenarios were named second, behind a vaguer finding (KD110). The namespaces were read seconds
after the schedule started a new run, and Kubernetes deleted an older failed pod after it was listed and before its log
was read. Such a run now joins the finding that explains it, and the recordings of both, replayed through the current
code, are named first.

In the run committed now five are named second. Two stay so, keda-hpa-added-later and dra-devices-all-in-use, whose
cluster has a second fault. The recordings of the other three, replayed through the current code, are named first.
resize-infeasible and subdomain-no-headless-service run a Job, and Kueue's webhook refused its first pod because it had
not heard of the Job yet, and let it through a second later; a refusal the Job has got past is no longer reported
(KD173). In cronjob-replace-never-finishes a pod of a replaced run was slow to stop, and that came before the schedule
which had replaced it.

The score moves a little from run to run, because a cluster does not fail the same way twice. The three full runs of 24
December named 380, 381 and 379. The 380 is the KEDA scenario above. The two misses of the
[third](https://github.com/sunilmehta-si/kube-diagnose/actions/runs/51554817920) were kube-diagnose's. In
redis-snapshot-fails the kubelet was replacing the crashed container and answered that its log file does not exist, and
that sentence was quoted as the app's; it is now recognised, and the log read again a moment later. In
mongo-replica-set-unreachable-members the driver said MongoNetworkError where it had said MongoServerSelectionError, and
the answer was a missing Service (KD121), not the replica set's member list (KD438).

The run committed now is of 1 January 2027, with 435 faults and 33 healthy namespaces, all named and all clean. The
29 faults it added are of programs and operators that ran for the first time here, and the
[first try](https://github.com/sunilmehta-si/kube-diagnose/actions/runs/53101733949) at 28 of them named 19. One miss was a wrong answer:
on an alpine image a Node.js addon built on a Mac was called an image for another CPU architecture (KD113, where KD408
is meant), since musl words it so. Gunicorn 27 never killed the worker that KD449 said it kills: it holds a worker to
its timeout only once the app has loaded, so that scenario became two. External Secrets Operator keeps the provider's
error out of its status and events, and KD421 sent the reader there. For the others the rule was right and repeated a
message where it could have named the cause: a sysctl's value, a variable in a subPathExpr, a name too long for a
label, a registry that answers 503, an issuer's missing kind. The ninth was the scenario's own fault: cert-manager does
not read a Secret without its label, which the restored one lacked. The [second try](https://github.com/sunilmehta-si/kube-diagnose/actions/runs/53103412082)
named all 28. Reading its answers, not its score, found one more: KD449 said the app had served requests, by a log
line about the request it never answered.

The run of 25 December had 406 faults and 30 healthy namespaces, all named and all clean. The
[full run before it](https://github.com/sunilmehta-si/kube-diagnose/actions/runs/51795946864) named 405. In
keda-hpa-added-later an HPA is added a moment after the ScaledObject, and KEDA's webhook then refuses every update
KEDA's own operator tries, its status among them. In that run the status had not been written before the HPA came, and
KD506 said the operator had never seen the object, though it had written events on it. The HPA is looked for first now
(KD501). It is still named second there, behind the HPA's own trouble: the cluster has no metrics server for it to read.

k8sgpt reports what each of its analyzers sees: the symptom where kube-diagnose names the cause behind it. For the crash
it said only that the last termination reason is Error (earlier runs added exit code 1), not that the log says
DATABASE_URL is not set; for the liveness probe on the wrong port it said only that the last termination reason is Error
(in other runs, having looked while the container was running between restarts, it reported nothing; it never says that
a probe kills the container, and k8sgpt-ai/k8sgpt#1941 proposes reporting the probe); for
the node selector it quoted the scheduler's message, not which label no node has; and for the deny-all NetworkPolicy its
default analyzers reported nothing (its NetworkPolicy analyzer is not on by default). The first run of this suite,
before a fix, caught kube-diagnose missing 4 of the 23: containers that had just exited, which the kubelet had not yet
marked as crash-looping. The first runs of the 0.2.0 scenarios caught two message forms the unit tests had not seen: a
postStart failure event that does not name the hook, and an eviction message that ends in a space. The 14 scenarios
added for 0.3.0 were named first, with the exact rule and object, on their first run. The 12 added for 0.4.0 caught
three things the unit tests had not: an exec probe whose command is not in the image errors without restarting the
container, so it checks nothing (KD129 was added for it); the kubelet writes a comma in its hostPath type check message;
and once the runtime reported an out-of-memory kill as exit 137 with reason Error. The 21 added for 0.5.0 were named
first, with the exact rule and object, on their first runs, and their recordings caught a gap in redaction: a namespace
inside a cluster DNS name, such as api.shop.svc.cluster.local in a container's command, was left in place. Of the 12
added for 0.6.0, 11 were named first, with the exact rule and object, on their first run; the twelfth, a pod rejected
for a sysctl, was named but the cause did not say the word the kubelet uses, allowlist. Their recordings also showed
that a Deployment whose pods the kubelet rejects piles up hundreds of failed pods in two minutes, so those scenarios use
a Pod and a Job instead. The 9 added for 0.7.0 were named first, with the exact rule and object, on their first run;
their recordings caught a gap in redaction: an EndpointSlice named for its Service got a pseudonym of its own, which hid
that it was the Service's. The 7 added for 0.8.0 were named first, with the exact rule and object, on their first run;
an eighth, an egress policy that allows only DNS, never broke anything on kind: its single node, which runs the API
server too, let the pod's connection through, so KD267 had unit tests and no scenario until a later cluster did stop it. The first run of the 10 added for
0.9.0 named 122 of 125: at 125 namespaces at once the kind node ran out of its 110 pod slots, so two scenarios showed
only a pod waiting for one (the suite's node now takes 250), and a memory limit of 512 bytes failed sooner than the unit
tests had it, when the kubelet could not write the service account token into a volume sized by that limit. The second
run named all 125 first. The 6 added for 0.10.0 were named first, with the exact rule and object, on their first run.
Their recordings caught another gap in redaction: 127.0.0.1 in a command was replaced like any other address, which hid
that the app listened on localhost only; loopback addresses are now left as they are. The 10 added for 0.11.0 were named
first, with the exact rule and object, on their first run. Reading that run showed the judge itself was wrong: k8sgpt
was credited for a namespace where it had reported only an unused ConfigMap, because the ConfigMap's path carries the
namespace's name and the name carries the keywords. The judge now takes the namespace's name out first; scored that way,
k8sgpt's earlier counts fall (the 0.10.0 run reads 32 of 131, not 48), and one of kube-diagnose's own did too: for a
claim a quota refuses it had said "cannot create pods" and never the claim, because Kubernetes 1.37 writes that event
with a capital letter the rule did not expect. The 19 added for 0.12.0 were named first, with the exact rule and object,
on their first run, but for one: a command with && and no shell, whose container the run caught just after it had
finished with code 0, a state that gave no finding for any workload. The suite by then ran for more than ten minutes,
and that showed two more gaps: past ten minutes the scheduler stops naming the claim a pod waits for and a Deployment
passes its progress deadline, and each changed what was said about a pending claim. One scenario passed four runs and
missed the fifth, through its own fault: its client made a single request, in the moment before the NetworkPolicy took
effect, and then sat idle; the clients of the policy scenarios now call every five seconds. A twentieth scenario, an
admission webhook whose Service does not exist, was taken out again: a webhook configuration belongs to no namespace,
and k8sgpt reported it in every namespace it scanned, the healthy one included, so one fault would have counted against
it 160 times. KD277 has a scenario now whose webhook runs with a certificate the API server does not trust, which
k8sgpt does not look at, and a test keeps a webhook without a Service out of the suite. The 21 added for 0.13.0 were named first, with the exact rule and object, on
their first run, but for three. Two had the right rule and object without the words of the root cause: the ConfigMap
mounted as a directory was not said to be mounted without subPath, and the HPA on extensions/v1beta1 was not told that
Deployments are served from apps/v1; both causes say so now. The third missed through its own fault: its server answered
three seconds after it began listening, not after each request, so later probes were answered at once; its health check
is a slow command now. An older scenario missed once, when the runtime reported its out-of-memory kill as Error and the
cause written for that case dropped the LimitRange that had set the limit. A twenty-second scenario, a claim with
storageClassName "" and no volume to bind, was taken out again: on the suite's one cluster, other scenarios' volumes
have no class either, and kube-diagnose named the nearest of them, a Released volume, which is what the cluster held. It
showed a gap all the same: the Service of the waiting pod was reported ahead of the claim, and is listed under it now.
Replaying the committed run showed one more: a container caught in PostStartHookError, between its hook's failure and
the back-off, which gave no finding.
The 20 added for 0.14.0 were named first, with the exact rule and object, on their first run, but for one: the pod that
runs as default while its permission is bound to another ServiceAccount had the right rule and object without the word
serviceAccountName, because the API server writes default into a pod that names no ServiceAccount, and the cause had
looked for the omission in the pod's own spec; it says now that a pod whose template names none runs as default. The
Gateway API scenarios (nineteen, with 0.15.0's two, 0.17.0's three, 0.18.0's three and 0.19.0's one) run with the API's CRDs installed and no controller, as the rules judge what the objects name;
k8sgpt's Gateway analyzers are not among its defaults, and it reported nothing for any of them but the two backend TLS
policies, where it said only that their CA ConfigMap is not used by any pods (a policy reads it, not a pod), and the
Gateway whose namespace has no pods, where it said the same of the namespace's kube-root-ca.crt.
The 18 added for 0.15.0 were named first, with the exact rule and object, on their first run. Two of them had first
stopped a run before any scenario was scored: their manifests still held a route from the template they were made from,
which kubectl refused, and the suite's test now fails on such a placeholder. The ten device-claim scenarios run with
no DRA driver: their DeviceClasses and ResourceSlices are made by hand, the scheduler allocates from those as it would
from a driver's, and in two it does, leaving the device to a kubelet with no plugin for it. In dra-devices-all-in-use that
is the first finding (KD326), and the devices that are all taken the second. k8sgpt said of each that the Deployment had
no replica available; where the scheduler had tried the pod it also quoted its message (cannot
allocate all claims for five, the missing device class for one), and for the claim and template that do not exist,
which the scheduler never tries, the claim a quota refused and the missing plugin, it said nothing more. Replaying the
runs after redaction caught two more: --redact replaced busybox with a pseudonym, which hid the base image KD315 reads,
and Docker Hub's official base images are kept now; and it left the pod's name in a claim that a message named before it
was made (POD-gpu-x7k2p), which is renamed with the pod now.
The 10 added for 0.16.0 caught four things on their first runs. A ValidatingAdmissionPolicy created with the Deployment
it should deny let the first pod through, as a new policy takes a moment to apply; the scenario now scales the
Deployment up once it is in force. kind's API server admits system-critical priority in any namespace, so KD380 is
tested on the message clusters that limit it give, and has no scenario. The CronJob controller sent no SawCompletedJob
for the runs it deleted; KD297 reads each failed run from the Job's own BackoffLimitExceeded event, which outlives the
Job, and redaction keeps a run named for its CronJob. And the API server now refuses an in-place resize the node cannot
hold outright, so the pod is never left with a pending one; KD247 explains the refusal in the client that asked. Before
that, the resize scenario's own Job lacked get on pods/resize, which kube-diagnose named (KD307).
The 18 added for 0.17.0 caught two things on their first run. The non-root container given a working directory under
/root started: runc enters the working directory as root before it switches to the container's user, so that fault
cannot happen on a node, and the scenario is now the one that does, a workingDir that is a file in the image, whose
runc message KD237 had not read. And the readiness probe that waits fifteen minutes had passed by the time the suite,
which now takes longer, reached it; kube-diagnose rightly named the Deployment's rollout deadline instead, and the probe
waits an hour now.
The 20 added for 0.18.0 caught one thing on their first run, and it was the suite: at 266 namespaces the kind node's
250 pods (all a /24 pod range holds) ran out, and three of the older scenarios' pods waited for a slot, which
kube-diagnose named (Too many pods) ahead of each planted fault. The node now has a /23 range and takes 500 pods. One
new scenario was rewritten before it ran, as the API would have refused it: a ServiceAccount name with an underscore
is not a name Kubernetes accepts, nor is a RuntimeClass name with a capital letter, which a unit test had used.
The 18 added for 0.19.0 were named first, with the exact rule and object, on their first runs, and one of them was
wrong all the same: the StatefulSet whose corrected template does not reach its crash-looping pod had no readiness
probe, so the pod counted as Ready for the moment it ran between crashes. The StatefulSet created its second pod in one
such moment, and in another it could have replaced both, which would have left the scenario with no fault. Its pod has
a probe now and is never Ready, and KD281 says the pod is not replaced while it is not Ready, where it had said never.
Replaying the committed run after redaction caught one more: KD281 read the pod's ordinal from its name, which
redaction replaces, and gave up; it reads the ordinal only where a partition makes it matter now.
The 5 added for 0.20.0 caught one thing on their first run, and it was the cluster's own storage: a claim written as
a clone of a claim that does not exist was expected to wait, and on kind it bound at once. The local-path provisioner
cannot copy volumes and does not refuse to; it ignores the data source and provisions an empty volume, whether or not
the source exists. That is a fault of its own, and a quieter one, so it has a rule (KD257) and the scenario is now the
clone that binds empty. The other new rules (a pod's identity in a cloud, a JVM's heap, a node at its limits) need
what a kind cluster does not have, and are held by unit tests on the messages. Reading how annotations are stored, for
the cloud rules, showed that `--redact` had let their values through, an owner's address or a role's ARN, and that a
password written into a variable or a URL survived it too; both are replaced now.
The 10 added for 0.22.0 caught one thing on their first run, and it was the collector: the server moved to port 8000
was named only as a failing readiness probe, because the log of a container that runs and is not ready was never
read, and that log is where the app says where it listens. It is read now. The rules for a service mesh, for
cert-manager and External Secrets, and for a server denied a port below 1024 need what a kind cluster does not have,
and are held by unit tests on their messages.
The 13 added for 0.23.0 caught one rule on their first run: PostgreSQL 18's notice about its new data path is longer
than the log lines the collector keeps, and KD417 matched only its first line; it reads the tail now. The same run
found two of the scenarios at fault, and one of their faults became a rule: an init script that logs in as role
postgres, which the image does not create when POSTGRES_USER names another, is KD445.
The 6 added for 0.24.0 were named on their first run, and the run caught an earlier scenario instead:
tls-client-certificate-required's app logged a connection reset, not the TLS alert, because the scenario's server
closed with the client's request unread and the kernel's reset can overtake the alert. Its server reads what the client
sent before closing now, as nginx and Go do.
The 15 added for 0.25.0, on a cluster that now runs Kueue, were named first, with the exact rule and object, on their
first run; k8sgpt named none of them. Installing Kueue showed two other things. k8sgpt, which had taken 0.07 seconds a
namespace, took 16.6 on every namespace once Kueue's admission webhooks were in the cluster, and the first full run was
cut off at 60 minutes with 131 scenarios done; the suite now runs k8sgpt on eight namespaces at a time, each run timed
by itself, and logs every scenario as it goes. And replaying the recordings through `--redact` showed a pod behind
Kueue's scheduling gate diagnosed as held by an unknown gate: Kueue's own pods are labelled app.kubernetes.io/name:
kueue, so "kueue" was replaced as a label value everywhere, the gate's name included. Names under the Kubernetes
project's domains are kept now. The scenario of a Job queued on a cluster without Kueue was retired, since the suite's
cluster has it. The rules for what happens after admission (KD479 to KD483: a deactivated Workload, eviction for pods
that are not ready, preemption, a pending admission check, a controller that is down) and KD484 need a second step, a
Kueue configuration that would change every other scenario, or a broken Kueue, and are held by unit tests.
The 20 added for 0.26.0, on a cluster that now runs KEDA as well, were named first, with the exact rule and object, on
their first run; k8sgpt named none of them. The rules were written from what KEDA v2.21.1 wrote in a recording run of
the scenarios, because what tells the faults apart is not in its messages: a TriggerAuthentication that does not
exist, a Secret that does not, a key the Secret lacks and a variable the container does not set all end as Redis's
"NOAUTH Authentication required", and the rules find which it is from what the trigger names. That run retired one
rule before it was written, for replica bounds that contradict each other, which KEDA's webhook refuses at admission,
and the scenario with an HPA of someone's making beside the ScaledObject: kind has no metrics server, so that HPA's
own finding comes first. KD501, KD502 and KD506 (an operator that never picked the object up, which needs a broken
KEDA) are held by unit tests. The first full run found two things that are not KEDA's. It landed on a slow runner and
was cut off at 60 minutes with 292 scenarios done, because the suite read every namespace twice, once to diagnose and
once to record; it reads once now and diagnoses the recording, and a full run takes 22 minutes. And on that machine
PostgreSQL took four seconds to initialise where it takes a sixth of one, long enough for the scenario's readiness
probe to ask for a database the entrypoint had not made yet. The server logged the refusal, and KD411 took that line
for the cause of what was the init script's failure (KD445); a refusal the image goes on to make good is passed over
now.
The 25 added for 0.27.0, on a cluster that now runs the Prometheus Operator and one Prometheus as well, were not all
named on their first run. The rules were written from a recording run, since the operator says little and in few
places: a ServiceMonitor it rejects gets an event that names the field, a PrometheusRule it rejects gets "invalid
rule" and no more, so KD522 finds the rule and the mistake itself, and a Prometheus that may not list a namespace says
so only in its own log, so KD518 reads what RBAC grants its ServiceAccount. That run also showed a fault of the
suite's own: the scenarios' web server answers without a Content-Type, which Prometheus 3 refuses, so every healthy
target was down, and the suite's Prometheus now reads such an answer as text. With the rules written, the first run of
the 25 named 22. The other three were undone by two scenarios that have a Prometheus of their own, as a team's would
be: the findings about a namespace no Prometheus looks in (KD511, KD521) named that Prometheus in place of the
cluster's, and its hand-written scrape jobs silenced the finding about scrape annotations (KD526) for every namespace
of the cluster. Both were faults of the rules, not of the scenarios, since real clusters have more than one Prometheus
too. The first full run then scored keda-source-namespace-missing a miss: its fault is a namespace that does not
exist, it had named monitoring, and that is where the suite's Prometheus lives now. It names another, and a test holds
scenarios of that kind to namespaces the suite does not make. That run took 46 minutes on a runner where every read
took twice as long, and the next took 24; the workflow's limit is 90 now. Replaying the recordings through `--redact`
found four more things. The operator keeps a Prometheus's rules in a ConfigMap whose keys are made of each rule's
namespace and name, which were left in the clear. "default" was replaced wherever it is written, because namespace
default carries its name as a label value, so the RoleBinding of a Prometheus that names no ServiceAccount no longer
granted it anything. The suite's Prometheus selects monitors by release: kd, which made kd a name to replace and
kd.example.com/slot, the resource of the preemption scenario, another resource in the scheduler's message than in the
pod's request. And an alerting rule's annotations were replaced whole, template and all, so the rule Prometheus
refuses for its template could no longer be found at fault. All four are fixed in the redaction.
The next 25 were written for rules that had only unit tests, and they are the reason to write such scenarios: on their
first run 16 of 24 were named. The unit tests held each rule to the message its author expected, and the cluster said
another. The scheduler words a volume pinned to another node differently now (KD154). Node.js reports the node's inotify
limit as EMFILE, which was taken for the container's own limit of open files (KD351), and prints the refusal of a low
port so far above the end of its output that the last 20 lines do not hold it (KD405). A claim's reminder that it waits
for a provisioner hid the provisioner's own error (KD152), and an image with a digest pushed a webhook's reason out of
the answer (KD173). Python says "No time zone found" for a name that is no zone as well as for an image without the
database, so Asia/Bangalore was answered with "install tzdata" (KD460 looks the name up now). Three scenarios were wrong
themselves. A claim cloned from a missing claim stayed Pending for its class's binding mode, a slim Python image has the
time zone database, and kubectl with a flag set ignored its pod's own configuration, so none failed for the reason it
gave. The first two were replaced and the third calls the API server from Node.js.
The scenarios around a model server and an object store came next, 17 of them, and a first run named 13 of 16. Current
releases of runc write "argument list too long" in the container's log and no longer in its start error (KD355). A
container that failed and started again between the two reads had an empty log, so its crash came without a reason; the
log of the run before is read now. And the cause of KD463 did not say that Git LFS's file is a pointer, the word a
reader would search for. The seventeenth was added when a rule written from the library's source passed its unit test:
on the cluster the Hub's 429 stood above the last 20 lines, which speak only of a lost connection, and the first
attempt to read further up crashed on another scenario's log. Both are held by tests now.
The TLS scenarios issue their certificates when they start (an init container runs openssl), so the repository holds
no private key; the one certificate it does hold, a throwaway encoded twice for KD337, is public. Of the
model-server rules, those that need a GPU (KD341 to KD343, KD346, KD456, KD457, KD461, KD462) have no scenario: a kind
cluster has none, and their tests are the servers' own messages.
Each recorded namespace is also in [`testdata/faults`](testdata/faults), and `make
test` replays all of them through the current code.

## How it works

```mermaid
flowchart LR
    K[kubectl get / logs] --> C[collect<br/>read-only allowlist] --> S[(snapshot)]
    S --> D[diagnose<br/>pods in start order,<br/>owners, Services, storage,<br/>controllers, nodes]
    D --> R[report<br/>text, Markdown, JSON]
```

A diagnosis is a pure function of a snapshot, which is why the tests run on recorded clusters and why `record` and
`--snapshot` give the same answer as a live run. The code has no dependencies outside the Go standard library.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md); to report a vulnerability, [SECURITY.md](SECURITY.md). Apache-2.0.
