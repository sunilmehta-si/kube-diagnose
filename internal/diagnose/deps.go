package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// The services an app depends on besides its database (KD418 and on): a cache, a message broker, object storage, a
// search engine. Each answers the app and refuses what it asks, in words its server and client libraries print.

// reRedisNoWrite is Redis (or Valkey) refusing writes: out of memory under maxmemory with the noeviction policy, or
// unable to save its snapshot to disk with stop-writes-on-bgsave-error on.
var reRedisNoWrite = regexp.MustCompile(`OOM command not allowed when used memory > 'maxmemory'` +
	`|(MISCONF) (?:Redis|Valkey) is configured to save RDB snapshots, but it's currently unable to persist to disk`)

// serverFlag is the value a server's command line or args give a setting, as --name value or --name=value.
func serverFlag(c kube.Container, name string) string {
	args := append(append([]string{}, c.Command...), c.Args...)
	var words []string
	for _, a := range args {
		words = append(words, strings.Fields(a)...)
	}
	for i, w := range words {
		if v, ok := strings.CutPrefix(w, "--"+name+"="); ok {
			return strings.Trim(v, `"'`)
		}
		if w == "--"+name && i+1 < len(words) {
			return strings.Trim(words[i+1], `"'`)
		}
	}
	return ""
}

// redisNoWrite is KD418: the app's write is refused by Redis, which answers and will not store it: it is full and
// may not evict, or its last snapshot failed and it stops writes until one succeeds.
func redisNoWrite(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reRedisNoWrite)
	if m == nil {
		return nil
	}
	rp, rc, found := dbPod(ix, p, line, "Redis")
	var cause, fix, key string
	if m[1] == "" {
		key = "redisoom"
		cause = fmt.Sprintf("container %s exits because Redis refuses its write: it holds maxmemory of data and its policy lets it evict nothing (noeviction, the default), so every write that needs memory fails", cs.Name)
		fix = "If Redis is a cache, let it evict (maxmemory-policy allkeys-lru, or volatile-lru for keys with a TTL); if it must keep everything, raise maxmemory and the container's memory limit together (maxmemory below the limit, which also holds Redis's own overhead); and give keys a TTL."
		if found {
			mm, pol := serverFlag(rc, "maxmemory"), serverFlag(rc, "maxmemory-policy")
			cause += fmt.Sprintf("; the Redis pod %s", rp.Metadata.Name)
			switch {
			case mm != "" && pol != "":
				cause += fmt.Sprintf(" runs with --maxmemory %s and --maxmemory-policy %s", mm, pol)
			case mm != "":
				cause += fmt.Sprintf(" runs with --maxmemory %s and no eviction policy, so noeviction", mm)
			default:
				cause += " sets maxmemory in its config file"
			}
			if l := rc.Resources.Limits["memory"]; l != "" {
				cause += fmt.Sprintf(", in a memory limit of %s", l)
			}
		}
	} else {
		key = "redismisconf"
		cause = fmt.Sprintf("container %s exits because Redis refuses its write: its last snapshot to disk failed, and with stop-writes-on-bgsave-error (on by default) it takes no write until a save succeeds", cs.Name)
		fix = "Make Redis's data directory writable with room to spare (read Redis's own log for the save's error: a read-only volume, a full disk, or fork failing for want of memory); writes resume after the next save succeeds. For a cache that need not persist, turn snapshots off (save \"\")."
		if found {
			dir := serverFlag(rc, "dir")
			if dir == "" {
				dir = "/data"
			}
			cause += fmt.Sprintf("; the Redis pod %s saves to %s", rp.Metadata.Name, dir)
			for _, vm := range rc.VolumeMounts {
				if strings.TrimSuffix(vm.MountPath, "/") != strings.TrimSuffix(dir, "/") {
					continue
				}
				for _, v := range rp.Spec.Volumes {
					if v.Name == vm.Name && (vm.ReadOnly || v.AlwaysReadOnly()) {
						cause += fmt.Sprintf(", where it mounts volume %s read-only", v.Name)
						fix = fmt.Sprintf("Mount volume %s writable at %s in the Redis pod (drop readOnly), or point --dir at a writable volume; writes resume after the next save succeeds.", v.Name, dir)
					}
				}
			}
		}
	}
	if found {
		ev = append(ev, Evidence{Object: rp.Ref(), What: fmt.Sprintf("the Redis pod %s's command, limits and mounts", rp.Metadata.Name),
			Command: cmdGet("pod", rp.Metadata.Namespace, rp.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")]}`, rc.Name))})
	}
	return newProblem(p, cs.Name, "KD418", "Redis refuses the app's writes", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix, ev...)
}

// envNamed is the first of the container's literal variables whose name has one of the words, as NAME=value.
func envNamed(c kube.Container, words ...string) (string, string) {
	for _, e := range c.Env {
		u := strings.ToUpper(e.Name)
		for _, w := range words {
			if strings.Contains(u, w) && e.Value != "" {
				return e.Name, e.Value
			}
		}
	}
	return "", ""
}

// Object storage (KD430): S3 and the stores that speak its API (MinIO, Ceph, R2), and Google Cloud Storage.
var (
	reNoBucket    = regexp.MustCompile(`NoSuchBucket|The specified bucket does not exist|Bucket ` + "`" + `([^` + "`" + `]+)` + "`" + ` does not exist`)
	reWrongRegion = regexp.MustCompile(`the region '([\w-]+)' is wrong; expecting '([\w-]+)'|(PermanentRedirect)\b|must be addressed using the specified endpoint`)
)

// bucketMissing is KD430: the object store answers that the bucket the app names does not exist, or lives in
// another region than the one the app signs its requests for.
func bucketMissing(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	bucketVar, bucket := envNamed(c, "BUCKET")
	var cause, fix, key, line string
	if l, m := lastMatch(lines, reNoBucket); m != nil {
		line, key = l, "nobucket"
		if m[1] != "" {
			bucket, bucketVar = m[1], ""
		}
		named := "the bucket it names"
		if bucket != "" {
			named = "bucket " + bucket
			if bucketVar != "" {
				named += fmt.Sprintf(" (%s)", bucketVar)
			}
		}
		cause = fmt.Sprintf("container %s exits because the object store answers that %s does not exist: the store is reached and the credentials are accepted, and the bucket was never made there", cs.Name, named)
		if ev, v := envNamed(c, "ENDPOINT", "S3_URL", "MINIO"); ev != "" {
			cause += fmt.Sprintf("; the app calls the store at %s (%s)", v, ev)
		}
		fix = "Create the bucket where the app looks for it (aws s3 mb, mc mb, or the bucket in your infrastructure code), or point the app at the bucket that exists; a bucket name is global on S3, so a typo there can also be someone else's bucket in another account."
	} else if l, m := lastMatch(lines, reWrongRegion); m != nil {
		line, key = l, "s3region"
		cause = fmt.Sprintf("container %s exits because the bucket is in another region than the one the app sends its requests to", cs.Name)
		if m[1] != "" {
			cause = fmt.Sprintf("container %s exits because it signs its requests for region %s and the bucket is in %s", cs.Name, m[1], m[2])
		}
		if rv, r := envNamed(c, "REGION"); rv != "" {
			cause += fmt.Sprintf("; the container sets %s=%s", rv, r)
		}
		want := "the bucket's region"
		if m[2] != "" {
			want = m[2]
		}
		fix = fmt.Sprintf("Set the app's region to %s (AWS_REGION, or the SDK client's region), or use the bucket's regional endpoint.", want)
	} else {
		return nil
	}
	return newProblem(p, cs.Name, "KD430", "Object storage bucket is not where the app looks", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key+"|"+bucket, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reKeyRefused is an object store, or an AWS API, that refuses the credentials a request is signed with: an access key it
// does not know, a signature made with another secret key, or temporary credentials that have run out.
var reKeyRefused = regexp.MustCompile(`\b(InvalidAccessKeyId|SignatureDoesNotMatch|InvalidClientTokenId|UnrecognizedClientException|ExpiredToken)(?:Exception)?\b`)

// storeRefusesKey is KD427: the object store or the AWS API does not accept the key the app signs its requests with.
func storeRefusesKey(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reKeyRefused)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	code, who := m[1], "the object store"
	if code == "InvalidClientTokenId" || code == "UnrecognizedClientException" ||
		strings.Contains(line, "Check your AWS Secret Access Key") || strings.Contains(line, "security token included in the request") {
		who = "AWS" // these are not S3's words, so this is another of its APIs
	}
	half, what := "AWS_ACCESS_KEY_ID", "does not know the access key the app signs its requests with: it is a key of another account or store, or one that was deleted"
	if code == "SignatureDoesNotMatch" {
		half, what = "AWS_SECRET_ACCESS_KEY", "knows the app's access key, and the signature was made with another secret key than the one that belongs to it"
	}
	fix := "Put the access key and the secret key that were issued together in the Secret, without a trailing newline (kubectl create secret generic --from-literal), and restart the pods: env is read only when a container starts. Check the endpoint too: a key of one store means nothing to another."
	if code == "ExpiredToken" {
		half, what = "AWS_SESSION_TOKEN", "no longer accepts the app's credentials: they are temporary ones, with a session token, and have run out"
		fix = "Do not put temporary credentials in a Secret or a variable: nothing renews them there. Give the pod an identity of its own (IRSA or EKS Pod Identity on EKS), from which the SDK takes new ones by itself, or use a long-lived key of a user made for the app."
	}
	cause := fmt.Sprintf("container %s exits because %s %s", cs.Name, who, what)
	if from := varSource(c, half); from != "" {
		cause += fmt.Sprintf("; the container takes %s from %s", half, from)
	}
	if name, v := envNamed(c, "ENDPOINT", "S3_URL", "MINIO"); name != "" && who != "AWS" {
		cause += fmt.Sprintf("; it calls the store at %s (%s)", v, name)
	}
	return newProblem(p, cs.Name, "KD427", "Object store or AWS API refuses the app's access key", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "s3key|"+code, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// varSource says where a container takes a variable from: a Secret's or a ConfigMap's key, or the pod spec. The
// Secrets and ConfigMaps it takes whole are not looked into here.
func varSource(c kube.Container, name string) string {
	for _, e := range c.Env {
		switch {
		case e.Name != name:
		case e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil:
			return fmt.Sprintf("Secret %s key %s", e.ValueFrom.SecretKeyRef.Name, e.ValueFrom.SecretKeyRef.Key)
		case e.ValueFrom != nil && e.ValueFrom.ConfigMapKeyRef != nil:
			return fmt.Sprintf("ConfigMap %s key %s", e.ValueFrom.ConfigMapKeyRef.Name, e.ValueFrom.ConfigMapKeyRef.Key)
		case e.Value != "":
			return "a literal value in the pod spec"
		}
	}
	return ""
}

// Kafka (KD431, KD432). A client asks a bootstrap server for the cluster's brokers, then connects to each at the
// address the broker advertises (advertised.listeners): an address that answers from the broker's own host, and
// from nowhere else, makes a client that reached the bootstrap server fail at once.
var (
	reKafkaNode = regexp.MustCompile(`Connection to node -?\d+ \(([^/\s]+)/[^:\s]*:(\d+)\) could not be established` +
		`|\[thrd:([^:\]\s]+):(\d+)/\d+\]: [^:]+:\d+/\d+: Connect to [^ ]+ failed` +
		`|connect attempt to ([^:\s]+):(\d+) failed`)
	reKafkaTopic = regexp.MustCompile(`Topic ([\w.-]+) not present in metadata after \d+ ms` +
		`|Subscribed topic not available: ([\w.-]+): Broker: Unknown topic or partition` +
		`|UNKNOWN_TOPIC_OR_PARTITION[^\n]*?topic[=: ]+([\w.-]+)` +
		`|\{(?:[^}\n]*, )?([\w.-]+)=UNKNOWN_TOPIC_OR_PARTITION`)
	reKafkaNoMetadata = regexp.MustCompile(`Topic [\w.-]+ not present in metadata after (\d+) ms`)
	kafkaImages       = []string{"kafka", "cp-kafka", "cp-server", "redpanda"}
)

const fixKafkaListeners = "Set the broker's advertised.listeners to an address clients reach: for one broker, its Service's DNS name (PLAINTEXT://kafka.<namespace>.svc.cluster.local:9092); for several, each pod's own name through a headless Service (kafka-0.kafka-headless...), keeping a separate listener for clients outside the cluster."

// kafkaPod finds the namespace's broker pod, by its image, and the variable it advertises its listeners in. The app's
// own pod, which may run the same image for its client tools, is not the broker.
func kafkaPod(ix *index, app kube.Pod) (kube.Pod, string, string, bool) {
	for _, p := range ix.s.Pods {
		if p.Metadata.Namespace != app.Metadata.Namespace || p.Metadata.Name == app.Metadata.Name {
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
			for _, k := range kafkaImages {
				if base != k {
					continue
				}
				for _, e := range c.Env {
					if strings.HasSuffix(e.Name, "ADVERTISED_LISTENERS") {
						return p, e.Name, e.Value, true
					}
				}
				return p, "", "", true
			}
		}
	}
	return kube.Pod{}, "", "", false
}

// advertisesLoopback says how the broker pod advertises only its own loopback address: by the variable, or by the
// configuration the apache/kafka image runs when it is given none.
func advertisesLoopback(bp kube.Pod, v, val string) (string, bool) {
	if v != "" {
		for _, l := range strings.Split(val, ",") {
			_, addr, _ := strings.Cut(strings.TrimSpace(l), "://")
			if i := strings.LastIndex(addr, ":"); i < 0 || !loopback(addr[:i]) {
				return "", false
			}
		}
		return fmt.Sprintf("sets %s=%s", v, val), true
	}
	for _, c := range bp.Spec.Containers {
		if !strings.Contains(c.Image, "apache/kafka:") && !strings.Contains(c.Image, "apache/kafka@") || len(c.Command)+len(c.Args) > 0 {
			continue
		}
		own := slices.ContainsFunc(c.Env, func(e kube.EnvVar) bool { return strings.HasPrefix(e.Name, "KAFKA_") }) || len(c.EnvFrom) > 0 ||
			slices.ContainsFunc(c.VolumeMounts, func(m kube.VolumeMount) bool {
				return strings.HasPrefix(m.MountPath, "/mnt/shared/config") || strings.HasPrefix(m.MountPath, "/opt/kafka/config") || strings.HasPrefix(m.MountPath, "/etc/kafka")
			})
		if !own {
			return "runs the image's own configuration, which advertises localhost:9092", true
		}
	}
	return "", false
}

// kafkaAdvertised is KD431: the client reaches the bootstrap server and then cannot connect to a broker at the
// address the broker advertises: localhost, or a name that is not the cluster's.
func kafkaAdvertised(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reKafkaNode)
	if m == nil {
		return nil
	}
	host, port := m[1]+m[3]+m[5], m[2]+m[4]+m[6]
	c, _ := containerSpec(p, cs.Name)
	bootVar, boot := envNamed(c, "BOOTSTRAP", "KAFKA_BROKERS", "KAFKA_SERVERS", "KAFKA_URL")
	if boot == "" || strings.Contains(boot, host) && !loopback(host) {
		return nil // the client never named another address: a bootstrap server that is down, which is not this rule
	}
	cause := fmt.Sprintf("container %s exits because it reaches Kafka at %s (%s) and then cannot connect to a broker at %s:%s, the address the broker advertises", cs.Name, boot, bootVar, host, port)
	if loopback(host) {
		cause += ": localhost is the broker's own host, and in the app's pod it is the app itself"
	}
	if bp, v, val, ok := kafkaPod(ix, p); ok {
		if v != "" {
			cause += fmt.Sprintf("; the broker pod %s sets %s=%s", bp.Metadata.Name, v, val)
		}
		ev = append(ev, Evidence{Object: bp.Ref(), What: fmt.Sprintf("the broker pod %s's listener settings", bp.Metadata.Name),
			Command: cmdGet("pod", bp.Metadata.Namespace, bp.Metadata.Name, `{.spec.containers[*].env}`)})
	}
	return newProblem(p, cs.Name, "KD431", "Kafka broker advertises an address the app cannot reach", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "kafkaadv|"+host, fixKafkaListeners,
		append(ev, envEvidence(p, cs.Name))...)
}

// kafkaTopicMissing is KD432: the topic the app produces to or reads from does not exist, and the broker does not
// create topics on first use.
func kafkaTopicMissing(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reKafkaTopic)
	if m == nil {
		return nil
	}
	topic := m[1] + m[2] + m[3] + m[4]
	bp, v, val, broker := kafkaPod(ix, p)
	byName := slices.ContainsFunc(lines, func(l string) bool {
		return strings.Contains(l, "UNKNOWN_TOPIC_OR_PARTITION") || strings.Contains(l, "Unknown topic or partition")
	})
	autoCreateOff := slices.ContainsFunc(bp.Spec.Containers, func(c kube.Container) bool {
		return slices.ContainsFunc(c.Env, func(e kube.EnvVar) bool {
			return strings.HasSuffix(e.Name, "AUTO_CREATE_TOPICS_ENABLE") && e.Value == "false"
		})
	})
	if nm := reKafkaNoMetadata.FindStringSubmatch(line); nm != nil && !byName && !autoCreateOff {
		// The client gave up waiting. A broker that has no such topic says so, in a line of its own; here none did,
		// or it is above the lines read.
		return kafkaNoMetadata(p, cs, line, topic, nm[1], bp, v, val, broker, ev)
	}
	cause := fmt.Sprintf("container %s exits because Kafka has no topic %s: the client reaches the brokers, and they know no such topic", cs.Name, topic)
	fix := fmt.Sprintf("Create topic %s with the partitions and replication it needs (kafka-topics.sh --create, or a KafkaTopic resource with Strimzi) before the app starts, or point the app at the topic's real name; turning on auto.create.topics.enable instead makes every typo a topic.", topic)
	if broker {
		for _, c := range bp.Spec.Containers {
			for _, e := range c.Env {
				if strings.HasSuffix(e.Name, "AUTO_CREATE_TOPICS_ENABLE") && e.Value == "false" {
					cause += fmt.Sprintf("; the broker pod %s sets %s=false, so a topic is made only on purpose", bp.Metadata.Name, e.Name)
				}
			}
		}
	}
	return newProblem(p, cs.Name, "KD432", "Kafka topic the app uses does not exist", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "kafkatopic|"+topic, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// kafkaNoMetadata is the client that waited for a topic's metadata and got none, with no word from a broker why. A
// broker that advertises localhost sends the client to its own pod after the first answer, and a slow client then runs
// out of time before it logs the connection that fails: that is KD431. Otherwise both readings are given.
func kafkaNoMetadata(p kube.Pod, cs kube.ContainerStatus, line, topic, ms string, bp kube.Pod, v, val string, broker bool, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	bootVar, boot := envNamed(c, "BOOTSTRAP", "KAFKA_BROKERS", "KAFKA_SERVERS", "KAFKA_URL")
	said := fmt.Sprintf("%s; its log says: %q", initNote(p, cs.Name), clip(line, 200))
	if broker {
		ev = append(ev, Evidence{Object: bp.Ref(), What: fmt.Sprintf("the broker pod %s's listener settings", bp.Metadata.Name),
			Command: cmdGet("pod", bp.Metadata.Namespace, bp.Metadata.Name, `{.spec.containers[*].env}`)})
		host, _, _ := strings.Cut(boot, ":")
		if how, ok := advertisesLoopback(bp, v, val); ok && boot != "" && !loopback(host) {
			return newProblem(p, cs.Name, "KD431", "Kafka broker advertises an address the app cannot reach", Critical,
				fmt.Sprintf("container %s exits because Kafka gave it no metadata of topic %s in %s ms: it reaches the broker at %s (%s), and the broker pod %s %s, so the client is sent to localhost, which in the app's pod is the app itself%s", cs.Name, topic, ms, boot, bootVar, bp.Metadata.Name, how, said),
				"kafkaadv|localhost", fixKafkaListeners, append(ev, envEvidence(p, cs.Name))...)
		}
	}
	return newProblem(p, cs.Name, "KD432", "Kafka gives no metadata of the topic the app uses", Critical,
		fmt.Sprintf("container %s exits because Kafka gave it no metadata of topic %s in %s ms: it has no such topic, or it did not answer in time. The log does not say which%s", cs.Name, topic, ms, said),
		"kafkatopic|"+topic, fmt.Sprintf("Ask the broker: kafka-topics.sh --bootstrap-server <broker> --describe --topic %s. If the topic is not there, create it before the app starts, or point the app at the topic's real name. If it is, look at the broker's load and its advertised.listeners, and give the producer more time than %s ms (max.block.ms).", topic, ms),
		append(ev, envEvidence(p, cs.Name))...)
}

// reESBlock is Elasticsearch or OpenSearch refusing writes to an index with the read-only-allow-delete block, which
// it sets on every index of a node whose disk passes the flood-stage watermark (95% by default).
var reESBlock = regexp.MustCompile(`cluster_block_exception[^\n]*?(?:index \[([^\]]+)\] blocked by: )?\[(?:TOO_MANY_REQUESTS|FORBIDDEN)/12/(disk usage exceeded flood-stage watermark|index read-only / allow delete)`)

// searchIndexBlocked is KD433: the search engine refuses the app's writes because a node's disk passed the
// flood-stage watermark and every index on it was made read-only.
func searchIndexBlocked(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reESBlock)
	if m == nil {
		return nil
	}
	index := "the index"
	if m[1] != "" {
		index = "index " + m[1]
	}
	cause := fmt.Sprintf("container %s exits because Elasticsearch refuses its write to %s: a data node's disk passed the flood-stage watermark (95%% by default), so every index with a shard there is read-only", cs.Name, index)
	fix := "Free or add disk on the data nodes (delete old indices, add a lifecycle policy, grow the claims: a StorageClass with allowVolumeExpansion lets you raise the claim's request). Since 7.4 the block lifts by itself once usage falls below the high watermark; before that, clear it with PUT <index>/_settings {\"index.blocks.read_only_allow_delete\": null}."
	for _, q := range ix.s.Pods {
		if q.Metadata.Namespace != p.Metadata.Namespace {
			continue
		}
		for _, c := range q.Spec.Containers {
			if !strings.Contains(c.Image, "elasticsearch") && !strings.Contains(c.Image, "opensearch") {
				continue
			}
			for _, v := range q.Spec.Volumes {
				if v.PersistentVolumeClaim != nil {
					cause += fmt.Sprintf("; the search pod %s keeps its data on claim %s", q.Metadata.Name, v.PersistentVolumeClaim.ClaimName)
					ev = append(ev, Evidence{Object: kube.Ref{Kind: "PersistentVolumeClaim", Namespace: q.Metadata.Namespace, Name: v.PersistentVolumeClaim.ClaimName}, What: "the claim's size",
						Command: cmdGet("pvc", q.Metadata.Namespace, v.PersistentVolumeClaim.ClaimName, `{.status.capacity.storage}`)})
				}
			}
		}
	}
	return newProblem(p, cs.Name, "KD433", "Search index is read-only: its node's disk is nearly full", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "esblock", fix, ev...)
}

// RabbitMQ (KD434, KD435): the broker answers, and has no queue, exchange or virtual host the app names, or refuses
// the app's user one.
var (
	reAMQPMissing = regexp.MustCompile(`NOT_FOUND - no (queue|exchange) '([^']+)' in vhost '([^']*)'|NOT_ALLOWED - vhost (\S+) not found`)
	reAMQPDenied  = regexp.MustCompile(`(?:ACCESS_REFUSED|NOT_ALLOWED) - (?:(configure|write|read) )?access to (?:(queue|exchange) '([^']+)' in )?vhost '([^']*)' refused for user '([^']+)'`)
)

// amqpMissing is KD434: the app uses a queue, exchange or virtual host that does not exist on the broker.
func amqpMissing(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reAMQPMissing)
	if m == nil {
		return nil
	}
	var cause, fix, key string
	if m[4] != "" {
		key = "amqpvhost|" + m[4]
		cause = fmt.Sprintf("container %s exits because RabbitMQ has no virtual host %s: the broker answers, and the vhost in the app's connection URL was never made", cs.Name, m[4])
		fix = fmt.Sprintf("Create vhost %s and give the app's user permissions on it (rabbitmqctl add_vhost %s; set_permissions -p %s <user> \".*\" \".*\" \".*\"), or point the URL at the vhost that exists: in amqp://host/vhost the default vhost / is written %%2F.", m[4], m[4], m[4])
	} else {
		key = "amqp" + m[1] + "|" + m[2]
		cause = fmt.Sprintf("container %s exits because RabbitMQ has no %s %s in vhost %s: the app uses it passively (it checks for it and does not declare it), and nothing made it", cs.Name, m[1], m[2], m[3])
		fix = fmt.Sprintf("Have whatever owns the %s declare it before the app uses it (the consumer or the publisher declaring it at start, durable so a broker restart keeps it, or a definitions file the broker loads), or point the app at the %s's real name.", m[1], m[1])
	}
	return newProblem(p, cs.Name, "KD434", "RabbitMQ has no queue, exchange or vhost the app uses", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// amqpDenied is KD435: RabbitMQ lets the app's user log in and refuses it a vhost or a resource in one.
func amqpDenied(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reAMQPDenied)
	if m == nil {
		return nil
	}
	vhost, user := m[4], m[5]
	cause := fmt.Sprintf("container %s exits because RabbitMQ lets user %s log in and refuses it vhost %s: the user has no permissions there", cs.Name, user, vhost)
	fix := fmt.Sprintf("rabbitmqctl set_permissions -p %s %s \".*\" \".*\" \".*\" (or the configure, write and read patterns the app needs); a user has permissions per vhost, and a new user has none.", vhost, user)
	if m[3] != "" {
		cause = fmt.Sprintf("container %s exits because RabbitMQ refuses user %s %s access to %s %s in vhost %s: the user's %s permission pattern does not match it", cs.Name, user, m[1], m[2], m[3], vhost, m[1])
		fix = fmt.Sprintf("Widen user %s's %s pattern in vhost %s to match %s (rabbitmqctl list_permissions -p %s shows the patterns: configure, write, read); declaring a queue or exchange needs configure, publishing to an exchange write, consuming from a queue read.", user, m[1], vhost, m[3], vhost)
	}
	return newProblem(p, cs.Name, "KD435", "RabbitMQ refuses the app's user a vhost or resource", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "amqpdenied|"+vhost+"|"+m[3], fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reMongoMembers is a MongoDB driver that found the replica set through the address it was given and cannot reach
// the members at the addresses the set's configuration lists: pymongo's and Node's server selection errors, with
// the member it tried. Node's says MongoNetworkError when the member's name fails to resolve after it was selected.
var reMongoMembers = regexp.MustCompile(`(?:ServerSelectionTimeoutError|MongoServerSelectionError|server selection error)[^\n]*?(?:ReplicaSetNoPrimary|replicaSet)[^\n]*?\('([^']+)', (\d+)\)` +
	`|(?:ServerSelectionTimeoutError|MongoServerSelectionError): ([\w.-]+):(\d+): \[Errno -?\d+\]` +
	`|(?:MongoServerSelectionError|MongoNetworkError): getaddrinfo (?:ENOTFOUND|EAI_AGAIN) ([\w.-]+)()`)

// mongoMembers is KD438: the app reaches MongoDB through a Service and then connects to the replica set's members
// at the host names the set was initiated with, which only the members themselves can reach.
func mongoMembers(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reMongoMembers)
	if m == nil {
		return nil
	}
	host, port := m[1]+m[3]+m[5], m[2]+m[4]+m[6]
	c, _ := containerSpec(p, cs.Name)
	urlVar, url := envNamed(c, "MONGO")
	if url == "" || strings.Contains(url, host+":") || strings.Contains(url, "@"+host) || !strings.Contains(url, "mongodb") {
		return nil // the app was given this address itself: the server is down or unreachable, which the connection rules say
	}
	member := host
	if port != "" {
		member += ":" + port
	}
	cause := fmt.Sprintf("container %s exits because it finds the MongoDB replica set through %s and then cannot reach its member at %s, the address the set's configuration lists", cs.Name, urlVar, member)
	if m[5] != "" && !strings.Contains(host, ".") {
		cause += ": the name does not resolve outside the member's own pod: a pod's bare host name, which rs.initiate() lists when given no configuration, resolves only inside it"
	}
	if loopback(host) {
		cause += ": the set was initiated with localhost, which in the app's pod is the app itself"
	}
	fix := "Reconfigure the replica set with addresses clients reach: each member's stable name through a headless Service (mongo-0.mongo.<namespace>.svc.cluster.local:27017) in rs.initiate or rs.reconfig. To use one member's address alone, connect with directConnection=true, which skips the set's discovery."
	return newProblem(p, cs.Name, "KD438", "MongoDB replica set lists members the app cannot reach", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "mongomembers|"+host, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reNoIndex is Elasticsearch or OpenSearch answering that the index the app reads or searches does not exist.
var reNoIndex = regexp.MustCompile(`index_not_found_exception[^\n]*?no such index \[([^\]]+)\]`)

// searchIndexMissing is KD439: the index or alias the app queries does not exist.
func searchIndexMissing(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reNoIndex)
	if m == nil {
		return nil
	}
	cause := fmt.Sprintf("container %s exits because Elasticsearch has no index or alias %s: the cluster answers, and nothing created it there", cs.Name, m[1])
	fix := fmt.Sprintf("Create %s (or the alias, pointing at the current index) before the app queries it: the indexing job or the app's start-up, with an index template for its mappings; or point the app at the name that exists (GET _cat/indices and _cat/aliases list them).", m[1])
	return newProblem(p, cs.Name, "KD439", "Search index the app queries does not exist", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "noindex|"+m[1], fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// reRedisCluster is a Redis client and server that disagree about cluster mode: a plain client redirected by a
// cluster (MOVED, ASK) or refused a multi-key command across slots (CROSSSLOT); a cluster client told the server is
// standalone; a cluster whose hash slots no node serves, because it was never created.
var reRedisCluster = regexp.MustCompile(`\b(MOVED|ASK) (\d+) ([\w.\[\]:-]*:\d+)\b` +
	`|(CROSSSLOT) Keys in request don't hash to the same slot` +
	`|ERR (This instance has cluster support disabled)` +
	`|(CLUSTERDOWN) (Hash slot not served|The cluster is down)`)

// redisCluster is KD441: Redis answers the app, and the app's client speaks the other mode of Redis than the server
// runs, or the cluster serves no slot.
func redisCluster(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reRedisCluster)
	if m == nil {
		return nil
	}
	var cause, fix, key string
	switch {
	case m[1] != "":
		key = "moved"
		cause = fmt.Sprintf("Redis runs as a cluster, and the app's client is a plain one: the node it reached answered %s %s %s, that slot %s lives on node %s, and a client that is not cluster-aware treats the redirect as an error", m[1], m[2], m[3], m[2], m[3])
		fix = "Use the client library's cluster client (redis-py's RedisCluster, ioredis's Cluster, go-redis's ClusterClient, Lettuce's RedisClusterClient, Jedis's JedisCluster) with the cluster's nodes as seeds; or, if one node is all the app needs, run Redis without cluster-enabled."
	case m[4] != "":
		key = "crossslot"
		cause = "Redis runs as a cluster, and the app sends a command over several keys (MGET, a transaction, a Lua script) whose keys hash to different slots, which a cluster refuses"
		fix = "Put the keys a command uses together in one slot with a hash tag: the part in braces is all that is hashed, so {user:42}:cart and {user:42}:profile share a slot; or split the command into one per key."
	case m[5] != "":
		key = "nocluster"
		cause = "the app's client runs in cluster mode, and the Redis it reaches is a single server with cluster support disabled"
		fix = "Use the client library's plain client for a standalone Redis (or a Sentinel client for a primary and replicas), or run Redis as a cluster (cluster-enabled yes and redis-cli --cluster create)."
	default:
		key = "clusterdown"
		cause = fmt.Sprintf("Redis runs with cluster mode on and answers CLUSTERDOWN %s: no node serves the key's hash slot, as when the nodes were started cluster-enabled and never joined into a cluster that assigns the 16384 slots", m[7])
		fix = "Create the cluster once all nodes run: redis-cli --cluster create <node addresses> --cluster-replicas 1, from a Job or an operator; check it with redis-cli cluster info (cluster_state:ok, cluster_slots_assigned:16384). A node that has failed with no replica leaves its slots unserved: read cluster nodes."
	}
	if rp, rc, found := dbPod(ix, p, line, "Redis"); found {
		enabled := serverFlag(rc, "cluster-enabled")
		switch {
		case enabled != "":
			cause += fmt.Sprintf("; the Redis pod %s runs with --cluster-enabled %s", rp.Metadata.Name, enabled)
		case key == "nocluster":
			cause += fmt.Sprintf("; the Redis pod %s sets no --cluster-enabled, so it runs standalone unless its config file says otherwise", rp.Metadata.Name)
		}
		ev = append(ev, Evidence{Object: rp.Ref(), What: "the Redis pod's command and args", Command: cmdGet("pod", rp.Metadata.Namespace, rp.Metadata.Name, "{.spec.containers[*].args}")})
	}
	return newProblem(p, cs.Name, "KD441", "Redis client and server disagree about cluster mode", Critical,
		fmt.Sprintf("container %s exits because %s%s; its log says: %q", cs.Name, cause, initNote(p, cs.Name), clip(line, 200)),
		"rediscluster|"+key, fix, append(ev, envEvidence(p, cs.Name))...)
}

// reMongoStandalone is MongoDB refusing what only a replica set (or a sharded cluster) does: a transaction, which
// Prisma uses for every write, and a change stream. MongoDB's drivers put a sentence of their own in place of the
// server's "Transaction numbers ...", from the days of a storage engine that could not retry writes (the retryable
// writes specification asks them to), so an app seldom logs the server's.
var reMongoStandalone = regexp.MustCompile(`(Transaction numbers are only allowed on a replica set member or mongos)` +
	`|(Prisma needs to perform transactions, which requires your MongoDB server to be run as a replica set)` +
	`|(\$changeStream stage is only supported on replica sets)` +
	`|((?i:This MongoDB deployment does not support retryable writes))`)

// mongoStandalone is KD443: the app needs a replica set and the MongoDB it reaches is a single server.
func mongoStandalone(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reMongoStandalone)
	if m == nil {
		return nil
	}
	mp, mc, found := dbPod(ix, p, line, "MongoDB")
	standalone := found && serverFlag(mc, "replSet") == ""
	if m[4] != "" && !standalone {
		return nil // a hosted service that speaks MongoDB's protocol may say it too, of a server that is no standalone mongod
	}
	what := "a transaction"
	switch {
	case m[2] != "":
		what = "transactions, which Prisma uses for every write"
	case m[3] != "":
		what = "a change stream"
	}
	cause := fmt.Sprintf("container %s exits because the app uses %s, which MongoDB allows only on a replica set or through mongos, and the server it reaches runs standalone", cs.Name, what)
	fix := "Run MongoDB as a replica set: start mongod with --replSet rs0, run rs.initiate() once (a single member is enough for transactions), and add replicaSet=rs0 to the app's connection string; an operator or Helm chart in replica-set mode does all three."
	if m[4] != "" {
		fix += " The driver's advice, retryWrites=false, does not help: a transaction's writes are numbered either way."
	}
	if found {
		if standalone {
			cause += fmt.Sprintf("; the MongoDB pod %s runs mongod without --replSet", mp.Metadata.Name)
		}
		ev = append(ev, Evidence{Object: mp.Ref(), What: "the MongoDB pod's command and args", Command: cmdGet("pod", mp.Metadata.Namespace, mp.Metadata.Name, "{.spec.containers[*].args}")})
	}
	return newProblem(p, cs.Name, "KD443", "App needs a MongoDB replica set and reaches a standalone server", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "mongostandalone", fix, append(ev, envEvidence(p, cs.Name))...)
}

// reAMQPInequivalent is RabbitMQ refusing to declare a queue or exchange that exists with other properties: durable,
// auto_delete, type, or an x- argument such as x-queue-type (classic or quorum).
var reAMQPInequivalent = regexp.MustCompile(`PRECONDITION_FAILED - inequivalent arg '([^']+)' for (queue|exchange) '([^']+)' in vhost '([^']*)': received (.+?) but current is (.+?)(?:"|'?\)|,|$)`)

// reAMQPValue is how RabbitMQ writes an x- argument's value: the value 'classic' of type 'longstr'.
var reAMQPValue = regexp.MustCompile(`^the value '([^']*)' of type`)

// amqpValue is a value from an inequivalent-arg message, unquoted; "" when the broker says none.
func amqpValue(v string) string {
	v = strings.TrimSpace(v)
	if m := reAMQPValue.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	if v = strings.Trim(v, `'" `); v == "none" {
		return ""
	}
	return v
}

// amqpInequivalent is KD444: the app declares a queue or exchange that already exists on the broker with another
// setting, which RabbitMQ refuses, closing the channel.
func amqpInequivalent(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reAMQPInequivalent)
	if m == nil {
		return nil
	}
	arg, kind, name, vhost := m[1], m[2], m[3], m[4]
	got, cur := amqpValue(m[5]), amqpValue(m[6])
	has := fmt.Sprintf("with %s %s", arg, cur)
	if cur == "" {
		has, cur = "without "+arg, "none"
	}
	if got == "" {
		got = "none"
	}
	cause := fmt.Sprintf("container %s exits because RabbitMQ refuses its declaration of %s %s in vhost %s: the %s exists %s, the app declares it with %s %s, and a declaration must match the one that made it", cs.Name, kind, name, vhost, kind, has, arg, got)
	fix := fmt.Sprintf("Declare %s %s with the same %s as the one on the broker (%s), in every service that declares it; or, to change it, delete the %s (its messages are lost: drain it first, or move to a new name) and let the new declaration make it. A declaration with passive set only checks that it exists.", kind, name, arg, cur, kind)
	if arg == "x-queue-type" {
		fix += " A queue's type cannot be changed in place: migrate classic to quorum through a new queue (or a new vhost with a default queue type) and move the consumers over."
	}
	return newProblem(p, cs.Name, "KD444", "App declares a RabbitMQ queue or exchange that exists with other settings", Critical,
		fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 220)), "amqpineq|"+kind+"|"+name, fix, append(ev, envEvidence(p, cs.Name))...)
}
