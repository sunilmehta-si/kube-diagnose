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

func TestObjectStorageBucketNotWhereTheAppLooks(t *testing.T) {
	s := limitApp("botocore.errorfactory.NoSuchBucket: An error occurred (NoSuchBucket) when calling the PutObject operation: The specified bucket does not exist")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "UPLOAD_BUCKET", Value: "shop-uploads"}, {Name: "AWS_ENDPOINT_URL", Value: "http://minio:9000"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD430", "Deployment shop/web", "bucket shop-uploads (UPLOAD_BUCKET) does not exist", "calls the store at http://minio:9000 (AWS_ENDPOINT_URL)")
	if !strings.Contains(f.Fix, "mc mb") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"mc: <ERROR> Failed to copy `/tmp/a`. Bucket `uploads` does not exist."}
	expect(t, only(t, Diagnose(s)), "KD430", "Deployment shop/web", "bucket uploads does not exist")

	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "AWS_REGION", Value: "us-east-1"}}
	s.Logs[0].Lines = []string{"AuthorizationHeaderMalformed: The authorization header is malformed; the region 'us-east-1' is wrong; expecting 'eu-west-1'"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD430", "Deployment shop/web", "signs its requests for region us-east-1 and the bucket is in eu-west-1", "sets AWS_REGION=us-east-1")
	if !strings.HasPrefix(f.Fix, "Set the app's region to eu-west-1") {
		t.Errorf("fix %q", f.Fix)
	}
}

// kafkaBroker is the namespace's broker pod, advertising the listeners given.
func kafkaBroker(env ...kube.EnvVar) kube.Pod {
	b := pod("kafka-0", "")
	b.Metadata.Labels = map[string]string{"app": "kafka"}
	b.Spec.Containers = []kube.Container{{Name: "kafka", Image: "docker.io/apache/kafka:4.1.1@sha256:0123", Env: env}}
	b.Status.ContainerStatuses[0].Name = "kafka"
	return b
}

func TestKafkaBrokerAdvertisesAnUnreachableAddress(t *testing.T) {
	s := limitApp("[Producer clientId=producer-1] Connection to node 1 (localhost/127.0.0.1:9092) could not be established. Node may not be available.")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "KAFKA_BOOTSTRAP_SERVERS", Value: "kafka:9092"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD431", "Deployment shop/web", "reaches Kafka at kafka:9092 (KAFKA_BOOTSTRAP_SERVERS) and then cannot connect to a broker at localhost:9092", "in the app's pod it is the app itself")
	s.Pods = append(s.Pods, kafkaBroker(kube.EnvVar{Name: "KAFKA_ADVERTISED_LISTENERS", Value: "PLAINTEXT://localhost:9092"}))
	f = only(t, Diagnose(s))
	expect(t, f, "KD431", "Deployment shop/web", "the broker pod kafka-0 sets KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://localhost:9092")
	if !hasEvidence(f, "Pod shop/kafka-0") {
		t.Errorf("evidence %+v", f.Evidence)
	}
	// librdkafka names the broker in its thread.
	s.Logs[0].Lines = []string{"%3|1764925964.101|FAIL|rdkafka#producer-1| [thrd:kafka-0.kafka-headless.data:9092/1]: kafka-0.kafka-headless.data:9092/1: Connect to ipv4#10.244.2.9:9092 failed: Connection refused (after 0ms in state CONNECT)"}
	expect(t, only(t, Diagnose(s)), "KD431", "Deployment shop/web", "cannot connect to a broker at kafka-0.kafka-headless.data:9092")
	// With no bootstrap variable, or when the broker it fails is the bootstrap server itself, this is not the rule.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "KAFKA_BOOTSTRAP_SERVERS", Value: "kafka-0.kafka-headless.data:9092"}}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD431" {
			t.Errorf("KD431 for the bootstrap server itself: %s", f.Cause)
		}
	}
}

func TestKafkaTopicDoesNotExist(t *testing.T) {
	const gaveUp = "org.apache.kafka.common.errors.TimeoutException: Topic orders not present in metadata after 60000 ms."
	s := limitApp(gaveUp)
	// The client gave up waiting, and no broker said a word: the topic may be there.
	f := only(t, Diagnose(s))
	expect(t, f, "KD432", "Deployment shop/web", "gave it no metadata of topic orders in 60000 ms", "or it did not answer in time")
	if !strings.Contains(f.Fix, "--describe --topic orders") {
		t.Errorf("fix %q", f.Fix)
	}
	// The broker's answer is a line of its own, before the last or after it.
	s.Logs[0].Lines = []string{"WARN [Producer clientId=p] The metadata response from the cluster reported a recoverable issue with correlation id 1 : {carts=LEADER_NOT_AVAILABLE, orders=UNKNOWN_TOPIC_OR_PARTITION} (org.apache.kafka.clients.NetworkClient)", gaveUp}
	f = only(t, Diagnose(s))
	expect(t, f, "KD432", "Deployment shop/web", "Kafka has no topic orders")
	if !strings.Contains(f.Fix, "KafkaTopic") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods = append(s.Pods, kafkaBroker(kube.EnvVar{Name: "KAFKA_AUTO_CREATE_TOPICS_ENABLE", Value: "false"}))
	s.Logs[0].Lines = []string{"%3|1764925964.101|ERROR|rdkafka#consumer-1| [thrd:main]: Subscribed topic not available: orders: Broker: Unknown topic or partition"}
	expect(t, only(t, Diagnose(s)), "KD432", "Deployment shop/web", "Kafka has no topic orders", "the broker pod kafka-0 sets KAFKA_AUTO_CREATE_TOPICS_ENABLE=false")
}

// TestKafkaClientGivesUpBeforeItLogsTheAddress is the fault suite's kafka-advertises-localhost on a slow machine: the
// client ran out of time before its first connection to localhost failed, and the answer was that the topic does not
// exist, of a broker that creates topics on first use.
func TestKafkaClientGivesUpBeforeItLogsTheAddress(t *testing.T) {
	diagnose := func(boot string, broker kube.Pod) Finding {
		s := limitApp("org.apache.kafka.common.errors.TimeoutException: Topic orders not present in metadata after 15000 ms.")
		s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "KAFKA_BOOTSTRAP_SERVERS", Value: boot}}
		s.Pods = append(s.Pods, broker)
		return only(t, Diagnose(s))
	}
	expect(t, diagnose("kafka:9092", kafkaBroker()), "KD431", "Deployment shop/web", "no metadata of topic orders in 15000 ms",
		"the broker pod kafka-0 runs the image's own configuration, which advertises localhost:9092")
	expect(t, diagnose("kafka:9092", kafkaBroker(kube.EnvVar{Name: "KAFKA_ADVERTISED_LISTENERS", Value: "PLAINTEXT://localhost:9092, TLS://127.0.0.1:9093"})),
		"KD431", "Deployment shop/web", "the broker pod kafka-0 sets KAFKA_ADVERTISED_LISTENERS=PLAINTEXT://localhost:9092")
	// A listener for the cluster beside the one for the host, settings of one's own, or a client in the broker's pod:
	// nothing shows that the address is at fault.
	mounted := kafkaBroker()
	mounted.Spec.Containers[0].VolumeMounts = []kube.VolumeMount{{Name: "config", MountPath: "/mnt/shared/config"}}
	for _, f := range []Finding{
		diagnose("kafka:9092", kafkaBroker(kube.EnvVar{Name: "KAFKA_ADVERTISED_LISTENERS", Value: "HOST://localhost:9092,PLAINTEXT://kafka:29092"})),
		diagnose("kafka:9092", kafkaBroker(kube.EnvVar{Name: "KAFKA_LISTENERS", Value: "PLAINTEXT://:9092"})),
		diagnose("kafka:9092", mounted),
		diagnose("localhost:9092", kafkaBroker()),
	} {
		expect(t, f, "KD432", "Deployment shop/web", "or it did not answer in time")
	}
}

func TestSearchIndexReadOnlyAtFloodStage(t *testing.T) {
	s := limitApp(`elasticsearch.ApiError: ApiError(429, 'cluster_block_exception', 'index [orders] blocked by: [TOO_MANY_REQUESTS/12/disk usage exceeded flood-stage watermark, index has read-only-allow-delete block];')`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD433", "Deployment shop/web", "refuses its write to index orders", "flood-stage watermark (95% by default)")
	es := pod("search-0", "")
	es.Metadata.Labels = map[string]string{"app": "search"}
	es.Spec.Containers = []kube.Container{{Name: "elasticsearch", Image: "docker.elastic.co/elasticsearch/elasticsearch:9.2.1"}}
	es.Spec.Volumes = []kube.Volume{{Name: "data", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "data-search-0"}}}
	es.Status.ContainerStatuses[0].Name = "elasticsearch"
	s.Pods = append(s.Pods, es)
	f = only(t, Diagnose(s))
	expect(t, f, "KD433", "Deployment shop/web", "the search pod search-0 keeps its data on claim data-search-0")
	// Before 7.x's wording.
	s.Logs[0].Lines = []string{`{"type":"cluster_block_exception","reason":"blocked by: [FORBIDDEN/12/index read-only / allow delete (api)];"}`}
	expect(t, only(t, Diagnose(s)), "KD433", "Deployment shop/web", "refuses its write to the index")
}

func TestRabbitMQ(t *testing.T) {
	for _, tc := range []struct{ line, rule, has, fix string }{
		{`pika.exceptions.ChannelClosedByBroker: (404, "NOT_FOUND - no queue 'orders' in vhost '/'")`, "KD434", "RabbitMQ has no queue orders in vhost /", "declare it before"},
		{`com.rabbitmq.client.ShutdownSignalException: channel error; protocol method: #method<channel.close>(reply-code=404, reply-text=NOT_FOUND - no exchange 'events' in vhost 'shop', class-id=60, method-id=40)`, "KD434", "RabbitMQ has no exchange events in vhost shop", "exchange's real name"},
		{`amqp.exceptions.NotAllowed: Connection.open: (530) NOT_ALLOWED - vhost shop not found`, "KD434", "RabbitMQ has no virtual host shop", "%2F"},
		{`pika.exceptions.ProbableAccessDeniedError: ConnectionClosedByBroker: (530) "NOT_ALLOWED - access to vhost 'shop' refused for user 'app'"`, "KD435", "lets user app log in and refuses it vhost shop", "a new user has none"},
		{`Connection.open: (530) ACCESS_REFUSED - access to vhost 'shop' refused for user 'app'`, "KD435", "lets user app log in and refuses it vhost shop", "set_permissions -p shop app"},
		{`ACCESS_REFUSED - write access to exchange 'events' in vhost '/' refused for user 'app'`, "KD435", "refuses user app write access to exchange events in vhost /", "publishing to an exchange write"},
	} {
		s := limitApp(tc.line)
		r := Diagnose(s)
		if tc.rule == "" {
			for _, f := range r.Findings {
				if f.Rule == "KD434" || f.Rule == "KD435" {
					t.Errorf("%s for %q", f.Rule, tc.line)
				}
			}
			continue
		}
		f := only(t, r)
		expect(t, f, tc.rule, "Deployment shop/web", tc.has)
		if !strings.Contains(f.Fix, tc.fix) {
			t.Errorf("fix %q lacks %q", f.Fix, tc.fix)
		}
	}
}

func TestMongoReplicaSetMembersUnreachable(t *testing.T) {
	s := limitApp(`pymongo.errors.ServerSelectionTimeoutError: localhost:27017: [Errno 111] Connection refused (configured timeouts: socketTimeoutMS: 20000.0ms, connectTimeoutMS: 20000.0ms), Timeout: 30s, Topology Description: <TopologyDescription id: 6751, topology_type: ReplicaSetNoPrimary, servers: [<ServerDescription ('localhost', 27017) server_type: Unknown, rtt: None, error=AutoReconnect('localhost:27017: [Errno 111] Connection refused')>]>`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "MONGO_URL", Value: "mongodb://mongo:27017/shop?replicaSet=rs0"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD438", "Deployment shop/web", "finds the MongoDB replica set through MONGO_URL and then cannot reach its member at localhost:27017", "initiated with localhost")
	if !strings.Contains(f.Fix, "directConnection=true") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"MongoServerSelectionError: getaddrinfo ENOTFOUND mongo-0"}
	expect(t, only(t, Diagnose(s)), "KD438", "Deployment shop/web", "cannot reach its member at mongo-0, the address", "rs.initiate() lists when given no configuration")
	// The fault suite's mongosh said this in one run and MongoServerSelectionError in the others.
	s.Logs[0].Lines = []string{"MongoNetworkError: getaddrinfo ENOTFOUND mongo-0"}
	expect(t, only(t, Diagnose(s)), "KD438", "Deployment shop/web", "cannot reach its member at mongo-0, the address", "rs.initiate() lists when given no configuration")
	s.Logs[0].Lines = []string{"MongoNetworkError: getaddrinfo ENOTFOUND mongo-0.db.internal"}
	if f := only(t, Diagnose(s)); f.Rule != "KD438" || strings.Contains(f.Cause, "bare host name") {
		t.Errorf("a member's full name: %s %s", f.Rule, f.Cause)
	}
	s.Logs[0].Lines = []string{"pymongo.errors.ServerSelectionTimeoutError: localhost:27017: [Errno 111] Connection refused, Timeout: 30s"}
	// The address the app was given itself is not this rule.
	s.Pods[0].Spec.Containers[0].Env[0].Value = "mongodb://localhost:27017/shop"
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD438" {
			t.Errorf("KD438 for the app's own address: %s", f.Cause)
		}
	}
}

func TestSearchIndexDoesNotExist(t *testing.T) {
	s := limitApp(`elasticsearch.NotFoundError: NotFoundError(404, 'index_not_found_exception', 'no such index [orders-v2]', orders-v2, index_or_alias)`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD439", "Deployment shop/web", "has no index or alias orders-v2")
	if !strings.Contains(f.Fix, "_cat/aliases") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestRedisClientAndServerDisagreeAboutClusterMode(t *testing.T) {
	s := limitApp("redis.exceptions.ResponseError: MOVED 12182 10.244.0.7:6379")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "REDIS_URL", Value: "redis://cache:6379/0"}}
	s.Pods = append(s.Pods, redisPod("--cluster-enabled", "yes"))
	s.Services = []kube.Service{service("cache", map[string]string{"app": "cache"}, port(6379))}
	s.EndpointSlices = []kube.EndpointSlice{slice("cache", 1)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD441", "Deployment shop/web", "Redis runs as a cluster, and the app's client is a plain one", "slot 12182 lives on node 10.244.0.7:6379", "the Redis pod cache-0 runs with --cluster-enabled yes")
	if !strings.Contains(f.Fix, "RedisCluster") || !hasEvidence(f, "Pod shop/cache-0") {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence)
	}

	// A cluster client against a standalone server.
	s.Pods[1] = redisPod()
	s.Logs[0].Lines = []string{"redis.exceptions.RedisClusterException: ERR This instance has cluster support disabled"}
	expect(t, only(t, Diagnose(s)), "KD441", "Deployment shop/web", "the app's client runs in cluster mode", "the Redis pod cache-0 sets no --cluster-enabled")
	s.Pods, s.Services, s.EndpointSlices = s.Pods[:1], nil, nil

	for _, tc := range []struct{ line, has, fix string }{
		{"ReplyError: CROSSSLOT Keys in request don't hash to the same slot", "whose keys hash to different slots", "hash tag"},
		{"redis.exceptions.ClusterDownError: CLUSTERDOWN Hash slot not served", "never joined into a cluster that assigns the 16384 slots", "redis-cli --cluster create"},
		{"ERR: ASK 3999 10.244.0.9:6379", "answered ASK 3999", "cluster client"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		f := only(t, Diagnose(s))
		expect(t, f, "KD441", "Deployment shop/web", tc.has)
		if !strings.Contains(f.Fix, tc.fix) {
			t.Errorf("%s: fix %q", tc.has, f.Fix)
		}
	}
	// A log that only mentions moving is not a redirect.
	for _, l := range []string{"MOVED to new office", "MOVED 3 items to the archive", "ASK 2 questions"} {
		s.Logs[0].Lines = []string{l}
		for _, f := range Diagnose(s).Findings {
			if f.Rule == "KD441" {
				t.Errorf("KD441 on %q", l)
			}
		}
	}
}

func TestAppNeedsAMongoReplicaSet(t *testing.T) {
	s := limitApp("MongoServerError: Transaction numbers are only allowed on a replica set member or mongos")
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "MONGO_URL", Value: "mongodb://mongo:27017/shop"}}
	m := pod("mongo-0", "")
	m.Metadata.Labels = map[string]string{"app": "mongo"}
	m.Spec.Containers = []kube.Container{{Name: "mongo", Image: "docker.io/library/mongo:8.3.13@sha256:0123"}}
	m.Status.ContainerStatuses[0].Name = "mongo"
	s.Pods = append(s.Pods, m)
	s.Services = []kube.Service{service("mongo", map[string]string{"app": "mongo"}, port(27017))}
	s.EndpointSlices = []kube.EndpointSlice{slice("mongo", 1)}
	f := only(t, Diagnose(s))
	expect(t, f, "KD443", "Deployment shop/web", "the app uses a transaction, which MongoDB allows only on a replica set", "the MongoDB pod mongo-0 runs mongod without --replSet")
	if !strings.Contains(f.Fix, "--replSet rs0, run rs.initiate()") || !hasEvidence(f, "Pod shop/mongo-0") {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence)
	}
	// What the app logs when a driver rewrites the server's sentence: mongosh in the fault suite's run, and Go's driver.
	for _, l := range []string{"MongoServerError: This MongoDB deployment does not support retryable writes. Please add retryWrites=false to your connection string.",
		"2026/12/24 08:19:02 insert order: this MongoDB deployment does not support retryable writes. Please add retryWrites=false to your connection string"} {
		s.Logs[0].Lines = []string{l}
		f := only(t, Diagnose(s))
		expect(t, f, "KD443", "Deployment shop/web", "the app uses a transaction, which MongoDB allows only on a replica set", "runs mongod without --replSet")
		if !strings.Contains(f.Fix, "retryWrites=false, does not help") {
			t.Errorf("fix %q", f.Fix)
		}
	}
	// Said of a server that is not known to be a standalone mongod, it is quoted and no more.
	s.Pods[1].Spec.Containers[0].Args = []string{"--replSet", "rs0"}
	if f := only(t, Diagnose(s)); f.Rule != "KD110" {
		t.Errorf("a replica set's member: %s %s", f.Rule, f.Cause)
	}
	s.Pods, s.Services, s.EndpointSlices = s.Pods[:1], nil, nil
	if f := only(t, Diagnose(s)); f.Rule != "KD110" {
		t.Errorf("a server outside the cluster: %s %s", f.Rule, f.Cause)
	}
	for _, tc := range []struct{ line, has string }{
		{"Invalid `prisma.order.create()` invocation: Prisma needs to perform transactions, which requires your MongoDB server to be run as a replica set. https://pris.ly/d/mongodb-replica-set", "transactions, which Prisma uses for every write"},
		{"pymongo.errors.OperationFailure: The $changeStream stage is only supported on replica sets, full error: {'ok': 0.0, 'code': 40573}", "a change stream"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		expect(t, only(t, Diagnose(s)), "KD443", "Deployment shop/web", tc.has)
	}
}

func TestAppDeclaresARabbitMQQueueWithOtherSettings(t *testing.T) {
	s := limitApp(`pika.exceptions.ChannelClosedByBroker: (406, "PRECONDITION_FAILED - inequivalent arg 'x-queue-type' for queue 'orders' in vhost '/': received the value 'classic' of type 'longstr' but current is none")`)
	f := only(t, Diagnose(s))
	expect(t, f, "KD444", "Deployment shop/web", "RabbitMQ refuses its declaration of queue orders in vhost /", "the queue exists without x-queue-type, the app declares it with x-queue-type classic")
	if !strings.Contains(f.Fix, "cannot be changed in place") {
		t.Errorf("fix %q", f.Fix)
	}
	for _, tc := range []struct{ line, has string }{
		{`Error: Channel closed by server: 406 (PRECONDITION-FAILED) with message "PRECONDITION_FAILED - inequivalent arg 'durable' for queue 'orders' in vhost '/': received 'false' but current is 'true'"`, "the queue exists with durable true, the app declares it with durable false"},
		{`amqp.exceptions.PreconditionFailed: Exchange.declare: (406) PRECONDITION_FAILED - inequivalent arg 'type' for exchange 'events' in vhost 'shop': received 'topic' but current is 'direct'`, "exchange events in vhost shop: the exchange exists with type direct, the app declares it with type topic"},
	} {
		s.Logs[0].Lines = []string{tc.line}
		f := only(t, Diagnose(s))
		expect(t, f, "KD444", "Deployment shop/web", tc.has)
		if strings.Contains(f.Fix, "cannot be changed in place") {
			t.Errorf("%s: fix %q", tc.has, f.Fix)
		}
	}
}

func TestObjectStoreRefusesTheAccessKey(t *testing.T) {
	s := limitApp("botocore.exceptions.ClientError: An error occurred (InvalidAccessKeyId) when calling the PutObject operation: The AWS Access Key Id you provided does not exist in our records.")
	from := func(name, key string) kube.EnvVar {
		return kube.EnvVar{Name: name, ValueFrom: &kube.EnvVarSource{SecretKeyRef: &kube.KeyRef{Name: "s3", Key: key}}}
	}
	s.Secrets = []kube.KeySet{keys("shop", "s3", "id", "secret")}
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{from("AWS_ACCESS_KEY_ID", "id"), from("AWS_SECRET_ACCESS_KEY", "secret"), {Name: "AWS_ENDPOINT_URL", Value: "http://store:7070"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD427", "Deployment shop/web", "does not know the access key", "takes AWS_ACCESS_KEY_ID from Secret s3 key id", "calls the store at http://store:7070")
	s.Logs[0].Lines = []string{"SignatureDoesNotMatch: The request signature we calculated does not match the signature you provided. Check your key and signing method."}
	f = only(t, Diagnose(s))
	expect(t, f, "KD427", "Deployment shop/web", "knows the app's access key", "takes AWS_SECRET_ACCESS_KEY from Secret s3 key secret")
	// The same of another of AWS's APIs, and temporary credentials somebody copied.
	for said, want := range map[string]string{
		"botocore.exceptions.ClientError: An error occurred (InvalidClientTokenId) when calling the GetCallerIdentity operation: The security token included in the request is invalid.":                                                                                                                              "exits because AWS does not know the access key",
		"botocore.exceptions.ClientError: An error occurred (UnrecognizedClientException) when calling the ListTables operation: The security token included in the request is invalid.":                                                                                                                              "exits because AWS does not know the access key",
		"botocore.exceptions.ClientError: An error occurred (SignatureDoesNotMatch) when calling the GetCallerIdentity operation: The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method. Consult the service documentation for details.": "exits because AWS knows the app's access key",
		"botocore.exceptions.ClientError: An error occurred (ExpiredToken) when calling the ListObjectsV2 operation: The provided token has expired.":                                                                                                                                                                 "temporary ones, with a session token, and have run out",
		"botocore.exceptions.ClientError: An error occurred (ExpiredTokenException) when calling the Scan operation: The security token included in the request is expired":                                                                                                                                           "exits because AWS no longer accepts the app's credentials: they are temporary ones",
	} {
		s.Logs[0].Lines = []string{said}
		f = only(t, Diagnose(s))
		expect(t, f, "KD427", "Deployment shop/web", want)
		if strings.Contains(said, "Expired") != strings.Contains(f.Fix, "an identity of its own") {
			t.Errorf("%s: fix %q", said, f.Fix)
		}
	}
	// A key that may not do something is a policy's matter, and its code another one.
	s.Logs[0].Lines = []string{"botocore.exceptions.ClientError: An error occurred (AccessDenied) when calling the PutObject operation: Access Denied."}
	if f := only(t, Diagnose(s)); f.Rule == "KD427" {
		t.Errorf("AccessDenied: %s", f.Cause)
	}
}
