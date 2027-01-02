#!/usr/bin/env bash
# Runs the fault suite: a fresh kind cluster, every scenario in faults/ applied to it, kube-diagnose and k8sgpt (and
# HolmesGPT when HOLMES_MODEL is set) run on each broken namespace, and the outputs scored.
#
# It never uses your kubeconfig: kind writes the cluster's credentials to .faults/kubeconfig, and faultsuite refuses
# any context that is not kind-*. Needs Docker and Go. On linux/amd64 it downloads kind, k8sgpt and HolmesGPT and
# checks each against the checksum in faults/versions.env; elsewhere it uses kind and k8sgpt from PATH.
#
#   hack/faults.sh                          # run and score
#   HOLMES_MODEL=<litellm model> hack/faults.sh   # also HolmesGPT; needs that provider's API key in the environment
#   KEEP_CLUSTER=1 hack/faults.sh           # leave the cluster up afterwards (kind delete cluster --name kd-faults)
#   FAULTS_ONLY=crashloop,oom hack/faults.sh  # only these scenarios (a partial run: not one to commit as results)
#   FAULTS_ONLY='healthy*' hack/faults.sh      # only the healthy controls
#   FAULTS_PART=1/2 hack/faults.sh          # the first half of the scenarios, run and not scored (faults.yml joins both)
#
# hack/score-faults.sh scores the run, and says what fails it.
set -euo pipefail
cd "$(dirname "$0")/.."
while IFS='=' read -r key value; do
  [[ -z "$key" || "$key" == \#* ]] && continue
  [ -n "${!key:-}" ] || export "$key=$value"
done < faults/versions.env

work=.faults
mkdir -p "$work/bin"

# The ${a[@]+"${a[@]}"} form expands an empty array under set -u on every bash, including macOS's 3.2.
only_args=()
[ -n "${FAULTS_ONLY:-}" ] && only_args=(--only "$FAULTS_ONLY")
part_args=()
if [ -n "${FAULTS_PART:-}" ]; then
  part_args=(--part "$FAULTS_PART")
  # A few scenarios dealt out over two clusters may leave one with none: that part is done before it starts.
  names="$(go run ./cmd/faultsuite list --out "$work" "${part_args[@]}" ${only_args[@]+"${only_args[@]}"})"
  if [ -z "$names" ]; then
    echo "faults.sh: part $FAULTS_PART has no scenario to run" >&2
    exit 0
  fi
fi
platform="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"

fetch() { # url sha256 dest
  curl -fsSL --retry 3 -o "$3" "$1"
  if command -v sha256sum >/dev/null; then
    echo "$2  $3" | sha256sum -c --quiet -
  else
    echo "$2  $3" | shasum -a 256 -c --quiet -
  fi
}

if [ "$platform" = "linux-x86_64" ]; then
  [ -x "$work/bin/kind" ] || { fetch "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64" "$KIND_SHA256_LINUX_AMD64" "$work/bin/kind"; chmod +x "$work/bin/kind"; }
  if [ ! -x "$work/bin/k8sgpt" ]; then
    fetch "https://github.com/k8sgpt-ai/k8sgpt/releases/download/$K8SGPT_VERSION/k8sgpt_Linux_x86_64.tar.gz" "$K8SGPT_SHA256_LINUX_AMD64" "$work/k8sgpt.tar.gz"
    tar -xzf "$work/k8sgpt.tar.gz" -C "$work/bin" k8sgpt
  fi
  kind="$work/bin/kind"; k8sgpt="$work/bin/k8sgpt"
else
  echo "faults.sh: $platform has no pinned downloads; using kind and k8sgpt from PATH, unverified" >&2
  kind="$(command -v kind)"; k8sgpt="$(command -v k8sgpt || true)"
fi

holmes_args=()
if [ -n "${HOLMES_MODEL:-}" ]; then
  [ "$platform" = "linux-x86_64" ] || { echo "faults.sh: HolmesGPT is pinned for linux/amd64 only" >&2; exit 1; }
  if [ ! -d "$work/holmes" ]; then
    fetch "https://github.com/HolmesGPT/holmesgpt/releases/download/$HOLMES_VERSION/holmes-linux-amd64-$HOLMES_VERSION.zip" "$HOLMES_SHA256_LINUX_AMD64" "$work/holmes.zip"
    mkdir -p "$work/holmes" && unzip -q "$work/holmes.zip" -d "$work/holmes"
  fi
  holmes_bin="$(find "$work/holmes" -type f -name holmes -perm -u+x | head -n 1)"
  [ -n "$holmes_bin" ] || { echo "faults.sh: no holmes executable in the release zip" >&2; exit 1; }
  holmes_args=(--holmes "$holmes_bin" --holmes-model "$HOLMES_MODEL")
fi

if ! "$kind" get clusters 2>/dev/null | grep -qx kd-faults; then
  "$kind" create cluster --name kd-faults --image "$KIND_NODE_IMAGE" --config hack/kind-faults.yaml --kubeconfig "$work/kubeconfig" --wait 180s
else
  "$kind" get kubeconfig --name kd-faults > "$work/kubeconfig"
fi

# The Gateway API's CRDs go in before the scenarios, some of which create Gateways and routes.
[ -f "$work/gateway-api-$GATEWAY_API_VERSION.yaml" ] || fetch "https://github.com/kubernetes-sigs/gateway-api/releases/download/$GATEWAY_API_VERSION/standard-install.yaml" "$GATEWAY_API_SHA256" "$work/gateway-api-$GATEWAY_API_VERSION.yaml"
kubectl --kubeconfig "$work/kubeconfig" apply --server-side -f "$work/gateway-api-$GATEWAY_API_VERSION.yaml" >/dev/null
kubectl --kubeconfig "$work/kubeconfig" wait --for condition=Established --timeout 120s \
  crd/gatewayclasses.gateway.networking.k8s.io crd/gateways.gateway.networking.k8s.io crd/httproutes.gateway.networking.k8s.io crd/grpcroutes.gateway.networking.k8s.io

# Kueue goes in before the scenarios too, for those with a Job that waits in one of its queues. Its webhooks answer
# for every pod and Job of the cluster from then on, so the suite waits until they do: a scenario applied earlier
# would have its objects refused.
[ -f "$work/kueue-$KUEUE_VERSION.yaml" ] || fetch "https://github.com/kubernetes-sigs/kueue/releases/download/$KUEUE_VERSION/manifests.yaml" "$KUEUE_SHA256" "$work/kueue-$KUEUE_VERSION.yaml"
sed "s#image: registry.k8s.io/kueue/kueue:$KUEUE_VERSION\$#image: $KUEUE_IMAGE#" "$work/kueue-$KUEUE_VERSION.yaml" > "$work/kueue-pinned.yaml"
grep -q "image: $KUEUE_IMAGE\$" "$work/kueue-pinned.yaml" || { echo "faults.sh: Kueue's manifest does not name the image $KUEUE_VERSION is pinned to" >&2; exit 1; }
kubectl --kubeconfig "$work/kubeconfig" apply --server-side -f "$work/kueue-pinned.yaml" >/dev/null
kubectl --kubeconfig "$work/kubeconfig" -n kueue-system rollout status deployment/kueue-controller-manager --timeout 300s >/dev/null
kueue_ready=""
for _ in $(seq 1 60); do
  if printf 'apiVersion: kueue.x-k8s.io/v1beta2\nkind: ResourceFlavor\nmetadata:\n  name: kd-faults-probe\n' |
    kubectl --kubeconfig "$work/kubeconfig" apply --dry-run=server -f - >/dev/null 2>&1; then
    kueue_ready=yes
    break
  fi
  sleep 2
done
[ -n "$kueue_ready" ] || { echo "faults.sh: Kueue's webhook did not answer within two minutes" >&2; exit 1; }
# An aggregated API that is not available makes every kubectl call slow, and Kueue installs one (its visibility
# API), which answers a little after the webhook does. Wait for it, and say how each stands rather than leave a slow
# run unexplained.
kubectl --kubeconfig "$work/kubeconfig" wait --for condition=Available --timeout 120s \
  apiservices.apiregistration.k8s.io -l app.kubernetes.io/name=kueue >/dev/null 2>&1 ||
  echo "faults.sh: Kueue's aggregated API is not available after two minutes; going on" >&2
kubectl --kubeconfig "$work/kubeconfig" get apiservices.apiregistration.k8s.io \
  -o jsonpath='{range .items[?(@.spec.service)]}{.metadata.name}{" Available="}{.status.conditions[?(@.type=="Available")].status}{" "}{.status.conditions[?(@.type=="Available")].reason}{"\n"}{end}' |
  sed 's/^/faults.sh: aggregated API /' >&2

# KEDA goes in before the scenarios too, for those with a ScaledObject or ScaledJob. Its webhook answers for every
# ScaledObject from then on, and its metrics server is an aggregated API (external.metrics.k8s.io), which makes every
# kubectl call slow and keeps deleted namespaces from going while it is unavailable: the suite waits for both.
[ -f "$work/keda-$KEDA_VERSION.yaml" ] || fetch "https://github.com/kedacore/keda/releases/download/v$KEDA_VERSION/keda-$KEDA_VERSION.yaml" "$KEDA_SHA256" "$work/keda-$KEDA_VERSION.yaml"
sed -e "s#image: ghcr.io/kedacore/keda:$KEDA_VERSION\$#image: $KEDA_IMAGE#" \
  -e "s#image: ghcr.io/kedacore/keda-metrics-apiserver:$KEDA_VERSION\$#image: $KEDA_METRICS_IMAGE#" \
  -e "s#image: ghcr.io/kedacore/keda-admission-webhooks:$KEDA_VERSION\$#image: $KEDA_WEBHOOKS_IMAGE#" \
  "$work/keda-$KEDA_VERSION.yaml" > "$work/keda-pinned.yaml"
for image in "$KEDA_IMAGE" "$KEDA_METRICS_IMAGE" "$KEDA_WEBHOOKS_IMAGE"; do
  grep -q "image: $image\$" "$work/keda-pinned.yaml" || { echo "faults.sh: KEDA's manifest does not name the image $image is pinned from" >&2; exit 1; }
done
if grep -E '^ +image: ghcr.io/kedacore/' "$work/keda-pinned.yaml" | grep -qv '@sha256:'; then
  echo "faults.sh: KEDA's manifest runs an image that is not pinned by digest" >&2; exit 1
fi
kubectl --kubeconfig "$work/kubeconfig" apply --server-side -f "$work/keda-pinned.yaml" >/dev/null
for d in keda-operator keda-metrics-apiserver keda-admission; do
  kubectl --kubeconfig "$work/kubeconfig" -n keda rollout status "deployment/$d" --timeout 300s >/dev/null
done
keda_ready=""
for _ in $(seq 1 60); do
  if printf 'apiVersion: keda.sh/v1alpha1\nkind: ScaledObject\nmetadata:\n  name: kd-faults-probe\n  namespace: default\nspec:\n  scaleTargetRef:\n    name: kd-faults-probe\n  triggers:\n  - type: cron\n    metadata:\n      timezone: Etc/UTC\n      start: 0 0 * * *\n      end: 0 1 * * *\n      desiredReplicas: "1"\n' |
    kubectl --kubeconfig "$work/kubeconfig" apply --dry-run=server -f - >/dev/null 2>&1; then
    keda_ready=yes
    break
  fi
  sleep 2
done
[ -n "$keda_ready" ] || { echo "faults.sh: KEDA's webhook did not answer within two minutes" >&2; exit 1; }
kubectl --kubeconfig "$work/kubeconfig" wait --for condition=Available --timeout 180s \
  apiservices.apiregistration.k8s.io/v1beta1.external.metrics.k8s.io >/dev/null 2>&1 ||
  echo "faults.sh: KEDA's metrics API is not available after three minutes; going on" >&2
kubectl --kubeconfig "$work/kubeconfig" get apiservices.apiregistration.k8s.io v1beta1.external.metrics.k8s.io \
  -o jsonpath='{.metadata.name}{" Available="}{.status.conditions[?(@.type=="Available")].status}{" "}{.status.conditions[?(@.type=="Available")].reason}{"\n"}' |
  sed 's/^/faults.sh: aggregated API /' >&2

# The Prometheus Operator goes in too, and with it one Prometheus in the namespace monitoring
# (hack/faults-prometheus.yaml), for the scenarios with a ServiceMonitor, a PodMonitor or a PrometheusRule. The
# operator has no webhook here, as its bundle has none: what it does not accept it skips, and says so in an event.
po="$work/prometheus-operator-$PROMETHEUS_OPERATOR_VERSION.yaml"
[ -f "$po" ] || fetch "https://github.com/prometheus-operator/prometheus-operator/releases/download/$PROMETHEUS_OPERATOR_VERSION/bundle.yaml" "$PROMETHEUS_OPERATOR_SHA256" "$po"
sed -e "s#image: quay.io/prometheus-operator/prometheus-operator:$PROMETHEUS_OPERATOR_VERSION\$#image: $PROMETHEUS_OPERATOR_IMAGE#" \
  -e "s#--prometheus-config-reloader=quay.io/prometheus-operator/prometheus-config-reloader:$PROMETHEUS_OPERATOR_VERSION\$#--prometheus-config-reloader=$PROMETHEUS_CONFIG_RELOADER_IMAGE#" \
  "$po" > "$work/prometheus-operator-pinned.yaml"
grep -q "image: $PROMETHEUS_OPERATOR_IMAGE\$" "$work/prometheus-operator-pinned.yaml" &&
  grep -q -- "--prometheus-config-reloader=$PROMETHEUS_CONFIG_RELOADER_IMAGE\$" "$work/prometheus-operator-pinned.yaml" ||
  { echo "faults.sh: the Prometheus Operator's bundle does not name the images $PROMETHEUS_OPERATOR_VERSION is pinned from" >&2; exit 1; }
if grep -E 'quay.io/prometheus-operator/' "$work/prometheus-operator-pinned.yaml" | grep -E '^ +(image:|- --)' | grep -qv '@sha256:'; then
  echo "faults.sh: the Prometheus Operator's bundle runs an image that is not pinned by digest" >&2; exit 1
fi
kubectl --kubeconfig "$work/kubeconfig" apply --server-side -f "$work/prometheus-operator-pinned.yaml" >/dev/null
kubectl --kubeconfig "$work/kubeconfig" wait --for condition=Established --timeout 120s \
  crd/prometheuses.monitoring.coreos.com crd/servicemonitors.monitoring.coreos.com crd/podmonitors.monitoring.coreos.com crd/prometheusrules.monitoring.coreos.com >/dev/null
kubectl --kubeconfig "$work/kubeconfig" -n default rollout status deployment/prometheus-operator --timeout 300s >/dev/null
sed -e "s#PROMETHEUS_IMAGE\$#$PROMETHEUS_IMAGE#" -e "s#PROMETHEUS_VERSION\$#$PROMETHEUS_VERSION#" hack/faults-prometheus.yaml |
  kubectl --kubeconfig "$work/kubeconfig" apply -f - >/dev/null
kubectl --kubeconfig "$work/kubeconfig" -n monitoring wait --for condition=Available --timeout 300s prometheus/k8s >/dev/null ||
  { kubectl --kubeconfig "$work/kubeconfig" -n monitoring get prometheus,statefulset,pods -o wide >&2; echo "faults.sh: Prometheus k8s is not available after five minutes" >&2; exit 1; }

# cert-manager goes in too, for the scenarios whose Secret a Certificate writes. Its webhook answers for every
# Certificate and issuer from then on, once cainjector has given it a certificate of its own: the suite waits for that.
cm="$work/cert-manager-$CERT_MANAGER_VERSION.yaml"
[ -f "$cm" ] || fetch "https://github.com/cert-manager/cert-manager/releases/download/$CERT_MANAGER_VERSION/cert-manager.yaml" "$CERT_MANAGER_SHA256" "$cm"
sed -e "s#quay.io/jetstack/cert-manager-controller:$CERT_MANAGER_VERSION\"#$CERT_MANAGER_CONTROLLER_IMAGE\"#" \
  -e "s#quay.io/jetstack/cert-manager-webhook:$CERT_MANAGER_VERSION\"#$CERT_MANAGER_WEBHOOK_IMAGE\"#" \
  -e "s#quay.io/jetstack/cert-manager-cainjector:$CERT_MANAGER_VERSION\"#$CERT_MANAGER_CAINJECTOR_IMAGE\"#" \
  -e "s#=quay.io/jetstack/cert-manager-acmesolver:$CERT_MANAGER_VERSION\$#=$CERT_MANAGER_ACMESOLVER_IMAGE#" \
  "$cm" > "$work/cert-manager-pinned.yaml"
for image in "$CERT_MANAGER_CONTROLLER_IMAGE" "$CERT_MANAGER_WEBHOOK_IMAGE" "$CERT_MANAGER_CAINJECTOR_IMAGE" "$CERT_MANAGER_ACMESOLVER_IMAGE"; do
  grep -qF "$image" "$work/cert-manager-pinned.yaml" || { echo "faults.sh: cert-manager's manifest does not name the image $image is pinned from" >&2; exit 1; }
done
if grep -E '^ +(image:|- --acme).*quay.io/' "$work/cert-manager-pinned.yaml" | grep -qv '@sha256:'; then
  echo "faults.sh: cert-manager's manifest runs an image that is not pinned by digest" >&2; exit 1
fi
kubectl --kubeconfig "$work/kubeconfig" apply --server-side -f "$work/cert-manager-pinned.yaml" >/dev/null
for d in cert-manager cert-manager-cainjector cert-manager-webhook; do
  kubectl --kubeconfig "$work/kubeconfig" -n cert-manager rollout status "deployment/$d" --timeout 300s >/dev/null
done
cm_ready=""
for _ in $(seq 1 60); do
  if printf 'apiVersion: cert-manager.io/v1\nkind: Issuer\nmetadata:\n  name: kd-faults-probe\n  namespace: default\nspec:\n  selfSigned: {}\n' |
    kubectl --kubeconfig "$work/kubeconfig" apply --dry-run=server -f - >/dev/null 2>&1; then
    cm_ready=yes
    break
  fi
  sleep 2
done
[ -n "$cm_ready" ] || { echo "faults.sh: cert-manager's webhook did not answer within two minutes" >&2; exit 1; }

# External Secrets Operator goes in the same way, in the namespace default, where its release manifest puts it.
eso="$work/external-secrets-$EXTERNAL_SECRETS_VERSION.yaml"
[ -f "$eso" ] || fetch "https://github.com/external-secrets/external-secrets/releases/download/$EXTERNAL_SECRETS_VERSION/external-secrets.yaml" "$EXTERNAL_SECRETS_SHA256" "$eso"
sed "s#image: ghcr.io/external-secrets/external-secrets:$EXTERNAL_SECRETS_VERSION\$#image: $EXTERNAL_SECRETS_IMAGE#" "$eso" > "$work/external-secrets-pinned.yaml"
grep -q "image: $EXTERNAL_SECRETS_IMAGE\$" "$work/external-secrets-pinned.yaml" || { echo "faults.sh: External Secrets Operator's manifest does not name the image $EXTERNAL_SECRETS_VERSION is pinned to" >&2; exit 1; }
kubectl --kubeconfig "$work/kubeconfig" apply --server-side -f "$work/external-secrets-pinned.yaml" >/dev/null
for d in external-secrets external-secrets-cert-controller external-secrets-webhook; do
  kubectl --kubeconfig "$work/kubeconfig" -n default rollout status "deployment/$d" --timeout 300s >/dev/null
done
eso_ready=""
for _ in $(seq 1 60); do
  if printf 'apiVersion: external-secrets.io/v1\nkind: SecretStore\nmetadata:\n  name: kd-faults-probe\n  namespace: default\nspec:\n  provider:\n    fake:\n      data: [{key: a, value: b}]\n' |
    kubectl --kubeconfig "$work/kubeconfig" apply --dry-run=server -f - >/dev/null 2>&1; then
    eso_ready=yes
    break
  fi
  sleep 2
done
[ -n "$eso_ready" ] || { echo "faults.sh: External Secrets Operator's webhook did not answer within two minutes" >&2; exit 1; }

make build
gpt_args=()
[ -n "$k8sgpt" ] && gpt_args=(--k8sgpt "$k8sgpt")
go run ./cmd/faultsuite run --kubeconfig "$work/kubeconfig" --out "$work" ${part_args[@]+"${part_args[@]}"} ${only_args[@]+"${only_args[@]}"} ${gpt_args[@]+"${gpt_args[@]}"} ${holmes_args[@]+"${holmes_args[@]}"}
scored=0
[ -n "${FAULTS_PART:-}" ] || hack/score-faults.sh || scored=$?

if [ -z "${KEEP_CLUSTER:-}" ]; then
  "$kind" delete cluster --name kd-faults
fi
exit "$scored"
