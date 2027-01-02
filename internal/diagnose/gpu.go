package diagnose

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// An app that looked for a GPU and found no device or no driver: PyTorch, NVML (nvidia-smi), the CUDA runtime, and
// vLLM, which cannot tell which device to serve on.
var reNoGPU = regexp.MustCompile(`Found no NVIDIA driver on your system|No CUDA GPUs are available|no CUDA-capable device is detected|CUDA_ERROR_NO_DEVICE|Failed to initialize NVML|NVML Shared Library Not Found|nvidia-smi: (?:command )?not found|lib(?:nvidia-ml|cuda)\.so(?:\.1)?: cannot open shared object file|Failed to infer device type`)

// gpuResources are the extended resources a container asks a GPU by.
var reGPUResource = regexp.MustCompile(`^(?:nvidia\.com/(?:gpu|mig-)|amd\.com/gpu|gpu\.intel\.com/|habana\.ai/gaudi)`)

// gpuAsked returns the GPU resource a container requests and how many, or "" when it requests none.
func gpuAsked(c kube.Container) (res, count string) {
	names := sortedKeys(c.Resources.Limits)
	for _, k := range sortedKeys(c.Resources.Requests) {
		names = append(names, k)
	}
	for _, k := range names {
		if reGPUResource.MatchString(k) {
			n := c.Resources.Limits[k]
			if n == "" {
				n = c.Resources.Requests[k]
			}
			return k, n
		}
	}
	return "", ""
}

// gpuNodes names the GPU resources the snapshot's nodes advertise, with how many nodes have each.
func gpuNodes(ix *index) map[string]int {
	out := map[string]int{}
	for _, n := range ix.s.Nodes {
		for k, v := range n.Status.Allocatable {
			if reGPUResource.MatchString(k) && v != "0" && v != "" {
				out[k]++
			}
		}
	}
	return out
}

// lastMatch returns the newest line of a log that a pattern matches.
func lastMatch(lines []string, re *regexp.Regexp) (string, []string) {
	for i := len(lines) - 1; i >= 0; i-- {
		if m := re.FindStringSubmatch(lines[i]); m != nil {
			return lines[i], m
		}
	}
	return "", nil
}

// noGPU finds a container that exits because the app looks for a GPU and finds none. A container gets a GPU only
// by asking for one: the device plugin hands the device to containers with an nvidia.com/gpu limit (or a resource
// claim), and the NVIDIA runtime mounts the driver's libraries only for those.
func noGPU(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reNoGPU)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	said := fmt.Sprintf("its log says: %q", clip(line, 200))
	spec := Evidence{Object: p.Ref(), What: fmt.Sprintf("container %s's resources", cs.Name),
		Command: cmdGet("pod", p.Metadata.Namespace, p.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].resources}{" "}{.spec.runtimeClassName}`, cs.Name))}
	res, count := gpuAsked(c)
	if res != "" {
		return gpuDriverMissing(ix, p, cs, c, res, count, said, append(ev, spec))
	}
	if len(p.Spec.ResourceClaims) > 0 {
		return nil
	}
	cause := fmt.Sprintf("container %s exits because the app looks for a GPU and finds none: the container requests none (no nvidia.com/gpu limit and no resource claim), so no device is given to it and no driver is mounted in it", cs.Name)
	fix := fmt.Sprintf("Request the GPU in container %s: resources.limits with nvidia.com/gpu: 1 (a GPU is requested as a limit, in whole devices).", cs.Name)
	have := gpuNodes(ix)
	switch {
	case len(have) > 0:
		names := sortedKeys(have)
		fix = fmt.Sprintf("Request the GPU in container %s: resources.limits with %s: 1 (the resource the cluster's nodes advertise; a GPU is requested as a limit, in whole devices).", cs.Name, names[0])
	case len(ix.s.Nodes) > 0 && ix.read("nodes"):
		cause += fmt.Sprintf("; none of the cluster's %s advertises a GPU either", plural(len(ix.s.Nodes), "node"))
		fix += " No node advertises a GPU resource now, so the pod would then wait for one: the cluster needs a GPU node with its device plugin (the NVIDIA GPU operator installs it)."
	}
	return newProblem(p, cs.Name, "KD340", "App needs a GPU, and the container requests none", Critical, cause+"; "+said, "nogpu|"+cs.Name, fix, append(ev, spec)...)
}

// gpuDriverMissing is KD341: the container was given a GPU and the app still finds no driver. The device plugin
// allocates the device; it is the node's container runtime, through the NVIDIA container toolkit, that mounts the
// driver's libraries and device files into the container, and only when it runs the container with that runtime.
func gpuDriverMissing(ix *index, p kube.Pod, cs kube.ContainerStatus, c kube.Container, res, count, said string, ev []Evidence) *problem {
	cause := fmt.Sprintf("container %s has a GPU allocated (%s: %s) and the app still finds no driver: the container runtime on %s did not mount the GPU driver's libraries and devices into it", cs.Name, res, count, orNode(p.Spec.NodeName))
	fix := fmt.Sprintf("Check the NVIDIA container toolkit on %s: containerd must run the pod with the nvidia runtime (as its default runtime, or through a RuntimeClass), and the driver must be loaded on the node (the GPU operator's toolkit and driver pods there say).", orNode(p.Spec.NodeName))
	hidden := ""
	for _, e := range c.Env {
		if e.Name == "NVIDIA_VISIBLE_DEVICES" && e.ValueFrom == nil && (e.Value == "" || e.Value == "none" || e.Value == "void") {
			hidden = fmt.Sprintf("NVIDIA_VISIBLE_DEVICES=%s", e.Value)
		}
	}
	class := ""
	for _, rc := range ix.s.RuntimeClasses {
		if strings.Contains(rc.Handler, "nvidia") && (class == "" || rc.Metadata.Name < class) {
			class = rc.Metadata.Name
		}
	}
	switch {
	case hidden != "":
		cause += fmt.Sprintf("; the container sets %s, which tells the runtime to expose no GPU and overrides the device the plugin allocated", hidden)
		fix = fmt.Sprintf("Remove NVIDIA_VISIBLE_DEVICES from container %s's env: the device plugin sets it to the allocated GPU.", cs.Name)
	case class != "" && p.Spec.RuntimeClassName == "":
		cause += fmt.Sprintf("; the cluster has RuntimeClass %s for that runtime and the pod does not use it", class)
		fix = fmt.Sprintf("Set runtimeClassName: %s in the pod template: where nvidia is not containerd's default runtime, only pods of that class get the driver.", class)
		ev = append(ev, Evidence{Object: kube.Ref{Kind: "RuntimeClass", Name: class}, What: fmt.Sprintf("RuntimeClass %s exists and the pod sets no runtimeClassName", class),
			Command: cmdGet("runtimeclass", "", class, `{.handler}`)})
	}
	return newProblem(p, cs.Name, "KD341", "GPU is allocated, but its driver is not in the container", Critical, cause+"; "+said, "nodriver|"+cs.Name, fix, ev...)
}

// The GPU's own memory running out, as PyTorch, the CUDA runtime, TensorFlow and llama.cpp say it. PyTorch adds how
// much it wanted and what the device has.
var (
	reGPUOOM     = regexp.MustCompile(`CUDA out of memory|CUDA error: out of memory|CUDA_ERROR_OUT_OF_MEMORY|cudaMalloc failed: out of memory|OOM when allocating tensor|HIP out of memory`)
	reGPUOOMSize = regexp.MustCompile(`Tried to allocate ([0-9.]+ [KMG]iB)\. GPU (\d+) has a total capacity of ([0-9.]+ [KMG]iB) of which ([0-9.]+ [KMG]iB) is free`)
)

// argValue returns the value of a command-line flag of a container, written --flag value or --flag=value.
func argValue(c kube.Container, flag string) (string, bool) {
	words := append(append([]string{}, c.Command...), c.Args...)
	for i, w := range words {
		if v, ok := strings.CutPrefix(w, flag+"="); ok {
			return v, true
		}
		if w == flag && i+1 < len(words) {
			return words[i+1], true
		}
	}
	return "", false
}

// isVLLM reports whether a container runs vLLM: its image or its command says so.
func isVLLM(c kube.Container) bool {
	return strings.Contains(strings.ToLower(c.Image+" "+strings.Join(c.Command, " ")+" "+strings.Join(c.Args, " ")), "vllm")
}

// gpuOutOfMemory is KD342: the app exits because the GPU's memory is used up. This is not the container's memory
// limit: the kernel kills nothing, the exit code is the app's own, and raising the limit changes nothing.
func gpuOutOfMemory(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reGPUOOM)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	res, count := gpuAsked(c)
	cause := fmt.Sprintf("container %s exits because its GPU runs out of memory: the device's own memory, not the container's memory limit, so the kernel kills nothing and the app exits by itself", cs.Name)
	if sz := reGPUOOMSize.FindStringSubmatch(strings.Join(lines, " ")); sz != nil {
		cause += fmt.Sprintf("; it wanted %s more on GPU %s, which has %s in all and %s free", sz[1], sz[2], sz[3], sz[4])
	}
	if res != "" {
		cause += fmt.Sprintf("; the container has %s: %s", res, count)
	}
	fix := "Fit the work to the GPU: a smaller or quantized model, a smaller batch or context, or a GPU with more memory (a nodeSelector for the GPU product label picks one)."
	if isVLLM(c) {
		fix = "Fit the model to the GPU: a quantized or smaller model, a lower --max-model-len, or more GPUs with --tensor-parallel-size and a matching nvidia.com/gpu limit; or run it on a GPU with more memory (a nodeSelector for the GPU product label picks one)."
		if v, ok := argValue(c, "--gpu-memory-utilization"); ok {
			cause += fmt.Sprintf("; vLLM runs with --gpu-memory-utilization %s", v)
		}
	}
	if res != "" && count == "1" {
		fix += " If the GPU is shared (time-slicing or MPS), other pods' memory on the same device counts too."
	}
	return newProblem(p, cs.Name, "KD342", "GPU runs out of memory", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "gpuoom|"+cs.Name, fix, ev...)
}

// vLLM, once the model's weights are on the GPU, refusing to start because what is left for its KV cache cannot
// hold one request of the model's context length.
var (
	reKVCacheLen  = regexp.MustCompile(`max seq len \((\d+)\) is larger than the maximum number of tokens that can be stored in KV cache \((\d+)\)`)
	reKVCacheNone = regexp.MustCompile(`No available memory for the cache blocks`)
)

// kvCacheTooSmall is KD343: vLLM loads the weights and then finds too little GPU memory left for its KV cache.
// The model fits; one request of its full context does not.
func kvCacheTooSmall(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	util, set := argValue(c, "--gpu-memory-utilization")
	share := "its default share of the GPU's memory"
	if set {
		share = fmt.Sprintf("the share of the GPU's memory it may use (--gpu-memory-utilization %s)", util)
	}
	if line, m := lastMatch(lines, reKVCacheLen); m != nil {
		cause := fmt.Sprintf("container %s exits because vLLM has too little GPU memory left for its KV cache: after the model's weights, %s holds %s tokens of cache, and the model's context is %s tokens", cs.Name, share, m[2], m[1])
		if v, ok := argValue(c, "--max-model-len"); ok {
			cause += fmt.Sprintf(" (--max-model-len %s)", v)
		}
		fix := fmt.Sprintf("Serve a shorter context: set --max-model-len to %s or less, which is what fits. Or leave more memory for the cache: a higher --gpu-memory-utilization, a quantized model, or a GPU with more memory.", m[2])
		return newProblem(p, cs.Name, "KD343", "Model's context does not fit in the GPU memory left (vLLM)", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 220)), "kvcache|"+cs.Name, fix, ev...)
	}
	if line, m := lastMatch(lines, reKVCacheNone); m != nil {
		cause := fmt.Sprintf("container %s exits because vLLM has no GPU memory left for its KV cache: the model's weights take all of %s", cs.Name, share)
		fix := "Leave memory for the cache: a quantized or smaller model, a GPU with more memory, or more GPUs with --tensor-parallel-size and a matching nvidia.com/gpu limit. A higher --gpu-memory-utilization helps only when the weights nearly fit."
		return newProblem(p, cs.Name, "KD343", "Model's context does not fit in the GPU memory left (vLLM)", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 220)), "kvcache|"+cs.Name, fix, ev...)
	}
	return nil
}

// The Hugging Face Hub refusing a download: a gated model whose terms the account has not accepted, a private one,
// or a token that is missing or wrong.
var (
	reHubRefused = regexp.MustCompile(`GatedRepoError|Cannot access gated repo|You are trying to access a gated repo|Access to model \S+ is restricted|RepositoryNotFoundError|Invalid user token|make sure you are authenticated`)
	reHubModel   = regexp.MustCompile(`Access to model (\S+?) is restricted|huggingface\.co/(?:api/models/)?([A-Za-z0-9][\w.-]*/[\w.-]+)`)
)

// hubTokenVars are the variables huggingface_hub reads its token from.
var hubTokenVars = []string{"HF_TOKEN", "HUGGING_FACE_HUB_TOKEN", "HUGGINGFACE_HUB_TOKEN"}

// hubToken says where a container's Hugging Face token comes from: a variable set in the spec, one read from a
// Secret's key, or a Secret taken whole by envFrom. ok is false when the container has none.
func hubToken(ix *index, p kube.Pod, c kube.Container) (from string, ok bool) {
	for _, e := range c.Env {
		for _, name := range hubTokenVars {
			if e.Name != name {
				continue
			}
			switch {
			case e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil:
				return fmt.Sprintf("%s, from key %s of Secret %s", name, e.ValueFrom.SecretKeyRef.Key, e.ValueFrom.SecretKeyRef.Name), true
			case e.Value != "" || e.ValueFrom != nil:
				return name + ", set in the pod's spec", true
			}
		}
	}
	for _, ef := range c.EnvFrom {
		if ef.SecretRef == nil {
			continue
		}
		ks, exists, _ := ix.keySet("secret", p.Metadata.Namespace, ef.SecretRef.Name)
		for _, name := range hubTokenVars {
			if exists && ef.Prefix == "" && ks.Has(name) {
				return fmt.Sprintf("%s, from Secret %s (envFrom)", name, ef.SecretRef.Name), true
			}
		}
	}
	return "", false
}

// modelRefused is KD344: the model hub refuses the download the server starts with.
func modelRefused(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reHubRefused)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	model := ""
	if mm := reHubModel.FindStringSubmatch(strings.Join(lines, " ")); mm != nil {
		model = strings.TrimRight(mm[1]+mm[2], ".")
	}
	if v, ok := argValue(c, "--model"); ok && model == "" {
		model = v
	}
	what := "the model"
	if model != "" {
		what = "model " + model
	}
	all := strings.Join(lines, " ")
	from, has := hubToken(ix, p, c)
	cause := fmt.Sprintf("container %s exits because the Hugging Face Hub refuses the download of %s", cs.Name, what)
	var fix string
	switch {
	case !has:
		cause += ": the repository is gated or private, and the container has no token (none of HF_TOKEN, HUGGING_FACE_HUB_TOKEN is set)"
		fix = fmt.Sprintf("Create a Secret with a Hugging Face access token and set HF_TOKEN from it in container %s (env with valueFrom.secretKeyRef). For a gated model, the token's account must first accept the model's terms on its page.", cs.Name)
	case strings.Contains(all, "not in the authorized list") || strings.Contains(all, "403 Client Error") || strings.Contains(all, "403 Forbidden"):
		cause += fmt.Sprintf(": the repository is gated, and the account behind the container's token (%s) has not been granted access", from)
		fix = fmt.Sprintf("With the account that owns the token, open the page of %s and accept its terms (some models are approved by hand, which takes time); or use a token of an account that has access.", what)
	case strings.Contains(all, "Invalid user token"):
		cause += fmt.Sprintf(": the Hub does not accept the container's token (%s): it is wrong, revoked or expired", from)
		fix = "Put a valid token in the Secret (a token copied with a line break or quotes is refused too) and restart the pods: a Secret read into env is not re-read."
	default:
		cause += fmt.Sprintf(": the container sends a token (%s), and the Hub still does not let it read the repository: the token is not valid, its account has no access to a gated or private model, or the model's name is wrong", from)
		fix = fmt.Sprintf("Check the name of %s, that the token is valid (huggingface-cli whoami with it), and that its account has accepted the model's terms on its page.", what)
	}
	return newProblem(p, cs.Name, "KD344", "Model hub refuses the download: no token, or no access to a gated model", Critical,
		fmt.Sprintf("%s; its log says: %q", cause, clip(line, 220)), "hub|"+model, fix, ev...)
}

// reHubLimited is the Hub refusing one more request: huggingface_hub's own words since it reads the Hub's rate limit
// headers, and those of the releases before.
var (
	reHubLimited    = regexp.MustCompile(`429 Too Many Requests: you have reached your '(\w+)' rate limit|429 (?:Client Error: )?Too Many Requests for url: https?://(?:[\w.-]+\.)?(?:huggingface\.co|hf\.co)/`)
	reHubRetryAfter = regexp.MustCompile(`Retry after (\d+) seconds(?: \((\d+)/(\d+) requests remaining in current (\d+)s window\))?`)
)

// modelHubLimited is KD528: the model hub answers 429. huggingface_hub turns a refused look-up into "An error happened
// while trying to locate the file on the Hub", and transformers into "We couldn't connect", so the last lines of the log
// speak of the network, which is fine.
func modelHubLimited(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reHubLimited)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	what := "the model it serves"
	if model, ok := argValue(c, "--model"); ok {
		what = "model " + model
	}
	hub := "the Hugging Face Hub"
	if v := envValue(c, "HF_ENDPOINT"); v != "" {
		hub = "the model hub it is told to use (HF_ENDPOINT=" + v + ")"
	}
	cause := fmt.Sprintf("container %s exits because %s rate-limits its download of %s (429 Too Many Requests)", cs.Name, hub, what)
	if _, w := lastMatch(lines, reHubRetryAfter); w != nil && w[3] != "" {
		cause += fmt.Sprintf(": it allows %s requests in %s seconds", w[3], w[4])
	}
	from, has := hubToken(ix, p, c)
	var fix string
	if has {
		cause += fmt.Sprintf(". The container sends a token (%s), so the requests of everything that uses the token's account are counted together", from)
		fix = "Keep the model on a volume mounted at the cache directory (HF_HOME), so that a restart or a new replica downloads nothing. Each crash starts the download again and spends more of the limit."
	} else {
		cause += ". The container has no token, so the Hub counts its requests with all others from the same address, which a cluster behind one NAT gateway shares"
		fix = "Set HF_TOKEN from a Secret: an account has a limit of its own, and a higher one. Keep the model on a volume mounted at the cache directory (HF_HOME) too, so that a restart or a new replica downloads nothing."
	}
	ev = append(ev, envEvidence(p, cs.Name))
	return newProblem(p, cs.Name, "KD528", "Model hub rate-limits the download", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 220)), "hub429", fix, ev...)
}

// huggingface_hub failing to reach the Hub at all, or forbidden to try.
var reHubUnreachable = regexp.MustCompile(`We couldn't connect to 'https?://[^']+'|LocalEntryNotFoundError|cannot find the requested files in the (?:disk|local) cache|OfflineModeIsEnabled|outgoing traffic has been disabled|host='(?:[\w.-]*huggingface\.co|[\w.-]*hf\.co)'[^\n]*(?:Max retries exceeded|timed out|Failed to resolve)`)

// externalEgressBlocked names an egress NetworkPolicy that selects the pod when no egress rule could let a
// connection to an address outside the cluster on port 443 through: pod and namespace selectors match only pods,
// so that takes a rule with an ipBlock or with no peers at all.
func externalEgressBlocked(ix *index, p kube.Pod) string {
	first := ""
	for _, np := range ix.s.NetworkPolicies {
		if np.Metadata.Namespace != p.Metadata.Namespace || !np.AppliesToEgress() || !np.Spec.PodSelector.Matches(p.Metadata.Labels) {
			continue
		}
		if first == "" {
			first = np.Metadata.Name
		}
		for _, r := range np.Spec.Egress {
			portOK := len(r.Ports) == 0
			for _, pp := range r.Ports {
				portOK = portOK || pp.Admits(443, "")
			}
			peerOK := len(r.To) == 0
			for _, pe := range r.To {
				peerOK = peerOK || pe.IPBlock != nil
			}
			if portOK && peerOK {
				return ""
			}
		}
	}
	return first
}

// envValue returns a variable's literal value in a container's env.
func envValue(c kube.Container, name string) string {
	for _, e := range c.Env {
		if e.Name == name {
			return e.Value
		}
	}
	return ""
}

// modelHubUnreachable is KD345: a model server that cannot reach the model hub to download what it serves, or is
// told to work offline with a cache that does not hold the model.
func modelHubUnreachable(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reHubUnreachable)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	model, _ := argValue(c, "--model")
	what := "the model it serves"
	if model != "" {
		what = "model " + model
	}
	home := envValue(c, "HF_HOME")
	if home == "" {
		home = "/root/.cache/huggingface"
	}
	_, cached := p.MountAt(cs.Name, home)
	cacheNote := fmt.Sprintf("nothing is mounted at its cache directory %s, so every new pod starts with an empty cache", home)
	if cached {
		cacheNote = fmt.Sprintf("the volume at its cache directory %s does not hold the model", home)
	}
	offline := ""
	for _, v := range []string{"HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE"} {
		if x := envValue(c, v); x != "" && x != "0" && !strings.EqualFold(x, "false") {
			offline = v + "=" + x
		}
	}
	cause := fmt.Sprintf("container %s exits because it cannot download %s: the Hugging Face Hub cannot be reached from the pod, and %s", cs.Name, what, cacheNote)
	fix := "Give the pod a way to the model: egress to the Hub (huggingface.co and its CDN, port 443), a mirror inside the network named in HF_ENDPOINT, or a volume that already holds the model, mounted at the cache directory with HF_HUB_OFFLINE=1."
	key := "hub-unreachable"
	policy := externalEgressBlocked(ix, p)
	_, proxy, _ := proxyOf(c)
	switch {
	case offline != "":
		cause = fmt.Sprintf("container %s exits because it is told to work offline (%s) and %s is not in its cache: %s", cs.Name, offline, what, cacheNote)
		fix = fmt.Sprintf("Mount a volume that holds the model at %s (a claim filled once by a download Job), or remove %s so the server may download it.", home, strings.SplitN(offline, "=", 2)[0])
	case policy != "":
		cause += fmt.Sprintf("; NetworkPolicy %s selects the pod and no egress rule lets a connection leave the cluster on port 443", policy)
		fix = fmt.Sprintf("Allow the pod's egress to the Hub in NetworkPolicy %s (an ipBlock rule for port 443; pod and namespace selectors match only pods), or serve the model from a volume or an in-cluster mirror (HF_ENDPOINT).", policy)
		ev = append(ev, Evidence{Object: kube.Ref{Kind: "NetworkPolicy", Namespace: p.Metadata.Namespace, Name: policy}, What: fmt.Sprintf("NetworkPolicy %s restricts the pod's egress", policy),
			Command: cmdGet("networkpolicy", p.Metadata.Namespace, policy, "{.spec.egress}")})
	case envValue(c, "HF_ENDPOINT") != "":
		cause += fmt.Sprintf("; the container is told to use the mirror HF_ENDPOINT=%s, which is what does not answer", envValue(c, "HF_ENDPOINT"))
		fix = "Check the mirror's address in HF_ENDPOINT and that the pod can reach it; or mount a volume that already holds the model."
		ns, svc, isSvc := serviceName(p.Metadata.Namespace, hostOf(envValue(c, "HF_ENDPOINT")))
		if exists, known := ix.serviceExists(ns, svc); isSvc && known && !exists {
			cause = fmt.Sprintf("container %s exits because it cannot download %s: it is told to use the mirror HF_ENDPOINT=%s, and there is no Service %s in namespace %s; %s", cs.Name, what, envValue(c, "HF_ENDPOINT"), svc, ns, cacheNote)
			fix = fmt.Sprintf("Bring the mirror up as Service %s in namespace %s, or correct HF_ENDPOINT; without the variable the server downloads from huggingface.co. Or mount a volume that already holds the model.", svc, ns)
			if meant := nearestName(svc, ix.serviceNames(ns)); meant != "" {
				cause += fmt.Sprintf("; the namespace has Service %s, which differs by a letter or its spelling", meant)
				fix = fmt.Sprintf("Set HF_ENDPOINT to Service %s's address.", meant)
			}
			ev = append(ev, Evidence{Object: kube.Ref{Kind: "Service", Namespace: ns, Name: svc}, What: fmt.Sprintf("there is no Service %s in namespace %s", svc, ns), Command: cmdGet("service", ns, svc, "")})
		}
	case proxy != "":
		cause += fmt.Sprintf("; its traffic goes through the proxy %s", proxy)
		fix = "Check that the proxy answers and lets huggingface.co and its CDN through; or serve the model from a volume or an in-cluster mirror (HF_ENDPOINT)."
	}
	return newProblem(p, cs.Name, "KD345", "Model server cannot reach the model hub", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 220)), key, fix, ev...)
}

// Ollama refusing to load a model that needs more memory than it may use.
var reModelMemory = regexp.MustCompile(`model requires more system memory \(([0-9.]+ [KMGT]iB)\) than is available \(([0-9.]+ [KMGT]iB)\)`)

// modelNeedsMoreMemory is KD346: the model server checks the model's size against the memory it may use and
// refuses to load it. Nothing is OOMKilled: the server never tries.
func modelNeedsMoreMemory(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reModelMemory)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	cause := fmt.Sprintf("container %s cannot load its model: the model needs %s of memory and the container has %s available", cs.Name, m[1], m[2])
	fix := fmt.Sprintf("Raise container %s's memory limit above %s, with room for the server itself, or serve a smaller or more heavily quantized model.", cs.Name, m[1])
	if limit := c.Resources.Limits["memory"]; limit != "" {
		cause += fmt.Sprintf(" under its memory limit of %s", limit)
	} else {
		cause += fmt.Sprintf(", and it has no memory limit, so that is what %s has free", orNode(p.Spec.NodeName))
		fix = fmt.Sprintf("Run the pod on a node with more than %s of free memory (a memory request of that size makes the scheduler find one), or serve a smaller or more heavily quantized model.", m[1])
	}
	if res, _ := gpuAsked(c); res == "" {
		fix += " With a GPU, the model loads into the GPU's memory instead."
	}
	return newProblem(p, cs.Name, "KD346", "Model needs more memory than the container has", Critical, fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "modelmem|"+cs.Name, fix, ev...)
}

// reCUDADriverOld is a CUDA app whose CUDA is newer than the node's driver supports: PyTorch's driver too old (with
// the CUDA version the driver supports, 12020 for 12.2), the CUDA runtime's insufficient driver, and the NVIDIA
// container toolkit's refusal to start an image whose NVIDIA_REQUIRE_CUDA the driver does not meet.
var reCUDADriverOld = regexp.MustCompile(`The NVIDIA driver on your system is too old \(found version (\d+)\)` +
	`|(CUDA driver version is insufficient for CUDA runtime version)` +
	`|unsatisfied condition: cuda\s*>=\s*([\d.]+)`)

// reImageCUDA is the CUDA release an image's tag names: nvidia/cuda:12.4.1-runtime, pytorch:2.5.1-cuda12.4, cu121.
var reImageCUDA = regexp.MustCompile(`cuda[:-]?(\d{2})\.(\d)|\bcu(\d{2})(\d)\b`)

// nodeCUDA is the CUDA release a node's driver supports and its driver version, from the labels NVIDIA's GPU
// feature discovery sets; "" when the node has none.
func nodeCUDA(n *kube.Node) (cuda, driver string) {
	if n == nil {
		return "", ""
	}
	l := n.Metadata.Labels
	for _, pre := range []string{"nvidia.com/cuda.runtime-version.", "nvidia.com/cuda.runtime."} {
		if l[pre+"major"] != "" {
			cuda = l[pre+"major"] + "." + l[pre+"minor"]
			break
		}
	}
	for _, k := range []string{"nvidia.com/cuda.driver-version.full", "nvidia.com/cuda.driver-version.major", "nvidia.com/cuda.driver.major"} {
		if l[k] != "" {
			driver = l[k]
			break
		}
	}
	return cuda, driver
}

// releaseAtLeast says whether release have (CUDA 12.4, Python 3.12) is at least want (12.1, 3.11). A patch part
// (12.4.1) is not compared.
func releaseAtLeast(have, want string) bool {
	parts := func(v string) (int, int) {
		major, rest, _ := strings.Cut(v, ".")
		minor, _, _ := strings.Cut(rest, ".")
		a, _ := strconv.Atoi(major)
		b, _ := strconv.Atoi(minor)
		return a, b
	}
	a, x := parts(have)
	b, y := parts(want)
	if a != b {
		return a > b
	}
	return x >= y
}

// cudaDriverOld is KD456: the image's CUDA is newer than the node's NVIDIA driver supports. From the log, or from
// the container runtime's message when the toolkit refused to start it.
func cudaDriverOld(ix *index, p kube.Pod, cs kube.ContainerStatus, text string, ev []Evidence) *problem {
	m := reCUDADriverOld.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	node := findNode(ix, p.Spec.NodeName)
	supports, driver := nodeCUDA(node)
	if m[1] != "" {
		if n, err := strconv.Atoi(m[1]); err == nil {
			supports = fmt.Sprintf("%d.%d", n/1000, n%1000/10)
		}
	}
	needs := m[3]
	if needs == "" {
		if t := reImageCUDA.FindStringSubmatch(c.Image); t != nil {
			needs = t[1] + t[3] + "." + t[2] + t[4]
		}
	}
	cause := fmt.Sprintf("container %s cannot use its GPU because the CUDA it was built with", cs.Name)
	if needs != "" {
		cause += " (" + needs + ")"
	}
	cause += fmt.Sprintf(" is newer than the NVIDIA driver on %s supports", orNode(p.Spec.NodeName))
	if supports != "" {
		cause += " (CUDA " + supports
		if driver != "" {
			cause += ", driver " + driver
		}
		cause += ")"
	}
	if m[3] != "" {
		cause += ": the NVIDIA container toolkit refuses to start an image whose NVIDIA_REQUIRE_CUDA the driver does not meet"
	}
	cause += "; the image is " + c.Image
	fix := "Run an image built for a CUDA the node's driver supports (PyTorch publishes a wheel for each CUDA release, cu121, cu124), or upgrade the node's driver (the GPU operator's driver version)."
	if needs != "" && ix.read("nodes") {
		var newer []string
		for i := range ix.s.Nodes {
			n := &ix.s.Nodes[i]
			if s, _ := nodeCUDA(n); s != "" && n.Metadata.Name != p.Spec.NodeName && releaseAtLeast(s, needs) {
				newer = append(newer, n.Metadata.Name)
			}
		}
		if len(newer) > 0 {
			who := "node " + newer[0] + " has"
			if len(newer) > 1 {
				who = "nodes " + strings.Join(newer, ", ") + " have"
			}
			cause += fmt.Sprintf("; %s a driver that supports CUDA %s", who, needs)
			fix += " Meanwhile a nodeSelector on nvidia.com/cuda.runtime-version.major (from GPU feature discovery) keeps the pod on nodes whose driver supports it."
		}
	}
	line := m[0]
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, m[0]) {
			line = l
			break
		}
	}
	return newProblem(p, cs.Name, "KD456", "Node's NVIDIA driver is older than the image's CUDA", Critical,
		fmt.Sprintf("%s; it says: %q", cause, clip(line, 200)), "cudadriver|"+p.Spec.NodeName, fix, ev...)
}

// reGPUArch is a GPU newer than the CUDA kernels the app's framework was built with: no kernel image for the device,
// and PyTorch's warning that names the GPU, its compute capability, and the ones the build supports.
var (
	reGPUArch        = regexp.MustCompile(`no kernel image is available for execution on the device|cudaErrorNoKernelImageForDevice|(NVIDIA [^,]+?) with CUDA capability (sm_\d+) is not compatible with the current PyTorch installation`)
	reGPUArchSupport = regexp.MustCompile(`current PyTorch install supports CUDA capabilities ((?:sm_\d+ ?)+)`)
)

// gpuArchUnsupported is KD457: the framework in the image has no CUDA kernels for the node's GPU.
func gpuArchUnsupported(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reGPUArch)
	if m == nil {
		return nil
	}
	var gpu, sm, supports string
	for _, l := range lines {
		if a := reGPUArch.FindStringSubmatch(l); a != nil && a[1] != "" {
			gpu, sm, line = a[1], a[2], l
		}
		if s := reGPUArchSupport.FindStringSubmatch(l); s != nil {
			supports = strings.TrimSpace(s[1])
		}
	}
	c, _ := containerSpec(p, cs.Name)
	if gpu == "" {
		if n := findNode(ix, p.Spec.NodeName); n != nil {
			gpu = n.Metadata.Labels["nvidia.com/gpu.product"]
		}
	}
	cause := fmt.Sprintf("container %s cannot run on its GPU because the framework in the image has no CUDA kernels built for it", cs.Name)
	if gpu != "" {
		cause += fmt.Sprintf(": the node's GPU is %s", gpu)
		if sm != "" {
			cause += fmt.Sprintf(" (compute capability %s)", sm)
		}
	}
	if supports != "" {
		cause += fmt.Sprintf(", and the build supports %s", supports)
	}
	cause += "; the image is " + c.Image
	fix := "Run a build of the framework that includes the GPU's compute capability (a newer PyTorch, or its wheel for a newer CUDA: Blackwell GPUs need CUDA 12.8 builds), or keep the pod on GPUs the build supports with a nodeSelector on nvidia.com/gpu.product."
	return newProblem(p, cs.Name, "KD457", "Image's framework has no CUDA kernels for the node's GPU", Critical,
		fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "gpuarch|"+gpu, fix, ev...)
}

// reBF16 is vLLM refusing bfloat16 on a GPU older than Ampere, with the GPU and its compute capability.
var reBF16 = regexp.MustCompile(`Bfloat16 is only supported on GPUs with compute capability of at least (\d+(?:\.\d+)?)\. Your (.+?) GPU has compute capability (\d+(?:\.\d+)?)`)

// dtypeUnsupported is KD461: the model's dtype, bfloat16, is not supported by the node's GPU.
func dtypeUnsupported(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reBF16)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	cause := fmt.Sprintf("container %s exits because the model runs in bfloat16 (its config's torch_dtype, or --dtype) and the node's GPU, %s, has compute capability %s; bfloat16 needs %s (Ampere, A100, A10, L4 and newer)", cs.Name, m[2], m[3], m[1])
	if d, ok := argValue(c, "--dtype"); ok {
		cause += fmt.Sprintf("; the container passes --dtype %s", d)
	}
	fix := "Run the model in float16 (--dtype half), which this GPU supports, or schedule the pod on Ampere or newer GPUs (a nodeSelector on nvidia.com/gpu.product)."
	return newProblem(p, cs.Name, "KD461", "Model's dtype is not supported by the node's GPU", Critical,
		fmt.Sprintf("%s; its log says: %q", cause, clip(line, 220)), "bf16|"+m[2], fix, ev...)
}

// reParallelGPUs is a model server whose parallel size needs more GPUs than it can see: vLLM's world size larger
// than the GPUs on the node, Ray's placement group without enough GPUs, and attention heads that the tensor parallel
// size does not divide.
var reParallelGPUs = regexp.MustCompile(`World size \((\d+)\) is larger than the number of available GPUs \((\d+)\)` +
	`|(The number of required GPUs exceeds the total number of available GPUs in the placement group)` +
	`|Total number of attention heads \((\d+)\) must be divisible by tensor parallel size \((\d+)\)`)

// parallelGPUs is KD462: the model server's tensor and pipeline parallel sizes need more GPUs than the container
// requests, or a tensor parallel size the model's attention heads cannot be split by.
func parallelGPUs(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reParallelGPUs)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	tp, pp := 1, 1
	for _, f := range []string{"--tensor-parallel-size", "-tp"} {
		if v, ok := argValue(c, f); ok {
			tp, _ = strconv.Atoi(v)
		}
	}
	for _, f := range []string{"--pipeline-parallel-size", "-pp"} {
		if v, ok := argValue(c, f); ok {
			pp, _ = strconv.Atoi(v)
		}
	}
	res, count := gpuAsked(c)
	if m[4] != "" {
		heads, size := m[4], m[5]
		cause := fmt.Sprintf("container %s exits because its tensor parallel size, %s, does not divide the model's %s attention heads, and each GPU must hold a whole share of them", cs.Name, size, heads)
		fix := fmt.Sprintf("Set --tensor-parallel-size to a divisor of %s that fits the GPUs (1, 2, 4 or 8, as a rule), and request that many GPUs; use --pipeline-parallel-size for the rest.", heads)
		return newProblem(p, cs.Name, "KD462", "Model server's parallel size does not fit its GPUs", Critical,
			fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "tpheads|"+size, fix, ev...)
	}
	need := tp * pp
	if m[1] != "" {
		need, _ = strconv.Atoi(m[1])
	}
	cause := fmt.Sprintf("container %s exits because the model server needs %d GPUs (tensor parallel size %d x pipeline parallel size %d)", cs.Name, need, tp, pp)
	switch {
	case res != "":
		cause += fmt.Sprintf(" and the container requests %s %s", count, res)
	default:
		cause += " and the container requests no GPU"
	}
	if m[2] != "" {
		cause += fmt.Sprintf("; it sees %s", m[2])
	}
	if res == "" {
		res = "nvidia.com/gpu"
	}
	fix := fmt.Sprintf("Request %d GPUs (resources.limits %s: %d), on a node that has that many, or lower --tensor-parallel-size to the GPUs the container gets; across nodes, pipeline parallelism needs a multi-node setup (LeaderWorkerSet, a Ray cluster).", need, res, need)
	return newProblem(p, cs.Name, "KD462", "Model server's parallel size does not fit its GPUs", Critical,
		fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "tpgpus|"+strconv.Itoa(need), fix, ev...)
}

// reModelTruncated is a model file the server cannot read because it is incomplete: safetensors' header past the end
// of the file, by the error's name in old releases and in words since, and PyTorch's zip archive without its central
// directory, which is written last.
var reModelTruncated = regexp.MustCompile(`SafetensorError: Error while deserializing header: (MetadataIncompleteBuffer|HeaderTooLarge|HeaderTooSmall|InvalidHeaderLength|InvalidHeaderDeserialization` +
	`|incomplete metadata, file not fully covered|header too large|header too small|invalid header length|invalid JSON in header)` +
	`|(PytorchStreamReader failed reading zip archive: failed finding central directory)`)

// modelCacheDirs is where model servers keep downloaded models, by the variables that move them.
var modelCacheDirs = []string{"HF_HOME", "HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "TRANSFORMERS_CACHE", "MODEL_PATH", "OLLAMA_MODELS"}

// modelTruncated is KD463: the model's files on disk are incomplete, so the server cannot load them.
func modelTruncated(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reModelTruncated)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	cause := fmt.Sprintf("container %s exits because a model file it loads is incomplete (%s): a download that was cut off, by a restart, a full volume or a timeout, left a partial file that the cache now serves as if it were whole", cs.Name, m[1]+m[2])
	key := "modeltrunc"
	fix := "Delete the model's directory from the cache (or the volume) and download it again, checking that the volume has room for the whole model; downloading in an init container or a Job, before the server starts, keeps a cut-off download from being served."
	if said := strings.ToLower(m[1]); said == "headertoolarge" || said == "header too large" {
		// The file's first eight bytes are its header's length. A download that was cut off has the right ones; a file
		// that starts with other text has a huge number there, and git's pointer to a large file starts "version ".
		cause = fmt.Sprintf("container %s exits because a model file it loads is not a safetensors file (%s): its first bytes are no header length. Git LFS leaves such a file, a pointer of three lines of text in place of the weights, when a model repository is cloned without it, and a saved error page is another", cs.Name, m[1])
		key = "modelnotweights"
		fix = "Look at the file's size and its first line (head -c 200): one that starts \"version https://git-lfs.github.com/spec/v1\" is a pointer. Run git lfs install and git lfs pull in the clone where the model is fetched, or download it with hf download instead of git clone; then replace the copy on the volume or in the image."
	}
	dir := ""
	for _, v := range modelCacheDirs {
		if d := envValue(c, v); strings.HasPrefix(d, "/") {
			dir = d
			break
		}
	}
	if dir == "" {
		dir = "/root/.cache/huggingface"
	}
	if mnt, ok := p.MountAt(cs.Name, dir); ok {
		cause += fmt.Sprintf("; the model cache, %s, is on volume %s (%s), so the file outlives the container", dir, mnt.Name, mnt.Volume.Source())
		key += "|" + mnt.Name
	}
	return newProblem(p, cs.Name, "KD463", "Model's files on disk are incomplete", Critical,
		fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), key, fix, ev...)
}

// reArchUnknown is a model server whose release does not know the model's architecture: vLLM's unsupported
// architectures, and Transformers' unrecognized model type.
var reArchUnknown = regexp.MustCompile(`Model architectures \[([^\]]+)\] are not supported for now` +
	"|checkpoint you are trying to load has model type [`']([\\w-]+)[`'] but Transformers does not recognize this architecture")

// modelArchUnknown is KD464: the image's model server or Transformers is older than the model's architecture.
func modelArchUnknown(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reArchUnknown)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	arch := strings.Trim(m[1]+m[2], "' ")
	model, _ := argValue(c, "--model")
	if model == "" {
		for i, a := range c.Args {
			if a == "serve" && i+1 < len(c.Args) {
				model = c.Args[i+1]
			}
		}
	}
	who := "vLLM"
	if m[2] != "" {
		who = "the Transformers library"
	}
	cause := fmt.Sprintf("container %s exits because %s in the image does not know the model's architecture, %s", cs.Name, who, arch)
	if model != "" {
		cause += fmt.Sprintf(" (model %s)", model)
	}
	cause += fmt.Sprintf(": the model is newer than the release; the image is %s", c.Image)
	fix := fmt.Sprintf("Run a release of the server that supports %s (its release notes and supported-models list name the version), or serve a model of an architecture this release knows.", arch)
	return newProblem(p, cs.Name, "KD464", "Model server's release does not know the model's architecture", Critical,
		fmt.Sprintf("%s; its log says: %q", cause, clip(line, 200)), "arch|"+arch, fix, ev...)
}
