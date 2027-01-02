package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
	"github.com/sunilmehta-si/kube-diagnose/internal/snapshot"
)

// modelServer is Deployment llm, one crash-looping pod of a vLLM server with the given log.
func modelServer(log ...string) *snapshot.Snapshot {
	s := snap()
	deployment(s, "llm", 1, 0)
	p := pod("llm-rs-a", "llm")
	p.Spec.Containers[0].Name, p.Spec.Containers[0].Image = "vllm", "docker.io/vllm/vllm-openai:v0.32.0"
	p.Spec.Containers[0].Args = []string{"--model", "meta-llama/Llama-3.1-8B-Instruct"}
	p.Status.ContainerStatuses[0].Name = "vllm"
	crashed(&p, 1, "Error", 6)
	s.Pods = []kube.Pod{p}
	s.Nodes = []kube.Node{node("node-1", "8", "32Gi")}
	s.Logs = []snapshot.Log{{Pod: p.Ref(), Container: "vllm", Previous: true, Lines: log}}
	return s
}

func TestAppNeedsAGPUAndRequestsNone(t *testing.T) {
	s := modelServer("INFO 11-30 08:15:02 [__init__.py:239] No platform detected, vLLM is running on UnspecifiedPlatform", "RuntimeError: Failed to infer device type")
	f := only(t, Diagnose(s))
	expect(t, f, "KD340", "Deployment shop/llm", "the app looks for a GPU and finds none", "requests none (no nvidia.com/gpu limit and no resource claim)", "none of the cluster's 1 node advertises a GPU either")
	if !strings.Contains(f.Fix, "nvidia.com/gpu: 1") || !strings.Contains(f.Fix, "No node advertises a GPU resource now") {
		t.Errorf("fix %q", f.Fix)
	}
	// A node that has GPUs: the fix names its resource.
	s.Nodes[0].Status.Allocatable["nvidia.com/gpu"] = "4"
	for _, l := range []string{
		"RuntimeError: Found no NVIDIA driver on your system. Please check that you have an NVIDIA GPU and installed a driver from http://www.nvidia.com/Download/index.aspx",
		"RuntimeError: No CUDA GPUs are available",
		"Failed to initialize NVML: Unknown Error",
		"ImportError: libcuda.so.1: cannot open shared object file: No such file or directory",
	} {
		s.Logs[0].Lines = []string{l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD340", "Deployment shop/llm", "requests none")
		if strings.Contains(f.Cause, "advertises a GPU either") || !strings.Contains(f.Fix, "nvidia.com/gpu: 1 (the resource the cluster's nodes advertise") {
			t.Errorf("%s / %s", f.Cause, f.Fix)
		}
	}
	// A container that does ask for one is another matter.
	s.Pods[0].Spec.Containers[0].Resources.Limits = map[string]string{"nvidia.com/gpu": "1"}
	if f := only(t, Diagnose(s)); f.Rule == "KD340" {
		t.Errorf("GPU requested: %s", f.Cause)
	}
}

func TestGPUIsAllocatedButItsDriverIsNotInTheContainer(t *testing.T) {
	s := modelServer("Failed to initialize NVML: Unknown Error")
	s.Nodes[0].Status.Allocatable["nvidia.com/gpu"] = "1"
	s.Pods[0].Spec.Containers[0].Resources.Limits = map[string]string{"nvidia.com/gpu": "1"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD341", "Deployment shop/llm", "has a GPU allocated (nvidia.com/gpu: 1) and the app still finds no driver", "the container runtime on node node-1 did not mount")
	if !strings.Contains(f.Fix, "Check the NVIDIA container toolkit on node node-1") {
		t.Errorf("fix %q", f.Fix)
	}
	// A RuntimeClass for the nvidia runtime that the pod does not use.
	s.RuntimeClasses = []kube.RuntimeClass{{Metadata: kube.ObjectMeta{Name: "kata"}, Handler: "kata-qemu"}, {Metadata: kube.ObjectMeta{Name: "nvidia"}, Handler: "nvidia"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD341", "Deployment shop/llm", "the cluster has RuntimeClass nvidia for that runtime and the pod does not use it")
	if !strings.Contains(f.Fix, "Set runtimeClassName: nvidia") {
		t.Errorf("fix %q", f.Fix)
	}
	// With the class set, it is the node's toolkit again.
	s.Pods[0].Spec.RuntimeClassName = "nvidia"
	if f = only(t, Diagnose(s)); strings.Contains(f.Cause, "does not use it") || f.Rule != "KD341" {
		t.Errorf("%s %s", f.Rule, f.Cause)
	}
	// The container's own variable hides the device.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "NVIDIA_VISIBLE_DEVICES", Value: "void"}}
	f = only(t, Diagnose(s))
	expect(t, f, "KD341", "Deployment shop/llm", "sets NVIDIA_VISIBLE_DEVICES=void, which tells the runtime to expose no GPU")
}

func TestGPURunsOutOfMemory(t *testing.T) {
	s := modelServer("torch.OutOfMemoryError: CUDA out of memory. Tried to allocate 1.20 GiB. GPU 0 has a total capacity of 15.57 GiB of which 512.00 MiB is free. Including non-PyTorch memory, this process has 15.06 GiB memory in use.")
	s.Pods[0].Spec.Containers[0].Resources.Limits = map[string]string{"nvidia.com/gpu": "1", "memory": "32Gi"}
	s.Pods[0].Spec.Containers[0].Args = append(s.Pods[0].Spec.Containers[0].Args, "--gpu-memory-utilization=0.95")
	f := only(t, Diagnose(s))
	expect(t, f, "KD342", "Deployment shop/llm", "its GPU runs out of memory: the device's own memory, not the container's memory limit",
		"it wanted 1.20 GiB more on GPU 0, which has 15.57 GiB in all and 512.00 MiB free", "the container has nvidia.com/gpu: 1", "vLLM runs with --gpu-memory-utilization 0.95")
	if !strings.Contains(f.Fix, "--max-model-len") || !strings.Contains(f.Fix, "If the GPU is shared") {
		t.Errorf("fix %q", f.Fix)
	}
	// Another framework: no vLLM flags.
	s.Pods[0].Spec.Containers[0].Image, s.Pods[0].Spec.Containers[0].Args = "registry.example.com/ml/trainer:2.1", nil
	s.Pods[0].Spec.Containers[0].Name, s.Pods[0].Status.ContainerStatuses[0].Name, s.Logs[0].Container = "train", "train", "train"
	for _, l := range []string{"RuntimeError: CUDA error: out of memory", "tensorflow.python.framework.errors_impl.ResourceExhaustedError: OOM when allocating tensor with shape[64,512,512,3]", "ggml_backend_cuda_buffer_type_alloc_buffer: allocating 9012.00 MiB on device 0: cudaMalloc failed: out of memory"} {
		s.Logs[0].Lines = []string{l}
		f = only(t, Diagnose(s))
		expect(t, f, "KD342", "Deployment shop/llm", "container train exits because its GPU runs out of memory")
		if strings.Contains(f.Fix, "vLLM") || strings.Contains(f.Fix, "--max-model-len") {
			t.Errorf("fix %q", f.Fix)
		}
	}
}

func TestModelsContextDoesNotFitInTheGPUMemoryLeft(t *testing.T) {
	s := modelServer("ValueError: The model's max seq len (131072) is larger than the maximum number of tokens that can be stored in KV cache (42144). Try increasing `gpu_memory_utilization` or decreasing `max_model_len` when initializing the engine.")
	s.Pods[0].Spec.Containers[0].Resources.Limits = map[string]string{"nvidia.com/gpu": "1"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD343", "Deployment shop/llm", "too little GPU memory left for its KV cache", "its default share of the GPU's memory holds 42144 tokens of cache, and the model's context is 131072 tokens")
	if !strings.Contains(f.Fix, "set --max-model-len to 42144 or less") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Args = append(s.Pods[0].Spec.Containers[0].Args, "--gpu-memory-utilization", "0.80", "--max-model-len=131072")
	expect(t, only(t, Diagnose(s)), "KD343", "Deployment shop/llm", "(--gpu-memory-utilization 0.80) holds 42144 tokens", "131072 tokens (--max-model-len 131072)")
	// No room at all: the weights fill the share.
	s.Logs[0].Lines = []string{"ValueError: No available memory for the cache blocks. Try increasing `gpu_memory_utilization` when initializing the engine."}
	f = only(t, Diagnose(s))
	expect(t, f, "KD343", "Deployment shop/llm", "the model's weights take all of the share of the GPU's memory it may use (--gpu-memory-utilization 0.80)")
	if !strings.Contains(f.Fix, "quantized or smaller model") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestModelHubRefusesTheDownload(t *testing.T) {
	// No token at all.
	s := modelServer("huggingface_hub.errors.GatedRepoError: 401 Client Error. (Request ID: Root=1-67a)",
		"Cannot access gated repo for url https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct/resolve/main/config.json.",
		"Access to model meta-llama/Llama-3.1-8B-Instruct is restricted. You must have access to it and be authenticated to access it. Please log in.")
	f := only(t, Diagnose(s))
	expect(t, f, "KD344", "Deployment shop/llm", "the Hugging Face Hub refuses the download of model meta-llama/Llama-3.1-8B-Instruct", "the container has no token")
	if !strings.Contains(f.Fix, "set HF_TOKEN from it in container vllm") {
		t.Errorf("fix %q", f.Fix)
	}
	// A token whose account has not been let in.
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "HF_TOKEN", ValueFrom: &kube.EnvVarSource{SecretKeyRef: &kube.KeyRef{Name: "hf", Key: "token"}}}}
	s.Secrets = []kube.KeySet{keys("shop", "hf", "token")}
	s.Logs[0].Lines = []string{"huggingface_hub.errors.GatedRepoError: 403 Client Error. (Request ID: Root=1-67b)",
		"Cannot access gated repo for url https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct/resolve/main/config.json.",
		"Access to model meta-llama/Llama-3.1-8B-Instruct is restricted and you are not in the authorized list. Visit https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct to ask for access."}
	f = only(t, Diagnose(s))
	expect(t, f, "KD344", "Deployment shop/llm", "the account behind the container's token (HF_TOKEN, from key token of Secret hf) has not been granted access")
	if !strings.Contains(f.Fix, "accept its terms") {
		t.Errorf("fix %q", f.Fix)
	}
	// A token the Hub does not know, taken whole from a Secret.
	s.Pods[0].Spec.Containers[0].Env = nil
	s.Pods[0].Spec.Containers[0].EnvFrom = []kube.EnvFromSource{{SecretRef: &kube.NameRef{Name: "hub"}}}
	s.Secrets = []kube.KeySet{keys("shop", "hub", "HF_TOKEN")}
	s.Logs[0].Lines = []string{"huggingface_hub.errors.HfHubHTTPError: 401 Client Error: Unauthorized for url: https://huggingface.co/api/models/meta-llama/Llama-3.1-8B-Instruct", "Invalid user token."}
	f = only(t, Diagnose(s))
	expect(t, f, "KD344", "Deployment shop/llm", "does not accept the container's token (HF_TOKEN, from Secret hub (envFrom))", "wrong, revoked or expired")
	// A repository the token cannot see: its name, or its access.
	s.Logs[0].Lines = []string{"huggingface_hub.errors.RepositoryNotFoundError: 404 Client Error. (Request ID: Root=1-67c)",
		"Repository Not Found for url: https://huggingface.co/acme/private-llm/resolve/main/config.json.",
		"Please make sure you specified the correct `repo_id` and `repo_type`. If you are trying to access a private or gated repo, make sure you are authenticated."}
	f = only(t, Diagnose(s))
	expect(t, f, "KD344", "Deployment shop/llm", "model acme/private-llm", "the model's name is wrong")
}

func TestModelHubRateLimitsTheDownload(t *testing.T) {
	// What huggingface_hub 1.x prints: the refusal, then an error about the connection raised from it.
	s := modelServer("huggingface_hub.errors.HfHubHTTPError: Client error '429 Too Many Requests' for url 'https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct/resolve/main/config.json'",
		"429 Too Many Requests: you have reached your 'resolvers' rate limit.",
		"Retry after 212 seconds (0/3000 requests remaining in current 300s window).",
		"Url: https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct/resolve/main/config.json.",
		"The above exception was the direct cause of the following exception:",
		"huggingface_hub.errors.LocalEntryNotFoundError: An error happened while trying to locate the file on the Hub and we cannot find the requested files in the local cache. Please check your connection and try again or make sure your Internet connection is on.",
		"OSError: We couldn't connect to 'https://huggingface.co' to load the files, and couldn't find them in the cached files.")
	f := only(t, Diagnose(s))
	expect(t, f, "KD528", "Deployment shop/llm", "rate-limits its download of model meta-llama/Llama-3.1-8B-Instruct",
		"it allows 3000 requests in 300 seconds", "The container has no token")
	if !strings.HasPrefix(f.Fix, "Set HF_TOKEN from a Secret") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "HF_TOKEN", ValueFrom: &kube.EnvVarSource{SecretKeyRef: &kube.KeyRef{Name: "hf", Key: "token"}}}}
	f = byRule(t, Diagnose(s), "KD528")
	expect(t, f, "KD528", "Deployment shop/llm", "HF_TOKEN, from key token of Secret hf")
	if !strings.HasPrefix(f.Fix, "Keep the model on a volume") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[0].Spec.Containers[0].Env = append(s.Pods[0].Spec.Containers[0].Env, kube.EnvVar{Name: "HF_ENDPOINT", Value: "http://hub-cache.ml:8080"})
	expect(t, byRule(t, Diagnose(s), "KD528"), "KD528", "Deployment shop/llm", "(HF_ENDPOINT=http://hub-cache.ml:8080) rate-limits its download")
	// An older release's words, and a 429 of another server.
	s = modelServer("requests.exceptions.HTTPError: 429 Client Error: Too Many Requests for url: https://huggingface.co/api/models/acme/llm/revision/main")
	expect(t, only(t, Diagnose(s)), "KD528", "Deployment shop/llm")
	s = modelServer("requests.exceptions.HTTPError: 429 Client Error: Too Many Requests for url: https://api.example.com/v1/models")
	if f := only(t, Diagnose(s)); f.Rule == "KD528" {
		t.Errorf("another server's 429: %s", f.Cause)
	}
}

func TestModelHubsMirrorIsAServiceThatIsNotThere(t *testing.T) {
	s := modelServer("huggingface_hub.errors.LocalEntryNotFoundError: An error happened while trying to locate the file on the Hub and we cannot find the requested files in the local cache.")
	env := &s.Pods[0].Spec.Containers[0].Env
	*env = []kube.EnvVar{{Name: "HF_ENDPOINT", Value: "http://hub-mirror:8080"}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD345", "Deployment shop/llm", "told to use the mirror HF_ENDPOINT=http://hub-mirror:8080, and there is no Service hub-mirror in namespace shop")
	s.Services = append(s.Services, service("hub-mirrors", nil, kube.IntOrString{Int: 8080}))
	f = byRule(t, Diagnose(s), "KD345")
	expect(t, f, "KD345", "Deployment shop/llm", "the namespace has Service hub-mirrors")
	if f.Fix != "Set HF_ENDPOINT to Service hub-mirrors's address." {
		t.Errorf("fix %q", f.Fix)
	}
	// A Service that is there, and a mirror outside the cluster.
	for _, there := range []string{"http://hub-mirrors:8080", "https://hf-mirror.example.com"} {
		*env = []kube.EnvVar{{Name: "HF_ENDPOINT", Value: there}}
		f = byRule(t, Diagnose(s), "KD345")
		expect(t, f, "KD345", "Deployment shop/llm", "HF_ENDPOINT="+there+", which is what does not answer")
	}
}

func TestModelServerCannotReachTheModelHub(t *testing.T) {
	s := modelServer("OSError: We couldn't connect to 'https://huggingface.co' to load this file, couldn't find it in the cached files and it looks like meta-llama/Llama-3.1-8B-Instruct is not the path to a directory containing a file named config.json.")
	f := only(t, Diagnose(s))
	expect(t, f, "KD345", "Deployment shop/llm", "cannot download model meta-llama/Llama-3.1-8B-Instruct: the Hugging Face Hub cannot be reached from the pod",
		"nothing is mounted at its cache directory /root/.cache/huggingface")
	if !strings.Contains(f.Fix, "HF_ENDPOINT") {
		t.Errorf("fix %q", f.Fix)
	}
	// An egress policy with rules for pods only.
	var np kube.NetworkPolicy
	np.Metadata = kube.ObjectMeta{Name: "default-deny-egress", Namespace: "shop"}
	np.Spec.PolicyTypes = []string{"Egress"}
	np.Spec.Egress = []kube.NetworkPolicyRule{{To: []kube.NetworkPolicyPeer{{NamespaceSelector: &kube.LabelSelector{}}}}}
	s.NetworkPolicies = []kube.NetworkPolicy{np}
	f = only(t, Diagnose(s))
	expect(t, f, "KD345", "Deployment shop/llm", "NetworkPolicy default-deny-egress selects the pod and no egress rule lets a connection leave the cluster on port 443")
	// An ipBlock rule for 443 lets it out: the policy is not the cause.
	https := port(443)
	s.NetworkPolicies[0].Spec.Egress = append(s.NetworkPolicies[0].Spec.Egress, kube.NetworkPolicyRule{
		To: []kube.NetworkPolicyPeer{{IPBlock: &kube.IPBlock{CIDR: "0.0.0.0/0"}}}, Ports: []kube.NetworkPolicyPort{{Port: &https}}})
	if f = only(t, Diagnose(s)); strings.Contains(f.Cause, "NetworkPolicy") {
		t.Errorf("egress allowed: %s", f.Cause)
	}
	// Offline mode with a cache volume that lacks the model.
	s.NetworkPolicies = nil
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "HF_HUB_OFFLINE", Value: "1"}, {Name: "HF_HOME", Value: "/models"}}
	s.Pods[0].Spec.Volumes = []kube.Volume{{Name: "models", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "models"}}}
	s.Pods[0].Spec.Containers[0].VolumeMounts = []kube.VolumeMount{{Name: "models", MountPath: "/models"}}
	claim := kube.PersistentVolumeClaim{Metadata: kube.ObjectMeta{Name: "models", Namespace: "shop"}}
	claim.Status.Phase = "Bound"
	s.PVCs = []kube.PersistentVolumeClaim{claim}
	s.Logs[0].Lines = []string{"huggingface_hub.errors.LocalEntryNotFoundError: Cannot find the requested files in the disk cache and outgoing traffic has been disabled. To enable hf.co look-ups and downloads online, set 'local_files_only' to False."}
	f = only(t, Diagnose(s))
	expect(t, f, "KD345", "Deployment shop/llm", "told to work offline (HF_HUB_OFFLINE=1)", "the volume at its cache directory /models does not hold the model")
	if !strings.Contains(f.Fix, "Mount a volume that holds the model at /models") || !strings.Contains(f.Fix, "remove HF_HUB_OFFLINE") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestModelNeedsMoreMemoryThanTheContainerHas(t *testing.T) {
	s := modelServer("Error: model requires more system memory (8.4 GiB) than is available (3.9 GiB)")
	c := &s.Pods[0].Spec.Containers[0]
	c.Name, c.Image, c.Args = "ollama", "docker.io/ollama/ollama:0.12.6", nil
	s.Pods[0].Status.ContainerStatuses[0].Name, s.Logs[0].Container = "ollama", "ollama"
	c.Resources.Limits = map[string]string{"memory": "4Gi"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD346", "Deployment shop/llm", "the model needs 8.4 GiB of memory and the container has 3.9 GiB available under its memory limit of 4Gi")
	if !strings.Contains(f.Fix, "Raise container ollama's memory limit above 8.4 GiB") || !strings.Contains(f.Fix, "With a GPU") {
		t.Errorf("fix %q", f.Fix)
	}
	// No limit: it is the node that is short.
	c.Resources.Limits = nil
	f = only(t, Diagnose(s))
	expect(t, f, "KD346", "Deployment shop/llm", "it has no memory limit, so that is what node node-1 has free")
}

func TestNodesNVIDIADriverIsOlderThanTheImagesCUDA(t *testing.T) {
	s := modelServer("Traceback (most recent call last):",
		"RuntimeError: The NVIDIA driver on your system is too old (found version 12020). Please update your GPU driver by downloading and installing a new version from the URL: http://www.nvidia.com/Download/index.aspx Alternatively, go to: https://pytorch.org to install a PyTorch version that has been compiled with your version of the CUDA driver.")
	s.Pods[0].Spec.Containers[0].Image = "docker.io/pytorch/pytorch:2.9.1-cuda12.8-cudnn9-runtime"
	s.Pods[0].Spec.Containers[0].Resources.Limits = map[string]string{"nvidia.com/gpu": "1"}
	s.Nodes[0].Metadata.Labels["nvidia.com/cuda.driver-version.full"] = "535.230.02"
	n2 := node("gpu-2", "8", "32Gi")
	n2.Metadata.Labels["nvidia.com/cuda.runtime-version.major"], n2.Metadata.Labels["nvidia.com/cuda.runtime-version.minor"] = "12", "9"
	s.Nodes = append(s.Nodes, n2)
	f := only(t, Diagnose(s))
	expect(t, f, "KD456", "Deployment shop/llm", "the CUDA it was built with (12.8) is newer than the NVIDIA driver on node node-1 supports (CUDA 12.2, driver 535.230.02)", "node gpu-2 has a driver that supports CUDA 12.8")
	if !strings.Contains(f.Fix, "cu124") || !strings.Contains(f.Fix, "nvidia.com/cuda.runtime-version.major") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"CUDA error: CUDA driver version is insufficient for CUDA runtime version"}
	expect(t, only(t, Diagnose(s)), "KD456", "Deployment shop/llm", "(12.8) is newer than the NVIDIA driver on node node-1 supports")

	// The toolkit refuses to start the container.
	p := &s.Pods[0]
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated.Reason = "StartError"
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated.ExitCode = 128
	p.Status.ContainerStatuses[0].LastTerminationState.Terminated.Message = "failed to create containerd task: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: error running prestart hook #0: exit status 1, stdout: , stderr: Auto-detected mode as 'legacy'\nnvidia-container-cli: requirement error: unsatisfied condition: cuda>=12.8, please update your driver to a newer version, or use an earlier cuda container: unknown"
	s.Logs = nil
	expect(t, only(t, Diagnose(s)), "KD456", "Deployment shop/llm", "(12.8) is newer than the NVIDIA driver", "the NVIDIA container toolkit refuses to start an image whose NVIDIA_REQUIRE_CUDA the driver does not meet")
}

func TestImagesFrameworkHasNoCUDAKernelsForTheGPU(t *testing.T) {
	s := modelServer("/usr/local/lib/python3.12/site-packages/torch/cuda/__init__.py:287: UserWarning:",
		"NVIDIA B200 with CUDA capability sm_100 is not compatible with the current PyTorch installation.",
		"The current PyTorch install supports CUDA capabilities sm_50 sm_60 sm_70 sm_75 sm_80 sm_86 sm_90.",
		"RuntimeError: CUDA error: no kernel image is available for execution on the device")
	f := only(t, Diagnose(s))
	expect(t, f, "KD457", "Deployment shop/llm", "the node's GPU is NVIDIA B200 (compute capability sm_100), and the build supports sm_50 sm_60 sm_70 sm_75 sm_80 sm_86 sm_90")
	if !strings.Contains(f.Fix, "CUDA 12.8") || !strings.Contains(f.Fix, "nvidia.com/gpu.product") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"RuntimeError: CUDA error: no kernel image is available for execution on the device"}
	s.Nodes[0].Metadata.Labels["nvidia.com/gpu.product"] = "NVIDIA-RTX-PRO-6000-Blackwell"
	expect(t, only(t, Diagnose(s)), "KD457", "Deployment shop/llm", "the node's GPU is NVIDIA-RTX-PRO-6000-Blackwell")
}

func TestModelsDtypeIsNotSupportedByTheGPU(t *testing.T) {
	s := modelServer("ValueError: Bfloat16 is only supported on GPUs with compute capability of at least 8.0. Your Tesla T4 GPU has compute capability 7.5. You can use float16 instead by explicitly setting the `dtype` flag in CLI, for example: --dtype=half.")
	s.Pods[0].Spec.Containers[0].Resources.Limits = map[string]string{"nvidia.com/gpu": "1"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD461", "Deployment shop/llm", "the node's GPU, Tesla T4, has compute capability 7.5; bfloat16 needs 8.0")
	if !strings.Contains(f.Fix, "--dtype half") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestModelServersParallelSizeDoesNotFitItsGPUs(t *testing.T) {
	s := modelServer("ValueError: World size (4) is larger than the number of available GPUs (1) in this node. If this is intentional and you are using:")
	c := &s.Pods[0].Spec.Containers[0]
	c.Args = append(c.Args, "--tensor-parallel-size", "4")
	c.Resources.Limits = map[string]string{"nvidia.com/gpu": "1"}
	f := only(t, Diagnose(s))
	expect(t, f, "KD462", "Deployment shop/llm", "needs 4 GPUs (tensor parallel size 4 x pipeline parallel size 1) and the container requests 1 nvidia.com/gpu; it sees 1")
	if !strings.Contains(f.Fix, "nvidia.com/gpu: 4") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Logs[0].Lines = []string{"ValueError: Total number of attention heads (32) must be divisible by tensor parallel size (3)."}
	expect(t, only(t, Diagnose(s)), "KD462", "Deployment shop/llm", "tensor parallel size, 3, does not divide the model's 32 attention heads")
}

func TestModelsFilesOnDiskAreIncomplete(t *testing.T) {
	s := modelServer(`  File "/usr/local/lib/python3.12/dist-packages/vllm/model_executor/model_loader/weight_utils.py", line 461, in safetensors_weights_iterator`,
		"safetensors_rust.SafetensorError: Error while deserializing header: MetadataIncompleteBuffer")
	p := &s.Pods[0]
	p.Spec.Containers[0].Env = []kube.EnvVar{{Name: "HF_HOME", Value: "/models"}}
	p.Spec.Containers[0].VolumeMounts = []kube.VolumeMount{{Name: "models", MountPath: "/models"}}
	p.Spec.Volumes = []kube.Volume{{Name: "models", PersistentVolumeClaim: &kube.PVCVolumeSource{ClaimName: "models"}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD463", "Deployment shop/llm", "a model file it loads is incomplete (MetadataIncompleteBuffer)", "the model cache, /models, is on volume models (PersistentVolumeClaim models)")
	s.Logs[0].Lines = []string{"RuntimeError: PytorchStreamReader failed reading zip archive: failed finding central directory"}
	expect(t, only(t, Diagnose(s)), "KD463", "Deployment shop/llm", "incomplete (PytorchStreamReader")
	// safetensors names its errors in words since 0.6.
	for _, said := range []string{"incomplete metadata, file not fully covered", "invalid header length", "header too small", "invalid JSON in header: EOF while parsing a value at line 1 column 0"} {
		s.Logs[0].Lines = []string{"safetensors_rust.SafetensorError: Error while deserializing header: " + said}
		said, _, _ = strings.Cut(said, ":")
		expect(t, only(t, Diagnose(s)), "KD463", "Deployment shop/llm", "a model file it loads is incomplete ("+said+")")
	}
	// A length that is no length is another file, and not one that was cut off.
	for _, said := range []string{"header too large", "HeaderTooLarge"} {
		s.Logs[0].Lines = []string{"safetensors_rust.SafetensorError: Error while deserializing header: " + said}
		f = only(t, Diagnose(s))
		expect(t, f, "KD463", "Deployment shop/llm", "is not a safetensors file ("+said+")", "Git LFS leaves such a file")
		if strings.Contains(f.Cause, "cut off") || !strings.Contains(f.Fix, "git lfs pull") {
			t.Errorf("cause %q fix %q", f.Cause, f.Fix)
		}
	}
}

func TestModelServersReleaseDoesNotKnowTheArchitecture(t *testing.T) {
	s := modelServer("ValueError: Model architectures ['Qwen4ForCausalLM'] are not supported for now. Supported architectures: dict_keys(['AquilaForCausalLM', 'LlamaForCausalLM'])")
	f := only(t, Diagnose(s))
	expect(t, f, "KD464", "Deployment shop/llm", "vLLM in the image does not know the model's architecture, Qwen4ForCausalLM (model meta-llama/Llama-3.1-8B-Instruct)", "the image is docker.io/vllm/vllm-openai:v0.32.0")
	s.Logs[0].Lines = []string{"ValueError: The checkpoint you are trying to load has model type `gemma4` but Transformers does not recognize this architecture. This could be because of an issue with the checkpoint, or because your version of Transformers is out of date."}
	expect(t, only(t, Diagnose(s)), "KD464", "Deployment shop/llm", "the Transformers library in the image does not know the model's architecture, gemma4")
}

// A release with a patch part is compared by its major and minor: 3.13.1 read its minor as "13.1", which is no
// number, so it counted as 3.0 and was older than 3.9.
func TestReleaseAtLeastReadsAReleaseWithAPatch(t *testing.T) {
	for _, c := range []struct {
		have, want string
		ok         bool
	}{
		{"3.13.1", "3.9", true}, {"12.4.1", "12.4", true}, {"12.4.1", "12.6", false}, {"3.9", "3.13.1", false},
		{"12.4", "12.1", true}, {"11.8", "12.1", false}, {"13", "12.9", true},
	} {
		if got := releaseAtLeast(c.have, c.want); got != c.ok {
			t.Errorf("releaseAtLeast(%q, %q) = %v, want %v", c.have, c.want, got, c.ok)
		}
	}
}
