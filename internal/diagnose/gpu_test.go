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
