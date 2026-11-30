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
