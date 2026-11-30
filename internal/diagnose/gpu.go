package diagnose

import (
	"fmt"
	"regexp"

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
	res, _ := gpuAsked(c)
	if res != "" || len(p.Spec.ResourceClaims) > 0 {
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
