package diagnose

import (
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

func TestModelAPIRefusesTheKeyOrQuota(t *testing.T) {
	s := limitApp(`openai.AuthenticationError: Error code: 401 - {'error': {'message': 'Incorrect API key provided: sk-proj-********************************Xy9Q. You can find your API key at https://platform.openai.com/account/api-keys.', 'type': 'invalid_request_error', 'param': None, 'code': 'invalid_api_key'}}`)
	s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "OPENAI_API_KEY", ValueFrom: &kube.EnvVarSource{SecretKeyRef: &kube.KeyRef{Name: "openai", Key: "key"}}}}
	f := only(t, Diagnose(s))
	expect(t, f, "KD436", "Deployment shop/web", "refuses its API key", "OPENAI_API_KEY (Secret openai key key)", "Incorrect API key provided: <key>.")
	if strings.Contains(f.Cause, "Xy9Q") || !strings.Contains(f.Fix, "trailing newline") {
		t.Errorf("cause %q, fix %q", f.Cause, f.Fix)
	}
	s.Logs[0].Lines = []string{`anthropic.AuthenticationError: Error code: 401 - {'type': 'error', 'error': {'type': 'authentication_error', 'message': 'invalid x-api-key'}}`}
	expect(t, only(t, Diagnose(s)), "KD436", "Deployment shop/web", "refuses its API key")
	s.Logs[0].Lines = []string{`openai.RateLimitError: Error code: 429 - {'error': {'message': 'You exceeded your current quota, please check your plan and billing details.', 'type': 'insufficient_quota', 'param': None, 'code': 'insufficient_quota'}}`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD436", "Deployment shop/web", "accepts its key and refuses the request: the account has no quota or credit left")
	if !strings.Contains(f.Fix, "retrying does not help") {
		t.Errorf("fix %q", f.Fix)
	}
	// A plain rate limit is not this.
	s.Logs[0].Lines = []string{`openai.RateLimitError: Error code: 429 - {'error': {'message': 'Rate limit reached for gpt-4o', 'type': 'requests', 'code': 'rate_limit_exceeded'}}`}
	for _, f := range Diagnose(s).Findings {
		if f.Rule == "KD436" {
			t.Errorf("KD436 for a rate limit: %s", f.Cause)
		}
	}
}

func TestModelServerDoesNotServeTheModel(t *testing.T) {
	s := limitApp("openai.NotFoundError: Error code: 404 - {'object': 'error', 'message': 'The model `llama-3.1-8b` does not exist.', 'type': 'NotFoundError', 'param': None, 'code': 404}")
	f := only(t, Diagnose(s))
	expect(t, f, "KD437", "Deployment shop/web", "has no model llama-3.1-8b")
	if !strings.Contains(f.Fix, "GET /v1/models") {
		t.Errorf("fix %q", f.Fix)
	}
	v := pod("vllm-0", "")
	v.Metadata.Labels = map[string]string{"app": "vllm"}
	v.Spec.Containers = []kube.Container{{Name: "vllm", Image: "docker.io/vllm/vllm-openai:v0.12.0",
		Args: []string{"--model", "meta-llama/Llama-3.1-8B-Instruct", "--served-model-name", "llama-3.1-8b-instruct", "llama"}}}
	v.Status.ContainerStatuses[0].Name = "vllm"
	s.Pods = append(s.Pods, v)
	f = only(t, Diagnose(s))
	expect(t, f, "KD437", "Deployment shop/web", "the vLLM pod vllm-0 answers to llama-3.1-8b-instruct, llama")
	if !strings.HasPrefix(f.Fix, "Set the app's model to llama-3.1-8b-instruct") || !hasEvidence(f, "Pod shop/vllm-0") {
		t.Errorf("fix %q, evidence %+v", f.Fix, f.Evidence)
	}
	// SGLang names its models with the same flag.
	s.Pods[1].Spec.Containers[0].Image, s.Pods[1].Spec.Containers[0].Args = "docker.io/lmsysorg/sglang:v0.5.9", []string{"--model-path", "/models/llama", "--served-model-name", "llama-3.1-8b-instruct"}
	f = only(t, Diagnose(s))
	expect(t, f, "KD437", "Deployment shop/web", "the model server pod vllm-0 answers to llama-3.1-8b-instruct")
	if !strings.HasPrefix(f.Fix, "Set the app's model to llama-3.1-8b-instruct, the name model server pod vllm-0 answers to") {
		t.Errorf("fix %q", f.Fix)
	}
	s.Pods[1].Spec.Containers[0].Image, s.Pods[1].Spec.Containers[0].Args = v.Spec.Containers[0].Image, []string{"--model", "llama"}
	// Ollama's refusal, with the vLLM pod still beside it: the answer came from Ollama, and what vLLM serves is
	// not where to send the app.
	s.Logs[0].Lines = []string{`ollama._types.ResponseError: model "llama3.2" not found, try pulling it first (status code: 404)`}
	f = only(t, Diagnose(s))
	expect(t, f, "KD437", "Deployment shop/web", "Ollama has no model llama3.2")
	if strings.Contains(f.Cause, "vLLM") || !strings.Contains(f.Fix, "ollama pull llama3.2") {
		t.Errorf("cause %q, fix %q", f.Cause, f.Fix)
	}
	s.Pods = s.Pods[:1]
	f = only(t, Diagnose(s))
	expect(t, f, "KD437", "Deployment shop/web", "Ollama has no model llama3.2")
	if !strings.Contains(f.Fix, "ollama pull llama3.2") {
		t.Errorf("fix %q", f.Fix)
	}
}

func TestServedModels(t *testing.T) {
	for _, tc := range []struct {
		c    kube.Container
		want string
	}{
		{kube.Container{Command: []string{"vllm", "serve", "Qwen/Qwen3-8B"}, Args: []string{"--port", "8000"}}, "Qwen/Qwen3-8B"},
		{kube.Container{Args: []string{"--model=Qwen/Qwen3-8B"}}, "Qwen/Qwen3-8B"},
		{kube.Container{Args: []string{"--model", "x", "--served-model-name=qwen"}}, "qwen"},
		{kube.Container{Command: []string{"sh", "-c", "vllm serve Qwen/Qwen3-8B --served-model-name qwen qwen3 --port 8000"}}, "qwen,qwen3"},
		{kube.Container{Args: []string{"--port", "8000"}}, ""},
	} {
		if got := strings.Join(servedModels(tc.c), ","); got != tc.want {
			t.Errorf("servedModels(%v) = %q; want %q", append(tc.c.Command, tc.c.Args...), got, tc.want)
		}
	}
}

func TestRequestIsLongerThanTheModelsContext(t *testing.T) {
	for said, want := range map[string]string{
		"openai.BadRequestError: Error code: 400 - This model's maximum context length is 2048 tokens. However, you requested 2600 tokens in the messages. Please reduce the length of the messages":                                                            "may be 2048 tokens, and the app asks for 2600",
		"openai.BadRequestError: Error code: 400 - This model's maximum context length is 2048 tokens. However, your prompt contains 2600 input tokens, which exceeds this limit even without any output tokens. Please reduce the length of the input prompt.": "may be 2048 tokens, and the app asks for 2600",
		"openai.BadRequestError: Error code: 400 - max_completion_tokens=4096 cannot be greater than max_model_len=2048. Please request fewer output tokens.":                                                                                                   "may be 2048 tokens, and the app asks for 4096",
		"anthropic.BadRequestError: Error code: 400 - prompt is too long: 210000 tokens > 200000 maximum":                                                                                                                                                       "may be 200000 tokens, and the app asks for 210000",
	} {
		s := limitApp(said)
		f := only(t, Diagnose(s))
		expect(t, f, "KD428", "Deployment shop/web", want)
		if !strings.Contains(f.Fix, "a model with a longer context") {
			t.Errorf("fix %q", f.Fix)
		}
	}
	s := limitApp("openai.BadRequestError: Error code: 400 - This model's maximum context length is 2048 tokens. However, you requested 2600 tokens in the messages.")
	v := pod("vllm-0", "")
	v.Spec.Containers = []kube.Container{{Name: "vllm", Image: "docker.io/vllm/vllm-openai:v0.12.0", Args: []string{"--model", "m", "--max-model-len", "2048"}}}
	v.Status.ContainerStatuses[0].Name = "vllm"
	s.Pods = append(s.Pods, v)
	f := only(t, Diagnose(s))
	expect(t, f, "KD428", "Deployment shop/web", "pod vllm-0, is started with --max-model-len 2048")
	if !strings.HasPrefix(f.Fix, "Raise --max-model-len of the model server (pod vllm-0)") || !hasEvidence(f, "Pod shop/vllm-0") {
		t.Errorf("fix %q evidence %+v", f.Fix, f.Evidence)
	}
}

func TestModelAPIHasNoSuchPath(t *testing.T) {
	s := limitApp("openai.NotFoundError: Error code: 404")
	expect(t, only(t, Diagnose(s)), "KD429", "Deployment shop/web", "answers 404 and names no model")
	for _, tc := range []struct{ base, cause, fix string }{
		{"http://vllm:8000", "OPENAI_BASE_URL is http://vllm:8000, without /v1", "Set OPENAI_BASE_URL to http://vllm:8000/v1."},
		{"http://vllm:8000/", "without /v1", "Set OPENAI_BASE_URL to http://vllm:8000/v1."},
		{"http://vllm:8000/v1/chat/completions", "a whole endpoint", "Set OPENAI_BASE_URL to http://vllm:8000/v1: "},
		{"http://gateway/team-a/v1", "OPENAI_BASE_URL is http://gateway/team-a/v1", "Compare the client's base URL"},
	} {
		s.Pods[0].Spec.Containers[0].Env = []kube.EnvVar{{Name: "OPENAI_BASE_URL", Value: tc.base}}
		for _, said := range []string{"openai.NotFoundError: Error code: 404", "openai.NotFoundError: Error code: 404 - {'detail': 'Not Found'}", "openai.NotFoundError: 404 page not found", "NotFoundError: 404 status code (no body)"} {
			s.Logs[0].Lines = []string{said}
			f := only(t, Diagnose(s))
			expect(t, f, "KD429", "Deployment shop/web", tc.cause)
			if !strings.HasPrefix(f.Fix, tc.fix) {
				t.Errorf("%s: fix %q", tc.base, f.Fix)
			}
		}
	}
	// A 404 that names the model is the model's.
	s.Logs[0].Lines = []string{"openai.NotFoundError: Error code: 404 - The model `llama` does not exist."}
	expect(t, only(t, Diagnose(s)), "KD437", "Deployment shop/web", "has no model llama")
}
