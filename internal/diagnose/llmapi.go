package diagnose

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sunilmehta-si/kube-diagnose/internal/kube"
)

// An app that calls a language model (KD436, KD437): a hosted API (OpenAI, Anthropic, or one that speaks OpenAI's)
// that refuses its key or its quota, or a model server in the cluster (vLLM, Ollama) asked for a model it does not
// serve.

var (
	reLLMKey   = regexp.MustCompile(`(?:AuthenticationError|PermissionDeniedError)[^\n]*?(?:Error code: (\d{3}))?[^\n]*?(invalid_api_key|Incorrect API key provided|invalid x-api-key|authentication_error|Invalid API Key|API key not valid)`)
	reLLMQuota = regexp.MustCompile(`insufficient_quota|You exceeded your current quota|credit balance is too low`)
	// reKeyShape is an API key, or the masked one an API quotes back, which is cut from what is quoted.
	reKeyShape = regexp.MustCompile(`\b(?:sk|sk-proj|sk-ant|xai|gsk)-[A-Za-z0-9*_-]{6,}`)
)

// keyVars names the container's variables that carry an API key, and the Secret keys they come from.
func keyVars(c kube.Container) []string {
	var out []string
	for _, e := range c.Env {
		u := strings.ToUpper(e.Name)
		if !strings.Contains(u, "API_KEY") && !strings.HasSuffix(u, "_TOKEN") && !strings.Contains(u, "APIKEY") {
			continue
		}
		switch {
		case e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil:
			out = append(out, fmt.Sprintf("%s (Secret %s key %s)", e.Name, e.ValueFrom.SecretKeyRef.Name, e.ValueFrom.SecretKeyRef.Key))
		case e.Value != "":
			out = append(out, e.Name+" (a literal value in the pod spec)")
		}
	}
	return out
}

// llmKeyRefused is KD436: the model API refuses the app's key, or accepts it and has no quota left for it.
func llmKeyRefused(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	c, _ := containerSpec(p, cs.Name)
	var cause, fix, key, line string
	if l, m := lastMatch(lines, reLLMKey); m != nil {
		line, key = l, "llmkey"
		cause = fmt.Sprintf("container %s exits because the model API refuses its API key: the request arrives, and the key is wrong, revoked or for another provider", cs.Name)
		fix = "Put a valid key in the Secret (written without a trailing newline: echo -n, or kubectl create secret generic --from-literal), make sure it is for the API the app calls (an OpenAI key does not work at another provider's endpoint, nor the reverse), and restart the pods, which read env only when they start."
	} else if l := lineOf(lines, reLLMQuota); l != "" {
		line, key = l, "llmquota"
		cause = fmt.Sprintf("container %s exits because the model API accepts its key and refuses the request: the account has no quota or credit left", cs.Name)
		fix = "Add credit or raise the account's limit in the provider's console, or use a key of an account that has some; retrying does not help, unlike a rate limit (429 without insufficient_quota), which passes with backoff."
	} else {
		return nil
	}
	if vars := keyVars(c); len(vars) > 0 {
		cause += "; the container takes its key from " + strings.Join(vars, ", ")
	}
	said := reKeyShape.ReplaceAllString(line, "<key>")
	return newProblem(p, cs.Name, "KD436", "Model API refuses the app's key or quota", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(said, 200)), key, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// lineOf is the last line the pattern matches, or "".
func lineOf(lines []string, re *regexp.Regexp) string {
	if i := lineIndex(lines, re); i >= 0 {
		return lines[i]
	}
	return ""
}

// reNoModel is a model server asked for a model it does not serve: vLLM's and OpenAI's The model `x` does not exist,
// Ollama's model "x" not found.
var reNoModel = regexp.MustCompile("The model `([^`]+)` does not exist|model \"([^\"]+)\" not found, try pulling it first|model '([^']+)' not found")

// servedModels are the names a vLLM container answers to: its --served-model-name values, or else the model it
// loads (--model, or the argument after serve).
func servedModels(c kube.Container) []string {
	words := append(append([]string{}, c.Command...), c.Args...)
	var flat []string
	for _, w := range words {
		flat = append(flat, strings.Fields(w)...)
	}
	var names []string
	for i, w := range flat {
		if v, ok := strings.CutPrefix(w, "--served-model-name="); ok {
			names = append(names, v)
		}
		if w == "--served-model-name" {
			for _, n := range flat[i+1:] {
				if strings.HasPrefix(n, "-") {
					break
				}
				names = append(names, n)
			}
		}
	}
	if len(names) > 0 {
		return names
	}
	if v, ok := argValue(kube.Container{Args: flat}, "--model"); ok {
		return []string{v}
	}
	if i := slices.Index(flat, "serve"); i >= 0 && i+1 < len(flat) && !strings.HasPrefix(flat[i+1], "-") {
		return []string{flat[i+1]}
	}
	return nil
}

// modelNotServed is KD437: the model server the app calls answers that it has no model of the name the app asks for.
func modelNotServed(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reNoModel)
	if m == nil {
		return nil
	}
	asked := m[1] + m[2] + m[3]
	cause := fmt.Sprintf("container %s exits because the model server it calls has no model %s: the server answers, and serves the model under another name or not at all", cs.Name, asked)
	fix := fmt.Sprintf("Ask for the model by the name the server answers to (GET /v1/models lists them), or have the server answer to %s too (vLLM's --served-model-name takes several names).", asked)
	if m[2] != "" {
		cause = fmt.Sprintf("container %s exits because Ollama has no model %s: it serves only the models pulled into its store", cs.Name, asked)
		fix = fmt.Sprintf("Pull %s into the Ollama server before the app asks for it (ollama pull %s, from a postStart hook, an init step, or a volume that keeps its models), or ask for a model it has (ollama list).", asked, asked)
	}
	for _, q := range ix.s.Pods {
		// Ollama's own words came from Ollama: what a vLLM pod beside it serves is not what the app was refused.
		if m[2] != "" || q.Metadata.Namespace != p.Metadata.Namespace || q.Metadata.UID == p.Metadata.UID && q.Metadata.Name == p.Metadata.Name {
			continue
		}
		for _, c := range q.Spec.Containers {
			// Other servers take vLLM's flag for the names they answer to: SGLang, and vLLM's simulator.
			server := "vLLM"
			if !isVLLM(c) {
				if _, ok := argValue(c, "--served-model-name"); !ok {
					continue
				}
				server = "model server"
			}
			if names := servedModels(c); len(names) > 0 && !slices.Contains(names, asked) {
				cause += fmt.Sprintf("; the %s pod %s answers to %s", server, q.Metadata.Name, strings.Join(names, ", "))
				fix = fmt.Sprintf("Set the app's model to %s, the name %s pod %s answers to, or add %s to its --served-model-name.", names[0], server, q.Metadata.Name, asked)
				ev = append(ev, Evidence{Object: q.Ref(), What: fmt.Sprintf("the %s pod %s's arguments", server, q.Metadata.Name),
					Command: cmdGet("pod", q.Metadata.Namespace, q.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].args}`, c.Name))})
				return newProblem(p, cs.Name, "KD437", "Model server does not serve the model the app asks for", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "nomodel|"+asked, fix,
					append(ev, envEvidence(p, cs.Name))...)
			}
		}
	}
	return newProblem(p, cs.Name, "KD437", "Model server does not serve the model the app asks for", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "nomodel|"+asked, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// A request longer than the model's context: OpenAI's and vLLM's maximum context length, vLLM's limit on the output
// alone, and Anthropic's prompt is too long.
var (
	reContextLong  = regexp.MustCompile(`maximum context length is (\d+) tokens|max_(?:completion_|output_)?tokens=(\d+) *cannot be greater than max_(?:model_len|total_tokens)=(\d+)|prompt is too long: (\d+) tokens > (\d+) maximum|maximum model length of (\d+)`)
	reContextAsked = regexp.MustCompile(`(?:you requested|resulted in|contains at least|contains) (\d+) (?:input |output )?tokens`)
)

// contextExceeded is KD428: the model the app calls refuses a request that is longer than its context.
func contextExceeded(ix *index, p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reContextLong)
	if m == nil {
		return nil
	}
	limit, asked := m[1]+m[3]+m[5]+m[6], m[2]+m[4]
	if a := reContextAsked.FindStringSubmatch(line); a != nil {
		asked = a[1]
	}
	cause := fmt.Sprintf("container %s exits because its request is longer than the model's context: the prompt and the answer together may be %s tokens", cs.Name, limit)
	if asked != "" {
		cause += fmt.Sprintf(", and the app asks for %s", asked)
	}
	cause += ". The same request fails each time, so a restart changes nothing"
	fix := fmt.Sprintf("Send less: cut or summarise what goes into the prompt (fewer or smaller retrieved documents, a shorter history) and lower max_tokens, so that both fit in %s tokens; count them with the model's tokenizer before the call. Or call a model with a longer context.", limit)
	for _, q := range ix.s.Pods {
		if q.Metadata.Namespace != p.Metadata.Namespace || q.Metadata.Name == p.Metadata.Name {
			continue
		}
		for _, c := range q.Spec.Containers {
			if v, ok := argValue(c, "--max-model-len"); !ok || v != limit {
				continue
			}
			cause += fmt.Sprintf("; the model server, pod %s, is started with --max-model-len %s", q.Metadata.Name, limit)
			fix = fmt.Sprintf("Raise --max-model-len of the model server (pod %s) if the model's own context is longer and the GPU has the memory for it, or send less: cut what goes into the prompt and lower max_tokens, so that both fit in %s tokens.", q.Metadata.Name, limit)
			ev = append(ev, Evidence{Object: q.Ref(), What: fmt.Sprintf("the model server %s's arguments", q.Metadata.Name),
				Command: cmdGet("pod", q.Metadata.Namespace, q.Metadata.Name, fmt.Sprintf(`{.spec.containers[?(@.name=="%s")].args}`, c.Name))})
			return newProblem(p, cs.Name, "KD428", "Request is longer than the model's context", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "context|"+limit, fix, ev...)
		}
	}
	return newProblem(p, cs.Name, "KD428", "Request is longer than the model's context", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), "context|"+limit, fix, ev...)
}

// reLLMNoPath is an OpenAI client answered 404 by a server that says nothing of a model: it has no such path. The
// client quotes the body before version 3, and only the message an error of the API's own has since.
var reLLMNoPath = regexp.MustCompile(`openai\.NotFoundError: (?:Error code: 404(?: - \{'detail': 'Not Found'\})?|404 page not found|Not Found)\s*$|NotFoundError: 404 (?:status code \(no body\)|404 page not found)\s*$`)

// reAPIVersion is a path of an API that has its version in it, as /v1.
var reAPIVersion = regexp.MustCompile(`/v\d+(?:/|$)`)

// llmPathWrong is KD429: the app reaches a server that speaks OpenAI's API and calls a path it does not have, most
// often because its base URL lacks /v1, which the client does not add.
func llmPathWrong(p kube.Pod, cs kube.ContainerStatus, lines []string, ev []Evidence) *problem {
	line, m := lastMatch(lines, reLLMNoPath)
	if m == nil {
		return nil
	}
	c, _ := containerSpec(p, cs.Name)
	name, base := envNamed(c, "BASE_URL", "API_BASE", "OPENAI_URL", "LLM_URL")
	cause := fmt.Sprintf("container %s exits because the model API it calls has no such path: the server answers 404 and names no model, so the address reaches it and the path after it is wrong", cs.Name)
	fix := "Compare the client's base URL with the paths the server has (GET /v1/models answers on OpenAI's API and on servers that speak it, as vLLM and Ollama): the client adds only /chat/completions to it, so it has to end in /v1."
	key := "llmpath"
	switch path := urlPath(base); {
	case base == "":
	case strings.HasSuffix(strings.TrimRight(path, "/"), "/completions"):
		root := strings.TrimSuffix(strings.TrimSuffix(strings.TrimRight(base, "/"), "/completions"), "/chat")
		cause = fmt.Sprintf("container %s exits because the model API it calls has no such path: %s is %s, a whole endpoint, and the client adds /chat/completions to it once more", cs.Name, name, base)
		fix = fmt.Sprintf("Set %s to %s: the base URL ends before the endpoint.", name, root)
	case !reAPIVersion.MatchString(path):
		cause = fmt.Sprintf("container %s exits because the model API it calls has no such path: %s is %s, without /v1, and the client adds only /chat/completions to it, so it asks for a path the server answers 404 to", cs.Name, name, base)
		fix = fmt.Sprintf("Set %s to %s/v1.", name, strings.TrimRight(base, "/"))
		key += "|v1"
	default:
		cause += fmt.Sprintf("; %s is %s", name, base)
	}
	return newProblem(p, cs.Name, "KD429", "Model API has no such path", Critical, fmt.Sprintf("%s%s; its log says: %q", cause, initNote(p, cs.Name), clip(line, 200)), key, fix,
		append(ev, envEvidence(p, cs.Name))...)
}

// urlPath is the path of an http URL, or "" when it has none.
func urlPath(u string) string {
	_, rest, ok := strings.Cut(u, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return rest[i:]
	}
	return ""
}
