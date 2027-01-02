package collect

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// chained is what huggingface_hub 2.8 prints when the Hub answers 429 to the first request of a download.
const chained = `Traceback (most recent call last):
  File "/deps/huggingface_hub/utils/_http.py", line 941, in hf_raise_for_status
    response.raise_for_status()
    ~~~~~~~~~~~~~~~~~~~~~~~~~^^
httpx2.HTTPStatusError: Client error '429 Too Many Requests' for url 'https://huggingface.co/acme/llm/resolve/main/config.json'

The above exception was the direct cause of the following exception:

Traceback (most recent call last):
  File "/deps/huggingface_hub/file_download.py", line 1890, in _get_metadata_or_catch_error
    metadata = get_hf_file_metadata(
  File "/deps/huggingface_hub/utils/_http.py", line 1007, in hf_raise_for_status
    raise _format(HfHubHTTPError, message, response) from e
huggingface_hub.errors.HfHubHTTPError: Client error '429 Too Many Requests'

429 Too Many Requests: you have reached your 'resolvers' rate limit.
Retry after 212 seconds (0/3000 requests remaining in current 300s window).
Url: https://huggingface.co/acme/llm/resolve/main/config.json.

The above exception was the direct cause of the following exception:

Traceback (most recent call last):
  File "/app/main.py", line 4, in <module>
    path = hf_hub_download("acme/llm", "config.json")
  File "/deps/huggingface_hub/file_download.py", line 2029, in _raise_on_head_call_error
    raise LocalEntryNotFoundError(
    ) from head_call_error
huggingface_hub.errors.LocalEntryNotFoundError: An error happened while trying to locate the file on the Hub`

// tailing answers kubectl logs with as many lines as it is asked for, as the kubelet does.
type tailing struct {
	fake
	log     string
	restart string // the log of every read after the first, when the container starts again in between
	reads   int
}

func (c *tailing) Run(ctx context.Context, args ...string) ([]byte, error) {
	if args[0] != "logs" {
		return c.fake.Run(ctx, args...)
	}
	if c.reads++; c.reads > 1 && c.restart != "" {
		return []byte(c.restart + "\n"), nil
	}
	n := 0
	for _, a := range args {
		fmt.Sscanf(a, "--tail=%d", &n)
	}
	lines := strings.Split(c.log, "\n")
	return []byte(strings.Join(lines[max(0, len(lines)-n):], "\n") + "\n"), nil
}

func TestLogThatStartsInATraceback(t *testing.T) {
	pods := `{"items":[{"metadata":{"name":"llm-1","namespace":"shop"},"spec":{"containers":[{"name":"llm","image":"llm"}]},
  "status":{"phase":"Running","containerStatuses":[{"name":"llm","restartCount":3,"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1,"reason":"Error"}}}]}}]}`
	prefixed := "(APIServer pid=1) " + strings.ReplaceAll(chained, "\n", "\n(APIServer pid=1) ")
	for name, tc := range map[string]struct {
		log, restart string
		tail         int
		first        string // the first line kept
		lines, reads int
	}{
		"in the second traceback":     {chained, "", 5, "huggingface_hub.errors.HfHubHTTPError: Client error '429 Too Many Requests'", 5 + 5, 2},
		"vLLM's process names":        {prefixed, "", 5, "(APIServer pid=1) huggingface_hub.errors.HfHubHTTPError: Client error '429 Too Many Requests'", 0, 2},
		"at the sentence":             {chained, "", 9, "huggingface_hub.errors.HfHubHTTPError: Client error '429 Too Many Requests'", 0, 2},
		"the whole second traceback":  {chained, "", 7, "huggingface_hub.errors.HfHubHTTPError: Client error '429 Too Many Requests'", 5 + 7, 2},
		"started again in between":    {chained, "starting", 5, `  File "/deps/huggingface_hub/file_download.py", line 2029, in _raise_on_head_call_error`, 0, 2},
		"a traceback with none above": {strings.Repeat("loading\n", 9) + chained[strings.LastIndex(chained, "Traceback"):], "", 5, `    path = hf_hub_download("acme/llm", "config.json")`, 5, 2},
		"all of a short log":          {"Traceback (most recent call last):\n  File \"/app/main.py\", line 1, in <module>\nKeyError: 'PORT'", "", 5, "Traceback (most recent call last):", 3, 1},
		"the tail holds the cause":    {"loading\nloading\n" + chained[strings.Index(chained, "huggingface_hub.errors.Hf"):], "", 15, "huggingface_hub.errors.HfHubHTTPError: Client error '429 Too Many Requests'", 12, 2},
		"a cause with no traceback":   {strings.Repeat("HTTP Error 429 thrown while requesting HEAD\nRate limited. Waiting 2.0s before retry.\n", 6) + chained[strings.Index(chained, "huggingface_hub.errors.Hf"):], "", 5, "huggingface_hub.errors.HfHubHTTPError: Client error '429 Too Many Requests'", 10, 2},
		"both causes in the tail":     {"  one\n  two\n  three\n  File \"/a.py\", line 1, in a\nKeyError: 'a'\n\nDuring handling of the above exception, another exception occurred:\n\nTraceback (most recent call last):\n  File \"/b.py\", line 2, in b\nValueError: b", "", 9, `  three`, 0, 2},
		"no traceback":                {strings.Repeat("loading\n", 30) + "  File is missing", "", 5, "loading", 5, 1},
	} {
		c := &tailing{fake: fake{answers: map[string]string{"get pods": pods}}, log: tc.log, restart: tc.restart}
		s, err := Collect(context.Background(), c, Options{AllNamespaces: true, LogLines: tc.tail})
		if err != nil {
			t.Fatal(err)
		}
		if len(s.Logs) != 1 {
			t.Fatalf("%s: logs %+v", name, s.Logs)
		}
		got := s.Logs[0].Lines
		if got[0] != tc.first && name != "started again in between" || tc.lines > 0 && len(got) != tc.lines || c.reads != tc.reads {
			t.Errorf("%s: %d reads, %d lines:\n%s", name, c.reads, len(got), strings.Join(got, "\n"))
		}
		if name == "started again in between" && strings.Contains(strings.Join(got, "\n"), "429") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// TestCauseAboveAnyLog puts a traceback's kinds of lines in any order: whatever a container prints, the cause is at most
// a few lines from above the tail, and reading it never fails.
func TestCauseAboveAnyLog(t *testing.T) {
	kinds := []string{"loading", "KeyError: 'PORT'", "Traceback (most recent call last):", `  File "/a.py", line 1, in a`, "    a()",
		"The above exception was the direct cause of the following exception:", "During handling of the above exception, another exception occurred:", "(APIServer pid=1) ValueError: b"}
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 200000 {
		log := make([]string, 1+rnd.IntN(14))
		for i := range log {
			log[i] = kinds[rnd.IntN(len(kinds))]
		}
		start := rnd.IntN(len(log))
		cause := causeAbove(log, log[start:])
		if len(cause) > min(start, causeLines+1) {
			t.Fatalf("tail from line %d of %q: %d lines of cause: %q", start, log, len(cause), cause)
		}
	}
}
