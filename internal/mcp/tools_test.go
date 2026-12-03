package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func echoServer() *Server {
	return &Server{Tools: []Tool{{
		Name: "echo", Description: "says it back",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"say":{"type":"string"}},"required":["say"]}`),
		Annotations: &Annotations{ReadOnly: true, Idempotent: true},
		Call: func(_ context.Context, args json.RawMessage) (Result, error) {
			var a struct {
				Say string `json:"say"`
			}
			if err := Decode(args, &a); err != nil {
				return Result{}, err
			}
			if a.Say == "" {
				return Result{}, errors.New("say is empty")
			}
			return Text(a.Say), nil
		},
	}}}
}

func TestToolsListDescribesEachTool(t *testing.T) {
	msgs := session(t, echoServer(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools := msgs[0]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 1 {
		t.Fatalf("tools %v", tools)
	}
	tool := tools[0].(map[string]any)
	if tool["name"] != "echo" || tool["inputSchema"].(map[string]any)["type"] != "object" {
		t.Errorf("tool %v", tool)
	}
	if a := tool["annotations"].(map[string]any); a["readOnlyHint"] != true || a["destructiveHint"] != false {
		t.Errorf("annotations %v", a)
	}
	if _, ok := tool["Call"]; ok {
		t.Error("the handler leaked into the listing")
	}
}

func TestToolsCall(t *testing.T) {
	msgs := session(t, echoServer(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"say":"hi"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"say":""}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"sya":"hi"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shout","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{}}`)
	msgs = byID(t, msgs, 6) // calls run side by side, so answers come in any order
	text := func(m map[string]any) (string, bool) {
		r := m["result"].(map[string]any)
		c := r["content"].([]any)[0].(map[string]any)
		isErr, _ := r["isError"].(bool)
		return c["text"].(string), isErr
	}
	if got, isErr := text(msgs[0]); got != "hi" || isErr {
		t.Errorf("call: %q isError=%v", got, isErr)
	}
	// A tool's failure is a result the model reads, not a protocol error.
	if got, isErr := text(msgs[1]); got != "say is empty" || !isErr {
		t.Errorf("failure: %q isError=%v", got, isErr)
	}
	if got, isErr := text(msgs[2]); !isErr || got != `arguments: json: unknown field "sya"` {
		t.Errorf("misspelt argument: %q isError=%v", got, isErr)
	}
	if got, isErr := text(msgs[3]); got != "say is empty" || !isErr {
		t.Errorf("no arguments is an empty object: %q isError=%v", got, isErr)
	}
	if errCode(msgs[4]) != codeInvalidParams || errCode(msgs[5]) != codeInvalidParams {
		t.Errorf("unknown tool and missing name are protocol errors: %v %v", msgs[4], msgs[5])
	}
}

func TestInitializeOffersTools(t *testing.T) {
	msgs := session(t, echoServer(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	caps := msgs[0]["result"].(map[string]any)["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Errorf("capabilities %v", caps)
	}
}

func waitServer(done chan<- error) *Server {
	return &Server{Tools: []Tool{
		{Name: "wait", InputSchema: json.RawMessage(`{"type":"object"}`), Call: func(ctx context.Context, _ json.RawMessage) (Result, error) {
			<-ctx.Done()
			done <- ctx.Err()
			return Text("too late"), nil
		}},
		{Name: "slow", InputSchema: json.RawMessage(`{"type":"object"}`), Call: func(context.Context, json.RawMessage) (Result, error) {
			time.Sleep(50 * time.Millisecond)
			return Text("done"), nil
		}},
	}}
}

func TestCancelledCallIsStoppedAndNotAnswered(t *testing.T) {
	done := make(chan error, 1)
	msgs := session(t, waitServer(done),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wait"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"user stopped it"}}`)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("the tool's context: %v", err)
	}
	// While the tool ran, ping was answered; the cancelled call gets no answer.
	if len(msgs) != 1 || msgs[0]["id"] != float64(2) {
		t.Errorf("want only the ping's answer, got %v", msgs)
	}
}

func TestCallsInFlightAreAnsweredAfterStdinCloses(t *testing.T) {
	msgs := session(t, waitServer(nil),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"slow"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`)
	if len(msgs) != 3 || msgs[0]["id"] != float64(3) {
		t.Fatalf("want ping first, then both calls: %v", msgs)
	}
	ids := map[float64]bool{}
	for _, m := range msgs[1:] {
		ids[m["id"].(float64)] = true
	}
	if !ids[1] || !ids[2] {
		t.Errorf("calls not answered: %v", msgs)
	}
}

// byID orders answers by their numeric id 1..n.
func byID(t *testing.T, msgs []map[string]any, n int) []map[string]any {
	t.Helper()
	out := make([]map[string]any, n)
	for _, m := range msgs {
		id, ok := m["id"].(float64)
		if !ok || id < 1 || int(id) > n || out[int(id)-1] != nil {
			t.Fatalf("unexpected answer %v", m)
		}
		out[int(id)-1] = m
	}
	for i, m := range out {
		if m == nil {
			t.Fatalf("no answer to %d", i+1)
		}
	}
	return out
}

func TestProgressIsSentOnlyWhenAsked(t *testing.T) {
	s := &Server{Tools: []Tool{{Name: "steps", InputSchema: json.RawMessage(`{"type":"object"}`),
		Call: func(ctx context.Context, _ json.RawMessage) (Result, error) {
			Progress(ctx, 1, 2, "reading")
			Progress(ctx, 2, 2, "done")
			return Text("ok"), nil
		}}}}
	msgs := session(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"steps","_meta":{"progressToken":"p1"}}}`)
	if len(msgs) != 3 {
		t.Fatalf("want 2 progress notifications and the answer: %v", msgs)
	}
	for i, want := range []string{"reading", "done"} {
		p := msgs[i]["params"].(map[string]any)
		if msgs[i]["method"] != "notifications/progress" || p["progressToken"] != "p1" || p["message"] != want ||
			p["progress"] != float64(i+1) || p["total"] != float64(2) {
			t.Errorf("notification %d: %v", i, msgs[i])
		}
		if _, ok := msgs[i]["id"]; ok {
			t.Errorf("a notification carries no id: %v", msgs[i])
		}
	}
	if msgs[2]["id"] != float64(1) {
		t.Errorf("answer %v", msgs[2])
	}
	if msgs := session(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"steps"}}`); len(msgs) != 1 {
		t.Errorf("progress without a token: %v", msgs)
	}
}

func TestCallsAreLogged(t *testing.T) {
	var log bytes.Buffer
	s := echoServer()
	s.Info.Name, s.Log = "kd", &log
	session(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{ "say" : "hi" }}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"say":""}}}`)
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	slices.Sort(lines)
	if len(lines) != 2 || !regexp.MustCompile(`^kd echo \{"say":""\} in \d+m?s: failed: say is empty$`).MatchString(lines[0]) ||
		!regexp.MustCompile(`^kd echo \{"say":"hi"\} in \d+m?s: ok$`).MatchString(lines[1]) {
		t.Errorf("log:\n%s", log.String())
	}
}

func TestOlderRevisionsGetOnlyWhatTheyDefine(t *testing.T) {
	newServer := func() *Server {
		s := echoServer()
		s.Info = Info{Name: "kd", Title: "Kube Diagnose", Version: "1"}
		s.Tools[0].Title, s.Tools[0].OutputSchema = "Echo", json.RawMessage(`{"type":"object"}`)
		call := s.Tools[0].Call
		s.Tools[0].Call = func(ctx context.Context, a json.RawMessage) (Result, error) {
			r, err := call(ctx, a)
			r.StructuredContent = map[string]string{"said": "hi"}
			return r, err
		}
		return s
	}
	run := func(version string) []map[string]any {
		return byID(t, session(t, newServer(),
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+version+`"}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"say":"hi"}}}`), 3)
	}
	for version, want := range map[string][3]bool{"2025-06-18": {true, true, true}, "2025-03-26": {false, true, false}, "2024-11-05": {false, false, false}} {
		msgs := run(version)
		_, title := msgs[0]["result"].(map[string]any)["serverInfo"].(map[string]any)["title"]
		tool := msgs[1]["result"].(map[string]any)["tools"].([]any)[0].(map[string]any)
		_, schema := tool["outputSchema"]
		_, ann := tool["annotations"]
		_, structured := msgs[2]["result"].(map[string]any)["structuredContent"]
		if title != want[0] || schema != want[0] || ann != want[1] || structured != want[2] {
			t.Errorf("%s: title %v, outputSchema %v, annotations %v, structuredContent %v", version, title, schema, ann, structured)
		}
	}
}
