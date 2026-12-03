package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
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
