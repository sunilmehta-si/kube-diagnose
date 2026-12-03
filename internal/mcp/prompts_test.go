package mcp

import (
	"testing"
)

func TestPrompts(t *testing.T) {
	s := &Server{Prompts: []Prompt{{
		Name: "greet", Description: "says hello",
		Arguments: []Argument{{Name: "who", Description: "a name", Required: true}},
		Get: func(a map[string]string) ([]Message, error) {
			return []Message{{Role: "user", Content: Content{Type: "text", Text: "hello " + a["who"]}}}, nil
		},
	}}}
	msgs := byID(t, session(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"greet","arguments":{"who":"kube"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"greet"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"shout"}}`), 5)
	if _, ok := msgs[0]["result"].(map[string]any)["capabilities"].(map[string]any)["prompts"]; !ok {
		t.Error("prompts capability not declared")
	}
	list := msgs[1]["result"].(map[string]any)["prompts"].([]any)
	if p := list[0].(map[string]any); p["name"] != "greet" || p["arguments"].([]any)[0].(map[string]any)["required"] != true {
		t.Errorf("list %v", list)
	}
	m := msgs[2]["result"].(map[string]any)["messages"].([]any)[0].(map[string]any)
	if m["role"] != "user" || m["content"].(map[string]any)["text"] != "hello kube" {
		t.Errorf("get %v", m)
	}
	if errCode(msgs[3]) != codeInvalidParams || errCode(msgs[4]) != codeInvalidParams {
		t.Errorf("missing argument / unknown prompt: %v %v", msgs[3], msgs[4])
	}
	// Without prompts, the methods do not exist and the capability is not declared.
	plain := session(t, &Server{}, `{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if errCode(plain[0]) != codeMethodNotFound {
		t.Errorf("prompts/list without prompts: %v", plain[0])
	}
	if _, ok := plain[1]["result"].(map[string]any)["capabilities"].(map[string]any)["prompts"]; ok {
		t.Error("prompts capability declared without prompts")
	}
}
