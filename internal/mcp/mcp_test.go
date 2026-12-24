package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// session sends each line to a fresh server and returns the answers, one decoded object per line.
func session(t *testing.T, s *Server, lines ...string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	var msgs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("answer is not one JSON object per line: %q", l)
		}
		msgs = append(msgs, m)
	}
	return msgs
}

func errCode(m map[string]any) float64 {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}

func TestInitializeAgreesOnAVersion(t *testing.T) {
	s := &Server{Info: Info{Name: "kube-diagnose", Version: "v1"}, Instructions: "read-only"}
	for asked, want := range map[string]string{"2025-06-18": "2025-06-18", "2024-11-05": "2024-11-05", "2099-01-01": Versions[0]} {
		msgs := session(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`)
		if len(msgs) != 1 {
			t.Fatalf("%d answers", len(msgs))
		}
		res := msgs[0]["result"].(map[string]any)
		if res["protocolVersion"] != want {
			t.Errorf("asked %s, got %v, want %s", asked, res["protocolVersion"], want)
		}
		if info := res["serverInfo"].(map[string]any); info["name"] != "kube-diagnose" || info["version"] != "v1" {
			t.Errorf("serverInfo %v", info)
		}
		if res["instructions"] != "read-only" {
			t.Errorf("instructions %v", res["instructions"])
		}
	}
}

func TestNotificationsGetNoAnswerAndIDsAreEchoed(t *testing.T) {
	msgs := session(t, &Server{},
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"abc","method":"ping"}`,
		`{"jsonrpc":"2.0","id":7,"method":"ping"}`)
	if len(msgs) != 2 {
		t.Fatalf("want 2 answers (no answer to the notification), got %v", msgs)
	}
	if msgs[0]["id"] != "abc" || msgs[1]["id"] != float64(7) {
		t.Errorf("ids not echoed: %v", msgs)
	}
	if r, ok := msgs[0]["result"].(map[string]any); !ok || len(r) != 0 {
		t.Errorf("ping answers an empty result: %v", msgs[0])
	}
}

func TestErrors(t *testing.T) {
	msgs := session(t, &Server{},
		`not json`,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`,
		`{"jsonrpc":"1.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"initialize","params":{}}`)
	want := []float64{codeParse, codeParse, codeInvalidRequest, codeMethodNotFound, codeInvalidParams}
	if len(msgs) != len(want) {
		t.Fatalf("got %d answers: %v", len(msgs), msgs)
	}
	for i, m := range msgs {
		if errCode(m) != want[i] {
			t.Errorf("answer %d: code %v, want %v (%v)", i, errCode(m), want[i], m)
		}
		if _, ok := m["result"]; ok {
			t.Errorf("answer %d has both error and result", i)
		}
	}
	if msgs[0]["id"] != nil {
		t.Errorf("an unparseable message is answered with id null: %v", msgs[0])
	}
}

// TestARequestIsAnsweredWithAResultOrAnError: a client that sends a notification's method with an id has made a
// request of it, and a response without result and without error is not one a JSON-RPC client can read.
func TestARequestIsAnsweredWithAResultOrAnError(t *testing.T) {
	msgs := session(t, &Server{},
		`{"jsonrpc":"2.0","id":5,"method":"notifications/cancelled","params":{"requestId":99}}`,
		`{"jsonrpc":"2.0","id":6,"method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":7,"method":"ping"}`)
	if len(msgs) != 3 {
		t.Fatalf("want 3 answers, got %v", msgs)
	}
	for i, m := range msgs {
		_, result := m["result"]
		_, failed := m["error"]
		if m["id"] != float64(5+i) || result == failed {
			t.Errorf("answer %d must have its id and exactly one of result and error: %v", i, m)
		}
	}
}
