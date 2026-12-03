package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
)

// Tool is one thing the client's model may call.
type Tool struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description"`
	// InputSchema is the JSON Schema of the arguments: an object.
	InputSchema json.RawMessage `json:"inputSchema"`
	// OutputSchema, when set, is the JSON Schema of the result's structuredContent.
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  *Annotations    `json:"annotations,omitempty"`
	// Call runs the tool. An error is the tool's failure, reported to the model as a result with isError set so it
	// can read it and try again; it is not a protocol error.
	Call func(ctx context.Context, args json.RawMessage) (Result, error) `json:"-"`
}

// Annotations describe a tool's behaviour to the client. They are hints: a client must not trust them from a
// server it does not trust.
type Annotations struct {
	ReadOnly    bool `json:"readOnlyHint"`
	Destructive bool `json:"destructiveHint"`
	Idempotent  bool `json:"idempotentHint"`
	OpenWorld   bool `json:"openWorldHint"`
}

// Content is one block of a tool's result. kube-diagnose only returns text.
type Content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Result is what a tool returns.
type Result struct {
	Content           []Content `json:"content"`
	StructuredContent any       `json:"structuredContent,omitempty"`
	IsError           bool      `json:"isError,omitempty"`
}

// Text is a result of one block of text.
func Text(s string) Result { return Result{Content: []Content{{Type: "text", Text: s}}} }

func (s *Server) call(ctx context.Context, params json.RawMessage) (any, error) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &rpcError{codeInvalidParams, "tools/call needs params.name"}
	}
	for _, t := range s.Tools {
		if t.Name != p.Name {
			continue
		}
		args := p.Arguments
		if len(args) == 0 || string(args) == "null" {
			args = json.RawMessage("{}")
		}
		res, err := t.Call(ctx, args)
		if err != nil {
			return Result{Content: []Content{{Type: "text", Text: err.Error()}}, IsError: true}, nil
		}
		if res.Content == nil {
			res.Content = []Content{}
		}
		return res, nil
	}
	return nil, &rpcError{codeInvalidParams, fmt.Sprintf("unknown tool %q", p.Name)}
}

// Decode reads a tool's arguments into v, refusing names the tool does not take, so a misspelt argument is an
// error the model sees rather than one silently ignored.
func Decode(args json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("arguments: %v", err)
	}
	return nil
}
