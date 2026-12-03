package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"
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
		Meta      struct {
			ProgressToken json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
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
		if tok := p.Meta.ProgressToken; len(tok) > 0 && string(tok) != "null" {
			ctx = context.WithValue(ctx, progressKey{}, func(done, total int, message string) {
				s.write(map[string]any{"jsonrpc": "2.0", "method": "notifications/progress", "params": map[string]any{
					"progressToken": tok, "progress": done, "total": total, "message": message}})
			})
		}
		start := time.Now()
		res, err := t.Call(ctx, args)
		s.logCall(t.Name, args, time.Since(start), err, ctx.Err())
		if err != nil {
			return Result{Content: []Content{{Type: "text", Text: err.Error()}}, IsError: true}, nil
		}
		if res.Content == nil {
			res.Content = []Content{}
		}
		if s.agreed() < "2025-06-18" {
			res.StructuredContent = nil // structured results came in 2025-06-18; the text says the same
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

type progressKey struct{}

// Progress tells the client how far a call has got, when it asked to be told (a progressToken in the call's
// _meta); otherwise it does nothing. A client may keep a long call alive while progress arrives.
func Progress(ctx context.Context, done, total int, message string) {
	if f, ok := ctx.Value(progressKey{}).(func(int, int, string)); ok {
		f(done, total, message)
	}
}

func (s *Server) logCall(name string, args json.RawMessage, took time.Duration, err, cancelled error) {
	if s.Log == nil {
		return
	}
	outcome := "ok"
	switch {
	case cancelled != nil:
		outcome = "cancelled"
	case err != nil:
		outcome = "failed: " + err.Error()
	}
	var compact bytes.Buffer
	if json.Compact(&compact, args) != nil {
		compact.Reset()
	}
	s.out.Lock() // the same lock as stdout, so lines from calls side by side do not interleave
	defer s.out.Unlock()
	fmt.Fprintf(s.Log, "%s %s %s in %s: %s\n", s.Info.Name, name, compact.String(), took.Round(time.Millisecond), outcome)
}
