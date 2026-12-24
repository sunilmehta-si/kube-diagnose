// Package mcp is a Model Context Protocol server over stdio: JSON-RPC 2.0 messages, one per line, read from the
// client on stdin and answered on stdout. It implements what kube-diagnose needs to offer read-only tools to an
// AI client (initialize, ping, tools/list, tools/call, cancellation) and nothing else, with the standard library.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
)

// Versions are the protocol revisions this server speaks, newest first. A client that asks for one of them gets it;
// a client that asks for another gets the newest, and decides whether it can go on.
var Versions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// JSON-RPC error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

// Info names the server to the client.
type Info struct {
	Name    string `json:"name"`
	Title   string `json:"title,omitempty"`
	Version string `json:"version"`
}

// Server answers one client.
type Server struct {
	Info Info
	// Instructions tell the client's model what the server is for and how to use it.
	Instructions string
	// Tools are offered to the client in this order.
	Tools []Tool
	// Prompts are offered to the user through the client; none means the server does not declare the capability.
	Prompts []Prompt
	// Resources, when set, are documents the client may list and read.
	Resources *Resources
	// Log, when set, gets a line for each tool call: what was called, how long it took, and whether it failed.
	// Clients keep a server's stderr as its log, so that is where it goes.
	Log io.Writer

	out sync.Mutex // one message at a time on stdout
	w   io.Writer

	mu      sync.Mutex
	running map[string]context.CancelFunc // tools/call requests in flight, by id
	version string                        // the protocol revision agreed in initialize
	wg      sync.WaitGroup
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// notification reports whether the message expects no answer: it has no id.
func (r *request) notification() bool { return len(r.ID) == 0 }

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return e.Message }

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Serve reads messages from r and writes the answers to w until r ends or ctx is done.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	s.w = w
	s.running = map[string]context.CancelFunc{}
	// The client may close stdin as soon as it has sent its last request: answer what is in flight first.
	defer s.wg.Wait()
	br := bufio.NewReader(r)
	for {
		if ctx.Err() != nil {
			return nil
		}
		line, err := br.ReadBytes('\n')
		if line = bytes.TrimSpace(line); len(line) > 0 {
			s.handle(ctx, line)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (s *Server) handle(ctx context.Context, line []byte) {
	var req request
	if err := json.Unmarshal(line, &req); err != nil {
		// A batch (a JSON array) was removed from the protocol in 2025-06-18 and is refused like any other non-object.
		s.reply(json.RawMessage("null"), nil, &rpcError{codeParse, "parse error: each line must be one JSON-RPC object"})
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		if !req.notification() {
			s.reply(req.ID, nil, &rpcError{codeInvalidRequest, `invalid request: jsonrpc must be "2.0" and method set`})
		}
		return
	}
	if req.Method == "tools/call" && !req.notification() {
		// A tool can take a while (a cluster read): run it beside the reader, so ping and cancellation still work.
		cctx, cancel := context.WithCancel(ctx)
		s.mu.Lock()
		s.running[string(req.ID)] = cancel
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			result, err := s.dispatch(cctx, &req)
			s.mu.Lock()
			delete(s.running, string(req.ID))
			s.mu.Unlock()
			if cctx.Err() != nil && ctx.Err() == nil {
				return // cancelled by the client, which no longer wants an answer
			}
			cancel()
			s.answer(&req, result, err)
		}()
		return
	}
	result, err := s.dispatch(ctx, &req)
	if req.notification() {
		return
	}
	s.answer(&req, result, err)
}

func (s *Server) answer(req *request, result any, err error) {
	var re *rpcError
	if err != nil && !errors.As(err, &re) {
		re = &rpcError{codeInternal, err.Error()}
	}
	s.reply(req.ID, result, re)
}

func (s *Server) dispatch(ctx context.Context, req *request) (any, error) {
	switch req.Method {
	case "initialize":
		return s.initialize(req.Params)
	case "ping":
		return struct{}{}, nil
	case "tools/list":
		return map[string]any{"tools": s.toolsFor(s.agreed())}, nil
	case "tools/call":
		return s.call(ctx, req.Params)
	case "prompts/list":
		if len(s.Prompts) > 0 {
			return map[string]any{"prompts": s.Prompts}, nil
		}
	case "prompts/get":
		if len(s.Prompts) > 0 {
			return s.getPrompt(req.Params)
		}
	case "resources/list":
		if s.Resources != nil {
			return map[string]any{"resources": nonNil(s.Resources.List)}, nil
		}
	case "resources/templates/list":
		if s.Resources != nil {
			return map[string]any{"resourceTemplates": nonNil(s.Resources.Templates)}, nil
		}
	case "resources/read":
		if s.Resources != nil {
			return s.readResource(req.Params)
		}
	}
	if req.Method == "notifications/cancelled" {
		var p struct {
			RequestID json.RawMessage `json:"requestId"`
		}
		if json.Unmarshal(req.Params, &p) == nil {
			s.mu.Lock()
			if cancel, ok := s.running[string(p.RequestID)]; ok {
				cancel()
			}
			s.mu.Unlock()
		}
		return nil, nil
	}
	if req.notification() {
		return nil, nil // notifications/initialized and any other the server has no use for
	}
	return nil, &rpcError{codeMethodNotFound, "method not found: " + req.Method}
}

func (s *Server) initialize(params json.RawMessage) (any, error) {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.ProtocolVersion == "" {
		return nil, &rpcError{codeInvalidParams, "initialize needs params.protocolVersion"}
	}
	version := Versions[0]
	if slices.Contains(Versions, p.ProtocolVersion) {
		version = p.ProtocolVersion
	}
	s.mu.Lock()
	s.version = version
	s.mu.Unlock()
	info := s.Info
	if version < "2025-06-18" {
		info.Title = ""
	}
	caps := map[string]any{"tools": map[string]any{"listChanged": false}}
	if len(s.Prompts) > 0 {
		caps["prompts"] = map[string]any{"listChanged": false}
	}
	if s.Resources != nil {
		caps["resources"] = map[string]any{"listChanged": false, "subscribe": false}
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    caps,
		"serverInfo":      info,
		"instructions":    s.Instructions,
	}, nil
}

func (s *Server) reply(id json.RawMessage, result any, err *rpcError) {
	resp := response{JSONRPC: "2.0", ID: id, Error: err}
	if err == nil {
		// A response has a result or an error: a method that returns nothing (notifications/cancelled, sent with an
		// id) is answered with the empty result, not with neither.
		if result == nil {
			result = struct{}{}
		}
		resp.Result = result
	}
	s.write(resp)
}

func (s *Server) write(msg any) {
	b, err := json.Marshal(msg)
	if err != nil {
		b = fmt.Appendf(nil, `{"jsonrpc":"2.0","id":null,"error":{"code":%d,"message":%q}}`, codeInternal, err.Error())
	}
	s.out.Lock()
	defer s.out.Unlock()
	s.w.Write(append(b, '\n'))
}

// nonNil makes an empty list marshal as [] rather than null.
func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

// agreed is the protocol revision agreed with the client, the newest before initialize.
func (s *Server) agreed() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.version == "" {
		return Versions[0]
	}
	return s.version
}

// toolsFor leaves out of the tool list what an older revision does not define: titles and output schemas came in
// 2025-06-18, annotations in 2025-03-26. A strict client of an older revision may refuse fields it does not know.
func (s *Server) toolsFor(version string) []Tool {
	tools := make([]Tool, len(s.Tools))
	for i, t := range s.Tools {
		if version < "2025-06-18" {
			t.Title, t.OutputSchema = "", nil
		}
		if version < "2025-03-26" {
			t.Annotations = nil
		}
		tools[i] = t
	}
	return tools
}
