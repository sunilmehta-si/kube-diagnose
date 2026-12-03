package mcp

import (
	"encoding/json"
	"fmt"
)

// Prompt is a message template the user picks in the client (in Claude Code, a slash command), filled in by the
// server from the user's arguments.
type Prompt struct {
	Name        string     `json:"name"`
	Title       string     `json:"title,omitempty"`
	Description string     `json:"description"`
	Arguments   []Argument `json:"arguments,omitempty"`
	// Get returns the prompt's messages for the arguments given.
	Get func(args map[string]string) ([]Message, error) `json:"-"`
}

// Argument is one value a prompt takes, as a string.
type Argument struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required,omitempty"`
}

// Message is one message of a prompt.
type Message struct {
	Role    string  `json:"role"` // user or assistant
	Content Content `json:"content"`
}

func (s *Server) getPrompt(params json.RawMessage) (any, error) {
	var p struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &rpcError{codeInvalidParams, "prompts/get needs params.name"}
	}
	for _, pr := range s.Prompts {
		if pr.Name != p.Name {
			continue
		}
		for _, a := range pr.Arguments {
			if a.Required && p.Arguments[a.Name] == "" {
				return nil, &rpcError{codeInvalidParams, fmt.Sprintf("prompt %s needs argument %s", pr.Name, a.Name)}
			}
		}
		msgs, err := pr.Get(p.Arguments)
		if err != nil {
			return nil, &rpcError{codeInvalidParams, err.Error()}
		}
		return map[string]any{"description": pr.Description, "messages": msgs}, nil
	}
	return nil, &rpcError{codeInvalidParams, fmt.Sprintf("unknown prompt %q", p.Name)}
}
