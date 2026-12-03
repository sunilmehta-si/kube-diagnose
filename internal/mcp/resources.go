package mcp

import (
	"encoding/json"
	"fmt"
)

// Resource is a document the client may list and read, and the user attach to a conversation.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MIMEType    string `json:"mimeType,omitempty"`
}

// ResourceTemplate describes a family of resources by a URI template (RFC 6570), such as kube-diagnose://rules/{id}.
type ResourceTemplate struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MIMEType    string `json:"mimeType,omitempty"`
}

// ResourceText is the content of a text resource.
type ResourceText struct {
	URI      string `json:"uri"`
	MIMEType string `json:"mimeType,omitempty"`
	Text     string `json:"text"`
}

// Resources is what a server offers to read. Read returns ok false for a URI it does not know.
type Resources struct {
	List      []Resource
	Templates []ResourceTemplate
	Read      func(uri string) (ResourceText, bool)
}

// codeResourceNotFound is the protocol's error for a URI the server does not have.
const codeResourceNotFound = -32002

func (s *Server) readResource(params json.RawMessage) (any, error) {
	var p struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.URI == "" {
		return nil, &rpcError{codeInvalidParams, "resources/read needs params.uri"}
	}
	r, ok := s.Resources.Read(p.URI)
	if !ok {
		return nil, &rpcError{codeResourceNotFound, fmt.Sprintf("resource not found: %s", p.URI)}
	}
	return map[string]any{"contents": []ResourceText{r}}, nil
}
