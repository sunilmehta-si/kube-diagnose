package mcp

import "testing"

func TestResources(t *testing.T) {
	s := &Server{Resources: &Resources{
		List:      []Resource{{URI: "kd://all", Name: "all", MIMEType: "text/markdown"}},
		Templates: []ResourceTemplate{{URITemplate: "kd://one/{id}", Name: "one"}},
		Read: func(uri string) (ResourceText, bool) {
			if uri == "kd://all" {
				return ResourceText{URI: uri, MIMEType: "text/markdown", Text: "# all"}, true
			}
			return ResourceText{}, false
		},
	}}
	msgs := byID(t, session(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/templates/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"kd://all"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"kd://none"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{}}`), 6)
	if _, ok := msgs[0]["result"].(map[string]any)["capabilities"].(map[string]any)["resources"]; !ok {
		t.Error("resources capability not declared")
	}
	if r := msgs[1]["result"].(map[string]any)["resources"].([]any)[0].(map[string]any); r["uri"] != "kd://all" {
		t.Errorf("list %v", r)
	}
	if r := msgs[2]["result"].(map[string]any)["resourceTemplates"].([]any)[0].(map[string]any); r["uriTemplate"] != "kd://one/{id}" {
		t.Errorf("templates %v", r)
	}
	c := msgs[3]["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)
	if c["text"] != "# all" || c["uri"] != "kd://all" || c["mimeType"] != "text/markdown" {
		t.Errorf("read %v", c)
	}
	if errCode(msgs[4]) != codeResourceNotFound || errCode(msgs[5]) != codeInvalidParams {
		t.Errorf("not found / no uri: %v %v", msgs[4], msgs[5])
	}
	if plain := session(t, &Server{}, `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`); errCode(plain[0]) != codeMethodNotFound {
		t.Errorf("resources/list without resources: %v", plain[0])
	}
}
