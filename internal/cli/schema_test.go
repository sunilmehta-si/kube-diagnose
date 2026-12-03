package cli

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/sunilmehta-si/kube-diagnose/internal/diagnose"
)

type schemaNode struct {
	Type       string                 `json:"type"`
	Ref        string                 `json:"$ref"`
	Properties map[string]*schemaNode `json:"properties"`
	Items      *schemaNode            `json:"items"`
	Required   []string               `json:"required"`
	Enum       []string               `json:"enum"`
	Defs       map[string]*schemaNode `json:"$defs"`
}

// TestReportSchemaMatchesTheTypes walks diagnose.Report and the schema together: every field is described, with
// the right JSON type, every property is a field, and a property is required exactly when its field is always
// written (no omitempty).
func TestReportSchemaMatchesTheTypes(t *testing.T) {
	var root schemaNode
	if err := json.Unmarshal(reportSchema, &root); err != nil {
		t.Fatal(err)
	}
	var walk func(path string, n *schemaNode, typ reflect.Type)
	walk = func(path string, n *schemaNode, typ reflect.Type) {
		if n.Ref != "" {
			n = root.Defs[strings.TrimPrefix(n.Ref, "#/$defs/")]
		}
		if typ == reflect.TypeFor[diagnose.Severity]() {
			if n.Type != "string" || !slices.Equal(n.Enum, []string{"critical", "warning", "info"}) {
				t.Errorf("%s: severity is one of three strings", path)
			}
			return
		}
		want := map[reflect.Kind]string{reflect.String: "string", reflect.Int: "integer", reflect.Slice: "array", reflect.Struct: "object"}[typ.Kind()]
		if n.Type != want {
			t.Errorf("%s: schema type %q, Go %s", path, n.Type, typ)
			return
		}
		switch typ.Kind() {
		case reflect.Slice:
			walk(path+"[]", n.Items, typ.Elem())
		case reflect.Struct:
			seen := map[string]bool{}
			for f := range typ.Fields() {
				name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
				seen[name] = true
				p, ok := n.Properties[name]
				if !ok {
					t.Errorf("%s.%s is not in the schema", path, name)
					continue
				}
				if req := slices.Contains(n.Required, name); req == strings.Contains(opts, "omitempty") {
					t.Errorf("%s.%s: required=%v and omitempty=%v", path, name, req, req)
				}
				walk(path+"."+name, p, f.Type)
			}
			for name := range n.Properties {
				if !seen[name] {
					t.Errorf("%s.%s is in the schema but not in %s", path, name, typ)
				}
			}
		}
	}
	walk("report", &root, reflect.TypeFor[diagnose.Report]())
}
