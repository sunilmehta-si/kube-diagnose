package cli

import "encoding/json"

// reportSchema is the JSON Schema of diagnose.Report, the diagnose tool's structuredContent (and the JSON that
// --output json prints). TestReportSchemaMatchesTheTypes holds it to the Go types.
var reportSchema = json.RawMessage(`{
 "type": "object",
 "properties": {
  "context": {"type": "string", "description": "kubectl context read; absent when redacted"},
  "serverVersion": {"type": "string"},
  "namespaces": {"type": "array", "items": {"type": "string"}, "description": "namespaces read; absent for all"},
  "collectedAt": {"type": "string"},
  "findings": {"type": "array", "description": "root causes, most severe first", "items": {
   "type": "object",
   "properties": {
    "rule": {"type": "string", "description": "rule ID, such as KD101; explain_rule says more"},
    "title": {"type": "string"},
    "severity": {"type": "string", "enum": ["critical", "warning", "info"]},
    "object": {"$ref": "#/$defs/ref", "description": "where the fix goes"},
    "cause": {"type": "string"},
    "evidence": {"type": "array", "items": {
     "type": "object",
     "properties": {
      "object": {"$ref": "#/$defs/ref"},
      "what": {"type": "string"},
      "detail": {"type": "string", "description": "the raw text behind it: an event message, a log tail, a field"},
      "command": {"type": "string", "description": "a read-only kubectl command that shows it"}
     },
     "required": ["object", "what", "command"]
    }},
    "fix": {"type": "string"},
    "affects": {"type": "array", "items": {"$ref": "#/$defs/ref"}, "description": "what the cause breaks"}
   },
   "required": ["rule", "title", "severity", "object", "cause", "evidence", "fix"]
  }},
  "gaps": {"type": "array", "description": "what could not be read, so a clean report is not over-trusted", "items": {
   "type": "object",
   "properties": {"resource": {"type": "string"}, "namespace": {"type": "string"}, "error": {"type": "string"}},
   "required": ["resource", "error"]
  }},
  "checked": {"type": "object", "properties": {
   "pods": {"type": "integer"}, "services": {"type": "integer"},
   "persistentVolumeClaims": {"type": "integer"}, "nodes": {"type": "integer"}
  }, "required": ["pods", "services", "persistentVolumeClaims", "nodes"]}
 },
 "required": ["collectedAt", "findings", "checked"],
 "$defs": {"ref": {
  "type": "object",
  "properties": {"kind": {"type": "string"}, "namespace": {"type": "string"}, "name": {"type": "string"}},
  "required": ["kind", "name"]
 }}
}`)
