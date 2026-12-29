package server

import (
	"encoding/json"
	"log"
	"slices"
)

// upgradeUpdateMCPTool brings an update_mcp row seeded before partial updates up
// to date, once: the stored schema still demands name and transport, which
// refuses a partial call before the tool sees it. Only original built-in texts
// are replaced; an operator's edits stay.
func (s *Server) upgradeUpdateMCPTool() {
	const flag = "update_mcp_partial_v1"
	if value, _, _ := s.m.pg.GetSetting(flag); value == "true" {
		return
	}
	row, err := s.m.pg.GetTool("update_mcp")
	if err != nil || row == nil {
		log.Printf("[mcp] upgrade update_mcp: not loaded: %v", err)
		return
	}
	if row.System {
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil || schema == nil {
			log.Printf("[mcp] upgrade update_mcp: invalid schema: %v", err)
			return
		}
		if slices.Equal(anyStrings(schema["required"]), []string{"id", "name", "transport"}) {
			schema["required"] = []string{"id"}
		}
		props := objectProperty(schema, "properties")
		for name, text := range map[string][2]string{
			"enabled":  {"whether enabled (default true)", updateMCPEnabled},
			"insecure": {"http: skip TLS certificate verification (set true for self-signed certificates, default false)", updateMCPInsecure},
		} {
			if prop, ok := props[name].(map[string]any); ok && prop["description"] == text[0] {
				prop["description"] = text[1]
			}
		}
		raw, err := json.Marshal(schema)
		if err != nil {
			log.Printf("[mcp] upgrade update_mcp: %v", err)
			return
		}
		const older = "Update an existing MCP server (by id)."
		const original = "Replace the configuration of an existing MCP server identified by id. When ARTEX_SANDBOX=required, stdio MCP runtime profiles must be registered by an administrator via the MCP management page."
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=$1::jsonb, description=CASE WHEN description IN ($2,$4) THEN $3 ELSE description END, updated_at=now()
			WHERE key='update_mcp' AND system`, string(raw), original, updateMCPDescription, older); err != nil {
			log.Printf("[mcp] upgrade update_mcp: %v", err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, len(list))
	for n, item := range list {
		out[n], _ = item.(string)
	}
	return out
}
