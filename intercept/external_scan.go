package intercept

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
)

// A scan platform reached through MCP (ScopeSentry) starts its scans from its
// own nodes, outside ARTEX's scope, egress guard, budget and pacing. Creating a
// scan, or a project (which can schedule scans), therefore takes the built-in
// human approval, whatever server name the operator gave the platform. A tool
// with another name is not recognized.
var reExternalScan = regexp.MustCompile(`(?i)^mcp__.+__(?:create_scan_task|create_project)$`)

// IsExternalScanTool reports whether name starts or schedules an external scan.
func IsExternalScanTool(name string) bool { return reExternalScan.MatchString(name) }

// MatchExternalScan decides an external scan call from the built-in approval
// rule, and writes on its card what the operator has to know. A user allow rule
// cannot skip it; a matching deny still wins.
func (i *Interceptor) MatchExternalScan(toolName string, input []byte) (Decision, bool) {
	if !IsExternalScanTool(toolName) {
		return Decision{}, false
	}
	d, ok := i.matchBuiltinHumanApproval(toolName, input)
	if ok && d.Action == "ask" {
		d.Message += "\n" + externalScanNote(toolName, input)
	}
	return d, ok
}

// externalScanNote is the part of the card that depends on the call.
func externalScanNote(toolName string, input []byte) string {
	var notes []string
	targets := ExtractTargets(toolName, input)
	if len(targets) > 0 {
		names := make([]string, 0, len(targets))
		for _, t := range targets[:min(len(targets), 20)] {
			names = append(names, showHost(t))
		}
		if n := len(targets) - len(names); n > 0 {
			names = append(names, "and others")
		}
		notes = append(notes, "Targets read from the call: "+strings.Join(names, ", ")+".")
	}
	var in struct {
		TargetSource string          `json:"targetSource"`
		Target       json.RawMessage `json:"target"`
		Project      json.RawMessage `json:"project"`
		Search       json.RawMessage `json:"search"`
		TargetIDs    json.RawMessage `json:"targetIds"`
	}
	_ = json.Unmarshal(input, &in)
	set := func(v json.RawMessage) bool {
		s := strings.TrimSpace(string(v))
		return s != "" && s != "null" && s != `""` && s != "[]"
	}
	indirect := in.TargetSource != "" && !strings.EqualFold(in.TargetSource, "general")
	if indirect || set(in.Search) || set(in.TargetIDs) || set(in.Project) && !set(in.Target) {
		notes = append(notes, "The targets come from a ScopeSentry project or search: ARTEX does not know them.")
	}
	notes = append(notes, "The scan starts from ScopeSentry's nodes, from other IP addresses, outside ARTEX's scope and budget.")
	if len(targets) > 0 {
		notes = append(notes, "If this card also asks to approve a target, approving it opens ARTEX's own network to that target as well.")
	}
	return strings.Join(notes, "\n")
}

// scanMCPFields reads the bare host names of the fields an MCP tool names its
// targets with: target, targets, domain and host, as text or a list, separated
// by lines or commas. Like every reading it only adds targets. The tokens are
// walked, so both values of a duplicated key are read.
func (l *targetList) scanMCPFields(input []byte) {
	dec := json.NewDecoder(bytes.NewReader(input))
	var walk func(read bool) bool
	walk = func(read bool) bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch v := tok.(type) {
		case json.Delim:
			for dec.More() {
				inner := read
				if v == '{' {
					key, err := dec.Token()
					if err != nil {
						return false
					}
					name, _ := key.(string)
					switch strings.ToLower(name) {
					case "target", "targets", "domain", "host":
						inner = true
					default:
						inner = false
					}
				}
				if !walk(inner) {
					return false
				}
			}
			_, err = dec.Token() // the closing delimiter
			return err == nil
		case string:
			if !read {
				return true
			}
			for _, word := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
				if t, ok := nameTarget(strings.TrimPrefix(word, "*."), 0); ok {
					l.add(t)
				}
			}
		}
		return true
	}
	walk(false)
}
