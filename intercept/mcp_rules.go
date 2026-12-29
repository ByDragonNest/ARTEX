package intercept

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// RulesSeparatingMCPNames lists what would treat the tools of an MCP server
// differently after a rename from oldName to newName: intercept rules that name
// either prefix or match the tools under one name only, block or ask rules on
// MCP tools that list one of the two names, and entries of the interception
// scope. tools are the server's cached tool names, which carry their prefix.
func (i *Interceptor) RulesSeparatingMCPNames(oldName, newName string, tools []string) ([]string, error) {
	rules, err := i.db.ListInterceptRules()
	if err != nil {
		return nil, err
	}
	enabled, err := i.GetEnabledTools()
	if err != nil {
		return nil, err
	}
	oldPrefix, newPrefix := "mcp__"+oldName+"__", "mcp__"+newName+"__"
	probes := []string{"any_tool"}
	for _, tool := range tools {
		probes = append(probes, bareMCPTool(tool, oldPrefix))
	}
	// A tool the cache no longer holds cannot be probed: a rule that lists
	// one of the names, as in mcp__(a|b)__run, is read from its pattern.
	lists := func(pattern, name string) bool {
		return regexp.MustCompile(`(?i)(^|[^0-9a-z-])` + regexp.QuoteMeta(name) + `($|[^0-9a-z-])`).
			MatchString(strings.ReplaceAll(pattern, `\`, ""))
	}
	var out []string
	for _, r := range rules {
		cr, ok := compileRule(r)
		named := strings.Contains(r.Pattern, "mcp__"+oldName) || strings.Contains(r.Pattern, "mcp__"+newName)
		separates := ok && r.MatchTarget == "tool_name" && slices.ContainsFunc(probes, func(tool string) bool {
			input := json.RawMessage(`{}`)
			return ruleMatchesState(cr, &matchState{toolName: oldPrefix + tool, input: input}) !=
				ruleMatchesState(cr, &matchState{toolName: newPrefix + tool, input: input})
		})
		listed := r.MatchTarget == "tool_name" && r.Action != "allow" && strings.Contains(r.Pattern, "mcp__") &&
			lists(r.Pattern, oldName) != lists(r.Pattern, newName)
		if named || separates || listed {
			out = append(out, "rule "+r.Name)
		}
	}
	for _, name := range enabled {
		if strings.HasPrefix(name, oldPrefix) || strings.HasPrefix(name, newPrefix) {
			out = append(out, "interception scope entry "+name)
		}
	}
	return out, nil
}

// bareMCPTool is a cached tool name without its mcp__<server>__ prefix, also
// one cached before an earlier rename.
func bareMCPTool(tool, prefix string) string {
	if bare, ok := strings.CutPrefix(tool, prefix); ok {
		return bare
	}
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok {
		if _, bare, ok := strings.Cut(rest, "__"); ok {
			return bare
		}
	}
	return tool
}
