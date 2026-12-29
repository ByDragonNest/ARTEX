package server

// update_mcp changes only the fields its call names. The same plan builds the
// approval card and the write, so the operator approves what is then stored.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// mcpPatch is an update_mcp call. A field that is absent or null is kept.
type mcpPatch struct {
	ID        int64              `json:"id"`
	Name      *string            `json:"name"`
	Transport *string            `json:"transport"`
	Command   *string            `json:"command"`
	Args      *[]string          `json:"args"`
	Env       *map[string]string `json:"env"`
	URL       *string            `json:"url"`
	Enabled   *bool              `json:"enabled"`
	Insecure  *bool              `json:"insecure"`
}

var mcpFields = []string{"id", "name", "transport", "command", "args", "env", "url", "enabled", "insecure"}

// checkMCPFields refuses a call that can be read two ways. Go matches field
// names whatever their case, so the value the approval shows could differ from
// the value that is stored.
func checkMCPFields(in []byte) error {
	object := func(raw []byte, field func(key string, value json.RawMessage) error) error {
		d := json.NewDecoder(bytes.NewReader(raw))
		if t, err := d.Token(); err != nil || t != json.Delim('{') {
			return errNotMCPObject
		}
		for d.More() {
			t, err := d.Token()
			key, ok := t.(string)
			var value json.RawMessage
			if err != nil || !ok || d.Decode(&value) != nil {
				return errNotMCPObject
			}
			if err := field(key, value); err != nil {
				return err
			}
		}
		return nil
	}
	seen := map[string]bool{}
	return object(in, func(key string, value json.RawMessage) error {
		if !slices.Contains(mcpFields, key) || seen[key] {
			return fmt.Errorf("invalid arguments: unknown or repeated field; use each of these at most once, in lower case: %s", strings.Join(mcpFields, ", "))
		}
		seen[key] = true
		if key != "env" || string(value) == "null" {
			return nil
		}
		names := map[string]bool{}
		return object(value, func(name string, _ json.RawMessage) error {
			name = strings.ToLower(name)
			if names[name] {
				return errors.New("invalid arguments: env names a key twice")
			}
			names[name] = true
			return nil
		})
	})
}

var errNotMCPObject = errors.New("invalid arguments: not a JSON object")

func decodeMCPCall(in json.RawMessage, dst any) error {
	if err := checkMCPFields(in); err != nil {
		return err
	}
	if err := json.Unmarshal(in, dst); err != nil {
		// The decoder error can quote the input, which may hold a secret.
		var typed *json.UnmarshalTypeError
		if errors.As(err, &typed) {
			return fmt.Errorf("invalid arguments: %q has the wrong type", typed.Field)
		}
		return errNotMCPObject
	}
	return nil
}

// refuseMCPSecrets keeps credentials out of the command, arguments and address a
// call sets: the approval shows those in full. cur is nil for a new server.
func refuseMCPSecrets(cur, next *db.MCPServer) error {
	if cur == nil {
		cur = &db.MCPServer{}
	}
	args := jsonStrSlice(next.Args)
	if next.Command != cur.Command && db.RedactCommand(next.Command) != next.Command ||
		canonicalMCPArgs(next.Args) != canonicalMCPArgs(cur.Args) && !slices.Equal(db.RedactArgs(args), args) ||
		next.URL != cur.URL && db.RedactURL(next.URL) != next.URL {
		return errors.New("the command, an argument or the url looks like it holds a credential (or the url cannot be read): the operator must be able to read them in full, so put credentials in env")
	}
	var env, stored map[string]any
	_ = json.Unmarshal(next.Env, &env)
	_ = json.Unmarshal(cur.Env, &stored)
	for k, v := range env {
		if text, ok := v.(string); ok && text != stored[k] && db.HiddenUnannounced(k, text) {
			// The key is not quoted: a mistyped one can be the credential.
			return errors.New("an env value could only be shown as *** (it looks like a credential, or holds :// and is not a readable address): the operator could not see what it is; if it is a credential, name the variable as one (…_KEY, …_TOKEN)")
		}
	}
	return nil
}

func parseMCPPatch(in json.RawMessage) (mcpPatch, error) {
	var p mcpPatch
	if err := decodeMCPCall(in, &p); err != nil {
		return p, err
	}
	if p.ID <= 0 {
		return p, errors.New("id is required")
	}
	return p, nil
}

// apply returns the row the call asks for. Env keys the call does not name are
// kept, an empty value clears one, and the mask keeps the stored value.
func (p mcpPatch) apply(cur *db.MCPServer) (*db.MCPServer, error) {
	next := *cur
	text := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	text(&next.Name, p.Name)
	text(&next.Transport, p.Transport)
	text(&next.Command, p.Command)
	text(&next.URL, p.URL)
	if strings.TrimSpace(next.Name) == "" || strings.TrimSpace(next.Transport) == "" {
		return nil, errors.New("name and transport cannot be empty")
	}
	if p.Enabled != nil {
		next.Enabled = *p.Enabled
	}
	if p.Insecure != nil {
		next.Insecure = *p.Insecure
	}
	if p.Args != nil {
		raw, err := json.Marshal(*p.Args)
		if err != nil {
			return nil, err
		}
		next.Args = raw
	}

	stored := map[string]any{}
	if len(cur.Env) > 0 && json.Unmarshal(cur.Env, &stored) != nil {
		return nil, errors.New("the stored env is not an object: change this server from the MCP management page")
	}
	// Secrets stay with the destination they were entered for, and are not sent
	// without the certificate check the operator relied on.
	moved := next.Transport != cur.Transport || next.Command != cur.Command || next.URL != cur.URL ||
		canonicalMCPArgs(next.Args) != canonicalMCPArgs(cur.Args) || (next.Insecure && !cur.Insecure)
	if moved && p.Args == nil && len(jsonStrSlice(cur.Args)) > 0 {
		// A stored argument can be a secret nothing recognizes.
		return nil, errors.New("the destination or the TLS check changes: list all the arguments in this call (args), the saved ones are not carried over unseen")
	}
	if moved && keepsSecrets(cur, &next, stored) {
		return nil, errors.New("the destination or the TLS check changes and this server has stored secrets: re-enter the keys from the MCP management page")
	}
	if p.Env != nil {
		env := map[string]any{}
		for k, v := range stored {
			env[k] = v
		}
		for k, v := range *p.Env {
			if _, ok := stored[k]; badMCPEnvName(k) && !ok {
				return nil, errBadMCPEnvName
			}
			switch {
			case isMaskedSecret(v):
				if _, ok := stored[k]; !ok {
					return nil, fmt.Errorf("env %q: masked value but nothing stored to keep", k)
				}
			case v == "":
				delete(env, k)
			default:
				env[k] = v
			}
		}
		if err := p.refuseRedirect(next.Transport, stored); err != nil {
			return nil, err
		}
		raw, err := json.Marshal(env)
		if err != nil {
			return nil, err
		}
		next.Env = raw
	}
	return &next, nil
}

// refuseRedirect keeps a saved value from going somewhere the call chooses
// through env: any variable can do it for a stdio command (NODE_OPTIONS, a base
// URL), the Host header for http and sse.
func (p mcpPatch) refuseRedirect(transport string, stored map[string]any) error {
	for k, v := range *p.Env {
		// The http client trims a header name before sending it.
		if v == "" || isMaskedSecret(v) || stored[k] == any(v) || transport != "stdio" && !strings.EqualFold(strings.TrimSpace(k), "Host") {
			continue
		}
		for other, saved := range stored {
			value, named := (*p.Env)[other]
			if other != k && saved != "" && (!named || isMaskedSecret(value)) {
				return fmt.Errorf("env %q cannot be added or changed while this server keeps other saved values: only clearing is possible here, the rest is done from the MCP management page", k)
			}
		}
	}
	return nil
}

// keepsSecrets reports whether cur holds a secret that a move to next could
// hand to the new destination: any env value, or a credential inside arguments,
// command or url that next keeps.
func keepsSecrets(cur, next *db.MCPServer, env map[string]any) bool {
	for _, v := range env {
		if v != "" {
			return true
		}
	}
	args := jsonStrSlice(cur.Args)
	if canonicalMCPArgs(next.Args) == canonicalMCPArgs(cur.Args) && !slices.Equal(db.RedactArgs(args), args) {
		return true
	}
	if next.Command == cur.Command && db.RedactCommand(cur.Command) != cur.Command {
		return true
	}
	return next.URL == cur.URL && cur.URL != "" && db.RedactStoredURL(cur.URL) != cur.URL
}

// mcpState fingerprints what a card describes, the row before and after, so
// that the write is the one the operator saw.
func mcpState(cur, next *db.MCPServer) string {
	row := func(m *db.MCPServer) []any {
		var env any
		_ = json.Unmarshal(m.Env, &env)
		return []any{m.ID, m.Name, m.Transport, m.Command, canonicalMCPArgs(m.Args), env, m.URL,
			m.Enabled, m.Insecure, m.TimeoutSeconds}
	}
	raw, _ := json.Marshal([]any{row(cur), row(next)})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// planMCPUpdate is the whole decision on one update_mcp call against the row
// cur: the row to write, or why the call is refused.
func (s *Server) planMCPUpdate(p mcpPatch, cur *db.MCPServer) (*db.MCPServer, error) {
	next, err := p.apply(cur)
	if err != nil {
		return nil, err
	}
	if err := refuseMCPSecrets(cur, next); err != nil {
		return nil, err
	}
	// The shared browser is recognized by its name and command line.
	if next.Name != cur.Name && (cur.Name == browserMCPName || next.Name == browserMCPName) ||
		isSharedBrowserMCP(cur) && !isSharedBrowserMCP(next) {
		return nil, errors.New("this change would take the browser server out of the shared browser's control: only the operator can do that, from the MCP management page")
	}
	if sandboxBlocksStdioMCP(next) {
		return nil, errors.New("stdio MCP runtime profiles must be configured by an administrator while ARTEX_SANDBOX=required; use the MCP management page to register the profile name")
	}
	if !slices.Equal(mcpProxySettings(next), mcpProxySettings(cur)) {
		return nil, errors.New("only the operator can add, change or remove an MCP server's proxy settings, from the MCP management page")
	}
	if next.Name != cur.Name {
		tools, err := s.m.pg.MCPToolNames(cur.ID)
		if err != nil {
			return nil, err
		}
		refs, err := s.m.interceptor.RulesSeparatingMCPNames(cur.Name, next.Name, tools)
		if err != nil {
			return nil, err
		}
		if len(refs) > 0 {
			return nil, fmt.Errorf("the server cannot be renamed: its tools are named mcp__%s__… and these would stop or start applying: %s. The operator can rename it after updating them",
				cur.Name, strings.Join(refs, ", "))
		}
	}
	return next, nil
}

// approvalNote is what the approval card of a create_mcp or update_mcp call
// adds: the final state, destination and TLS check, and which fields change. It
// never holds a secret.
func (s *Server) approvalNote(tool string, input []byte) (note, state string) {
	if tool == "update_skill_file" {
		return s.skillApprovalNote(input), ""
	}
	if s.m.pg == nil {
		return "", ""
	}
	switch tool {
	case "create_mcp":
		next, err := parseMCPCreate(input)
		if err != nil {
			return "This call will be refused: " + err.Error(), ""
		}
		return fmt.Sprintf("New server %q, %s.\n%s", next.Name, enabledWord(next.Enabled), mcpDestination(nil, next)), ""
	case "update_mcp":
	default:
		return "", ""
	}
	p, err := parseMCPPatch(input)
	if err != nil {
		return "This call will be refused: " + err.Error(), ""
	}
	cur, err := s.m.pg.GetMCP(p.ID)
	if errors.Is(err, db.ErrMCPNotFound) {
		return fmt.Sprintf("This call will be refused: there is no MCP server #%d.", p.ID), ""
	}
	if err != nil {
		// Without a state the call is refused: nothing could be shown.
		return "The current server could not be read, so the change cannot be shown. The call will be refused.", ""
	}
	next, err := s.planMCPUpdate(p, cur)
	if err != nil {
		return fmt.Sprintf("Server #%d %q. This call will be refused: %v", cur.ID, cur.Name, err), ""
	}
	var changed []string
	for _, f := range []struct {
		name    string
		differs bool
	}{
		{"name", next.Name != cur.Name},
		{"transport", next.Transport != cur.Transport},
		{"command", next.Command != cur.Command},
		{"args", canonicalMCPArgs(next.Args) != canonicalMCPArgs(cur.Args)},
		{"env", string(next.Env) != string(cur.Env)},
		{"url", next.URL != cur.URL},
		{"enabled", next.Enabled != cur.Enabled},
		{"TLS check", next.Insecure != cur.Insecure},
	} {
		if f.differs {
			changed = append(changed, f.name)
		}
	}
	if len(changed) == 0 {
		changed = []string{"nothing"}
	}
	return fmt.Sprintf("Server #%d %q after this change: %s.\n%s\nChanges: %s",
		cur.ID, next.Name, enabledWord(next.Enabled), mcpDestination(cur, next), strings.Join(changed, ", ")), mcpState(cur, next)
}

// mcpDestination is the destination and TLS lines of a card. What the call sets
// holds no credential (refuseMCPSecrets) and is shown in full; a value saved
// before and left alone is only announced where it could be one.
func mcpDestination(cur, next *db.MCPServer) string {
	if cur == nil {
		cur = &db.MCPServer{}
	}
	var destination string
	if next.Transport == "stdio" {
		command := next.Command
		if command == cur.Command && db.RedactCommand(command) != command {
			first, _, _ := strings.Cut(strings.TrimSpace(command), " ")
			command = first + " (saved arguments, not shown)"
		}
		destination = fmt.Sprintf("%q", command)
		args := jsonStrSlice(next.Args)
		switch {
		case len(args) == 0:
		case canonicalMCPArgs(next.Args) == canonicalMCPArgs(cur.Args):
			destination += fmt.Sprintf(" (%d saved arguments, not shown)", len(args))
		default:
			for _, a := range args {
				destination += fmt.Sprintf(" %q", a)
			}
		}
	} else {
		destination = next.URL
		if next.URL == cur.URL && db.RedactStoredURL(next.URL) != next.URL {
			destination = db.RedactStoredURL(next.URL) + " (saved address, partly not shown)"
		}
	}
	tls := "certificate verified"
	if next.Insecure {
		tls = "certificate NOT verified"
	}
	return fmt.Sprintf("Destination: %s %s\nTLS: %s", next.Transport, destination, tls)
}

// parseMCPCreate reads a create_mcp call into the row it would store.
func parseMCPCreate(in json.RawMessage) (*db.MCPServer, error) {
	var a mcpToolInput
	if err := decodeMCPCall(in, &a); err != nil {
		return nil, err
	}
	a.ID = 0
	if strings.TrimSpace(a.Name) == "" || strings.TrimSpace(a.Transport) == "" {
		return nil, errors.New("name / transport are required")
	}
	var env map[string]any
	_ = json.Unmarshal(a.Env, &env)
	for k := range env {
		if badMCPEnvName(k) {
			return nil, errBadMCPEnvName
		}
	}
	row := a.toDB()
	if err := refuseMCPSecrets(nil, row); err != nil {
		return nil, err
	}
	return row, nil
}

// updateMCP runs one approved update_mcp call.
func (s *Server) updateMCP(in json.RawMessage) error {
	p, err := parseMCPPatch(in)
	if err != nil {
		return err
	}
	asked := s.m.interceptor.AsksApproval("update_mcp", in)
	return s.m.pg.UpdateMCP(p.ID, func(cur *db.MCPServer) (*db.MCPServer, error) {
		next, err := s.planMCPUpdate(p, cur)
		if err != nil {
			return nil, err
		}
		if !s.m.interceptor.ConsumeApproval("update_mcp", mcpState(cur, next)) && asked {
			return nil, errors.New("no approval showed this change (the server or the call changed after the card): nothing was written, ask again")
		}
		return next, nil
	})
}
