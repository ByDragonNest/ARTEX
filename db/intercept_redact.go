package db

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// The arguments of an MCP change carry credentials: env values are headers or
// API keys, and the url and the command line often hold a token. The approval
// records hide what looks like a credential and nothing else: the operator
// approves from them, and a call that would need hiding in its command,
// arguments or url is refused.

const redactedValue = "***"

var (
	secretName = regexp.MustCompile(`(?i)key|token|secret|pass|pwd|auth|header|cred|cookie|bearer|session|jwt|sig`)
	// A value set for a name that announces a secret, inside one string. A
	// shell variable reference is not one.
	secretAssignment = regexp.MustCompile(`(?i)(?:authorization|api[-_]?key|token|secret|passw(?:or)?d|pwd|cookie)[\w-]*["']?\s*[:=]\s*["']?[^\s"'$]`)
	knownKeyShape    = regexp.MustCompile(`^(?:sk-|sk_|gh[opsu]_|github_pat_|glpat-|xox[abprs]-|AKIA|ASIA|AIza|eyJ)[\w.+/=-]{8,}$`)
	base64Text       = regexp.MustCompile(`^[A-Za-z0-9+][A-Za-z0-9+/]{31,}={0,2}$`)
	plainPath        = regexp.MustCompile(`^(?:|mcp|sse|api|v\d+|http|stream|messages|events)$`)
	hasLower         = regexp.MustCompile(`[a-z]`)
	hasUpper         = regexp.MustCompile(`[A-Z]`)
	hasLetter        = regexp.MustCompile(`[A-Za-z]`)
	hasDigit         = regexp.MustCompile(`\d`)
	// A commit or image digest a dependency is pinned to.
	pinnedDigest = regexp.MustCompile(`(@|#|sha256:)(?:[0-9a-f]{64}|[0-9a-f]{40})\b`)
	// An option or variable that names where something is, not the thing.
	locationName = regexp.MustCompile(`(?i)[-_](?:file|path|dir|type)$`)
	// Assignments that announce a secret and are none: a count of tokens, and
	// a location, whose value is still judged by its shape.
	harmlessAssignment = regexp.MustCompile(`(?i)[\w-]*tokens["']?\s*[:=]\s*["']?\d+\b|[\w-]*[-_](?:file|path|dir|type)=["']?[^\s"';&|,]*`)
	digits             = regexp.MustCompile(`^\d+$`)
	// shownEnv are the variables whose value changes what runs or where it goes.
	shownEnv = []string{"NODE_OPTIONS", "LD_PRELOAD", "PATH", "Host", "BASH_ENV", "GIT_ASKPASS", "SSH_ASKPASS", "SUDO_ASKPASS", "NODE_PATH"}
)

// announcesSecret reports whether name says that value is a credential. value
// may be empty when it is not known yet.
func announcesSecret(name, value string) bool {
	name = strings.TrimSpace(name)
	lower := strings.ToLower(name)
	switch {
	case !secretName.MatchString(name), locationName.MatchString(name),
		lower == "--author", strings.HasPrefix(lower, "--no-"),
		strings.HasSuffix(lower, "tokens") && digits.MatchString(value),
		strings.EqualFold(value, "none"):
		return false
	}
	return true
}

// assignsSecret reports whether one string sets a value for a name that
// announces a secret.
func assignsSecret(s string) bool {
	return secretAssignment.MatchString(harmlessAssignment.ReplaceAllString(s, ""))
}

// HiddenUnannounced reports whether the records show an env value as nothing
// but a placeholder although its name does not announce a secret: it looks like
// a credential, or holds "://" and cannot be read as an address. An operator
// asked to approve it could not see what it is.
func HiddenUnannounced(name, value string) bool {
	if value == "" || shownInEnv(name) || announcesSecret(name, value) {
		return false
	}
	if strings.Contains(value, "://") {
		return RedactURL(value) == redactedValue
	}
	return redactArg(value) != value
}

func shownInEnv(name string) bool {
	return slices.ContainsFunc(shownEnv, func(shown string) bool { return strings.EqualFold(name, shown) })
}

// looksSecret recognizes a credential by its shape: a known prefix, a long run
// mixing letters and digits, or a long base64 text.
func looksSecret(v string) bool {
	v = pinnedDigest.ReplaceAllString(v, "$1")
	if knownKeyShape.MatchString(v) ||
		base64Text.MatchString(v) && hasLower.MatchString(v) && hasUpper.MatchString(v) && hasDigit.MatchString(v) {
		return true
	}
	return slices.ContainsFunc(strings.FieldsFunc(v, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), func(part string) bool {
		return len(part) >= 16 && hasLetter.MatchString(part) && hasDigit.MatchString(part)
	})
}

// RedactURL hides the user info and the path segments and query values of a URL
// that look like credentials. A URL with none is returned as it is.
func RedactURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return redactedValue
	}
	hidden := false
	host := u.Host
	if u.User != nil {
		// "git@" is how a repository address is written, not a credential.
		if _, password := u.User.Password(); password || u.User.Username() != "git" {
			hidden, host = true, redactedValue+"@"+host
		} else {
			host = "git@" + host
		}
	}
	segments := strings.Split(u.Path, "/")
	for n, s := range segments {
		if looksSecret(s) {
			segments[n], hidden = "…", true
		}
	}
	var query []string
	if u.RawQuery != "" {
		for _, pair := range strings.Split(u.RawQuery, "&") {
			name, value, _ := strings.Cut(pair, "=")
			if value != "" && (announcesSecret(name, value) || looksSecret(value)) || looksSecret(name) {
				pair, hidden = "…", true
			}
			query = append(query, pair)
		}
	}
	fragment := u.Fragment
	if looksSecret("#"+fragment) || assignsSecret(fragment) {
		fragment, hidden = "…", true
	}
	if !hidden {
		return raw
	}
	out := u.Scheme + "://" + host + strings.Join(segments, "/")
	if len(query) > 0 {
		out += "?" + strings.Join(query, "&")
	}
	if fragment != "" {
		out += "#" + fragment
	}
	return out
}

// RedactStoredURL is for an address saved earlier, which nobody is asked to
// approve again: it keeps scheme, host, port and well-known path segments.
func RedactStoredURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return redactedValue
	}
	segments := strings.Split(u.Path, "/")
	for n, s := range segments {
		if !plainPath.MatchString(s) {
			segments[n] = "…"
		}
	}
	out := u.Scheme + "://" + u.Host + strings.Join(segments, "/")
	if u.RawQuery != "" {
		out += "?…"
	}
	return out
}

// RedactArgs hides the values of a command line that look like credentials.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	after, option := "", "" // the option before, when its value may be a credential
	for n, a := range args {
		hide := false
		switch after {
		case "secret":
			hide = !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "$") && announcesSecret(option, a)
		case "user": // user:password, not a path or an address
			hide = strings.Contains(a, ":") && !strings.ContainsAny(a, `/\`)
		case "header":
			header, _, _ := strings.Cut(a, ":")
			hide = announcesSecret(header, "")
		}
		after = ""
		if hide {
			out[n] = redactedValue
			continue
		}
		out[n] = redactArg(a)
		switch {
		case !strings.HasPrefix(a, "-") || strings.ContainsAny(a, "= "):
		case a == "-u" || a == "--user":
			after = "user"
		case a == "-H" || a == "--header":
			after = "header"
		case announcesSecret(a, ""):
			after, option = "secret", a
		}
	}
	return out
}

func redactArg(a string) string {
	if fields := strings.Fields(a); len(fields) > 1 {
		// A script or a header: hidden whole when any part of it would be.
		if assignsSecret(a) || !slices.Equal(RedactArgs(fields), fields) {
			return redactedValue
		}
		return a
	}
	name, value, assigned := strings.Cut(a, "=")
	switch {
	case assigned && announcesSecret(name, value) && value != "" && !strings.HasPrefix(value, "$"):
		return name + "=" + redactedValue
	case strings.Contains(a, "://"):
		if assigned && !strings.Contains(name, "://") {
			if hidden := RedactURL(value); hidden != value {
				return name + "=" + hidden
			}
			return a
		}
		return RedactURL(a)
	case assignsSecret(a) || looksSecret(a):
		return redactedValue
	}
	return a
}

// RedactCommand is RedactArgs for a command written as one string.
func RedactCommand(command string) string {
	fields := strings.Fields(command)
	if hidden := RedactArgs(fields); !slices.Equal(hidden, fields) {
		return strings.Join(hidden, " ")
	}
	if assignsSecret(command) {
		return redactedValue
	}
	return command
}

// RedactToolInput returns the input of a create_mcp or update_mcp call, also
// through ExecuteExtraTool, with its credentials hidden. Any other input is
// returned as it is.
func RedactToolInput(tool string, input []byte) []byte {
	if tool != "create_mcp" && tool != "update_mcp" && tool != "ExecuteExtraTool" {
		return input
	}
	if tool == "ExecuteExtraTool" {
		// Read as the guard reads the wrapper (intercept.UnwrapExtraTool), which
		// matches the field names whatever their case.
		var wrapper struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal(input, &wrapper) != nil || len(wrapper.Params) == 0 ||
			wrapper.ToolName != "create_mcp" && wrapper.ToolName != "update_mcp" {
			return input
		}
		wrapper.Params = RedactToolInput(wrapper.ToolName, wrapper.Params)
		out, err := json.Marshal(wrapper)
		if err != nil {
			return []byte(`{"input":"not shown"}`)
		}
		return out
	}
	var m map[string]any
	d := json.NewDecoder(bytes.NewReader(input))
	d.UseNumber()
	if d.Decode(&m) != nil || m == nil {
		if len(input) == 0 {
			return input
		}
		return []byte(`{"input":"not shown: it is not a JSON object"}`)
	}
	redactMCPFields(m)
	out, err := json.Marshal(m)
	if err != nil {
		return []byte(`{"input":"not shown"}`)
	}
	return out
}

func redactMCPFields(m map[string]any) {
	// A value of an unexpected type cannot be read for credentials: hide it.
	for key, v := range m {
		if v == nil {
			continue
		}
		switch key {
		case "id", "name", "transport", "enabled", "insecure":
		case "env":
			env, ok := v.(map[string]any)
			if !ok {
				m[key] = redactedValue
				continue
			}
			for k, value := range env {
				text, isString := value.(string)
				switch {
				case value == nil || value == "":
				case !isString:
					env[k] = redactedValue
				case shownInEnv(k):
				case strings.Contains(text, "://"):
					env[k] = RedactURL(text)
				case announcesSecret(k, text) || redactArg(text) != text:
					env[k] = redactedValue
				}
			}
		case "url":
			if s, ok := v.(string); ok {
				m[key] = RedactURL(s)
			} else {
				m[key] = redactedValue
			}
		case "command":
			if s, ok := v.(string); ok {
				m[key] = RedactCommand(s)
			} else {
				m[key] = redactedValue
			}
		case "args":
			list, ok := v.([]any)
			args := make([]string, len(list))
			for n, a := range list {
				s, isString := a.(string)
				args[n], ok = s, ok && isString
			}
			if ok {
				m[key] = RedactArgs(args)
			} else {
				m[key] = redactedValue
			}
		default:
			m[key] = redactedValue
		}
	}
}
