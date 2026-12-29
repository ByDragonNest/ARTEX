package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// The body of a raw HTTP request can hold a second request (request smuggling).
// ARTEX connects only to the host of the URL, but the server behind it may
// forward the second request to the host that request names. The functions of
// this file find those hosts and decide what a call that names one needs.

const (
	// embeddedMaxBody bounds the body that is read; a longer one counts as not
	// fully checked and asks.
	embeddedMaxBody = 1 << 20
	// embeddedMaxHosts bounds the distinct hosts collected from one body.
	embeddedMaxHosts = 32
	// embeddedMaxFolds bounds the continuation lines of one header.
	embeddedMaxFolds = 8
	// embeddedAskSeconds is how long the confirmation waits before it denies.
	embeddedAskSeconds = 600
)

// IsRawHTTPTool reports whether name is one of the raw HTTP tools.
func IsRawHTTPTool(name string) bool { return name == "RawHTTP" || name == "RaceHTTP" }

// embeddedScan is what one body names.
type embeddedScan struct {
	hosts     []Target // Port 0: the request writes no port
	urls      []string // absolute request targets, as written
	truncated bool     // part of the body was not checked
}

// addURI adds the authority of an absolute request target, without its scheme.
// Servers disagree on where an authority with an "@" ends and on which side of
// it is the host, so then every part counts.
func (s *embeddedScan) addURI(rest string) {
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	if strings.IndexByte(rest, '@') >= 0 {
		s.addParts(rest)
		return
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	s.add(rest)
}

// addParts adds every part of a value that should hold only a host.
func (s *embeddedScan) addParts(value string) {
	for _, f := range strings.FieldsFunc(value, func(r rune) bool { return strings.ContainsRune("/?#@\\,", r) || unicode.IsSpace(r) }) {
		s.add(f)
	}
}

func (s *embeddedScan) add(value string) {
	if value == "" {
		return
	}
	t, ok := NormalizeTarget(value)
	if !ok {
		// Not readable as a host: it still differs from the host of the URL.
		t = Target{Kind: TargetDomain, Host: strings.ToLower(value)}
	}
	for _, h := range s.hosts {
		if h == t {
			return
		}
	}
	if len(s.hosts) >= embeddedMaxHosts {
		s.truncated = true
		return
	}
	s.hosts = append(s.hosts, t)
}

func isLineSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\v' || c == '\f' }

// read collects the hosts of the requests written in text: the authority of an
// absolute or CONNECT request target, and every Host header that follows a
// request line. A request line is found anywhere in a line, lines end at CR, LF
// or both, and every later Host line counts, so that a looser server cannot
// read a host this does not.
func (s *embeddedScan) read(text string) {
	lines := strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' })
	seen := false
	for i, line := range lines {
		prev := 0
		for off := 0; ; {
			at := indexASCIIFold(line[off:], "http/")
			if at < 0 {
				break
			}
			start := off + at
			off = start + len("http/")
			if off >= len(line) || line[off] < '0' || line[off] > '9' || start == 0 || !isLineSpace(line[start-1]) {
				continue
			}
			fields := strings.Fields(line[prev:start])
			prev = off + 1
			if len(fields) < 2 {
				continue
			}
			seen = true
			// A tolerant server accepts spaces in the target, so every field counts.
			connect, known := false, false
			for _, f := range fields {
				if n := strings.Index(f, "://"); n > 0 && f[0] != '/' {
					s.addURI(strings.TrimLeft(f[n+3:], "/\\"))
					s.urls = append(s.urls, f)
					known = true
				} else if connect {
					s.addParts(f)
					known = true
				} else if f == "*" || f[0] == '/' && !strings.HasPrefix(f, "//") && !strings.HasPrefix(f, "/\\") {
					known = true
				}
				connect = strings.HasSuffix(strings.ToUpper(f), "CONNECT")
			}
			if !known {
				// Neither a path nor a URI: a tolerant server may read a host in it.
				f := fields[len(fields)-1]
				if n := strings.IndexAny(f, "/\\"); n > 0 && f[n-1] == ':' {
					f = f[n:] // http:/host
				}
				s.addURI(strings.TrimLeft(f, "/\\"))
			}
		}
		if !seen {
			continue
		}
		rest := strings.TrimLeft(line, " \t\v\f\x00")
		if len(rest) < 4 || !strings.EqualFold(rest[:4], "host") {
			continue
		}
		value, ok := strings.CutPrefix(strings.TrimLeft(rest[4:], " \t\v\f"), ":")
		if !ok {
			continue
		}
		// A folded header continues on the lines that start with a space.
		for n := i + 1; n < len(lines) && isLineSpace(lines[n][0]); n++ {
			if n-i > embeddedMaxFolds {
				s.truncated = true
				break
			}
			value += " " + lines[n]
		}
		s.addParts(value)
	}
}

// dechunkBody joins the data of a chunked body, as far as it reads as one.
func dechunkBody(body string) string {
	var out strings.Builder
	for i := 0; i < len(body); {
		nl := strings.IndexByte(body[i:], '\n')
		if nl < 0 {
			break
		}
		size := body[i : i+nl]
		i += nl + 1
		if semi := strings.IndexByte(size, ';'); semi >= 0 {
			size = size[:semi]
		}
		n, err := strconv.ParseUint(strings.TrimSpace(size), 16, 63)
		if err != nil || n == 0 {
			break
		}
		take := len(body) - i
		if n < uint64(take) {
			take = int(n)
		}
		out.WriteString(body[i : i+take])
		i += take
		if i < len(body) && body[i] == '\r' {
			i++
		}
		if i < len(body) && body[i] == '\n' {
			i++
		}
	}
	return out.String()
}

// scanEmbedded reads a body as written and as dechunked.
func scanEmbedded(body string) embeddedScan {
	var s embeddedScan
	if len(body) > embeddedMaxBody {
		body, s.truncated = body[:embeddedMaxBody], true
	}
	s.read(body)
	if joined := dechunkBody(body); joined != "" {
		s.read(joined)
	}
	return s
}

// wireCall and wireRace hold the fields the two tools read (agent/wiretools.go),
// each tool with its own: a field that the tool ignores must not stop this check
// from reading a call that the tool sends.
type wireCall struct {
	URL  string `json:"url"`
	Body string `json:"body"`
}

type wireRace struct {
	Requests []wireCall `json:"requests"`
	Single   *wireCall  `json:"single"`
}

func wireCalls(toolName string, input []byte) ([]wireCall, error) {
	if toolName != "RaceHTTP" {
		var in wireCall
		err := json.Unmarshal(input, &in)
		return []wireCall{in}, err
	}
	var in wireRace
	err := json.Unmarshal(input, &in)
	if in.Single != nil {
		in.Requests = append(in.Requests, *in.Single)
	}
	return in.Requests, err
}

// MatchEmbeddedRequests decides the second requests written in the bodies of a
// RawHTTP or RaceHTTP call; ok is false when the call needs nothing. A host that
// is the one of the request's URL, that an operator-approved egress grant
// covers, or, with the target gate on, that the gate reads from this same call
// (same host and port) needs nothing here. A host an asset block rule matches is
// refused, with the gate on or off. Any other one, localhost and single labels
// included, asks: only a person answers, a timeout refuses, and nothing is
// remembered or pinned.
func (i *Interceptor) MatchEmbeddedRequests(ctx context.Context, toolName string, input []byte, gated bool) (Decision, bool) {
	if !IsRawHTTPTool(toolName) {
		return Decision{}, false
	}
	deny := func(msg string) (Decision, bool) {
		return Decision{Action: "deny", Message: msg, RuleName: embeddedRuleName}, true
	}
	calls, err := wireCalls(toolName, input)
	if err != nil {
		return deny("The input of this call cannot be read, so its body cannot be checked for a second request. Fix the types of the fields.")
	}
	var (
		store     *embeddedStore
		others    []string
		mains     []string
		listed    = map[string]bool{}
		truncated bool
		gateReads []Target // what the target gate reads from this call
		extracted bool
	)
	for _, call := range calls {
		if ctx.Err() != nil {
			return deny("The call was cancelled.")
		}
		if call.Body == "" {
			continue
		}
		scan := scanEmbedded(call.Body)
		truncated = truncated || scan.truncated
		main, err := urlTarget(strings.TrimSpace(call.URL))
		if err != nil {
			main = Target{} // the tool refuses such a URL; every host differs
		}
		for _, h := range scan.hosts {
			if h.Host == main.Host && (h.Port == 0 || h.Port == main.Port) {
				continue
			}
			if store == nil {
				var msg string
				if store, msg = i.embeddedPolicy(ctx); msg != "" {
					return deny(msg)
				}
			}
			ct := &checkedTarget{Target: h}
			if h.Kind != TargetDomain {
				ct.ips = []string{h.Host}
			}
			if rule, hit := blockRule(store.rules, ct); hit {
				return deny(fmt.Sprintf("The request body contains a second request to %s, which is blocked by an asset rule. %s", showHost(h), rule.Reason()))
			}
			if gated && h.Port != 0 {
				if !extracted { // once: it reads the whole input
					gateReads, extracted = ExtractTargets(toolName, input), true
				}
				if containsTarget(gateReads, h) {
					continue // the gate decides this exact host and port
				}
			}
			if scopeGrantCover(store.grants, ct) {
				continue
			}
			if name := showHost(h); !listed[name] {
				listed[name] = true
				others = append(others, name)
			}
			if name := showHost(Target{Host: main.Host}); !listed["main "+name] {
				listed["main "+name] = true
				mains = append(mains, name)
			}
		}
		if len(scan.urls) > 0 {
			if store == nil {
				var msg string
				if store, msg = i.embeddedPolicy(ctx); msg != "" {
					return deny(msg)
				}
			}
			if rule, u, hit := db.MatchAssetInterceptRules(store.rules, nil, nil, scan.urls); hit {
				return deny(fmt.Sprintf("The request body contains a second request to %s, which is blocked by an asset rule. %s", u, rule.Reason()))
			}
		}
	}
	if len(others) == 0 && !truncated {
		return Decision{}, false
	}
	var msg []string
	if len(others) > 0 {
		main := strings.Join(mains, ", ")
		msg = append(msg, fmt.Sprintf("The request body contains a second request to %s, which differs from %s. ARTEX connects only to %s, but the server may forward the second request.",
			strings.Join(others, ", "), main, main))
	}
	if truncated {
		msg = append(msg, "The request body is too large or too long-folded to be fully checked for a second request.")
	}
	text := strings.Join(msg, " ")
	return Decision{Action: "ask", Message: text, RuleName: embeddedRuleName, ConfigDigest: digestInput([]byte(text)),
		HumanOnly: true, TimeoutEnabled: true, TimeoutSeconds: embeddedAskSeconds, TimeoutAction: "deny"}, true
}

const embeddedRuleName = "[built-in] Second request in body"

type embeddedStore struct {
	rules  []db.AssetInterceptRule
	grants []db.ScopeEgress
}

// embeddedPolicy reads the block rules and the approved egress grants of the
// session, whether its gate is on or not. A non-empty message refuses the call:
// what cannot be read is not allowed.
func (i *Interceptor) embeddedPolicy(ctx context.Context) (*embeddedStore, string) {
	const unreadable = "The request body contains a second request, and the asset rules or the approved scope cannot be read to check it."
	if s, ok := i.targets.(dbTargetStore); ok && s.d == nil {
		return &embeddedStore{}, "" // no store (tests with loaded rules only)
	}
	var ref db.TargetScopeRef
	if scope, ok := TargetScopeFromContext(ctx); ok {
		var err error
		if ref, err = scope.ref(); err != nil {
			return nil, unreadable
		}
	}
	rules, err := i.targets.BlockRules(ref)
	if err != nil {
		return nil, unreadable
	}
	grants, err := i.targets.EgressGrants(ref)
	if err != nil {
		return nil, unreadable
	}
	return &embeddedStore{rules: rules, grants: grants}, ""
}

func containsTarget(targets []Target, t Target) bool {
	for _, x := range targets {
		if x == t {
			return true
		}
	}
	return false
}

// showHost is a host from a body as a person reads it: bounded and printable.
func showHost(t Target) string {
	h := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, t.Host)
	if len(h) > 100 {
		h = h[:100] + "..."
	}
	if t.Port == 0 {
		return h
	}
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		h = "[" + h + "]"
	}
	return h + ":" + strconv.Itoa(t.Port)
}
