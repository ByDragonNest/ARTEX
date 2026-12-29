package report

// Everything a report prints may come from the target or from a model that read
// it. These two functions make that text inert in the exported Markdown: no HTML,
// no images, no live links, no code fence left open over the text that follows.

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// What GFM readers turn into a link by themselves, plus the schemes and
	// Windows network paths a reader must not get to click: here the fixed
	// starts and the domain of an e-mail address, the rest is in linkScanner.
	linkPrefixRe = regexp.MustCompile(`(?i)^(?:(www\.|(?:mailto|javascript|vbscript|data|file|xmpp):)|\\\\[a-z0-9?.])`)
	mailDomainRe = regexp.MustCompile(`(?i)^@[a-z0-9_-]+(?:\.[a-z0-9_-]+)+`)
	// A severity in square brackets makes a heading read as a finding.
	severityRe = regexp.MustCompile(`(?i)\[\s*(?:critical|high|medium|low|info|unrated)\s*\]`)
	// Container markers (quote, list) in front of a code fence.
	fenceRe    = regexp.MustCompile("^((?:[ ]{0,3}>[ ]?|[ ]{0,3}(?:[-*+]|[0-9]{1,9}[.)])[ ]{1,4})*)([ ]*)(`{3,}|~{3,})(.*)$")
	markerRe   = regexp.MustCompile(`[ ]{0,3}>[ ]?|[ ]{0,3}(?:[-*+]|[0-9]{1,9}[.)])[ ]{1,4}`)
	quoteRe    = regexp.MustCompile(`^[ ]{0,3}>[ ]?`)
	listItemRe = regexp.MustCompile(`^([ ]*)([-*+]|[0-9]{1,9}[.)])[ ]{1,4}\S`)
	// Where a block starts on a line, after quote and list markers.
	blockStartRe  = regexp.MustCompile(`^(?:[ \t]*(?:>|(?:[-*+]|[0-9]{1,9}[.)])[ \t]))*[ \t]*`)
	headingRe     = regexp.MustCompile(`^#{1,6}(?:[ \t]|$)`)
	findingLikeRe = regexp.MustCompile(`(?i)^#{1,6}[ \t]+(?:[0-9]+\.[ \t]|\[(?:critical|high|medium|low|info|unrated)\])`)
	setextRe      = regexp.MustCompile(`^[ \t]*(?:=+|-+)[ \t]*$`)
	tableRuleRe   = regexp.MustCompile(`(?m)^[ \t>]*(?:\|[ \t]*:?-+:?[ \t]*)+\|?[ \t]*$|^[ \t>]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)+\|?[ \t]*$`)
	orderedRe     = regexp.MustCompile(`^([0-9]{1,9})([.)])( |$)`)
	// A line a reader may take for a list item or a quote, however it is spaced.
	containerRe = regexp.MustCompile(`^[ \t]*(?:>|(?:[-*+]|[0-9]{1,9}[.)])(?:[ \t]|$))`)
)

// visible spells out control and text-direction characters.
func visible(s string) string {
	hidden := func(r rune) bool {
		if r == '\n' || r == '\r' || r == '\t' {
			return false
		}
		return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) ||
			r == '\u200b' || r == '\u2028' || r == '\u2029' || r == '\ufeff'
	}
	if strings.IndexFunc(s, hidden) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if hidden(r) {
			fmt.Fprintf(&b, "⟨U+%04X⟩", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// inline renders a short field: one line, every Markdown and HTML symbol inert.
func inline(s string) string {
	s = strings.Join(strings.Fields(visible(s)), " ")
	if s == "" {
		return ""
	}
	out := inertText(s, true, false)
	if strings.ContainsRune("#>-+=", rune(out[0])) {
		return `\` + out
	}
	return orderedRe.ReplaceAllString(out, `$1\$2$3`)
}

// linkScanner finds the addresses of one line, asked at increasing offsets. It
// reads each stretch of the line once: a pattern tried at every offset would read
// the rest of a long token each time.
type linkScanner struct {
	s       string
	runEnd  int // end of the run of address characters being read
	schemes int // offset after the run's last '_', which no scheme holds
	mailEnd int // end of the e-mail address the run begins, 0 if none
	tailEnd int // next character no address holds
	skip    int // end of the last address, its trailing punctuation included
}

// The characters of a scheme or of the name in an e-mail address, with the two
// letters that match ASCII ones when case is ignored.
func addressRune(r rune) bool {
	return r == '+' || r == '.' || r == '_' || r == '-' || r >= '0' && r <= '9' || letterRune(r)
}

func letterRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '\u017f' || r == '\u212a'
}

// at returns the address starting at i, without its closing punctuation.
func (l *linkScanner) at(i int) string {
	if i < l.skip {
		return ""
	}
	s := l.s
	if i >= l.runEnd {
		l.runEnd, l.schemes, l.mailEnd = i, i, 0
		for l.runEnd < len(s) {
			r, n := utf8.DecodeRuneInString(s[l.runEnd:])
			if !addressRune(r) {
				break
			}
			l.runEnd += n
			if r == '_' {
				l.schemes = l.runEnd
			}
		}
		if m := mailDomainRe.FindString(s[l.runEnd:]); m != "" && l.runEnd > i {
			l.mailEnd = l.runEnd + len(m)
		}
	}
	end := 0
	if r, _ := utf8.DecodeRuneInString(s[i:]); i >= l.schemes && letterRune(r) && strings.HasPrefix(s[l.runEnd:], "://") {
		if k := l.runEnd + 3; l.tail(k) > k {
			end = l.tail(k)
		}
	}
	if end == 0 {
		if m := linkPrefixRe.FindStringSubmatch(s[i:]); m != nil {
			// A network path is complete by itself, a prefix needs what follows.
			if k := i + len(m[0]); m[1] == "" || l.tail(k) > k {
				end = l.tail(k)
			}
		}
	}
	if end == 0 && i < l.runEnd {
		end = l.mailEnd
	}
	if end == 0 {
		return ""
	}
	l.skip = end
	return trimLink(s[i:end])
}

// tail returns where an address that reaches k ends.
func (l *linkScanner) tail(k int) int {
	if k > l.tailEnd {
		if n := strings.IndexAny(l.s[k:], "\t\n\f\r <>|`"); n >= 0 {
			l.tailEnd = k + n
		} else {
			l.tailEnd = len(l.s)
		}
	}
	return l.tailEnd
}

// inertText neutralizes one line of prose. In long text (short false) the
// author's emphasis and same-line code spans are kept; pipes reports that a span
// holding a pipe would be split by a table.
func inertText(s string, short, pipes bool) string {
	var b strings.Builder
	// endsInTick tells whether the output ends with a backtick that delimits.
	endsInTick := false
	write := func(v string) { b.WriteString(v); endsInTick = false }
	links := linkScanner{s: s}
	for i := 0; i < len(s); {
		c := s[i]
		prev, _ := utf8.DecodeLastRuneInString(s[:i])
		if i == 0 || !(unicode.IsLetter(prev) && prev < utf8.RuneSelf || unicode.IsDigit(prev)) {
			if m := links.at(i); m != "" {
				if endsInTick {
					b.WriteByte(' ')
				}
				b.WriteString("`" + m + "`")
				endsInTick = true
				i += len(m)
				if i < len(s) && s[i] == '`' {
					write(" ")
				}
				continue
			}
		}
		switch {
		case c == '\\':
			next := byte(0)
			if i+1 < len(s) {
				next = s[i+1]
			}
			if !short && next < utf8.RuneSelf && (unicode.IsPunct(rune(next)) || unicode.IsSymbol(rune(next))) {
				write(s[i : i+2]) // already an escape
				i += 2
				continue
			}
			write(`\\`)
		case c == '`':
			n := 1
			for i+n < len(s) && s[i+n] == '`' {
				n++
			}
			if !short {
				if end := closingTicks(s[i+n:], n); end >= 0 {
					span := s[i : i+n+end+n]
					if !pipes || !strings.Contains(span, "|") {
						b.WriteString(span)
						endsInTick = true
						i += len(span)
						continue
					}
				}
			}
			write(strings.Repeat("\\`", n))
			i += n
			continue
		case c == '<':
			write(`\<`)
		case c == '!' && i+1 < len(s) && s[i+1] == '[':
			write(`!\[`)
			i += 2
			continue
		case c == ']' && i+1 < len(s) && (s[i+1] == '(' || s[i+1] == '[' || s[i+1] == ':'):
			write(`\]`)
		case short && (c == '*' || c == '~' || c == '|'):
			write(`\` + string(c))
		case short && c == '_' && !(wordByte(s, i-1) && wordByte(s, i+1)):
			write(`\_`)
		default:
			write(s[i : i+1])
		}
		i++
	}
	return b.String()
}

func wordByte(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return c == '_' || c >= utf8.RuneSelf || unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c))
}

// trimLink leaves the punctuation that ends a sentence outside the address.
func trimLink(m string) string {
	// Closing brackets with no opening one, counted once.
	round := strings.Count(m, ")") - strings.Count(m, "(")
	square := strings.Count(m, "]") - strings.Count(m, "[")
	for len(m) > 1 {
		switch last := m[len(m)-1]; {
		case strings.IndexByte(`.,;:!?'"*_~\`, last) >= 0:
		case last == ')' && round > 0:
			round--
		case last == ']' && square > 0:
			square--
		default:
			return m
		}
		m = m[:len(m)-1]
	}
	return m
}

// closingTicks returns the offset of the next run of exactly n backticks.
func closingTicks(s string, n int) int {
	for i := 0; i < len(s); {
		if s[i] != '`' {
			i++
			continue
		}
		j := i
		for j < len(s) && s[j] == '`' {
			j++
		}
		if j-i == n {
			return i
		}
		i = j
	}
	return -1
}

// codeFence is an open fence: the containers its lines must stay in (">" for a
// quote, a run of spaces otherwise) and its delimiter.
type codeFence struct {
	containers []string
	run        string
}

func (f *codeFence) closer() string {
	var b strings.Builder
	for _, c := range f.containers {
		if c == ">" {
			b.WriteString("> ")
		} else {
			b.WriteString(c)
		}
	}
	return b.String() + f.run
}

// columns is the width of an indentation, a tab reaching the next multiple of 4.
func columns(indent string) int {
	n := 0
	for i := range len(indent) {
		if indent[i] == '\t' {
			n += 4 - n%4
		} else {
			n++
		}
	}
	return n
}

// outdent removes up to n columns of indentation from line; what is left of a tab
// cut in two becomes spaces.
func outdent(line string, n int) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') && columns(line[:i]) < n {
		i++
	}
	return strings.Repeat(" ", max(0, columns(line[:i])-n)) + line[i:]
}

// inside strips the fence's containers from line; false means line left them.
func (f *codeFence) inside(line string) (string, bool) {
	quoted := false
	for _, c := range f.containers {
		if c == ">" {
			m := quoteRe.FindString(line)
			if m == "" {
				return "", false
			}
			line, quoted = line[len(m):], true
		} else if strings.HasPrefix(line, c) {
			line = line[len(c):]
		} else if text := strings.TrimLeft(line, " \t"); !quoted && columns(line[:len(line)-len(text)]) >= len(c) {
			// After a quote marker the tab stops are not those of the slice.
			line = outdent(line, len(c))
		} else if strings.TrimSpace(line) == "" {
			line = ""
		} else {
			return "", false
		}
	}
	return line, true
}

func (f *codeFence) closedBy(rest string) bool {
	t := strings.TrimLeft(rest, " ")
	if len(rest)-len(t) > 3 {
		return false
	}
	t = strings.TrimRight(t, " \t")
	return len(t) >= len(f.run) && strings.Trim(t, f.run[:1]) == ""
}

// openingFence recognizes a fence on line. listColumn is the content column of
// the enclosing list item (0 outside lists); afterText says the previous line is
// plain text, which an ordered list not starting at 1 cannot interrupt. A fence
// not recognized here gets escaped, so the reader cannot see one we do not.
func openingFence(line string, listColumn int, afterText bool) *codeFence {
	m := fenceRe.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	prefix, indent, run, info := m[1], len(m[2]), m[3], m[4]
	if run[0] == '`' && strings.ContainsRune(info, '`') {
		return nil
	}
	f := &codeFence{run: run}
	hasList := false
	for _, marker := range markerRe.FindAllString(prefix, -1) {
		t := strings.TrimSpace(marker)
		if t == ">" {
			f.containers = append(f.containers, ">")
			continue
		}
		if afterText && t[0] >= '0' && t[0] <= '9' && strings.TrimRight(t, ".)") != "1" {
			return nil
		}
		hasList = true
		f.containers = append(f.containers, strings.Repeat(" ", len(marker)))
	}
	if indent > 3 {
		if hasList || prefix != "" || listColumn == 0 || indent < listColumn || indent > listColumn+3 {
			return nil
		}
	} else if hasList && indent > 0 {
		return nil
	}
	if indent > 0 {
		f.containers = append(f.containers, strings.Repeat(" ", indent))
	}
	return f
}

// splitLine cuts s after its first line ending (LF, CRLF or CR).
func splitLine(s string) (line, end, rest string) {
	i := strings.IndexAny(s, "\r\n")
	if i < 0 {
		return s, "", ""
	}
	n := 1
	if strings.HasPrefix(s[i:], "\r\n") {
		n = 2
	}
	return s[:i], s[i : i+n], s[i+n:]
}

// hasSeverity reports a severity in square brackets in what a reader shows of
// line, which it may write with escapes, entities or emphasis.
func hasSeverity(line string) bool {
	plain := html.UnescapeString(line)
	return severityRe.MatchString(strings.Map(func(r rune) rune {
		if strings.ContainsRune("\\*_~`", r) {
			return -1
		}
		return r
	}, plain))
}

// fenceCode writes the indented code that starts at line as a fenced block at the
// column of the enclosing list, with the content a reader of the original sees,
// and returns the text after it.
func fenceCode(b *strings.Builder, line, end, rest string, code, column int) string {
	type row struct{ text, end string }
	rows := []row{{outdent(line, code), end}}
	last, after := 1, rest
	for next := rest; next != ""; {
		l, e, n := splitLine(next)
		next = n
		text := strings.TrimLeft(l, " \t")
		if text != "" && columns(l[:len(l)-len(text)]) < code {
			break
		}
		rows = append(rows, row{outdent(l, code), e})
		if text != "" { // blank lines at the end are not part of the code
			last, after = len(rows), n
		}
	}
	rows = rows[:last]
	var content strings.Builder
	for _, r := range rows {
		content.WriteString(r.text + "\n")
	}
	fence, _, _ := strings.Cut(fencedBlock(content.String()), "\n")
	pad := strings.Repeat(" ", column)
	b.WriteString(pad + fence + "\n")
	for i, r := range rows {
		ending := r.end
		if i == len(rows)-1 {
			ending = "\n"
		}
		// A blank line stays in the fence without the padding, which at a deep
		// column would multiply the size of the text.
		if r.text == "" {
			b.WriteString(ending)
			continue
		}
		b.WriteString(pad + r.text + ending)
	}
	b.WriteString(pad + fence + rows[len(rows)-1].end)
	return after
}

// inertBlock renders a long text: its structure and the content of its code
// blocks stay, everything else that a reader would act on becomes text, and a
// fence still open at the end is closed. continuation says the text follows a
// line of the same paragraph; anyHeading neutralizes every heading, otherwise
// only those that look like another finding. Indented code that follows a list or
// a quote is written as a fenced block, so that no reader takes it for anything
// else. It is idempotent.
func inertBlock(s string, anyHeading, continuation bool) string {
	var (
		b          strings.Builder
		fence      *codeFence
		listColumn int
		containers bool  // a list or quote appeared: indented code gets a fence
		open       []int // content columns of the list items still open
		indented   bool  // the previous line was an indented code block
		severe     bool  // the paragraph holds a severity in square brackets
		blank      = !continuation
		afterText  = continuation
		pipes      = tableRuleRe.MatchString(s)
	)
	for rest := s; rest != ""; {
		line, end, next := splitLine(rest)
		rest = next
		if fence != nil {
			inner, ok := fence.inside(line)
			switch {
			case ok && fence.closedBy(inner):
				// Indented past the column of its opening, a reader may take the
				// line for code (a tab reaches further than its spaces): the
				// fence is closed where every reader agrees.
				if n := len(fence.containers); n > 0 && fence.containers[n-1] != ">" && strings.TrimLeft(inner, " \t") != inner {
					line = fence.closer()
				}
				b.WriteString(line + end)
				fence = nil
				continue
			case !ok && fence.containers[0] != ">" && fence.closedBy(line):
				b.WriteString(fence.closer() + end)
				fence = nil
				continue
			case ok:
				b.WriteString(line + end)
				continue
			}
			b.WriteString(fence.closer() + "\n")
			fence = nil
		}
		text := strings.TrimLeft(line, " \t")
		lead := line[:len(line)-len(text)]
		indent := columns(lead)
		if text == "" {
			b.WriteString(line + end)
			blank, afterText, severe = true, false, false
			continue
		}
		item := listItemRe.FindStringSubmatch(line)
		if item != nil && (len(item[1]) > max(3, listColumn+3) ||
			afterText && item[2][0] >= '0' && item[2][0] <= '9' && strings.TrimRight(item[2], ".)") != "1") {
			item = nil
		}
		switch {
		case item != nil:
			listColumn = len(item[0]) - 1
		case indent < listColumn:
			listColumn = 0
		}
		containers = containers || containerRe.MatchString(line)
		// A tab before a fence counts as the columns it reaches.
		spaced := strings.Repeat(" ", indent) + text
		// Only a line that cannot continue a paragraph closes list items here.
		if item != nil || blank || headingRe.MatchString(text) || fenceRe.MatchString(spaced) || strings.HasPrefix(text, ">") {
			at := indent
			if item != nil {
				at = len(item[1])
			}
			for len(open) > 0 && open[len(open)-1] > at {
				open = open[:len(open)-1]
			}
			if item != nil {
				open = append(open, len(item[0])-1)
			}
		}
		if f := openingFence(spaced, listColumn, afterText); f != nil {
			fence, blank, afterText, indented, severe = f, false, false, false, false
			b.WriteString(line + end)
			continue
		}
		// Text that continues a list item is indented again when printed, and a
		// tab then no longer reaches code: there nothing is taken as indented code.
		code := 4
		if len(open) > 0 {
			code += open[len(open)-1]
		}
		if indent >= code && !continuation && (blank || indented) {
			if containers {
				rest = fenceCode(&b, line, end, rest, code, listColumn)
				indented, blank, afterText, severe = false, false, false, false
				continue
			}
			b.WriteString(line + end)
			indented, blank, afterText = true, false, false
			continue
		}
		indented = false
		start := blockStartRe.FindString(line)
		body := line[len(start):]
		// The line after its quote markers: "- " alone underlines a heading there,
		// though it also reads as the start of a list.
		quoted := line
		for m := quoteRe.FindString(quoted); m != ""; m = quoteRe.FindString(quoted) {
			quoted = quoted[len(m):]
		}
		out := inertText(visible(body), false, pipes)
		heading := headingRe.MatchString(body)
		if heading {
			severe = false
		}
		switch {
		case heading && (anyHeading || findingLikeRe.MatchString(body) || hasSeverity(body)):
			out = `\` + out
		case !blank && (anyHeading || severe) && setextRe.MatchString(quoted):
			mark := strings.TrimLeft(quoted, " \t")
			start, out = line[:len(line)-len(mark)], `\`+mark
		case !blank && (anyHeading || severe) && setextRe.MatchString(body):
			out = `\` + out
		case strings.HasPrefix(out, "~~~"):
			out = `\` + out
		}
		b.WriteString(visible(start) + out + end)
		severe = severe || !heading && hasSeverity(body)
		afterText = item == nil && !strings.HasPrefix(text, ">") && !headingRe.MatchString(text)
		blank = false
	}
	if fence != nil {
		if out := b.String(); !strings.HasSuffix(out, "\n") && !strings.HasSuffix(out, "\r") {
			b.WriteString("\n")
		}
		b.WriteString(fence.closer())
	}
	return b.String()
}
