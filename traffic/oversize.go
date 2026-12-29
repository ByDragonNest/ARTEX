package traffic

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// A body of libraryStreamBody or more reaches neither the Request nor the
// Response hook: go-mitmproxy streams it. Its exchange is still recorded, with
// the start of each body, the real length, incomplete=1 and one of these fixed
// wire_error texts. An incomplete exchange proves nothing (evidence.go).
const (
	wireTruncated   = "truncated: body over the streaming threshold"
	wireInterrupted = "interrupted: body over the streaming threshold"
)

// The wire_error texts of an event stream that is not wholly in its events.
const (
	wireStreamOpen      = "interrupted: the event stream did not finish"
	wireStreamUncovered = "truncated: event stream bytes not covered by recorded events"
)

// cutNote ends the raw text of a body that was not recorded whole.
func cutNote(wireErr string, recorded, total int) string {
	return fmt.Sprintf("\n…[incomplete] %s; %d of %d bytes recorded", wireErr, recorded, total)
}

// bodyPrefix forwards a streamed body and keeps only its start and its length.
type bodyPrefix struct {
	in    io.Reader
	end   func()    // called once reading ends; nil on a request body
	cover *sseCover // set on an event stream

	mu    sync.Mutex // the transport reads a request body on its own goroutine
	head  []byte
	total int64
	eof   bool
}

func (p *bodyPrefix) Read(b []byte) (int, error) {
	n, err := p.in.Read(b)
	p.mu.Lock()
	p.total += int64(n)
	p.head = append(p.head, b[:min(n, fingerprintRecordBodyLimit-len(p.head))]...)
	p.eof = p.eof || errors.Is(err, io.EOF)
	if p.cover != nil {
		p.cover.write(b[:n])
	}
	p.mu.Unlock()
	if err != nil && p.end != nil {
		p.end()
	}
	return n, err
}

// view is the start of the body, its length (the declared one when reading did
// not finish and that is larger) and the wire_error, "" for a whole body.
func (p *bodyPrefix) view(declared int64) (body []byte, size int64, cut string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	body, size = append([]byte(nil), p.head...), p.total
	switch {
	case !p.eof:
		return body, max(size, declared), wireInterrupted
	case size > int64(len(body)):
		return body, size, wireTruncated
	}
	return body, size, ""
}

// StreamRequestModifier keeps the start of a request body the library streams.
func (s *sink) StreamRequestModifier(f *mproxy.Flow, in io.Reader) io.Reader {
	if s == nil || s.t == nil || f == nil || !f.Stream || in == nil || f.Request == nil {
		return in
	}
	// The Request hook, which strips the replay header, was not called.
	if nonce, present := takeReplayNonce(f.Request.Header); present {
		consumeReplayNonce(nonce)
	}
	p := &bodyPrefix{in: in}
	s.uploads.Store(keyOf(f), p)
	return p
}

// recordOversize writes the exchange of a streamed flow. up is nil when the
// request was buffered, down when no response came.
func (s *sink) recordOversize(f *mproxy.Flow, up, down *bodyPrefix, snap *reqSnap, task string) {
	rq, lines := originalRequest(f, snap)
	if up != nil {
		var declared int64
		if raw := f.Request.Raw(); raw != nil {
			declared = raw.ContentLength
		}
		rq.body, rq.size, rq.cut = up.view(declared)
	}
	rs := responseView{cut: wireInterrupted}
	if down != nil {
		declared, _ := strconv.ParseInt(f.Response.Header.Get("Content-Length"), 10, 64)
		rs = responseView{status: f.Response.StatusCode, header: f.Response.Header}
		rs.body, rs.size, rs.cut = down.view(declared)
	}
	if rq.cut != "" || rs.cut != "" {
		slog.Info("[traffic] large body, only its start is recorded", "host", f.Request.URL.Hostname())
	}
	s.t.recordViews(rq, rs, lines, task, s.t.takeFlowDurationMs(f))
}

// watchSSE wraps the body of an event stream: once it ends, its exchange is
// marked complete only if the recorded events are all of it. Bytes pass through
// as they arrive.
func (s *sink) watchSSE(f *mproxy.Flow, up *bodyPrefix, in io.Reader) io.Reader {
	st := s.stream(f)
	if st == nil || st.id == "" || in == nil {
		return in
	}
	down := &bodyPrefix{in: in, cover: &sseCover{}}
	var once sync.Once
	finish := func() { once.Do(func() { s.finishSSE(f, st, up, down) }) }
	down.end = finish
	if done := f.Done(); done != nil {
		go func() { // the client went away: the library reports no end
			<-done
			finish()
		}()
	}
	return down
}

func (s *sink) finishSSE(f *mproxy.Flow, st *streamState, up, down *bodyPrefix) {
	s.SSEEnd(f) // nothing to do when the library already ended the stream
	body, size, _ := down.view(0)
	down.mu.Lock()
	eof := down.eof
	events, lost := down.cover.result()
	down.mu.Unlock()

	var reqBody []byte
	var reqLen int64
	reqCut := ""
	if up != nil {
		var declared int64
		if raw := f.Request.Raw(); raw != nil {
			declared = raw.ContentLength
		}
		reqBody, reqLen, reqCut = up.view(declared)
	}

	t := s.t
	t.wmu.Lock()
	defer t.wmu.Unlock()
	var recorded, truncated int
	err := t.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(truncated),0) FROM stream_messages WHERE exchange_id=? AND direction='s2c'`, st.id).Scan(&recorded, &truncated)
	respCut := ""
	switch {
	case !eof:
		respCut = wireStreamOpen
	case err != nil || lost || recorded != events || truncated != 0:
		respCut = wireStreamUncovered
	}
	if err := t.completeSSE(st.id, respCut, body, size, reqCut, reqBody, reqLen); err != nil {
		slog.Error("[traffic] failed to finish the event stream, it stays incomplete", "exchange_id", st.id, "err", err)
	}
}

// completeSSE writes the lengths and the outcome of an event stream, and the
// start of each body that is not recorded elsewhere. wmu is held.
func (t *Traffic) completeSSE(id, respCut string, resp []byte, respLen int64, reqCut string, req []byte, reqLen int64) error {
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	wireErr := cmp.Or(respCut, reqCut)
	incomplete := 0
	if wireErr != "" {
		incomplete = 1
	}
	if _, err := tx.Exec(`UPDATE exchanges SET resp_len=?, incomplete=?, wire_error=? WHERE id=?`, respLen, incomplete, wireErr, id); err != nil {
		return err
	}
	// Below maxInlineBody, so both prefixes are stored in the row.
	if respCut != "" {
		if _, err := tx.Exec(`UPDATE exchange_bodies SET resp_body=? WHERE id=?`, resp, id); err != nil {
			return err
		}
	}
	if reqCut != "" {
		if _, err := tx.Exec(`UPDATE exchanges SET req_len=? WHERE id=?`, reqLen, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE exchange_bodies SET req_body=? WHERE id=?`, req, id); err != nil {
			return err
		}
	}
	if t.fts && (respCut != "" || reqCut != "") {
		var rowid int64
		var url, reqHead, respHead string
		var reqStored, respStored []byte
		if err := tx.QueryRow(`SELECT e.rowid, e.url, b.req_head, b.req_body, b.resp_head, b.resp_body
FROM exchanges e JOIN exchange_bodies b ON b.id=e.id WHERE e.id=?`, id).Scan(&rowid, &url, &reqHead, &reqStored, &respHead, &respStored); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM ex_fts WHERE rowid=?`, rowid); err != nil {
			return err
		}
		idx := strings.Join([]string{url, reqHead, string(reqStored), respHead, string(respStored)}, "\n")
		if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowid, strings.ToValidUTF8(idx, " ")); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// sseCover reads an event stream the way go-mitmproxy does (blocks end at an
// empty line, a block with data is one event) and notes whether any line of it
// is in no recorded event. It keeps only the start of the current line.
type sseCover struct {
	line []byte
	n    int // length of the current line

	data             bool // the block has data, so it is recorded
	event, id, retry int  // lengths of the block's last such lines
	events           int
	beat             string // the one comment text let through
	lost             bool
}

const (
	sseLineKept = 256
	// Comment lines keep a connection alive and are not events. Let through: bare
	// ":" lines and repeats of one short text, so comments cannot carry a page.
	sseBeatLen = 16
)

func (c *sseCover) write(b []byte) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		part := b
		if i >= 0 {
			part = b[:i]
		}
		c.n += len(part)
		c.line = append(c.line, part[:min(len(part), sseLineKept-len(c.line))]...)
		if i < 0 {
			return
		}
		c.endLine()
		b = b[i+1:]
	}
}

func (c *sseCover) endLine() {
	n, long := c.n, c.n > len(c.line)
	line := strings.TrimSpace(string(c.line))
	c.line, c.n = c.line[:0], 0
	switch {
	case n == 0:
		c.endBlock()
		return
	case line == "" && !long:
		return
	case strings.HasPrefix(line, ":"):
		switch {
		case n <= sseBeatLen && (line == ":" || c.beat == "" || line == c.beat):
			if line != ":" {
				c.beat = line
			}
		default:
			c.lost = true
		}
		return
	}
	field, value, ok := strings.Cut(line, ":")
	field, value = strings.TrimSpace(field), strings.TrimSpace(value)
	// Of repeated event, id or retry lines only the last is recorded.
	last := func(seen *int) {
		c.lost = c.lost || *seen > 0
		*seen = n
	}
	switch {
	case ok && field == "data":
		c.data = c.data || value != "" || long
	case ok && field == "event" && !long:
		last(&c.event)
	case ok && field == "id" && !long:
		last(&c.id)
	case ok && field == "retry" && !long:
		if _, err := strconv.Atoi(value); err != nil {
			c.lost = true
		}
		last(&c.retry)
	default:
		c.lost = true
	}
}

func (c *sseCover) endBlock() {
	if c.data {
		c.events++
	} else if c.event+c.id+c.retry > 0 {
		c.lost = true
	}
	c.data, c.event, c.id, c.retry = false, 0, 0, 0
}

// result ends the last block and reports the events the stream holds and
// whether anything of it is in none.
func (c *sseCover) result() (events int, lost bool) {
	if c.n > 0 {
		c.endLine()
	}
	c.endBlock()
	return c.events, c.lost
}
