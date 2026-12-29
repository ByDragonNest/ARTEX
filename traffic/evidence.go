package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// EvidenceExchange exposes complete captured bodies only during the callback.
// Readers are closed before releasing the writer lock, so host deletion cannot
// remove a blob between its index lookup and its evidence copy.
type EvidenceExchange struct {
	ID, URL, Method, ContentType string
	TS                           int64
	DurationMs                   int64
	Status                       int
	ReqHead, RespHead            string
	ReqLen, RespLen              int64
	ReqHash, RespHash            string
	Request, Response            io.Reader
}

// ExchangeExists reports whether id is an exchange in this capture store. A nil
// store or a failed lookup is an error, never a silent false or true.
func (t *Traffic) ExchangeExists(ctx context.Context, id string) (bool, error) {
	if t == nil {
		return false, errors.New("traffic recording store unavailable")
	}
	var one int
	err := t.db.QueryRowContext(ctx, `SELECT 1 FROM exchanges WHERE id=?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ExchangeExistsForTask reports whether id is a complete exchange in this
// capture store owned by taskID. Zero or negative taskIDs fail closed, unowned
// exchanges (empty or zero task_id) are rejected, and partial/incomplete wire
// exchanges are retained for inspection but do not satisfy coverage proof.
func (t *Traffic) ExchangeExistsForTask(ctx context.Context, taskID int64, id string) (bool, error) {
	if taskID <= 0 {
		return t.ExchangeOwnedBy(ctx, id, nil)
	}
	return t.ExchangeOwnedBy(ctx, id, []string{strconv.FormatInt(taskID, 10)})
}

// ExchangeOwnedBy reports whether id is a complete exchange recorded for one of
// owners (values of exchanges.task_id). An unowned exchange matches no owner.
func (t *Traffic) ExchangeOwnedBy(ctx context.Context, id string, owners []string) (bool, error) {
	if t == nil || t.db == nil {
		return false, errors.New("traffic recording store unavailable")
	}
	for _, owner := range owners {
		if owner == "" || owner == "0" {
			continue
		}
		var one int
		err := t.db.QueryRowContext(ctx, `SELECT 1 FROM exchanges WHERE id=? AND task_id=? AND incomplete=0`, id, owner).Scan(&one)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	return false, nil
}

// ExchangeOwner returns the owner recorded for the exchange id and whether it
// is complete. found is false when the capture no longer holds it.
func (t *Traffic) ExchangeOwner(ctx context.Context, id string) (owner string, complete, found bool, err error) {
	if t == nil || t.db == nil {
		return "", false, false, errors.New("traffic recording store unavailable")
	}
	err = t.db.QueryRowContext(ctx, `SELECT COALESCE(task_id,''), incomplete=0 FROM exchanges WHERE id=?`, id).Scan(&owner, &complete)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, false, nil
	}
	return owner, complete, err == nil, err
}

func (t *Traffic) ReadEvidence(ctx context.Context, ids []string, consume func(EvidenceExchange) error) error {
	if t == nil {
		return errors.New("traffic recording store unavailable")
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := t.readEvidence(id, consume); err != nil {
			return fmt.Errorf("traffic %s: %w", id, err)
		}
	}
	return nil
}

func (t *Traffic) readEvidence(id string, consume func(EvidenceExchange) error) error {
	e := EvidenceExchange{ID: id}
	var legacy string
	if err := t.db.QueryRow(`SELECT ts,COALESCE(duration_ms,0),url,method,status,content_type,req_len,resp_len,path FROM exchanges WHERE id=?`, id).
		Scan(&e.TS, &e.DurationMs, &e.URL, &e.Method, &e.Status, &e.ContentType, &e.ReqLen, &e.RespLen, &legacy); err != nil {
		return err
	}
	var req, resp []byte
	var reqBlob, respBlob sql.NullString
	err := t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&e.ReqHead, &req, &reqBlob, &e.RespHead, &resp, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && legacy != "" {
		if !filepath.IsLocal(legacy) {
			return errors.New("invalid legacy traffic path")
		}
		r, err := os.Open(filepath.Join(t.dir, legacy, "request.http"))
		if err != nil {
			return err
		}
		defer r.Close()
		p, err := os.Open(filepath.Join(t.dir, legacy, "response.http"))
		if err != nil {
			return err
		}
		defer p.Close()
		e.ReqHead, e.Request, err = splitLegacyEvidence(r)
		if err != nil {
			return err
		}
		e.RespHead, e.Response, err = splitLegacyEvidence(p)
		if err != nil {
			return err
		}
		return consume(e)
	}
	if err != nil {
		return err
	}
	e.Request = bytes.NewReader(req)
	e.Response = bytes.NewReader(resp)
	if reqBlob.Valid && reqBlob.String != "" {
		f, _, err := t.Blob(reqBlob.String)
		if err != nil {
			return err
		}
		defer f.Close()
		e.Request = f
		e.ReqHash = reqBlob.String
	}
	if respBlob.Valid && respBlob.String != "" {
		f, _, err := t.Blob(respBlob.String)
		if err != nil {
			return err
		}
		defer f.Close()
		e.Response = f
		e.RespHash = respBlob.String
	}
	return consume(e)
}

func splitLegacyEvidence(r io.Reader) (string, io.Reader, error) {
	b := bufio.NewReader(r)
	var head strings.Builder
	for {
		line, err := b.ReadString('\n')
		if line == "\n" || line == "\r\n" {
			return head.String(), b, nil
		}
		head.WriteString(line)
		if head.Len() > 1<<20 {
			return "", nil, errors.New("legacy traffic header too large")
		}
		if errors.Is(err, io.EOF) {
			return head.String(), b, nil
		}
		if err != nil {
			return "", nil, err
		}
	}
}

// ProbeMark is the position of the capture store: exchanges recorded from now on
// come after it. Timestamps are in seconds, too coarse to tell the requests of
// two commands apart.
func (t *Traffic) ProbeMark() (int64, error) {
	if t == nil || t.db == nil {
		return 0, errors.New("traffic recording store unavailable")
	}
	var mark int64
	err := t.db.QueryRow(`SELECT COALESCE(MAX(rowid),0) FROM exchanges`).Scan(&mark)
	return mark, err
}

// ProbeResponse returns status, response length and SHA-256 of the response body
// that taskID got for rawURL (scheme, host, port, path and query) after mark, and
// the fingerprint of each request (requestFingerprint). inputs is nil unless
// exactly requests exchanges were recorded, all complete and with the same
// answer, and for an unknown task.
func (t *Traffic) ProbeResponse(taskID int64, rawURL string, requests int, mark int64) (status int, length int64, bodyHash string, inputs []string, err error) {
	if t == nil || t.db == nil || taskID <= 0 {
		return 0, 0, "", nil, nil
	}
	want, host := probeURLKey(rawURL)
	if want == "" {
		return 0, 0, "", nil, nil
	}
	// NOT INDEXED scans the few rows after mark instead of the host's history.
	rows, err := t.db.Query(`SELECT id, url, status, resp_len, incomplete FROM exchanges NOT INDEXED WHERE rowid>? AND task_id=? AND lower(host)=?`,
		mark, strconv.FormatInt(taskID, 10), host)
	if err != nil {
		return 0, 0, "", nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id, got string
		var st, incomplete int
		var ln int64
		if err := rows.Scan(&id, &got, &st, &ln, &incomplete); err != nil {
			return 0, 0, "", nil, err
		}
		if key, _ := probeURLKey(got); key != want {
			continue
		}
		if incomplete != 0 || (len(ids) > 0 && (st != status || ln != length)) {
			return 0, 0, "", nil, nil
		}
		ids = append(ids, id)
		status, length = st, ln
	}
	if err := rows.Err(); err != nil {
		return 0, 0, "", nil, err
	}
	if len(ids) == 0 || len(ids) != requests {
		return 0, 0, "", nil, nil
	}
	for i, id := range ids {
		h, err := t.responseHash(id)
		if err != nil || (i > 0 && h != bodyHash) {
			return 0, 0, "", nil, err
		}
		bodyHash = h
		input, err := t.requestFingerprint(id, want)
		if err != nil {
			return 0, 0, "", nil, err
		}
		inputs = append(inputs, input)
	}
	return status, length, bodyHash, inputs, nil
}

// responseHash is the SHA-256 of the response body of exchange id. An empty body
// tells answers apart only by its headers, so then Location and Content-Length
// (a redirect, a HEAD request) are hashed instead.
func (t *Traffic) responseHash(id string) (string, error) {
	var head string
	var resp []byte
	var respBlob sql.NullString
	if err := t.db.QueryRow(`SELECT resp_head, resp_body, resp_blob FROM exchange_bodies WHERE id=?`, id).Scan(&head, &resp, &respBlob); err != nil {
		return "", err
	}
	h := sha256.New()
	if respBlob.Valid && respBlob.String != "" {
		f, _, err := t.Blob(respBlob.String)
		if err != nil {
			return "", err
		}
		defer f.Close()
		if _, err := io.Copy(h, f); err != nil {
			return "", err
		}
	} else if len(resp) > 0 {
		h.Write(resp)
	} else {
		var kept []string
		for _, line := range strings.Split(head, "\n") {
			name, value, _ := strings.Cut(line, ":")
			if strings.EqualFold(name, "Location") || strings.EqualFold(name, "Content-Length") {
				kept = append(kept, strings.ToLower(name)+":"+strings.TrimSpace(value))
			}
		}
		slices.Sort(kept) // recorded header lines come in no fixed order
		h.Write([]byte(strings.Join(kept, "\n")))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// volatileRequestHeaders change on their own between two sends of one request,
// or belong to the hop to the proxy.
var volatileRequestHeaders = map[string]bool{
	"proxy-authorization": true, "proxy-connection": true, "connection": true, "keep-alive": true,
	"date": true, "x-request-id": true, "x-correlation-id": true, "x-amzn-trace-id": true,
	"traceparent": true, "tracestate": true, "sentry-trace": true, "baggage": true,
	"b3": true, "x-b3-traceid": true, "x-b3-spanid": true, "x-b3-parentspanid": true,
}

// requestFingerprint identifies what exchange id sent to urlKey: method, headers
// and body. Recorded header lines come in no fixed order, and a multipart
// boundary is new on every send.
func (t *Traffic) requestFingerprint(id, urlKey string) (string, error) {
	var head string
	var body []byte
	var blob sql.NullString
	if err := t.db.QueryRow(`SELECT req_head,req_body,req_blob FROM exchange_bodies WHERE id=?`, id).Scan(&head, &body, &blob); err != nil {
		return "", err
	}
	requestLine, rest, _ := strings.Cut(head, "\n")
	method, _, _ := strings.Cut(requestLine, " ")
	var headers []string
	var boundary string
	for _, line := range strings.Split(rest, "\n") {
		name, value, _ := strings.Cut(line, ":")
		name = strings.ToLower(name)
		if line == "" || volatileRequestHeaders[name] {
			continue
		}
		if name == "content-type" {
			if media, params, err := mime.ParseMediaType(strings.TrimSpace(value)); err == nil && strings.HasPrefix(media, "multipart/") {
				boundary = params["boundary"]
			}
		}
		headers = append(headers, line)
	}
	slices.Sort(headers)
	// A spilled body is named by its SHA-256; only a multipart one is read back.
	bodyID := blob.String
	if bodyID != "" && boundary != "" {
		f, _, err := t.Blob(bodyID)
		if err != nil {
			return "", err
		}
		defer f.Close()
		if body, err = io.ReadAll(f); err != nil {
			return "", err
		}
		bodyID = ""
	}
	sent := strings.Join(headers, "\n")
	if boundary != "" {
		sent = strings.ReplaceAll(sent, boundary, "")
		body = bytes.ReplaceAll(body, []byte(boundary), nil)
	}
	if bodyID == "" {
		sum := sha256.Sum256(body)
		bodyID = hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256([]byte(method + " " + urlKey + "\n" + sent + "\n" + bodyID))
	return hex.EncodeToString(sum[:]), nil
}

// probeURLKey normalizes a URL for comparison and returns its lower-case host;
// both are "" when rawURL has no host.
func probeURLKey(rawURL string) (key, host string) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return "", ""
	}
	host = strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return u.Scheme + "://" + host + ":" + port + path + "?" + u.RawQuery, host
}
