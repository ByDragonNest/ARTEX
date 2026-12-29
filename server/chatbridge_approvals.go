package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/chatbridge"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Remote approvals of the chat bridges (issue #5, part 3). A pending
// interception request of a task is pushed to every chat that selected the
// task, with a Block button and, only when the message holds the whole request
// unaltered (see approvalMessage), an Allow button. A press goes through the
// same Interceptor.Decide as the web UI's buttons, with the chat user recorded as
// the approver.
//
// The buttons carry a one-time nonce: 16 random bytes, of which only the
// SHA-256 is stored (chat_bridge_approvals). A press counts once, from the
// chat and message the buttons were sent to, before they expire, and only
// for a sender the Router let through (an allowed chat, and in a group an
// allowed user). The nonce is spent in the same statement that checks it, so
// two presses, or a press and the request being decided in ARTEX, cannot
// both act. Buttons whose request was decided elsewhere, or that expired, are
// removed from the message by the same loop that pushes.

const (
	// chatBridgeApprovalTTL is how long the buttons of a push work.
	chatBridgeApprovalTTL = 30 * time.Minute
	// chatBridgeApprovalTick is how often pending requests are looked for.
	chatBridgeApprovalTick = 3 * time.Second
	// chatBridgeApprovalBatch caps the pushes and closes of one tick.
	chatBridgeApprovalBatch = 20
	// chatBridgeApprovalExcerpt caps the request excerpt of a message without
	// Allow (share_text only).
	chatBridgeApprovalExcerpt = 300
	// callback data: "ap2:<nonce>:<a|d>". "ap" is the prefix of buttons sent
	// when Allow did not require the whole request; only their Block counts.
	approvalDataPrefix       = "ap2"
	approvalDataPrefixLegacy = "ap"
)

// approvalOutcomeRoom stands for the line a decision appends to the message,
// which has to fit too.
var approvalOutcomeRoom = "\n\n" + strings.Repeat("x", 200)

// runChatBridgeApprovals pushes and closes approval messages until ctx ends.
func (s *Server) runChatBridgeApprovals(ctx context.Context) {
	t := time.NewTicker(chatBridgeApprovalTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, kind := range chatbridge.Kinds() {
			s.chatBridgeApprovalTick(ctx, kind)
		}
	}
}

// chatBridgeApprovalTick runs one round for a bridge: close what stopped
// being actionable, then push what is new.
func (s *Server) chatBridgeApprovalTick(ctx context.Context, kind string) {
	tr, cfg, b, err := s.chatBridges.openBridge(ctx, kind)
	if err != nil {
		return // off, not configured, or unreadable: the poller reports it
	}
	s.closeChatBridgeApprovals(ctx, kind, tr, cfg)
	s.pushChatBridgeApprovals(ctx, kind, tr, cfg, b)
}

func (s *Server) pushChatBridgeApprovals(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any, b *db.ChatBridge) {
	tag := chatBridgeLogTag(kind)
	// Push only where someone can press: an allowed chat, and for a group
	// (or a chat of unknown type) only when at least one user is allowed.
	pushes, err := s.m.PG().ChatBridgeApprovalsToPush(ctx, kind, b.AllowedChats, len(b.AllowedUsers) > 0, chatBridgeApprovalBatch)
	if err != nil {
		log.Printf("%s list approval requests to push: %v", tag, err)
		return
	}
	for _, p := range pushes {
		nonce, err := newApprovalNonce()
		if err != nil {
			log.Printf("%s approval nonce: %v", tag, err)
			return
		}
		detail, err := s.m.PG().GetInterceptDetail(p.PendingID)
		if err != nil || detail == nil {
			log.Printf("%s read approval request %d: %v", tag, p.PendingID, err)
			continue
		}
		text, whole := s.approvalMessage(tr, detail, b.ShareText)
		id, created, err := s.m.PG().CreateChatBridgeApproval(ctx, kind, p.ChatID, p.PendingID, approvalNonceHash(nonce), text, time.Now().Add(chatBridgeApprovalTTL))
		if err != nil {
			log.Printf("%s record approval push of request %d: %v", tag, p.PendingID, err)
			continue
		}
		if !created {
			continue // pushed by someone else in the meantime
		}
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		buttons := []chatbridge.Button{{Text: "Block", Data: approvalData(nonce, false)}}
		if whole {
			buttons = append([]chatbridge.Button{{Text: "Allow", Data: approvalData(nonce, true)}}, buttons...)
		}
		msgID, err := tr.SendButtons(sendCtx, cfg, p.ChatID, text, [][]chatbridge.Button{buttons})
		cancel()
		if err != nil {
			log.Printf("%s approval request %d to chat %s not sent: %v", tag, p.PendingID, p.ChatID, err)
			_, _ = s.m.PG().CloseChatBridgeApproval(ctx, id, "send-failed")
			continue
		}
		if err := s.m.PG().SetChatBridgeApprovalMessage(ctx, id, msgID); err != nil {
			log.Printf("%s store message of approval request %d: %v", tag, p.PendingID, err)
			continue
		}
		log.Printf("%s approval request %d of task %s sent to chat %s", tag, p.PendingID, p.TaskID, p.ChatID)
	}
}

func (s *Server) closeChatBridgeApprovals(ctx context.Context, kind string, tr chatbridge.Transport, cfg map[string]any) {
	tag := chatBridgeLogTag(kind)
	rows, err := s.m.PG().ChatBridgeApprovalsToClose(ctx, kind, chatBridgeApprovalBatch)
	if err != nil {
		log.Printf("%s list approval messages to close: %v", tag, err)
		return
	}
	for _, a := range rows {
		reason, outcome := "expired", "The buttons expired. Decide in ARTEX."
		switch {
		case a.MessageID == "":
			reason, outcome = "send-failed", ""
		case a.PendingStatus != "pending":
			reason, outcome = "decided", "Decided in ARTEX: "+approvalStatusWord(a.PendingStatus)+"."
		}
		closed, err := s.m.PG().CloseChatBridgeApproval(ctx, a.ID, reason)
		if err != nil || !closed || outcome == "" {
			continue // a press was first, or there is no message to edit
		}
		sendCtx, cancel := context.WithTimeout(ctx, chatBridgeSendWait)
		if err := tr.EditText(sendCtx, cfg, a.ChatID, a.MessageID, a.MessageText+"\n\n"+outcome); err != nil {
			log.Printf("%s close approval message %s in chat %s: %v", tag, a.MessageID, a.ChatID, err)
		}
		cancel()
	}
}

// bridgeApprovalPress handles a press on Allow or Block.
func (s *Server) bridgeApprovalPress(ctx context.Context, req chatbridge.Request) chatbridge.CallbackReply {
	tag := chatBridgeLogTag(req.Kind)
	nonce, allow, legacy, ok := parseApprovalData(req.Args)
	if !ok || s.m.interceptor == nil {
		return chatbridge.CallbackReply{Toast: "This button is not recognized."}
	}
	// The poller authorized this batch with the allowlist it read at the time.
	// Re-read the bridge before spending the button: a member removed, a chat
	// unlisted, or the bridge disabled since that snapshot must not count. The
	// consume statement below also requires this exact config_version, so a
	// save between this read and the press is refused instead of raced.
	b, err := s.m.PG().ChatBridgeByKind(ctx, req.Kind)
	if err != nil || !b.Enabled || !stillAllowed(b, req) {
		log.Printf("%s refused approval press in chat %s from user %s: bridge access changed", tag, req.ChatID, req.UserID)
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	// A refused Allow does not spend the nonce, so Block stays usable.
	refused := chatbridge.CallbackReply{Toast: "Approve in the panel: this button cannot allow the request. Block still works."}
	if allow && legacy {
		return refused
	}
	if allow {
		open, err := s.m.PG().OpenChatBridgeApproval(ctx, req.Kind, req.ChatID, req.MessageID, approvalNonceHash(nonce))
		if err != nil {
			log.Printf("%s check approval button in chat %s: %v", tag, req.ChatID, err)
			return chatbridge.CallbackReply{Toast: "Could not check the button. Try again."}
		}
		if open == nil {
			return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
		}
		if !s.approvalStillWhole(b, open) {
			log.Printf("%s refused Allow of approval request %d in chat %s: the message no longer shows the whole request", tag, open.PendingID, req.ChatID)
			return refused
		}
	}
	by := bridgeApprover(req)
	a, err := s.m.PG().UseChatBridgeApproval(ctx, req.Kind, req.ChatID, req.MessageID, approvalNonceHash(nonce), by, b.ConfigVersion)
	if err != nil {
		log.Printf("%s check approval button in chat %s: %v", tag, req.ChatID, err)
		return chatbridge.CallbackReply{Toast: "Could not check the button. Try again."}
	}
	if a == nil {
		// Unknown, used, expired, or pressed in another chat or message.
		return chatbridge.CallbackReply{Toast: "This button no longer works. Decide in ARTEX."}
	}
	verb := map[bool]string{true: "Allowed", false: "Blocked"}[allow]
	var outcome string
	if allow {
		// Checked again on the request itself, right before it is allowed.
		detail, err := s.m.PG().GetInterceptDetail(a.PendingID)
		if err != nil || detail == nil || panelOnly(detail) {
			log.Printf("%s refused Allow of approval request %d in chat %s: not decidable from a chat", tag, a.PendingID, req.ChatID)
			return chatbridge.CallbackReply{Toast: panelOnlyNotice, Edit: a.MessageText + "\n\n" + panelOnlyNotice}
		}
	}
	err = s.m.interceptor.Decide(a.PendingID, allow, by, "chat "+req.Kind+":"+req.ChatID)
	switch {
	case err == nil:
		outcome = verb + " by " + bridgeUserLabel(req) + "."
		log.Printf("%s user %s in chat %s %s approval request %d", tag, req.UserID, req.ChatID, strings.ToLower(verb), a.PendingID)
	case errors.Is(err, intercept.ErrAlreadyDecided):
		outcome = "Already decided in ARTEX."
	case errors.Is(err, db.ErrTargetPinEmpty):
		outcome = "Could not allow: the request lists no resolved address. Decide in ARTEX."
	default:
		log.Printf("%s decide approval request %d from chat %s: %v", tag, a.PendingID, req.ChatID, err)
		outcome = "Could not record the decision. Decide in ARTEX."
	}
	return chatbridge.CallbackReply{Toast: outcome, Edit: a.MessageText + "\n\n" + outcome}
}

// approvalStillWhole rebuilds the message of an open push from the request as
// it is now: Allow counts only if it would still be offered, with the same text.
func (s *Server) approvalStillWhole(b *db.ChatBridge, a *db.ChatBridgeApproval) bool {
	tr, ok := s.chatBridges.transport(b.Kind)
	if !ok || !b.ShareText {
		return false
	}
	detail, err := s.m.PG().GetInterceptDetail(a.PendingID)
	if err != nil || detail == nil {
		return false
	}
	text, whole := s.approvalMessage(tr, detail, true)
	return whole && text == a.MessageText
}

// approvalMessage is the text of a push and whether it may carry Allow: only
// when share_text is on and the message holds tool, agent, target, request and
// reason unaltered, within what the transport sends whole.
//
// Without that the message is fixed wording and identifiers, plus filtered
// excerpts of the request and the reason when share_text is on.
func (s *Server) approvalMessage(tr chatbridge.Transport, d *db.InterceptDetail, share bool) (string, bool) {
	taskID := ""
	if d.TaskID != nil {
		taskID = *d.TaskID
	}
	secrets, err := s.taskSecrets(taskID)
	if err != nil {
		// Free text could carry a secret that cannot be masked: send none.
		log.Printf("[chatbridge] read credentials of task %s to mask them: %v; request %d sent without text", taskID, err, d.ID)
		share = false
	}
	// The request is JSON text, where a secret can appear escaped, twice when
	// an argument is itself JSON (an HTTP body).
	once := jsonForms(secrets)
	secrets = slices.Concat(secrets, once, jsonForms(once))
	targetKey, targetErr := s.m.PG().TargetRequestKey(d.ID)
	risk := intercept.ScoreRisk(d.ToolName, d.ToolInput)
	link := s.bridgeApprovalsLink()

	// compose writes the fields through field (one-line identifiers), target,
	// input (the request) and reason.
	compose := func(field, target, input, reason func(string) string) *strings.Builder {
		b := &strings.Builder{}
		fmt.Fprintf(b, "Approval needed · task #%s\nTool: %s", taskID, field(d.ToolName))
		if d.AgentName != "" {
			fmt.Fprintf(b, " · %s", field(d.AgentName))
		}
		if targetKey != "" {
			fmt.Fprintf(b, "\nTarget: %s", target(targetKey))
		}
		fmt.Fprintf(b, "\nRisk: %s (%d)", risk.Level, risk.Score)
		if share {
			if v := input(string(d.ToolInput)); v != "" {
				fmt.Fprintf(b, "\nRequest: %s", v)
			}
			if v := reason(d.Reason); v != "" {
				fmt.Fprintf(b, "\nReason: %s", v)
			}
		}
		return b
	}

	// Some requests only the panel approves: the message carries no Allow.
	if share && targetErr == nil && !panelOnly(d) {
		whole := true
		text := func(v string) string {
			shown := strings.TrimSpace(v)
			if strings.ContainsFunc(v, hiddenRune) || strings.Contains(v, longSpaceRun) || safeExcerpt(v, secrets, 0) != shown {
				whole = false
			}
			return shown
		}
		input := func(v string) string {
			if strings.ContainsFunc(v, combiningMark) {
				whole = false
			}
			return text(v)
		}
		field := func(v string) string {
			if strings.ContainsRune(v, '\n') {
				whole = false
			}
			return input(v)
		}
		// host:port reads as "key: value" to the pattern masking, so only
		// stored secrets are looked for.
		target := func(v string) string {
			if strings.ContainsFunc(v, hiddenRune) || strings.ContainsFunc(v, combiningMark) ||
				strings.ContainsRune(v, '\n') || maskStored(v, secrets) != v {
				whole = false
			}
			return v
		}
		// The reason can hold several lines. Each further one is marked, so it
		// cannot pass for a line of the message.
		reason := func(v string) string {
			if blankLinesRe.MatchString(v) || stackedMarks(v) {
				whole = false
			}
			if maskStored(v, secrets) != v {
				whole = false
			}
			// It names the target too, which target has already checked.
			if targetKey != "" {
				text(strings.ReplaceAll(v, targetKey, "target"))
			} else {
				text(v)
			}
			return strings.ReplaceAll(strings.TrimSpace(v), "\n", "\n│ ")
		}
		b := compose(field, target, input, reason)
		if targetKey != "" {
			whole = writeApprovalPins(b, d, taskID) && whole
		}
		if link != "" {
			fmt.Fprintf(b, "\nDetails: %s", link)
		}
		fmt.Fprintf(b, "\nThe buttons work once and expire in %d minutes.", int(chatBridgeApprovalTTL/time.Minute))
		if whole && tr.FitsButtons(b.String()+approvalOutcomeRoom) {
			return b.String(), true
		}
	}

	visible := func(v string) string {
		return strings.Map(func(r rune) rune {
			if hiddenRune(r) && !unicode.IsSpace(r) {
				return -1
			}
			return r
		}, v)
	}
	excerpt := func(limit int) func(string) string {
		return func(v string) string {
			// Stored secrets first, before and after dropping characters: either
			// step, or joining the lines, could break one up.
			if out := safeExcerpt(oneLine(maskStored(visible(maskStored(v, secrets)), secrets)), secrets, limit); out != "{}" {
				return out
			}
			return ""
		}
	}
	target := func(v string) string {
		r := []rune(oneLine(maskStored(visible(maskStored(v, secrets)), secrets)))
		return string(r[:min(len(r), chatBridgeApprovalExcerpt)])
	}
	short := excerpt(chatBridgeApprovalExcerpt)
	b := compose(excerpt(chatBridgeTitleRunes), target, short, short)
	if panelOnly(d) {
		b.WriteString("\n" + panelOnlyNotice)
	} else {
		b.WriteString("\nRequest not shown in full: approve in the panel.")
	}
	if link != "" {
		fmt.Fprintf(b, "\nDetails: %s", link)
	} else {
		b.WriteString("\nDecide in ARTEX.")
	}
	fmt.Fprintf(b, "\nThe Block button works once and expires in %d minutes.", int(chatBridgeApprovalTTL/time.Minute))
	return b.String(), false
}

const panelOnlyNotice = "This request can only be approved from the panel."

// panelOnly reports a request a chat may block but never allow: findings
// declared fixed, a scan on an external platform, a deletion of shared assets,
// and a tool that stores something the agents run later. The tool an ExecuteExtraTool call runs
// counts: a row merged with a target request names the wrapper.
func panelOnly(d *db.InterceptDetail) bool {
	call := *d
	if inner, input, ok := intercept.UnwrapExtraTool(d.ToolName, d.ToolInput); ok {
		call.ToolName, call.ToolInput = inner, input
	}
	return intercept.IsExternalScanTool(call.ToolName) || intercept.IsAssetDeletionTool(call.ToolName) ||
		intercept.IsPersistenceTool(call.ToolName) || setsFindingsFixed(&call)
}

// setsFindingsFixed reports whether d asks to set findings to fixed.
func setsFindingsFixed(d *db.InterceptDetail) bool {
	if d.ToolName != intercept.FindingStatusTool {
		return false
	}
	_, status, err := parseFindingStatusToolInput(d.ToolInput)
	return err != nil || status == db.FindingFixed
}

// writeApprovalPins adds the addresses that approving a target request pins,
// which include those of the pin it extends. It reports false when the request
// records none, so they cannot be shown.
func writeApprovalPins(b *strings.Builder, d *db.InterceptDetail, taskID string) bool {
	if d.Audit == nil || len(d.Audit.Targets) != 1 || len(d.Audit.Targets[0].ResolvedIPs) == 0 {
		return false
	}
	t := d.Audit.Targets[0]
	ips := slices.Concat(t.ResolvedIPs, t.PinnedIPs)
	slices.Sort(ips)
	if t.Port == 0 {
		b.WriteString("\nPort not declared: every port.")
	}
	fmt.Fprintf(b, "\nAllow pins: %s\nThe approval stays valid for task #%s after this call, until revoked.", strings.Join(slices.Compact(ips), ", "), taskID)
	if t.NameOnlyEffective {
		b.WriteString("\nThrough a proxy the approval is by name only: that connection is not bound to these addresses.")
	}
	return true
}

// hiddenRune reports a character a reader cannot see, or that changes how the
// text around it is displayed (controls, bidirectional and zero-width marks,
// unusual spaces). A newline and a plain space are not hidden.
func hiddenRune(r rune) bool {
	if r == ' ' || r == '\n' {
		return false
	}
	// U+2800 is the blank braille pattern.
	return !unicode.IsGraphic(r) || unicode.IsSpace(r) || r == 0x2800 || r == utf8.RuneError ||
		unicode.In(r, unicode.Zs, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// longSpaceRun and blankLinesRe find layouts that push the real message out
// of sight.
var (
	longSpaceRun = strings.Repeat(" ", 21)
	blankLinesRe = regexp.MustCompile(`\n *\n *\n`)
	// The judge's "credentials_acl=<answer>" looks like a stored credential to
	// the pattern masking.
	judgeACLRe = regexp.MustCompile(`\bcredentials_acl=(yes|no|unknown)\b`)
)

// safeExcerpt is chatbridge.SafeText, sparing the judge's answer above.
func safeExcerpt(v string, secrets []string, limit int) string {
	v = judgeACLRe.ReplaceAllString(v, "\x00$1")
	return strings.ReplaceAll(chatbridge.SafeText(v, secrets, limit), "\x00", "credentials_acl=")
}

// maskStored replaces the stored secrets only, under SafeText's rule for them.
func maskStored(v string, secrets []string) string {
	for _, s := range secrets {
		if s = strings.TrimSpace(s); utf8.RuneCountInString(s) >= 4 {
			v = strings.ReplaceAll(v, s, chatbridge.Redacted)
		}
	}
	return v
}

// jsonForms returns how each secret reads inside a JSON string, as written by
// encoding/json (with and without HTML escaping) and by PostgreSQL's jsonb.
func jsonForms(secrets []string) []string {
	var out []string
	for _, s := range secrets {
		for _, html := range []bool{true, false} {
			var b strings.Builder
			enc := json.NewEncoder(&b)
			enc.SetEscapeHTML(html)
			if err := enc.Encode(s); err != nil {
				continue // a string always encodes
			}
			form := strings.TrimSuffix(strings.TrimPrefix(b.String(), `"`), "\"\n")
			// jsonb leaves the two separators that encoding/json escapes.
			jsonb := strings.NewReplacer(`\u2028`, "\u2028", `\u2029`, "\u2029").Replace(form)
			for _, f := range []string{form, jsonb} {
				if f != s && !slices.Contains(out, f) {
					out = append(out, f)
				}
			}
		}
	}
	return out
}

// combiningMark reports a mark drawn over or under the previous character,
// which can hide what a command says.
func combiningMark(r rune) bool { return unicode.In(r, unicode.Mn, unicode.Me) }

// stackedMarks reports two combining marks in a row.
func stackedMarks(v string) bool {
	prev := false
	for _, r := range v {
		mark := combiningMark(r)
		if mark && prev {
			return true
		}
		prev = mark
	}
	return false
}

func (s *Server) bridgeApprovalsLink() string {
	base := trimTrailingSlash(notifyPublicBaseURL(s.m.PG()))
	if base == "" {
		return ""
	}
	return base + "/system/intercept/approvals"
}

// bridgeApprover is the approver recorded with the decision, next to the
// web UI's account name: the chat app and the user's stable id.
func bridgeApprover(req chatbridge.Request) string {
	return req.Kind + ":" + req.UserID
}

func bridgeUserLabel(req chatbridge.Request) string {
	if req.UserName != "" {
		return "@" + req.UserName
	}
	return "user " + req.UserID
}

func approvalStatusWord(status string) string {
	switch status {
	case "allowed":
		return "allowed"
	case "denied":
		return "blocked"
	case "timeout":
		return "timed out"
	default:
		return strings.ReplaceAll(status, "_", " ")
	}
}

func newApprovalNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func approvalNonceHash(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

func approvalData(nonce string, allow bool) string {
	return approvalDataPrefix + ":" + nonce + ":" + map[bool]string{true: "a", false: "d"}[allow]
}

// parseApprovalData reads a button's data. legacy marks the old prefix.
func parseApprovalData(data string) (nonce string, allow, legacy, ok bool) {
	parts := strings.Split(data, ":")
	if len(parts) != 3 || len(parts[1]) != 22 || (parts[0] != approvalDataPrefix && parts[0] != approvalDataPrefixLegacy) {
		return "", false, false, false
	}
	legacy = parts[0] == approvalDataPrefixLegacy
	switch parts[2] {
	case "a":
		return parts[1], true, legacy, true
	case "d":
		return parts[1], false, legacy, true
	}
	return "", false, false, false
}
