package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// One channel whose configuration cannot be opened must not stop the others,
// and must neither send nor be saved from what could not be read.
func TestNotifyUnreadableChannelIsIsolated(t *testing.T) {
	f := newNotifyFixture(t)
	ctx := context.Background()
	hook := newFakeWebhook(t)
	make := func(name string) int64 {
		return f.createChannel(t, map[string]any{"name": name, "kind": notify.KindDingTalk, "config": map[string]any{"webhook": hook.URL}})
	}
	healthy, other, broken := make("healthy"), make("other"), make("broken")
	const sealed = `{"__artex_enc": "enc:v1:bm90LWEtY2lwaGVydGV4dA=="}`
	if _, err := f.pg.Exec(`UPDATE notification_channels SET config=$2 WHERE id=$1`, broken, sealed); err != nil {
		t.Fatal(err)
	}
	f.record(t, "SQL injection", "high")

	channels, err := f.pg.ListNotificationChannels(ctx)
	if err != nil {
		t.Fatalf("listing with an unreadable channel: %v", err)
	}
	for range 10 {
		if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
			t.Fatalf("fan out: %v", err)
		}
		for _, ch := range channels {
			if ch.ID == healthy || ch.ID == other || ch.ID == broken {
				f.n.stepChannel(ctx, ch, "", time.Now())
			}
		}
	}
	if hook.count() != 2 {
		t.Fatalf("the healthy channels sent %d messages, want 2", hook.count())
	}
	state := func() (got string) {
		if err := f.pg.QueryRow(`SELECT count(*)::text || ' ' || min(state) || ' ' || max(attempts)::text FROM notification_deliveries WHERE channel_id=$1`, broken).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := state(); got != "1 pending 0" {
		t.Fatalf("unreadable channel deliveries: %q", got)
	}
	for _, path := range []string{"/api/notify/channels", "/api/notify/deliveries"} {
		if r := f.request("GET", path, ""); r.Code != 200 {
			t.Fatalf("GET %s = %d %s", path, r.Code, r.Body)
		}
	}
	path := fmt.Sprintf("/api/notify/channels/%d", broken)
	if r := f.request("POST", path+"/test", ""); r.Code != 400 {
		t.Fatalf("test of an unreadable channel = %d %s", r.Code, r.Body)
	}
	maskedSecret := fmt.Sprintf(`{"config":{"webhook":%q,"secret":%q}}`, hook.URL, notify.MaskedPrefix+"abc")
	// A placeholder in a field that is no credential would just be dropped.
	maskedOther := fmt.Sprintf(`{"config":{"webhook":%q,"secret":"","keyword":%q}}`, hook.URL, notify.MaskedPrefix+"abc")
	for _, body := range []string{maskedSecret, maskedOther, `{"name":"renamed"}`} {
		if r := f.request("PATCH", path, body); r.Code != 400 {
			t.Fatalf("PATCH %s = %d %s", body, r.Code, r.Body)
		}
	}
	var stored string
	if err := f.pg.QueryRow(`SELECT config::text FROM notification_channels WHERE id=$1`, broken).Scan(&stored); err != nil || stored != sealed {
		t.Fatalf("stored config %q %v", stored, err)
	}
	// Entered again in full, it works and gets its backlog once.
	if r := f.request("PATCH", path, fmt.Sprintf(`{"config":{"webhook":%q,"secret":""}}`, hook.URL)); r.Code != 200 {
		t.Fatalf("repair = %d %s", r.Code, r.Body)
	}
	for range 3 {
		f.deliver(t, broken, "")
	}
	if hook.count() != 3 || state() != "1 sent 1" {
		t.Fatalf("after repair: %d messages, %q", hook.count(), state())
	}
}

// Three interrupted attempts are the last: the fourth is never made, and the
// row says the outcome is unknown.
func TestNotifyExhaustedRowsAreNotClaimedAgain(t *testing.T) {
	f := newNotifyFixture(t)
	ctx := context.Background()
	for _, mode := range []string{db.NotifyModeRealtime, db.NotifyModeDigest} {
		chID := f.createChannel(t, map[string]any{"name": "crash " + mode, "kind": notify.KindDingTalk, "mode": mode,
			"config": map[string]any{"webhook": "http://127.0.0.1:1/x"}})
		f.record(t, "XSS "+mode, "high")
		if _, _, err := f.pg.FanOutPendingEvents(ctx, 500); err != nil {
			t.Fatal(err)
		}
		claim := func() []*db.NotificationDelivery {
			claimFn := f.pg.ClaimRealtimeDeliveries
			if mode == db.NotifyModeDigest {
				claimFn = f.pg.ClaimDigestBatch
			}
			got, err := claimFn(ctx, chID, 10, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		expire := func() {
			if _, err := f.pg.Exec(`UPDATE notification_deliveries SET next_attempt_at=now()-interval '1 second', created_at=now()-interval '2 hours' WHERE channel_id=$1`, chID); err != nil {
				t.Fatal(err)
			}
		}
		row := func() (got string) {
			if err := f.pg.QueryRow(`SELECT state || ' ' || attempts::text || ' ' || last_error FROM notification_deliveries WHERE channel_id=$1`, chID).Scan(&got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		for i := range db.MaxNotifyAttempts {
			if n := len(claim()); n != 1 {
				t.Fatalf("%s: claim %d took %d rows", mode, i+1, n)
			}
			// The lease still holds: the row is not touched.
			if _, err := f.pg.FailExhaustedDeliveries(ctx); err != nil {
				t.Fatal(err)
			}
			if got := row(); got != fmt.Sprintf("sending %d ", i+1) {
				t.Fatalf("%s: row under lease %q", mode, got)
			}
			expire()
		}
		if n := len(claim()); n != 0 {
			t.Fatalf("%s: a fourth attempt was claimed", mode)
		}
		if due, err := f.pg.DigestBatchDue(ctx, chID, time.Minute); err != nil || due {
			t.Fatalf("%s: exhausted rows still make a batch due: %v %v", mode, due, err)
		}
		if _, err := f.pg.FailExhaustedDeliveries(ctx); err != nil {
			t.Fatal(err)
		}
		if got := row(); got != "failed 3 "+db.UnknownOutcomeError {
			t.Fatalf("%s: closed row %q", mode, got)
		}
	}
}
