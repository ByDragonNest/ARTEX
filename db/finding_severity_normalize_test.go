package db

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

// severityCases is the one table every severity write is checked against (D-53).
var severityCases = []struct{ in, want string }{
	{" High ", "high"},
	{"High (CVSS 8.1)", "high"},
	{"High (8.1)", "high"},
	{"high 8.1", "high"},
	{"Critical - RCE", "critical"},
	{"Low confidence, critical", "critical"},
	{"Info disclosure - critical", "critical"},
	{"high/critical", "critical"},
	{"Medium to critical", "critical"},
	{"critical to fix, low.", "critical"},
	{"highest", "highest"},
	{"P1", "P1"},
	{"boh", "boh"},
	{"Info", "info"},
	{"INFO.", "info"},
	{"Informational", "info"},
	{"info severity", "info"},
	{"Info (0.0)", "info"},
	{"info - banner", "info"},
	{"Informational: version disclosure", "info"},
	{"info 0.0", "info"},
	{"Info (CVSS 0.0)", "info"},
	{"Info (CVSS 9.8)", "Info (CVSS 9.8)"},
	{"info 7.5", "info 7.5"},
	{"Info severity: 5", "Info severity: 5"},
	{"info-leak", "info-leak"},
	{"info disclosure", "info disclosure"},
	{"information disclosure", "information disclosure"},
	{"info - possibly critical issue", "info - possibly critical issue"},
	{"High severity", "high"},
	{"Critical Severity (CVSS 9.8)", "critical"},
	{"high severity issue", "high severity issue"},
	{"highseverity", "highseverity"},
	{"below average", "below average"},
}

func TestNormalizeSeverity(t *testing.T) {
	for _, tc := range severityCases {
		if got := NormalizeSeverity(tc.in); got != tc.want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestEverySeverityWriteNormalizes(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	tk, err := d.CreateTask("severity writes", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id IN (SELECT id FROM findings WHERE task_id=$1)`, tk.ID)
		_, _ = d.DeleteFindingsByTask(tk.ID)
		_ = d.DeleteTask(tk.ID)
	})
	stored := func(id int64) string {
		var s string
		if err := d.QueryRow(`SELECT severity FROM findings WHERE id=$1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	store := d.Exploration(tk.ExplorationID)
	for _, tc := range severityCases {
		added, err := d.AddFinding(tk.ID, 0, "x", "n", tc.in, "s", "", "test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := stored(added); got != tc.want {
			t.Errorf("AddFinding(%q) stored %q, want %q", tc.in, got, tc.want)
		}
		rec, err := store.RecordFinding(ctx, RecordFindingInput{TaskID: tk.ID, VulnClass: "x", Name: "n", Severity: tc.in, Summary: "s"})
		if err != nil {
			t.Fatal(err)
		}
		if got := stored(rec.FindingID); got != tc.want {
			t.Errorf("RecordFinding(%q) stored %q, want %q", tc.in, got, tc.want)
		}
		if _, err := d.SetFindingSeverity(added, "low"); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingSeverity(added, tc.in); err != nil {
			t.Fatal(err)
		}
		if got := stored(added); got != tc.want {
			t.Errorf("SetFindingSeverity(%q) stored %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A severity that cannot be read is still counted and still notified.
func TestUnrecognizedSeverityIsCountedAndNotified(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()
	ch := newTestChannel(t, d, notify.KindDingTalk, NotifyModeRealtime, `{"min_severity":"high"}`)
	tk, err := d.CreateTask("unrecognized severity", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	before, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	f, err := d.Exploration(tk.ExplorationID).RecordFinding(ctx, RecordFindingInput{TaskID: tk.ID, VulnClass: "x", Name: "n", Severity: "boh", Summary: "s"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, f.FindingID)
		_, _ = d.DeleteFinding(f.FindingID)
	})
	after, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	if after.Unrecognized != before.Unrecognized+1 {
		t.Fatalf("unrecognized = %d, want %d", after.Unrecognized, before.Unrecognized+1)
	}
	if _, _, err := d.FanOutPendingEvents(ctx, 1000); err != nil {
		t.Fatal(err)
	}
	var deliveries int
	if err := d.QueryRow(`SELECT count(*) FROM notification_deliveries dl JOIN notification_events ev ON ev.id=dl.event_id
WHERE dl.channel_id=$1 AND ev.finding_id=$2`, ch.ID, f.FindingID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("a finding of unrecognized severity must reach a min_severity=high channel, got %d deliveries", deliveries)
	}

	// "info" is counted apart and held back by the threshold.
	info, err := d.Exploration(tk.ExplorationID).RecordFinding(ctx, RecordFindingInput{TaskID: tk.ID, VulnClass: "x", Name: "i", Severity: "Info", Summary: "i"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, info.FindingID)
		_, _ = d.DeleteFinding(info.FindingID)
	})
	withInfo, err := d.FindingStats()
	if err != nil {
		t.Fatal(err)
	}
	if withInfo.Unrecognized != after.Unrecognized || withInfo.Info != after.Info+1 {
		t.Fatalf("info finding: unrecognized %d, info %d", withInfo.Unrecognized, withInfo.Info)
	}
	if _, _, err := d.FanOutPendingEvents(ctx, 1000); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM notification_deliveries dl JOIN notification_events ev ON ev.id=dl.event_id
WHERE dl.channel_id=$1 AND ev.finding_id=$2`, ch.ID, info.FindingID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 0 {
		t.Fatalf("an info finding reached a min_severity=high channel")
	}
}
