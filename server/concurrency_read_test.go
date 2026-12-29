package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A settings read that fails must not switch the cap off and start the whole queue.
func TestConcurrencyReadErrorStartsNothingExtra(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, nil)
	var tasks []*Task
	for range 6 {
		task, err := m.CreateTask("concurrency read", "stay within the cap", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
		tasks = append(tasks, task)
	}
	// The first task holds the only slot, the other five wait.
	s.engine.started.Store(tasks[0].ID, true)
	for _, task := range tasks[1:] {
		if queued, err := s.admitTask(task, "resume"); err != nil || !queued {
			t.Fatalf("queued=%v err=%v", queued, err)
		}
	}
	waiting := func() (n int) {
		for _, task := range tasks[1:] {
			if task.lifecycleSnapshot().Queued {
				n++
			}
		}
		return n
	}

	// Only the settings become unreadable; task writes keep working.
	exec := func(query string) {
		t.Helper()
		if _, err := m.pg.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	exec(`ALTER TABLE settings RENAME TO settings_unreadable`)
	restored := false
	restore := func() {
		if !restored {
			restored = true
			exec(`ALTER TABLE settings_unreadable RENAME TO settings`)
		}
	}
	defer restore()

	s.reconcileConcurrency()
	if got := waiting(); got != 5 {
		t.Fatalf("with the last value read (cap 1, full), %d of 5 tasks still wait", got)
	}
	m.lastConcurrency.Store(nil) // as at a start that never managed to read them
	s.engine.Pause(tasks[0].ID, nil)
	if err := m.ApplyTaskPause(tasks[0].ID); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	if got := waiting(); got != 5 {
		t.Fatalf("never read: %d of 5 tasks still wait, want all of them", got)
	}
	restore()
	s.reconcileConcurrency()
	if got := waiting(); got != 4 {
		t.Fatalf("settings readable again: %d of 5 wait, want the queue to resume with one start", got)
	}
}
