package db

import (
	"sync"
	"testing"
	"time"
)

// Switching a task's Turbo off touches only its own chats: it neither waits for
// an operation on another task nor fails next to one.
func TestRevokingTurboDoesNotWaitOnAnotherTask(t *testing.T) {
	d := openTargetDB(t)
	inherit := func(sources ...int64) int64 {
		t.Helper()
		c, err := d.CreateTriggeredConversation("auto", "inherits", false, true, sources)
		if err != nil || !c.Turbo {
			t.Fatalf("triggered chat: %+v, %v", c, err)
		}
		t.Cleanup(func() { _ = d.DeleteConversation(c.ID) })
		return c.ID
	}
	off := false
	switchOff := func(task int64) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := d.UpdateTask(task, TaskPatch{Turbo: &off})
			done <- err
		}()
		return done
	}

	a := targetTask(t, d, TaskCreateOptions{Turbo: true})
	b := targetTask(t, d, TaskCreateOptions{Turbo: true})
	ofA, ofB, ofBoth := inherit(a.ID), inherit(b.ID), inherit(a.ID, b.ID)

	// B is held as a delete or an archive holds it.
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, b.ID); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-switchOff(a.ID):
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("switching A off waited for B")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if d.ConversationTurbo(ofA) || d.ConversationTurbo(ofBoth) || !d.ConversationTurbo(ofB) {
		t.Fatalf("after A off: ofA=%v both=%v ofB=%v", d.ConversationTurbo(ofA), d.ConversationTurbo(ofBoth), d.ConversationTurbo(ofB))
	}

	// Switching A off while B is deleted: neither fails.
	for range 10 {
		a := targetTask(t, d, TaskCreateOptions{Turbo: true})
		b := targetTask(t, d, TaskCreateOptions{Turbo: true})
		chats := []int64{inherit(a.ID), inherit(b.ID), inherit(b.ID, a.ID)}
		var wg sync.WaitGroup
		var delErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, delErr = d.DeleteTaskCascade(b.ID, false, false)
		}()
		offErr := <-switchOff(a.ID)
		wg.Wait()
		if offErr != nil || delErr != nil {
			t.Fatalf("switch off A: %v; delete B: %v", offErr, delErr)
		}
		for _, id := range chats {
			if d.ConversationTurbo(id) {
				t.Fatalf("chat %d kept Turbo", id)
			}
		}
	}
}
