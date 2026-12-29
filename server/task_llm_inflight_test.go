package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A selection has a fallback only while the chain holds a profile the switch
// would go to.
func TestTaskChainFallbackMark(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	ids := []int64{}
	for i := range 2 {
		id, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("inflight-%d-%d", time.Now().UnixNano(), i), Format: "openai", BaseURL: "https://example.invalid/v1", Model: "test", APIKey: "test-key"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		defer m.pg.DeleteProfile(id)
	}
	task, err := m.CreateTaskWithOptions("in-flight fallback", "test", db.TaskCreateOptions{LLMProfileIDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := &Server{m: m, provByProfile: map[int64]*provEntry{}}
	runtime := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "worker"}
	first, err := runtime.currentFor(context.Background())
	if err != nil || !first.hasFallback {
		t.Fatalf("head of the chain: fallback=%v err=%v", first.hasFallback, err)
	}
	if _, err := runtime.streamHooks().exhaust(first, fmt.Errorf("status 402")); err != nil {
		t.Fatal(err)
	}
	last, err := runtime.currentFor(context.Background())
	if err != nil || last.hasFallback {
		t.Fatalf("last of the chain: fallback=%v err=%v", last.hasFallback, err)
	}
}
