package llmpool

import (
	"context"
	"errors"
	"iter"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/llmpolicy"
	"github.com/Autumn-27/norma/llm"
)

type fallbackProbe struct{ seen *[]bool }

func (p fallbackProbe) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	*p.seen = append(*p.seen, llmpolicy.HasFallback(ctx))
	return llm.Message{}, "", llm.Usage{}, errors.New("status 402: busy")
}

func (p fallbackProbe) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		_, _, _, err := p.Complete(ctx, req)
		yield(llm.StreamEvent{}, err)
	}
}

// Only a member with another one behind it is told not to wait.
func TestMembersKnowWhetherTheyHaveAFallback(t *testing.T) {
	for _, stream := range []bool{false, true} {
		var seen []bool
		prov := fallbackProbe{&seen}
		pool := New([]*Member{{ID: 1, Rank: RankActive, Prov: prov}, {ID: 2, Prov: prov}}, NewRegistry(nil, nil))
		if stream {
			for range pool.Stream(context.Background(), llm.CompletionRequest{}) {
			}
		} else {
			_, _, _, _ = pool.Complete(context.Background(), llm.CompletionRequest{})
		}
		if !slices.Equal(seen, []bool{true, false}) {
			t.Fatalf("stream=%v: fallback marks = %v", stream, seen)
		}
	}
}
