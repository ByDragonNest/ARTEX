package egress

import (
	"context"
	"net/url"
	"testing"
	"time"
)

func urlsOf(raw ...string) []*url.URL {
	out := make([]*url.URL, len(raw))
	for i, r := range raw {
		u, err := url.Parse(r)
		if err != nil {
			panic(err)
		}
		out[i] = u
	}
	return out
}

func repeatURL(raw string, n int) []*url.URL {
	var out []*url.URL
	for range n {
		out = append(out, urlsOf(raw)...)
	}
	return out
}

// A burst larger than the bucket waits and then leaves; the next one waits for
// the tokens the first one took.
func TestGroupPacesBurstsNotTheirRequests(t *testing.T) {
	g := New(Profile{RPS: 50, Burst: 4, MaxPerHost: 1, MaxGlobal: 1})
	start := time.Now()
	release, err := g.Group(context.Background(), repeatURL("http://a.example/", 10))
	if err != nil {
		t.Fatal(err)
	}
	first := time.Since(start)
	if first < 100*time.Millisecond { // (10-4)/50 = 120ms
		t.Errorf("a burst of 10 over a bucket of 4 left after %v", first)
	}
	release()
	release()
	release, err = g.Group(context.Background(), repeatURL("http://a.example/", 5))
	if err != nil {
		t.Fatal(err)
	}
	release()
	if d := time.Since(start) - first; d < 80*time.Millisecond { // 5/50 = 100ms
		t.Errorf("the next burst waited only %v", d)
	}
}

// Two spellings of one host take one slot; with one slot per host and in total,
// a burst over several hosts still leaves.
func TestGroupTakesOneSlotPerHostKeyAndOneGlobalSlot(t *testing.T) {
	g := New(Profile{RPS: 1000, Burst: 1000, MaxPerHost: 1, MaxGlobal: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	release, err := g.Group(ctx, urlsOf("http://A.example./", "http://a.example:80/x", "http://b.example/", "https://c.example:443/"))
	if err != nil {
		t.Fatal(err)
	}
	release()
}

// Bursts that name the same hosts in opposite orders both finish.
func TestGroupCrossedHostsDoNotDeadlock(t *testing.T) {
	g := New(Profile{RPS: 10000, Burst: 1000, MaxPerHost: 1, MaxGlobal: 2})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error)
	for _, hosts := range [][]*url.URL{urlsOf("http://a.example/", "http://b.example/"), urlsOf("http://b.example/", "http://a.example/")} {
		go func() {
			var err error
			for range 200 {
				release, e := g.Group(ctx, hosts)
				if e != nil {
					err = e
					break
				}
				release()
			}
			done <- err
		}()
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// A cancelled wait gives back every slot it took.
func TestGroupCancelledWaitReleasesItsSlots(t *testing.T) {
	g := New(Profile{RPS: 0.001, Burst: 1, MaxPerHost: 1, MaxGlobal: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := g.Group(ctx, urlsOf("http://a.example/", "http://b.example/", "http://b.example/")); err == nil {
		t.Fatal("a wait longer than the context did not fail")
	}
	if len(g.global) != 0 || len(g.host("a.example").slots) != 0 || len(g.host("b.example").slots) != 0 {
		t.Fatalf("slots still held: global=%d", len(g.global))
	}
}

func TestGroupOffDoesNotWait(t *testing.T) {
	g := New(Profile{Name: "off"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	release, err := g.Group(ctx, urlsOf("http://a.example/"))
	if err != nil {
		t.Fatal(err)
	}
	release()
}
