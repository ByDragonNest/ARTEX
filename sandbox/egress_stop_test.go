package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// pause holds the first request that match accepts, once armed.
type pause struct {
	mu            sync.Mutex
	match         func(*http.Request) bool
	seen, release chan struct{}
}

func (p *pause) arm(match func(*http.Request) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.match, p.seen, p.release = match, make(chan struct{}), make(chan struct{})
}

func (p *pause) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		hold := p.match != nil && p.match(r)
		if hold {
			p.match = nil
		}
		seen, release := p.seen, p.release
		p.mu.Unlock()
		if hold {
			close(seen)
			<-release
		}
		next(w, r)
	}
}

// A command or MCP call that arrives while a Kill or a failing Delete is running
// does not run after it; one that arrives later does. A revocation stops none:
// one with the new policy waits and runs under it.
func TestRequestsDuringAStopDoNotRunAfterIt(t *testing.T) {
	for name, c := range map[string]struct {
		match func(*http.Request) bool
		stop  func(*DockerBackend) error
		fails bool
		runs  bool // the requests that arrive meanwhile
		rev   uint64
	}{
		"kill": {
			match: func(r *http.Request) bool {
				return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec")
			},
			stop: func(b *DockerBackend) error { return b.Kill(context.Background(), "t1") },
			rev:  1,
		},
		"delete that fails": {
			match: func(r *http.Request) bool {
				return r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/artex-worker-t1")
			},
			stop:  func(b *DockerBackend) error { return b.Delete(context.Background(), "t1") },
			fails: true,
			rev:   1,
		},
		"revocation": {
			match: func(r *http.Request) bool {
				return r.URL.Path == "/containers/create" && r.URL.Query().Get("name") == ProxyName("t1")
			},
			stop: func(b *DockerBackend) error {
				_, err := b.UpdateEgress(context.Background(), "t1", directSpec(2, "a.example"))
				return err
			},
			runs: true,
			rev:  2,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, p := newEgressDocker(), &pause{}
			b := newFakeDockerBackendWithConfig(t, DockerConfig{
				WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir(),
				MCPProfiles: map[string]MCPProfile{"m": {Image: "i", Command: "/c", MemoryMiB: 128}},
			}, p.wrap(f.ServeHTTP))
			b.revisions.boot = testBoot
			mustExec(t, b, "t1", directSpec(1, "a.example", "b.example"))
			if c.fails {
				f.failRemove[ProxyName("t1")] = true
			}
			mcp := func() error {
				_, err := b.MCP(context.Background(), "t1", MCPRequest{Server: "m", Method: "list", TimeoutMS: 60000, Egress: directSpec(c.rev, "a.example")})
				return err
			}
			exec := func() error {
				_, err := runExec(t, b, "t1", directSpec(c.rev, "a.example"))
				return err
			}
			run := func(fn func() error) chan error {
				done := make(chan error, 1)
				go func() { done <- fn() }()
				return done
			}

			p.arm(c.match)
			stopped := run(func() error { return c.stop(b) })
			<-p.seen
			waiting := map[string]chan error{"exec": run(exec), "mcp": run(mcp)}
			time.Sleep(300 * time.Millisecond) // let them reach the task's lock
			close(p.release)
			if err := <-stopped; (err != nil) != c.fails {
				t.Fatalf("stop = %v", err)
			}
			for what, done := range waiting {
				if err := <-done; c.runs && err != nil || !c.runs && !errors.Is(err, ErrNotFound) {
					t.Errorf("%s that arrived during the stop = %v", what, err)
				}
			}
			f.mu.Lock()
			delete(f.failRemove, ProxyName("t1"))
			f.mu.Unlock()
			if err := exec(); err != nil {
				t.Errorf("exec after the stop: %v", err)
			}
			if err := mcp(); err != nil {
				t.Errorf("mcp after the stop: %v", err)
			}
		})
	}
}

// The Kubernetes backend has no MCP: only exec.
func TestKubeExecDuringAStopDoesNotRunAfterIt(t *testing.T) {
	pods := func(r *http.Request) bool {
		return r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/pods/")
	}
	for name, c := range map[string]struct {
		match func(*http.Request) bool
		stop  func(*KubernetesBackend) error
		runs  bool
		rev   uint64
	}{
		"kill": {
			match: func(r *http.Request) bool { return strings.Contains(r.URL.RawQuery, "kill-uid") },
			stop:  func(b *KubernetesBackend) error { return b.Kill(context.Background(), "t1") },
			rev:   1,
		},
		"delete": {match: pods, stop: func(b *KubernetesBackend) error { return b.Delete(context.Background(), "t1") }, rev: 1},
		"revocation": {
			match: pods,
			stop: func(b *KubernetesBackend) error {
				_, err := b.UpdateEgress(context.Background(), "t1", directSpec(2, "a.example"))
				return err
			},
			runs: true,
			rev:  2,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := newFakeKubeAPI(t)
			p := &pause{}
			srv := httptest.NewServer(p.wrap(f.serve))
			defer srv.Close()
			b := newTestKubeBackend(t, f, srv)
			b.revisions.boot = testBoot
			exec := func(rev uint64) error {
				_, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, Egress: directSpec(rev, "a.example")})
				return err
			}
			if _, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, Egress: directSpec(1, "a.example", "b.example")}); err != nil {
				t.Fatal(err)
			}
			p.arm(c.match)
			stopped, waiting := make(chan error, 1), make(chan error, 1)
			go func() { stopped <- c.stop(b) }()
			<-p.seen
			go func() { waiting <- exec(c.rev) }()
			time.Sleep(300 * time.Millisecond) // let it reach the task's lock
			close(p.release)
			if err := <-stopped; err != nil {
				t.Fatalf("stop = %v", err)
			}
			if err := <-waiting; c.runs && err != nil || !c.runs && !errors.Is(err, ErrNotFound) {
				t.Errorf("exec that arrived during the stop = %v", err)
			}
			if err := exec(c.rev); err != nil {
				t.Errorf("exec after the stop: %v", err)
			}
		})
	}
}

// A command accepted under the old policy and still waiting when the new one
// arrives does not run, whichever of the two gets the task's lock first.
func TestOldPolicyWaitingOutAnUpdateIsRefused(t *testing.T) {
	check := func(t *testing.T, lock func() (unlock func()), exec func(uint64) error, update func() error) {
		t.Helper()
		if err := exec(1); err != nil {
			t.Fatal(err)
		}
		unlock := lock()
		old, put := make(chan error, 1), make(chan error, 1)
		go func() { old <- exec(1) }()
		time.Sleep(200 * time.Millisecond) // accepted, now waiting
		go func() { put <- update() }()
		time.Sleep(200 * time.Millisecond)
		unlock()
		if err := <-put; err != nil {
			t.Fatal(err)
		}
		if err := <-old; !errors.Is(err, ErrStalePolicy) {
			t.Fatalf("exec with the old policy = %v", err)
		}
	}
	t.Run("docker", func(t *testing.T) {
		b := newEgressBackend(t, newEgressDocker())
		check(t, func() func() {
			tc := b.lookup("t1")
			tc.cleanupMu.Lock()
			return tc.cleanupMu.Unlock
		}, func(rev uint64) error {
			_, err := runExec(t, b, "t1", directSpec(rev, "a.example"))
			return err
		}, func() error {
			_, err := b.UpdateEgress(context.Background(), "t1", directSpec(2, "b.example"))
			return err
		})
	})
	t.Run("kubernetes", func(t *testing.T) {
		f, srv := newFakeKubeAPI(t)
		b := newTestKubeBackend(t, f, srv)
		b.revisions.boot = testBoot
		check(t, func() func() {
			unlock, _ := b.lockTask("t1")
			return unlock
		}, func(rev uint64) error {
			_, err := b.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, Egress: directSpec(rev, "a.example")})
			return err
		}, func() error {
			_, err := b.UpdateEgress(context.Background(), "t1", directSpec(2, "b.example"))
			return err
		})
	})
}

// An exec that arrived after Kill's first mark may get the lock before Kill: it
// is marked stopped again once Kill holds it, before the scan of the worker.
func TestKillMarksAgainOnceItHoldsTheLock(t *testing.T) {
	f, p := newEgressDocker(), &pause{}
	b := newFakeDockerBackendWithConfig(t, DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()}, p.wrap(f.ServeHTTP))
	b.revisions.boot = testBoot
	mustExec(t, b, "t1", directSpec(1, "a.example"))
	tc := b.lookup("t1")
	epoch := func() uint64 {
		b.mu.Lock()
		defer b.mu.Unlock()
		return tc.mcpEpoch
	}
	p.arm(func(r *http.Request) bool {
		return r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec")
	})
	before := epoch()
	tc.cleanupMu.Lock()
	stopped := make(chan error, 1)
	go func() { stopped <- b.Kill(context.Background(), "t1") }()
	for i := 0; epoch() == before; i++ {
		if i == 500 {
			t.Fatal("Kill did not mark the task before waiting")
		}
		time.Sleep(10 * time.Millisecond)
	}
	late := epoch() // what an exec arriving now takes
	tc.cleanupMu.Unlock()
	<-p.seen
	if epoch() == late {
		t.Error("an exec that got the lock first would still start during the scan")
	}
	close(p.release)
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
}
