package sandbox

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

// Backend is the container lifecycle backend used by RunnerServer (DockerBackend in production,
// fake backend in unit tests).
type Backend interface {
	Ping(ctx context.Context) error
	Recover(ctx context.Context) (int, error)
	WorkerCount() int
	Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error)
	Kill(ctx context.Context, taskID string) error
	Delete(ctx context.Context, taskID string) error
}

// RunnerServer implements the pinned HTTP API from CONTRACT.md §3.
type RunnerServer struct {
	token   string
	version string
	backend Backend
	mux     *http.ServeMux

	recovering atomic.Bool
	blocker    atomic.Pointer[string] // why the last recovery attempt failed
	// Recovery timings: the attempt made before serving, the first pause
	// between the others and how often an unchanged failure is logged.
	recoverFirst, recoverWait, recoverLog time.Duration
}

// NewRunnerServer builds an authenticated RunnerServer. Empty token is refused,
// and so is one that nothing expanded (CheckRunnerToken).
func NewRunnerServer(token, version string, backend Backend) (*RunnerServer, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("ARTEX_RUNNER_TOKEN is required")
	}
	if err := CheckRunnerToken(token); err != nil {
		return nil, err
	}
	if version == "" {
		version = "dev"
	}
	rs := &RunnerServer{
		token:   token,
		version: version,
		backend: backend,
		mux:     http.NewServeMux(),

		recoverFirst: 10 * time.Second,
		recoverWait:  time.Second,
		recoverLog:   5 * time.Minute,
	}
	rs.mux.HandleFunc("POST /v1/tasks/{id}/mcp", rs.withAuth(rs.whenRecovered(rs.handleMCP)))
	rs.mux.HandleFunc("GET /v1/health", rs.withAuth(rs.handleHealth))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/exec", rs.withAuth(rs.whenRecovered(rs.handleExec)))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/kill", rs.withAuth(rs.handleKill))
	rs.mux.HandleFunc("DELETE /v1/tasks/{id}", rs.withAuth(rs.handleDelete))
	rs.mux.HandleFunc("PUT /v1/tasks/{id}/egress", rs.withAuth(rs.whenRecovered(rs.handleEgress)))
	return rs, nil
}

// Handler returns the HTTP handler for artex-runner.
func (rs *RunnerServer) Handler() http.Handler { return rs.mux }

func (rs *RunnerServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			writeRunnerErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		got := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(rs.token)) != 1 {
			writeRunnerErr(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next(w, r)
	}
}

// recoveryBlockedError is a failed recovery that can say, in words safe to
// publish in health, what blocks it.
type recoveryBlockedError struct {
	what string
	err  error
}

func (e *recoveryBlockedError) Error() string { return e.what + ": " + e.err.Error() }
func (e *recoveryBlockedError) Unwrap() error { return e.err }

// StartRecovery takes over the containers of a previous run. Until an attempt
// succeeds the runner refuses to run commands or change a policy: what an old
// egress proxy still allows is not known. Call it before serving: the first
// attempt is short, so that Kill and Delete are not kept waiting for it.
func (rs *RunnerServer) StartRecovery(ctx context.Context) {
	var logged time.Time
	var last string
	try := func(limit time.Duration) bool {
		attempt, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		n, err := rs.backend.Recover(attempt)
		if err == nil {
			log.Printf("[runner] recovered %d managed task container(s) by label", n)
			rs.blocker.Store(nil)
			rs.recovering.Store(false)
			return true
		}
		what := "the containers of the previous run cannot be read"
		var blocked *recoveryBlockedError
		if errors.As(err, &blocked) {
			what = blocked.what
		}
		rs.blocker.Store(&what)
		if what != last || time.Since(logged) >= rs.recoverLog {
			log.Printf("[runner] container recovery failed, not accepting commands: %v", err)
			last, logged = what, time.Now()
		}
		return false
	}
	rs.recovering.Store(true)
	if try(rs.recoverFirst) {
		return
	}
	go func() {
		for wait := rs.recoverWait; ; wait = min(2*wait, 30*time.Second) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if try(2 * time.Minute) {
				return
			}
		}
	}()
}

func (rs *RunnerServer) whenRecovered(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rs.recovering.Load() {
			writeRunnerJSON(w, http.StatusServiceUnavailable, map[string]string{"error": ErrRecovering.Error() + "; retry later", "code": ErrCodeRecovering})
			return
		}
		next(w, r)
	}
}

type taskIDLister interface {
	TaskIDs() []string
}

// egressUpdater applies a policy to a running task (FeatureEgressUpdate).
type egressUpdater interface {
	UpdateEgress(ctx context.Context, taskID string, spec *EgressSpec) (EgressUpdateResponse, error)
}

func (rs *RunnerServer) handleEgress(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Unknown fields are refused: a restriction this runner does not know must
	// not be reported as applied.
	var req EgressUpdateRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Egress == nil {
		writeRunnerErr(w, http.StatusBadRequest, "invalid egress update request")
		return
	}
	u, ok := rs.backend.(egressUpdater)
	if !ok {
		rs.writeBackendErr(w, fmt.Errorf("%w: %w: egress update", ErrBadRequest, ErrUnsupported))
		return
	}
	out, err := u.UpdateEgress(r.Context(), taskID, req.Egress)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, out)
}

// landlockManifest describes the base policy in this build. It contains no
// task data and remains available when the backend reports no policy mode.
func landlockManifest() []PolicyPath {
	entries := landlock.WorkerPolicy().Manifest()
	out := make([]PolicyPath, 0, len(entries))
	for _, e := range entries {
		out = append(out, PolicyPath{Path: e.Path, Explicit: e.Explicit.String(), Effective: e.Effective.String()})
	}
	return out
}

func (rs *RunnerServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	dockerOK := rs.backend != nil && rs.backend.Ping(r.Context()) == nil
	workers := 0
	var taskIDs []string
	if rs.backend != nil {
		workers = rs.backend.WorkerCount()
		if lister, ok := rs.backend.(taskIDLister); ok {
			taskIDs = lister.TaskIDs()
		}
	}
	resp := HealthResponse{
		OK:          dockerOK,
		Docker:      dockerOK,
		Workers:     workers,
		TaskIDs:     taskIDs,
		Version:     rs.version,
		LandlockABI: landlock.ABI(),
		Recovering:  rs.recovering.Load(),
	}
	if what := rs.blocker.Load(); what != nil {
		resp.RecoveryBlocker = *what
	}
	if reporter, ok := rs.backend.(interface{ Boot() string }); ok {
		resp.Boot = reporter.Boot()
	}
	if reporter, ok := rs.backend.(interface{ Features() []string }); ok {
		resp.Features = reporter.Features()
	}
	// Older panels render the full 409 body as a task error.
	if dockerOK || r.URL.Query().Get("details") == "1" {
		resp.LandlockPaths = landlockManifest()
	}
	if reporter, ok := rs.backend.(interface{ LandlockMode() string }); ok {
		resp.LandlockMode = reporter.LandlockMode()
	}
	if !dockerOK {
		writeRunnerJSON(w, http.StatusConflict, resp)
		return
	}
	writeRunnerJSON(w, http.StatusOK, resp)
}

func (rs *RunnerServer) handleExec(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req ExecRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if err := ValidateExecRequest(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if d := req.droppedScope; len(d) > 0 {
		if len(d) > 20 {
			d = append(d[:20:20], fmt.Sprintf("... %d more", len(req.droppedScope)-20))
		}
		log.Printf("[runner] task %s: dropped %d invalid scope entries: %q", taskID, len(req.droppedScope), d)
	}
	res, err := rs.backend.Exec(r.Context(), taskID, req)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, res)
}

func (rs *RunnerServer) handleKill(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.Kill(r.Context(), taskID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, KillResponse{Killed: true})
}

func (rs *RunnerServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.Delete(r.Context(), taskID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, DeleteResponse{Deleted: true})
}

func (rs *RunnerServer) writeBackendErr(w http.ResponseWriter, err error) {
	coded := func(status int, code string) {
		writeRunnerJSON(w, status, map[string]any{"error": err.Error(), "code": code})
	}
	var stale *StalePolicyError
	switch {
	case errors.As(err, &stale):
		writeRunnerJSON(w, http.StatusPreconditionFailed, map[string]any{"error": err.Error(), "code": ErrCodeStalePolicy, "revision": stale.Revision, "boot": stale.Boot})
	// Before the Docker case: the panel must stop the task's commands.
	case errors.Is(err, ErrEgressOpen):
		log.Printf("[runner] %v", err)
		coded(http.StatusBadGateway, ErrCodeEgressOpen)
	case errors.Is(err, ErrUnsupported):
		coded(http.StatusBadRequest, ErrCodeUnsupported)
	case errors.Is(err, ErrBadRequest):
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrNotFound):
		writeRunnerErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrDockerUnavailable):
		writeRunnerErr(w, http.StatusConflict, err.Error())
	default:
		log.Printf("[runner] backend error: %v", err)
		writeRunnerErr(w, http.StatusInternalServerError, fmt.Sprintf("runner error: %v", err))
	}
}

func writeRunnerJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRunnerErr(w http.ResponseWriter, code int, msg string) {
	writeRunnerJSON(w, code, map[string]string{"error": msg})
}
