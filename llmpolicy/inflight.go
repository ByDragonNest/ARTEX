package llmpolicy

import (
	"context"
	"sync/atomic"
	"time"
)

// What a caller tells the model transport about waiting out a provider's
// "too many requests in flight" refusal. Values travel on the call context.

type fallbackKey struct{}
type waitLimitKey struct{}
type waitNoticeKey struct{}

type waitLimit struct {
	left    atomic.Int32
	stopped func() bool
}

// WithFallback marks a call that has another usable profile behind it: the
// transport reports the refusal at once, so the caller can switch.
func WithFallback(ctx context.Context) context.Context {
	return context.WithValue(ctx, fallbackKey{}, true)
}

// HasFallback reports whether ctx was marked by WithFallback.
func HasFallback(ctx context.Context) bool {
	v, _ := ctx.Value(fallbackKey{}).(bool)
	return v
}

// WithWaitLimit allows at most waits waits, shared by every call under ctx.
// stopped, if set, is polled during a wait and ends it when true.
func WithWaitLimit(ctx context.Context, waits int, stopped func() bool) context.Context {
	l := &waitLimit{stopped: stopped}
	l.left.Store(int32(waits))
	return context.WithValue(ctx, waitLimitKey{}, l)
}

// TakeWait consumes one wait; true when ctx carries no limit.
func TakeWait(ctx context.Context) bool {
	l, _ := ctx.Value(waitLimitKey{}).(*waitLimit)
	return l == nil || l.left.Add(-1) >= 0
}

// WaitStopped reports whether the caller asks to give up waiting.
func WaitStopped(ctx context.Context) bool {
	l, _ := ctx.Value(waitLimitKey{}).(*waitLimit)
	return l != nil && l.stopped != nil && l.stopped()
}

// WithWaitNotice calls fn before each wait of a call under ctx.
func WithWaitNotice(ctx context.Context, fn func(time.Duration)) context.Context {
	return context.WithValue(ctx, waitNoticeKey{}, fn)
}

// NotifyWait runs the notice attached by WithWaitNotice, if any.
func NotifyWait(ctx context.Context, d time.Duration) {
	if fn, _ := ctx.Value(waitNoticeKey{}).(func(time.Duration)); fn != nil {
		fn(d)
	}
}
