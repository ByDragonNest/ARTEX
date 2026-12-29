package intercept

// Waiting reports whether a tool call is blocked on this request right now. A
// row can stay pending after the call gave up on it.
func (i *Interceptor) Waiting(id int64) bool {
	i.pending.mu.Lock()
	defer i.pending.mu.Unlock()
	return len(i.pending.ch[id]) > 0
}
