package intercept

import (
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"
)

// LogRecoveredPanic logs a panic recovered in a safety check: the tool, the
// panic value and the stack. The call's input is never logged, since a command
// can carry credentials. A panic value can quote that input (regexp.MustCompile
// puts its pattern in the message, for one), so only the message of a Go
// runtime error, which holds indexes and type names, is written; any other
// value is named by its type. The stack prints argument words, not strings.
func LogRecoveredPanic(where, toolName string, v any) {
	value := fmt.Sprintf("value of type %T, not logged", v)
	if err, ok := v.(runtime.Error); ok {
		value = err.Error()
	}
	slog.Error("panic recovered in a safety check", "where", where, "tool", toolName, "panic", value, "stack", string(debug.Stack()))
}
