package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

// nulCleanedNote tells the model that what it wrote was stored without its NUL
// bytes: PostgreSQL refuses them. Fields that identify an asset are not cleaned,
// they are refused with their own error.
const nulCleanedNote = "note: the input carried NUL bytes; they were removed from the stored text (captured traffic keeps the original bytes)"

// cleanNUL takes the NUL bytes out of the input before the tool reads it, so
// every check on a text sees what will be stored: "ho\x00ok" must not pass a
// check and be saved as "hook". Tools that record assets use noteNUL alone,
// their identity fields are refused.
func cleanNUL(run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return noteNUL(func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if db.HasNUL(in) {
			in = db.CleanNULJSON(in)
		}
		return run(ctx, in)
	})
}

// stripNUL removes the NUL bytes of each text.
func stripNUL(texts ...*string) {
	for _, s := range texts {
		*s = strings.ReplaceAll(*s, "\x00", "")
	}
}

// noteNUL adds nulCleanedNote to a successful write whose input carried a NUL.
func noteNUL(run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		res, err := run(ctx, in)
		if n := len(res.Content); err == nil && !res.IsError && n > 0 && db.HasNUL(in) {
			res.Content[n-1].Text += "\n" + nulCleanedNote
		}
		return res, err
	}
}
