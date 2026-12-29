package db

import (
	"errors"
	"sync"
	"testing"
)

// Two writers that read the same list: one writes, the other is refused, also
// when the list was never stored.
func TestReplaceTargetExemptionsIfChecksInsideTheTransaction(t *testing.T) {
	d := openTargetDB(t)
	original, raw, err := d.TargetExemptions()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if raw != "" {
			_ = d.ReplaceTargetExemptions(original, "test", "restore")
		}
	})
	for round := 0; round < 5; round++ {
		if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, SettingTargetExemptHosts); err != nil {
			t.Fatal(err)
		}
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = d.ReplaceTargetExemptionsIf([]TargetExemption{{Host: "a.test", Port: 1 + i}}, "test", "test",
					func(stored string) bool { return stored == "" })
			}()
		}
		wg.Wait()
		ok, refused := 0, 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrTargetExemptionsChanged):
				refused++
			default:
				t.Fatal(err)
			}
		}
		if ok != 1 || refused != 1 {
			t.Fatalf("round %d: %d written, %d refused", round, ok, refused)
		}
	}
}
