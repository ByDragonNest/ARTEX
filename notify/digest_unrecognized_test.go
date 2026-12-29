package notify

import (
	"strings"
	"testing"
)

func TestDigestHeaderCountsUnrecognizedSeverities(t *testing.T) {
	items := []Item{{Severity: "high"}, {Severity: "boh"}, {Severity: ""}}
	m := Message{Items: items}
	for name, header := range map[string]string{"markdown": markdownBatchIntro(m, items, len(items)), "html": htmlBatchIntro(m)} {
		if !strings.Contains(header, "Unrecognized severity 2") {
			t.Errorf("%s header does not add up: %q", name, header)
		}
	}
}
