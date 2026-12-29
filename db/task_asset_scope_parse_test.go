package db

import (
	"errors"
	"strings"
	"testing"
)

// "Add test assets" stores domains as the shared validator writes them: a name
// in another alphabet is shown and saved as punycode.
func TestParseTaskAssetScopesNormalizesDomains(t *testing.T) {
	for raw, want := range map[string]string{
		"https://App.Example.com/login": "app.example.com",
		"bаnk.com":                      "xn--bnk-6cd.com", // Cyrillic a
	} {
		rules, err := ParseTaskAssetScopes([]ScopeInput{{Kind: "domain", Value: raw}})
		if err != nil || len(rules) != 1 || rules[0].Domain != want {
			t.Errorf("%q: rules=%+v err=%v, want %q", raw, rules, err, want)
		}
	}
	for _, raw := range []string{"com", "co.uk", "exa\u202emple.com"} {
		_, err := ParseTaskAssetScopes([]ScopeInput{{Kind: "domain", Value: raw}})
		if !errors.Is(err, ErrTaskAssetInvalid) {
			t.Errorf("%q: err=%v", raw, err)
		}
	}
	if _, err := ParseTaskAssetScopes([]ScopeInput{{Kind: "cidr", Value: "0.0.0.0/0"}}); err == nil ||
		!strings.Contains(err.Error(), "/16") {
		t.Errorf("0.0.0.0/0: err=%v", err)
	}
}
