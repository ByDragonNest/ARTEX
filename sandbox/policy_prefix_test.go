package sandbox

import (
	"net/netip"
	"testing"
)

func TestDeniesPrefix(t *testing.T) {
	p, err := NewEgressPolicy("t", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetDeny([]DenyRule{{Kind: "cidr", Pattern: "203.0.113.0/24"}, {Kind: "exact_ip", Pattern: "198.51.100.7"}}); err != nil {
		t.Fatal(err)
	}
	for prefix, want := range map[string]bool{
		"203.0.113.0/28":  true,
		"203.0.0.0/16":    false, // covered in part only
		"198.51.100.7/32": true,
		"198.51.100.0/24": false,
		"127.0.0.1/32":    true, // fixed ban
		"10.0.0.0/8":      false,
	} {
		if got := p.DeniesPrefix(netip.MustParsePrefix(prefix)); got != want {
			t.Errorf("DeniesPrefix(%s) = %v, want %v", prefix, got, want)
		}
	}
}

func TestDeniesDomainTree(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules []DenyRule
		want  bool
	}{
		{"no rule", nil, false},
		{"suffix", []DenyRule{{Kind: "domain_suffix", Pattern: "example.com"}}, true},
		{"suffix below", []DenyRule{{Kind: "domain_suffix", Pattern: "a.example.com"}}, false},
		{"exact only", []DenyRule{{Kind: "exact_domain", Pattern: "example.com"}}, false},
		{"fuzzy in the name", []DenyRule{{Kind: "fuzzy_domain", Pattern: "example"}}, true},
		{"fuzzy subdomains only", []DenyRule{{Kind: "fuzzy_domain", Pattern: ".example.com"}}, false},
		{"fuzzy subdomains and exact", []DenyRule{{Kind: "fuzzy_domain", Pattern: ".example.com"}, {Kind: "exact_domain", Pattern: "example.com"}}, true},
	} {
		p, err := NewEgressPolicy("t", nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.SetDeny(tc.rules); err != nil {
			t.Fatal(tc.name, err)
		}
		if got := p.DeniesDomainTree("example.com"); got != tc.want {
			t.Errorf("%s: DeniesDomainTree = %v, want %v", tc.name, got, tc.want)
		}
	}
}
