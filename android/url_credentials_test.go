package android

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMaskURLCredentials(t *testing.T) {
	const none, certain, possible, misread = "", "certain", "possible", "certain misread"
	for raw, want := range map[string]struct{ masked, kind string }{
		"https://u:Sekr3t@host.example/x":   {"https://***@host.example/x", certain},
		"https://u:Sekr3t%41@host.example/": {"https://***@host.example/", certain},
		"https://u:Sekr3t@a@host.example/":  {"https://***@host.example/", certain},
		"https://token-Sekr3t@host.example": {"https://***@host.example", certain},
		// What precedes the separator cannot be a host: all of it is hidden, and
		// nothing is taken for one.
		"https://u:Sekr3t#x@host.example/":       {"https://***@host.example/", misread},
		"https://u:Sekr3t?x@host.example/p":      {"https://***@host.example/p", misread},
		"https://u:Sekr3t/x@host.example/":       {"https://***@host.example/", misread},
		"https://api.example:port/a@b":           {"https://***@b", misread},
		"https://admin:P@Sekr3t/1@host.example/": {"https://***@host.example/", misread},
		"https://u:a@Sekr3t#x@host.example/":     {"https://***@host.example/", misread},
		"https://u:a@Sekr3t:20?x@host.example/":  {"https://***@host.example/", misread},
		// It can be a host: it stays, and what follows it up to the "@" goes.
		"https://u:p@h.example/a@b/c":                     {"https://***@h.example/***@b/c", certain},
		"https://u:p@localhost:8080/a@b/c":                {"https://***@localhost:8080/***@b/c", certain},
		"https://u#Sekr3t@host.example/":                  {"https://u#***@host.example/", possible},
		"https://john.doe#Sekr3t@host.example/":           {"https://john.doe#***@host.example/", possible},
		"https://john.doe?Sekr3t@host.example/":           {"https://john.doe?***@host.example/", possible},
		"https://john.doe:2024/Sekr3t@host.example/":      {"https://john.doe:2024/***@host.example/", possible},
		"https://user@corp.com#Sekr3t@host.example/":      {"https://***@corp.com#***@host.example/", certain},
		"https://u#Sekr3t^x@host.example/":                {"https://u#***@host.example/", possible},
		"https://a.example/?next=https://u:Sekr3t@b/":     {"https://a.example/***@b/", certain},
		"https://cdn/react@18/x.js":                       {"https://cdn/***@18/x.js", possible},
		"https://intranet/a@b.com":                        {"https://intranet/***@b.com", possible},
		"https://medium.com/@user":                        {"https://medium.com/@user", none},
		"http://localhost:3000/@vite/client":              {"http://localhost:3000/@vite/client", none},
		"http://[::1]:80/@me":                             {"http://[::1]:80/@me", none},
		"https://host.example/x":                          {"https://host.example/x", none},
		"https://a.example/x?u=https://h.example/@handle": {"https://a.example/***@handle", possible},
	} {
		got, found := maskURLCredentials(raw)
		kind := none
		switch {
		case found.certain && found.misread:
			kind = misread
		case found.certain:
			kind = certain
		case found.possible:
			kind = possible
		}
		if got != want.masked || kind != want.kind {
			t.Errorf("maskURLCredentials(%q) = %q, %q; want %q, %q", raw, got, kind, want.masked, want.kind)
		}
	}
}

// A hostile app cannot stall or crash the analysis with URLs inside URLs.
func TestSurfaceBoundsHostileURLs(t *testing.T) {
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"/>`),
		"assets/deep.txt":     []byte("http://" + strings.Repeat("a.b/://", 1<<20)),
		"assets/slashes.txt":  []byte("http://" + strings.Repeat("://", 1<<20) + "u:Sekr3t@h.example"),
		"assets/long.txt":     []byte("https://long.example/" + strings.Repeat("a", 4<<20)),
		"assets/tail.txt":     []byte(strings.Repeat("http://x.example^", 1<<18) + "@"),
	})
	start := time.Now()
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("analysis took %s", d)
	}
	out, _ := json.Marshal(s)
	if strings.Contains(string(out), "Sekr3t") || strings.Contains(string(out), "long.example") {
		t.Fatal("a URL over the bounds was kept")
	}
	if !slices.Contains(s.Truncated, "urls") {
		t.Fatalf("truncated = %v", s.Truncated)
	}
	if !hasURLCredentials("http://" + strings.Repeat("a", maxURLLen)) {
		t.Fatal("an oversized code string would be listed")
	}
}

// What follows an ambiguous "@" never becomes a host of the app.
func TestSurfaceDoesNotInventHosts(t *testing.T) {
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(`<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="a.b"><application>` +
			`<meta-data android:name="api_url" android:value="https://john.doe#Sekr3t@host.example/"/></application></manifest>`),
		"assets/c.txt": []byte("https://cdn/react@18/x.js https://intranet/a@b.com https://api.example:port/a@other.example\n" +
			"https://u#Sekr3t^x@host.example/\n"),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, h := range s.Hosts {
		if h.Host != "schemas.android.com" { // the manifest's namespace
			hosts = append(hosts, h.Host)
		}
	}
	// "u" is what the app's own text puts in the host position.
	if len(s.MetaData) != 1 || s.MetaData[0].Value != "https://john.doe#***@host.example/" {
		t.Errorf("meta-data = %+v", s.MetaData)
	}
	if got := strings.Join(hosts, " "); got != "cdn intranet u" {
		t.Fatalf("hosts = %q", got)
	}
	out, _ := json.Marshal(s)
	if strings.Contains(string(out), "Sekr3t") {
		t.Fatalf("the password is in the output: %s", out)
	}
}

func TestSurfaceHidesURLPasswords(t *testing.T) {
	manifest := `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app">
  <application>
    <meta-data android:name="api_url" android:value="https://u:Sekr3t#m@meta.example/"/>
  </application>
</manifest>`
	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(manifest),
		"assets/config.txt": []byte("https://u:Sekr3t@host.example/x\n" +
			"https://u:Sekr3t#x@second.example/\n" +
			"https://u#Sekr3t@third.example/\n" +
			"https://u:Sekr3t@a@fourth.example/\n" +
			"https://u:Sekr3t@bad host/\n"),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "Sekr3t") {
		t.Fatalf("the password is in the output: %s", out)
	}
	if !strings.Contains(string(out), "https://***@host.example/x") {
		t.Fatalf("host and path are gone: %s", out)
	}
	found := 0
	for _, sec := range s.Secrets {
		if strings.HasPrefix(sec.Kind, "url_") && sec.SHA256 != "" && sec.Preview == "***" {
			found++
		}
	}
	// Also the one whose URL does not parse.
	if found < 5 {
		t.Fatalf("%d credentials reported, secrets = %+v", found, s.Secrets)
	}
	if !looksLikeCredential("https://u:Sekr3t@host.example/") {
		t.Fatal("a code string with a URL password would be listed")
	}
}
