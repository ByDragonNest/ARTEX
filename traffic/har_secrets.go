package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"regexp"
	"strings"
)

// A HAR export is usually handed to someone else: unless asked otherwise it
// carries the names of the access headers and not their values. Bodies and
// addresses are left as captured, since no secret in them can be told for sure.

const (
	harRemovedValue = "[removed by ARTEX]"
	// harRedactedID marks the id of a cleaned exchange. It must differ from the
	// original's: the import keeps the id and ignores a row that already exists,
	// so a cleaned copy would take the place of the original, for instance before
	// an archived task is restored.
	harRedactedID = "redacted-"
)

var harSecretHeader = regexp.MustCompile(`(?i)cookie|auth|token|key|secret|session|passw|pwd|otp|ticket|signature|jwt|csrf|xsrf|credential|^sec-websocket-protocol$`)

func removeHARHeaderSecrets(headers []HARHeader) {
	for i, h := range headers {
		switch {
		case harSecretHeader.MatchString(h.Name):
			headers[i].Value = harRemovedValue
		case strings.Contains(h.Value, "://"):
			headers[i].Value = redactHeaderAddresses(h.Value)
		case isHARAddressHeader(h.Name):
			headers[i].Value = redactURLUserinfo(h.Value)
		}
	}
}

func isHARAddressHeader(name string) bool {
	return strings.EqualFold(name, "Location") || strings.EqualFold(name, "Referer") || strings.EqualFold(name, "Content-Location")
}

// Past these a header value is not read address by address: each one looks at
// what follows it, and the target chooses how long that is.
const (
	harMaxHeaderValue     = 8 << 10
	harMaxHeaderAddresses = 32
)

// redactHeaderAddresses removes name and password from every address a header
// value holds (Refresh, Link and Origin carry them too). Where a password may be
// anywhere in the value it is removed whole: an address that cannot be read, or
// that looks cut inside its password, followed by an "@".
func redactHeaderAddresses(value string) string {
	// Without an "@" there is no name nor password to take out.
	if !strings.Contains(value, "@") {
		return value
	}
	if len(value) > harMaxHeaderValue || strings.Count(value, "://") > harMaxHeaderAddresses {
		return harRemovedValue
	}
	for i := 0; ; {
		at := strings.Index(value[i:], "://")
		if at < 0 {
			return value
		}
		i += at + len("://")
		address := value[i:]
		if end := strings.IndexAny(address, " \t<>\""); end >= 0 {
			address = address[:end]
		}
		authority := address
		if end := strings.IndexAny(authority, "/?#"); end >= 0 {
			authority = authority[:end]
		}
		_, unreadable := url.Parse("http://" + strings.TrimRight(address, ",;"))
		if userinfo := strings.LastIndexByte(authority, '@'); userinfo >= 0 {
			if unreadable != nil {
				return harRemovedValue
			}
			value = value[:i] + value[i+userinfo+1:]
			address, authority = address[userinfo+1:], authority[userinfo+1:]
		}
		// "user:123/x@host" and "user:12 3@host" read as a host and a port.
		rest := value[i+len(address):]
		cut := address == authority && (strings.HasPrefix(rest, " ") || strings.HasPrefix(rest, "\t"))
		if (unreadable != nil || cut || strings.Contains(authority, ":")) && strings.Contains(value[i+len(authority):], "@") {
			return harRemovedValue
		}
	}
}

func redactedHARExchangeID(id string) string {
	if len(harRedactedID)+len(id) <= maxArtexIDLen && validArtexExchangeID(id) {
		return harRedactedID + id
	}
	sum := sha256.Sum256([]byte(id))
	return harRedactedID + hex.EncodeToString(sum[:])
}
