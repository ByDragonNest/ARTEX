package egressroute

import "testing"

func TestParseProxyURLHostAndPort(t *testing.T) {
	for _, raw := range []string{"http://:3128", "socks5://u:p@:1080", "http://h:0", "http://h:65536", "http://h:99999999999999999999"} {
		if _, err := ParseProxyURL(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
	for raw, host := range map[string]string{"http://h": "h:80", "https://h:65535": "h:65535", "socks5://[fd00::1]:1": "[fd00::1]:1"} {
		if u, err := ParseProxyURL(raw); err != nil || u.Host != host {
			t.Errorf("%q = %v %v", raw, u, err)
		}
	}
}
