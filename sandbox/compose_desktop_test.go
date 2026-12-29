package sandbox

import (
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The Docker Desktop overlay puts the panel's data in a named volume, so the
// runner must follow it there, by sub path only, or task files written by the
// panel never reach the workers.

// desktopComposeService is the part of a service these checks pin, read from the
// file text so they also run where the docker CLI is missing.
type desktopComposeService struct {
	Image       string   `yaml:"image"`
	Entrypoint  []string `yaml:"entrypoint"`
	Command     []string `yaml:"command"`
	User        string   `yaml:"user"`
	ReadOnly    bool     `yaml:"read_only"`
	SecurityOpt []string `yaml:"security_opt"`
	CapDrop     []string `yaml:"cap_drop"`
	CapAdd      []string `yaml:"cap_add"`
	NetworkMode string   `yaml:"network_mode"`
	Restart     string   `yaml:"restart"`
	Volumes     []any    `yaml:"volumes"`
	DependsOn   map[string]struct {
		Condition string `yaml:"condition"`
	} `yaml:"depends_on"`
	Environment map[string]string `yaml:"environment"`
}

func readComposeServices(t *testing.T, file string, names ...string) map[string]desktopComposeService {
	t.Helper()
	raw, err := os.ReadFile("../" + file)
	if err != nil {
		t.Fatal(err)
	}
	var project struct {
		// Decoded one by one: other services use shapes these checks do not read.
		Services map[string]yaml.Node `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &project); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	out := map[string]desktopComposeService{}
	for _, name := range names {
		node, ok := project.Services[name]
		if !ok {
			t.Fatalf("%s has no %s service", file, name)
		}
		var svc desktopComposeService
		if err := node.Decode(&svc); err != nil {
			t.Fatalf("%s %s: %v", file, name, err)
		}
		out[name] = svc
	}
	return out
}

func TestComposeDesktopOverlayStatic(t *testing.T) {
	services := readComposeServices(t, "docker-compose.desktop.yml", "artex-data-init", "artex-runner")
	dataInit, runner := services["artex-data-init"], services["artex-runner"]

	base := readComposeServices(t, "docker-compose.yml", "postgres")
	if want := base["postgres"].Image; dataInit.Image != want || !strings.Contains(want, "@sha256:") {
		t.Fatalf("artex-data-init image = %q, want the base file's pinned %q", dataInit.Image, want)
	}
	if dataInit.User != "0:0" || !dataInit.ReadOnly || dataInit.NetworkMode != "none" || dataInit.Restart != "no" {
		t.Fatalf("artex-data-init must be a root, read-only, networkless one-shot, got %+v", dataInit)
	}
	if !slices.Equal(dataInit.CapDrop, []string{"ALL"}) || !slices.Equal(dataInit.CapAdd, []string{"CHOWN"}) {
		t.Fatalf("artex-data-init capabilities: drop %v add %v, want drop ALL add CHOWN", dataInit.CapDrop, dataInit.CapAdd)
	}
	if !slices.Equal(dataInit.SecurityOpt, []string{"no-new-privileges:true"}) {
		t.Fatalf("artex-data-init security_opt = %v", dataInit.SecurityOpt)
	}
	if !reflect.DeepEqual(dataInit.Volumes, []any{"data:/data"}) {
		t.Fatalf("artex-data-init volumes = %v", dataInit.Volumes)
	}
	if !slices.Equal(dataInit.Entrypoint, []string{"/bin/sh", "-c"}) || len(dataInit.Command) != 1 {
		t.Fatalf("artex-data-init entrypoint %v command %v", dataInit.Entrypoint, dataInit.Command)
	}
	script := dataInit.Command[0]
	for _, want := range []string{
		"set -eu",
		"for d in tasks egress-audit; do",
		`if [ -L "/data/$$d" ]`,
		"exit 1",
		`mkdir -p "/data/$$d"`,
		`chown -h 0:0 "/data/$$d"`,
		`chmod 0755 "/data/$$d"`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("artex-data-init script is missing %q:\n%s", want, script)
		}
	}
	// A single $ would be interpolated by Compose and leave the loop on /data/.
	if strings.Contains(strings.ReplaceAll(script, "$$", ""), "$") {
		t.Fatalf("artex-data-init script has an unescaped $:\n%s", script)
	}

	// The socket mount comes from the base file.
	wantMounts := []any{
		map[string]any{"type": "volume", "source": "data", "target": "/app/data/tasks", "volume": map[string]any{"subpath": "tasks"}},
		map[string]any{"type": "volume", "source": "data", "target": "/app/data/egress-audit", "volume": map[string]any{"subpath": "egress-audit"}},
	}
	if !reflect.DeepEqual(runner.Volumes, wantMounts) {
		t.Fatalf("artex-runner volumes = %v, want exactly %v", runner.Volumes, wantMounts)
	}
	if got := runner.DependsOn["artex-data-init"].Condition; got != "service_completed_successfully" {
		t.Fatalf("artex-runner depends_on artex-data-init = %q", got)
	}
	for _, key := range []string{"ARTEX_HOST_WORKSPACE_ROOT", "ARTEX_HOST_AUDIT_ROOT", "ARTEX_HOST_KEYS_ROOT"} {
		if !strings.Contains(runner.Environment[key], "${COMPOSE_PROJECT_NAME:?") {
			t.Fatalf("artex-runner %s = %q, must fail without a project name", key, runner.Environment[key])
		}
	}
	if got, ok := runner.Environment["ARTEX_TASK_EXTRA_HOSTS"]; ok {
		t.Fatalf("the Desktop overlay must not set ARTEX_TASK_EXTRA_HOSTS, got %q", got)
	}
}

// Anything more in the OrbStack file would override the hardened Desktop setup.
func TestComposeOrbStackOverlayOnlyAddsExtraHosts(t *testing.T) {
	raw, err := os.ReadFile("../docker-compose.orbstack.yml")
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"services": map[string]any{"artex-runner": map[string]any{"environment": map[string]any{
		"ARTEX_TASK_EXTRA_HOSTS": "${ARTEX_TASK_EXTRA_HOSTS:-host.docker.internal:host-gateway}",
	}}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("docker-compose.orbstack.yml = %v, want only the extra hosts", got)
	}
}

func TestComposeForwardsDNSResolvers(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml"} {
		env := readComposeServices(t, file, "artex")["artex"].Environment
		if got := env["ARTEX_DNS_RESOLVERS"]; got != "${ARTEX_DNS_RESOLVERS:-}" {
			t.Fatalf("%s: artex ARTEX_DNS_RESOLVERS = %q", file, got)
		}
	}
}

func TestComposeDesktopRendered(t *testing.T) {
	const project = "artexdesktoptest"
	const volumes = "/var/lib/docker/volumes/" + project
	for _, tc := range []struct {
		name       string
		files      []string
		extraHosts string
	}{
		{"base", []string{"../docker-compose.yml", "../docker-compose.desktop.yml"}, ""},
		{"ghcr", []string{"../docker-compose.ghcr.yml", "../docker-compose.desktop.yml"}, ""},
		{"orbstack", []string{"../docker-compose.yml", "../docker-compose.desktop.yml", "../docker-compose.orbstack.yml"}, "host.docker.internal:host-gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Empty values neutralise whatever the caller's shell exports.
			cfg := renderComposeFiles(t, tc.files,
				"COMPOSE_PROJECT_NAME="+project,
				"ARTEX_HOST_WORKSPACE_ROOT=",
				"ARTEX_HOST_AUDIT_ROOT=",
				"ARTEX_HOST_KEYS_ROOT=",
				"ARTEX_TASK_EXTRA_HOSTS=",
				"ARTEX_DNS_RESOLVERS=off",
			)
			assertRunnerSocket(t, cfg, "/var/run/docker.sock")
			if _, ok := cfg.Services["artex-data-init"]; !ok {
				t.Fatal("compose has no artex-data-init service")
			}
			runner := cfg.Services["artex-runner"]
			var mounts []string
			for _, v := range runner.Volumes {
				kind, _ := v["type"].(string)
				source, _ := v["source"].(string)
				target, _ := v["target"].(string)
				options, _ := v["volume"].(map[string]any)
				subpath, _ := options["subpath"].(string)
				mounts = append(mounts, kind+" "+source+" "+subpath+" -> "+target)
			}
			slices.Sort(mounts)
			want := []string{
				"bind /var/run/docker.sock  -> /var/run/docker.sock",
				"volume data egress-audit -> /app/data/egress-audit",
				"volume data tasks -> /app/data/tasks",
			}
			if !slices.Equal(mounts, want) {
				t.Fatalf("artex-runner mounts = %q, want exactly %q", mounts, want)
			}
			for key, value := range map[string]string{
				"ARTEX_HOST_WORKSPACE_ROOT": volumes + "_data/_data/tasks",
				"ARTEX_HOST_AUDIT_ROOT":     volumes + "_data/_data/egress-audit",
				"ARTEX_HOST_KEYS_ROOT":      volumes + "_keys/_data",
				"ARTEX_TASK_EXTRA_HOSTS":    tc.extraHosts,
			} {
				if got := runner.Environment[key]; got != value {
					t.Fatalf("artex-runner %s = %q, want %q", key, got, value)
				}
			}
			if got := cfg.Services["artex"].Environment["ARTEX_DNS_RESOLVERS"]; got != "off" {
				t.Fatalf("artex ARTEX_DNS_RESOLVERS = %q, want off", got)
			}
		})
	}
}
