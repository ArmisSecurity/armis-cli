package install

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Hashes reported by Codex CLI 0.179.0 (app-server hooks/list) for these two
// handlers.
const (
	testCodexHookCommand   = `'/x/.venv/bin/python' '/x/hooks/codex_pre_tool.py'`
	testCodexShellHookHash = "sha256:efe1716aee4d0e0e9f31b127493a013bee9d8595900f34f6de7d4da9eabbffd4"
	testCodexWriteHookHash = "sha256:299a170777a421f7a80b7f89281d4a288b12c9ec117a0b053f4ab56e459523ea"
)

func testCodexHooksFile() map[string]interface{} {
	handler := func(timeout int) []interface{} {
		return []interface{}{map[string]interface{}{"type": "command", "command": testCodexHookCommand, "timeout": timeout}}
	}
	return map[string]interface{}{
		"hooks": map[string]interface{}{
			"PreToolUse": []interface{}{
				map[string]interface{}{"matcher": "Bash", "hooks": handler(120)},
				map[string]interface{}{"matcher": "write_file|apply_patch|edit_file", "hooks": handler(5)},
			},
		},
	}
}

func TestCodexCommandHookHashMatchesCodex(t *testing.T) {
	groups := testCodexHooksFile()["hooks"].(map[string]interface{})["PreToolUse"].([]interface{})
	for i, want := range []string{testCodexShellHookHash, testCodexWriteHookHash} {
		group := groups[i].(map[string]interface{})
		handler := group["hooks"].([]interface{})[0].(map[string]interface{})
		if got := codexCommandHookHash(group["matcher"].(string), handler); got != want {
			t.Errorf("group %d hash = %s, want %s", i, got, want)
		}
	}
}

func TestCodexArmisHookTrust(t *testing.T) {
	setup := func(t *testing.T, config string) (string, string) {
		t.Helper()
		dir := t.TempDir()
		hooksPath := filepath.Join(dir, "hooks.json")
		writeTestJSON(t, hooksPath, testCodexHooksFile())
		configPath := filepath.Join(dir, "config.toml")
		if config != "" {
			resolved, err := filepath.EvalSymlinks(hooksPath)
			if err != nil {
				t.Fatal(err)
			}
			config = withHooksPath(config, resolved)
			if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return hooksPath, configPath
	}

	tests := []struct {
		name   string
		config string
		want   []codexHookTrust
	}{
		{
			name: "no config.toml",
			want: []codexHookTrust{codexHookUntrusted, codexHookUntrusted},
		},
		{
			name: "both trusted",
			config: `[hooks.state."HOOKS:pre_tool_use:0:0"]
trusted_hash = "` + testCodexShellHookHash + `"
[hooks.state."HOOKS:pre_tool_use:1:0"]
trusted_hash = "` + testCodexWriteHookHash + `"
`,
			want: []codexHookTrust{codexHookTrusted, codexHookTrusted},
		},
		{
			name: "shell hook approved before the matcher changed",
			config: `[hooks.state."HOOKS:pre_tool_use:0:0"]
trusted_hash = "sha256:old"
[hooks.state."HOOKS:pre_tool_use:1:0"]
trusted_hash = "` + testCodexWriteHookHash + `"
`,
			want: []codexHookTrust{codexHookModified, codexHookTrusted},
		},
		{
			name: "turned off in Codex",
			config: `[hooks.state."HOOKS:pre_tool_use:0:0"]
enabled = false
trusted_hash = "` + testCodexShellHookHash + `"
`,
			want: []codexHookTrust{codexHookDisabled, codexHookUntrusted},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hooksPath, configPath := setup(t, tt.config)
			got, gatesShell, err := codexArmisHookTrust(hooksPath, configPath)
			if err != nil {
				t.Fatalf("codexArmisHookTrust() error = %v", err)
			}
			if !gatesShell {
				t.Error("gatesShell = false, want true for the Bash matcher")
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("codexArmisHookTrust() = %v, want %v", got, tt.want)
			}
		})
	}

	t.Run("no Armis handlers", func(t *testing.T) {
		dir := t.TempDir()
		hooksPath := filepath.Join(dir, "hooks.json")
		writeTestJSON(t, hooksPath, map[string]interface{}{
			"hooks": map[string]interface{}{"PreToolUse": []interface{}{
				map[string]interface{}{"matcher": "Bash", "hooks": []interface{}{
					map[string]interface{}{"type": "command", "command": "echo hi"},
				}},
			}},
		})
		got, gatesShell, err := codexArmisHookTrust(hooksPath, filepath.Join(dir, "config.toml"))
		if err != nil || got != nil || gatesShell {
			t.Errorf("codexArmisHookTrust() = %v, %v, %v; want nil, false, nil", got, gatesShell, err)
		}
	})
}

// runCodexHookCheck runs the doctor check on hooksFile and config, in which HOOKS
// stands for the hooks.json path.
func runCodexHookCheck(t *testing.T, hooksFile map[string]interface{}, config string) []DoctorCheck {
	t.Helper()
	dir := t.TempDir()
	hooksPath := filepath.Join(dir, "hooks.json")
	writeTestJSON(t, hooksPath, hooksFile)
	configPath := filepath.Join(dir, "config.toml")
	resolved, _ := filepath.EvalSymlinks(hooksPath)
	if err := os.WriteFile(configPath, []byte(withHooksPath(config, resolved)), 0o600); err != nil {
		t.Fatal(err)
	}
	hookConfigPathOverrides = map[HookClientID]string{HookClientCodex: hooksPath}
	codexConfigPathOverride = configPath
	defer func() { hookConfigPathOverrides = nil; codexConfigPathOverride = "" }()
	report := &DoctorReport{}
	checkCodexHookTrust(report)
	return report.Checks
}

func TestCheckCodexHookTrust(t *testing.T) {
	run := func(t *testing.T, config string) []DoctorCheck {
		t.Helper()
		return runCodexHookCheck(t, testCodexHooksFile(), config)
	}

	t.Run("untrusted is a pinned info check", func(t *testing.T) {
		checks := run(t, "")
		if len(checks) != 1 || checks[0].Status != StatusInfo || !checks[0].Pinned || checks[0].Remediation == "" {
			t.Fatalf("checks = %+v, want one pinned info check with a hint", checks)
		}
	})

	t.Run("trusted is ok", func(t *testing.T) {
		checks := run(t, `[hooks.state."HOOKS:pre_tool_use:0:0"]
trusted_hash = "`+testCodexShellHookHash+`"
[hooks.state."HOOKS:pre_tool_use:1:0"]
trusted_hash = "`+testCodexWriteHookHash+`"
`)
		if len(checks) != 1 || checks[0].Status != StatusOK {
			t.Fatalf("checks = %+v, want one ok check", checks)
		}
	})

	t.Run("disabled is a warning", func(t *testing.T) {
		checks := run(t, `[hooks.state."HOOKS:pre_tool_use:0:0"]
enabled = false
`)
		if len(checks) != 1 || checks[0].Status != StatusWarn {
			t.Fatalf("checks = %+v, want one warn check", checks)
		}
	})
}

// Releases up to v1.30.0 wrote the matcher "shell", which Codex never matches,
// so approving that hook does not make the commit gate run.
func TestCheckCodexHookTrustOutdatedMatcher(t *testing.T) {
	for _, approved := range []bool{true, false} {
		t.Run(fmt.Sprintf("approved=%v", approved), func(t *testing.T) {
			hooksFile := testCodexHooksFile()
			groups := hooksFile["hooks"].(map[string]interface{})["PreToolUse"].([]interface{})
			groups[0].(map[string]interface{})["matcher"] = "shell"

			var config string
			if approved {
				for i, rawGroup := range groups {
					group := rawGroup.(map[string]interface{})
					handler := group["hooks"].([]interface{})[0].(map[string]interface{})
					config += fmt.Sprintf("[hooks.state.\"HOOKS:pre_tool_use:%d:0\"]\ntrusted_hash = %q\n",
						i, codexCommandHookHash(group["matcher"].(string), handler))
				}
			}
			checks := runCodexHookCheck(t, hooksFile, config)
			if len(checks) != 1 || checks[0].Status != StatusWarn ||
				!strings.Contains(checks[0].Remediation, "armis-cli install") {
				t.Fatalf("checks = %+v, want one warn check that says to reinstall", checks)
			}
		})
	}
}

func TestCodexMatcherMatches(t *testing.T) {
	tests := []struct {
		matcher string
		want    bool
	}{
		{"", true},
		{"*", true},
		{"Bash", true},
		{"apply_patch|Bash", true},
		{"^Bash$", true},
		{"Ba.*", true},
		{"shell", false},
		{"Bas", false},
		{"bash", false},
		{"write_file|apply_patch|edit_file", false},
		{"^shell$", false},
		{"Bash(", false},
	}
	for _, tt := range tests {
		if got := codexMatcherMatches(tt.matcher, codexShellToolName); got != tt.want {
			t.Errorf("codexMatcherMatches(%q) = %v, want %v", tt.matcher, got, tt.want)
		}
	}
}

// withHooksPath puts hooksPath, escaped for a TOML basic string, where config says HOOKS.
func withHooksPath(config, hooksPath string) string {
	return strings.ReplaceAll(config, "HOOKS", strings.ReplaceAll(hooksPath, `\`, `\\`))
}
