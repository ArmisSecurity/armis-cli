package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func isolateAgentHooks(t *testing.T) string {
	t.Helper()
	pluginDir := isolatePin(t)
	t.Setenv(EnvAgentHooks, "")
	if err := SetAgentHooks(""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetAgentHooks("") })
	return pluginDir
}

func TestNormalizeAgentHooks(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "", want: ""},
		{in: "on", want: "on"},
		{in: " OFF ", want: "off"},
		{in: "false", wantErr: true},
		{in: "0", wantErr: true},
	}
	for _, tt := range tests {
		got, err := NormalizeAgentHooks(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("NormalizeAgentHooks(%q) = %q, %v; want %q, error %v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestAgentHooksEnabledPrecedence(t *testing.T) {
	isolateAgentHooks(t)
	off := &Manifest{AgentHooks: AgentHooksOff}

	if !AgentHooksEnabled(nil) || !AgentHooksEnabled(&Manifest{}) {
		t.Error("hooks must default to on")
	}
	if AgentHooksEnabled(off) {
		t.Error("a saved off must be kept when nothing is requested")
	}

	t.Setenv(EnvAgentHooks, "on")
	if !AgentHooksEnabled(off) {
		t.Error("ARMIS_AGENT_HOOKS=on must win over the saved choice")
	}

	if err := SetAgentHooks("off"); err != nil {
		t.Fatal(err)
	}
	if AgentHooksEnabled(nil) {
		t.Error("the flag must win over ARMIS_AGENT_HOOKS")
	}
}

func TestSetAgentHooksRejectsInvalid(t *testing.T) {
	isolateAgentHooks(t)
	if err := SetAgentHooks("disabled"); err == nil {
		t.Error("expected an error")
	}
	t.Setenv(EnvAgentHooks, "nope")
	if err := ValidateAgentHooksEnv(); err == nil {
		t.Error("expected an error for an invalid ARMIS_AGENT_HOOKS")
	}
}

func TestWriteManifestPersistsAndClearsAgentHooks(t *testing.T) {
	pluginDir := isolateAgentHooks(t)

	if err := SetAgentHooks("off"); err != nil {
		t.Fatal(err)
	}
	if err := WriteManifest(NewManifest(pluginDir, "1.4.2")); err != nil {
		t.Fatal(err)
	}
	if got := ReadManifest(pluginDir).AgentHooks; got != AgentHooksOff {
		t.Fatalf("persisted agent hooks = %q, want off", got)
	}

	// A later invocation that asks for nothing keeps the saved choice.
	if err := SetAgentHooks(""); err != nil {
		t.Fatal(err)
	}
	if err := WriteManifest(ReadManifest(pluginDir)); err != nil {
		t.Fatal(err)
	}
	if got := ReadManifest(pluginDir).AgentHooks; got != AgentHooksOff {
		t.Errorf("agent hooks after plain rewrite = %q, want off", got)
	}

	if err := SetAgentHooks("on"); err != nil {
		t.Fatal(err)
	}
	if err := WriteManifest(ReadManifest(pluginDir)); err != nil {
		t.Fatal(err)
	}
	if got := ReadManifest(pluginDir).AgentHooks; got != "" {
		t.Errorf("agent hooks after on = %q, want cleared", got)
	}
}

func TestRemoveNativeHookLeavesConfigWithoutArmisEntriesUntouched(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "hooks.json")
	hookConfigPathOverrides = map[HookClientID]string{HookClientCursor: configPath, HookClientCodex: configPath}
	defer func() { hookConfigPathOverrides = nil }()

	original := "{\n    \"version\": 1,\n    \"hooks\": {\"preToolUse\": [{\"command\": \"other-tool\"}]}\n}\n"
	for _, id := range []HookClientID{HookClientCursor, HookClientCodex} {
		if err := os.WriteFile(configPath, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
		hc, _ := HookClientByID(id)
		if err := RemoveNativeHook(hc); err != nil {
			t.Fatalf("%s: RemoveNativeHook() error = %v", id, err)
		}
		got, err := os.ReadFile(filepath.Clean(configPath))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != original {
			t.Errorf("%s: config was rewritten:\n%s", id, got)
		}
	}
}

func TestRemoveNativeHookKeepsTheUsersHooks(t *testing.T) {
	for _, id := range []HookClientID{HookClientCursor, HookClientCodex} {
		t.Run(string(id), func(t *testing.T) {
			configPath := filepath.Join(t.TempDir(), "hooks.json")
			hookConfigPathOverrides = map[HookClientID]string{id: configPath}
			defer func() { hookConfigPathOverrides = nil }()
			hc, _ := HookClientByID(id)
			if err := InstallNativeHook(hc, setupFakePluginDir(t, hc.AdapterPy)); err != nil {
				t.Fatal(err)
			}

			data := readTestJSON(t, configPath)
			hooks, _ := data["hooks"].(map[string]interface{})
			for event, entries := range hooks {
				arr, _ := entries.([]interface{})
				hooks[event] = append(arr, map[string]interface{}{"command": "/usr/local/bin/my-own-hook " + event})
			}
			hooks["afterFileEdit"] = []interface{}{map[string]interface{}{"command": "prettier --write"}}
			if err := writeJSONAtomic(configPath, data); err != nil {
				t.Fatal(err)
			}

			if err := RemoveNativeHook(hc); err != nil {
				t.Fatalf("RemoveNativeHook() error = %v", err)
			}

			after := readTestJSON(t, configPath)
			left, _ := after["hooks"].(map[string]interface{})
			for event := range hooks {
				arr, _ := left[event].([]interface{})
				if len(arr) != 1 || isArmisHookJSON(arr[0]) {
					t.Errorf("%s = %v, want only the user's own hook", event, left[event])
				}
			}
		})
	}
}

func TestSetClaudePluginHooks(t *testing.T) {
	pluginDir := t.TempDir()
	hooksDir := filepath.Join(pluginDir, "hooks")
	active := filepath.Join(hooksDir, "hooks.json")
	parked := active + ".off"
	adapter := filepath.Join(hooksDir, "pre_commit_scan.py")
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(path string) bool {
		_, err := os.Stat(path)
		return err == nil
	}

	if err := SetClaudePluginHooks(pluginDir, false); err != nil {
		t.Fatalf("off with no hooks file: %v", err)
	}
	if err := SetClaudePluginHooks(pluginDir, true); err != nil {
		t.Fatalf("on with no hooks file: %v", err)
	}

	write(active, `{"hooks":{}}`)
	write(adapter, "#")
	if err := SetClaudePluginHooks(pluginDir, false); err != nil {
		t.Fatal(err)
	}
	if exists(active) || !exists(parked) || !exists(adapter) {
		t.Fatalf("off: active %v, parked %v, adapter %v; want only parked and adapter", exists(active), exists(parked), exists(adapter))
	}
	if err := SetClaudePluginHooks(pluginDir, false); err != nil {
		t.Fatalf("off twice: %v", err)
	}

	if err := SetClaudePluginHooks(pluginDir, true); err != nil {
		t.Fatal(err)
	}
	if !exists(active) || exists(parked) {
		t.Fatalf("on: active %v, parked %v; want only active", exists(active), exists(parked))
	}

	// A fresh download while off leaves both files; on drops the stale copy.
	write(parked, `{"old":true}`)
	if err := SetClaudePluginHooks(pluginDir, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Clean(active)); string(got) != `{"hooks":{}}` || exists(parked) {
		t.Errorf("on after a fresh download: active = %s, parked %v", got, exists(parked))
	}
}

func TestClaudeInstallAtPinAppliesAgentHooksOff(t *testing.T) {
	isolateAgentHooks(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	claudeDir := filepath.Join(home, ".claude")
	ci := &ClaudeInstaller{claudeDir: claudeDir, plugin: &PluginInstaller{pin: "1.4.2"}}
	if err := registerInstalledPlugin(claudeDir, pluginName+"@"+marketplaceName, ci.pluginCacheDir(), "1.4.2"); err != nil {
		t.Fatal(err)
	}
	py := venvPython(ci.pluginCacheDir())
	files := map[string]string{
		py: "#!/bin/sh\n",
		filepath.Join(ci.pluginCacheDir(), "hooks", "hooks.json"):                         `{"hooks":{}}`,
		filepath.Join(claudeDir, "settings.json"):                                         `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-hook"}]}]}}`,
		filepath.Join(claudeDir, "plugins", "cache", "other", "x", "hooks", "hooks.json"): `{"hooks":{}}`,
	}
	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil { //nolint:gosec // the venv stub must be executable
			t.Fatal(err)
		}
	}
	if !ci.alreadyAtPin() {
		t.Skip("venv interpreter is not recognised as executable on this platform")
	}

	if err := SetAgentHooks("off"); err != nil {
		t.Fatal(err)
	}
	if err := ci.Install(); err != nil {
		t.Fatalf("Install() = %v", err)
	}
	if on, hooksErr := ci.Hooks(); on || hooksErr != nil {
		t.Fatalf("Hooks() = %v, %v; want off, nil", on, hooksErr)
	}
	if _, err := os.Stat(filepath.Join(ci.pluginCacheDir(), "hooks", "hooks.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the plugin's hooks.json must be parked, stat err = %v", err)
	}
	for path, content := range files {
		if strings.HasPrefix(path, ci.pluginCacheDir()) {
			continue
		}
		if got, _ := os.ReadFile(filepath.Clean(path)); string(got) != content {
			t.Errorf("%s changed:\n%s", path, got)
		}
	}
}
