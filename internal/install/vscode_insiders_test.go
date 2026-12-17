package install

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVSCodeInsidersConfigPath(t *testing.T) {
	e, ok := EditorByID(EditorVSCodeInsiders)
	if !ok {
		t.Fatal("vscode-insiders is not a known editor")
	}
	if e.Name != "VS Code Insiders" {
		t.Errorf("Name = %q", e.Name)
	}
	p := e.ConfigPath()
	if p == "" {
		t.Skip("no app data directory on this platform")
	}
	if got := filepath.Base(filepath.Dir(filepath.Dir(p))); got != "Code - Insiders" {
		t.Errorf("config path %q is not under Code - Insiders", p)
	}
	stable, _ := EditorByID(EditorVSCode)
	if p == stable.ConfigPath() {
		t.Error("Insiders must not share VS Code's mcp.json")
	}
	if ConfigFormat(EditorVSCodeInsiders) != configFormatVSCode {
		t.Errorf("format = %q, want %q", ConfigFormat(EditorVSCodeInsiders), configFormatVSCode)
	}
}

func TestVSCodeInsidersRegisterAndDeregister(t *testing.T) {
	configFile := filepath.Join(t.TempDir(), "Code - Insiders", "User", "mcp.json")
	if err := os.MkdirAll(filepath.Dir(configFile), 0o750); err != nil {
		t.Fatal(err)
	}
	mustWriteJSON(t, configFile, map[string]interface{}{
		"servers": map[string]interface{}{"other": map[string]interface{}{"command": "x"}},
	})
	configPathOverrides = map[EditorID]string{EditorVSCodeInsiders: configFile}
	defer func() { configPathOverrides = nil }()

	e, _ := EditorByID(EditorVSCodeInsiders)
	if !e.IsDetected() {
		t.Fatal("Insiders must be detected from its User directory")
	}
	if err := e.Register(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	servers, _ := readTestJSON(t, configFile)["servers"].(map[string]interface{})
	entry, _ := servers[mcpServerName].(map[string]interface{})
	if entry["type"] != "stdio" || servers["other"] == nil {
		t.Fatalf("servers = %v, want armis-appsec in VS Code's format next to the user's server", servers)
	}
	if has, err := hasArmisEntry(EditorVSCodeInsiders, configFile); err != nil || !has {
		t.Fatalf("hasArmisEntry = %v, %v", has, err)
	}

	if err := deregisterEditor(EditorVSCodeInsiders, configFile); err != nil {
		t.Fatal(err)
	}
	servers, _ = readTestJSON(t, configFile)["servers"].(map[string]interface{})
	if servers[mcpServerName] != nil || servers["other"] == nil {
		t.Errorf("after deregister servers = %v, want only the user's server", servers)
	}
}
