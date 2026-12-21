package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	marketplaceName = "armis-appsec-mcp"
	pluginName      = "armis-appsec"
)

// ErrClaudeNotInstalled is returned by Install when ~/.claude does not exist.
var ErrClaudeNotInstalled = errors.New("Claude Code is not installed") //nolint:staticcheck // proper noun

// ClaudeInstaller installs the Armis AppSec MCP plugin for Claude Code.
type ClaudeInstaller struct {
	claudeDir string
	plugin    *PluginInstaller
	force     bool
	// alreadyCurrent is set by Install when the pinned release was already
	// in place and nothing was downloaded.
	alreadyCurrent bool
	// hooksOn and hooksErr record how the last Install left the plugin's hooks.
	hooksOn  bool
	hooksErr error
}

// NewClaudeInstaller creates an installer with the default Claude directory.
func NewClaudeInstaller() (*ClaudeInstaller, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("cannot determine home directory: %w", err)
	}
	return &ClaudeInstaller{
		claudeDir: filepath.Join(home, ".claude"),
		plugin:    newPluginInstaller(),
	}, nil
}

// InstalledVersion returns the version that was installed (available after Install).
func (ci *ClaudeInstaller) InstalledVersion() string {
	return ci.plugin.InstalledVersion()
}

// AlreadyCurrent reports whether the last Install found the pinned release
// already in place and skipped the download.
func (ci *ClaudeInstaller) AlreadyCurrent() bool { return ci.alreadyCurrent }

// SetForce makes Install reinstall even when the pinned version is already in place.
func (ci *ClaudeInstaller) SetForce(force bool) { ci.force = force }

// Hooks reports whether the last Install left the plugin's Claude Code hooks
// on, and the error from switching them, if any. A failed switch does not
// fail Install: the MCP server works either way.
func (ci *ClaudeInstaller) Hooks() (on bool, err error) { return ci.hooksOn, ci.hooksErr }

// applyAgentHooks brings the plugin's hooks in line with the agent hooks setting.
func (ci *ClaudeInstaller) applyAgentHooks() {
	ci.hooksOn = AgentHooksEnabled(ReadManifest(defaultPluginDir()))
	ci.hooksErr = SetClaudePluginHooks(ci.pluginCacheDir(), ci.hooksOn)
}

// SetClaudePluginHooks turns the hooks of the Claude Code plugin in pluginDir
// on or off. Claude Code loads a plugin's hooks from hooks/hooks.json, so off
// parks that file as hooks/hooks.json.off; the user's own hooks and other
// plugins are left alone.
func SetClaudePluginHooks(pluginDir string, on bool) error {
	active := filepath.Join(pluginDir, "hooks", "hooks.json")
	parked := active + ".off"
	if !on {
		if err := os.Rename(active, parked); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("turning off the Claude Code plugin hooks: %w", err)
		}
		return nil
	}
	// A fresh download brings hooks.json back, which leaves a stale parked copy.
	if _, err := os.Stat(active); err == nil {
		if err := os.Remove(parked); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("removing %s: %w", parked, err)
		}
		return nil
	}
	if err := os.Rename(parked, active); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("turning on the Claude Code plugin hooks: %w", err)
	}
	return nil
}

// alreadyAtPin reports whether the pinned release is installed and usable, so
// Install can skip the download, the venv rebuild and the registry rewrites.
func (ci *ClaudeInstaller) alreadyAtPin() bool {
	pin := ci.plugin.pin
	if ci.force || pin == "" || ci.GetInstalledVersion() != pin {
		return false
	}
	return isExecutableFile(venvPython(ci.pluginCacheDir()))
}

// Install downloads and installs the MCP plugin for Claude Code.
func (ci *ClaudeInstaller) Install() error {
	// armis:ignore cwe:253 reason:intentionally checks only IsNotExist; other stat errors are irrelevant to user-facing message
	if _, err := os.Stat(ci.claudeDir); os.IsNotExist(err) {
		return fmt.Errorf("%w: Claude Code directory not found at %s", ErrClaudeNotInstalled, ci.claudeDir)
	}

	pluginDir := ci.pluginCacheDir()

	ci.alreadyCurrent = ci.alreadyAtPin()
	if ci.alreadyCurrent {
		ci.plugin.installedVersion = ci.plugin.pin
		// armis:ignore cwe:522 reason:env file written with 0600 permissions; credentials sourced from caller's environment variables
		if err := writeEnvFromEnvironment(ci.EnvFilePath()); err != nil {
			return fmt.Errorf("failed to write credentials: %w", err)
		}
		ci.applyAgentHooks()
		return nil
	}

	if err := ci.plugin.FetchAndInstall(pluginDir); err != nil {
		return err
	}

	if err := ci.registerMarketplace(pluginDir); err != nil {
		return fmt.Errorf("failed to register marketplace: %w", err)
	}

	if err := ci.registerPlugin(pluginDir); err != nil {
		return fmt.Errorf("failed to register plugin: %w", err)
	}

	if err := ci.enablePlugin(); err != nil {
		return fmt.Errorf("failed to enable plugin: %w", err)
	}

	// armis:ignore cwe:522 reason:env file written with 0600 permissions; credentials sourced from caller's environment variables
	if err := writeEnvFromEnvironment(ci.EnvFilePath()); err != nil {
		return fmt.Errorf("failed to write credentials: %w", err)
	}

	ci.applyAgentHooks()
	return nil
}

func (ci *ClaudeInstaller) pluginCacheDir() string {
	return filepath.Join(ci.claudeDir, "plugins", "cache", marketplaceName, pluginName, "latest")
}

// PluginCacheDir returns the Claude Code plugin cache directory (for manifest recording).
func (ci *ClaudeInstaller) PluginCacheDir() string {
	return ci.pluginCacheDir()
}

// EnvFilePath returns the path to the plugin's .env file.
func (ci *ClaudeInstaller) EnvFilePath() string {
	return filepath.Join(ci.pluginCacheDir(), ".env")
}

// GetInstalledVersion reads the installed plugin version from the registry.
func (ci *ClaudeInstaller) GetInstalledVersion() string {
	instFile := filepath.Join(ci.claudeDir, "plugins", "installed_plugins.json")
	// armis:ignore cwe:770 reason:reads bounded JSON config file from user's ~/.claude dir; not unbounded input
	b, err := os.ReadFile(filepath.Clean(instFile))
	if err != nil {
		return ""
	}
	var data map[string]interface{}
	if err := json.Unmarshal(b, &data); err != nil {
		return ""
	}
	plugins, ok := data["plugins"].(map[string]interface{})
	if !ok {
		return ""
	}
	key := pluginName + "@" + marketplaceName
	entries, ok := plugins[key].([]interface{})
	if !ok || len(entries) == 0 {
		return ""
	}
	entry, ok := entries[0].(map[string]interface{})
	if !ok {
		return ""
	}
	v, _ := entry["version"].(string)
	if v == "latest" {
		return ""
	}
	return v
}

// HasCredentials reports whether the plugin's .env holds both client
// credentials.
func (ci *ClaudeInstaller) HasCredentials() bool {
	return EnvFileHasCredentials(ci.EnvFilePath())
}

func (ci *ClaudeInstaller) registerMarketplace(pluginDir string) error {
	return registerDirectoryMarketplace(ci.claudeDir, marketplaceName, pluginDir)
}

func (ci *ClaudeInstaller) registerPlugin(pluginDir string) error {
	key := pluginName + "@" + marketplaceName
	return registerInstalledPlugin(ci.claudeDir, key, pluginDir, ci.plugin.InstalledVersion())
}

func (ci *ClaudeInstaller) enablePlugin() error {
	key := pluginName + "@" + marketplaceName
	return enableInstalledPlugin(ci.claudeDir, key)
}
