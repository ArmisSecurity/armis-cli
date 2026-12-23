package install

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
)

type codexHookTrust string

const (
	codexHookTrusted   codexHookTrust = "trusted"
	codexHookUntrusted codexHookTrust = "untrusted"
	codexHookModified  codexHookTrust = "modified"
	codexHookDisabled  codexHookTrust = "disabled"
)

// codexDefaultHookTimeoutSec is the timeout Codex assumes for a command hook
// that sets none; it is part of the hashed identity.
const codexDefaultHookTimeoutSec = 600

const codexPreToolUseKeyLabel = "pre_tool_use"

// codexShellToolName is the tool name Codex gives hooks for every shell tool.
const codexShellToolName = "Bash"

var codexExactMatcher = regexp.MustCompile(`^[A-Za-z0-9_|]+$`)

type codexHookState struct {
	Enabled     *bool  `toml:"enabled"`
	TrustedHash string `toml:"trusted_hash"`
}

type codexConfigHookStates struct {
	Hooks struct {
		State map[string]codexHookState `toml:"state"`
	} `toml:"hooks"`
}

// codexArmisHookTrust reports how Codex treats each Armis PreToolUse handler
// in hooksPath, given the hook states saved in configPath. Codex skips a user
// hook until the user approves its current definition; the approval is the
// definition's hash, saved under [hooks.state."<hooks.json>:<event>:<group>:<handler>"].
// trust is nil when hooksPath has no Armis handler. gatesShell reports whether
// any of them matches the shell tool; without one the commit gate never runs,
// approved or not.
func codexArmisHookTrust(hooksPath, configPath string) (trust []codexHookTrust, gatesShell bool, err error) {
	hooksFile, err := readJSONFileAsMapSafe(hooksPath)
	if err != nil {
		return nil, false, err
	}
	hooks, _ := hooksFile["hooks"].(map[string]interface{})
	groups, _ := hooks["PreToolUse"].([]interface{})

	var states codexConfigHookStates
	if content, err := readBoundedConfigFile(configPath); err == nil {
		if _, err := toml.Decode(string(content), &states); err != nil {
			return nil, false, fmt.Errorf("parse %s: %w", configPath, err)
		}
	}

	for g, rawGroup := range groups {
		group, _ := rawGroup.(map[string]interface{})
		matcher, _ := group[jsonKeyMatcher].(string)
		handlers, _ := group[jsonKeyHooks].([]interface{})
		for h, rawHandler := range handlers {
			handler, _ := rawHandler.(map[string]interface{})
			if !isArmisHookJSON(handler) {
				continue
			}
			gatesShell = gatesShell || codexMatcherMatches(matcher, codexShellToolName)
			state, ok := findCodexHookState(states.Hooks.State, hooksPath, g, h)
			switch {
			case ok && state.Enabled != nil && !*state.Enabled:
				trust = append(trust, codexHookDisabled)
			case !ok || state.TrustedHash == "":
				trust = append(trust, codexHookUntrusted)
			case state.TrustedHash == codexCommandHookHash(matcher, handler):
				trust = append(trust, codexHookTrusted)
			default:
				trust = append(trust, codexHookModified)
			}
		}
	}
	return trust, gatesShell, nil
}

// codexMatcherMatches applies Codex's matcher rules: empty or "*" matches every
// tool, a plain name or "a|b" list matches exactly, anything else is a regex.
// Codex drops a hook whose regex is invalid.
func codexMatcherMatches(matcher, tool string) bool {
	if matcher == "" || matcher == "*" {
		return true
	}
	if codexExactMatcher.MatchString(matcher) {
		return slices.Contains(strings.Split(matcher, "|"), tool)
	}
	re, err := regexp.Compile(matcher)
	return err == nil && re.MatchString(tool)
}

// findCodexHookState looks up the state Codex saved for one handler. Codex
// keys it by the resolved hooks.json path, which can differ in spelling from
// ours (symlinked dirs, drive-letter case, the \\?\ prefix on Windows).
func findCodexHookState(states map[string]codexHookState, hooksPath string, group, handler int) (codexHookState, bool) {
	suffix := ":" + codexPreToolUseKeyLabel + ":" + strconv.Itoa(group) + ":" + strconv.Itoa(handler)
	want := canonicalCodexPath(hooksPath)
	for key, state := range states {
		if p, ok := strings.CutSuffix(key, suffix); ok && canonicalCodexPath(p) == want {
			return state, true
		}
	}
	return codexHookState{}, false
}

func canonicalCodexPath(p string) string {
	p = strings.TrimPrefix(p, `\\?\`)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	p = filepath.Clean(p)
	if runtime.GOOS == osWindows {
		p = strings.ToLower(p)
	}
	return p
}

// codexCommandHookHash reproduces Codex's trust hash for a PreToolUse command
// handler: SHA-256 of the compact, key-sorted JSON of the normalized
// definition. It covers the fields armis-cli writes plus the optional ones
// Codex hashes as given.
func codexCommandHookHash(matcher string, handler map[string]interface{}) string {
	normalized := map[string]interface{}{
		jsonKeyType:    jsonTypeCommand,
		jsonKeyCommand: handler[jsonKeyCommand],
		jsonKeyTimeout: codexHookTimeout(handler[jsonKeyTimeout]),
		"async":        handler["async"] == true,
	}
	if msg, ok := handler["statusMessage"].(string); ok {
		normalized["statusMessage"] = msg
	}
	identity := map[string]interface{}{
		"event_name": codexPreToolUseKeyLabel,
		jsonKeyHooks: []interface{}{normalized},
	}
	if matcher != "" {
		identity[jsonKeyMatcher] = matcher
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(identity)
	sum := sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func codexHookTimeout(v interface{}) int64 {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case int:
		f = float64(n)
	default:
		return codexDefaultHookTimeoutSec
	}
	if f < 0 {
		return codexDefaultHookTimeoutSec
	}
	if f < 1 {
		return 1
	}
	return int64(f)
}

// checkCodexHookTrust reports whether Codex will run the Armis hooks
// installed in its hooks.json.
func checkCodexHookTrust(report *DoctorReport) {
	const name = "Codex CLI hooks"
	hooksPath := codexHooksPath()
	if hooksPath == "" {
		return
	}
	states, gatesShell, err := codexArmisHookTrust(hooksPath, CodexConfigPath())
	if err != nil {
		report.add("scanner", name, StatusInfo,
			fmt.Sprintf("could not tell whether Codex trusts the Armis hooks: %v", err)).forEditor("Codex CLI")
		return
	}
	if len(states) == 0 {
		return
	}
	counts := make(map[codexHookTrust]int)
	for _, s := range states {
		counts[s]++
	}
	switch {
	case !gatesShell:
		report.add("scanner", name, StatusWarn,
			"the Armis hooks in Codex are out of date and don't match its shell tool, so the commit gate does not run for Codex").
			forEditor("Codex CLI").
			hint("Run: armis-cli install, then approve the Armis hooks (codex_pre_tool.py) in Codex when asked, or run /hooks.")
	case counts[codexHookDisabled] > 0:
		report.add("scanner", name, StatusWarn,
			"the Armis hooks are turned off in Codex, so the commit gate does not run for Codex").
			forEditor("Codex CLI").
			hint("In Codex, run /hooks and turn the Armis hooks (codex_pre_tool.py) back on.")
	case counts[codexHookTrusted] == len(states):
		report.add("scanner", name, StatusOK, "trusted in Codex").forEditor("Codex CLI").short("hooks trusted")
	default:
		detail := "Codex has not approved the Armis hooks yet, so it does not run the commit gate"
		if counts[codexHookModified] > 0 {
			detail = "the Armis hooks changed since they were approved in Codex, so Codex does not run the commit gate"
		}
		report.add("scanner", name, StatusInfo, detail).
			forEditor("Codex CLI").
			pin().
			hint("Open Codex and approve the Armis hooks (codex_pre_tool.py) when asked, or run /hooks.")
	}
}
