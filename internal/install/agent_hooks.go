package install

import (
	"fmt"
	"os"
	"strings"
	"sync"
)

// EnvAgentHooks turns the native agent hooks on or off when set to "on" or "off".
const EnvAgentHooks = "ARMIS_AGENT_HOOKS"

// Values accepted for the agent hooks setting.
const (
	AgentHooksOn  = "on"
	AgentHooksOff = "off"
)

var (
	agentHooksMu       sync.RWMutex
	agentHooksOverride string
)

// NormalizeAgentHooks validates an agent hooks setting and returns it in lower
// case. An empty value means no choice was made.
func NormalizeAgentHooks(raw string) (string, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "", AgentHooksOn, AgentHooksOff:
		return v, nil
	default:
		return "", fmt.Errorf("invalid agent hooks value %q: must be on or off", raw)
	}
}

// SetAgentHooks records an explicit agent hooks choice for this process,
// overriding ARMIS_AGENT_HOOKS and the choice stored in the manifest. An empty
// raw value clears the override.
func SetAgentHooks(raw string) error {
	v, err := NormalizeAgentHooks(raw)
	if err != nil {
		return err
	}
	agentHooksMu.Lock()
	defer agentHooksMu.Unlock()
	agentHooksOverride = v
	return nil
}

// ValidateAgentHooksEnv reports an invalid ARMIS_AGENT_HOOKS, which
// requestedAgentHooks would otherwise ignore silently.
func ValidateAgentHooksEnv() error {
	if _, err := NormalizeAgentHooks(os.Getenv(EnvAgentHooks)); err != nil {
		return fmt.Errorf("%s: %w", EnvAgentHooks, err)
	}
	return nil
}

// requestedAgentHooks returns the choice made in this invocation (flag, then
// environment), or "" when none was made.
func requestedAgentHooks() string {
	agentHooksMu.RLock()
	v := agentHooksOverride
	agentHooksMu.RUnlock()
	if v != "" {
		return v
	}
	v, err := NormalizeAgentHooks(os.Getenv(EnvAgentHooks))
	if err != nil {
		return ""
	}
	return v
}

// AgentHooksEnabled reports whether native agent hooks are wanted: the choice
// made in this invocation, otherwise the one saved in m. They are on unless
// turned off.
func AgentHooksEnabled(m *Manifest) bool {
	v := requestedAgentHooks()
	if v == "" && m != nil {
		v = m.AgentHooks
	}
	return v != AgentHooksOff
}

// applyRequestedAgentHooks stores the choice made in this invocation in the
// manifest, so later `mcp update` and `mcp doctor --fix` runs keep it.
func (m *Manifest) applyRequestedAgentHooks() {
	switch requestedAgentHooks() {
	case AgentHooksOff:
		m.AgentHooks = AgentHooksOff
	case AgentHooksOn:
		m.AgentHooks = ""
	}
}
