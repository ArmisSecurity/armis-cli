package httpclient

import (
	"bytes"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// networkEnvKeys are the variables LoadNetworkEnv takes from the network file.
var networkEnvKeys = []string{"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"}

// proxyDialTimeout bounds the reachability check. It is short because it runs
// on every invocation, including the git pre-commit hook.
const proxyDialTimeout = 1500 * time.Millisecond

// dialProxy is a variable so tests can fake the reachability check.
var dialProxy = func(hostport string) error {
	conn, err := net.DialTimeout("tcp", hostport, proxyDialTimeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

// networkEnvState records what LoadNetworkEnv did, for proxySource.
type networkEnvState struct {
	path        string
	applied     bool
	unreachable string // the proxy that could not be reached, if any
}

var (
	networkEnvMu sync.RWMutex
	networkEnv   networkEnvState
)

// NetworkEnvPath is the file that holds the proxy settings for Armis tools:
// ~/.armis/network.env. It returns "" when the home directory is unknown.
func NetworkEnvPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".armis", "network.env")
}

// LoadNetworkEnv applies the proxy settings in ~/.armis/network.env to this
// process, so the CLI and the programs it starts use them. It must run before
// the first HTTP request, because Go reads the proxy variables only once.
//
// Proxy variables already in the environment win and the file is ignored.
// The proxy in the file is used only if a TCP connection to it succeeds;
// otherwise the CLI connects as if the file did not exist, so a laptop taken
// off the network the proxy belongs to keeps working. It returns an error only
// for a file that exists but cannot be read or parsed.
func LoadNetworkEnv() error {
	return loadNetworkEnv(NetworkEnvPath())
}

func loadNetworkEnv(path string) error {
	state := networkEnvState{path: path}
	defer func() {
		networkEnvMu.Lock()
		networkEnv = state
		networkEnvMu.Unlock()
	}()

	if path == "" || proxyEnvSet() {
		return nil
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	vars, err := parseNetworkEnv(b)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}

	proxy := vars["HTTPS_PROXY"]
	if proxy == "" {
		proxy = vars["HTTP_PROXY"]
	}
	if proxy == "" {
		return nil
	}
	hostport, err := proxyHostPort(proxy)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if err := dialProxy(hostport); err != nil {
		state.unreachable = hostport
		return nil
	}
	for _, k := range networkEnvKeys {
		if v := vars[k]; v != "" {
			if err := os.Setenv(k, v); err != nil {
				return fmt.Errorf("setting %s: %w", k, err)
			}
		}
	}
	state.applied = true
	return nil
}

// parseNetworkEnv reads KEY=VALUE lines, skipping blank lines and comments.
// Values may be wrapped in single or double quotes. Keys other than the proxy
// variables are ignored.
func parseNetworkEnv(b []byte) (map[string]string, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	vars := make(map[string]string)
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		if !ok {
			return nil, fmt.Errorf("line %d is not KEY=VALUE", i+1)
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		vars[k] = v
	}
	return vars, nil
}

// proxyHostPort returns the host:port to dial for a proxy URL, filling in the
// scheme's default port. A bare host:port is read as an http:// proxy.
func proxyHostPort(raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid proxy %q", redactProxy(raw))
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func redactProxy(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Redacted()
	}
	return "<unparsable>"
}

func networkEnvSnapshot() networkEnvState {
	networkEnvMu.RLock()
	defer networkEnvMu.RUnlock()
	return networkEnv
}
