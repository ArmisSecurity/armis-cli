package httpclient

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// isolateNetworkEnv clears the proxy variables (t.Setenv restores them) and
// the recorded state, and returns a path for a network file.
func isolateNetworkEnv(t *testing.T) string {
	t.Helper()
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", EnvNoSystemProxy} {
		t.Setenv(k, "")
	}
	t.Cleanup(func() {
		networkEnvMu.Lock()
		networkEnv = networkEnvState{}
		networkEnvMu.Unlock()
	})
	return filepath.Join(t.TempDir(), "network.env")
}

func writeNetworkEnv(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// listeningProxy returns the address of a TCP listener that accepts
// connections, standing in for a reachable proxy.
func listeningProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

// closedPort returns an address nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestLoadNetworkEnvAppliesAReachableProxy(t *testing.T) {
	path := isolateNetworkEnv(t)
	proxy := "http://" + listeningProxy(t)
	writeNetworkEnv(t, path, "# written by enterprise-setup\nHTTPS_PROXY="+proxy+"\nexport NO_PROXY='localhost,.weizmann.ac.il'\nARMIS_CLIENT_SECRET=ignored\n")

	if err := loadNetworkEnv(path); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("HTTPS_PROXY"); got != proxy {
		t.Errorf("HTTPS_PROXY = %q, want %q", got, proxy)
	}
	if got := os.Getenv("NO_PROXY"); got != "localhost,.weizmann.ac.il" {
		t.Errorf("NO_PROXY = %q", got)
	}
	if os.Getenv("ARMIS_CLIENT_SECRET") == "ignored" {
		t.Error("only proxy variables may be taken from the network file")
	}
	u, _ := url.Parse(proxy)
	if got := proxySource(u); got != path {
		t.Errorf("proxySource = %q, want the network file", got)
	}
	if advice := BypassProxyAdvice("api.example"); !strings.Contains(advice, path) {
		t.Errorf("BypassProxyAdvice = %q, want it to name the network file", advice)
	}
}

func TestLoadNetworkEnvGoesDirectWhenTheProxyIsUnreachable(t *testing.T) {
	path := isolateNetworkEnv(t)
	addr := closedPort(t)
	writeNetworkEnv(t, path, "HTTPS_PROXY=http://"+addr+"\nNO_PROXY=localhost\n")

	if err := loadNetworkEnv(path); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("HTTPS_PROXY") != "" || os.Getenv("NO_PROXY") != "" {
		t.Errorf("an unreachable proxy must not be applied: HTTPS_PROXY=%q NO_PROXY=%q", os.Getenv("HTTPS_PROXY"), os.Getenv("NO_PROXY"))
	}
	if got := proxySource(nil); !strings.Contains(got, addr) || !strings.Contains(got, "could not be reached") {
		t.Errorf("proxySource(nil) = %q, want it to name the unreachable proxy", got)
	}
}

func TestLoadNetworkEnvKeepsProxyVariablesAlreadySet(t *testing.T) {
	path := isolateNetworkEnv(t)
	t.Setenv("HTTPS_PROXY", "http://user-choice:3128")
	writeNetworkEnv(t, path, "HTTPS_PROXY=http://"+listeningProxy(t)+"\nNO_PROXY=localhost\n")
	dialed := false
	orig := dialProxy
	dialProxy = func(string) error { dialed = true; return nil }
	t.Cleanup(func() { dialProxy = orig })

	if err := loadNetworkEnv(path); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("HTTPS_PROXY"); got != "http://user-choice:3128" {
		t.Errorf("HTTPS_PROXY = %q, want the value from the environment", got)
	}
	if os.Getenv("NO_PROXY") != "" || dialed {
		t.Error("the network file must be ignored when proxy variables are already set")
	}
}

func TestLoadNetworkEnvWithoutAFile(t *testing.T) {
	path := isolateNetworkEnv(t)
	if err := loadNetworkEnv(path); err != nil {
		t.Fatal(err)
	}
	if err := loadNetworkEnv(""); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("HTTPS_PROXY") != "" {
		t.Error("nothing must be set without a network file")
	}
}

func TestLoadNetworkEnvRejectsABadFile(t *testing.T) {
	for name, content := range map[string]string{
		"not KEY=VALUE": "HTTPS_PROXY http://proxy:8080\n",
		"invalid proxy": "HTTPS_PROXY=http://:8080\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := isolateNetworkEnv(t)
			writeNetworkEnv(t, path, content)
			if err := loadNetworkEnv(path); err == nil {
				t.Error("expected an error")
			}
			if os.Getenv("HTTPS_PROXY") != "" {
				t.Error("nothing must be set from a bad file")
			}
		})
	}
}

func TestParseNetworkEnv(t *testing.T) {
	vars, err := parseNetworkEnv([]byte("\xef\xbb\xbf# comment\r\n\r\nhttps_proxy = \"http://p:8080\"\r\nHTTP_PROXY=http://p:8080\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if vars["HTTPS_PROXY"] != "http://p:8080" || vars["HTTP_PROXY"] != "http://p:8080" {
		t.Errorf("vars = %v", vars)
	}
}

func TestProxyHostPort(t *testing.T) {
	tests := map[string]string{
		"http://proxy.example:8080":       "proxy.example:8080",
		"proxy.example:3128":              "proxy.example:3128",
		"http://user:pw@proxy.example":    "proxy.example:80",
		"https://proxy.example":           "proxy.example:443",
		"socks5://proxy.example":          "proxy.example:1080",
		"http://[2001:db8::1]:8080":       "[2001:db8::1]:8080",
		"http://proxy.example:8080/path/": "proxy.example:8080",
	}
	for in, want := range tests {
		got, err := proxyHostPort(in)
		if err != nil || got != want {
			t.Errorf("proxyHostPort(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := proxyHostPort("http://user:secret@:8080"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("an invalid proxy must be rejected without echoing its password, got %v", err)
	}
}
