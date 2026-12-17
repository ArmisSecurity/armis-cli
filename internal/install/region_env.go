package install

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/ArmisSecurity/armis-cli/internal/auth"
)

const envArmisAPI = "ARMIS_API_URL"

// proxyEnvKeys are the variables that set a proxy for the servers.
var proxyEnvKeys = []string{envHTTPSProxy, "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"}

// networkEnvKeys are copied from the installer's environment into every .env
// it manages, because editors start the servers without the user's shell.
var networkEnvKeys = append(append([]string{}, proxyEnvKeys...),
	"NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE")

var (
	regionMu      sync.RWMutex
	installRegion string

	// envNotices receives the lines that say what an install changed in a
	// .env; nil means os.Stderr at the time of writing.
	envNotices io.Writer
)

// SetRegion records the tenant's region code for the .env files and the
// credential check of this process. code must already be normalized
// (auth.NormalizeRegion); "" falls back to ARMIS_REGION.
func SetRegion(code string) {
	regionMu.Lock()
	defer regionMu.Unlock()
	installRegion = code
}

// configuredRegion returns the region SetRegion recorded, else a valid
// ARMIS_REGION, else "".
func configuredRegion() string {
	regionMu.RLock()
	r := installRegion
	regionMu.RUnlock()
	if r != "" {
		return r
	}
	r, _ = auth.NormalizeRegion(os.Getenv(envRegion))
	return r
}

// EnvFileHasCredentials reports whether the .env at path holds both client
// credentials.
func EnvFileHasCredentials(path string) bool {
	env, err := parseEnvFile(path)
	return err == nil && env[envClientID] != "" && env[envClientSecret] != ""
}

// StoredCredentials returns the client credentials in the shared plugin's
// .env, else in the Claude Code plugin's.
func StoredCredentials() (clientID, clientSecret string, ok bool) {
	paths := []string{NewEditorInstaller().EnvFilePath()}
	if ci, err := NewClaudeInstaller(); err == nil {
		paths = append(paths, ci.EnvFilePath())
	}
	for _, p := range paths {
		if env, err := parseEnvFile(p); err == nil && env[envClientID] != "" && env[envClientSecret] != "" {
			return env[envClientID], env[envClientSecret], true
		}
	}
	return "", "", false
}

// connectionEnvVars returns the region, API URL, proxy and CA settings to
// write into a .env whose current contents are existing.
func connectionEnvVars(existing map[string]string) [][2]string {
	var vars [][2]string
	apiURL := strings.TrimSpace(os.Getenv(envArmisAPI))
	region := configuredRegion()
	if region == "" && apiURL != "" {
		region = auth.RegionForBaseURL(APIRoot(apiURL))
	}
	if region != "" {
		vars = append(vars, [2]string{envRegion, region})
	}
	if u := appsecAPIURL(region, apiURL, existing[envAppsecAPI]); u != "" {
		vars = append(vars, [2]string{envAppsecAPI, u})
	}
	for _, k := range presentNetworkEnvKeys() {
		vars = append(vars, [2]string{k, os.Getenv(k)})
	}
	kept := vars[:0]
	for _, kv := range vars {
		if !strings.ContainsAny(kv[1], "\r\n") {
			kept = append(kept, kv)
		}
	}
	return kept
}

// presentNetworkEnvKeys returns the networkEnvKeys that are set. Windows
// variable names are case-insensitive, so there HTTPS_PROXY and https_proxy
// are one variable and only the first spelling is kept.
func presentNetworkEnvKeys() []string {
	var keys []string
	for _, k := range networkEnvKeys {
		if os.Getenv(k) == "" {
			continue
		}
		if runtime.GOOS == "windows" && containsFold(keys, k) {
			continue
		}
		keys = append(keys, k)
	}
	return keys
}

func containsFold(keys []string, k string) bool {
	for _, have := range keys {
		if strings.EqualFold(have, k) {
			return true
		}
	}
	return false
}

// appsecAPIURL returns the APPSEC_API_URL to write, or "" to leave the key as
// it is. The primary host is the servers' own default, so it is written only
// over a value that points somewhere else.
func appsecAPIURL(region, apiURL, current string) string {
	var root string
	switch {
	case apiURL != "":
		root = APIRoot(apiURL)
	case region != "":
		root = auth.RegionalBaseURL(region)
	default:
		return ""
	}
	if apiURL == "" && root == auth.ProductionBaseURL && current == "" {
		return ""
	}
	return root + "/api/v1"
}

// envChange is one variable an install set in a .env; old is "" when the key
// was not set before.
type envChange struct {
	key, old, new string
}

// mergeEnvFile sets the vars that differ from existing (the parsed file, nil
// when it does not exist) and leaves the file untouched when none do.
func mergeEnvFile(envPath string, existing map[string]string, vars [][2]string) ([]envChange, error) {
	var changed [][2]string
	var changes []envChange
	for _, kv := range vars {
		old, had := existing[kv[0]]
		if had && old == kv[1] {
			continue
		}
		changed = append(changed, kv)
		changes = append(changes, envChange{key: kv[0], old: old, new: kv[1]})
	}
	if len(changed) == 0 {
		return nil, nil
	}
	// No .env.bak: the copy would keep the client secret in a second file.
	if err := setEnvFileVars(envPath, changed, false); err != nil {
		return nil, err
	}
	return changes, nil
}

// reportEnvChanges prints the connection settings an install changed in
// envPath. Credentials are never printed, and proxy URLs lose their userinfo.
func reportEnvChanges(envPath string, changes []envChange) {
	var parts []string
	for _, c := range changes {
		if c.key == envClientID || c.key == envClientSecret {
			continue
		}
		part := c.key + "=" + maskURLUserinfo(c.new)
		if c.old != "" {
			part += " (was " + maskURLUserinfo(c.old) + ")"
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return
	}
	w := envNotices
	if w == nil {
		w = os.Stderr
	}
	_, _ = fmt.Fprintf(w, "  Set in %s: %s\n", envPath, strings.Join(parts, ", "))
}
