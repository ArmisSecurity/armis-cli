// Package install provides installation logic for Armis integrations.
package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/httpclient"
)

const (
	githubAPIHost      = "api.github.com"
	githubCodeloadHost = "codeload.github.com"
)

const (
	osWindows = "windows"
	osDarwin  = "darwin"
	osLinux   = "linux"
)

const (
	pluginRepo        = "ArmisSecurity/armis-appsec-mcp"
	releasesURL       = "https://api.github.com/repos/" + pluginRepo + "/releases/latest"
	pinnedTarballURL  = "https://" + githubCodeloadHost + "/" + pluginRepo + "/tar.gz/refs/tags/v"
	downloadTimeout   = 60 * time.Second
	maxArchiveBytes   = 50 * 1024 * 1024  // 50 MB safety limit
	maxExtractedSize  = 100 * 1024 * 1024 // 100 MB total extracted size
	maxFileSize       = 10 * 1024 * 1024  // 10 MB per file
	maxArchiveEntries = 10000             // max tar entries to prevent resource exhaustion
)

var pythonCandidates = []string{"python3.14", "python3.13", "python3.12", "python3.11", "python3", "python"}

type githubRelease struct {
	TagName    string `json:"tag_name"`
	TarballURL string `json:"tarball_url"`
}

// PluginInstaller handles downloading and setting up the Armis AppSec MCP plugin.
type PluginInstaller struct {
	httpClient  *http.Client
	releasesURL string
	// tarballBase is where a pinned release is downloaded from, followed by the
	// version; empty means pinnedTarballURL.
	tarballBase       string
	pin               string
	installedVersion  string
	skipURLValidation bool
}

func newPluginInstaller() *PluginInstaller {
	return &PluginInstaller{
		httpClient:  &http.Client{Timeout: downloadTimeout, Transport: httpclient.ProxyAwareTransport()},
		releasesURL: releasesURL,
		pin:         EffectivePin(),
	}
}

// release returns the release to install. A pinned one is downloaded straight
// from codeload.github.com, so it needs no GitHub API request: unauthenticated,
// the API allows 60 an hour per IP address, which installs behind one office
// NAT exhaust. Only the latest release is looked up through the API.
func (pi *PluginInstaller) release() (*githubRelease, error) {
	if pi.pin == "" {
		return pi.fetchLatestRelease()
	}
	base := pi.tarballBase
	if base == "" {
		base = pinnedTarballURL
	}
	return &githubRelease{TagName: "v" + pi.pin, TarballURL: base + pi.pin}, nil
}

// InstalledVersion returns the version that was installed (available after FetchAndInstall).
func (pi *PluginInstaller) InstalledVersion() string {
	return pi.installedVersion
}

// LatestVersion returns the version the installer targets: the pin when one is
// set (no network call), otherwise the latest GitHub release.
func (pi *PluginInstaller) LatestVersion() (string, error) {
	if pi.pin != "" {
		return pi.pin, nil
	}
	release, err := pi.fetchLatestRelease()
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(release.TagName, "v"), nil
}

// FetchAndInstall downloads the latest release and sets up the plugin in destDir.
func (pi *PluginInstaller) FetchAndInstall(destDir string) error {
	release, err := pi.release()
	if err != nil {
		return fmt.Errorf("failed to fetch release: %w", err)
	}
	pi.installedVersion = strings.TrimPrefix(release.TagName, "v")

	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return fmt.Errorf("failed to create plugin directory: %w", err)
	}

	if err := pi.downloadAndExtract(release.TarballURL, destDir); err != nil {
		var se *gitHubStatusError
		if pi.pin != "" && errors.As(err, &se) && se.status == http.StatusNotFound {
			return fmt.Errorf("no armis-appsec-mcp release v%s (HTTP 404) — check %s or use --plugin-version latest", pi.pin, EnvMCPVersion)
		}
		return fmt.Errorf("failed to download plugin: %w", err)
	}

	if err := createPluginVenv(destDir); err != nil {
		return fmt.Errorf("failed to set up Python environment: %w", err)
	}

	return nil
}

func (pi *PluginInstaller) fetchLatestRelease() (*githubRelease, error) {
	target := pi.releasesURL
	if !pi.skipURLValidation {
		if err := validateGitHubURL(target); err != nil {
			return nil, fmt.Errorf("invalid releases URL: %w", err)
		}
	}

	req, err := http.NewRequest("GET", target, nil) //nolint:gosec // URL validated by validateGitHubURL above
	if err != nil {
		return nil, fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := pi.httpClient.Do(req) //nolint:gosec // URL validated by validateGitHubURL above
	if err != nil {
		return nil, fmt.Errorf("querying GitHub releases: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		se := newGitHubStatusError(resp)
		if se.rateLimited {
			return nil, fmt.Errorf("%w; set %s or --plugin-version to install without the GitHub API", se, EnvMCPVersion)
		}
		return nil, fmt.Errorf("%w — is there a published release?", se)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	var release githubRelease
	if err := json.Unmarshal(body, &release); err != nil {
		return nil, fmt.Errorf("parsing release: %w", err)
	}

	if release.TagName == "" || release.TarballURL == "" {
		return nil, fmt.Errorf("release is missing tag or tarball URL")
	}

	return &release, nil
}

func (pi *PluginInstaller) downloadAndExtract(tarballURL, destDir string) error {
	return downloadAndExtractTarball(pi.httpClient, tarballURL, destDir, "", pi.skipURLValidation)
}

// downloadAndExtractTarball downloads a gzipped tar archive and extracts it to
// destDir, stripping the archive's top-level directory.
//
// subtree, when non-empty, selects a slash-terminated path within the archive
// (evaluated after the top-level dir is stripped) and extracts only that
// subtree's contents to destDir — so subtree "prod/" places "prod/bridge.py" at
// "<destDir>/bridge.py". A subtree matching no entries is an error, not a silent
// empty install.
//
// Both current callers pass "" and extract the whole archive: the scanner's
// plugin lives at its repo root, and the knowledge installer needs the repo root
// too so Claude Code can resolve .claude-plugin/marketplace.json (see
// KnowledgeMCPInstaller.EnvDir). Narrowing is retained for a caller that wants
// one directory out of a multi-plugin archive without the surrounding tree.
func downloadAndExtractTarball(client *http.Client, tarballURL, destDir, subtree string, skipURLValidation bool) error {
	// armis:ignore cwe:918 reason:skipURLValidation parameter allows test-only bypass of URL validation; production usage always validates
	if !skipURLValidation {
		if err := validateGitHubURL(tarballURL, githubAPIHost, githubCodeloadHost); err != nil {
			return fmt.Errorf("invalid tarball URL: %w", err)
		}
	}

	req, err := http.NewRequest("GET", tarballURL, nil) //nolint:gosec // URL validated by validateGitHubURL above
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")

	resp, err := client.Do(req) //nolint:gosec // URL validated by validateGitHubURL above
	if err != nil {
		return fmt.Errorf("downloading archive: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return newGitHubStatusError(resp)
	}

	reader := io.LimitReader(resp.Body, maxArchiveBytes)
	gz, err := gzip.NewReader(reader)
	if err != nil {
		return fmt.Errorf("decompressing archive: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	var totalExtracted int64
	var entryCount int
	var prefix string
	var matchedSubtree bool

	for {
		// codeql[go/zipslip] -- every entry is Clean'd, rejected if absolute/../, then Abs-validated to stay under destDir before any write (see below)
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading archive: %w", err)
		}

		entryCount++
		if entryCount > maxArchiveEntries {
			return fmt.Errorf("archive exceeds %d entry limit", maxArchiveEntries)
		}

		if header.Typeflag == tar.TypeXGlobalHeader || header.Typeflag == tar.TypeXHeader {
			continue
		}

		if prefix == "" {
			parts := strings.SplitN(header.Name, "/", 2)
			if len(parts) > 0 {
				prefix = parts[0] + "/"
			}
		}

		name := strings.TrimPrefix(header.Name, prefix)
		if name == "" || name == "." {
			continue
		}

		// Narrow to the requested subtree before any path validation, so
		// out-of-subtree entries are skipped cheaply and cannot escape.
		if subtree != "" {
			if !strings.HasPrefix(name, subtree) {
				continue
			}
			name = strings.TrimPrefix(name, subtree)
			if name == "" || name == "." {
				continue
			}
			matchedSubtree = true
		}

		clean := filepath.Clean(filepath.FromSlash(name))
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			continue
		}

		target := filepath.Join(destDir, clean)
		absTarget, err := filepath.Abs(target)
		if err != nil {
			continue
		}
		absDestDir, err := filepath.Abs(destDir)
		if err != nil {
			continue
		}
		if !strings.HasPrefix(absTarget, absDestDir+string(os.PathSeparator)) && absTarget != absDestDir {
			continue
		}

		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(absTarget, 0o750); err != nil {
				return fmt.Errorf("creating directory %s: %w", name, err)
			}
		case tar.TypeReg:
			if header.Size > maxFileSize {
				continue
			}
			totalExtracted += header.Size
			if totalExtracted > maxExtractedSize {
				return fmt.Errorf("extracted archive exceeds %d MB safety limit", maxExtractedSize/1024/1024)
			}
			if err := os.MkdirAll(filepath.Dir(absTarget), 0o750); err != nil {
				return fmt.Errorf("creating parent directory: %w", err)
			}
			perm := os.FileMode(0o644)
			if header.Mode&0o100 != 0 {
				perm = 0o750
			}
			if err := extractFile(absTarget, tr, perm); err != nil {
				return fmt.Errorf("writing file %s: %w", name, err)
			}
		}
	}

	if prefix == "" {
		return fmt.Errorf("archive appears to be empty")
	}
	if subtree != "" && !matchedSubtree {
		return fmt.Errorf("archive contains no entries under %q", subtree)
	}

	return nil
}

// venvOldSuffix names the sibling directory the previous venv is moved to
// while a new one is built, so a failed rebuild can restore it.
const venvOldSuffix = ".old"

// venvCopyWarning is what `python -m venv` logs on Windows when it can't copy
// a file into the new venv (python.exe locked by antivirus or a running
// server). venv logs it as a warning and still exits 0, so it must be detected
// from the output.
const venvCopyWarning = "Unable to copy"

// createPluginVenv builds pluginDir/.venv and installs requirements.txt into it.
//
// The previous venv is moved to .venv.old and the new one is built at its
// final path (venvs are not relocatable: console scripts and activate embed
// the absolute path they were created at). On failure at any step the
// half-built venv is removed and the previous one restored. Errors name the
// step that failed.
func createPluginVenv(pluginDir string) error {
	python := findPython()
	if python == "" {
		return pythonNotFoundError()
	}

	venvDir := filepath.Join(pluginDir, ".venv")
	oldDir := venvDir + venvOldSuffix
	if err := setVenvAside(venvDir, oldDir); err != nil {
		return err
	}
	hadOld := dirExists(oldDir)
	if err := buildVenv(python, venvDir, filepath.Join(pluginDir, "requirements.txt")); err != nil {
		_ = os.RemoveAll(venvDir)
		if hadOld {
			_ = os.Rename(oldDir, venvDir)
		}
		return err
	}
	if hadOld {
		_ = os.RemoveAll(oldDir)
	}
	return nil
}

// setVenvAside moves an existing venvDir to oldDir. A leftover oldDir from an
// interrupted run is restored first when venvDir is missing, and discarded
// otherwise.
func setVenvAside(venvDir, oldDir string) error {
	if !dirExists(venvDir) {
		if dirExists(oldDir) {
			if err := os.Rename(oldDir, venvDir); err != nil {
				return fmt.Errorf("step 1/3 (creating venv): restoring %s: %w", oldDir, err)
			}
		} else {
			return nil
		}
	}
	if err := os.RemoveAll(oldDir); err != nil {
		return fmt.Errorf("step 1/3 (creating venv): removing leftover %s: %w", oldDir, err)
	}
	if err := os.Rename(venvDir, oldDir); err != nil {
		return fmt.Errorf("step 1/3 (creating venv): the existing %s is in use (a running MCP server or antivirus is holding it), close your editor and retry: %w", venvDir, err)
	}
	return nil
}

func dirExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// buildVenv creates a venv at dir, verifies its interpreter, and installs
// reqsFile with that interpreter's pip.
func buildVenv(python, dir, reqsFile string) error {
	venvOut := &cappedBuffer{max: maxStderrCapture}
	// armis:ignore cwe:94 reason:python path from findPython allowlist (python3/python only); args are hardcoded
	// armis:ignore cwe:78 reason:python binary from findPython allowlist; all args are hardcoded literals
	venvCmd := exec.Command(python, "-m", "venv", dir) //nolint:gosec // python validated by findPython allowlist
	venvCmd.Stdout = io.MultiWriter(os.Stderr, venvOut)
	venvCmd.Stderr = io.MultiWriter(os.Stderr, venvOut)
	if err := venvCmd.Run(); err != nil {
		return fmt.Errorf("step 1/3 (creating venv): %w%s", err, venvFailureHint(venvOut.String()))
	}
	// venv exits 0 after failing to copy python.exe on Windows, so check the
	// result rather than trusting the exit code.
	if launcherCopyFailed(venvOut.String()) {
		return fmt.Errorf("step 1/3 (creating venv): python reported it could not copy its launcher%s", venvFailureHint(venvOut.String()))
	}
	py := venvInterpreter(dir)
	if !isExecutableFile(py) {
		return fmt.Errorf("step 1/3 (creating venv): %s was not created%s", py, venvFailureHint(venvOut.String()))
	}
	// armis:ignore cwe:78 cwe:94 reason:py is inside the venv we just created; the -c argument is a hardcoded literal
	if out, err := exec.Command(py, "-c", "import sys").CombinedOutput(); err != nil { //nolint:gosec // venv interpreter, constant script
		return fmt.Errorf("step 2/3 (checking venv): %s does not run: %w: %s", py, err, tail(string(out), 300))
	}

	// --prefer-binary makes pip favor the newest dependency version that ships a
	// usable wheel over a newer source-only release, instead of pip's default of
	// "newest version wins, build from source if needed". This matters for the
	// transitive cryptography dep (mcp[cli] -> pyjwt[crypto] -> cryptography):
	// when its latest release lacks a matching wheel, a source build pulls in a
	// Rust toolchain via a rustup-init download — which fails behind corporate
	// TLS-inspecting proxies (e.g. Zscaler) with CERTIFICATE_VERIFY_FAILED. A
	// prior wheeled version exists, so this avoids the build entirely without
	// pinning anything. pip falls back to a source build only if no version has
	// a compatible wheel, so machines that already worked are unaffected.
	// "python -m pip" is used instead of Scripts/pip.exe so a missing or
	// relocated launcher can't be the failure.
	pipOut := &cappedBuffer{max: maxStderrCapture}
	// armis:ignore cwe:78 reason:interpreter from our own venv directory; args are hardcoded literals
	// armis:ignore cwe:94 reason:interpreter from our own venv; reqsFile is hardcoded "requirements.txt"
	pipCmd := exec.Command(py, "-m", "pip", "install", "-q", "--prefer-binary", "-r", reqsFile) //nolint:gosec // interpreter derived from our own venv
	pipCmd.Stdout = io.MultiWriter(os.Stderr, pipOut)
	pipCmd.Stderr = io.MultiWriter(os.Stderr, pipOut)
	if err := pipCmd.Run(); err != nil {
		return fmt.Errorf("step 3/3 (installing dependencies): %w%s", err, pipFailureHint(pipOut.String()))
	}
	return markDepsInstalled(dir, reqsFile)
}

// depsSentinel marks a venv whose requirements are installed. The plugin's
// run.sh deletes and rebuilds a venv without it on first start, using the
// Python and proxy of the editor's environment rather than this install's.
const depsSentinel = ".deps-installed"

// markDepsInstalled writes the hex SHA-256 of reqsFile to the venv's sentinel.
func markDepsInstalled(venvDir, reqsFile string) error {
	reqs, err := os.ReadFile(reqsFile) //nolint:gosec // G304: requirements.txt inside the plugin dir we just installed
	if err != nil {
		return fmt.Errorf("reading %s: %w", reqsFile, err)
	}
	sum := sha256.Sum256(reqs)
	if err := os.WriteFile(filepath.Join(venvDir, depsSentinel), []byte(hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil { //nolint:gosec // G703: venvDir is the venv this install just built
		return fmt.Errorf("marking the venv as built: %w", err)
	}
	return nil
}

// launcherCopyFailed reports whether venv's output says it could not copy the
// main interpreter. A failed copy of an optional file (pythonw.exe and its
// venvwlauncher.exe) leaves a working venv and is ignored.
func launcherCopyFailed(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, venvCopyWarning) {
			continue
		}
		l := strings.ToLower(line)
		if strings.Contains(l, "pythonw") || strings.Contains(l, "venvwlauncher") {
			continue
		}
		return true
	}
	return false
}

// venvInterpreter returns the interpreter inside the venv directory dir.
func venvInterpreter(dir string) string {
	if runtime.GOOS == osWindows {
		return filepath.Join(dir, "Scripts", "python.exe")
	}
	return filepath.Join(dir, "bin", "python")
}

// venvFailureHint adds the likely cause of a venv-creation failure.
func venvFailureHint(output string) string {
	if strings.Contains(output, venvCopyWarning) || strings.Contains(strings.ToLower(output), "permission denied") ||
		strings.Contains(strings.ToLower(output), "being used by another process") {
		return "\nThe interpreter could not be written. Antivirus or a running MCP server may be holding python.exe: " +
			"close your editor, ask IT to exclude ~/.armis from real-time scanning, and retry"
	}
	return ""
}

// pipFailureHint adds the likely cause of a pip failure.
func pipFailureHint(output string) string {
	o := strings.ToLower(output)
	if strings.Contains(o, "certificate_verify_failed") || strings.Contains(o, "sslerror") || strings.Contains(o, "[ssl") {
		return "\npip could not verify a TLS certificate. Behind TLS inspection (Zscaler, Netskope), set PIP_CERT or SSL_CERT_FILE to your organization's root CA PEM file, or install pip-system-certs, and retry"
	}
	return ""
}

// validateGitHubURL checks that rawURL is https on one of hosts, by default
// api.github.com only.
func validateGitHubURL(rawURL string, hosts ...string) error {
	if len(hosts) == 0 {
		hosts = []string{githubAPIHost}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("malformed URL: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("URL scheme must be https, got %q", u.Scheme)
	}
	for _, h := range hosts {
		if u.Host == h {
			return nil
		}
	}
	return fmt.Errorf("URL host must be %s, got %q", strings.Join(hosts, " or "), u.Host)
}

// gitHubStatusError is a non-200 answer from GitHub.
type gitHubStatusError struct {
	status      int
	rateLimited bool
	reset       time.Time
}

func newGitHubStatusError(resp *http.Response) *gitHubStatusError {
	se := &gitHubStatusError{status: resp.StatusCode}
	if (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) &&
		resp.Header.Get("X-RateLimit-Remaining") == "0" {
		se.rateLimited = true
		if secs, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			se.reset = time.Unix(secs, 0)
		}
	}
	return se
}

func (e *gitHubStatusError) Error() string {
	if !e.rateLimited {
		return fmt.Sprintf("GitHub returned HTTP %d", e.status)
	}
	msg := fmt.Sprintf("GitHub API rate limit reached (HTTP %d; 60 requests an hour per IP address without sign-in)", e.status)
	if !e.reset.IsZero() {
		msg += "; it resets at " + e.reset.Local().Format("15:04")
	}
	return msg
}

func extractFile(target string, r io.Reader, perm os.FileMode) error {
	f, err := os.OpenFile(filepath.Clean(target), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm) //nolint:gosec // target validated by caller
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(r, maxFileSize)); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeJSON(path string, data interface{}) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Clean(path), append(b, '\n'), 0o600)
}

// registerDirectoryMarketplace writes (or updates) a "source": "directory"
// marketplace entry in claudeDir's known_marketplaces.json, pointing
// marketplaceName at pluginDir. Both ClaudeInstaller (the scanner) and
// KnowledgeMCPInstaller share this: each points a differently-named
// marketplace at its own already-extracted plugin directory rather than
// having Claude Code fetch or copy a second one.
//
// Reads the existing file first so unrelated marketplaces registered by the
// other installer are preserved — never overwrite the whole file.
func registerDirectoryMarketplace(claudeDir, marketplaceName, pluginDir string) error {
	mktsFile := filepath.Join(claudeDir, "plugins", "known_marketplaces.json")
	data := make(map[string]interface{})
	// armis:ignore cwe:770 reason:reads bounded JSON config file from user's ~/.claude dir; not unbounded input
	if b, err := os.ReadFile(filepath.Clean(mktsFile)); err == nil {
		_ = json.Unmarshal(b, &data)
	}

	data[marketplaceName] = map[string]interface{}{
		jsonKeySource:      map[string]interface{}{jsonKeySource: "directory", jsonKeyPath: pluginDir},
		"installLocation":  pluginDir,
		jsonKeyLastUpdated: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
	}

	return writeJSON(mktsFile, data)
}

// registerInstalledPlugin records pluginKey's ("<plugin>@<marketplace>")
// install metadata in claudeDir's installed_plugins.json. version carries
// whatever identity the caller versions by — a semver string for the
// scanner, a commit SHA for knowledge — this helper treats it opaquely.
//
// Reads the existing file first so other plugins already recorded there
// (by this or the other installer) are preserved.
func registerInstalledPlugin(claudeDir, pluginKey, pluginDir, version string) error {
	instFile := filepath.Join(claudeDir, "plugins", "installed_plugins.json")
	data := map[string]interface{}{jsonKeyVersion: 2, "plugins": map[string]interface{}{}}
	// armis:ignore cwe:770 reason:reads bounded JSON config file from user's ~/.claude dir; not unbounded input
	if b, err := os.ReadFile(filepath.Clean(instFile)); err == nil {
		_ = json.Unmarshal(b, &data)
	}

	plugins, ok := data["plugins"].(map[string]interface{})
	if !ok {
		plugins = make(map[string]interface{})
		data["plugins"] = plugins
	}

	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	plugins[pluginKey] = []interface{}{
		map[string]interface{}{
			"scope":            "user",
			"installPath":      pluginDir,
			jsonKeyVersion:     version,
			"installedAt":      now,
			jsonKeyLastUpdated: now,
		},
	}

	return writeJSON(instFile, data)
}

// enableInstalledPlugin flips pluginKey on in claudeDir's settings.json
// enabledPlugins map, preserving every other setting and every other
// enabled plugin already recorded there.
func enableInstalledPlugin(claudeDir, pluginKey string) error {
	settingsFile := filepath.Join(claudeDir, "settings.json")
	data := make(map[string]interface{})
	// armis:ignore cwe:770 reason:reads bounded JSON config file from user's ~/.claude dir; not unbounded input
	if b, err := os.ReadFile(filepath.Clean(settingsFile)); err == nil {
		_ = json.Unmarshal(b, &data)
	}

	enabled, ok := data["enabledPlugins"].(map[string]interface{})
	if !ok {
		enabled = make(map[string]interface{})
		data["enabledPlugins"] = enabled
	}
	enabled[pluginKey] = true

	return writeJSON(settingsFile, data)
}

// CheckPython verifies that a Python 3.11+ interpreter is available on PATH.
// It is a fast, side-effect-free preflight used by the install commands to fail
// early — before any multi-MB plugin download — when the MCP server's runtime
// dependency is missing. Returns nil if a suitable interpreter is found, or an
// actionable error with per-OS install hints otherwise.
func CheckPython() error {
	if findPython() == "" {
		return pythonNotFoundError()
	}
	return nil
}

// pythonNotFoundError builds the shared "Python not found" error with the list
// of interpreter names tried and an OS-specific install hint. Centralized so the
// preflight (CheckPython) and the venv setup (createPluginVenv) emit identical guidance.
func pythonNotFoundError() error {
	var hint string
	switch runtime.GOOS {
	case osDarwin:
		hint = "install it with: brew install python@3.11"
	case osLinux:
		hint = "install it with your package manager, e.g.: sudo apt install python3.11"
	case osWindows:
		hint = "install it from https://www.python.org/downloads/ (enable \"Add to PATH\")"
	default:
		hint = "install it from https://www.python.org/downloads/"
	}
	// "no suitable ... found" covers both cases findPython rejects: no interpreter
	// on PATH at all, and one that exists but is older than 3.11 (the version probe
	// fails). "not found in PATH" alone would mislead users who do have Python.
	// armis:ignore reason:"Python" is a proper noun; leading capital is intentional
	return fmt.Errorf("no suitable Python 3.11+ interpreter found on PATH (tried %s)\n%s", //nolint:staticcheck // proper noun
		strings.Join(pythonCandidates, ", "), hint)
}

func findPython() string {
	for _, name := range pythonCandidates {
		// armis:ignore cwe:426 cwe:427 reason:name is from the hardcoded pythonCandidates allowlist (not user input); resolved path is validated via EvalSymlinks + IsAbs below
		resolved, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		resolved, err = filepath.EvalSymlinks(resolved)
		if err != nil || !filepath.IsAbs(resolved) {
			continue
		}
		// armis:ignore cwe:94 reason:resolved path from hardcoded allowlist (python3/python); -c arg is a hardcoded literal
		// armis:ignore cwe:78 reason:resolved path from hardcoded allowlist; args are hardcoded literals
		out, err := exec.Command(resolved, "-c", "import sys; print(sys.version_info >= (3, 11))").Output() //nolint:gosec // resolved path validated above
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(out)) == "True" {
			return resolved
		}
	}
	return ""
}

const (
	envClientID     = "ARMIS_CLIENT_ID"
	envClientSecret = "ARMIS_CLIENT_SECRET" //nolint:gosec // variable name, not a credential
)

// writeEnvFromEnvironment brings the .env at envPath up to date: it fills in
// missing credentials (missingCredentialVars) and merges in the region, API URL
// and CA settings (connectionEnvVars), keeping every other line, and prints the
// changed settings. A file with nothing to change is not rewritten.
func writeEnvFromEnvironment(envPath string) error {
	existing, err := parseEnvFile(envPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("reading env file: %w", err)
	}

	vars := missingCredentialVars(existing)
	vars = append(vars, connectionEnvVars(existing)...)

	// armis:ignore cwe:73 reason:envPath constructed from pluginDir (known cache dir) + hardcoded ".env" filename
	changes, err := mergeEnvFile(envPath, existing, vars)
	if err != nil {
		return fmt.Errorf("writing env file: %w", err)
	}
	reportEnvChanges(envPath, changes)
	return nil
}

// missingCredentialVars returns the ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET
// from the process environment that the .env contents existing lack. Both must
// be set in the environment. Credentials already in the file are never
// replaced, and a secret is added next to a client ID only when the IDs match.
func missingCredentialVars(existing map[string]string) [][2]string {
	clientID := os.Getenv(envClientID)
	clientSecret := os.Getenv(envClientSecret)
	if clientID == "" || clientSecret == "" || existing[envClientSecret] != "" {
		return nil
	}
	// armis:ignore cwe:522 reason:CLI writes credentials to .env file with 0600 permissions for local auth config
	secret := [2]string{envClientSecret, clientSecret}
	switch existing[envClientID] {
	case "":
		return [][2]string{{envClientID, clientID}, secret}
	case clientID:
		return [][2]string{secret}
	}
	return nil
}

// WriteEnvFromValues writes client credentials to a .env file at envPath.
// Other variables already in the file (HTTPS_PROXY, SSL_CERT_FILE, ...) are
// kept. If the file already exists, it is backed up to .env.bak first. The
// write is atomic (temp file + rename) to prevent corruption on interrupt.
// armis:ignore cwe:73 reason:envPath derived from known plugin dir + ".env"; callers are internal install functions
func WriteEnvFromValues(envPath, clientID, clientSecret string) error {
	return SetEnvFileVars(envPath, [][2]string{
		{envClientID, clientID},
		{envClientSecret, clientSecret},
	})
}

// SetEnvFileVars sets vars (in order) in the .env file at envPath, replacing
// existing assignments of the same keys in place and appending new ones.
// Full-line comments, blank lines, and other variables are preserved; a
// UTF-8 BOM is dropped. An inline comment on a replaced assignment's line is
// not preserved, since the new value replaces the whole line. An existing
// file is backed up to .env.bak, and the write is atomic. A new file gets mode
// 0600; an existing one keeps its mode, narrowed to 0600 at most.
// armis:ignore cwe:73 reason:envPath derived from known plugin dir + ".env"; callers are internal install/doctor functions
func SetEnvFileVars(envPath string, vars [][2]string) error {
	return setEnvFileVars(envPath, vars, true)
}

// setEnvFileVars is SetEnvFileVars with the .env.bak copy made optional.
func setEnvFileVars(envPath string, vars [][2]string, backup bool) error {
	for _, kv := range vars {
		if kv[0] == "" || strings.ContainsAny(kv[0], "=\n\r") || strings.ContainsAny(kv[1], "\n\r") {
			return fmt.Errorf("invalid env entry for %q: keys must not contain '=' or newlines, and values must not contain newlines", kv[0])
		}
	}

	cleanPath := filepath.Clean(envPath)

	var lines []string
	mode := os.FileMode(0o600)
	// Back up existing file via copy (not rename) so the original remains if a later step fails
	if info, err := os.Stat(cleanPath); err == nil {
		// Keep a stricter mode the user chose, but never more open than 0600.
		if perm := info.Mode().Perm() & 0o600; perm&0o400 != 0 {
			mode = perm
		}
		if backup {
			bakPath := cleanPath + ".bak"
			// armis:ignore cwe:73 reason:bakPath derived from cleanPath which is constructed from known plugin dir + ".env"
			if err := copyFile(cleanPath, bakPath); err != nil {
				return fmt.Errorf("could not back up %s: %w", filepath.Base(cleanPath), err)
			}
		}
		existing, err := readBoundedConfigFile(cleanPath)
		if err != nil {
			return fmt.Errorf("reading existing env file: %w", err)
		}
		text := strings.TrimRight(string(bytes.TrimPrefix(existing, utf8BOM)), "\r\n")
		if text != "" {
			lines = strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking existing env file: %w", err)
	}

	for _, kv := range vars {
		replaced := false
		kept := lines[:0]
		for _, line := range lines {
			k, _, ok := strings.Cut(strings.TrimSpace(line), "=")
			isAssignment := ok && !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.TrimSpace(k) == kv[0]
			switch {
			case !isAssignment:
				kept = append(kept, line)
			case !replaced:
				// Keep the first assignment, updated in place; drop any
				// further duplicate assignments of the same key below.
				kept = append(kept, kv[0]+"="+kv[1])
				replaced = true
			}
		}
		lines = kept
		if !replaced {
			lines = append(lines, kv[0]+"="+kv[1])
		}
	}

	if err := os.MkdirAll(filepath.Dir(cleanPath), 0o750); err != nil {
		return fmt.Errorf("creating env directory: %w", err)
	}

	// armis:ignore cwe:522 reason:CLI writes credentials to .env file with 0600 permissions for local auth config
	content := strings.Join(lines, "\n") + "\n"

	// Atomic write: randomized temp file + rename
	// armis:ignore cwe:73 reason:temp file created in same directory as target, derived from known plugin dir
	tmpFile, err := os.CreateTemp(filepath.Dir(cleanPath), ".env.tmp-*")
	if err != nil {
		return fmt.Errorf("creating temp env file: %w", err)
	}
	tmpPath := tmpFile.Name() //nolint:gosec // G703: temp file created in same dir as target via os.CreateTemp
	closed := false
	defer func() {
		if !closed {
			_ = tmpFile.Close()
		}
	}()
	if _, err := tmpFile.WriteString(content); err != nil {
		_ = os.Remove(tmpPath) //nolint:gosec // G703: tmpPath from os.CreateTemp in known plugin dir
		return fmt.Errorf("writing temp env file: %w", err)
	}
	if err := tmpFile.Chmod(mode); err != nil {
		_ = os.Remove(tmpPath) //nolint:gosec // G703: tmpPath from os.CreateTemp in known plugin dir
		return fmt.Errorf("setting env file permissions: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath) //nolint:gosec // G703: tmpPath from os.CreateTemp in known plugin dir
		return fmt.Errorf("closing temp env file: %w", err)
	}
	closed = true
	// armis:ignore cwe:22 reason:cleanPath derived from known plugin dir + ".env", not external input
	if err := os.Rename(tmpPath, cleanPath); err != nil { //nolint:gosec // G703: both paths from known plugin dir
		if runtime.GOOS != osWindows {
			_ = os.Remove(tmpPath) //nolint:gosec // G703: tmpPath from os.CreateTemp in known plugin dir
			return fmt.Errorf("finalizing env file: %w", err)
		}
		// On Windows, Rename fails if destination exists; remove and retry.
		_ = os.Remove(cleanPath) //nolint:gosec // G703: cleanPath from known plugin dir; already backed up above
		if retryErr := os.Rename(tmpPath, cleanPath); retryErr != nil {
			_ = os.Remove(tmpPath) //nolint:gosec // G703: tmpPath from os.CreateTemp in known plugin dir
			return fmt.Errorf("finalizing env file: %w", retryErr)
		}
	}
	return nil
}

// CredentialRotation is the outcome of RotateEnvCredentials for one .env file.
type CredentialRotation string

const (
	// CredentialsWritten means the .env did not exist and was created.
	CredentialsWritten CredentialRotation = "written"
	// CredentialsRotated means the file existed with different credentials.
	CredentialsRotated CredentialRotation = "rotated"
	// CredentialsUnchanged means the file already held these credentials and
	// was left untouched.
	CredentialsUnchanged CredentialRotation = "unchanged"
)

// RotateEnvCredentials replaces ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET in the
// .env at envPath, keeping every other entry. Unlike WriteEnvFromValues it
// leaves no .env.bak: a backup would keep the credentials being retired on
// disk, so one left by an earlier run is removed too. The file is replaced
// atomically with mode 0600, and an .env that already holds the values is not
// rewritten. Errors never include either value.
func RotateEnvCredentials(envPath, clientID, clientSecret string) (CredentialRotation, error) {
	if clientID == "" || clientSecret == "" {
		return "", fmt.Errorf("rotating credentials: client ID and secret must both be non-empty")
	}
	cleanPath := filepath.Clean(envPath)

	existed := false
	current, err := parseEnvFile(cleanPath)
	switch {
	case err == nil:
		existed = true
		if current[envClientID] == clientID && current[envClientSecret] == clientSecret {
			// The .env is current, but a .bak from an earlier wizard run can
			// still hold a retired secret, and the file mode may be loose.
			if err := removeEnvBackup(cleanPath); err != nil {
				return "", err
			}
			// armis:ignore cwe:73 reason:path derived from known plugin dir + ".env"
			if err := os.Chmod(cleanPath, 0o600); err != nil {
				return "", fmt.Errorf("restricting %s: %w", filepath.Base(cleanPath), err)
			}
			return CredentialsUnchanged, nil
		}
	case os.IsNotExist(err):
	default:
		return "", fmt.Errorf("reading %s: %w", filepath.Base(cleanPath), err)
	}

	vars := [][2]string{{envClientID, clientID}, {envClientSecret, clientSecret}}
	if err := setEnvFileVars(cleanPath, vars, false); err != nil {
		return "", fmt.Errorf("rotating credentials in %s: %w", cleanPath, err)
	}
	if err := removeEnvBackup(cleanPath); err != nil {
		return "", err
	}
	if existed {
		return CredentialsRotated, nil
	}
	return CredentialsWritten, nil
}

func removeEnvBackup(envPath string) error {
	// armis:ignore cwe:73 reason:path derived from known plugin dir + ".env.bak"
	if err := os.Remove(envPath + ".bak"); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing stale %s.bak: %w", filepath.Base(envPath), err)
	}
	return nil
}

// armis:ignore cwe:73 reason:called only from WriteEnvFromValues with paths from known plugin dir
func copyFile(src, dst string) error {
	in, err := os.Open(filepath.Clean(src)) //nolint:gosec // src from known plugin dir
	if err != nil {
		return err
	}
	defer in.Close() //nolint:errcheck // read-only file, close error is informational

	out, err := os.OpenFile(filepath.Clean(dst), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // dst from known plugin dir
	if err != nil {
		return err
	}

	if _, err = io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// venvPython returns the path to the Python interpreter inside a venv.
func venvPython(pluginDir string) string {
	return venvInterpreter(filepath.Join(pluginDir, ".venv"))
}
