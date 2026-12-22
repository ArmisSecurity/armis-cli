package install

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Masterminds/semver/v3"
	"gopkg.in/yaml.v3"

	"github.com/ArmisSecurity/armis-cli/internal/httpclient"
)

// maxHandshakeLineSize bounds a single line read from a spawned MCP server's
// stdout during the doctor's live handshake — generous for a JSON-RPC
// initialize response, but small enough to stop a broken or hostile server
// process from growing the read buffer without limit (CWE-770).
const maxHandshakeLineSize = 1 << 20 // 1 MB

// knowledgeJSONIdentifier and knowledgeCodexIdentifier are the substrings used
// to spot a knowledge-bridge entry in an editor config, mirroring how
// mcpServerName/codexMCPServerName identify the scanner. The knowledge server
// name carries an env suffix (e.g. "armis-knowledge-dev"), so exact-key checks
// don't work here — a substring match does, the same way agentdetect matches
// the scanner's identifier.
const (
	knowledgeJSONIdentifier  = "armis-knowledge"
	knowledgeCodexIdentifier = "armis_knowledge"
)

// DefaultHandshakeTimeout bounds how long RunDoctor waits for an MCP server to
// answer the initialize handshake before reporting it as unresponsive.
const DefaultHandshakeTimeout = 10 * time.Second

// networkProbeTimeout bounds the server-runtime network probe.
const networkProbeTimeout = 30 * time.Second

// CheckStatus is the outcome of a single doctor check.
type CheckStatus string

// ComponentInstall is the component of the check reporting a missing install
// manifest.
const ComponentInstall = "install"

const (
	StatusOK   CheckStatus = "ok"
	StatusWarn CheckStatus = "warn"
	StatusFail CheckStatus = "fail"
	// StatusInfo carries guidance for things the doctor can't verify locally
	// (e.g. organization-level Copilot policy). It never affects the exit code.
	StatusInfo CheckStatus = "info"
)

// FixAction names a repair `mcp doctor --fix` can perform for a check.
type FixAction string

const (
	FixNone FixAction = ""
	// FixReregister rewrites the editor registrations recorded in the manifest.
	FixReregister FixAction = "reregister"
	// FixReinstall re-downloads the plugin and rebuilds its venv, then
	// re-registers every editor.
	FixReinstall FixAction = "reinstall"
	// FixSetProxy writes a proxy the doctor verified works into the plugin's
	// .env, so the server uses it on its next start.
	FixSetProxy FixAction = "set-proxy"
	// FixBlocked marks a check that --fix cannot safely repair and that
	// blocks FixReregister/FixReinstall for every editor: re-registering
	// reads the editor's config as a map first, and a config that fails to
	// parse reads back as empty, so writing it out again would drop every
	// other server the user configured in that file.
	FixBlocked FixAction = "blocked"
)

// DoctorCheck is one diagnostic result reported by RunDoctor.
type DoctorCheck struct {
	Component   string      `json:"component"`
	Name        string      `json:"name"`
	Status      CheckStatus `json:"status"`
	Detail      string      `json:"detail"`
	Remediation string      `json:"remediation,omitempty"`
	Fix         FixAction   `json:"fix,omitempty"`
	// Editor names the editor this check is about ("" for checks on the
	// server itself), so the compact view can fold editors into one line.
	Editor string `json:"editor,omitempty"`
	// Summary is a short phrase for the compact view ("5 tools"). Checks
	// without one are only counted there.
	Summary string `json:"-"`
	// Pinned keeps an informational check visible in the compact view, for
	// guidance users need even when every check passes.
	Pinned bool `json:"-"`
}

// hint attaches remediation text a user can act on without support.
func (c *DoctorCheck) hint(remediation string) *DoctorCheck {
	c.Remediation = remediation
	return c
}

// short sets the check's phrase for the compact view.
func (c *DoctorCheck) short(summary string) *DoctorCheck {
	c.Summary = summary
	return c
}

// pin keeps an informational check visible in the compact view.
func (c *DoctorCheck) pin() *DoctorCheck {
	c.Pinned = true
	return c
}

// forEditor tags the check as being about the named editor.
func (c *DoctorCheck) forEditor(name string) *DoctorCheck {
	c.Editor = name
	return c
}

// fix marks the check as repairable by `mcp doctor --fix`.
func (c *DoctorCheck) fix(action FixAction, remediation string) *DoctorCheck {
	c.Fix = action
	c.Remediation = remediation
	return c
}

// DoctorReport is the full set of diagnostic results from RunDoctor.
type DoctorReport struct {
	Checks []DoctorCheck `json:"checks"`
	// Artifacts holds raw diagnostic material (full server stderr, config
	// excerpts, log tails) for the support bundle. Keyed by bundle file name.
	// Kept out of the JSON report, which stays a concise list of checks.
	Artifacts map[string]string `json:"-"`
	// envFix holds the .env update FixSetProxy applies.
	envFix *envFix
	// secrets are credential values seen during the run, scrubbed verbatim
	// from everything written to the support bundle.
	secrets []string
}

// add appends a check and returns it so a hint or fix can be attached. The
// pointer is only valid until the next add.
func (r *DoctorReport) add(component, name string, status CheckStatus, detail string) *DoctorCheck {
	r.Checks = append(r.Checks, DoctorCheck{Component: component, Name: name, Status: status, Detail: detail})
	return &r.Checks[len(r.Checks)-1]
}

// addEditor appends a check about an editor's registration, named after the
// editor.
func (r *DoctorReport) addEditor(component, editor string, status CheckStatus, detail string) *DoctorCheck {
	return r.add(component, editor, status, detail).forEditor(editor)
}

func (r *DoctorReport) artifact(name, content string) {
	if r.Artifacts == nil {
		r.Artifacts = make(map[string]string)
	}
	r.Artifacts[name] = content
}

// HasFailures reports whether any check in the report failed.
func (r *DoctorReport) HasFailures() bool {
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			return true
		}
	}
	return false
}

// HasProblems reports whether any check failed or warned.
func (r *DoctorReport) HasProblems() bool {
	for _, c := range r.Checks {
		if c.Status == StatusFail || c.Status == StatusWarn {
			return true
		}
	}
	return false
}

// Fixes returns the distinct repairs `--fix` can apply for failing or warning
// checks. FixReinstall subsumes FixReregister, so at most one of the two is
// returned; FixSetProxy is independent and comes first.
func (r *DoctorReport) Fixes() []FixAction {
	var out []FixAction
	var reregister, reinstall, setProxy bool
	for _, c := range r.Checks {
		if c.Status != StatusFail && c.Status != StatusWarn {
			continue
		}
		switch c.Fix {
		case FixReinstall:
			reinstall = true
		case FixReregister:
			reregister = true
		case FixSetProxy:
			setProxy = r.envFix != nil
		}
	}
	if setProxy {
		out = append(out, FixSetProxy)
	}
	if !r.HasBlockedRegistration() {
		switch {
		case reinstall:
			out = append(out, FixReinstall)
		case reregister:
			out = append(out, FixReregister)
		}
	}
	return out
}

// HasBlockedRegistration reports whether any check is marked FixBlocked,
// meaning at least one editor's config file failed to parse. Reregistering
// any editor goes through the same manifest-wide update, so this blocks
// FixReregister/FixReinstall entirely rather than risk rewriting that
// editor's config from an empty map.
func (r *DoctorReport) HasBlockedRegistration() bool {
	for _, c := range r.Checks {
		if (c.Status == StatusFail || c.Status == StatusWarn) && c.Fix == FixBlocked {
			return true
		}
	}
	return false
}

// envFix is a verified set of variables to add to a .env file.
type envFix struct {
	EnvFile string
	Vars    [][2]string
}

// ApplyEnvFix performs FixSetProxy: it writes the verified variables into the
// plugin's .env, keeping everything else in the file. It returns a
// description of the change with credentials masked.
func (r *DoctorReport) ApplyEnvFix() (string, error) {
	if r.envFix == nil {
		return "", nil
	}
	if err := SetEnvFileVars(r.envFix.EnvFile, r.envFix.Vars); err != nil {
		return "", fmt.Errorf("updating %s: %w", r.envFix.EnvFile, err)
	}
	parts := make([]string, 0, len(r.envFix.Vars))
	for _, kv := range r.envFix.Vars {
		parts = append(parts, kv[0]+"="+maskURLUserinfo(kv[1]))
	}
	return fmt.Sprintf("set %s in %s", strings.Join(parts, ", "), r.envFix.EnvFile), nil
}

// DoctorOptions configures RunDoctor.
type DoctorOptions struct {
	// Handshake, when true, spawns each registered MCP server and runs a live
	// MCP session over stdio (initialize, tools/list, a diagnostic tool call),
	// and runs the network checks.
	Handshake bool
	// Timeout bounds how long the handshake waits for a response. Defaults to
	// DefaultHandshakeTimeout when zero.
	Timeout time.Duration
	// AuthCheck, when set and Handshake is true, exchanges the scanner's
	// client credentials for a token at baseURL (the host the server calls)
	// and returns the region the token was issued for ("" when unknown).
	// Injected by the caller so this package stays independent of the auth
	// client.
	AuthCheck func(ctx context.Context, baseURL, clientID, clientSecret string) (region string, err error)
	// NetCheck, when set and Handshake is true, checks the connection to the
	// Armis API with the CLI's own HTTP stack and writes the step-by-step
	// report to w. It returns whether the API was reachable. Injected by the
	// caller so this package stays independent of the transport.
	NetCheck func(ctx context.Context, url string, w io.Writer) bool
	// Deep, when true (and Handshake is true), also calls the scanner's
	// scan_file on a small throwaway file. Unlike debug_config, scan_file runs
	// git and calls the Armis API, so it finds stalls on the real scan path.
	// It sends the file's content (a trivial snippet) to the Armis API.
	Deep bool
	// WorkspaceDir is where a workspace-level .vscode/mcp.json is looked for.
	// Defaults to the current directory.
	WorkspaceDir string
}

// doctorRun carries state shared by the checks of a single RunDoctor call.
type doctorRun struct {
	report *DoctorReport
	opts   DoctorOptions
	// probes caches live-session outcomes by launch, so an editor entry that
	// launches exactly what an earlier check already ran isn't spawned twice.
	probes map[string]*probeOutcome
	// manifestConfigs are config files already covered by manifest checks,
	// so VS Code discovery doesn't report them twice.
	manifestConfigs map[string]bool
	// scannerVersion is the installed scanner plugin version, used to match
	// known bugs when a spawned server doesn't report its own.
	scannerVersion string
	// deepDir and deepFile are the throwaway scan target, created on first use.
	deepDir, deepFile string
}

// deepProbeFile returns the file the deep probe scans, creating it on first
// use, or "" when Deep is off or the file can't be made. It lives under the
// home directory because the scanner only accepts paths under home or /tmp,
// and the OS temp dir (e.g. /var/folders on macOS) is neither. It is a git
// repository whose committed copy is empty, so the server's `git diff HEAD`
// succeeds and returns changed lines, as it does for a file edited in a real repo.
func (d *doctorRun) deepProbeFile() string {
	if !d.opts.Deep {
		return ""
	}
	if d.deepFile != "" {
		return d.deepFile
	}
	home, err := os.UserHomeDir()
	if err == nil {
		d.deepDir, err = os.MkdirTemp(home, ".armis-doctor-")
	}
	if err != nil {
		d.report.add("scanner", "deep probe", StatusWarn, "could not create a scratch file for the scan call: "+err.Error())
		return ""
	}
	file := filepath.Join(d.deepDir, deepProbeName)
	initDeepProbeRepo(d.deepDir, file)
	if err := os.WriteFile(file, []byte("def add(a, b):\n    return a + b\n"), 0o600); err != nil {
		d.report.add("scanner", "deep probe", StatusWarn, "could not create a scratch file for the scan call: "+err.Error())
		return ""
	}
	d.deepFile = file
	return file
}

const deepProbeName = "armis_doctor_probe.py"

// initDeepProbeRepo makes dir a git repository with an empty file committed
// at file. Best effort: if git is missing or a step fails, the scan takes the
// no-repository or no-HEAD path instead.
func initDeepProbeRepo(dir, file string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	git := func(args ...string) error {
		// armis:ignore cwe:78 reason:fixed git subcommands run in a directory this process just created
		return exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...).Run() //nolint:gosec // fixed subcommands in our own scratch dir
	}
	if err := git("init", "-q"); err != nil {
		return
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		return
	}
	if err := git("add", "--", deepProbeName); err != nil {
		return
	}
	// The user's git config may lack an identity, require signing, or set
	// global hooks (possibly an Armis scan hook); none of that should apply
	// to a scratch commit.
	_ = git(
		"-c", "user.name=armis-cli mcp doctor",
		"-c", "user.email=mcp-doctor@armis.invalid",
		"-c", "commit.gpgsign=false",
		"-c", "core.hooksPath="+filepath.Join(dir, ".git", "no-hooks"),
		"commit", "-q", "--no-verify", "-m", "mcp doctor probe",
	)
}

// close removes the deep probe's scratch directory.
func (d *doctorRun) close() {
	if d.deepDir != "" {
		_ = os.RemoveAll(d.deepDir)
	}
}

// workspaceDir returns opts.WorkspaceDir, defaulting to the current directory.
func (d *doctorRun) workspaceDir() string {
	if d.opts.WorkspaceDir != "" {
		return d.opts.WorkspaceDir
	}
	wd, _ := os.Getwd()
	return wd
}

type probeOutcome struct {
	component, name string // the check that ran it
	ok              bool
	// failure is the failing check's name and detail, so a launch reported by
	// reference says why it fails instead of only that it does.
	failure string
}

func newDoctorRun(opts DoctorOptions) *doctorRun {
	return &doctorRun{
		report:          &DoctorReport{},
		opts:            opts,
		probes:          make(map[string]*probeOutcome),
		manifestConfigs: make(map[string]bool),
	}
}

// RunDoctor inspects everything armis-cli install may have registered — the
// shared scanner plugin, the knowledge bridge, and every editor config
// recorded in the install manifest — and, when requested, spawns each MCP
// server to confirm it actually answers a protocol handshake and serves tools.
// VS Code gets extra checks (all install variants and profiles, workspace
// configs, chat settings, Group Policy, and its MCP logs) since Copilot's MCP
// support has the most ways to silently not load a server.
func RunDoctor(opts DoctorOptions) *DoctorReport {
	d := newDoctorRun(opts)
	defer d.close()
	report := d.report

	ei := NewEditorInstaller()
	report.artifact("system.txt", systemInfo())
	manifest := ReadManifest(ei.PluginDir())
	if manifest == nil {
		report.add(ComponentInstall, "manifest", StatusFail,
			fmt.Sprintf("no install manifest found at %s", ei.PluginDir())).
			hint("Run: armis-cli install")
		checkVSCode(d, ei.PluginDir(), false)
		return report
	}
	if b, err := json.MarshalIndent(manifest, "", "  "); err == nil {
		report.artifact("manifest.json", string(b))
	}
	for _, e := range manifest.Editors {
		d.manifestConfigs[filepath.Clean(e.ConfigFile)] = true
	}

	checkScannerPlugin(d, ei)
	checkManifestEditors(d, "scanner", mcpServerName, manifest.Editors)
	checkClaudeSection(report, "scanner", manifest.Claude, pluginName)
	checkCodexSection(report, "scanner", manifest.Codex, codexMCPServerName)
	checkCodexHookTrust(report)

	if manifest.Knowledge != nil {
		checkKnowledgePlugin(d, manifest.Knowledge)
		checkManifestEditors(d, "knowledge", knowledgeJSONIdentifier, manifest.Knowledge.Editors)
		checkClaudeSection(report, "knowledge", manifest.Knowledge.Claude, knowledgeJSONIdentifier)
		checkCodexSection(report, "knowledge", manifest.Knowledge.Codex, knowledgeCodexIdentifier)
	}

	_, hasVSCode := manifest.Editors[EditorVSCode]
	if _, ok := manifest.Editors[EditorVSCodeInsiders]; ok {
		hasVSCode = true
	}
	checkVSCode(d, ei.PluginDir(), hasVSCode)

	report.dedupeRemediations()
	return report
}

// dedupeRemediations keeps a long hint shared by several problem checks (one
// root cause seen from the version, the log, and the live probe) in full on
// the first only, and points the rest back to it. Fix actions are untouched.
func (r *DoctorReport) dedupeRemediations() {
	first := make(map[string]string)
	label := func(c *DoctorCheck) string {
		if c.Editor != "" {
			return c.Editor + " " + c.Name
		}
		return strings.TrimSpace(c.Component + " " + c.Name)
	}
	for i := range r.Checks {
		c := &r.Checks[i]
		if c.Remediation == "" || c.Status == StatusOK || c.Status == StatusInfo || len(c.Remediation) < 120 {
			continue
		}
		if name, ok := first[c.Remediation]; ok {
			c.Remediation = "Same cause and fix as the " + strconv.Quote(name) + " check above."
			continue
		}
		first[c.Remediation] = label(c)
	}
}

// checkScannerPlugin verifies the scanner's files, venv, and credentials and,
// when enabled, runs the live session and network checks.
func checkScannerPlugin(d *doctorRun, ei *EditorInstaller) {
	const component = "scanner"
	report := d.report
	pythonPath := venvPython(ei.PluginDir())
	serverPy := filepath.Join(ei.PluginDir(), "server.py")

	d.scannerVersion = ei.GetInstalledVersion()
	versionRow := len(report.Checks)
	checkPluginVersion(d, component, d.scannerVersion, "")
	awaitLatest := lookupLatestPlugin(d)
	defer func() { refreshPluginVersion(d, component, versionRow, d.scannerVersion, awaitLatest()) }()

	if !isExecutableFile(pythonPath) {
		report.add(component, "python venv", StatusFail, fmt.Sprintf("missing or not executable: %s", pythonPath)).
			fix(FixReinstall, "Rebuild the venv: armis-cli mcp doctor --fix")
		return
	}
	pyVersion, ok := checkVenvBase(report, component, filepath.Join(ei.PluginDir(), ".venv"))
	if !ok {
		return
	}
	report.add(component, "python venv", StatusOK, withPythonVersion(pythonPath, pyVersion))

	if _, err := os.Stat(serverPy); err != nil {
		report.add(component, "server script", StatusFail, fmt.Sprintf("missing: %s", serverPy)).
			fix(FixReinstall, "Reinstall the plugin: armis-cli mcp doctor --fix")
		return
	}
	report.add(component, "server script", StatusOK, serverPy)

	env, _ := parseEnvFile(ei.EnvFilePath())
	ep := scannerEndpoint(env, d.scannerVersion)
	if ep.Rejected != "" {
		report.add(component, "API endpoint", StatusFail, ep.Rejected).
			hint(ep.rejectedHint())
	} else {
		report.add(component, "API endpoint", StatusOK, ep.describe())
	}
	env = checkCredentials(report, component, ei.EnvFilePath(), ep.sessionIssuers())
	target := checkSessionRegion(report, component, env, ep, ei.EnvFilePath())

	// Plugin versions that keep their own log write it here; include the
	// recent part in the support bundle.
	if b, err := readBoundedConfigFile(filepath.Join(ei.PluginDir(), "logs", "server.log")); err == nil && len(b) > 0 {
		log := tail(string(b), 64<<10)
		report.artifact("scanner/server.log", log+"\n")
		checkServerLogToolCalls(d, component, log, d.scannerVersion)
	}

	if d.opts.Handshake {
		// The canonical check launches with the .env merged in, which is what
		// VS Code does via envFile; editors without envFile rely on the server
		// loading .env itself, which it does from its own directory.
		d.probe(component, "", serverLaunch{Command: pythonPath, Args: []string{serverPy}, EnvFile: ei.EnvFilePath(), Env: env})
		target = checkAuth(d, component, env, target, ei.EnvFilePath())
		checkServerNetwork(d, component, pythonPath, env, ei.EnvFilePath(), target.APIURL, false)
		checkCLINetwork(d, component, target.APIURL)
	}
}

// checkCLINetwork runs the same connection check as 'armis-cli mcp doctor --network'. The
// server's Python runtime and the CLI resolve proxies differently (the CLI
// follows the Windows system proxy and PAC file, Python does not), so one can
// reach the API while the other cannot.
func checkCLINetwork(d *doctorRun, component, url string) {
	if d.opts.NetCheck == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*networkProbeTimeout+5*time.Second)
	defer cancel()
	var report bytes.Buffer
	ok := d.opts.NetCheck(ctx, url, &report)
	d.report.artifact(sanitizeArtifactName(component)+"/cli-net-check.txt", report.String())
	if !ok {
		d.report.add(component, "CLI network", StatusFail, url+" is not reachable with the CLI's network settings").
			hint("Run 'armis-cli mcp doctor --network' for the step-by-step report: which proxy the CLI uses, where the TLS handshake stops, and whether a direct connection works. The same report is in the support bundle.")
		return
	}
	d.report.add(component, "CLI network", StatusOK, url+" reachable from the CLI").short("CLI reaches API")
}

// checkVenvBase verifies the interpreter a venv was created from still
// exists. A venv's python.exe on Windows is a thin launcher that execs the
// base interpreter recorded in pyvenv.cfg; uninstalling or upgrading that
// Python leaves a venv whose python.exe exists but can't start ("No Python
// at ..."). Returns false after reporting a failure, and the Python version
// pyvenv.cfg records ("" if none).
func checkVenvBase(report *DoctorReport, component, venvDir string) (string, bool) {
	cfgPath := filepath.Join(venvDir, "pyvenv.cfg")
	b, err := readBoundedConfigFile(cfgPath)
	if err != nil {
		return "", true // older/unusual venvs may lack it; the handshake still catches a broken one
	}
	report.artifact(sanitizeArtifactName(component)+"/pyvenv.cfg", string(b))
	var version string
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "version", "version_info":
			version = strings.TrimSpace(v)
		case "home":
			home := strings.TrimSpace(v)
			if home == "" {
				continue
			}
			if _, err := os.Stat(home); err != nil {
				report.add(component, "python venv", StatusFail,
					fmt.Sprintf("the venv's base Python (%s) no longer exists — Python was likely uninstalled or upgraded", home)).
					fix(FixReinstall, "Rebuild the venv against a current Python: armis-cli mcp doctor --fix")
				return version, false
			}
		}
	}
	return version, true
}

// withPythonVersion appends the venv's Python version to its path, if known.
func withPythonVersion(pythonPath, version string) string {
	if version == "" {
		return pythonPath
	}
	return pythonPath + " (Python " + version + ")"
}

func checkKnowledgePlugin(d *doctorRun, k *ManifestKnowledge) {
	const component = "knowledge"
	report := d.report

	if k.SHA != "" {
		report.add(component, "bridge commit", StatusOK, k.SHA).short("commit " + k.SHA[:min(len(k.SHA), 7)])
	}

	found := false
	venvFound := false
	for _, kenv := range []KnowledgeEnv{KnowledgeEnvProd, KnowledgeEnvStage, KnowledgeEnvDev} {
		sub := string(kenv)
		envDir := filepath.Join(k.PluginDir, sub)
		bridge := filepath.Join(envDir, "bridge.py")
		if _, err := os.Stat(bridge); err != nil {
			continue
		}
		found = true

		// Fetch extracts the whole knowledge repo (see EnvDir's doc comment),
		// so every environment's bridge.py lands on disk even though only the
		// one the user actually chose gets a venv (createPluginVenv is only
		// called for that EnvDir). A sibling env with bridge.py but no .venv/
		// at all was never installed here — skip it rather than reporting a
		// false failure; only flag a venv as broken once it was set up.
		if _, err := os.Stat(filepath.Join(envDir, ".venv")); err != nil {
			continue
		}
		venvFound = true

		subComponent := component + " " + sub
		pythonPath := venvPython(envDir)
		if !isExecutableFile(pythonPath) {
			report.add(subComponent, "python venv", StatusFail, fmt.Sprintf("missing or not executable: %s", pythonPath)).
				fix(FixReinstall, "Rebuild the venv: armis-cli mcp doctor --fix")
			continue
		}
		pyVersion, ok := checkVenvBase(report, subComponent, filepath.Join(envDir, ".venv"))
		if !ok {
			continue
		}
		report.add(subComponent, "python venv", StatusOK, withPythonVersion(pythonPath, pyVersion))

		envFile := filepath.Join(envDir, ".env")
		env := checkCredentials(report, subComponent, envFile, nil)

		if d.opts.Handshake {
			d.probe(subComponent, "", serverLaunch{Command: pythonPath, Args: []string{bridge}, EnvFile: envFile, Env: env})
			checkServerNetwork(d, subComponent, pythonPath, env, envFile, knowledgeAPIURL(kenv, env), true)
		}
	}
	switch {
	case !found:
		report.add(component, "bridge", StatusFail, fmt.Sprintf("no bridge.py found under %s", k.PluginDir)).
			fix(FixReinstall, "Reinstall Armis Knowledge: armis-cli mcp doctor --fix")
	case !venvFound:
		report.add(component, "python venv", StatusFail, fmt.Sprintf("bridge.py found under %s but no environment has a .venv — install may have failed", k.PluginDir)).
			fix(FixReinstall, "Reinstall Armis Knowledge: armis-cli mcp doctor --fix")
	}
}

// credentialsHint is how a user re-enters client credentials without support.
const credentialsHint = "Re-enter your client ID and secret with: armis-cli install --interactive " +
	"(or set ARMIS_CLIENT_ID and ARMIS_CLIENT_SECRET in this file). " +
	"If you sign in with SSO instead, you can ignore this."

// credentialsMissingHint is shown when neither the .env nor an armis-cli login
// can authenticate the server.
const credentialsMissingHint = "Neither this file nor ~/.armis/.sessions (written by 'armis-cli auth login') has usable credentials. " +
	"Editors start servers without your shell's exports, so ARMIS_CLIENT_ID/ARMIS_CLIENT_SECRET set in a terminal are lost on restart " +
	"and never reach servers launched by VS Code. Either run 'armis-cli install --interactive' to save a client ID and secret to this file, " +
	"or run 'armis-cli auth login' to sign in with SSO."

const sessionCredentialsDetail = //nolint:gosec // G101: message text, not a credential
"no client credentials in .env; the server will use the armis-cli login in ~/.armis/.sessions"

// checkCredentials validates envFile carries both required credentials and
// returns its contents for reuse by a following live handshake. Without them
// the server needs an armis-cli login under one of issuers (none accepts any
// login).
func checkCredentials(report *DoctorReport, component, envFile string, issuers []string) map[string]string {
	env, err := parseEnvFile(envFile)
	if err != nil {
		checkSessionLogin(report, component, issuers, fmt.Sprintf("%s: %v", envFile, err))
		return env
	}
	keys := make([]string, 0, len(env))
	for k, v := range env {
		keys = append(keys, k)
		switch {
		case isSecretKey(k) && v != "":
			report.secrets = append(report.secrets, v)
		case strings.Contains(strings.ToUpper(k), "PROXY") && v != "" && maskURLUserinfo(v) != v:
			// Only the credentials embedded in a proxy URL are secret; the
			// host/port on their own are useful diagnostic detail worth
			// keeping readable in the bundle.
			report.secrets = append(report.secrets, v)
		}
	}
	sort.Strings(keys)
	report.artifact(sanitizeArtifactName(component)+"/env-keys.txt",
		"Variables set in "+envFile+" (values omitted):\n"+strings.Join(keys, "\n")+"\n")

	if raw, rerr := readBoundedConfigFile(envFile); rerr == nil && bytes.HasPrefix(raw, utf8BOM) {
		report.add(component, "credentials file", StatusWarn,
			fmt.Sprintf("%s starts with a UTF-8 byte-order mark", envFile)).
			hint("Some editors and the server's .env loader misread the first variable when a BOM is present. Re-save the file as \"UTF-8\" (not \"UTF-8 with BOM\").")
	}
	if env["ARMIS_CLIENT_ID"] == "" || env["ARMIS_CLIENT_SECRET"] == "" {
		checkSessionLogin(report, component, issuers,
			fmt.Sprintf("ARMIS_CLIENT_ID/ARMIS_CLIENT_SECRET not set in %s and no armis-cli login found", envFile))
		return env
	}
	report.add(component, "credentials", StatusOK, "configured")
	return env
}

// checkAuth exchanges the scanner's client credentials for a token at the
// host the server exchanges them at, proving they're valid for this tenant
// before the user ever reaches a tool call, and that the token's region is
// served by the host the server calls. It returns that host.
func checkAuth(d *doctorRun, component string, env map[string]string, ep Endpoint, envFile string) Endpoint {
	if d.opts.AuthCheck == nil || ep.Rejected != "" || env["ARMIS_CLIENT_ID"] == "" || env["ARMIS_CLIENT_SECRET"] == "" {
		return ep
	}
	// An explicit SSO opt-in makes the server ignore client credentials, so
	// validating them would report on unused config.
	if sso, source := ssoOptIn(env); sso {
		d.report.add(component, "authentication", StatusInfo,
			"ARMIS_DEFAULT_AUTH_METHOD=sso is set "+source+": the server ignores the client ID and secret and signs in with the armis-cli login (SSO)")
		return ep
	}
	ctx, cancel := context.WithTimeout(context.Background(), networkProbeTimeout)
	defer cancel()
	tokenRegion, err := d.opts.AuthCheck(ctx, ep.Issuer, env["ARMIS_CLIENT_ID"], env["ARMIS_CLIENT_SECRET"])
	if err != nil {
		msg := err.Error()
		c := d.report.add(component, "authentication", StatusFail, msg)
		lower := strings.ToLower(msg)
		switch {
		case strings.Contains(lower, "401") || strings.Contains(lower, "403") ||
			strings.Contains(lower, "invalid") || strings.Contains(lower, "unauthorized"):
			c.hint("The client ID/secret were rejected. They may be revoked, expired, or for another tenant. " + credentialsHint)
		case strings.Contains(lower, "x509") || strings.Contains(lower, "certificate"):
			c.hint("TLS verification failed. Your network may be intercepting HTTPS; ask IT for the corporate root CA to be installed in the Windows certificate store.")
		case strings.Contains(lower, "tls handshake timeout") || strings.Contains(lower, "proxyconnect"):
			c.hint("The CLI's connection to the API stalled at a proxy or firewall. Run 'armis-cli mcp doctor --network' to see which proxy the CLI uses and whether a direct connection works.")
		default:
			c.hint("Check network access to the Armis API from this machine (proxy, firewall, VPN).")
		}
		return ep
	}
	d.report.add(component, "authentication", StatusOK, "the client ID and secret in .env were accepted by "+ep.Issuer).
		short("credentials accepted")
	return checkRegion(d.report, component, ep, tokenRegion, "client credentials' token", envFile)
}

// checkSessionRegion compares the region of the armis-cli login a server
// without client credentials (or under an SSO opt-in) signs in with against
// the host it calls, and returns the host it calls with that login.
func checkSessionRegion(report *DoctorReport, component string, env map[string]string, ep Endpoint, envFile string) Endpoint {
	if sso, _ := ssoOptIn(env); !sso && env["ARMIS_CLIENT_ID"] != "" && env["ARMIS_CLIENT_SECRET"] != "" {
		return ep
	}
	issuer, tok := chooseSession(usableSessions(), ep.sessionIssuers())
	if tok == nil {
		return ep
	}
	if issuer != ep.Issuer {
		ep = Endpoint{APIURL: issuer + "/api/v1", Issuer: issuer, Source: "the armis-cli login's host", FollowsToken: true}
	}
	return checkRegion(report, component, ep, sessionRegion(tok), "armis-cli login", envFile)
}

// checkServerNetwork runs the network probe with the server's own Python
// runtime, which is where TLS-inspection and proxy problems actually bite.
//
// url is the API the server calls. knowledge selects the bridge's remediation
// text and skips the system-proxy auto-fix, which is wired to the scanner.
func checkServerNetwork(d *doctorRun, component, python string, env map[string]string, envFile, url string, knowledge bool) {
	if caFile := firstNonEmpty(env["SSL_CERT_FILE"], os.Getenv("SSL_CERT_FILE")); caFile != "" {
		// armis:ignore cwe:22 reason:stat-only existence check of the user's own SSL_CERT_FILE setting
		if _, err := os.Stat(caFile); err != nil { //nolint:gosec // stat-only check of the user's own setting
			d.report.add(component, "CA bundle", StatusFail, fmt.Sprintf("SSL_CERT_FILE points to a missing file: %s", caFile)).
				hint("Fix the SSL_CERT_FILE path in " + envFile + " (or your environment) to point at your organization's root CA PEM file.")
		}
	}
	out, err := networkProbe(python, env, url, networkProbeTimeout)
	d.report.artifact(sanitizeArtifactName(component)+"/network-probe.txt", fmt.Sprintf("GET %s\n%s\n", url, out))
	if err != nil {
		c := d.report.add(component, "server network", StatusFail, fmt.Sprintf("%s: %s", url, truncate(err.Error(), 300)))
		if knowledge {
			c.hint(knowledgeNetworkHint(err.Error(), envFile))
		} else {
			c.hint(networkHint(err.Error(), envFile))
		}
		if !knowledge && isConnectFailure(err.Error()) && !hasProxyEnv(env) {
			tryProxyFix(d, c, python, env, envFile, url)
		}
		return
	}
	// Any HTTP status proves reachability (the probe is unauthenticated, so
	// it's usually 401); showing it next to a pass reads like an error. The
	// status stays in the bundle's network-probe.txt.
	detail := url + " reachable from the server's Python runtime"
	if i := strings.Index(out, "(CA: "); i >= 0 {
		detail += " " + strings.TrimSpace(out[i:])
	}
	d.report.add(component, "server network", StatusOK, detail).short("API reachable")
}

// tryProxyFix handles the most common corporate-network failure: Python
// ignores the OS proxy settings the browser and CLI use. If the OS has a
// proxy configured and the probe succeeds through it, the check becomes
// auto-fixable by writing that proxy to .env. Nothing is written here.
func tryProxyFix(d *doctorRun, c *DoctorCheck, python string, env map[string]string, envFile, url string) {
	proxy := systemProxyLookup(python)
	if proxy == "" {
		return
	}
	withProxy := make(map[string]string, len(env)+1)
	for k, v := range env {
		withProxy[k] = v
	}
	withProxy[envHTTPSProxy] = proxy
	out, err := networkProbe(python, withProxy, url, networkProbeTimeout)
	masked := maskURLUserinfo(proxy)
	if masked != proxy {
		d.report.secrets = append(d.report.secrets, proxy)
	}
	d.report.artifact("scanner/network-probe-system-proxy.txt", fmt.Sprintf("GET %s via %s\n%s\n", url, masked, out))
	if err != nil {
		c.hint(c.Remediation + "\nThe system proxy " + masked + " was tried and also failed: " + truncate(err.Error(), 200))
		return
	}
	target, note := envFile, ""
	if networkEnv := httpclient.NetworkEnvPath(); networkEnv != "" && readsNetworkEnv(d.scannerVersion) {
		target, note = networkEnv, ", which is used only while the proxy can be reached"
	}
	d.report.envFix = &envFix{EnvFile: target, Vars: [][2]string{{envHTTPSProxy, proxy}}}
	c.fix(FixSetProxy, "Your system proxy "+masked+" works but the MCP server doesn't use it. "+
		"armis-cli mcp doctor --fix adds HTTPS_PROXY="+masked+" to "+target+note+"; then restart VS Code.")
}

// readsNetworkEnv reports whether a scanner plugin version reads
// ~/.armis/network.env. A proxy there is skipped while it can't be reached,
// so a laptop away from the office keeps working; one in .env is always used.
func readsNetworkEnv(version string) bool {
	v, err := semver.NewVersion(version)
	return err == nil && !v.LessThan(semver.MustParse(networkEnvPluginVersion))
}

// probe runs a live MCP session for launch and reports the handshake, tool
// listing, and diagnostic tool call as checks. label prefixes the check names
// ("" for the plugin's own launch, the editor name for an editor's entry). A
// launch identical to one already probed is reported by reference instead of
// being spawned again.
func (d *doctorRun) probe(component, label string, launch serverLaunch) {
	named := func(n string) string {
		if label == "" {
			return n
		}
		return label + " " + n
	}
	add := func(name string, status CheckStatus, detail string) *DoctorCheck {
		return d.report.add(component, named(name), status, detail).forEditor(label)
	}
	// Only the server's own launch contributes to the compact summary; an
	// editor's probe passing is already implied by the editor's ✓.
	short := func(c *DoctorCheck, summary string) {
		if label == "" {
			c.short(summary)
		}
	}

	key := launch.key()
	if prev, ok := d.probes[key]; ok {
		ref := prev.name
		if prev.component != component {
			ref = prev.component + " " + ref
		}
		if prev.ok {
			add("launch", StatusOK, fmt.Sprintf("same launch command as the %q check above", ref))
		} else {
			add("launch", StatusFail, fmt.Sprintf("same launch command as above, so it fails the same way: %s", prev.failure)).
				hint("See the " + strconv.Quote(ref) + " check above for the fix.")
		}
		return
	}
	outcome := &probeOutcome{component: component, name: named("live handshake")}
	d.probes[key] = outcome
	fail := func(name, detail string) *DoctorCheck {
		outcome.ok = false
		outcome.name = named(name)
		outcome.failure = named(name) + ": " + truncate(detail, 200)
		return add(name, StatusFail, detail)
	}

	hs := runHandshake(handshakeRequest{
		Command: launch.Command, Args: launch.Args, Env: launch.Env,
		Timeout: d.opts.Timeout, DeepFile: d.deepProbeFile(),
	})
	res, stderr, err := hs.Result, hs.Stderr, hs.Err
	report := d.report
	artifactName := sanitizeArtifactName(component + " " + named("live handshake"))
	if stderr != "" {
		report.artifact("stderr/"+artifactName+".txt", "$ "+launch.commandLine()+"\n\n"+stderr+"\n")
	}
	if hs.Transcript != "" {
		header := "$ " + launch.commandLine() + "\n" + timingLine(res) + "\n"
		report.artifact("transcripts/"+artifactName+".txt", header+hs.Transcript)
	}
	if hs.Stall != nil {
		report.artifact("stalls/"+artifactName+".txt", hs.Stall.text()+stackDumpText(stderr))
	}
	if err != nil {
		detail := err.Error()
		if stderr != "" {
			detail += " — stderr: " + tail(stderr, 300)
		}
		detail += stallDetail(hs.Stall, stderr)
		hint, action := launchHint(err, stderr, launch)
		fail("live handshake", detail).fix(action, hint)
		return
	}
	outcome.ok = true

	// The plugin logs its own version on startup; serverInfo.version is the
	// MCP SDK's on older plugins, which misleads anyone reading the report.
	version := pluginVersionFromStderr(stderr)
	if version == "" && component == "scanner" {
		version = d.scannerVersion
	}
	detail := "responded to initialize"
	if res.ServerName != "" {
		detail = res.ServerName + " responded"
		if v := firstNonEmpty(version, res.ServerVersion); v != "" {
			detail = fmt.Sprintf("%s v%s responded", res.ServerName, v)
		}
	}
	started := res.StartElapsed.Round(100 * time.Millisecond)
	detail += " in " + started.String()
	if res.StartElapsed > slowStartThreshold {
		add("live handshake", StatusWarn, detail+" (slow start)").
			hint("Slow starts are usually antivirus scanning the venv. If your editor gives up before the server is ready, ask IT to exclude " + filepath.Dir(filepath.Dir(filepath.Dir(launch.Command))) + " from real-time scanning.")
	} else {
		short(add("live handshake", StatusOK, detail), "starts in "+started.String())
	}

	switch {
	case res.ToolsErr != nil:
		fail("tools", "tools/list failed: "+res.ToolsErr.Error()).
			hint(launchHintText(res.ToolsErr, stderr, launch))
	case len(res.Tools) == 0:
		fail("tools", "server started but exposes no tools").
			fix(FixReinstall, "Reinstall the plugin: armis-cli mcp doctor --fix")
	default:
		short(add("tools", StatusOK, fmt.Sprintf("%d tools: %s", len(res.Tools), strings.Join(res.Tools, ", "))),
			fmt.Sprintf("%d tools", len(res.Tools)))
	}

	took := res.CallElapsed.Round(10 * time.Millisecond)
	switch {
	case isTimeout(res.DebugErr):
		// The server started and listed its tools, so a timeout here is a
		// hang inside the tool, not a cold start or antivirus.
		detail := fmt.Sprintf("%s never answered (gave up after %s), although the server started in %s and listed its tools",
			debugConfigTool, took, started)
		if receivedToolCall(stderr) {
			detail += "; its log shows it received the call"
		}
		detail += stallDetail(hs.Stall, stderr)
		hint, action := stallHint(component, version, hs.Stall)
		fail("tool call", detail).fix(action, hint)
	case isTimeout(res.RepeatErr):
		detail := fmt.Sprintf("%s answered in %s but never answered a second call (gave up after %s)",
			debugConfigTool, took, res.RepeatElapsed.Round(10*time.Millisecond))
		detail += stallDetail(hs.Stall, stderr)
		hint, action := stallHint(component, version, hs.Stall)
		fail("tool call", detail).fix(action, hint)
	case res.DebugErr != nil:
		fail("tool call", debugConfigTool+" failed: "+truncate(res.DebugErr.Error(), 300)).
			hint(launchHintText(res.DebugErr, stderr, launch))
	case res.DebugConfig != "":
		report.artifact(sanitizeArtifactName(component)+"/debug_config.txt", res.DebugConfig+"\n")
		summary := summarizeDebugConfig(res.DebugConfig)
		repeat := ""
		if res.RepeatErr == nil && res.RepeatElapsed > 0 {
			repeat = fmt.Sprintf(" (second call %s)", res.RepeatElapsed.Round(10*time.Millisecond))
		}
		if res.CallElapsed > slowToolCallThreshold {
			hint, action := stuckToolCallHint(component, version)
			add("tool call", StatusWarn, fmt.Sprintf("%s took %s%s (should be well under a second) — %s", debugConfigTool, took, repeat, summary)).
				fix(action, hint)
		} else {
			add("tool call", StatusOK, debugConfigTool+" succeeded in "+took.String()+repeat+" — "+summary)
		}
	}

	if res.DeepRan {
		d.reportDeepCall(component, version, res, hs, add, fail, short)
	}
}

// reportDeepCall reports the deep scan_file call.
func (d *doctorRun) reportDeepCall(component, version string, res *probeResult, hs handshakeOutcome,
	add func(string, CheckStatus, string) *DoctorCheck, fail func(string, string) *DoctorCheck,
	short func(*DoctorCheck, string)) {
	took := res.DeepElapsed.Round(10 * time.Millisecond)
	switch {
	case isTimeout(res.DeepErr):
		detail := fmt.Sprintf("%s never answered (gave up after %s), although debug_config answered in %s%s",
			scanFileTool, took, res.CallElapsed.Round(10*time.Millisecond), stallDetail(hs.Stall, hs.Stderr))
		hint, action := stallHint(component, version, hs.Stall)
		fail("scan call", detail).fix(action, hint)
	case res.DeepErr != nil:
		fail("scan call", scanFileTool+" failed: "+truncate(res.DeepErr.Error(), 300)).
			hint(launchHintText(res.DeepErr, hs.Stderr, serverLaunch{}))
	case res.DeepElapsed > deepSlowThreshold:
		add("scan call", StatusWarn, fmt.Sprintf("%s succeeded but took %s", scanFileTool, took)).
			hint("The server works but scans are slow. Compare with the 'server network' check; if the API is reachable quickly, the time is going to the scan itself. The bundle's transcripts/ folder has the timings.")
	default:
		short(add("scan call", StatusOK, fmt.Sprintf("%s succeeded in %s (debug_config took %s)",
			scanFileTool, took, res.CallElapsed.Round(10*time.Millisecond))), "scan works ("+took.String()+")")
	}
}

// deepSlowThreshold is the scan_file latency above which the doctor warns.
const deepSlowThreshold = 30 * time.Second

// timingLine renders the per-request timings of a session for the transcript.
func timingLine(res *probeResult) string {
	if res == nil {
		return "timings: initialize did not complete"
	}
	parts := []string{
		"initialize " + res.StartElapsed.Round(time.Millisecond).String(),
		"tools/list " + res.ListElapsed.Round(time.Millisecond).String(),
	}
	if res.CallElapsed > 0 {
		parts = append(parts, debugConfigTool+" "+res.CallElapsed.Round(time.Millisecond).String())
	}
	if res.RepeatElapsed > 0 {
		parts = append(parts, debugConfigTool+" (repeat) "+res.RepeatElapsed.Round(time.Millisecond).String())
	}
	if res.DeepRan {
		parts = append(parts, scanFileTool+" "+res.DeepElapsed.Round(time.Millisecond).String())
	}
	return "timings: " + strings.Join(parts, ", ")
}

// stallDetail renders what the doctor saw when a request stopped answering, as
// a suffix for a check's detail.
func stallDetail(st *stallInfo, stderr string) string {
	if st == nil {
		return ""
	}
	var parts []string
	if s := st.summary(); s != "" {
		parts = append(parts, s)
	}
	if tops := pythonThreadTops(stderr); len(tops) > 0 {
		parts = append(parts, "its threads were at "+strings.Join(tops[:min(len(tops), 4)], "; "))
	}
	if len(parts) == 0 {
		return ""
	}
	return " — " + strings.Join(parts, "; ")
}

// stackDumpText returns the thread dump in stderr, for the stall artifact.
func stackDumpText(stderr string) string {
	i := pyFatalRe.FindStringIndex(stderr)
	if i == nil {
		return ""
	}
	return "\nThread dump (SIGABRT with PYTHONFAULTHANDLER=1):\n" + stderr[i[0]:] + "\n"
}

func launchHintText(err error, stderr string, launch serverLaunch) string {
	h, _ := launchHint(err, stderr, launch)
	return h
}

// summarizeDebugConfig pulls the lines of debug_config output most useful at
// a glance into a single line.
func summarizeDebugConfig(out string) string {
	var parts []string
	for _, line := range strings.Split(out, "\n") {
		for _, p := range []string{"Auth method:", "API URL:", "Env:", "Git:"} {
			if strings.HasPrefix(strings.TrimSpace(line), p) {
				parts = append(parts, strings.TrimSpace(line))
			}
		}
	}
	if len(parts) == 0 {
		return truncate(strings.ReplaceAll(strings.TrimSpace(out), "\n", "; "), 120)
	}
	return strings.Join(parts, "; ")
}

// checkManifestEditors verifies, for every editor the manifest recorded a
// registration for, that the config file still exists, still contains an
// entry matching identifier, and that the entry's command still exists on
// disk. That last check matters most on Windows, where a profile rename, a
// drive-letter change, or a reinstall into a new plugin dir leaves editors
// pointing at a command path that no longer resolves — the entry is still
// present by name, so a name-only check would report this as healthy.
//
// With handshakes enabled it then launches exactly what the editor's config
// says (command, args, envFile, env) rather than what the manifest expects,
// since that's what the editor will actually run.
func checkManifestEditors(d *doctorRun, component, identifier string, editors map[EditorID]ManifestEntry) {
	report := d.report
	ids := make([]EditorID, 0, len(editors))
	for id := range editors {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	for _, id := range ids {
		entry := editors[id]
		name := string(id)
		if ed, ok := EditorByID(id); ok {
			name = ed.Name
		}

		// readBoundedConfigFile applies the same regular-file and size guards as
		// readJSONFileAsMap/readYAMLFileAsMap, so a non-regular or oversized
		// config is reported here rather than silently read as empty by
		// lookupEntry below and misreported as "entry not found".
		content, err := readBoundedConfigFile(entry.ConfigFile)
		if err != nil {
			report.addEditor(component, name, StatusFail, fmt.Sprintf("config file %s: %v", entry.ConfigFile, err)).
				fix(FixReregister, "Re-register the server: armis-cli mcp doctor --fix")
			continue
		}
		// readJSONFileAsMap/readYAMLFileAsMap also return an empty map on a
		// parse error, so a corrupted or non-object config (null, an array,
		// invalid YAML, ...) would otherwise fall through to the same "entry
		// not found" warning as a genuinely edited-out entry. Catch that case
		// explicitly. JSON configs are parsed as JSONC: VS Code's mcp.json
		// allows comments and trailing commas.
		var obj map[string]interface{}
		var parseErr error
		if entry.Format == configFormatContinue {
			parseErr = yaml.Unmarshal(content, &obj)
		} else {
			parseErr = json.Unmarshal(stripJSONC(content), &obj)
		}
		// Both unmarshalers accept a top-level `null` without error (obj just
		// stays nil), so an err-only check would miss it — require a non-nil
		// object too.
		if parseErr == nil && obj == nil {
			parseErr = fmt.Errorf("top-level value is not an object")
		}
		if parseErr != nil {
			// Not auto-fixable: re-registering would start from an empty map
			// and drop every other server the user configured in this file.
			report.addEditor(component, name, StatusFail, fmt.Sprintf("config file %s is not valid: %v", entry.ConfigFile, parseErr)).
				fix(FixBlocked, name+" ignores the whole file when it can't be parsed, so no servers in it load. Fix the syntax (often a missing or extra comma), then re-run this doctor.")
			continue
		}

		launch, found := lookupEntry(entry.ConfigFile, entry.Format, identifier, d.workspaceDir())
		if !found {
			report.addEditor(component, name, StatusWarn,
				fmt.Sprintf("registered at %s but entry not found — was it edited or removed?", entry.ConfigFile)).
				fix(FixReregister, "Re-register the server: armis-cli mcp doctor --fix")
			continue
		}
		report.artifact(fmt.Sprintf("editors/%s-%s-entry.json", sanitizeArtifactName(component), id), launchArtifact(entry.ConfigFile, launch))
		// lookupEntry understands every format the installer writes, so an
		// entry with no command here can't be started by the editor.
		if launch.Command == "" {
			report.addEditor(component, name, StatusFail,
				fmt.Sprintf("entry found in %s but it has no command", entry.ConfigFile)).
				fix(FixReregister, "Re-register the server: armis-cli mcp doctor --fix")
			continue
		}
		if !isExecutableFile(launch.Command) {
			report.addEditor(component, name, StatusFail,
				fmt.Sprintf("entry found in %s but its command does not exist: %s — likely stale after a reinstall or profile/home directory change", entry.ConfigFile, launch.Command)).
				fix(FixReregister, "Point the entry at the current install: armis-cli mcp doctor --fix")
			continue
		}
		if launch.EnvFile != "" {
			if _, err := os.Stat(launch.EnvFile); err != nil {
				report.addEditor(component, name, StatusFail,
					fmt.Sprintf("entry in %s references an envFile that does not exist: %s", entry.ConfigFile, launch.EnvFile)).
					fix(FixReregister, "Point the entry at the current install: armis-cli mcp doctor --fix")
				continue
			}
		}
		report.addEditor(component, name, StatusOK, entry.ConfigFile)

		if d.opts.Handshake {
			d.probe(component, name, launch)
		}
	}
}

func checkClaudeSection(report *DoctorReport, component string, claude *ManifestClaude, pluginKeyPrefix string) {
	if claude == nil {
		return
	}
	if _, err := os.Stat(claude.CacheDir); err != nil {
		report.addEditor(component, "Claude Code", StatusFail, fmt.Sprintf("cache dir missing: %s", claude.CacheDir)).
			fix(FixReregister, "Reinstall the Claude Code plugin: armis-cli mcp doctor --fix")
		return
	}

	installed, enabled := claudeRegistryStatus(homeDir(".claude"), pluginKeyPrefix)
	switch {
	case !installed:
		report.addEditor(component, "Claude Code", StatusWarn, "not found in installed_plugins.json").
			fix(FixReregister, "Reinstall the Claude Code plugin: armis-cli mcp doctor --fix")
	case !enabled:
		report.addEditor(component, "Claude Code", StatusWarn, "installed but not enabled in settings.json").
			hint("Enable it in Claude Code with /plugin, or re-run: armis-cli mcp doctor --fix")
	default:
		report.addEditor(component, "Claude Code", StatusOK, claude.CacheDir)
	}
}

// readBoundedConfigFile reads path the same way editors.go's
// readJSONFileAsMap/readYAMLFileAsMap do: reject non-regular files (devices,
// FIFOs, symlinks to either) and cap the size at maxEditorConfigSize before
// reading, so a doctor check can't block or exhaust memory on a config path
// that isn't the plain file it's expected to be (CWE-770).
func readBoundedConfigFile(path string) ([]byte, error) {
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", clean)
	}
	if info.Size() > maxEditorConfigSize {
		return nil, fmt.Errorf("%s exceeds %d bytes", clean, maxEditorConfigSize)
	}
	// armis:ignore cwe:22 cwe:770 reason:path from the install manifest/known config locations; regular-file and size checks above bound the read
	return os.ReadFile(clean) //nolint:gosec
}

// claudeRegistryStatus reports whether any plugin key containing
// pluginKeyPrefix is recorded as installed and/or enabled in Claude Code's
// own registry files.
func claudeRegistryStatus(claudeDir, pluginKeyPrefix string) (installed, enabled bool) {
	if claudeDir == "" {
		return false, false
	}
	prefix := strings.ToLower(pluginKeyPrefix)

	instFile := filepath.Join(claudeDir, "plugins", "installed_plugins.json")
	if b, err := readBoundedConfigFile(instFile); err == nil {
		var data struct {
			Plugins map[string]json.RawMessage `json:"plugins"`
		}
		if json.Unmarshal(b, &data) == nil {
			for k := range data.Plugins {
				if strings.Contains(strings.ToLower(k), prefix) {
					installed = true
					break
				}
			}
		}
	}

	settingsFile := filepath.Join(claudeDir, "settings.json")
	if b, err := readBoundedConfigFile(settingsFile); err == nil {
		var data struct {
			EnabledPlugins map[string]bool `json:"enabledPlugins"`
		}
		if json.Unmarshal(b, &data) == nil {
			for k, v := range data.EnabledPlugins {
				if v && strings.Contains(strings.ToLower(k), prefix) {
					enabled = true
					break
				}
			}
		}
	}
	return installed, enabled
}

func checkCodexSection(report *DoctorReport, component string, codex *ManifestCodex, identifier string) {
	if codex == nil {
		return
	}
	content, err := readBoundedConfigFile(codex.ConfigFile)
	if err != nil {
		report.addEditor(component, "Codex CLI", StatusFail, fmt.Sprintf("config file %s: %v", codex.ConfigFile, err)).
			fix(FixReregister, "Re-register the server: armis-cli mcp doctor --fix")
		return
	}
	if !strings.Contains(strings.ToLower(string(content)), strings.ToLower(identifier)) {
		report.addEditor(component, "Codex CLI", StatusWarn,
			fmt.Sprintf("registered at %s but entry not found — was it edited or removed?", codex.ConfigFile)).
			fix(FixReregister, "Re-register the server: armis-cli mcp doctor --fix")
		return
	}
	report.addEditor(component, "Codex CLI", StatusOK, codex.ConfigFile)
}

// lookupEntryCommand finds the server entry matching identifier in configFile
// and returns the command path it declares. See lookupEntry.
func lookupEntryCommand(configFile, format, identifier string) (command string, found bool) {
	l, found := lookupEntry(configFile, format, identifier, "")
	return l.Command, found
}

// lookupEntry finds the server entry matching identifier in configFile (read
// per the manifest's recorded format) and returns how it launches the server.
// found is true as soon as a matching entry name exists, even when the entry
// has no command. workspace resolves ${workspaceFolder} in VS Code entries.
func lookupEntry(configFile, format, identifier, workspace string) (serverLaunch, bool) {
	identifier = strings.ToLower(identifier)

	matchEntry := func(servers map[string]interface{}) (map[string]interface{}, bool) {
		keys := make([]string, 0, len(servers))
		for k := range servers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if strings.Contains(strings.ToLower(k), identifier) {
				m, _ := servers[k].(map[string]interface{})
				return m, true
			}
		}
		return nil, false
	}

	switch format {
	case configFormatVSCode:
		servers, _ := readJSONFileAsMap(configFile)["servers"].(map[string]interface{})
		entry, ok := matchEntry(servers)
		if !ok {
			return serverLaunch{}, false
		}
		return vscodeLaunch(entry, workspace), true
	case configFormatZed:
		servers, _ := readJSONFileAsMap(configFile)["context_servers"].(map[string]interface{})
		entry, ok := matchEntry(servers)
		if !ok {
			return serverLaunch{}, false
		}
		cmdObj, _ := entry[jsonKeyCommand].(map[string]interface{})
		cmd, _ := cmdObj[jsonKeyPath].(string)
		return serverLaunch{Command: cmd, Args: stringSlice(cmdObj[jsonKeyArgs]), Env: stringMap(cmdObj["env"])}, true
	case configFormatContinue:
		list, _ := readYAMLFileAsMap(configFile)["mcpServers"].([]interface{})
		for _, item := range list {
			m, ok := item.(map[string]interface{})
			if !ok {
				continue
			}
			if n, _ := m["name"].(string); strings.Contains(strings.ToLower(n), identifier) {
				cmd, _ := m[jsonKeyCommand].(string)
				return serverLaunch{Command: cmd, Args: stringSlice(m[jsonKeyArgs]), Env: stringMap(m["env"])}, true
			}
		}
		return serverLaunch{}, false
	default: // "mcpServers"
		servers, _ := readJSONFileAsMap(configFile)["mcpServers"].(map[string]interface{})
		entry, ok := matchEntry(servers)
		if !ok {
			return serverLaunch{}, false
		}
		cmd, _ := entry[jsonKeyCommand].(string)
		return serverLaunch{Command: cmd, Args: stringSlice(entry[jsonKeyArgs]), Env: stringMap(entry["env"])}, true
	}
}

func stringSlice(v interface{}) []string {
	list, _ := v.([]interface{})
	out := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func stringMap(v interface{}) map[string]string {
	m, _ := v.(map[string]interface{})
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		if s, ok := val.(string); ok {
			out[k] = s
		}
	}
	return out
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == osWindows {
		return true
	}
	return info.Mode()&0o111 != 0
}

// parseEnvFile reads a "KEY=VALUE" per line .env file, as written by
// writeEnvFromEnvironment/WriteEnvFromValues. A leading UTF-8 BOM is ignored
// so a file re-saved by a Windows editor still parses.
func parseEnvFile(path string) (map[string]string, error) {
	b, err := readBoundedConfigFile(path)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimPrefix(b, utf8BOM)
	env := make(map[string]string)
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		env[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return env, nil
}

// isSecretKey reports whether an env var name likely holds a credential.
func isSecretKey(k string) bool {
	k = strings.ToUpper(k)
	for _, marker := range []string{"SECRET", "TOKEN", "PASSWORD", "CLIENT_ID", "API_KEY"} {
		if strings.Contains(k, marker) {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
