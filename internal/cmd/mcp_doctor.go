package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/auth"
	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/cmd/cmdutil"
	"github.com/ArmisSecurity/armis-cli/internal/install"
	"github.com/ArmisSecurity/armis-cli/internal/netcheck"
	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"
)

var (
	mcpDoctorFormat      string
	mcpDoctorNoHandshake bool
	mcpDoctorTimeout     time.Duration
	mcpDoctorFix         bool
	mcpDoctorBundle      bool
	mcpDoctorBundlePath  string
	mcpDoctorVerbose     bool
	mcpDoctorDeep        bool
	mcpDoctorWatch       bool
	mcpDoctorNetwork     bool
	mcpDoctorStuckAfter  time.Duration
)

var mcpDoctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Diagnose the installed MCP servers and their editor registrations",
	Long: `Diagnose everything 'armis-cli install' may have set up: the scanner and
knowledge MCP servers' plugin files, venv, and credentials; whether each
registered editor's config still contains the entry; Claude Code's plugin
registry; and Codex CLI's config.toml.

Unless --no-handshake is set, it also:
  - launches each server exactly as each editor's config says and runs a live
    MCP session (initialize, tools/list, and a diagnostic tool call)
  - checks that the client credentials are accepted by the Armis API
  - checks that the server's own Python runtime can reach the Armis API,
    which catches proxy and TLS-inspection problems the CLI itself doesn't hit
  - checks that the CLI can reach the Armis API. The CLI follows the Windows
    system proxy and PAC file; the server's Python runtime does not, so one
    can work while the other fails

For VS Code (GitHub Copilot) it additionally checks VS Code Insiders and
VSCodium, per-profile and workspace configs, duplicate entries, settings and
Windows Group Policy that disable MCP or Agent mode, and VS Code's own MCP log
for the server.

By default only a summary and the checks that need attention are shown;
--verbose lists every check.

Every failing check prints how to fix it. --fix repairs what the CLI can
(stale or missing registrations, a broken venv, a system proxy the server
isn't using) and re-runs the checks.
--bundle writes a zip with the full diagnostics, credentials removed, to send
to support.

--deep also calls the scanner's scan_file on a small throwaway file. That is the
path a real scan takes (git, then the Armis API), so it finds stalls that the
diagnostic call misses. It sends that file's content, a two-line function, to
the Armis API. When a call stops answering, the doctor records which child
process the server was waiting on and, for Python servers on macOS and Linux,
a stack dump.

--network runs only the CLI's connection check, with no MCP install needed. It
connects to the Armis API the way the CLI does and reports each step with
timings: which proxy is used and where that setting comes from, DNS, the TCP
connection, the TLS handshake, and who issued the server certificate. When a
proxy is in use it also tries a direct connection, so you can see whether the
proxy is the problem. No credentials are sent. Use it when logins or scans fail
with timeouts, "EOF", or TLS errors.

--watch does not run the checks. It follows the scanner's server.log and prints
each tool call as it happens, so you can reproduce the problem in your editor.
A call that stays open longer than --watch-stuck-after is reported along with
the processes the server is waiting on.

Exits non-zero if any check fails.`,
	Example: `  # Full diagnostic, including live handshake
  armis-cli mcp doctor

  # Show every check, not just the summary
  armis-cli mcp doctor --verbose

  # Diagnose and repair what can be repaired automatically
  armis-cli mcp doctor --fix

  # Write a support bundle (armis-mcp-doctor-<timestamp>.zip)
  armis-cli mcp doctor --bundle

  # Structural checks only, skip spawning servers and network checks
  armis-cli mcp doctor --no-handshake

  # Also run a real scan call to find stalls on the scan path
  armis-cli mcp doctor --deep

  # Only check how the CLI reaches the Armis API (proxy, TLS, certificates)
  armis-cli mcp doctor --network

  # Follow the server log while you reproduce the problem in your editor
  armis-cli mcp doctor --watch

  # Machine-readable output
  armis-cli mcp doctor --format json`,
	Args: cobra.NoArgs,
	RunE: runMCPDoctor,
}

func init() {
	mcpCmd.AddCommand(mcpDoctorCmd)
	mcpDoctorCmd.Flags().StringVarP(&mcpDoctorFormat, "format", "f", agentFormatPlain, "Output format: plain, json")
	mcpDoctorCmd.Flags().BoolVar(&mcpDoctorNoHandshake, "no-handshake", false, "Skip spawning MCP servers and the network checks")
	mcpDoctorCmd.Flags().DurationVar(&mcpDoctorTimeout, "timeout", install.DefaultHandshakeTimeout, "How long each server may take to start and answer initialize (tool calls get their own limit)")
	mcpDoctorCmd.Flags().BoolVar(&mcpDoctorFix, "fix", false, "Repair fixable problems (re-register editors, rebuild the venv), then re-check")
	mcpDoctorCmd.Flags().BoolVar(&mcpDoctorBundle, "bundle", false, "Write a support bundle zip (credentials removed) for Armis support")
	mcpDoctorCmd.Flags().StringVar(&mcpDoctorBundlePath, "bundle-path", "", "Where to write the support bundle (implies --bundle; default: ./armis-mcp-doctor-<timestamp>.zip)")
	mcpDoctorCmd.Flags().BoolVar(&mcpDoctorDeep, "deep", false, "Also call scan_file on a throwaway file to test the real scan path (sends a two-line snippet to the Armis API)")
	mcpDoctorCmd.Flags().BoolVar(&mcpDoctorWatch, "watch", false, "Follow the scanner's server.log and flag tool calls that stay open, instead of running the checks")
	mcpDoctorCmd.Flags().BoolVar(&mcpDoctorNetwork, "network", false, "Only check how the CLI reaches the Armis API (proxy, TLS handshake, certificates); no MCP install needed")
	mcpDoctorCmd.Flags().DurationVar(&mcpDoctorStuckAfter, "watch-stuck-after", install.DefaultWatchStuckAfter, "With --watch: how long a tool call may stay open before it is reported as stuck")
	mcpDoctorCmd.Flags().BoolVarP(&mcpDoctorVerbose, "verbose", "v", false, "List every check, including passing ones and informational notes")
}

func runMCPDoctor(cmd *cobra.Command, _ []string) error {
	switch mcpDoctorFormat {
	case agentFormatPlain, agentFormatJSON:
	default:
		return fmt.Errorf("invalid --format value %q: must be plain or json", mcpDoctorFormat)
	}

	if mcpDoctorNetwork {
		return runMCPDoctorNetwork(cmd)
	}
	if mcpDoctorWatch {
		return runMCPDoctorWatch(cmd)
	}
	if cmd.Flags().Changed("watch-stuck-after") {
		return fmt.Errorf("--watch-stuck-after only applies with --watch")
	}
	if mcpDoctorDeep && mcpDoctorNoHandshake {
		return fmt.Errorf("--deep needs the live session; remove --no-handshake")
	}

	opts := install.DoctorOptions{
		Handshake: !mcpDoctorNoHandshake,
		Deep:      mcpDoctorDeep,
		Timeout:   mcpDoctorTimeout,
		AuthCheck: doctorAuthCheck,
		NetCheck: func(ctx context.Context, url string, w io.Writer) bool {
			return netcheck.Run(ctx, netcheck.Options{BaseURL: url, Out: w})
		},
	}
	stderr := cmd.ErrOrStderr()

	report := install.RunDoctor(opts)
	if mcpDoctorFormat == agentFormatPlain {
		printMCPDoctorPlain(stderr, report, !mcpDoctorFix, mcpDoctorVerbose)
	}

	if mcpDoctorFix {
		fixed, err := applyDoctorFixes(stderr, report)
		if err != nil {
			return err
		}
		if fixed {
			_, _ = fmt.Fprintln(stderr, "\nRe-running checks...")
			report = install.RunDoctor(opts)
			if mcpDoctorFormat == agentFormatPlain {
				printMCPDoctorPlain(stderr, report, false, mcpDoctorVerbose)
			}
		}
	}

	if mcpDoctorFormat == agentFormatJSON {
		if err := printMCPDoctorJSON(cmd, report); err != nil {
			return err
		}
	}

	if mcpDoctorBundle || mcpDoctorBundlePath != "" {
		path := mcpDoctorBundlePath
		if path == "" {
			path = install.DefaultBundleName()
		}
		if err := install.WriteSupportBundle(report, path, version); err != nil {
			return fmt.Errorf("writing support bundle: %w", err)
		}
		_, _ = fmt.Fprintf(stderr, "\nSupport bundle written to %s — attach it to your support request. It contains no credentials.\n", path)
	}

	if report.HasFailures() {
		return fmt.Errorf("mcp doctor found failing checks — see output above")
	}
	return nil
}

// runMCPDoctorWatch follows the scanner's server.log until interrupted.
func runMCPDoctorWatch(cmd *cobra.Command) error {
	if mcpDoctorFix || mcpDoctorBundle || mcpDoctorBundlePath != "" || mcpDoctorDeep || mcpDoctorFormat != agentFormatPlain ||
		cmd.Flags().Changed("no-handshake") || cmd.Flags().Changed("timeout") || cmd.Flags().Changed("verbose") {
		return fmt.Errorf("--watch only follows the log; it can't be combined with --fix, --bundle, --deep, --format, --no-handshake, --timeout, or --verbose")
	}
	ctx, stop := NewSignalContext()
	defer stop()
	stderr := cmd.ErrOrStderr()
	sum, err := install.WatchServerLog(ctx, stderr, install.WatchOptions{StuckAfter: mcpDoctorStuckAfter})
	_, _ = fmt.Fprintln(stderr, "\n"+install.FormatWatchSummary(sum))
	return err
}

// doctorAuthCheck exchanges client credentials for a token at baseURL, the
// host the MCP server calls, and returns the token's region. No region hint is
// sent, so the region comes from the auth service rather than from --region.
func doctorAuthCheck(ctx context.Context, baseURL, id, secret string) (string, error) {
	// armis:ignore cwe:918 reason:baseURL is the API URL the user's own MCP .env configures, or a hardcoded regional host; NewAuthClient enforces HTTPS for non-localhost hosts
	provider, err := auth.NewAuthProviderWithContext(ctx, auth.AuthConfig{
		ClientID:     id,
		ClientSecret: secret,
		BaseURL:      baseURL,
	})
	if err != nil {
		return "", err
	}
	return provider.GetRegion(ctx)
}

// applyDoctorFixes performs the repairs the report calls for and reports
// whether anything was attempted.
func applyDoctorFixes(out io.Writer, report *install.DoctorReport) (bool, error) {
	for _, c := range report.Checks {
		if c.Component == install.ComponentInstall && c.Name == "manifest" && c.Status == install.StatusFail {
			_, _ = fmt.Fprintln(out, "\nNothing is installed yet, so there is nothing to repair. Run: armis-cli install")
			return false, nil
		}
	}

	fixes := report.Fixes()
	if report.HasBlockedRegistration() {
		_, _ = fmt.Fprintln(out, "\nSkipping editor re-registration: at least one editor's config file couldn't be parsed, and rewriting it would drop the other servers configured there. Fix the syntax (see the hint above), then re-run --fix.")
	}
	if len(fixes) == 0 {
		if report.HasProblems() {
			_, _ = fmt.Fprintln(out, "\nNone of the remaining problems can be fixed automatically — follow the → hints above.")
		}
		return false, nil
	}

	for _, f := range fixes {
		switch f {
		case install.FixSetProxy:
			desc, err := report.ApplyEnvFix()
			if err != nil {
				return true, fmt.Errorf("repair failed: %w", err)
			}
			_, _ = fmt.Fprintf(out, "\nConfigured the MCP server's proxy: %s\nRestart VS Code (or your editor) so the server picks it up.\n", desc)
		case install.FixReinstall, install.FixReregister:
			force := f == install.FixReinstall
			if force {
				_, _ = fmt.Fprintln(out, "\nReinstalling the MCP server and re-registering editors...")
			} else {
				_, _ = fmt.Fprintln(out, "\nRe-registering editors...")
			}
			if err := mcpDoctorUpdate(force, false); err != nil {
				return true, fmt.Errorf("repair failed: %w", err)
			}
		}
	}
	return true, nil
}

// mcpDoctorUpdate is performMCPUpdate, swappable in tests.
var mcpDoctorUpdate = performMCPUpdate

func printMCPDoctorJSON(cmd *cobra.Command, report *install.DoctorReport) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func printMCPDoctorPlain(out io.Writer, report *install.DoctorReport, suggestFix, verbose bool) {
	if len(report.Checks) == 0 {
		_, _ = fmt.Fprintln(out, "No checks produced any output.")
		return
	}

	accessible := !cli.ColorsEnabled()
	var hiddenNotes []string
	if verbose {
		printDoctorChecksVerbose(out, report.Checks, accessible)
	} else {
		hiddenNotes = printDoctorChecksCompact(out, report.Checks, accessible)
	}

	var passed, warned, failed int
	for _, c := range report.Checks {
		switch c.Status {
		case install.StatusOK:
			passed++
		case install.StatusWarn:
			warned++
		case install.StatusFail:
			failed++
		}
	}
	_, _ = fmt.Fprintf(out, "\n%d passed, %d warnings, %d failed\n", passed, warned, failed)
	if suggestFix && len(report.Fixes()) > 0 {
		_, _ = fmt.Fprintln(out, "Some of these can be repaired automatically: armis-cli mcp doctor --fix")
	}
	if warned+failed > 0 {
		_, _ = fmt.Fprintln(out, "Still stuck? Run 'armis-cli mcp doctor --bundle' and send the zip to Armis support.")
	}
	if !verbose {
		if len(hiddenNotes) > 0 {
			_, _ = fmt.Fprintf(out, "Every check, plus notes on %s: armis-cli mcp doctor --verbose\n", strings.Join(hiddenNotes, ", "))
		} else {
			_, _ = fmt.Fprintln(out, "Every check: armis-cli mcp doctor --verbose")
		}
	}
}

// printDoctorChecksVerbose prints every check, grouped by component.
func printDoctorChecksVerbose(out io.Writer, checks []install.DoctorCheck, accessible bool) {
	width := 20
	for _, c := range checks {
		width = max(width, len(c.Name))
	}
	var lastComponent string
	for _, c := range checks {
		if c.Component != lastComponent {
			_, _ = fmt.Fprintf(out, "%s:\n", c.Component)
			lastComponent = c.Component
		}
		_, _ = fmt.Fprintf(out, "  %s %-*s %s\n", statusSymbol(c.Status, accessible), width, c.Name, c.Detail)
		if c.Remediation != "" && c.Status != install.StatusOK {
			printRemediation(out, c.Remediation)
		}
	}
}

// doctorRow is one line of the compact view: a passing summary, or a single
// problem check with its hint.
type doctorRow struct {
	status install.CheckStatus
	label  string
	text   string
	check  *install.DoctorCheck // set for problem rows
}

// printDoctorChecksCompact prints one line per component and one for its
// editors when everything passes, and only the failing or warning checks
// otherwise. It returns the names of the informational checks it left out.
func printDoctorChecksCompact(out io.Writer, checks []install.DoctorCheck, accessible bool) []string {
	var components []string
	byComponent := make(map[string][]install.DoctorCheck)
	for _, c := range checks {
		if _, ok := byComponent[c.Component]; !ok {
			components = append(components, c.Component)
		}
		byComponent[c.Component] = append(byComponent[c.Component], c)
	}

	var rows []doctorRow
	var notes []string
	for _, comp := range components {
		var server, editors, pinned []install.DoctorCheck
		for _, c := range byComponent[comp] {
			switch {
			case c.Status == install.StatusInfo && c.Pinned:
				pinned = append(pinned, c)
			case c.Status == install.StatusInfo:
				notes = append(notes, c.Name)
			case c.Editor != "":
				editors = append(editors, c)
			default:
				server = append(server, c)
			}
		}
		rows = append(rows, compactServerRows(comp, server)...)
		label := "editors"
		if comp != "scanner" {
			label = comp + " editors"
		}
		rows = append(rows, compactEditorRows(label, editors)...)
		for i := range pinned {
			rows = append(rows, doctorRow{status: pinned[i].Status, label: comp, text: pinned[i].Detail, check: &pinned[i]})
		}
	}

	width := 0
	for _, r := range rows {
		width = max(width, len(r.label))
	}
	for _, r := range rows {
		_, _ = fmt.Fprintf(out, "  %s %-*s  %s\n", statusSymbol(r.status, accessible), width, r.label, r.text)
		if r.check != nil && r.check.Remediation != "" {
			printRemediation(out, r.check.Remediation)
		}
	}
	return notes
}

func compactServerRows(label string, checks []install.DoctorCheck) []doctorRow {
	if len(checks) == 0 {
		return nil
	}
	if problems := problemRows(label, checks); len(problems) > 0 {
		return problems
	}
	var parts []string
	for _, c := range checks {
		if c.Summary != "" {
			parts = append(parts, c.Summary)
		}
	}
	text := strings.Join(parts, " · ")
	switch {
	case text != "":
	case len(checks) == 1:
		text = checks[0].Detail
	default:
		text = fmt.Sprintf("%d checks passed", len(checks))
	}
	return []doctorRow{{status: install.StatusOK, label: label, text: text}}
}

// compactEditorRows lists every editor whose checks all pass on one line,
// followed by the problem checks of the rest.
func compactEditorRows(label string, checks []install.DoctorCheck) []doctorRow {
	failing := make(map[string]bool)
	for _, c := range checks {
		if c.Status != install.StatusOK {
			failing[c.Editor] = true
		}
	}
	var healthy []string
	seen := make(map[string]bool)
	for _, c := range checks {
		if !failing[c.Editor] && !seen[c.Editor] {
			seen[c.Editor] = true
			healthy = append(healthy, c.Editor)
		}
	}
	sort.Strings(healthy)

	var rows []doctorRow
	if len(healthy) > 0 {
		rows = append(rows, doctorRow{status: install.StatusOK, label: label, text: strings.Join(healthy, ", ")})
	}
	return append(rows, problemRows(label, checks)...)
}

func problemRows(label string, checks []install.DoctorCheck) []doctorRow {
	var rows []doctorRow
	for i := range checks {
		c := &checks[i]
		if c.Status == install.StatusOK {
			continue
		}
		rows = append(rows, doctorRow{status: c.Status, label: label, text: c.Name + ": " + c.Detail, check: c})
	}
	return rows
}

// printRemediation prints a check's hint under it, indenting continuation
// lines so multi-line hints (steps, JSON snippets) stay readable.
func printRemediation(out io.Writer, remediation string) {
	lines := strings.Split(strings.TrimRight(remediation, "\n"), "\n")
	for i, line := range lines {
		prefix := "        "
		if i == 0 {
			prefix = "      → "
		}
		_, _ = fmt.Fprintln(out, prefix+line)
	}
}

// statusSymbol renders a check's status, matching the color/theme handling
// (cli.ColorsEnabled) and ASCII fallback used by the rest of the install/
// uninstall output (see install_interactive.go, uninstall.go) so `mcp doctor`
// doesn't diverge from the CLI's centralized styling.
func statusSymbol(s install.CheckStatus, accessible bool) string {
	if accessible {
		switch s {
		case install.StatusOK:
			return "[OK]"
		case install.StatusWarn:
			return "[WARN]"
		case install.StatusInfo:
			return "[INFO]"
		default:
			return "[FAIL]"
		}
	}
	switch s {
	case install.StatusOK:
		return lipgloss.NewStyle().Foreground(cmdutil.BrandSuccess).Render("✓")
	case install.StatusWarn:
		return lipgloss.NewStyle().Foreground(cmdutil.BrandWarn).Render("⚠")
	case install.StatusInfo:
		return "ℹ"
	default:
		return lipgloss.NewStyle().Foreground(cmdutil.BrandError).Render("✗")
	}
}

// runMCPDoctorNetwork runs only the CLI connection check. It does not need an
// MCP install, because the failures it finds (proxy, TLS inspection, firewall)
// break logins and scans as well.
func runMCPDoctorNetwork(cmd *cobra.Command) error {
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"--watch", mcpDoctorWatch},
		{"--fix", mcpDoctorFix},
		{"--bundle", mcpDoctorBundle || mcpDoctorBundlePath != ""},
		{"--deep", mcpDoctorDeep},
		{"--no-handshake", mcpDoctorNoHandshake},
		{"--timeout", cmd.Flags().Changed("timeout")},
		{"--verbose", cmd.Flags().Changed("verbose")},
	} {
		if f.set {
			return fmt.Errorf("--network runs on its own; remove %s", f.name)
		}
	}
	if mcpDoctorFormat != agentFormatPlain {
		return fmt.Errorf("--network prints a plain-text report; remove --format")
	}
	out := cmd.ErrOrStderr()
	cliURL := getAPIBaseURL()
	ok := mcpDoctorNetCheck(cmd.Context(), netcheck.Options{BaseURL: cliURL, Out: out})
	if ep, installed := install.ScannerEndpoint(); installed && ep.Issuer != install.APIRoot(cliURL) {
		_, _ = fmt.Fprintf(out, "\nThe MCP server calls %s (%s), not the CLI's %s; checking it too.\n\n", ep.APIURL, ep.Source, cliURL)
		// armis:ignore cwe:918 reason:ep.APIURL is the API URL the user's own MCP .env configures, or a hardcoded regional host; the check sends no credentials
		ok = mcpDoctorNetCheck(cmd.Context(), netcheck.Options{BaseURL: ep.APIURL, Out: out}) && ok
	}
	if !ok {
		return fmt.Errorf("the Armis API could not be reached with the current network settings")
	}
	return nil
}

// mcpDoctorNetCheck is netcheck.Run, swappable in tests.
var mcpDoctorNetCheck = netcheck.Run
