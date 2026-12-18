package install

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// fallbackFindingsExit is the exit code the direct-scan fallback asks armis-cli
// to use for findings, since armis-cli also exits 1 on errors.
const fallbackFindingsExit = 10

const (
	preCommitMarkerStart = "# --- armis-appsec pre-commit hook (start) ---"
	preCommitMarkerEnd   = "# --- armis-appsec pre-commit hook (end) ---"
)

// PreCommitOpts configures the git pre-commit hook behavior.
type PreCommitOpts struct {
	FailOpen bool // warn but don't block (exit 0 always)
}

// InstallPreCommit installs the Armis security scanning hook into the git repo's
// pre-commit hook. If a pre-commit hook already exists, the Armis section is
// appended between marker comments. If the plugin ships a git-hooks/pre-commit
// script, that is used; otherwise a fallback that calls armis-cli directly is written.
func InstallPreCommit(repoRoot, pluginDir string, opts PreCommitOpts) error {
	if !filepath.IsAbs(repoRoot) {
		return fmt.Errorf("repo root must be an absolute path: %s", repoRoot)
	}
	// armis:ignore cwe:73 reason:repoRoot validated absolute by guard above; ".git" is hardcoded literal
	gitEntry := filepath.Join(repoRoot, ".git")
	// armis:ignore cwe:73 reason:repoRoot validated as absolute path above; .git is a hardcoded segment
	if _, err := os.Stat(gitEntry); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("not a git repository (no .git): %s", repoRoot)
		}
		return fmt.Errorf("checking .git: %w", err)
	}

	hookDir, err := resolveHooksDir(repoRoot)
	if err != nil {
		return err
	}
	if _, err := os.Stat(hookDir); os.IsNotExist(err) {
		// armis:ignore cwe:73 reason:hookDir resolved from git rev-parse or validated repoRoot/.git
		if err := os.MkdirAll(hookDir, 0o750); err != nil {
			return fmt.Errorf("creating hooks directory: %w", err)
		}
	}

	hookPath := filepath.Join(hookDir, "pre-commit")

	// Build the hook script content
	armisSection := buildPreCommitSection(pluginDir, opts)

	// armis:ignore cwe:73 reason:hookPath derived from git hooks dir + hardcoded "pre-commit" filename
	existing, err := os.ReadFile(filepath.Clean(hookPath)) //nolint:gosec // hookPath from git repo + hardcoded segment
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("reading existing pre-commit hook: %w", err)
	}

	var content string
	if len(existing) == 0 {
		content = "#!/bin/sh\n" + armisSection
	} else {
		existingStr := string(existing)
		if start, end, ok := preCommitSectionBounds(existingStr); ok {
			// Replace the section, so a hook written by an older armis-cli
			// or with other options is brought up to date.
			content = existingStr[:start] + armisSection + existingStr[end:]
			if content == existingStr {
				return nil
			}
		} else {
			content = existingStr + "\n" + armisSection
		}
	}

	// armis:ignore cwe:73 cwe:22 cwe:23 reason:hookPath = git hooks dir (from git rev-parse) + hardcoded "pre-commit"; repoRoot validated absolute above
	if err := os.WriteFile(filepath.Clean(hookPath), []byte(content), 0o755); err != nil { //nolint:gosec // hookPath from git repo
		return fmt.Errorf("writing pre-commit hook: %w", err)
	}
	return nil
}

// preCommitSectionBounds returns where the Armis section starts in content and
// where it ends, past its end marker and that line's newline.
func preCommitSectionBounds(content string) (int, int, bool) {
	start := strings.Index(content, preCommitMarkerStart)
	if start == -1 {
		return 0, 0, false
	}
	n := strings.Index(content[start:], preCommitMarkerEnd)
	if n == -1 {
		return 0, 0, false
	}
	end := start + n + len(preCommitMarkerEnd)
	if end < len(content) && content[end] == '\n' {
		end++
	}
	return start, end, true
}

// RemovePreCommit removes the Armis section from the git pre-commit hook.
// If the Armis section is the only content, the hook file is removed entirely.
func RemovePreCommit(repoRoot string) error {
	hookDir, err := resolveHooksDir(repoRoot)
	if err != nil {
		if _, statErr := os.Stat(filepath.Join(repoRoot, ".git")); os.IsNotExist(statErr) {
			return nil // not a git repo — nothing to remove
		}
		return fmt.Errorf("resolving hooks directory: %w", err)
	}
	hookPath := filepath.Join(hookDir, "pre-commit")

	// armis:ignore cwe:73 reason:hookPath derived from git hooks dir + hardcoded "pre-commit" filename
	data, err := os.ReadFile(filepath.Clean(hookPath)) //nolint:gosec // hookPath from git repo
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("reading pre-commit hook: %w", err)
	}

	content := string(data)
	startIdx, endIdx, ok := preCommitSectionBounds(content)
	if !ok {
		return nil // no armis section found
	}
	// Remove leading newline before start marker if present
	if startIdx > 0 && content[startIdx-1] == '\n' {
		startIdx--
	}

	remaining := content[:startIdx] + content[endIdx:]
	remaining = strings.TrimRight(remaining, "\n")

	// If only the shebang remains, remove the file
	if remaining == "" || remaining == "#!/bin/sh" || remaining == "#!/bin/bash" {
		return os.Remove(filepath.Clean(hookPath))
	}

	// armis:ignore cwe:73 reason:hookPath derived from git hooks dir + hardcoded "pre-commit" filename
	return os.WriteFile(filepath.Clean(hookPath), []byte(remaining+"\n"), 0o755) //nolint:gosec // hookPath from git repo
}

// PreCommitHookPath returns the resolved path to the pre-commit hook file for
// the given repository root, respecting worktrees and submodules.
func PreCommitHookPath(repoRoot string) (string, error) {
	hookDir, err := resolveHooksDir(repoRoot)
	if err != nil {
		return "", err
	}
	return filepath.Join(hookDir, "pre-commit"), nil
}

// IsPreCommitInstalled checks whether the Armis pre-commit hook is installed.
func IsPreCommitInstalled(repoRoot string) bool {
	hookDir, err := resolveHooksDir(repoRoot)
	if err != nil {
		return false
	}
	hookPath := filepath.Join(hookDir, "pre-commit")
	// armis:ignore cwe:73 reason:hookPath derived from git hooks dir + hardcoded "pre-commit" filename
	data, err := os.ReadFile(filepath.Clean(hookPath)) //nolint:gosec // hookPath from git repo
	if err != nil {
		return false
	}
	return strings.Contains(string(data), preCommitMarkerStart)
}

// resolveHooksDir returns the git hooks directory for a repo, supporting
// both regular repos (.git directory) and worktrees/submodules (.git file).
func resolveHooksDir(repoRoot string) (string, error) {
	// armis:ignore cwe:78 reason:hardcoded command "git" with hardcoded args, no user input
	// armis:ignore cwe:73 reason:repoRoot validated as absolute path by caller
	cmd := exec.Command("git", "rev-parse", "--git-path", "hooks") //nolint:gosec // hardcoded command
	cmd.Dir = repoRoot
	if out, err := cmd.Output(); err == nil {
		hookDir := strings.TrimSpace(string(out))
		if !filepath.IsAbs(hookDir) {
			hookDir = filepath.Join(repoRoot, hookDir)
		}
		return hookDir, nil
	}

	// Fallback: check if .git is a directory (standard repo) or file (worktree)
	gitEntry := filepath.Join(repoRoot, ".git")
	info, err := os.Stat(gitEntry)
	if err != nil {
		return "", fmt.Errorf("resolving hooks directory: %w", err)
	}
	if info.IsDir() {
		return filepath.Join(gitEntry, "hooks"), nil
	}
	// .git file — parse gitdir pointer
	// armis:ignore cwe:73 reason:gitEntry is repoRoot (validated absolute) + hardcoded ".git"
	data, err := os.ReadFile(gitEntry) //nolint:gosec // path from validated repoRoot
	if err != nil {
		return "", fmt.Errorf("reading .git file: %w", err)
	}
	content := strings.TrimSpace(string(data))
	if !strings.HasPrefix(content, "gitdir: ") {
		return "", fmt.Errorf("unexpected .git file format in %s", repoRoot)
	}
	gitDir := strings.TrimPrefix(content, "gitdir: ")
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(repoRoot, gitDir)
	}
	return filepath.Join(gitDir, "hooks"), nil
}

// DetectGitRoot returns the git repository root for the current directory,
// or empty string if not inside a git repo.
func DetectGitRoot() string {
	// armis:ignore cwe:78 reason:hardcoded command "git" with hardcoded args, no user input
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output() //nolint:gosec // hardcoded command
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// writeMissingScanner writes the hook lines that run when the scanner the hook
// calls is gone, as after an uninstall that did not remove this hook: the
// commit goes ahead unless APPSEC_HOOK_STRICT=1, and the lines after this
// section in the hook still run.
func writeMissingScanner(sb *strings.Builder, why string) {
	writeUnscanned(sb, why, "Run 'armis-cli hook init --remove' to remove this hook.")
}

func writeUnscanned(sb *strings.Builder, why, hint string) {
	sb.WriteString(fmt.Sprintf("echo \"Armis: %s, so this commit was not scanned. %s\" >&2\n", why, hint))
	sb.WriteString("if [ \"${APPSEC_HOOK_STRICT:-0}\" = 1 ]; then exit 1; fi\n")
}

func buildPreCommitSection(pluginDir string, opts PreCommitOpts) string {
	var sb strings.Builder
	sb.WriteString(preCommitMarkerStart)
	sb.WriteString("\n")

	// A relative pluginDir (HOME unresolvable) would resolve inside the repo
	// being hooked, so a repo could ship the script the hook runs. Treat it as
	// no plugin and use the direct-scan fallback.
	pluginPreCommit := filepath.Join(pluginDir, "git-hooks", "pre-commit")
	if _, err := os.Stat(pluginPreCommit); err == nil && filepath.IsAbs(pluginDir) {
		// Use the plugin's pre-commit script (handles .scan-pass verification)
		if opts.FailOpen {
			sb.WriteString("# Armis AppSec: security scan verification (fail-open mode)\n")
			// armis:ignore cwe:78 reason:pluginPreCommit is pluginDir+hardcoded segments; posixQuote escapes shell metacharacters
			sb.WriteString(fmt.Sprintf("if ! %s; then\n", posixQuote(pluginPreCommit)))
			sb.WriteString("  echo \"⚠️  Armis: scan verification failed (continuing in fail-open mode)\" >&2\n")
			sb.WriteString("fi\n")
		} else {
			sb.WriteString("# Armis AppSec: security scan verification\n")
			// armis:ignore cwe:78 reason:pluginPreCommit is pluginDir+hardcoded segments; posixQuote escapes shell metacharacters
			sb.WriteString(fmt.Sprintf("if [ -f %s ]; then\n  exec %s\nfi\n", posixQuote(pluginPreCommit), posixQuote(pluginPreCommit)))
			writeMissingScanner(&sb, "the Armis AppSec plugin is not installed")
		}
	} else {
		// Fallback: call armis-cli directly
		failOn := "HIGH"
		cmd := fmt.Sprintf("armis-cli scan repo . --changed=staged --no-progress --fail-on %s", failOn)
		if opts.FailOpen {
			sb.WriteString("# Armis AppSec: security scan (fail-open mode)\n")
			sb.WriteString(fmt.Sprintf("if ! %s 2>/dev/null; then\n", cmd))
			sb.WriteString("  echo \"⚠️  Armis: security findings detected (continuing in fail-open mode)\" >&2\n")
			sb.WriteString("fi\n")
		} else {
			// The scan's own exit code tells findings apart from a scan that
			// could not run (no credentials, no network), which, like a
			// missing armis-cli, lets the commit through unless strict.
			sb.WriteString("# Armis AppSec: security scan\n")
			sb.WriteString("if command -v armis-cli >/dev/null 2>&1; then\n")
			sb.WriteString(fmt.Sprintf("  %s --exit-code %d\n", cmd, fallbackFindingsExit))
			sb.WriteString("  _armis_rc=$?\n")
			sb.WriteString("  case $_armis_rc in\n")
			sb.WriteString("    0) exit 0 ;;\n")
			sb.WriteString(fmt.Sprintf("    %d) echo \"Armis: commit blocked by the findings above. Fix them, or mark accepted ones with armis:ignore, then commit again.\" >&2; exit 1 ;;\n", fallbackFindingsExit))
			sb.WriteString("    130) exit 1 ;;\n")
			sb.WriteString("  esac\n")
			writeUnscanned(&sb, "the scan could not run (armis-cli exit $_armis_rc)", "Set APPSEC_HOOK_STRICT=1 to block commits that cannot be scanned.")
			sb.WriteString("else\n")
			writeMissingScanner(&sb, "armis-cli is not installed")
			sb.WriteString("fi\n")
		}
	}

	sb.WriteString(preCommitMarkerEnd)
	sb.WriteString("\n")
	return sb.String()
}
