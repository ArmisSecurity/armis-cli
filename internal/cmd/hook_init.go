package cmd

import (
	"fmt"
	"os"

	"github.com/ArmisSecurity/armis-cli/internal/install"
	"github.com/spf13/cobra"
)

var hookInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Install git pre-commit hook in the current repository",
	Long: `Install the Armis security scanning hook into .git/hooks/pre-commit.

The hook verifies that code was scanned before allowing commits. When the
Armis plugin's pre-commit script is available, it checks the .scan-pass file.
Otherwise, it runs armis-cli scan directly on the repository.

Commits with HIGH or CRITICAL findings are blocked. When the scan cannot run
(no credentials, no network), the commit goes through with a warning; set
APPSEC_HOOK_STRICT=1 to block it instead.

If a pre-commit hook already exists, the Armis section is appended.`,
	Example: `  # Install pre-commit hook (blocks commits with findings)
  armis-cli hook init

  # Install in fail-open mode (warns but allows commit)
  armis-cli hook init --fail-open

  # Remove the pre-commit hook
  armis-cli hook init --remove`,
	RunE: runHookInit,
}

func init() {
	hookCmd.AddCommand(hookInitCmd)
	hookInitCmd.Flags().Bool("fail-open", false, "Warn on findings but allow commit (default: block)")
	hookInitCmd.Flags().Bool("remove", false, "Remove the Armis pre-commit hook")
}

func runHookInit(cmd *cobra.Command, _ []string) error {
	remove, err := cmd.Flags().GetBool("remove")
	if err != nil {
		return fmt.Errorf("reading --remove flag: %w", err)
	}
	failOpen, err := cmd.Flags().GetBool("fail-open")
	if err != nil {
		return fmt.Errorf("reading --fail-open flag: %w", err)
	}

	repoRoot := install.DetectGitRoot()
	if repoRoot == "" {
		return fmt.Errorf("not inside a git repository")
	}

	if remove {
		if err := install.RemovePreCommit(repoRoot); err != nil {
			return fmt.Errorf("removing pre-commit hook: %w", err)
		}
		fmt.Fprintln(os.Stderr, "Armis pre-commit hook removed.")
		return nil
	}

	// Resolve the MCP plugin dir, but do not require it. buildPreCommitSection
	// (internal/install/precommit.go) stats the plugin's git-hooks/pre-commit
	// script itself and falls back to a direct `armis-cli scan` hook when it is
	// absent. Gating on the plugin here would convert that graceful fallback into
	// a hard block, denying a developer a working hook for no reason. Surface the
	// degradation on stderr and continue.
	ei := install.NewEditorInstaller()
	pluginDir := ei.PluginDir()
	if _, err := os.Stat(pluginDir); err != nil {
		// A missing plugin is the expected case; anything else (permission/IO)
		// is surfaced distinctly so it is not silently masked. Neither blocks:
		// buildPreCommitSection falls back to a direct-scan hook regardless.
		if os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, "Armis MCP plugin not found; installing direct-scan hook (run 'armis-cli install' to upgrade).")
		} else {
			fmt.Fprintf(os.Stderr, "Warning: could not access Armis MCP plugin dir %q: %v; installing direct-scan hook.\n", pluginDir, err)
		}
	}

	opts := install.PreCommitOpts{FailOpen: failOpen}
	// armis:ignore cwe:628 reason:pluginDir is never empty; a missing or non-absolute plugin dir makes buildPreCommitSection fall back to the direct armis-cli scan hook
	if err := install.InstallPreCommit(repoRoot, pluginDir, opts); err != nil {
		return err
	}

	if install.IsPreCommitInstalled(repoRoot) {
		mode := "blocks commits with findings"
		if failOpen {
			mode = "fail-open: warns about findings"
		}
		hookPath, err := install.PreCommitHookPath(repoRoot)
		if err != nil || hookPath == "" {
			hookPath = repoRoot + "/.git/hooks/pre-commit"
		}
		fmt.Fprintf(os.Stderr, "Pre-commit hook installed (%s): %s\n", mode, hookPath)
		if !failOpen {
			fmt.Fprintln(os.Stderr, "If the scan cannot run (no credentials, no network), the commit goes through with a warning; APPSEC_HOOK_STRICT=1 blocks it.")
		}
	}
	return nil
}
