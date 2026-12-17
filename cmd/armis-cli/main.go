// Package main is the entry point for the Armis CLI.
package main

import (
	"errors"
	"os"

	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/cmd"
	"github.com/ArmisSecurity/armis-cli/internal/httpclient"
	"github.com/ArmisSecurity/armis-cli/internal/output"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	cmd.SetVersion(version, commit, date)
	// Initialize colors early with auto-detection as fallback.
	// This handles cases where PersistentPreRunE doesn't fire (e.g., flag parsing errors).
	// The actual --color flag value will override this in PersistentPreRunE.
	cli.InitColors(cli.ColorModeAuto)
	if err := httpclient.LoadNetworkEnv(); err != nil {
		cli.PrintWarning("ignoring the proxy settings: " + err.Error())
	}

	err := cmd.Execute()

	if err != nil {
		// Handle findings exceeded threshold (not an error, just exit code signaling to CI)
		var findingsErr *output.ErrFindingsExceeded
		if errors.As(err, &findingsErr) {
			cmd.PrintUpdateNotification()
			os.Exit(findingsErr.ExitCode)
		}
		// Handle incomplete results (scan succeeded but results couldn't be fetched)
		var incompleteErr *output.ErrResultsIncomplete
		if errors.As(err, &incompleteErr) {
			cli.PrintWarning(incompleteErr.Error())
			cmd.PrintUpdateNotification()
			os.Exit(2)
		}
		// Handle truncated results (a recorded run's history kept only its most
		// severe findings, and the dropped ones could match --fail-on)
		var truncatedErr *output.ErrResultsTruncated
		if errors.As(err, &truncatedErr) {
			cli.PrintWarning(truncatedErr.Error())
			cmd.PrintUpdateNotification()
			os.Exit(2)
		}
		// Handle a partial run (a scanner failed, and the findings read pass
		// --fail-on)
		var partialErr *output.ErrResultsPartial
		if errors.As(err, &partialErr) {
			cli.PrintWarning(partialErr.Error())
			cmd.PrintUpdateNotification()
			os.Exit(2)
		}
		// Handle missing BOMs (scan succeeded but a --bom download failed)
		var bomErr *output.ErrBOMIncomplete
		if errors.As(err, &bomErr) {
			cli.PrintWarning(bomErr.Error())
			cmd.PrintUpdateNotification()
			os.Exit(2)
		}
		// Handle user cancellation (Ctrl+C) cleanly without printing error
		if errors.Is(err, cmd.ErrScanCancelled) {
			cmd.PrintUpdateNotification()
			os.Exit(cmd.ExitCodeCancelled)
		}
		cli.PrintError(err.Error())
		cmd.PrintUpdateNotification()
		os.Exit(1)
	}

	// Success path: print update notification at the very end (matches gh CLI pattern)
	cmd.PrintUpdateNotification()
}
