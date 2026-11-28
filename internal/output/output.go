package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ArmisSecurity/armis-cli/internal/model"
)

// The sources of the CLI's own suppressions: the root .armisignore, and
// inline armis:ignore comments. Any other source is the Armis scan filters'.
const (
	suppressionSourceArmisignore = "armisignore"
	suppressionSourceInline      = "inline"
)

// Package-level variables for testability
var (
	stdoutSyncer           = func() error { return os.Stdout.Sync() }
	stderrWriter io.Writer = os.Stderr
)

// ErrFindingsExceeded indicates scan found findings matching --fail-on severities.
// This is not an error condition - it's expected behavior signaling CI systems.
// The ExitCode field contains the configured exit code (default 1, or --exit-code value).
type ErrFindingsExceeded struct {
	ExitCode int
}

func (e *ErrFindingsExceeded) Error() string {
	return "findings exceeded threshold"
}

// ErrResultsIncomplete indicates the scan completed on the server but the CLI
// failed to retrieve results. This should result in a non-zero exit code so
// CI pipelines do not silently pass when results are unavailable.
type ErrResultsIncomplete struct {
	ScanID string
}

func (e *ErrResultsIncomplete) Error() string {
	return fmt.Sprintf("scan completed but results could not be retrieved (scan ID: %s)", e.ScanID)
}

// ErrResultsTruncated means a recorded project run's findings history kept
// only its most severe findings, none of which matched --fail-on, while the
// findings it dropped could match a level --fail-on names: those at most as
// severe as the least severe it kept. Like ErrResultsIncomplete it exits 2,
// so CI never passes on findings the CLI couldn't read.
type ErrResultsTruncated struct {
	ScanID string
	Kept   int
	Total  int
	// Levels are the --fail-on levels the dropped findings could hold.
	Levels []string
}

func (e *ErrResultsTruncated) Error() string {
	return fmt.Sprintf("Armis kept the %d most severe of the scan's %d findings, and the findings it dropped could match --fail-on %s (scan ID: %s)",
		e.Kept, e.Total, strings.Join(e.Levels, ","), e.ScanID)
}

// CheckTruncation returns ErrResultsTruncated for a truncated result whose
// kept findings don't fail --fail-on, when a level it names is at most as
// severe as the least severe finding kept: the dropped findings could hold
// it. A level above that is decided, since the history kept every finding of
// it.
func CheckTruncation(result *model.ScanResult, failOnSeverities []string) error {
	truncation := result.Truncated
	if truncation == nil || ShouldFail(result, failOnSeverities) {
		return nil
	}
	var open []string
	for _, level := range failOnSeverities {
		if model.SeverityRank(model.Severity(level)) <= model.SeverityRank(truncation.LeastSevereKept) {
			open = append(open, level)
		}
	}
	if len(open) == 0 {
		return nil
	}
	return &ErrResultsTruncated{ScanID: result.ScanID, Kept: truncation.Kept, Total: truncation.Total, Levels: open}
}

// ErrResultsPartial means Armis recorded a project run as partial, a scanner
// of it having failed, and the findings read don't fail --fail-on: the ones
// the failed scanners would have reported could. Like ErrResultsIncomplete it
// exits 2, so CI never passes on a scan that didn't run whole.
type ErrResultsPartial struct {
	ScanID         string
	FailedScanners []string
}

func (e *ErrResultsPartial) Error() string {
	who := "a scanner"
	if len(e.FailedScanners) > 0 {
		who = strings.Join(e.FailedScanners, ", ")
	}
	return fmt.Sprintf("the scan is partial: %s failed, so it is not reported as passing --fail-on (scan ID: %s)",
		who, e.ScanID)
}

// CheckPartial returns ErrResultsPartial for a partial result that passes a
// --fail-on gate. A gate it fails fails as usual, and with no gate
// (--fail-on "") a partial result is only warned of.
func CheckPartial(result *model.ScanResult, failOnSeverities []string) error {
	if result.Partial == nil || ShouldFail(result, failOnSeverities) {
		return nil
	}
	gated := false
	for _, level := range failOnSeverities {
		if level != "" {
			gated = true
		}
	}
	if !gated {
		return nil
	}
	return &ErrResultsPartial{ScanID: result.ScanID, FailedScanners: result.Partial.FailedScanners}
}

// ErrBOMIncomplete indicates the scan completed but one or more BOMs requested
// with --bom could not be downloaded, or, with NotWritten, that a BOM-only
// scan wrote none of the BOMs it asked for. Like ErrResultsIncomplete it exits
// 2, so CI does not pass without the files it asked for. Labels are the BOM
// type labels (such as "AI-BOM"), given by the caller since output cannot
// import scan.
type ErrBOMIncomplete struct {
	ScanID     string
	Labels     []string
	NotWritten bool
}

func (e *ErrBOMIncomplete) Error() string {
	if e.NotWritten {
		return fmt.Sprintf("scan completed but no BOM was written: %s not available (scan ID: %s)", strings.Join(e.Labels, ", "), e.ScanID)
	}
	return fmt.Sprintf("scan completed but %s could not be downloaded (scan ID: %s)", strings.Join(e.Labels, ", "), e.ScanID)
}

// FormatOptions contains options for formatting scan results.
type FormatOptions struct {
	GroupBy          string
	RepoPath         string
	Debug            bool
	SummaryTop       bool
	FailOnSeverities []string // Severities that count as failures (for JUnit output)
	ShowSuppressed   bool     // Show findings suppressed by .armisignore directives
}

// Formatter is the interface for formatting scan results in different output formats.
type Formatter interface {
	Format(result *model.ScanResult, w io.Writer) error
	FormatWithOptions(result *model.ScanResult, w io.Writer, opts FormatOptions) error
}

// GetFormatter returns a formatter for the specified format type.
func GetFormatter(format string) (Formatter, error) {
	switch format {
	case "human":
		return &HumanFormatter{}, nil
	case "json":
		return &JSONFormatter{}, nil
	case "sarif":
		return &SARIFFormatter{}, nil
	case "junit":
		return &JUnitFormatter{}, nil
	default:
		return nil, fmt.Errorf("unsupported format: %s", format)
	}
}

// ShouldFail determines if the scan should fail based on the severity of findings.
// Suppressed findings are excluded from the evaluation.
func ShouldFail(result *model.ScanResult, failOnSeverities []string) bool {
	return FailingCount(result, failOnSeverities) > 0
}

// FailingCount returns how many active (non-suppressed) findings match the
// --fail-on severities.
func FailingCount(result *model.ScanResult, failOnSeverities []string) int {
	severityMap := make(map[string]bool)
	for _, sev := range failOnSeverities {
		severityMap[sev] = true
	}

	count := 0
	for _, finding := range result.Findings {
		if finding.Suppressed {
			continue
		}
		if severityMap[string(finding.Severity)] {
			count++
		}
	}

	return count
}

// FilterActiveFindings returns only non-suppressed findings.
func FilterActiveFindings(findings []model.Finding) []model.Finding {
	active := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if !f.Suppressed {
			active = append(active, f)
		}
	}
	return active
}

// CheckExit returns an error if the scan should fail based on severity of findings.
// The returned error should be propagated to main.go which handles the exit.
// Returns nil if no findings match the fail-on severities.
func CheckExit(result *model.ScanResult, failOnSeverities []string, exitCode int) error {
	if ShouldFail(result, failOnSeverities) {
		// Normalize exit code to valid POSIX range (0-255)
		if exitCode < 0 || exitCode > 255 {
			exitCode = 1
		}
		// Flush stdout to ensure all output is written before returning
		if err := stdoutSyncer(); err != nil {
			// Silently ignore "sync not supported" errors - these occur when stdout
			// is a pipe, socket, or /dev/stdout which don't support fsync.
			// The output is still delivered correctly.
			if !isSyncNotSupported(err) {
				// armis:ignore cwe:253 reason:fmt.Fprintf to stderr for warning; return value not actionable
				_, _ = fmt.Fprintf(stderrWriter, "Warning: failed to flush stdout before exit: %v\n", err)
			}
		}
		return &ErrFindingsExceeded{ExitCode: exitCode}
	}
	return nil
}
