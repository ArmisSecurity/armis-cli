package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/model"
)

func serverSuppressed(directive, value, source string) model.Finding {
	return model.Finding{
		Severity: model.SeverityLow, Suppressed: true,
		SuppressionInfo: &model.SuppressionInfo{Type: directive, Value: value, Source: source, Reason: "Armis " + source + " scan filter"},
	}
}

func TestServerSuppressionLine(t *testing.T) {
	findings := []model.Finding{
		{Severity: model.SeverityHigh},
		serverSuppressed("severity_threshold", "LOW", "project"),
		serverSuppressed("severity_threshold", "LOW", "project"),
		serverSuppressed("cwe", "79", "tenant"),
		serverSuppressed("severity_threshold", "LOW", "project"),
		{Severity: model.SeverityLow, Suppressed: true, SuppressionInfo: &model.SuppressionInfo{Type: "severity", Value: "LOW", Source: "armisignore"}},
	}
	got := ServerSuppressionLine(findings)
	want := "Armis scan filters suppressed 4 findings (3 below the project's LOW threshold, 1 by the tenant's CWEs)"
	if got != want {
		t.Errorf("line = %q\nwant   %q", got, want)
	}
	if got := ServerSuppressionLine(findings[:1]); got != "" {
		t.Errorf("no server suppression, line = %q", got)
	}
	if got := ServerSuppressionLine([]model.Finding{serverSuppressed("category", "secrets", "tenant")}); got != "Armis scan filters suppressed 1 finding (1 by the tenant's categories)" {
		t.Errorf("one finding, line = %q", got)
	}
}

func TestSuppressionSummaryText_CountsTheServersFilters(t *testing.T) {
	findings := []model.Finding{
		serverSuppressed("cwe", "79", "tenant"),
		serverSuppressed("severity_threshold", "LOW", "project"),
		{Suppressed: true, SuppressionInfo: &model.SuppressionInfo{Type: "severity", Value: "LOW", Source: "armisignore"}},
		{Suppressed: true, SuppressionInfo: &model.SuppressionInfo{Type: "inline", Source: suppressionSourceInline}},
	}
	got := suppressionSummaryText(findings)
	want := "2 suppressed by Armis scan filters, 1 suppressed by .armisignore, 1 suppressed by inline comments"
	if got != want {
		t.Errorf("text = %q\nwant   %q", got, want)
	}
}

// A suppression from any source but the CLI's own is the scan filters':
// a source a newer server adds, or none, counts and reads as the server's.
func TestServerSuppression_IsAnySourceButTheCLIsOwn(t *testing.T) {
	findings := []model.Finding{
		serverSuppressed("severity_threshold", "LOW", "org"),
		serverSuppressed("cwe", "79", ""),
		{Suppressed: true, SuppressionInfo: &model.SuppressionInfo{Type: "severity", Value: "LOW", Source: suppressionSourceArmisignore}},
		{Suppressed: true, SuppressionInfo: &model.SuppressionInfo{Type: "inline", Source: suppressionSourceInline}},
	}
	if got, want := suppressionSummaryText(findings), "2 suppressed by Armis scan filters, 1 suppressed by .armisignore, 1 suppressed by inline comments"; got != want {
		t.Errorf("text = %q\nwant   %q", got, want)
	}
	if got, want := ServerSuppressionLine(findings), "Armis scan filters suppressed 2 findings (1 below the org's LOW threshold, 1 by the server's CWEs)"; got != want {
		t.Errorf("line = %q\nwant   %q", got, want)
	}

	cli.InitColors(cli.ColorModeNever)
	SyncColors()
	var buf bytes.Buffer
	renderFinding(&buf, findings[0], FormatOptions{ShowSuppressed: true})
	if !strings.Contains(buf.String(), "[SUPPRESSED by Armis scan filters]") {
		t.Errorf("output lacks the server's label:\n%s", buf.String())
	}
}

func TestRenderFinding_LabelsTheServersSuppression(t *testing.T) {
	cli.InitColors(cli.ColorModeNever)
	SyncColors()
	finding := serverSuppressed("severity_threshold", "LOW", "project")
	finding.Title = "A low finding"

	var buf bytes.Buffer
	renderFinding(&buf, finding, FormatOptions{ShowSuppressed: true})

	out := buf.String()
	if !strings.Contains(out, "[SUPPRESSED by Armis scan filters] severity_threshold:LOW -- Armis project scan filter") {
		t.Errorf("output lacks the server's label:\n%s", out)
	}
}

// A recorded run's suppression is server text: its terminal escapes and line
// breaks never reach the terminal.
func TestRenderFinding_StripsControlCharactersFromTheSuppression(t *testing.T) {
	cli.InitColors(cli.ColorModeNever)
	SyncColors()
	finding := serverSuppressed("cwe\x1b[2J", "79\x07", "project")
	finding.Title = "A finding"
	finding.SuppressionInfo.Reason = "set by\n\x1b]0;owned\x07the org"

	var buf bytes.Buffer
	renderFinding(&buf, finding, FormatOptions{ShowSuppressed: true})

	out := buf.String()
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("control characters reached the output: %q", out)
	}
	if !strings.Contains(out, "cwe[2J:79 -- set by ]0;ownedthe org") {
		t.Errorf("output lacks the stripped suppression: %q", out)
	}
}

func TestHumanSummary_PrintsTheServersSuppressionLine(t *testing.T) {
	cli.InitColors(cli.ColorModeNever)
	SyncColors()
	findings := []model.Finding{
		{ID: "a", Severity: model.SeverityHigh, Title: "A high finding", Type: model.FindingTypeVulnerability},
		serverSuppressed("severity_threshold", "LOW", "project"),
	}
	result := &model.ScanResult{ScanID: "scan-1", Status: "completed", Findings: findings, Summary: model.SummarizeFindings(findings)}

	var buf bytes.Buffer
	if err := (&HumanFormatter{}).FormatWithOptions(result, &buf, FormatOptions{}); err != nil {
		t.Fatalf("format: %v", err)
	}
	// The summary box wraps long lines.
	flat := strings.Join(strings.Fields(buf.String()), " ")
	if !strings.Contains(flat, "Armis scan filters suppressed 1 finding (1 below the project's LOW threshold)") {
		t.Errorf("output lacks the server's line:\n%s", buf.String())
	}
}

func TestCheckTruncation(t *testing.T) {
	truncated := func(least model.Severity, findings ...model.Finding) *model.ScanResult {
		return &model.ScanResult{ScanID: "scan-1", Findings: findings,
			Truncated: &model.ResultsTruncation{Kept: 50_000, Total: 61_000, LeastSevereKept: least}}
	}
	high := model.Finding{Severity: model.SeverityHigh}
	suppressedHigh := model.Finding{Severity: model.SeverityHigh, Suppressed: true}
	for _, tt := range []struct {
		name       string
		result     *model.ScanResult
		failOn     []string
		wantLevels []string
	}{
		{"a level the kept findings decide passes", truncated(model.SeverityHigh, high), []string{"CRITICAL"}, nil},
		{"a level the dropped ones could hold is open", truncated(model.SeverityHigh, high), []string{"MEDIUM"}, []string{"MEDIUM"}},
		{"the least severe level kept is open too", truncated(model.SeverityHigh, suppressedHigh), []string{"CRITICAL", "HIGH"}, []string{"HIGH"}},
		{"kept findings that fail --fail-on decide it", truncated(model.SeverityHigh, high), []string{"HIGH", "LOW"}, nil},
		{"no --fail-on passes", truncated(model.SeverityLow, high), nil, nil},
		{"a run kept whole passes", &model.ScanResult{Findings: []model.Finding{high}}, []string{"LOW"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckTruncation(tt.result, tt.failOn)
			var truncatedErr *ErrResultsTruncated
			if tt.wantLevels == nil {
				if err != nil {
					t.Errorf("err = %v, want none", err)
				}
				return
			}
			if !errors.As(err, &truncatedErr) || strings.Join(truncatedErr.Levels, ",") != strings.Join(tt.wantLevels, ",") {
				t.Fatalf("err = %v, want levels %v", err, tt.wantLevels)
			}
			if !strings.Contains(err.Error(), "Armis kept the 50000 most severe of the scan's 61000 findings") {
				t.Errorf("message = %q", err.Error())
			}
		})
	}
}

// A recorded run's fix has no known validity: its header says neither that
// the verifier validated it nor that it only proposed it.
func TestFormatFixSection_SaysWhatIsKnownOfTheFixsValidity(t *testing.T) {
	for _, tt := range []struct {
		name    string
		isValid *bool
		want    string
		notWant []string
	}{
		{"validated", new(true), "Validated Fix", nil},
		{"proposed", new(false), "Proposed Fix", []string{"Validated Fix"}},
		{"unknown", nil, "Fix", []string{"Validated Fix", "Proposed Fix"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			section := formatFixSection(&model.Fix{Explanation: "Bind the id.", IsValid: tt.isValid})
			if !strings.Contains(section, tt.want) {
				t.Errorf("section lacks %q:\n%s", tt.want, section)
			}
			for _, unwanted := range tt.notWant {
				if strings.Contains(section, unwanted) {
					t.Errorf("section says %q:\n%s", unwanted, section)
				}
			}
		})
	}
}

// SARIF leaves out a validity the CLI doesn't know, and keeps a known one.
func TestSARIF_LeavesAnUnknownValidityOut(t *testing.T) {
	format := func(isValid *bool) string {
		t.Helper()
		result := &model.ScanResult{ScanID: "scan-1", Findings: []model.Finding{{
			ID: "f_1", Type: model.FindingTypeVulnerability, Severity: model.SeverityHigh, Title: "SQL injection",
			File: "src/app.ts", StartLine: 3,
			Fix:        &model.Fix{Explanation: "Bind the id.", IsValid: isValid},
			Validation: &model.FindingValidation{Confidence: 90, IsValid: isValid},
		}}}
		var buf bytes.Buffer
		if err := (&SARIFFormatter{}).Format(result, &buf); err != nil {
			t.Fatalf("SARIF: %v", err)
		}
		return buf.String()
	}
	if out := format(nil); strings.Contains(out, "isValid") {
		t.Errorf("an unknown validity is in the SARIF:\n%s", out)
	}
	if out := format(new(false)); strings.Count(out, `"isValid": false`) != 2 {
		t.Errorf("a known validity is not in the SARIF:\n%s", out)
	}
}

func TestCheckPartial(t *testing.T) {
	partial := func(findings ...model.Finding) *model.ScanResult {
		return &model.ScanResult{ScanID: "scan-1", Findings: findings,
			Partial: &model.ResultsPartial{FailedScanners: []string{"opengrep"}}}
	}
	high := model.Finding{Severity: model.SeverityHigh}
	for _, tt := range []struct {
		name    string
		result  *model.ScanResult
		failOn  []string
		wantErr bool
	}{
		{"a partial run that passes the gate fails closed", partial(), []string{"CRITICAL"}, true},
		{"a partial run whose findings fail the gate fails it as usual", partial(high), []string{"HIGH"}, false},
		{"no gate: only a warning", partial(), nil, false},
		{"--fail-on \"\": only a warning", partial(), []string{""}, false},
		{"a whole run passes", &model.ScanResult{}, []string{"LOW"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckPartial(tt.result, tt.failOn)
			var partialErr *ErrResultsPartial
			if got := errors.As(err, &partialErr); got != tt.wantErr {
				t.Fatalf("err = %v, want ErrResultsPartial %v", err, tt.wantErr)
			}
			if tt.wantErr && !strings.Contains(err.Error(), "opengrep failed") {
				t.Errorf("message %q names no failed scanner", err.Error())
			}
		})
	}
}

// A partial run's SARIF says its execution didn't succeed, and why, so a
// code-scanning upload of it can be told from a whole scan's; a whole run's
// has no invocations.
func TestSARIF_APartialRunIsAnUnsuccessfulExecution(t *testing.T) {
	render := func(result *model.ScanResult) map[string]any {
		var buf strings.Builder
		if err := (&SARIFFormatter{}).Format(result, &buf); err != nil {
			t.Fatalf("Format: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(buf.String()), &doc); err != nil {
			t.Fatalf("not JSON: %v", err)
		}
		return doc["runs"].([]any)[0].(map[string]any)
	}
	run := render(&model.ScanResult{ScanID: "s", Partial: &model.ResultsPartial{FailedScanners: []string{"opengrep"}}})
	invocations, _ := run["invocations"].([]any)
	if len(invocations) != 1 {
		t.Fatalf("invocations = %v, want one", run["invocations"])
	}
	inv := invocations[0].(map[string]any)
	if inv["executionSuccessful"] != false || !strings.Contains(fmt.Sprint(inv["toolExecutionNotifications"]), "opengrep failed") {
		t.Errorf("invocation = %v", inv)
	}
	if whole := render(&model.ScanResult{ScanID: "s"}); whole["invocations"] != nil {
		t.Errorf("a whole run's SARIF has invocations: %v", whole["invocations"])
	}
}
