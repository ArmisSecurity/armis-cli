package output

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/util"
)

// SARIFFormatter formats scan results as SARIF JSON.
type SARIFFormatter struct{}

type sarifReport struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
	// Invocations is set for a partial run only: it didn't succeed whole,
	// so its results don't hold the failed scanners' findings.
	Invocations []sarifInvocation `json:"invocations,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID                   string               `json:"id"`
	ShortDescription     sarifMessage         `json:"shortDescription"`
	FullDescription      *sarifMessage        `json:"fullDescription,omitempty"`
	HelpURI              string               `json:"helpUri,omitempty"`
	Help                 *sarifHelp           `json:"help,omitempty"`
	DefaultConfiguration sarifRuleConfig      `json:"defaultConfiguration,omitempty"`
	Properties           *sarifRuleProperties `json:"properties,omitempty"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifRuleProperties struct {
	SecuritySeverity string `json:"security-severity"`
}

type sarifResult struct {
	RuleID              string                 `json:"ruleId"`
	RuleIndex           int                    `json:"ruleIndex"`
	Level               string                 `json:"level"`
	Message             sarifMessage           `json:"message"`
	Locations           []sarifLocation        `json:"locations,omitempty"`
	PartialFingerprints map[string]string      `json:"partialFingerprints,omitempty"`
	Suppressions        []sarifSuppression     `json:"suppressions,omitempty"`
	Fixes               []sarifFix             `json:"fixes,omitempty"`
	Properties          *sarifResultProperties `json:"properties,omitempty"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification,omitempty"`
}

type sarifResultProperties struct {
	FindingID   string                     `json:"findingId,omitempty"`
	Severity    string                     `json:"severity"`
	Type        string                     `json:"type,omitempty"`
	CodeSnippet string                     `json:"codeSnippet,omitempty"`
	CVEs        []string                   `json:"cves,omitempty"`
	CWEs        []string                   `json:"cwes,omitempty"`
	Package     string                     `json:"package,omitempty"`
	Version     string                     `json:"version,omitempty"`
	FixVersion  string                     `json:"fixVersion,omitempty"`
	Fix         *sarifFixProperties        `json:"fix,omitempty"`
	Validation  *sarifValidationProperties `json:"validation,omitempty"`
}

type sarifFixProperties struct {
	// IsValid is left out when the fix's validity is unknown.
	IsValid         *bool  `json:"isValid,omitempty"`
	Explanation     string `json:"explanation,omitempty"`
	Recommendations string `json:"recommendations,omitempty"`
	Patch           string `json:"patch,omitempty"`
	Feedback        string `json:"feedback,omitempty"`
}

type sarifValidationProperties struct {
	// IsValid is left out when the finding's validity is unknown.
	IsValid           *bool  `json:"isValid,omitempty"`
	Confidence        int    `json:"confidence"`
	ValidatedSeverity string `json:"validatedSeverity,omitempty"`
	TaintPropagation  string `json:"taintPropagation,omitempty"`
	Exposure          *int   `json:"exposure,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

// SARIF 2.1.0 standard fix types for tool-consumable fix suggestions.
type sarifFix struct {
	Description     *sarifMessage         `json:"description,omitempty"`
	ArtifactChanges []sarifArtifactChange `json:"artifactChanges"`
}

type sarifArtifactChange struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Replacements     []sarifReplacement    `json:"replacements"`
}

type sarifReplacement struct {
	DeletedRegion   sarifRegion           `json:"deletedRegion"`
	InsertedContent *sarifArtifactContent `json:"insertedContent,omitempty"`
}

type sarifArtifactContent struct {
	Text string `json:"text"`
}

// Compiled regexes for markdown stripping (package-level for reuse).
var (
	mdHeaderRegex     = regexp.MustCompile(`(?m)^#{1,6}\s+`)
	mdBoldItalicRegex = regexp.MustCompile(`\*{1,3}([^*]+)\*{1,3}`)
	mdLinkRegex       = regexp.MustCompile(`\[([^\]]+)\]\([^)]+\)`)
	mdCodeRegex       = regexp.MustCompile("`([^`]+)`")
	mdBlockquoteRegex = regexp.MustCompile(`(?m)^>\s*`)
)

// Compiled regexes for CWE/CVE ID normalization (case-insensitive).
var (
	cwePattern = regexp.MustCompile(`(?i)^(CWE-\d+)`)
	cvePattern = regexp.MustCompile(`(?i)^(CVE-\d{4}-\d+)`)
)

// normalizeCWE extracts just the CWE identifier from a string that may include
// a full title (e.g. "CWE-78: Improper Neutralization...") and canonicalizes
// to uppercase (e.g. "cwe-78" → "CWE-78").
func normalizeCWE(s string) string {
	if m := cwePattern.FindString(s); m != "" {
		return strings.ToUpper(m)
	}
	return s
}

// normalizeCVE extracts just the CVE identifier from a string that may include
// a description suffix and canonicalizes to uppercase (e.g. "cve-2024-1234" → "CVE-2024-1234").
func normalizeCVE(s string) string {
	if m := cvePattern.FindString(s); m != "" {
		return strings.ToUpper(m)
	}
	return s
}

// stripMarkdown removes common markdown formatting to produce plain text.
// Used to generate SARIF Help.Text from markdown content per SARIF 2.1.0 spec,
// which requires Help.Text to be readable without markdown rendering.
func stripMarkdown(md string) string {
	// armis:ignore cwe:770 reason:input is finding description from API (bounded by API response size)
	result := md
	result = mdHeaderRegex.ReplaceAllString(result, "")       // armis:ignore cwe:770 reason:input bounded by API response size
	result = mdBoldItalicRegex.ReplaceAllString(result, "$1") // **bold** → bold // armis:ignore cwe:770 reason:input bounded by API response size
	result = mdLinkRegex.ReplaceAllString(result, "$1")       // [text](url) → text // armis:ignore cwe:770 reason:input bounded by API response size
	result = mdCodeRegex.ReplaceAllString(result, "$1")       // `code` → code // armis:ignore cwe:770 reason:input bounded by API response size
	result = mdBlockquoteRegex.ReplaceAllString(result, "")   // remove > blockquotes // armis:ignore cwe:770 reason:input bounded by API response size
	return strings.TrimSpace(result)
}

// Format formats the scan result as SARIF JSON.
func (f *SARIFFormatter) Format(result *model.ScanResult, w io.Writer) error {
	rules, ruleIndexMap := buildRules(result.Findings)
	report := sarifReport{
		Version: "2.1.0",
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "Armis Security Scanner",
						InformationURI: "https://armis.com",
						Version:        "1.0.0",
						Rules:          rules,
					},
				},
				Results:     convertToSarifResults(result.Findings, ruleIndexMap),
				Invocations: partialInvocations(result),
			},
		},
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

// firstNonEmpty returns the lexicographically smallest non-empty, non-whitespace
// value from a slice, ensuring deterministic selection regardless of API ordering.
func firstNonEmpty(values []string) string {
	var candidates []string
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			candidates = append(candidates, trimmed)
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	sort.Strings(candidates)
	return candidates[0]
}

// stableRuleID derives a stable SARIF ruleId from a finding's classification.
// Normalizes CWE/CVE identifiers to strip variable description text that the
// backend may return differently between runs, ensuring GitHub Code Scanning
// can match alerts across runs.
// Falls back through CWE → CVE → FindingCategory → finding.ID.
func stableRuleID(finding model.Finding) string {
	if v := firstNonEmpty(finding.CWEs); v != "" {
		return normalizeCWE(v)
	}
	if v := firstNonEmpty(finding.CVEs); v != "" {
		return normalizeCVE(v)
	}
	if v := strings.TrimSpace(finding.FindingCategory); v != "" {
		return v
	}
	return finding.ID
}

// maxSarifRules is the maximum number of unique rules to prevent unbounded growth (CWE-770).
const maxSarifRules = 10000

// buildRules creates SARIF rules from findings, deduplicating by rule ID.
// Returns the rules array and a map of rule ID to index.
func buildRules(findings []model.Finding) ([]sarifRule, map[string]int) {
	ruleIndexMap := make(map[string]int)
	var rules []sarifRule

	for _, finding := range findings {
		if finding.Suppressed {
			continue
		}
		ruleID := stableRuleID(finding)
		if _, exists := ruleIndexMap[ruleID]; !exists {
			if len(rules) >= maxSarifRules {
				continue
			}
			ruleIndexMap[ruleID] = len(rules)
			rule := sarifRule{
				ID: ruleID,
				ShortDescription: sarifMessage{
					Text: finding.Title,
				},
				DefaultConfiguration: sarifRuleConfig{
					Level: severityToSarifLevel(finding.Severity),
				},
				Properties: &sarifRuleProperties{
					SecuritySeverity: severityToSecurityScore(finding.Severity),
				},
			}

			// Add full description if available
			if finding.LongDescriptionMarkdown != "" || finding.Description != "" {
				desc := finding.LongDescriptionMarkdown
				if desc == "" {
					desc = finding.Description
				}
				rule.FullDescription = &sarifMessage{Text: desc}
			}

			// Add help URI (link to CVE/CWE documentation)
			rule.HelpURI = generateHelpURI(finding)

			// Add help with proper text/markdown differentiation per SARIF 2.1.0 spec:
			// - Text: plain text readable without markdown rendering
			// - Markdown: rich formatted version for tools that can render it (only if different from text)
			if finding.LongDescriptionMarkdown != "" || finding.Description != "" {
				rule.Help = &sarifHelp{}

				// Text: always plain text (strip markdown if needed)
				if finding.Description != "" && finding.LongDescriptionMarkdown == "" {
					// Only have plain description
					rule.Help.Text = finding.Description
				} else if finding.LongDescriptionMarkdown != "" {
					// Have markdown - strip it for text field
					rule.Help.Text = stripMarkdown(finding.LongDescriptionMarkdown)
				}

				// Markdown: only include if it differs from text (avoids redundant output)
				if finding.LongDescriptionMarkdown != "" && finding.LongDescriptionMarkdown != rule.Help.Text {
					rule.Help.Markdown = finding.LongDescriptionMarkdown
				}
			}

			rules = append(rules, rule)
		}
	}

	return rules, ruleIndexMap
}

// maxSarifResultsCapacity is the maximum initial capacity for SARIF results slice
// to prevent resource exhaustion from extremely large finding lists (CWE-770).
const maxSarifResultsCapacity = 10000

func convertToSarifResults(findings []model.Finding, ruleIndexMap map[string]int) []sarifResult {
	// Cap the initial capacity to prevent excessive memory allocation (CWE-770)
	capacity := len(findings)
	if capacity > maxSarifResultsCapacity {
		capacity = maxSarifResultsCapacity
	}
	results := make([]sarifResult, 0, capacity)

	for _, finding := range findings {
		if finding.Suppressed {
			continue
		}
		ruleID := stableRuleID(finding)

		// Resolve the file path once so the fingerprint and artifact URI
		// always use the same value — including the placeholder on failure.
		resolvedFile := finding.File
		if finding.File != "" {
			if s, err := util.SanitizePath(finding.File); err != nil {
				cli.PrintWarningf("could not sanitize file path for finding %s: %v", finding.ID, err) // armis:ignore cwe:209 reason:emits only finding.ID (internal ref) and a fixed SanitizePath error string (never the raw path), to stderr, with secret masking applied
				resolvedFile = fmt.Sprintf("unknown-%s", finding.ID)                                  // armis:ignore cwe:209 reason:placeholder uses only the internal finding.ID, not the raw file path
			} else {
				resolvedFile = s
			}
		}

		result := sarifResult{
			RuleID:    ruleID,
			RuleIndex: ruleIndexMap[ruleID],
			Level:     severityToSarifLevel(finding.Severity),
			Message: sarifMessage{
				Text: buildMessageText(finding.Title, finding.Description),
			},
			Properties: &sarifResultProperties{
				FindingID:   finding.ID,
				Severity:    string(finding.Severity),
				Type:        string(finding.Type),
				CodeSnippet: util.MaskSecretInLine(finding.CodeSnippet), // Defense-in-depth: always sanitize
				CVEs:        finding.CVEs,
				CWEs:        finding.CWEs,
				Package:     finding.Package,
				Version:     finding.Version,
				FixVersion:  finding.FixVersion,
			},
		}

		// Add fix properties if available
		if finding.Fix != nil {
			result.Properties.Fix = &sarifFixProperties{
				IsValid:         finding.Fix.IsValid,
				Explanation:     finding.Fix.Explanation,
				Recommendations: finding.Fix.Recommendations,
				Feedback:        finding.Fix.Feedback,
			}
			if finding.Fix.Patch != nil {
				result.Properties.Fix.Patch = util.MaskSecretInMultiLineString(*finding.Fix.Patch) // Defense-in-depth
			}

			// Add standard SARIF fixes array for tool consumption
			result.Fixes = convertFixToSarif(finding)
		}

		// Add validation properties if available
		if finding.Validation != nil {
			result.Properties.Validation = &sarifValidationProperties{
				IsValid:          finding.Validation.IsValid,
				Confidence:       finding.Validation.Confidence,
				TaintPropagation: string(finding.Validation.TaintPropagation),
				Exposure:         finding.Validation.Exposure,
			}
			if finding.Validation.ValidatedSeverity != nil {
				result.Properties.Validation.ValidatedSeverity = *finding.Validation.ValidatedSeverity
			}
		}

		if finding.File != "" {
			location := sarifLocation{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{
						URI: resolvedFile,
					},
				},
			}

			if finding.StartLine > 0 {
				location.PhysicalLocation.Region = &sarifRegion{
					StartLine:   finding.StartLine,
					StartColumn: finding.StartColumn,
				}
			}

			result.Locations = []sarifLocation{location}
		}

		results = append(results, result)
	}

	return results
}

// buildMessageText creates a SARIF message text, avoiding duplication when title equals description.
func buildMessageText(title, description string) string {
	if title == "" || title == description {
		return description
	}
	return title + ": " + description
}

func severityToSarifLevel(severity model.Severity) string {
	switch severity {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium:
		return "warning"
	case model.SeverityLow, model.SeverityInfo:
		return "note"
	default:
		// SARIF "none" level — neutral literal, not a group-by option.
		return noneValue
	}
}

// severityToSecurityScore maps severity to CVSS-style scores for GitHub Code Scanning.
// GitHub uses these scores to categorize findings:
// - Over 9.0: Critical
// - 7.0 to 8.9: High
// - 4.0 to 6.9: Medium
// - 0.1 to 3.9: Low
func severityToSecurityScore(severity model.Severity) string {
	switch severity {
	case model.SeverityCritical:
		return "9.5"
	case model.SeverityHigh:
		return "8.0"
	case model.SeverityMedium:
		return "5.5"
	case model.SeverityLow:
		return "2.0"
	case model.SeverityInfo:
		return "0.0"
	default:
		return "0.0"
	}
}

// generateHelpURI returns a documentation URL for the finding.
// Priority matches stableRuleID: CWE → CVE → reference URL.
func generateHelpURI(finding model.Finding) string {
	if cweID := firstNonEmpty(finding.CWEs); cweID != "" {
		normalized := normalizeCWE(cweID)
		var cweNum string
		if strings.HasPrefix(strings.ToUpper(normalized), "CWE-") {
			cweNum = normalized[4:]
		} else {
			cweNum = normalized
		}
		if _, err := strconv.Atoi(cweNum); err == nil {
			return "https://cwe.mitre.org/data/definitions/" + cweNum + ".html"
		}
	}
	if cve := firstNonEmpty(finding.CVEs); cve != "" {
		return "https://nvd.nist.gov/vuln/detail/" + normalizeCVE(cve)
	}
	if len(finding.URLs) > 0 {
		return finding.URLs[0]
	}
	return ""
}

// convertFixToSarif converts a Finding's Fix data to standard SARIF fixes format.
// This enables tools like GitHub Code Scanning to display actionable fix suggestions.
func convertFixToSarif(finding model.Finding) []sarifFix {
	if finding.Fix == nil {
		return nil
	}

	var fixes []sarifFix

	// Convert ProposedFixes to SARIF format
	if len(finding.Fix.ProposedFixes) > 0 && finding.Fix.VulnerableCode != nil {
		for _, proposedFix := range finding.Fix.ProposedFixes {
			fix := sarifFix{
				ArtifactChanges: []sarifArtifactChange{},
			}

			// Add description if explanation is available
			if finding.Fix.Explanation != "" {
				fix.Description = &sarifMessage{Text: finding.Fix.Explanation}
			}

			// Build the artifact change
			filePath := proposedFix.FilePath
			if filePath == "" && finding.Fix.VulnerableCode.FilePath != "" {
				filePath = finding.Fix.VulnerableCode.FilePath
			}
			if filePath == "" {
				filePath = finding.File
			}

			if filePath != "" {
				// Sanitize file path for security - skip if sanitization fails
				sanitizedPath, err := util.SanitizePath(filePath)
				if err != nil {
					// Don't include potentially malicious paths in output
					continue
				}

				artifactChange := sarifArtifactChange{
					ArtifactLocation: sarifArtifactLocation{URI: sanitizedPath},
					Replacements:     []sarifReplacement{},
				}

				// Build the replacement
				replacement := sarifReplacement{
					DeletedRegion: sarifRegion{},
				}

				// Set deleted region from vulnerable code (SARIF uses 1-based line numbers)
				if finding.Fix.VulnerableCode.StartLine != nil && *finding.Fix.VulnerableCode.StartLine > 0 {
					replacement.DeletedRegion.StartLine = *finding.Fix.VulnerableCode.StartLine
				}
				if finding.Fix.VulnerableCode.EndLine != nil && *finding.Fix.VulnerableCode.EndLine > 0 {
					replacement.DeletedRegion.EndLine = *finding.Fix.VulnerableCode.EndLine
				}

				// Set inserted content from proposed fix
				if proposedFix.Content != "" {
					replacement.InsertedContent = &sarifArtifactContent{
						Text: util.MaskSecretInMultiLineString(proposedFix.Content), // Defense-in-depth
					}
				}

				artifactChange.Replacements = append(artifactChange.Replacements, replacement)
				fix.ArtifactChanges = append(fix.ArtifactChanges, artifactChange)
			}

			if len(fix.ArtifactChanges) > 0 {
				fixes = append(fixes, fix)
			}
		}
	}

	// Convert PatchFiles to SARIF format only if no ProposedFixes were converted.
	// ProposedFixes take priority as they provide more structured fix information.
	if len(fixes) == 0 && len(finding.Fix.PatchFiles) > 0 {
		for filePath, patchContent := range finding.Fix.PatchFiles {
			// Sanitize file path for security - skip if sanitization fails
			sanitizedPath, err := util.SanitizePath(filePath)
			if err != nil {
				// Don't include potentially malicious paths in output
				continue
			}

			replacement := sarifReplacement{
				InsertedContent: &sarifArtifactContent{
					Text: util.MaskSecretInMultiLineString(patchContent), // Defense-in-depth
				},
			}

			// Only set DeletedRegion if both line numbers are valid (SARIF uses 1-based lines)
			if finding.StartLine > 0 && finding.EndLine > 0 {
				replacement.DeletedRegion = sarifRegion{
					StartLine: finding.StartLine,
					EndLine:   finding.EndLine,
				}
			}

			fix := sarifFix{
				ArtifactChanges: []sarifArtifactChange{
					{
						ArtifactLocation: sarifArtifactLocation{URI: sanitizedPath},
						Replacements:     []sarifReplacement{replacement},
					},
				},
			}

			if finding.Fix.Explanation != "" {
				fix.Description = &sarifMessage{Text: finding.Fix.Explanation}
			}

			fixes = append(fixes, fix)
		}
	}

	return fixes
}

// FormatWithOptions formats the scan result as SARIF JSON with custom options.
func (f *SARIFFormatter) FormatWithOptions(result *model.ScanResult, w io.Writer, _ FormatOptions) error {
	return f.Format(result, w)
}

// partialInvocations marks a partial run's SARIF as an execution that didn't
// succeed, naming the scanners that failed, so a code-scanning upload of it
// can be told from a whole scan's: its missing findings aren't fixed ones.
func partialInvocations(result *model.ScanResult) []sarifInvocation {
	if result.Partial == nil {
		return nil
	}
	who := "a scanner"
	if len(result.Partial.FailedScanners) > 0 {
		who = strings.Join(result.Partial.FailedScanners, ", ")
	}
	return []sarifInvocation{{
		ExecutionSuccessful: false,
		ToolExecutionNotifications: []sarifNotification{{
			Level: "error",
			Message: sarifMessage{Text: fmt.Sprintf("The scan is partial: %s failed, so the findings it would have "+
				"reported are missing.", util.StripControl(who))},
		}},
	}}
}
