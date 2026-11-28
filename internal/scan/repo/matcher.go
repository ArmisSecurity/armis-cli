package repo

import (
	"regexp"
	"strings"

	"github.com/ArmisSecurity/armis-cli/internal/model"
)

var cweIntPattern = regexp.MustCompile(`(?i)^CWE-(\d+)`)

// categoryToFindingType maps .armisignore category directive values to FindingType.
var categoryToFindingType = map[string]model.FindingType{
	"sast":    model.FindingTypeVulnerability,
	"secrets": model.FindingTypeSecret,
	"iac":     model.FindingTypeMisconfig,
	"sca":     model.FindingTypeSCA,
	"license": model.FindingTypeLicense,
}

// categoryDirectiveOf maps each finding category that .armisignore's
// category: vocabulary names (validCategories) to its directive value.
var categoryDirectiveOf = func() map[string]string {
	of := map[string]string{}
	for directive, categories := range validCategories {
		for _, category := range categories {
			of[category] = directive
		}
	}
	return of
}()

// categoryMatches reports whether a category: directive's value names the
// finding's category, as the Armis scan filters' category directive does: a
// dependency vulnerability is sca with or without a CVE, and a credential a
// code scanner reported is sast. A finding whose category the vocabulary
// doesn't name falls back to its type.
func categoryMatches(finding model.Finding, value string) bool {
	if directive, ok := categoryDirectiveOf[strings.ToUpper(finding.FindingCategory)]; ok {
		return directive == value
	}
	expected, ok := categoryToFindingType[value]
	return ok && finding.Type == expected
}

// MatchResult describes the first directive that matched a finding.
type MatchResult struct {
	Matched   bool
	Directive SuppressionDirective
}

// MatchFinding returns the first matching suppression directive for a finding.
func MatchFinding(finding model.Finding, config *SuppressionConfig) MatchResult {
	if config == nil || config.IsEmpty() {
		return MatchResult{}
	}

	for _, d := range config.Severities {
		if strings.EqualFold(d.Value, string(finding.Severity)) {
			return MatchResult{Matched: true, Directive: d}
		}
	}

	for _, d := range config.Categories {
		if categoryMatches(finding, d.Value) {
			return MatchResult{Matched: true, Directive: d}
		}
	}

	// armis:ignore cwe:20 reason:config.CWEs is parsed from trusted .armisignore directives, not external input
	for _, d := range config.CWEs {
		if cweMatches(finding.CWEs, d.Value) {
			return MatchResult{Matched: true, Directive: d}
		}
	}

	// rule: directives are no-ops until scanner_rule_id is available (ADR-0007)

	return MatchResult{}
}

// cweMatches checks if any of the finding's CWE identifiers match the directive value.
// The directive value is a bare integer string (e.g. "89").
// Finding CWEs may be in the format "CWE-89: Improper...", "cwe-89", or just "89".
// Matching is case-insensitive and whitespace-tolerant.
func cweMatches(findingCWEs []string, directiveValue string) bool {
	for _, cwe := range findingCWEs {
		trimmed := strings.TrimSpace(cwe)
		if matches := cweIntPattern.FindStringSubmatch(trimmed); len(matches) == 2 {
			if matches[1] == directiveValue {
				return true
			}
		} else if trimmed == directiveValue {
			return true
		}
	}
	return false
}

// ApplySuppression mutates findings in-place, marking matched findings as suppressed.
// Returns the count of suppressed findings.
func ApplySuppression(findings []model.Finding, config *SuppressionConfig) int {
	if config == nil || config.IsEmpty() {
		return 0
	}

	suppressed := 0
	for i := range findings {
		// A finding the server's filters suppressed keeps their reason.
		if findings[i].Suppressed {
			continue
		}
		result := MatchFinding(findings[i], config)
		if result.Matched {
			findings[i].Suppressed = true
			findings[i].SuppressionInfo = &model.SuppressionInfo{
				Type:   string(result.Directive.Type),
				Value:  result.Directive.Value,
				Reason: result.Directive.Reason,
				Source: "armisignore",
			}
			suppressed++
		}
	}
	return suppressed
}

// recomputeSummary rebuilds the Summary counting only active (non-suppressed) findings.
func recomputeSummary(findings []model.Finding, suppressed int, filteredNonExploitable int) model.Summary {
	summary := model.SummarizeFindings(findings)
	summary.Suppressed = suppressed
	summary.FilteredNonExploitable = filteredNonExploitable
	return summary
}
