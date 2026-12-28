// Package model defines the data structures for security scan findings and results.
package model

import (
	"encoding/json"
	"strings"
)

// Severity represents the severity level of a security finding.
type Severity string

const (
	// SeverityInfo represents informational findings.
	SeverityInfo Severity = "INFO"
	// SeverityLow represents low severity findings.
	SeverityLow Severity = "LOW"
	// SeverityMedium represents medium severity findings.
	SeverityMedium Severity = "MEDIUM"
	// SeverityHigh represents high severity findings.
	SeverityHigh Severity = "HIGH"
	// SeverityCritical represents critical severity findings.
	SeverityCritical Severity = "CRITICAL"
)

// FindingType represents the type of security finding.
type FindingType string

const (
	// FindingTypeVulnerability represents a vulnerability finding.
	FindingTypeVulnerability FindingType = "VULNERABILITY"
	// FindingTypeSCA represents a software composition analysis finding.
	FindingTypeSCA FindingType = "SCA"
	// FindingTypeSecret represents a secret detection finding.
	FindingTypeSecret FindingType = "SECRET"
	// FindingTypeLicense represents a license compliance finding.
	FindingTypeLicense FindingType = "LICENSE"
	// FindingTypeMisconfig represents an infrastructure misconfiguration finding.
	FindingTypeMisconfig FindingType = "MISCONFIG"
)

// SuppressionInfo describes why a finding was suppressed: locally, by the
// root .armisignore or an inline armis:ignore comment, or, on a recorded
// project run, by the project's Armis scan filters on the server.
type SuppressionInfo struct {
	// Type is the directive: "severity", "category", "cwe", "rule" or
	// "inline" locally; "severity_threshold", "severity", "category" or "cwe"
	// for the scan filters.
	Type string `json:"type"`
	// Value is the directive value that matched.
	Value string `json:"value"`
	// Reason is the user-provided reason, or "Armis tenant scan filter" /
	// "Armis project scan filter" for the scan filters.
	Reason string `json:"reason,omitempty"`
	// Source is "armisignore" or "inline" locally; any other source, "tenant"
	// or "project" today, is the scan filters'.
	Source string `json:"source,omitempty"`
}

// Finding represents a single security finding from a scan.
type Finding struct {
	ID                      string             `json:"id"`
	Type                    FindingType        `json:"type"`
	Severity                Severity           `json:"severity"`
	Title                   string             `json:"title"`
	Description             string             `json:"description"`
	File                    string             `json:"file,omitempty"`
	StartLine               int                `json:"start_line,omitempty"`
	EndLine                 int                `json:"end_line,omitempty"`
	StartColumn             int                `json:"start_column,omitempty"`
	EndColumn               int                `json:"end_column,omitempty"`
	CodeSnippet             string             `json:"code_snippet,omitempty"`
	SnippetStartLine        int                `json:"snippet_start_line,omitempty"`
	CVEs                    []string           `json:"cves,omitempty"`
	CWEs                    []string           `json:"cwes,omitempty"`
	FindingCategory         string             `json:"finding_category,omitempty"`
	Package                 string             `json:"package,omitempty"`
	Version                 string             `json:"version,omitempty"`
	FixVersion              string             `json:"fix_version,omitempty"`
	Fix                     *Fix               `json:"fix,omitempty"`
	Validation              *FindingValidation `json:"validation,omitempty"`
	OWASPCategories         []OWASPCategory    `json:"owasp_categories,omitempty"`
	LongDescriptionMarkdown string             `json:"long_description_markdown,omitempty"`
	URLs                    []string           `json:"urls,omitempty"`
	Suppressed              bool               `json:"suppressed,omitempty"`
	SuppressionInfo         *SuppressionInfo   `json:"suppression_info,omitempty"`
}

// ScanResult represents the complete result of a security scan.
type ScanResult struct {
	ScanID    string    `json:"scan_id"`
	Status    string    `json:"status"`
	Findings  []Finding `json:"findings"`
	Summary   Summary   `json:"summary"`
	StartedAt string    `json:"started_at"`
	EndedAt   string    `json:"ended_at"`
	// Project is the AppSec project a published scan named, and the run
	// Armis recorded it as; left out for a scan that isn't published.
	Project *PublishedProject `json:"project,omitempty"`
	// BOMFailures lists the --bom types that were offered or requested but
	// could not be downloaded; a non-empty list makes the scan exit 2. Kept
	// out of the JSON report.
	BOMFailures []string `json:"-"`
	// Truncated is set for a recorded project run whose findings the history
	// kept only the most severe of (spec 18 task 4's 4.3).
	Truncated *ResultsTruncation `json:"-"`
	// Partial is set for a scan Armis reported as partial, as a recorded
	// project run or in its results: a scanner of it failed, so its findings
	// are missing.
	Partial *ResultsPartial `json:"partial,omitempty"`
	// BOMWritten lists the BOM types written to a file or stdout. A BOM-only
	// scan that wrote none exits 2. Kept out of the JSON report.
	BOMWritten []string `json:"-"`
}

// Summary provides aggregate statistics about scan findings.
type Summary struct {
	Total                  int                 `json:"total"`
	BySeverity             map[Severity]int    `json:"by_severity"`
	ByType                 map[FindingType]int `json:"by_type"`
	ByCategory             map[string]int      `json:"by_category"`
	FilteredNonExploitable int                 `json:"filtered_non_exploitable"`
	Suppressed             int                 `json:"suppressed,omitempty"`
	HiddenBelowMinSeverity int                 `json:"hidden_below_min_severity,omitempty"` // active findings only
	ScannerSkipReason      string              `json:"scanner_skip_reason,omitempty"`
}

// SummarizeFindings counts findings into a Summary: active findings into Total
// and the per-severity/type/category maps, suppressed ones into Suppressed.
// Fields that don't derive from the findings (FilteredNonExploitable,
// ScannerSkipReason, HiddenBelowMinSeverity) are left for the caller to set.
func SummarizeFindings(findings []Finding) Summary {
	summary := Summary{
		BySeverity: make(map[Severity]int),
		ByType:     make(map[FindingType]int),
		ByCategory: make(map[string]int),
	}
	for _, f := range findings {
		if f.Suppressed {
			summary.Suppressed++
			continue
		}
		summary.Total++
		summary.BySeverity[f.Severity]++
		summary.ByType[f.Type]++
		if f.FindingCategory != "" {
			summary.ByCategory[f.FindingCategory]++
		}
	}
	return summary
}

// ResultsPartial is a partial run: the scanners that failed, when Armis
// named them.
type ResultsPartial struct {
	FailedScanners []string `json:"failed_scanners"`
}

// Who names the failed scanners in a message, "a scanner" when Armis named
// none.
func (p *ResultsPartial) Who() string {
	if len(p.FailedScanners) == 0 {
		return "a scanner"
	}
	return strings.Join(p.FailedScanners, ", ")
}

// Plural reports whether Who names more than one scanner.
func (p *ResultsPartial) Plural() bool {
	return len(p.FailedScanners) > 1
}

// ResultsTruncation is what the findings history kept of a run with more
// findings than it keeps: the Kept most severe of Total. Every finding it
// dropped is at most as severe as LeastSevereKept.
type ResultsTruncation struct {
	Kept            int
	Total           int
	LeastSevereKept Severity
}

// SeverityRank orders severities, the most severe highest: CRITICAL 4, HIGH
// 3, MEDIUM 2, LOW 1, and INFO (or anything else) 0.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// IngestUploadResponse represents the response from uploading a scan artifact
// via the legacy /api/v1/ingest/tar endpoint and from the /api/v1/ingest/scan
// trigger in the split-flow path. ScanStatus is populated by /scan only.
type IngestUploadResponse struct {
	ScanID       string `json:"scan_id"`
	ScanStatus   string `json:"scan_status,omitempty"`
	ArtifactType string `json:"artifact_type"`
	TenantID     string `json:"tenant_id"`
	Filename     string `json:"filename"`
	Message      string `json:"message"`
	// ProjectRun says whether a scan that names its project was recorded as a
	// run of it. Nil when the request named no project, or when the server
	// predates project runs.
	ProjectRun *ProjectRun `json:"project_run,omitempty"`
}

// PresignedUploadRequest is the JSON body for POST /api/v1/ingest/presigned-url.
type PresignedUploadRequest struct {
	TenantID     string `json:"tenant_id"`
	ArtifactType string `json:"artifact_type"`
	Filename     string `json:"filename"`
}

// PresignedUploadResponse is the JSON body returned from
// POST /api/v1/ingest/presigned-url. The client uses `PresignedURL` and
// `Fields` to multipart-POST the tarball directly to S3 with a
// Content-Length-Range policy bounded by `MaxUploadBytes`.
type PresignedUploadResponse struct {
	ScanID         string            `json:"scan_id"`
	ArtifactType   string            `json:"artifact_type"`
	TenantID       string            `json:"tenant_id"`
	PresignedURL   string            `json:"presigned_url"`
	Fields         map[string]string `json:"fields"`
	MaxUploadBytes int64             `json:"max_upload_bytes"`
	ExpiresIn      int               `json:"expires_in"`
}

// IngestScanStartRequest is the JSON body for POST /api/v1/ingest/scan.
type IngestScanStartRequest struct {
	ScanID       string `json:"scan_id"`
	TenantID     string `json:"tenant_id"`
	ScanType     string `json:"scan_type"`
	SBOMGenerate bool   `json:"sbom_generate"`
	// SBOMFormat selects the generated SBOM serialization ("cyclonedx" |
	// "spdx"). Omitted when empty so older backends default to CycloneDX.
	SBOMFormat  string   `json:"sbom_format,omitempty"`
	VEXGenerate bool     `json:"vex_generate"`
	CustomScans []string `json:"custom_scans,omitempty"`
	// Optional git hints for incremental-scan baseline resolution (PPSC-1215).
	// Omitted when empty so the wire shape is unchanged for uploads without a
	// detectable git context (old CLI behavior, non-git artifacts).
	RepoName  string `json:"repo_name,omitempty"`
	GitSHA    string `json:"git_sha,omitempty"`
	OriginSHA string `json:"origin_sha,omitempty"`
	// ProjectID records the scan as a run of this AppSec project, and Trigger
	// stamps the run ("cli_ci" or "cli_dev"). Both are omitted
	// unless the scan is published, so a local scan's request is unchanged.
	ProjectID string `json:"project_id,omitempty"`
	Trigger   string `json:"trigger,omitempty"`
	// Branch is the branch of the uploaded tree, which the run is filed
	// under. Sent only with ProjectID, and only when it is known.
	Branch string `json:"branch,omitempty"`
	// BOM types and format from --bom and --bom-format. The format is sent
	// as typed, alias included. Omitted without --bom, so the body is the
	// same as before for scans that request no BOM.
	BOMTypes  []string `json:"bom_types,omitempty"`
	BOMFormat string   `json:"bom_format,omitempty"`
	// ImageRef names the scanned image, such as python:3.12-slim, at the root
	// of its BOMs. Sent on image scans with --bom only.
	ImageRef string `json:"image_ref,omitempty"`
	// IncludeSBOMFiles asks the backend to scan the repository's SBOM files
	// alongside the code, at most this many. Omitted (0) without
	// --include-sbom-files, so the body is unchanged for every other scan.
	IncludeSBOMFiles int `json:"include_sbom_files,omitempty"`
}

// IngestStatusData represents the status information for a scan ingestion.
type IngestStatusData struct {
	ArtifactType   string  `json:"artifact_type"`
	CompletedAt    *string `json:"completed_at"`
	ExpirationTime string  `json:"expiration_time"`
	FileBytes      int64   `json:"file_bytes"`
	FileName       string  `json:"file_name"`
	LastError      *string `json:"last_error"`
	ScanID         string  `json:"scan_id"`
	ScanStatus     string  `json:"scan_status"`
	ScanType       string  `json:"scan_type"`
	StartedAt      string  `json:"started_at"`
	TenantID       string  `json:"tenant_id"`
	UpdatedAt      string  `json:"updated_at"`
}

// IngestStatusResponse represents the response from checking scan status.
type IngestStatusResponse struct {
	Data []IngestStatusData `json:"data"`
}

// CodeLocation represents the location of a finding in source code.
type CodeLocation struct {
	Branch           string   `json:"branch"`
	FileName         *string  `json:"file_name"`
	StartCol         *int     `json:"start_col"`
	StartLine        *int     `json:"start_line"`
	EndCol           *int     `json:"end_col"`
	EndLine          *int     `json:"end_line"`
	Snippet          *string  `json:"snippet"`
	HasSecret        bool     `json:"has_secret"`
	CodeSnippetLines []string `json:"code_snippet_lines"`
	SnippetStartLine *int     `json:"snippet_start_line"`
	SnippetEndLine   *int     `json:"snippet_end_line"`
}

// ExtraData contains additional metadata for a finding.
type ExtraData struct {
	CodeLocation      CodeLocation       `json:"code_location"`
	FindingValidation *FindingValidation `json:"finding_validation,omitempty"`
	Fix               *Fix               `json:"fix,omitempty"`
}

// CodeSnippetFix represents a code snippet for fix display.
type CodeSnippetFix struct {
	FilePath  string `json:"file_path"`
	StartLine *int   `json:"start_line,omitempty"`
	EndLine   *int   `json:"end_line,omitempty"`
	Content   string `json:"content"`
}

// TaintPropagation represents the taint analysis result.
type TaintPropagation string

const (
	// TaintReachable indicates the vulnerability is reachable.
	TaintReachable TaintPropagation = "REACHABLE"
	// TaintNotReachable indicates the vulnerability is not reachable.
	TaintNotReachable TaintPropagation = "NOT_REACHABLE"
	// TaintNotApplicable indicates taint analysis is not applicable.
	TaintNotApplicable TaintPropagation = "NOT_APPLICABLE"
)

// FindingValidation represents the AI validation result for a finding.
type FindingValidation struct {
	// IsValid is whether the verifier held the finding valid: nil when that
	// is unknown, as for a recorded project run, whose findings history
	// doesn't keep it.
	IsValid           *bool            `json:"is_valid,omitempty"`
	ValidatedSeverity *string          `json:"validated_severity,omitempty"`
	Confidence        int              `json:"confidence"`
	Explanation       string           `json:"explanation"`
	TaintPropagation  TaintPropagation `json:"taint_propagation"`
	Exposure          *int             `json:"exposure,omitempty"`
}

// Fix represents a proposed fix from the AI verifier.
type Fix struct {
	VulnerableCode  *CodeSnippetFix   `json:"vulnerable_code,omitempty"`
	ProposedFixes   []CodeSnippetFix  `json:"proposed_fixes,omitempty"`
	Patch           *string           `json:"patch,omitempty"`
	PatchFiles      map[string]string `json:"patch_files,omitempty"`
	Explanation     string            `json:"explanation"`
	Recommendations string            `json:"recommendations"`
	// IsValid is whether the verifier held the fix valid: nil when that is
	// unknown, as for a recorded project run, whose findings history doesn't
	// keep it.
	IsValid  *bool  `json:"is_valid,omitempty"`
	Feedback string `json:"feedback"`
}

// UnmarshalJSON decodes a validation as the API serves it, where a missing or
// null is_valid is false: only a validation the CLI builds itself has an
// unknown one.
func (v *FindingValidation) UnmarshalJSON(data []byte) error {
	type plain FindingValidation
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if decoded.IsValid == nil {
		decoded.IsValid = new(false)
	}
	*v = FindingValidation(decoded)
	return nil
}

// UnmarshalJSON decodes a fix as the API serves it, where a missing or null
// is_valid is false: only a fix the CLI builds itself has an unknown one.
func (f *Fix) UnmarshalJSON(data []byte) error {
	type plain Fix
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if decoded.IsValid == nil {
		decoded.IsValid = new(false)
	}
	*f = Fix(decoded)
	return nil
}

// Label represents a classification label for a finding.
type Label struct {
	Score       *float64 `json:"score"`
	Value       string   `json:"value"`
	Description string   `json:"description"`
	Color       *string  `json:"color"`
	LabelTypes  []string `json:"label_types"`
}

// NormalizedTask represents a normalized security task from the API.
type NormalizedTask struct {
	FindingID       string    `json:"finding_id"`
	AssetType       string    `json:"asset_type"`
	ClosedReason    *string   `json:"closed_reason"`
	ClosedTimestamp *string   `json:"closed_timestamp"`
	ExtraData       ExtraData `json:"extra_data"`
	RemediationType string    `json:"remediation_type"`
	ToolCreated     string    `json:"tool_created"`
	ToolLastSeen    string    `json:"tool_last_seen"`
	ToolSeverity    string    `json:"tool_severity"`
	ToolUpdated     string    `json:"tool_updated"`
	Whitelisted     bool      `json:"whitelisted"`
	Labels          []Label   `json:"labels"`
	LongDescription *string   `json:"long_description"`
}

// OWASPCategory represents an OWASP security category.
type OWASPCategory struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

// VulnerabilityTypeMetadata contains metadata about a vulnerability type.
type VulnerabilityTypeMetadata struct {
	CVEs                    []string        `json:"cves"`
	CWEs                    []string        `json:"cwes"`
	LongDescriptionMarkdown string          `json:"long_description_markdown"`
	OWASPCategories         []OWASPCategory `json:"owasp_categories"`
	URLs                    []string        `json:"urls"`
}

// NormalizedRemediation represents remediation information from the API.
type NormalizedRemediation struct {
	RemediationID                 string                    `json:"remediation_id"`
	Description                   string                    `json:"description"`
	SecurityFindingClassification interface{}               `json:"security_finding_classification"`
	FindingCategory               interface{}               `json:"finding_category"`
	PublishedDate                 interface{}               `json:"published_date"`
	RemediationStatus             interface{}               `json:"remediation_status"`
	RemediationType               string                    `json:"remediation_type"`
	ToolCreated                   string                    `json:"tool_created"`
	ToolLastSeen                  string                    `json:"tool_last_seen"`
	ToolSeverity                  string                    `json:"tool_severity"`
	ToolUpdated                   string                    `json:"tool_updated"`
	VulnerabilityTypeMetadata     VulnerabilityTypeMetadata `json:"vulnerability_type_metadata"`
}

// NormalizedFinding represents a normalized finding from the API.
type NormalizedFinding struct {
	NormalizedRemediation NormalizedRemediation `json:"normalized_remediation"`
	NormalizedTask        NormalizedTask        `json:"normalized_task"`
}

// CodeAsset represents a code repository asset.
type CodeAsset struct {
	Description    string   `json:"description"`
	IsFork         bool     `json:"is_fork"`
	IsPrivate      bool     `json:"is_private"`
	Languages      []string `json:"languages"`
	LastScanned    string   `json:"last_scanned"`
	Owner          string   `json:"owner"`
	ProjectURL     string   `json:"project_url"`
	RepositoryName string   `json:"repository_name"`
}

// ScanResultData represents scan result data from the API.
type ScanResultData struct {
	ScanID    string              `json:"scan_id"`
	ScanTime  float64             `json:"scan_time"`
	CodeAsset CodeAsset           `json:"code_asset"`
	Findings  []NormalizedFinding `json:"findings"`
}

// NormalizedResultsData represents normalized results data from the API.
type NormalizedResultsData struct {
	TenantID    string           `json:"tenant_id"`
	ScanResults []ScanResultData `json:"scan_results"`
}

// Pagination contains pagination information for API responses.
type Pagination struct {
	NextCursor *string `json:"next_cursor"`
	Limit      int     `json:"limit"`
}

// NormalizedResultsResponse represents the API response for normalized results.
type NormalizedResultsResponse struct {
	Data       NormalizedResultsData `json:"data"`
	Pagination Pagination            `json:"pagination"`
}
