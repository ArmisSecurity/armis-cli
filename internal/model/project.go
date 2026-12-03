package model

// AppSec project types and statuses the CLI relies on (from the AppSec API's
// AppSecProjectType and AppSecProjectStatus enums).
const (
	// ProjectTypeCICD is the type of a project created by the CLI: it has no
	// repository binding, and the API reports its source as "cli".
	ProjectTypeCICD = "ci_cd"

	// ProjectStatusActive is a project that records runs.
	ProjectStatusActive = "active"
	// ProjectStatusPaused is a project whose schedules and repository sweeps
	// stop; a CLI scan that names it is still recorded as one of its runs.
	ProjectStatusPaused = "paused"
	// ProjectStatusArchived is a hidden project that does not record runs; its
	// name stays reserved until it is deleted.
	ProjectStatusArchived = "archived"
)

// Why /ingest/scan recorded no run of the project a scan names
// (ProjectRun.Reason).
const (
	// ProjectRunDisabled: the tenant does not record CLI scans as runs yet.
	ProjectRunDisabled = "disabled"
	// ProjectRunProjectNotFound: the tenant has no project with the id.
	ProjectRunProjectNotFound = "project_not_found"
	// ProjectRunProjectArchived: an archived project records no runs.
	ProjectRunProjectArchived = "project_archived"
	// ProjectRunProjectNotCLI: only a CLI (ci_cd) project takes CLI runs.
	ProjectRunProjectNotCLI = "project_not_cli"
	// ProjectRunNotRecorded: recording failed; the scan was dispatched anyway.
	ProjectRunNotRecorded = "not_recorded"
	// ProjectRunInvalidBranch: the server refused the branch the scan sent.
	ProjectRunInvalidBranch = "invalid_branch"
)

// PublishedProject is the project a published scan named, and what Armis
// recorded of it: the "project" of the scan's JSON results, and of the
// --async record of an accepted scan.
type PublishedProject struct {
	// ProjectID is left out when the tenant has no AppSec projects (reason
	// disabled), so there is no project to name.
	ProjectID string `json:"project_id,omitempty"`
	Name      string `json:"name"`
	Created   bool   `json:"created"`
	// Labels are the labels a project this run created got.
	Labels   []string `json:"labels,omitempty"`
	Trigger  string   `json:"trigger"`
	Recorded *bool    `json:"recorded,omitempty"`
	RunID    string   `json:"run_id,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	// FilterDifferences are the scan filters on which an existing project
	// and the root .armisignore disagreed before the scan ("severities",
	// "categories", "cwes", "path_excludes"), and FiltersAligned how they
	// were aligned: one of the FiltersAligned* values, or "" when they
	// weren't (as in CI, which only warns).
	FilterDifferences []string `json:"filter_differences,omitempty"`
	FiltersAligned    string   `json:"filters_aligned,omitempty"`
}

// How a published scan aligned its project and the root .armisignore
// (PublishedProject.FiltersAligned).
const (
	// FiltersAlignedFile: .armisignore was changed to match the project.
	FiltersAlignedFile = "file"
	// FiltersAlignedProject: the project was changed to match .armisignore.
	FiltersAlignedProject = "project"
	// FiltersAlignedBoth: both were changed, each filter as the user chose.
	FiltersAlignedBoth = "both"
	// FiltersAlignedSkipped: the user chose to scan with them apart.
	FiltersAlignedSkipped = "skipped"
)

// ProjectRun is what /ingest/scan answers for a scan that names its project:
// whether the scan was recorded as a run of it, as which run, or why not.
type ProjectRun struct {
	Recorded  bool   `json:"recorded"`
	ProjectID string `json:"project_id"`
	// RunID is the run's id ("s_" and 24 hex characters) when Recorded.
	RunID string `json:"run_id,omitempty"`
	// Reason is one of the ProjectRun* reasons when not Recorded.
	Reason string `json:"reason,omitempty"`
}

// Project is an AppSec project as the /api/v1/appsec/projects endpoints return
// it, trimmed to the fields the CLI reads.
type Project struct {
	ProjectID   string `json:"project_id"`
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	ProjectType string `json:"project_type"`
	Status      string `json:"status"`
	// Source is how the project came to exist ("scm", "cli" or "sbom"); null
	// for projects that predate the field.
	Source    *string `json:"source"`
	CreatedAt *string `json:"created_at"`
	// Tags are the project's labels (the UI's Project Labels).
	Tags []string `json:"tags"`
	// The project's own scan filters, as the create request sets them: a nil
	// threshold or list inherits the tenant's.
	SeverityThreshold *string             `json:"severity_threshold"`
	Suppressions      ProjectSuppressions `json:"suppressions"`
	PathExcludes      []string            `json:"path_excludes"`
}

// ProjectCreateRequest is the body of POST /api/v1/appsec/projects. The API
// rejects unknown fields, so only fields it declares belong here.
type ProjectCreateRequest struct {
	Name        string `json:"name"`
	ProjectType string `json:"project_type"`
	// Tags are the project's labels (the UI's Project Labels); omitted when
	// there are none.
	Tags []string `json:"tags,omitempty"`

	// The project's own scan filters. Each one left nil is omitted, and the
	// project inherits the tenant's.
	//
	// SeverityThreshold hides the findings below it: critical, high,
	// medium, low, or info, which hides none.
	SeverityThreshold *string              `json:"severity_threshold,omitempty"`
	Suppressions      *ProjectSuppressions `json:"suppressions,omitempty"`
	// PathExcludes are gitignore patterns, in the order they apply; an
	// empty list excludes nothing.
	PathExcludes *[]string `json:"path_excludes,omitempty"`
}

// ProjectSuppressions are the findings a project's scan filters suppress: by
// severity (lowercase), by scanner category, and by CWE id. An empty list
// suppresses nothing of its kind; a nil one (null) inherits the tenant's.
type ProjectSuppressions struct {
	Severities []string `json:"severities"`
	Categories []string `json:"categories"`
	CWEs       []int    `json:"cwes"`
}

// ProjectListPagination is the pagination block of GET /api/v1/appsec/projects.
// A server since PPSC-2019 pages by number (Page, PageSize, TotalItems,
// TotalPages); an older one by cursor (NextCursor, null on the last page, and
// Limit).
type ProjectListPagination struct {
	Page       int `json:"page"`
	PageSize   int `json:"page_size"`
	TotalItems int `json:"total_items"`
	// TotalPages is at least 1 from a server that pages by number, and 0
	// (absent) from one that pages by cursor.
	TotalPages int `json:"total_pages"`

	NextCursor *string `json:"next_cursor"`
	Limit      int     `json:"limit"`
}

// ProjectListResponse is the body of GET /api/v1/appsec/projects.
type ProjectListResponse struct {
	Data       []Project             `json:"data"`
	Pagination ProjectListPagination `json:"pagination"`
}

// Where an effective scan filter comes from (EffectiveThreshold.Source and
// the others): the tenant's defaults, which the project inherits, or the
// project's own setting.
const (
	FilterSourceTenant  = "tenant"
	FilterSourceProject = "project"
)

// ProjectScanFilters is GET /api/v1/appsec/projects/{project_id}/scan-filters:
// the filters the project's next scan applies, each with where it comes from,
// and the same filters written as an .armisignore.
type ProjectScanFilters struct {
	ProjectType       string                `json:"project_type"`
	SeverityThreshold EffectiveThreshold    `json:"severity_threshold"`
	Suppressions      EffectiveSuppressions `json:"suppressions"`
	// PathExcludes is nil for a project that takes none (sbom_upload).
	PathExcludes *EffectivePathExcludes `json:"path_excludes"`
	// Fingerprint identifies these filters: it changes when any does.
	Fingerprint string `json:"fingerprint"`
	Armisignore string `json:"armisignore"`
}

// EffectiveThreshold is the severity below which findings are hidden,
// lowercase ("info" hides none); nil when there is none.
type EffectiveThreshold struct {
	Value  *string `json:"value"`
	Source string  `json:"source"`
}

// EffectiveStrings and EffectiveInts are a suppression list and its source.
type EffectiveStrings struct {
	Value  []string `json:"value"`
	Source string   `json:"source"`
}

type EffectiveInts struct {
	Value  []int  `json:"value"`
	Source string `json:"source"`
}

// EffectiveSuppressions are the severities (lowercase), scanner categories
// and CWE ids a project's scans suppress.
type EffectiveSuppressions struct {
	Severities EffectiveStrings `json:"severities"`
	Categories EffectiveStrings `json:"categories"`
	CWEs       EffectiveInts    `json:"cwes"`
}

// EffectivePathExcludes are the tenant's path excludes and the project's own:
// a scan applies the tenant's, then the project's (Effective).
type EffectivePathExcludes struct {
	Tenant    []string `json:"tenant"`
	Project   []string `json:"project"`
	Effective []string `json:"effective"`
}

// ProjectUpdateRequest is the body of PATCH /api/v1/appsec/projects/{id},
// with the scan filter fields only. A field left nil is left out, and keeps
// its setting; an empty list is sent as [], which sets none of its kind.
type ProjectUpdateRequest struct {
	// SeverityThreshold is lowercase; "info" hides none.
	SeverityThreshold *string                   `json:"severity_threshold,omitempty"`
	Suppressions      *ProjectSuppressionsPatch `json:"suppressions,omitempty"`
	PathExcludes      *[]string                 `json:"path_excludes,omitempty"`
}

// ProjectSuppressionsPatch are the suppression lists a PATCH changes: each
// one left nil keeps its setting.
type ProjectSuppressionsPatch struct {
	Severities *[]string `json:"severities,omitempty"`
	Categories *[]string `json:"categories,omitempty"`
	CWEs       *[]int    `json:"cwes,omitempty"`
}
