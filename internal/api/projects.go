package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ArmisSecurity/armis-cli/internal/model"
)

// projectsPath is the AppSec projects collection, relative to the base URL.
const projectsPath = "/api/v1/appsec/projects"

// AppSec error codes the CLI branches on (the API's `error` field).
const (
	// AppSecCodeProjectNameConflict: a project with that exact name exists;
	// context.conflicting_project_id names it.
	AppSecCodeProjectNameConflict = "project_name_conflict"
	// AppSecCodeInsufficientRole: the caller's role may not use the endpoint.
	AppSecCodeInsufficientRole = "insufficient_role"
)

// maxErrorDetailLen bounds how much of an unparseable error body is kept.
const maxErrorDetailLen = 512

// MaxProjectListLimit is the largest page GET /api/v1/appsec/projects serves.
const MaxProjectListLimit = 200

// AppSecError is a non-2xx response from the AppSec API (/api/v1/appsec/...).
// Domain and guard errors carry a machine-readable Code and Context; platform
// errors (a 401, or the 404 returned when AppSec is off for the tenant) carry
// only Detail.
type AppSecError struct {
	StatusCode int
	Code       string
	Detail     string
	Context    map[string]any
	// Invalid are the fields a FastAPI 422 validation error names.
	Invalid []InvalidField
}

// InvalidField is one field a 422 validation error names, with the error's
// type ("extra_forbidden" for a field the API doesn't declare).
type InvalidField struct {
	Field string
	Type  string
}

// RefusedFields are the body fields a 422 refuses as ones the API doesn't
// declare (extra_forbidden), as a server that predates them answers: each by
// its top-level name ("suppressions" for "suppressions.cwes"), once.
func (e *AppSecError) RefusedFields() []string {
	if e == nil || e.StatusCode != http.StatusUnprocessableEntity {
		return nil
	}
	var fields []string
	for _, f := range e.Invalid {
		if f.Type != "extra_forbidden" {
			continue
		}
		if top, _, _ := strings.Cut(f.Field, "."); top != "" && !slices.Contains(fields, top) {
			fields = append(fields, top)
		}
	}
	return fields
}

// Error renders the status, code and detail.
func (e *AppSecError) Error() string {
	detail := e.Detail
	if detail == "" {
		detail = http.StatusText(e.StatusCode)
	}
	if e.Code != "" {
		return fmt.Sprintf("AppSec API returned %d (%s): %s", e.StatusCode, e.Code, detail)
	}
	return fmt.Sprintf("AppSec API returned %d: %s", e.StatusCode, detail)
}

// ContextString returns Context[key] when it is a string, or "".
func (e *AppSecError) ContextString(key string) string {
	if v, ok := e.Context[key].(string); ok {
		return v
	}
	return ""
}

// ProjectListOptions filters GET /api/v1/appsec/projects.
type ProjectListOptions struct {
	// Query is `q`: a case-insensitive substring of a project's name,
	// repository or tags. The API has no exact-name filter.
	Query string
	// Statuses is the repeatable `status` filter; empty means the API default
	// (active and paused, which leaves archived projects out).
	Statuses []string
	// Sort is a ProjectSort value; empty means the API default.
	Sort string
	// PageSize is the page size (1 to MaxProjectListLimit); zero means the
	// API default (50).
	PageSize int
	// Page is the 1-based page number; zero means the first page.
	Page int
	// Cursor is the next_cursor of the previous page, for a server before
	// PPSC-2019, which pages by cursor. Such a server ignores page and
	// page_size; a newer one answers 422 to cursor and limit, which is why
	// the page size goes as limit only alongside a cursor.
	Cursor string
}

// ListProjects fetches one page of the tenant's projects.
func (c *Client) ListProjects(ctx context.Context, tenantID string, opts ProjectListOptions) (*model.ProjectListResponse, error) {
	if opts.PageSize < 0 || opts.PageSize > MaxProjectListLimit {
		return nil, fmt.Errorf("project page size %d is out of range: must be 1 to %d (or 0 for the default)",
			opts.PageSize, MaxProjectListLimit)
	}
	if opts.Page < 0 {
		return nil, fmt.Errorf("project page %d is out of range: pages start at 1 (or 0 for the first)", opts.Page)
	}
	if opts.Page > 0 && opts.Cursor != "" {
		return nil, errors.New("a project page is asked by number or by cursor, not both")
	}

	params := url.Values{}
	params.Set("tenant_id", tenantID)
	if opts.Query != "" {
		params.Set("q", opts.Query)
	}
	for _, s := range opts.Statuses {
		params.Add("status", s)
	}
	if opts.Sort != "" {
		params.Set("sort", opts.Sort)
	}
	if opts.Cursor != "" {
		params.Set("cursor", opts.Cursor)
		if opts.PageSize > 0 {
			params.Set("limit", strconv.Itoa(opts.PageSize))
		}
	} else {
		if opts.Page > 0 {
			params.Set("page", strconv.Itoa(opts.Page))
		}
		if opts.PageSize > 0 {
			params.Set("page_size", strconv.Itoa(opts.PageSize))
		}
	}

	var resp model.ProjectListResponse
	if err := c.doAppSec(ctx, http.MethodGet, projectsPath, params, nil, http.StatusOK, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// CreateProject creates a project in the tenant. A name already in use (by a
// project in any status) fails with an *AppSecError whose Code is
// AppSecCodeProjectNameConflict.
func (c *Client) CreateProject(ctx context.Context, tenantID string, req model.ProjectCreateRequest) (*model.Project, error) {
	params := url.Values{}
	params.Set("tenant_id", tenantID)

	var project model.Project
	if err := c.doAppSec(ctx, http.MethodPost, projectsPath, params, req, http.StatusCreated, &project); err != nil {
		return nil, err
	}
	return &project, nil
}

// GetProject fetches one project by id.
func (c *Client) GetProject(ctx context.Context, tenantID, projectID string) (*model.Project, error) {
	if !IsValidProjectID(projectID) {
		return nil, fmt.Errorf("invalid project id %q", projectID)
	}
	params := url.Values{}
	params.Set("tenant_id", tenantID)
	// recent_scans=0: the CLI needs the project's identity and status, not
	// its run history.
	params.Set("recent_scans", "0")

	var project model.Project
	if err := c.doAppSec(ctx, http.MethodGet, projectsPath+"/"+projectID, params, nil, http.StatusOK, &project); err != nil {
		return nil, err
	}
	return &project, nil
}

// UpdateProject changes a project's scan filters, as req says: each field it
// leaves out keeps its setting. Only an AppSec admin may: anyone else gets an
// *AppSecError with Code AppSecCodeInsufficientRole (403). A server that
// predates the "info" threshold refuses it with a 422 (ThresholdRefused).
func (c *Client) UpdateProject(ctx context.Context, tenantID, projectID string, req model.ProjectUpdateRequest) (*model.Project, error) {
	if !IsValidProjectID(projectID) {
		return nil, fmt.Errorf("invalid project id %q", projectID)
	}
	params := url.Values{}
	params.Set("tenant_id", tenantID)

	var project model.Project
	if err := c.doAppSec(ctx, http.MethodPatch, projectsPath+"/"+projectID, params, req, http.StatusOK, &project); err != nil {
		return nil, err
	}
	return &project, nil
}

// ThresholdRefused reports whether err is the 422 a server answers for a
// severity_threshold it doesn't take, as one that predates "info" does.
func ThresholdRefused(err error) bool {
	var apiErr *AppSecError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnprocessableEntity {
		return false
	}
	return slices.ContainsFunc(apiErr.Invalid, func(f InvalidField) bool {
		return f.Field == "severity_threshold" || strings.HasPrefix(f.Field, "severity_threshold.")
	})
}

// doAppSec sends one AppSec API request and decodes a wantStatus response into
// out. Any other status is returned as an *AppSecError.
func (c *Client) doAppSec(ctx context.Context, method, path string, params url.Values, body any, wantStatus int, out any) error {
	// armis:ignore cwe:918 reason:baseURL is operator config (ARMIS_API_URL/--dev/--region) validated in NewClient, as for every client.go endpoint; appSecURL pins HTTPS, the host and an allowlisted route
	endpoint, err := c.appSecURL(path, params)
	if err != nil {
		return err
	}

	var reqBody io.Reader
	if body != nil {
		// armis:ignore cwe:770 reason:the bodies are CreateProject's request (a name ValidateName caps at 64 characters, the constant project type, at most 20 labels of 64 characters that Resolve normalizes) and UpdateProject's, each with scan filters validated against the API's limits before they are sent (at most 200 path excludes of 256 characters, 5 severities, 5 categories, 100 CWEs); the GET calls send none
		bodyBytes, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("failed to marshal request: %w", err)
		}
		// bytes.Reader lets the retrying client replay the body.
		reqBody = bytes.NewReader(bodyBytes)
	}

	// armis:ignore cwe:918 reason:endpoint built by appSecURL from the NewClient-validated baseURL, pinned to HTTPS, the API host and an allowlisted route with a validated project id
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reqBody)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if err := c.setAuthHeader(ctx, req); err != nil {
		return err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s failed: %w", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	if c.debug {
		fmt.Fprintf(os.Stderr, "[DEBUG] AppSec %s %s?%s -> %d\n", method, path, params.Encode(), resp.StatusCode)
	}

	if resp.StatusCode != wantStatus {
		return parseAppSecError(resp.StatusCode, respBytes)
	}
	if err := json.Unmarshal(respBytes, out); err != nil {
		return fmt.Errorf("failed to decode %s %s response: %w", method, path, err)
	}
	return nil
}

// projectIDPattern matches an AppSec project id. Ids are opaque ("p_507f..."),
// so this allows any id the API mints while keeping path syntax ('/', '.',
// '?', '%', '#') out of the URL.
var projectIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// appSecPathPattern is the allowlist of AppSec routes the CLI calls: the
// projects collection; one project by id; a project's effective scan
// filters; and one of its runs, or its findings, by the run's id.
var appSecPathPattern = regexp.MustCompile(`^` + regexp.QuoteMeta(projectsPath) +
	`(/[A-Za-z0-9_-]{1,128}(/scan-filters|/scans/s_[0-9a-f]{24}(/findings)?)?)?$`)

// IsValidProjectID reports whether id has the shape of an AppSec project id.
func IsValidProjectID(id string) bool {
	return projectIDPattern.MatchString(id)
}

// appSecURL builds the URL of an AppSec API call on the configured base URL.
// The path must be one of the allowlisted routes, the URL must use HTTPS
// (every AppSec call carries credentials; loopback is allowed for local
// development and tests, as everywhere in this client), and the result must
// stay on the base URL's scheme and host. No path can send the request, or its
// credentials, anywhere else: a path starting "@evil.example", say, would
// otherwise turn the base host into userinfo.
func (c *Client) appSecURL(path string, params url.Values) (string, error) {
	if !appSecPathPattern.MatchString(path) {
		return "", fmt.Errorf("invalid AppSec API path %q", path)
	}
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return "", fmt.Errorf("invalid base URL: %w", err)
	}
	u, err := url.Parse(strings.TrimSuffix(c.baseURL, "/") + path)
	if err != nil {
		return "", fmt.Errorf("invalid AppSec API URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, schemeHTTPS) && !isLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("refusing to call the AppSec API over %q: HTTPS is required to protect credentials", u.Scheme)
	}
	if u.Scheme != base.Scheme || u.Host != base.Host || u.User != nil {
		return "", fmt.Errorf("AppSec API URL %q does not stay on the API host %q", u.Redacted(), base.Host)
	}
	u.RawQuery = params.Encode()
	return u.String(), nil
}

// parseAppSecError builds an *AppSecError from an error body. The API answers
// in one of four shapes:
//
//   - the AppSec envelope {"detail": "...", "error": "code", "context": {...}};
//   - the ingest routes' {"detail": {"code": "...", "message": "...",
//     "context": {...}}}, as /ingest/normalized-results' 409
//     project_run_findings;
//   - FastAPI's validation body {"detail": [{"loc": [...], "msg": "..."}]};
//   - a bare {"detail": "..."} (or, from a proxy, anything else).
func parseAppSecError(status int, body []byte) *AppSecError {
	apiErr := &AppSecError{StatusCode: status}

	var envelope struct {
		Detail  json.RawMessage `json:"detail"`
		Error   *string         `json:"error"`
		Context map[string]any  `json:"context"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		apiErr.Detail = truncateDetail(strings.TrimSpace(string(body)))
		return apiErr
	}
	if envelope.Error != nil {
		apiErr.Code = *envelope.Error
	}
	apiErr.Context = envelope.Context

	var detail string
	// armis:ignore cwe:770 reason:body is the AppSec response doAppSec, the only caller, read through io.LimitReader(MaxAPIResponseSize), so decoding it is bounded at 50 MB
	if err := json.Unmarshal(envelope.Detail, &detail); err == nil {
		apiErr.Detail = detail
		return apiErr
	}
	var nested struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Context map[string]any `json:"context"`
	}
	if err := json.Unmarshal(envelope.Detail, &nested); err == nil && nested.Code != "" {
		apiErr.Code = nested.Code
		apiErr.Detail = nested.Message
		if nested.Context != nil {
			apiErr.Context = nested.Context
		}
		return apiErr
	}
	var items []struct {
		Loc  []any  `json:"loc"`
		Msg  string `json:"msg"`
		Type string `json:"type"`
	}
	// armis:ignore cwe:770 reason:body is the AppSec response doAppSec, the only caller, read through io.LimitReader(MaxAPIResponseSize), so decoding it is bounded at 50 MB
	if err := json.Unmarshal(envelope.Detail, &items); err == nil && len(items) > 0 {
		msgs := make([]string, 0, len(items))
		for _, it := range items {
			field := validationField(it.Loc)
			if field != "" {
				msgs = append(msgs, field+": "+it.Msg)
				apiErr.Invalid = append(apiErr.Invalid, InvalidField{Field: field, Type: it.Type})
			} else {
				msgs = append(msgs, it.Msg)
			}
		}
		apiErr.Detail = strings.Join(msgs, "; ")
		return apiErr
	}
	apiErr.Detail = truncateDetail(strings.TrimSpace(string(body)))
	return apiErr
}

// validationField names the field of a FastAPI validation error location such
// as ["body", "name"], dropping the leading "body"/"query" segment.
func validationField(loc []any) string {
	parts := make([]string, 0, len(loc))
	for i, p := range loc {
		s := fmt.Sprint(p)
		if i == 0 && (s == "body" || s == "query" || s == "path" || s == "header") {
			continue
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ".")
}

// truncateDetail bounds an unparseable body kept for an error message, without
// splitting a UTF-8 sequence.
func truncateDetail(s string) string {
	if len(s) <= maxErrorDetailLen {
		return s
	}
	return strings.ToValidUTF8(s[:maxErrorDetailLen], "") + "..."
}
