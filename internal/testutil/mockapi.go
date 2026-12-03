// Package testutil provides utilities for testing.
package testutil

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ArmisSecurity/armis-cli/internal/model"
)

// mockTenantID is the tenant identifier returned by the mock API server.
const mockTenantID = "test-tenant"

// detailKey is the `detail` field of an API error body.
const detailKey = "detail"

// validationDetail is one entry of a FastAPI 422 body's detail list.
func validationDetail(errType string, loc []string, msg string) map[string]any {
	d := map[string]any{"loc": loc, "msg": msg}
	if errType != "" {
		d["type"] = errType
	}
	return d
}

// MockAPIConfig configures the mock API server behavior.
type MockAPIConfig struct {
	// Findings to return in normalized-results endpoint
	Findings []model.NormalizedFinding
	// ScanID to use in responses (defaults to "test-scan-001")
	ScanID string
	// PollsUntilComplete is the number of status polls before returning COMPLETED (defaults to 2)
	PollsUntilComplete int
	// FinalStatus is the final scan status (defaults to "COMPLETED")
	FinalStatus string
	// LastError is set when FinalStatus is "FAILED"
	LastError string
	// VEXContent, when non-empty, makes GET /api/v1/ingest/results return a
	// vex_results presigned URL that serves this content (used by `scan sbom`).
	VEXContent string
	// SBOMContent, when non-empty, makes GET /api/v1/ingest/results return a
	// sbom_results presigned URL serving this CycloneDX document.
	SBOMContent string
	// SBOMSPDXContent, when non-empty, makes GET /api/v1/ingest/results return
	// a sbom_spdx_results presigned URL serving this SPDX document. Mirrors the
	// backend contract where SPDX lands under its own ref (PPSC-266).
	SBOMSPDXContent string
	// BOMContent maps BOM results keys (such as aibom_results or
	// cbom_cdx16_results) to documents. GET /api/v1/ingest/results links
	// each key to /_bom/<key>/<scan-id> on this server, which serves it.
	BOMContent map[string]string
	// BOMSummary, when non-nil, is returned as bom_summary beside results.
	BOMSummary map[string]interface{}
	// BOMDownloadStatus, when non-zero, makes every /_bom/ download answer
	// with this status instead of the document.
	BOMDownloadStatus int
	// OnBOMDownload, when set, runs before a /_bom/ download is answered,
	// such as to cancel the scan's context mid-download.
	OnBOMDownload func(r *http.Request)
	// OnRequest, when set, runs first for every request, such as to count
	// the calls to one endpoint.
	OnRequest func(r *http.Request)
	// OnScanRequest, when set, receives the body of each POST
	// /api/v1/ingest/scan.
	OnScanRequest func(body []byte)
	// ScanStatus, when non-zero, answers POST /api/v1/ingest/scan with this
	// status and ScanBody instead of starting the scan.
	ScanStatus int
	ScanBody   string
	// ProjectRun, when set, answers each POST /api/v1/ingest/scan that names
	// a project with the project_run it returns, as a server that records CLI
	// scans as project runs does. Unset, the mock answers as a server that
	// predates project runs, with no project_run.
	ProjectRun func(req model.IngestScanStartRequest) *model.ProjectRun
	// SBOMScan, when set, is merged into the GET /api/v1/ingest/results body
	// (sbom_scan_status, sbom_skipped_files, ...).
	SBOMScan map[string]interface{}
	// Projects seeds the AppSec projects store behind /api/v1/appsec/projects.
	// The mock behaves like the API: GET filters with `q` as a case-insensitive
	// substring of the name, POST creates a ci_cd project (source "cli"),
	// answers 422 extra_forbidden for each body field it doesn't declare, and
	// 409 project_name_conflict for a name taken in any status, compared
	// ignoring case.
	Projects []model.Project
	// ProjectCreateUndeclared are create fields the mock doesn't declare, as a
	// server that predates them, such as "tags" or "suppressions".
	ProjectCreateUndeclared []string
	// ProjectsDisabled makes every /api/v1/appsec/projects call return the bare
	// 404 the API sends when the AppSec UI is not enabled for the tenant.
	ProjectsDisabled bool
	// RunFindings, when set, answers GET /api/v1/appsec/projects/{project_id}/
	// scans/{run_id}/findings with the status and JSON body it returns, as a
	// server that keeps CLI runs' findings in AppSec does. Unset, the route
	// answers 404, as on a server that predates it.
	RunFindings func(r *http.Request) (int, any)
	// ScanFilters, when set, answers GET /api/v1/appsec/projects/{project_id}/
	// scan-filters likewise; unset, it answers 404.
	ScanFilters func(r *http.Request) (int, any)
	// ProjectUpdate, when set, answers PATCH /api/v1/appsec/projects/{id}
	// with the status and JSON body it returns for the request's body;
	// unset, the route answers 405.
	ProjectUpdate func(r *http.Request, body []byte) (int, any)
	// Recorder, when set, records every request the mock receives.
	Recorder *RequestRecorder
}

// RecordedRequest is one request seen by the mock API.
type RecordedRequest struct {
	Method string
	Path   string
	Query  url.Values
	// Body is recorded for /api/ requests only (not the S3 upload).
	Body []byte
}

// RequestRecorder collects the requests a mock API receives.
type RequestRecorder struct {
	mu       sync.Mutex
	requests []RecordedRequest
}

// Requests returns a copy of every recorded request, in arrival order.
func (r *RequestRecorder) Requests() []RecordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]RecordedRequest(nil), r.requests...)
}

// Matching returns the recorded requests with the given method whose path
// contains pathPart. An empty method matches any method.
func (r *RequestRecorder) Matching(method, pathPart string) []RecordedRequest {
	var out []RecordedRequest
	for _, req := range r.Requests() {
		if (method == "" || req.Method == method) && strings.Contains(req.Path, pathPart) {
			out = append(out, req)
		}
	}
	return out
}

func (r *RequestRecorder) record(req *http.Request) {
	rec := RecordedRequest{Method: req.Method, Path: req.URL.Path, Query: req.URL.Query()}
	if strings.HasPrefix(req.URL.Path, "/api/") && req.Body != nil {
		body, _ := io.ReadAll(io.LimitReader(req.Body, 1<<20))
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(body))
		rec.Body = body
	}
	r.mu.Lock()
	r.requests = append(r.requests, rec)
	r.mu.Unlock()
}

// mockProjects is the mock's in-memory AppSec projects store.
type mockProjects struct {
	mu       sync.Mutex
	projects []model.Project
	nextID   int
}

func (m *mockProjects) list(q string, statuses []string) []model.Project {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(statuses) == 0 {
		statuses = []string{model.ProjectStatusActive, model.ProjectStatusPaused}
	}
	var out []model.Project
	for _, p := range m.projects {
		if q != "" && !strings.Contains(strings.ToLower(p.Name), strings.ToLower(q)) {
			continue
		}
		for _, s := range statuses {
			if p.Status == s {
				out = append(out, p)
				break
			}
		}
	}
	return out
}

func (m *mockProjects) create(req model.ProjectCreateRequest) (model.Project, *model.Project) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.projects {
		if strings.EqualFold(m.projects[i].Name, req.Name) {
			return model.Project{}, &m.projects[i]
		}
	}
	m.nextID++
	source := "cli"
	p := model.Project{
		ProjectID:   "p_mock" + strconv.Itoa(m.nextID),
		Name:        req.Name,
		Slug:        strings.ToLower(req.Name),
		ProjectType: req.ProjectType,
		Status:      model.ProjectStatusActive,
		Source:      &source,
		Tags:        req.Tags,
	}
	m.projects = append(m.projects, p)
	return p, nil
}

func (m *mockProjects) get(id string) (model.Project, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.projects {
		if p.ProjectID == id {
			return p, true
		}
	}
	return model.Project{}, false
}

// projectSubroute is the handler config sets for a project's subroute, or nil.
func projectSubroute(path string, config MockAPIConfig) func(r *http.Request) (int, any) {
	if !strings.HasPrefix(path, "/api/v1/appsec/projects/") {
		return nil
	}
	switch {
	case strings.Contains(path, "/scans/") && strings.HasSuffix(path, "/findings"):
		return config.RunFindings
	case strings.HasSuffix(path, "/scan-filters"):
		return config.ScanFilters
	}
	return nil
}

// projectCreateFields are the body fields POST /api/v1/appsec/projects
// declares.
var projectCreateFields = []string{"name", "project_type", "tags", "severity_threshold", "suppressions", "path_excludes"}

// handleProjects serves /api/v1/appsec/projects[/{id}] from store. The create
// refuses the fields in undeclared, as a server that predates them.
func handleProjects(t *testing.T, w http.ResponseWriter, r *http.Request, store *mockProjects, disabled bool,
	undeclared []string) {
	t.Helper()
	AssertHasAuthorization(t, r)
	if disabled {
		JSONResponse(t, w, http.StatusNotFound, map[string]string{detailKey: "Not Found"})
		return
	}
	if r.URL.Query().Get("tenant_id") == "" {
		JSONResponse(t, w, http.StatusUnprocessableEntity, map[string]any{
			detailKey: []map[string]any{validationDetail("", []string{"query", "tenant_id"}, "Field required")},
		})
		return
	}

	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/api/v1/appsec/projects"), "/")
	switch {
	case id == "" && r.Method == http.MethodGet:
		// As the API since PPSC-2019: one page, numbered, and a 422 for a
		// parameter the route doesn't declare, the older limit and cursor
		// among them.
		var unknown []map[string]any
		for name := range r.URL.Query() {
			switch name {
			case "tenant_id", "q", "status", "sort", "page", "page_size":
			default:
				unknown = append(unknown, validationDetail("extra_forbidden", []string{"query", name}, "Extra inputs are not permitted"))
			}
		}
		if len(unknown) > 0 {
			JSONResponse(t, w, http.StatusUnprocessableEntity, map[string]any{detailKey: unknown})
			return
		}
		data := store.list(r.URL.Query().Get("q"), r.URL.Query()["status"])
		JSONResponse(t, w, http.StatusOK, model.ProjectListResponse{
			Data:       data,
			Pagination: model.ProjectListPagination{Page: 1, PageSize: 200, TotalItems: len(data), TotalPages: 1},
		})
	case id == "" && r.Method == http.MethodPost:
		// As the API: each field the create doesn't declare is a 422, in one
		// answer.
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		var fields map[string]json.RawMessage
		if err == nil {
			err = json.Unmarshal(body, &fields)
		}
		if err != nil {
			JSONResponse(t, w, http.StatusUnprocessableEntity, map[string]any{
				detailKey: []map[string]any{validationDetail("json_invalid", []string{"body"}, err.Error())},
			})
			return
		}
		var unknown []map[string]any
		names := make([]string, 0, len(fields))
		for name := range fields {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if !slices.Contains(projectCreateFields, name) || slices.Contains(undeclared, name) {
				unknown = append(unknown, validationDetail("extra_forbidden", []string{"body", name}, "Extra inputs are not permitted"))
			}
		}
		if len(unknown) > 0 {
			JSONResponse(t, w, http.StatusUnprocessableEntity, map[string]any{detailKey: unknown})
			return
		}
		var req model.ProjectCreateRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Errorf("decode the create body: %v", err)
		}
		created, existing := store.create(req)
		if existing != nil {
			JSONResponse(t, w, http.StatusConflict, map[string]any{
				detailKey: "A project named \"" + req.Name + "\" already exists in this tenant.",
				"error":   "project_name_conflict",
				"context": map[string]string{"conflicting_project_id": existing.ProjectID},
			})
			return
		}
		JSONResponse(t, w, http.StatusCreated, created)
	case id != "" && r.Method == http.MethodGet:
		if p, ok := store.get(id); ok {
			JSONResponse(t, w, http.StatusOK, p)
			return
		}
		JSONResponse(t, w, http.StatusNotFound, map[string]string{detailKey: "No such project", "error": "project_not_found"})
	default:
		http.NotFound(w, r)
	}
}

// NewMockScanServer creates a mock Armis API server for integration testing.
// It handles the full scan flow: upload -> poll status -> fetch results.
func NewMockScanServer(t *testing.T, findings []model.NormalizedFinding) *http.Server {
	return NewMockScanServerWithConfig(t, MockAPIConfig{
		Findings: findings,
	})
}

// NewMockScanServerWithConfig creates a mock Armis API server with custom configuration.
func NewMockScanServerWithConfig(t *testing.T, config MockAPIConfig) *http.Server {
	t.Helper()
	server := NewTestServer(t, createMockHandler(t, config))
	return server.Config
}

// GetMockServerURL returns the URL of the mock server for use in tests.
// This is a convenience wrapper that handles the type assertion.
func GetMockServerURL(t *testing.T, findings []model.NormalizedFinding) string {
	t.Helper()
	server := NewTestServer(t, createMockHandler(t, MockAPIConfig{Findings: findings}))
	return server.URL
}

// GetMockServerURLWithConfig returns the URL of the mock server with custom config.
func GetMockServerURLWithConfig(t *testing.T, config MockAPIConfig) string {
	t.Helper()
	server := NewTestServer(t, createMockHandler(t, config))
	return server.URL
}

// createMockHandler creates the HTTP handler for the mock server.
func createMockHandler(t *testing.T, config MockAPIConfig) http.HandlerFunc {
	t.Helper()

	// Apply defaults
	if config.ScanID == "" {
		config.ScanID = "test-scan-001"
	}
	if config.PollsUntilComplete == 0 {
		config.PollsUntilComplete = 2
	}
	if config.FinalStatus == "" {
		config.FinalStatus = "COMPLETED"
	}

	var pollCount int32
	projects := &mockProjects{projects: append([]model.Project(nil), config.Projects...)}

	return func(w http.ResponseWriter, r *http.Request) {
		if config.OnRequest != nil {
			config.OnRequest(r)
		}
		if config.Recorder != nil {
			config.Recorder.record(r)
		}

		// A project's update.
		if r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v1/appsec/projects/") &&
			!strings.Contains(strings.TrimPrefix(r.URL.Path, "/api/v1/appsec/projects/"), "/") {
			AssertHasAuthorization(t, r)
			if config.ProjectUpdate == nil {
				JSONResponse(t, w, http.StatusMethodNotAllowed, map[string]string{detailKey: "Method Not Allowed"})
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
			if err != nil {
				t.Errorf("read the update body: %v", err)
			}
			status, answer := config.ProjectUpdate(r, body)
			JSONResponse(t, w, status, answer)
			return
		}

		// A project run's findings, and a project's scan filters.
		if answer := projectSubroute(r.URL.Path, config); answer != nil {
			AssertHasAuthorization(t, r)
			status, body := answer(r)
			JSONResponse(t, w, status, body)
			return
		}

		// AppSec projects: GET/POST /api/v1/appsec/projects, GET .../{id}.
		if strings.HasPrefix(r.URL.Path, "/api/v1/appsec/projects") {
			handleProjects(t, w, r, projects, config.ProjectsDisabled, config.ProjectCreateUndeclared)
			return
		}

		// POST /api/v1/ingest/presigned-url — reserves scan_id, returns a
		// presigned POST that points back at this same server's /_s3/... path.
		// `host` is set when the handler runs since httptest's URL is
		// not known at construction time.
		if strings.Contains(r.URL.Path, "/api/v1/ingest/presigned-url") && r.Method == http.MethodPost {
			AssertHasAuthorization(t, r)
			s3URL := SchemeFromRequest(r) + "://" + r.Host + "/_s3/upload"
			JSONResponse(t, w, http.StatusOK, model.PresignedUploadResponse{
				ScanID:       config.ScanID,
				ArtifactType: "repo",
				TenantID:     mockTenantID,
				PresignedURL: s3URL,
				Fields: map[string]string{
					"key":             "ingest/" + mockTenantID + "/" + config.ScanID + "/upload.tar.gz",
					"policy":          "test-policy",
					"x-amz-signature": "test-sig",
				},
				MaxUploadBytes: 2 * 1024 * 1024 * 1024,
				ExpiresIn:      1800,
			})
			return
		}

		// Fake S3 multipart-POST receiver. The CLI's uploadToPresignedURL
		// builds a multipart body; we accept it with 204 to match real S3.
		// AssertValidS3Upload mirrors the real S3 contract (Content-Length,
		// no Authorization header, file part last, etc.) — failures are
		// reported via t.Errorf so envelope drift surfaces as a unit-test
		// failure here instead of a 411 from real S3 in staging.
		if strings.HasPrefix(r.URL.Path, "/_s3/") && r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 64*1024*1024)
			AssertValidS3Upload(t, r)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// POST /api/v1/ingest/scan — confirms upload and triggers scan.
		if strings.Contains(r.URL.Path, "/api/v1/ingest/scan") && r.Method == http.MethodPost {
			AssertHasAuthorization(t, r)
			var scanReq model.IngestScanStartRequest
			if config.OnScanRequest != nil || config.ProjectRun != nil {
				body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				if err != nil {
					t.Errorf("read /scan body: %v", err)
				}
				if config.OnScanRequest != nil {
					config.OnScanRequest(body)
				}
				if err := json.Unmarshal(body, &scanReq); err != nil {
					t.Errorf("decode /scan body: %v", err)
				}
			}
			if config.ScanStatus != 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(config.ScanStatus)
				_, _ = w.Write([]byte(config.ScanBody))
				return
			}
			var projectRun *model.ProjectRun
			if config.ProjectRun != nil && scanReq.ProjectID != "" {
				projectRun = config.ProjectRun(scanReq)
			}
			JSONResponse(t, w, http.StatusOK, model.IngestUploadResponse{
				ScanID:       config.ScanID,
				ScanStatus:   "INITIATED",
				ArtifactType: "repo",
				TenantID:     mockTenantID,
				Filename:     "upload",
				Message:      "Upload confirmed and scan initiated successfully",
				ProjectRun:   projectRun,
			})
			return
		}

		// Legacy POST /api/v1/ingest/tar kept for any tests that still hit it
		// directly. Newer tests should rely on the split-flow above.
		if strings.Contains(r.URL.Path, "/api/v1/ingest/tar") && r.Method == http.MethodPost {
			JSONResponse(t, w, http.StatusOK, model.IngestUploadResponse{
				ScanID:       config.ScanID,
				ArtifactType: "tar",
				TenantID:     mockTenantID,
				Filename:     "upload.tar.gz",
				Message:      "Upload successful",
			})
			return
		}

		// GET /api/v1/ingest/status/{id} - Status polling endpoint
		if strings.Contains(r.URL.Path, "/api/v1/ingest/status") && r.Method == http.MethodGet {
			count := atomic.AddInt32(&pollCount, 1)

			status := "PROCESSING"
			var lastError *string
			if int(count) >= config.PollsUntilComplete {
				status = config.FinalStatus
				if config.FinalStatus == "FAILED" && config.LastError != "" {
					lastError = &config.LastError
				}
			}

			JSONResponse(t, w, http.StatusOK, model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{
						ScanID:       config.ScanID,
						ScanStatus:   status,
						TenantID:     mockTenantID,
						ArtifactType: "tar",
						ScanType:     "repository",
						LastError:    lastError,
					},
				},
			})
			return
		}

		// GET /api/v1/ingest/results - artifact results (SBOM/VEX presigned URLs).
		// Returns a vex_results URL pointing back at this same server's /_vex path
		// when VEXContent is configured (used by `scan sbom`).
		if strings.Contains(r.URL.Path, "/api/v1/ingest/results") && r.Method == http.MethodGet {
			AssertHasAuthorization(t, r)
			results := map[string]string{}
			if config.VEXContent != "" {
				results["vex_results"] = SchemeFromRequest(r) + "://" + r.Host + "/_vex/" + config.ScanID
			}
			if config.SBOMContent != "" {
				results["sbom_results"] = SchemeFromRequest(r) + "://" + r.Host + "/_sbom/" + config.ScanID
			}
			if config.SBOMSPDXContent != "" {
				results["sbom_spdx_results"] = SchemeFromRequest(r) + "://" + r.Host + "/_sbom_spdx/" + config.ScanID
			}
			for key := range config.BOMContent {
				results[key] = SchemeFromRequest(r) + "://" + r.Host + "/_bom/" + key + "/" + config.ScanID
			}
			body := map[string]interface{}{
				"scan_status": "COMPLETED",
				"results":     results,
			}
			if config.BOMSummary != nil {
				body["bom_summary"] = config.BOMSummary
			}
			for key, value := range config.SBOMScan {
				body[key] = value
			}
			JSONResponse(t, w, http.StatusOK, body)
			return
		}

		// Fake presigned-URL download endpoint for the BOM documents.
		if strings.HasPrefix(r.URL.Path, "/_bom/") && r.Method == http.MethodGet {
			if config.OnBOMDownload != nil {
				config.OnBOMDownload(r)
			}
			if config.BOMDownloadStatus != 0 {
				w.WriteHeader(config.BOMDownloadStatus)
				return
			}
			key, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/_bom/"), "/")
			content, ok := config.BOMContent[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(content))
			return
		}

		// Fake presigned-URL download endpoint for the VEX document.
		if strings.HasPrefix(r.URL.Path, "/_vex/") && r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(config.VEXContent))
			return
		}

		// Fake presigned-URL download endpoints for the SBOM documents.
		if strings.HasPrefix(r.URL.Path, "/_sbom_spdx/") && r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(config.SBOMSPDXContent))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/_sbom/") && r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(config.SBOMContent))
			return
		}

		// GET /api/v1/ingest/normalized-results - Fetch results endpoint
		if strings.Contains(r.URL.Path, "/api/v1/ingest/normalized-results") && r.Method == http.MethodGet {
			JSONResponse(t, w, http.StatusOK, model.NormalizedResultsResponse{
				Data: model.NormalizedResultsData{
					TenantID: mockTenantID,
					ScanResults: []model.ScanResultData{
						{
							ScanID:   config.ScanID,
							ScanTime: 1.5,
							CodeAsset: model.CodeAsset{
								RepositoryName: "test-repo",
								Owner:          "test-owner",
							},
							Findings: config.Findings,
						},
					},
				},
				Pagination: model.Pagination{
					NextCursor: nil,
					Limit:      500,
				},
			})
			return
		}

		// Default: 404 for unknown endpoints
		http.NotFound(w, r)
	}
}
