package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/httpclient"
	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/testutil"
)

const testProjectsTenant = "tenant-abc"

// testNextCursor is the next_cursor the list test serves.
const testNextCursor = "cursor-2"

// newProjectsClient builds a client for an httptest server with retries off,
// so error-path tests do not wait out backoff.
func newProjectsClient(t *testing.T, baseURL string) *Client {
	t.Helper()
	httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second, DisableRetry: true})
	c, err := NewClient(baseURL, testutil.NewTestAuthProvider("token123"), false, time.Minute,
		WithHTTPClient(httpClient), WithAllowLocalURLs(true))
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	return c
}

func TestClient_ListProjects(t *testing.T) {
	t.Parallel()

	t.Run("sends every filter, asks a page by number and decodes it", func(t *testing.T) {
		t.Parallel()
		var gotQuery url.Values
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/api/v1/appsec/projects" {
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			}
			if r.Header.Get("Authorization") != "Basic token123" {
				t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
			}
			gotQuery = r.URL.Query()
			testutil.JSONResponse(t, w, http.StatusOK, model.ProjectListResponse{
				Data: []model.Project{
					{ProjectID: "p_1", Name: "svc", ProjectType: model.ProjectTypeCICD, Status: model.ProjectStatusActive},
				},
				Pagination: model.ProjectListPagination{Page: 2, PageSize: 200, TotalItems: 401, TotalPages: 3},
			})
		})

		resp, err := newProjectsClient(t, srv.URL).ListProjects(context.Background(), testProjectsTenant, ProjectListOptions{
			Query:    "svc",
			Statuses: []string{model.ProjectStatusActive, model.ProjectStatusPaused, model.ProjectStatusArchived},
			Sort:     "name_asc",
			PageSize: 200,
			Page:     2,
		})
		if err != nil {
			t.Fatalf("ListProjects failed: %v", err)
		}

		// A server since PPSC-2019 answers 422 to a parameter it doesn't
		// declare, limit and cursor among them.
		want := url.Values{
			"tenant_id": {testProjectsTenant},
			"q":         {"svc"},
			"status":    {"active", "paused", "archived"},
			"sort":      {"name_asc"},
			"page":      {"2"},
			"page_size": {"200"},
		}
		if len(gotQuery) != len(want) {
			t.Errorf("query = %v, want exactly %v", gotQuery, want)
		}
		for key, vals := range want {
			if strings.Join(gotQuery[key], ",") != strings.Join(vals, ",") {
				t.Errorf("query %s = %v, want %v", key, gotQuery[key], vals)
			}
		}
		if len(resp.Data) != 1 || resp.Data[0].ProjectID != "p_1" || resp.Data[0].Name != "svc" {
			t.Errorf("unexpected data: %+v", resp.Data)
		}
		if resp.Pagination.TotalPages != 3 || resp.Pagination.Page != 2 || resp.Pagination.NextCursor != nil {
			t.Errorf("pagination = %+v", resp.Pagination)
		}
	})

	t.Run("asks an older server's next page by cursor", func(t *testing.T) {
		t.Parallel()
		var gotQuery url.Values
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			gotQuery = r.URL.Query()
			next := testNextCursor
			testutil.JSONResponse(t, w, http.StatusOK, model.ProjectListResponse{
				Pagination: model.ProjectListPagination{NextCursor: &next, Limit: 200},
			})
		})

		resp, err := newProjectsClient(t, srv.URL).ListProjects(context.Background(), testProjectsTenant, ProjectListOptions{
			Query: "svc", PageSize: 200, Cursor: "cursor-1",
		})
		if err != nil {
			t.Fatalf("ListProjects failed: %v", err)
		}
		want := url.Values{"tenant_id": {testProjectsTenant}, "q": {"svc"}, "limit": {"200"}, "cursor": {"cursor-1"}}
		if len(gotQuery) != len(want) {
			t.Errorf("query = %v, want exactly %v", gotQuery, want)
		}
		for key, vals := range want {
			if strings.Join(gotQuery[key], ",") != strings.Join(vals, ",") {
				t.Errorf("query %s = %v, want %v", key, gotQuery[key], vals)
			}
		}
		if resp.Pagination.NextCursor == nil || *resp.Pagination.NextCursor != testNextCursor || resp.Pagination.TotalPages != 0 {
			t.Errorf("pagination = %+v, want next_cursor %s", resp.Pagination, testNextCursor)
		}
	})

	t.Run("omits unset filters", func(t *testing.T) {
		t.Parallel()
		var rawQuery string
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			rawQuery = r.URL.RawQuery
			testutil.JSONResponse(t, w, http.StatusOK, model.ProjectListResponse{})
		})
		if _, err := newProjectsClient(t, srv.URL).ListProjects(context.Background(), testProjectsTenant, ProjectListOptions{}); err != nil {
			t.Fatalf("ListProjects failed: %v", err)
		}
		if rawQuery != "tenant_id="+testProjectsTenant {
			t.Errorf("query = %q, want only tenant_id", rawQuery)
		}
	})

	t.Run("rejects an out-of-range page size without a request", func(t *testing.T) {
		t.Parallel()
		srv := testutil.NewTestServer(t, func(_ http.ResponseWriter, r *http.Request) {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		})
		client := newProjectsClient(t, srv.URL)
		for _, size := range []int{-1, MaxProjectListLimit + 1} {
			if _, err := client.ListProjects(context.Background(), testProjectsTenant, ProjectListOptions{PageSize: size}); err == nil {
				t.Errorf("PageSize %d: expected an error", size)
			}
		}
		for name, opts := range map[string]ProjectListOptions{
			"a negative page":           {Page: -1},
			"a page and a cursor":       {Page: 2, Cursor: "cursor-1"},
			"a cursor and a bad size":   {Cursor: "cursor-1", PageSize: MaxProjectListLimit + 1},
			"a negative page with size": {Page: -3, PageSize: 10},
		} {
			if _, err := client.ListProjects(context.Background(), testProjectsTenant, opts); err == nil {
				t.Errorf("%s: expected an error", name)
			}
		}
	})

	t.Run("encodes a query with reserved URL characters", func(t *testing.T) {
		t.Parallel()
		var gotQ string
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			gotQ = r.URL.Query().Get("q")
			testutil.JSONResponse(t, w, http.StatusOK, model.ProjectListResponse{})
		})
		const name = "team/a&b=c"
		if _, err := newProjectsClient(t, srv.URL).ListProjects(context.Background(), testProjectsTenant, ProjectListOptions{Query: name}); err != nil {
			t.Fatalf("ListProjects failed: %v", err)
		}
		if gotQ != name {
			t.Errorf("q = %q, want %q", gotQ, name)
		}
	})
}

func TestClient_CreateProject(t *testing.T) {
	t.Parallel()

	t.Run("posts only declared fields and decodes the 201", func(t *testing.T) {
		t.Parallel()
		var gotBody []byte
		var gotTenant, gotContentType string
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/api/v1/appsec/projects" {
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			}
			gotTenant = r.URL.Query().Get("tenant_id")
			gotContentType = r.Header.Get("Content-Type")
			gotBody, _ = io.ReadAll(r.Body)
			source := "cli"
			testutil.JSONResponse(t, w, http.StatusCreated, model.Project{
				ProjectID: "p_new", Name: "svc", ProjectType: model.ProjectTypeCICD,
				Status: model.ProjectStatusActive, Source: &source,
			})
		})

		p, err := newProjectsClient(t, srv.URL).CreateProject(context.Background(), testProjectsTenant,
			model.ProjectCreateRequest{Name: "svc", ProjectType: model.ProjectTypeCICD})
		if err != nil {
			t.Fatalf("CreateProject failed: %v", err)
		}
		if gotTenant != testProjectsTenant {
			t.Errorf("tenant_id = %q", gotTenant)
		}
		if gotContentType != "application/json" {
			t.Errorf("Content-Type = %q", gotContentType)
		}
		// The API rejects unknown fields with 422, so the body must be exactly these two.
		if string(gotBody) != `{"name":"svc","project_type":"ci_cd"}` {
			t.Errorf("body = %s", gotBody)
		}
		if p.ProjectID != "p_new" || p.Source == nil || *p.Source != "cli" {
			t.Errorf("unexpected project: %+v", p)
		}
	})

	// The scan filters go as the API declares them; an empty list is sent as
	// [], which suppresses nothing, where null would inherit the tenant's.
	t.Run("posts the scan filters", func(t *testing.T) {
		t.Parallel()
		var gotBody []byte
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			gotBody, _ = io.ReadAll(r.Body)
			testutil.JSONResponse(t, w, http.StatusCreated, model.Project{ProjectID: "p_new", Name: "svc"})
		})
		threshold := "medium"
		paths := []string{"tests/", "vendor/**"}
		req := model.ProjectCreateRequest{Name: "svc", ProjectType: model.ProjectTypeCICD, Tags: []string{"x"},
			SeverityThreshold: &threshold, PathExcludes: &paths,
			Suppressions: &model.ProjectSuppressions{Severities: []string{"low"}, Categories: []string{}, CWEs: []int{79}}}
		if _, err := newProjectsClient(t, srv.URL).CreateProject(context.Background(), testProjectsTenant, req); err != nil {
			t.Fatalf("CreateProject failed: %v", err)
		}
		want := `{"name":"svc","project_type":"ci_cd","tags":["x"],"severity_threshold":"medium",` +
			`"suppressions":{"severities":["low"],"categories":[],"cwes":[79]},"path_excludes":["tests/","vendor/**"]}`
		if string(gotBody) != want {
			t.Errorf("body = %s\nwant   %s", gotBody, want)
		}
	})

	t.Run("name conflict is a typed AppSecError with the holder's id", func(t *testing.T) {
		t.Parallel()
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			testutil.JSONResponse(t, w, http.StatusConflict, map[string]any{
				"detail":  `A project named "svc" already exists in this tenant.`,
				"error":   "project_name_conflict",
				"context": map[string]any{"conflicting_project_id": "p_existing"},
			})
		})
		_, err := newProjectsClient(t, srv.URL).CreateProject(context.Background(), testProjectsTenant,
			model.ProjectCreateRequest{Name: "svc", ProjectType: model.ProjectTypeCICD})

		var apiErr *AppSecError
		if !errors.As(err, &apiErr) {
			t.Fatalf("error is %T (%v), want *AppSecError", err, err)
		}
		if apiErr.StatusCode != http.StatusConflict || apiErr.Code != AppSecCodeProjectNameConflict {
			t.Errorf("got %d/%q, want 409/%q", apiErr.StatusCode, apiErr.Code, AppSecCodeProjectNameConflict)
		}
		if got := apiErr.ContextString("conflicting_project_id"); got != "p_existing" {
			t.Errorf("conflicting_project_id = %q", got)
		}
		if !strings.Contains(err.Error(), "409") || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("message = %q", err.Error())
		}
	})
}

// Built as in production, the client waits out a 429 on an AppSec call and
// sends it again, body included, so a create the rate limit refused isn't lost.
func TestClient_CreateProjectWaitsOutRateLimit(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	var mu sync.Mutex
	var bodies []string
	srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(body))
		mu.Unlock()
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		testutil.JSONResponse(t, w, http.StatusCreated, model.Project{ProjectID: "p_new", Name: "svc"})
	})
	c, err := NewClient(srv.URL, testutil.NewTestAuthProvider(t.Name()), false, time.Minute, WithAllowLocalURLs(true))
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	p, err := c.CreateProject(context.Background(), testProjectsTenant,
		model.ProjectCreateRequest{Name: "svc", ProjectType: model.ProjectTypeCICD})
	if err != nil {
		t.Fatalf("CreateProject failed: %v", err)
	}
	if p.ProjectID != "p_new" || calls.Load() != 2 {
		t.Fatalf("got %+v after %d calls, want p_new after 2", p, calls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	want := `{"name":"svc","project_type":"ci_cd"}`
	if len(bodies) != 2 || bodies[0] != want || bodies[1] != want {
		t.Errorf("bodies = %q, want both %s", bodies, want)
	}
}

func TestClient_GetProject(t *testing.T) {
	t.Parallel()

	t.Run("fetches by id without run history", func(t *testing.T) {
		t.Parallel()
		var gotPath, gotRecent string
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotRecent = r.URL.Query().Get("recent_scans")
			testutil.JSONResponse(t, w, http.StatusOK, model.Project{ProjectID: "p_1", Name: "svc", Status: model.ProjectStatusPaused})
		})
		p, err := newProjectsClient(t, srv.URL).GetProject(context.Background(), testProjectsTenant, "p_1")
		if err != nil {
			t.Fatalf("GetProject failed: %v", err)
		}
		if gotPath != "/api/v1/appsec/projects/p_1" || gotRecent != "0" {
			t.Errorf("path = %q recent_scans = %q", gotPath, gotRecent)
		}
		if p.Status != model.ProjectStatusPaused {
			t.Errorf("status = %q", p.Status)
		}
	})

	t.Run("rejects an id with path syntax, or none, without a request", func(t *testing.T) {
		t.Parallel()
		srv := testutil.NewTestServer(t, func(_ http.ResponseWriter, r *http.Request) {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		})
		client := newProjectsClient(t, srv.URL)
		for _, id := range []string{"", "..", "../tenants?x=1", "p/1", "p%2F1", "p_1#x", strings.Repeat("p", 129)} {
			if _, err := client.GetProject(context.Background(), testProjectsTenant, id); err == nil {
				t.Errorf("GetProject(%q): expected an error", id)
			}
		}
	})
}

func TestParseAppSecError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		status     int
		body       string
		wantCode   string
		wantDetail string
	}{
		{
			name:       "AppSec envelope",
			status:     http.StatusForbidden,
			body:       `{"detail":"Caller lacks the required role","error":"insufficient_role","context":{"required":["admin","developer"]}}`,
			wantCode:   AppSecCodeInsufficientRole,
			wantDetail: "Caller lacks the required role",
		},
		{
			// The 404 returned when appsec_ui_enabled is off has no code.
			name:       "bare detail",
			status:     http.StatusNotFound,
			body:       `{"detail":"Not Found"}`,
			wantDetail: "Not Found",
		},
		{
			name:       "FastAPI validation list",
			status:     http.StatusUnprocessableEntity,
			body:       `{"detail":[{"type":"string_too_long","loc":["body","name"],"msg":"String should have at most 64 characters"},{"loc":["query","tenant_id"],"msg":"Field required"}]}`,
			wantDetail: "name: String should have at most 64 characters; tenant_id: Field required",
		},
		{
			name:       "non-JSON body from a proxy",
			status:     http.StatusBadGateway,
			body:       "<html>bad gateway</html>",
			wantDetail: "<html>bad gateway</html>",
		},
		{
			name:       "empty body",
			status:     http.StatusUnauthorized,
			body:       "",
			wantDetail: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := parseAppSecError(tt.status, []byte(tt.body))
			if got.StatusCode != tt.status || got.Code != tt.wantCode || got.Detail != tt.wantDetail {
				t.Errorf("got {%d %q %q}, want {%d %q %q}", got.StatusCode, got.Code, got.Detail, tt.status, tt.wantCode, tt.wantDetail)
			}
			if got.Error() == "" {
				t.Error("Error() is empty")
			}
		})
	}

	t.Run("long unparseable body is truncated", func(t *testing.T) {
		t.Parallel()
		got := parseAppSecError(http.StatusBadGateway, []byte(strings.Repeat("x", 5000)))
		if len(got.Detail) > maxErrorDetailLen+3 {
			t.Errorf("detail length = %d, want <= %d", len(got.Detail), maxErrorDetailLen+3)
		}
	})

	t.Run("empty detail falls back to the status text", func(t *testing.T) {
		t.Parallel()
		got := parseAppSecError(http.StatusUnauthorized, nil)
		if !strings.Contains(got.Error(), "Unauthorized") {
			t.Errorf("Error() = %q, want the status text", got.Error())
		}
	})
}

// TestAppSecURL_StaysOnTheAPIHost: whatever path a caller passes, the request
// can never leave the configured API host.
func TestAppSecURL_StaysOnTheAPIHost(t *testing.T) {
	t.Parallel()
	c, err := NewClient("https://moose.example.com", testutil.NewTestAuthProvider("t"), false, time.Minute)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	got, err := c.appSecURL("/api/v1/appsec/projects/p_1", url.Values{"tenant_id": {"t1"}, "q": {"a&b"}})
	if err != nil {
		t.Fatalf("appSecURL failed: %v", err)
	}
	if got != "https://moose.example.com/api/v1/appsec/projects/p_1?q=a%26b&tenant_id=t1" {
		t.Errorf("url = %q", got)
	}

	if got, err := c.appSecURL("/api/v1/appsec/projects", nil); err != nil || strings.Contains(got, "?") {
		t.Errorf("no params should mean no query: %q, %v", got, err)
	}

	// Only the allowlisted routes are accepted.
	for _, path := range []string{
		"@evil.example/steal",               // would make the API host userinfo
		"//evil.example/x",                  // scheme-relative
		"evil.example",                      // relative
		"",                                  //
		"/api/v1/tenants",                   // another route
		"/api/v1/appsec/projects/../x",      // traversal
		"/api/v1/appsec/projects/p_1/extra", // extra segment
		"/api/v1/appsec/projects/p_1?x=1",   // query smuggled in the path
		"/api/v1/appsec/projects/p%2F1",     // escaped separator
		"/api/v1/appsec/projectsX",          // prefix only
	} {
		if got, err := c.appSecURL(path, nil); err == nil {
			t.Errorf("appSecURL(%q) = %q, want an error", path, got)
		}
	}
}

// TestAppSecURL_RequiresHTTPS: credentials ride on every AppSec call, so a
// plain-HTTP base URL is refused (loopback stays allowed for tests). NewClient
// already rejects one; this guards the client built any other way.
func TestAppSecURL_RequiresHTTPS(t *testing.T) {
	t.Parallel()
	insecure := &Client{baseURL: "http://moose.example.com"}
	if got, err := insecure.appSecURL(projectsPath, nil); err == nil || !strings.Contains(err.Error(), "HTTPS is required") {
		t.Errorf("appSecURL over plain HTTP = %q, %v; want an HTTPS error", got, err)
	}
	for _, base := range []string{"http://127.0.0.1:8080", "http://localhost:9000", "https://moose.example.com"} {
		c := &Client{baseURL: base}
		if _, err := c.appSecURL(projectsPath, nil); err != nil {
			t.Errorf("appSecURL on %s: %v", base, err)
		}
	}
}

func TestIsValidProjectID(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]bool{
		"p_507f1f77bcf86cd799439012": true,
		"p-1":                        true,
		"":                           false,
		"..":                         false,
		"p/1":                        false,
		"p 1":                        false,
		strings.Repeat("a", 128):     true,
		strings.Repeat("a", 129):     false,
	} {
		if got := IsValidProjectID(id); got != want {
			t.Errorf("IsValidProjectID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestClient_ProjectsDecodeError(t *testing.T) {
	t.Parallel()
	srv := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{not json"))
	})
	_, err := newProjectsClient(t, srv.URL).ListProjects(context.Background(), testProjectsTenant, ProjectListOptions{})
	if err == nil || !strings.Contains(err.Error(), "failed to decode") {
		t.Fatalf("err = %v, want a decode error", err)
	}
	var syntaxErr *json.SyntaxError
	if !errors.As(err, &syntaxErr) {
		t.Errorf("decode error should wrap the JSON error, got %T", err)
	}
}

func TestParseAppSecError_KeepsTheFieldsA422Names(t *testing.T) {
	t.Parallel()
	body := `{"detail":[{"type":"extra_forbidden","loc":["body","tags"],"msg":"Extra inputs are not permitted"},` +
		`{"type":"string_too_long","loc":["body","name"],"msg":"String should have at most 64 characters"},` +
		`{"type":"extra_forbidden","loc":["body","suppressions","cwes"],"msg":"Extra inputs are not permitted"},` +
		`{"type":"extra_forbidden","loc":["body","suppressions","categories"],"msg":"Extra inputs are not permitted"}]}`
	got := parseAppSecError(http.StatusUnprocessableEntity, []byte(body))
	if len(got.Invalid) != 4 || got.Invalid[0] != (InvalidField{Field: "tags", Type: "extra_forbidden"}) ||
		got.Invalid[2] != (InvalidField{Field: "suppressions.cwes", Type: "extra_forbidden"}) {
		t.Fatalf("invalid = %+v", got.Invalid)
	}
	// A nested field is refused by its top level; a field with another error isn't refused.
	if refused := got.RefusedFields(); !slices.Equal(refused, []string{"tags", "suppressions"}) {
		t.Errorf("RefusedFields = %q for %+v", refused, got.Invalid)
	}
	if !strings.Contains(got.Detail, "tags: Extra inputs are not permitted") {
		t.Errorf("detail = %q", got.Detail)
	}
	conflict := &AppSecError{StatusCode: http.StatusConflict, Invalid: got.Invalid}
	if conflict.RefusedFields() != nil || (*AppSecError)(nil).RefusedFields() != nil {
		t.Error("only a 422 refuses a field")
	}
}

func TestClient_UpdateProject(t *testing.T) {
	t.Parallel()

	t.Run("patches only the fields it is given", func(t *testing.T) {
		t.Parallel()
		var gotMethod, gotPath, gotTenant string
		var gotBody []byte
		srv := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			gotMethod, gotPath, gotTenant = r.Method, r.URL.Path, r.URL.Query().Get("tenant_id")
			gotBody, _ = io.ReadAll(r.Body)
			testutil.JSONResponse(t, w, http.StatusOK, model.Project{ProjectID: "p_1", Name: "svc"})
		})
		cwes := []int{}
		req := model.ProjectUpdateRequest{Suppressions: &model.ProjectSuppressionsPatch{CWEs: &cwes}}
		p, err := newProjectsClient(t, srv.URL).UpdateProject(context.Background(), testProjectsTenant, "p_1", req)
		if err != nil {
			t.Fatalf("UpdateProject: %v", err)
		}
		if gotMethod != http.MethodPatch || gotPath != "/api/v1/appsec/projects/p_1" || gotTenant != testProjectsTenant {
			t.Errorf("request = %s %s tenant %q", gotMethod, gotPath, gotTenant)
		}
		// [] sets none of its kind; the fields left out keep their settings.
		if string(gotBody) != `{"suppressions":{"cwes":[]}}` {
			t.Errorf("body = %s", gotBody)
		}
		if p.ProjectID != "p_1" {
			t.Errorf("project = %+v", p)
		}
	})

	t.Run("refuses an id with path syntax", func(t *testing.T) {
		t.Parallel()
		if _, err := newProjectsClient(t, "http://127.0.0.1:1").UpdateProject(context.Background(),
			testProjectsTenant, "../p", model.ProjectUpdateRequest{}); err == nil {
			t.Error("an invalid project id must fail before any request")
		}
	})

	for _, tt := range []struct {
		name      string
		status    int
		body      string
		code      string
		threshold bool
	}{
		{"a non-admin's 403", http.StatusForbidden,
			`{"detail":{"code":"insufficient_role","message":"This endpoint requires the Admin role."}}`, AppSecCodeInsufficientRole, false},
		// As Moose dev answers a threshold of "info" before PPSC-1999's #3309.
		{"a threshold the server doesn't take", http.StatusUnprocessableEntity,
			`{"detail":[{"type":"enum","loc":["body","severity_threshold"],"msg":"Input should be 'critical', 'high', 'medium' or 'low'","input":"info"}]}`,
			"", true},
		{"another 422", http.StatusUnprocessableEntity,
			`{"detail":[{"type":"too_long","loc":["body","path_excludes"],"msg":"List should have at most 200 items"}]}`, "", false},
		{"a project being deleted", http.StatusConflict,
			`{"detail":{"code":"project_being_deleted","message":"The project is being deleted."}}`, "project_being_deleted", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			})
			_, err := newProjectsClient(t, srv.URL).UpdateProject(context.Background(), testProjectsTenant, "p_1",
				model.ProjectUpdateRequest{})
			var apiErr *AppSecError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != tt.status || apiErr.Code != tt.code {
				t.Fatalf("err = %#v", err)
			}
			if got := ThresholdRefused(err); got != tt.threshold {
				t.Errorf("ThresholdRefused = %v, want %v", got, tt.threshold)
			}
		})
	}
}

// A /scan-filters answer as Moose dev gives one decodes in full.
func TestProjectScanFiltersDecodeADevAnswer(t *testing.T) {
	t.Parallel()
	const dev = `{"project_type":"ci_cd","severity_threshold":{"value":"low","source":"tenant"},` +
		`"suppressions":{"severities":{"value":[],"source":"tenant"},"categories":{"value":["license"],"source":"project"},` +
		`"cwes":{"value":[79],"source":"project"}},"path_excludes":{"tenant":["node_modules/"],"project":["tests/"],` +
		`"effective":["node_modules/","tests/"]},"override_count":0,"fingerprint":"3e20e346","defaults_revision":6,` +
		`"armisignore":"severity:INFO\n"}`
	var sf model.ProjectScanFilters
	if err := json.Unmarshal([]byte(dev), &sf); err != nil {
		t.Fatal(err)
	}
	if sf.SeverityThreshold.Value == nil || *sf.SeverityThreshold.Value != "low" ||
		sf.SeverityThreshold.Source != model.FilterSourceTenant ||
		!slices.Equal(sf.Suppressions.CWEs.Value, []int{79}) || sf.Suppressions.Categories.Source != model.FilterSourceProject ||
		sf.PathExcludes == nil || !slices.Equal(sf.PathExcludes.Effective, []string{"node_modules/", "tests/"}) ||
		sf.Fingerprint != "3e20e346" {
		t.Errorf("decoded = %+v", sf)
	}
	var sbom model.ProjectScanFilters
	if err := json.Unmarshal([]byte(`{"path_excludes":null}`), &sbom); err != nil || sbom.PathExcludes != nil {
		t.Errorf("an sbom_upload project's null path excludes: %+v, %v", sbom, err)
	}
}
