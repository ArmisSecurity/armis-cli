package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/httpclient"
	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/testutil"
)

// failingReader is a test helper that returns an error after reading some data.
type failingReader struct {
	bytesRead int
	failAfter int
	err       error
}

func (f *failingReader) Read(p []byte) (n int, err error) {
	if f.bytesRead >= f.failAfter {
		return 0, f.err
	}
	// Return some data before failing
	toRead := min(len(p), f.failAfter-f.bytesRead)
	for i := 0; i < toRead; i++ {
		p[i] = 'x'
	}
	f.bytesRead += toRead
	return toRead, nil
}

// Test constants to satisfy goconst linter.
const (
	testScanID           = "scan-123"
	testMethodGET        = "GET"
	testStatusCompleted  = "COMPLETED"
	statusCompletedLower = "completed"
)

// ingestFlowState lets tests inspect what hit the mock server during a
// StartIngest call (which under the hood is /presigned-url → S3 → /scan).
type ingestFlowState struct {
	mu                  sync.Mutex
	presignedCalls      int
	s3Calls             int
	scanCalls           int
	lastScanRequestBody []byte
	overrideScan        http.HandlerFunc // optional: fail or stall the /scan call
	overrideS3          http.HandlerFunc // optional: fail or stall the S3 upload
	overridePresigned   http.HandlerFunc // optional: fail or stall the /presigned-url call
}

// newIngestFlowServer returns an httptest server that implements the full
// 3-step ingest flow against a single listener: it handles
// /api/v1/ingest/presigned-url, /_s3/upload, and /api/v1/ingest/scan.
// Tests can supply override handlers on `state` to inject failures or
// inspect request bodies.
func newIngestFlowServer(t *testing.T) (*httptest.Server, *ingestFlowState) {
	t.Helper()
	state := &ingestFlowState{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/api/v1/ingest/presigned-url") && r.Method == http.MethodPost:
			testutil.AssertHasAuthorization(t, r)
			state.mu.Lock()
			state.presignedCalls++
			override := state.overridePresigned
			state.mu.Unlock()
			if override != nil {
				override(w, r)
				return
			}
			scheme := testutil.SchemeFromRequest(r)
			testutil.JSONResponse(t, w, http.StatusOK, model.PresignedUploadResponse{
				ScanID:       testScanID,
				ArtifactType: "repo",
				TenantID:     "tenant-456",
				PresignedURL: scheme + "://" + r.Host + "/_s3/upload",
				Fields: map[string]string{
					"key":             "ingest/tenant-456/" + testScanID + "/upload.tar.gz",
					"policy":          "test-policy",
					"x-amz-signature": "test-sig",
				},
				MaxUploadBytes: MaxUploadSize,
				ExpiresIn:      1800,
			})

		case strings.HasPrefix(r.URL.Path, "/_s3/") && r.Method == http.MethodPost:
			state.mu.Lock()
			state.s3Calls++
			override := state.overrideS3
			state.mu.Unlock()
			if override != nil {
				override(w, r)
				return
			}
			// Validate the upload matches the real S3 contract before
			// returning 204. Mirrors what real S3 enforces (Content-Length,
			// no Authorization, file part last).
			testutil.AssertValidS3Upload(t, r)
			w.WriteHeader(http.StatusNoContent)

		case strings.Contains(r.URL.Path, "/api/v1/ingest/scan") && r.Method == http.MethodPost:
			testutil.AssertHasAuthorization(t, r)
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			state.mu.Lock()
			state.scanCalls++
			state.lastScanRequestBody = body
			override := state.overrideScan
			state.mu.Unlock()
			if override != nil {
				// Re-inject the body so the override can re-read it.
				r.Body = io.NopCloser(bytes.NewReader(body))
				override(w, r)
				return
			}
			testutil.JSONResponse(t, w, http.StatusOK, model.IngestUploadResponse{
				ScanID:       testScanID,
				ScanStatus:   "INITIATED",
				ArtifactType: "repo",
				TenantID:     "tenant-456",
				Filename:     "upload",
				Message:      "Upload confirmed and scan initiated successfully",
			})

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, state
}

// newIngestFlowClient returns a Client wired to the given server URL with
// allowLocalURLs(true) so the test S3 path is permitted by the SSRF guard.
func newIngestFlowClient(t *testing.T, baseURL string) *Client {
	t.Helper()
	httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
	uploadClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second, DisableRetry: true})
	c, err := NewClient(baseURL, testutil.NewTestAuthProvider("token123"), false, 1*time.Minute,
		WithHTTPClient(httpClient), WithUploadHTTPClient(uploadClient), WithAllowLocalURLs(true))
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	return c
}

func TestNewClient(t *testing.T) {
	t.Parallel()
	t.Run("creates client with defaults", func(t *testing.T) {
		t.Parallel()
		authProvider := testutil.NewTestAuthProvider("token123")
		client, err := NewClient("https://api.example.com", authProvider, false, 0)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		if client.baseURL != "https://api.example.com" {
			t.Errorf("baseURL mismatch: got %s", client.baseURL)
		}
		if client.authProvider != authProvider {
			t.Error("authProvider mismatch")
		}
		if client.uploadTimeout != 10*time.Minute {
			t.Errorf("Expected default upload timeout of 10m, got %v", client.uploadTimeout)
		}
	})

	t.Run("uses custom upload timeout", func(t *testing.T) {
		t.Parallel()
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 5*time.Minute)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		if client.uploadTimeout != 5*time.Minute {
			t.Errorf("Expected upload timeout of 5m, got %v", client.uploadTimeout)
		}
	})

	t.Run("accepts custom HTTP client", func(t *testing.T) {
		t.Parallel()
		customClient := httpclient.NewClient(httpclient.Config{Timeout: 30 * time.Second})
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(customClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		if client.httpClient != customClient {
			t.Error("Custom HTTP client not set")
		}
	})

	t.Run("allows localhost HTTP", func(t *testing.T) {
		t.Parallel()
		client, err := NewClient("http://localhost:8080", testutil.NewTestAuthProvider("token123"), false, 0)
		if err != nil {
			t.Fatalf("NewClient should allow localhost HTTP: %v", err)
		}
		if client == nil {
			t.Error("Expected client to be created")
		}
	})

	t.Run("allows 127.0.0.1 HTTP", func(t *testing.T) {
		t.Parallel()
		client, err := NewClient("http://127.0.0.1:8080", testutil.NewTestAuthProvider("token123"), false, 0)
		if err != nil {
			t.Fatalf("NewClient should allow 127.0.0.1 HTTP: %v", err)
		}
		if client == nil {
			t.Error("Expected client to be created")
		}
	})

	t.Run("rejects non-localhost HTTP", func(t *testing.T) {
		t.Parallel()
		_, err := NewClient("http://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0)
		if err == nil {
			t.Error("Expected error for non-HTTPS non-localhost URL")
		}
	})

	t.Run("rejects invalid URL", func(t *testing.T) {
		t.Parallel()
		_, err := NewClient("://invalid", testutil.NewTestAuthProvider("token123"), false, 0)
		if err == nil {
			t.Error("Expected error for invalid URL")
		}
	})
}

func TestClient_IsDebug(t *testing.T) {
	t.Parallel()
	client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token"), true, 0)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if !client.IsDebug() {
		t.Error("Expected debug to be true")
	}

	client2, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token"), false, 0)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if client2.IsDebug() {
		t.Error("Expected debug to be false")
	}
}

func TestClient_StartIngest(t *testing.T) {
	t.Parallel()

	t.Run("successful upload runs all 3 stages", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		opts := IngestOptions{
			TenantID:     "tenant-456",
			ArtifactType: "image",
			Filename:     "test.tar",
			Data:         bytes.NewReader([]byte("test data")),
			Size:         9,
		}
		scanID, err := client.StartIngest(context.Background(), opts)
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}
		if scanID != testScanID {
			t.Errorf("Expected scan ID %q, got %s", testScanID, scanID)
		}
		state.mu.Lock()
		defer state.mu.Unlock()
		if state.presignedCalls != 1 || state.s3Calls != 1 || state.scanCalls != 1 {
			t.Errorf("Expected 1 call to each stage, got presigned=%d s3=%d scan=%d",
				state.presignedCalls, state.s3Calls, state.scanCalls)
		}
	})

	t.Run("forwards sbom_format to /scan when SPDX requested", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			GenerateSBOM: true, SBOMFormat: "spdx",
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}

		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()

		var req model.IngestScanStartRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("failed to unmarshal /scan body: %v", err)
		}
		if !req.SBOMGenerate {
			t.Error("expected sbom_generate=true")
		}
		if req.SBOMFormat != "spdx" {
			t.Errorf("sbom_format = %q, want %q", req.SBOMFormat, "spdx")
		}
	})

	t.Run("omits sbom_format when unset", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}

		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()

		// omitempty means the key must be absent from the wire payload so that
		// older backends see exactly the pre-SPDX request shape.
		if strings.Contains(string(body), "sbom_format") {
			t.Errorf("expected sbom_format to be omitted, got body: %s", body)
		}
	})

	t.Run("forwards include_sbom_files to /scan when set", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			IncludeSBOMFiles: 20,
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}

		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()

		var req model.IngestScanStartRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("failed to unmarshal /scan body: %v", err)
		}
		if req.IncludeSBOMFiles != 20 {
			t.Errorf("include_sbom_files = %d, want 20", req.IncludeSBOMFiles)
		}
	})

	t.Run("omits include_sbom_files when unset", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}

		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()

		if strings.Contains(string(body), "include_sbom_files") {
			t.Errorf("expected include_sbom_files to be omitted, got body: %s", body)
		}
	})

	t.Run("forwards git hints to /scan when set", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			RepoName: "org/repo", GitSHA: "abc123", OriginSHA: "def456",
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}

		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()

		var req model.IngestScanStartRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("failed to unmarshal /scan body: %v", err)
		}
		if req.RepoName != "org/repo" {
			t.Errorf("repo_name = %q, want %q", req.RepoName, "org/repo")
		}
		if req.GitSHA != "abc123" {
			t.Errorf("git_sha = %q, want %q", req.GitSHA, "abc123")
		}
		if req.OriginSHA != "def456" {
			t.Errorf("origin_sha = %q, want %q", req.OriginSHA, "def456")
		}
	})

	t.Run("omits git hints when unset", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}

		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()

		// omitempty keeps the wire shape unchanged for uploads with no git context.
		for _, key := range []string{"repo_name", "git_sha", "origin_sha"} {
			if strings.Contains(string(body), key) {
				t.Errorf("expected %s to be omitted, got body: %s", key, body)
			}
		}
	})

	// scanBody decodes the /scan request body into a generic map, so the
	// tests see the keys on the wire rather than the Go struct.
	scanBody := func(t *testing.T, state *ingestFlowState) map[string]any {
		t.Helper()
		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("failed to unmarshal /scan body %s: %v", body, err)
		}
		return got
	}

	t.Run("forwards bom_types and bom_format to /scan", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			BOMTypes: []string{"aibom", "cbom"}, BOMFormat: "cyclonedx-1.6",
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}
		got := scanBody(t, state)
		if types, _ := got["bom_types"].([]any); len(types) != 2 || types[0] != "aibom" || types[1] != "cbom" {
			t.Errorf("bom_types = %v, want [aibom cbom]", got["bom_types"])
		}
		if got["bom_format"] != "cyclonedx-1.6" {
			t.Errorf("bom_format = %v, want cyclonedx-1.6", got["bom_format"])
		}
	})

	t.Run("sends a bom_format alias as typed", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			BOMTypes: []string{"sbom"}, BOMFormat: "spdx",
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}
		if got := scanBody(t, state); got["bom_format"] != "spdx" {
			t.Errorf("bom_format = %v, want spdx as typed", got["bom_format"])
		}
	})

	t.Run("forwards image_ref to /scan", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "image", Filename: "armis-image-1.tar",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			BOMTypes: []string{"cbom"}, BOMFormat: "cyclonedx-1.7", ImageRef: "python:3.12-slim",
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}
		if got := scanBody(t, state); got["image_ref"] != "python:3.12-slim" {
			t.Errorf("image_ref = %v, want python:3.12-slim", got["image_ref"])
		}
	})

	t.Run("omits bom fields without --bom", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			GenerateSBOM: true,
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}
		got := scanBody(t, state)
		for _, key := range []string{"bom_types", "bom_format", "image_ref"} {
			if _, ok := got[key]; ok {
				t.Errorf("expected %s to be omitted, got body: %v", key, got)
			}
		}
	})

	t.Run("forwards project_id and trigger to /scan when publishing", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			ProjectID: "p_123", Trigger: "cli_ci",
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}

		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()

		var req model.IngestScanStartRequest
		if err := json.Unmarshal(body, &req); err != nil {
			t.Fatalf("failed to unmarshal /scan body: %v", err)
		}
		if req.ProjectID != "p_123" {
			t.Errorf("project_id = %q, want %q", req.ProjectID, "p_123")
		}
		if req.Trigger != "cli_ci" {
			t.Errorf("trigger = %q, want %q", req.Trigger, "cli_ci")
		}
	})

	t.Run("omits project_id and trigger for a local scan", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}

		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()

		// A scan that is not published must send no project fields at all.
		for _, key := range []string{"project_id", "trigger"} {
			if strings.Contains(string(body), key) {
				t.Errorf("expected %s to be omitted, got body: %s", key, body)
			}
		}
	})

	t.Run("forwards the branch of a published scan", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			ProjectID: "p_123", Trigger: "cli_ci", Branch: "feature/login",
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}
		if got := scanBody(t, state); got["branch"] != "feature/login" {
			t.Errorf("branch = %v, want feature/login", got["branch"])
		}
	})

	t.Run("omits the branch of a scan that names no project", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4, Branch: "main",
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}
		if got, ok := scanBody(t, state)["branch"]; ok {
			t.Errorf("branch = %v, want it omitted without a project", got)
		}
	})

	t.Run("returns what /scan says of the project run", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		state.overrideScan = func(w http.ResponseWriter, _ *http.Request) {
			testutil.JSONResponse(t, w, http.StatusOK, map[string]any{
				"scan_id": testScanID, "scan_status": "INITIATED", "artifact_type": "repo",
				"tenant_id": "tenant-456", "filename": "upload", "message": "ok",
				"project_run": map[string]any{
					"recorded": true, "project_id": "p_123", "run_id": "s_456", "reason": nil,
				},
			})
		}
		client := newIngestFlowClient(t, srv.URL)

		started, err := client.StartIngestScan(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			ProjectID: "p_123", Trigger: "cli_ci",
		})
		if err != nil {
			t.Fatalf("StartIngestScan failed: %v", err)
		}
		want := &model.ProjectRun{Recorded: true, ProjectID: "p_123", RunID: "s_456"}
		if started.ScanID != testScanID || !reflect.DeepEqual(started.ProjectRun, want) {
			t.Errorf("started = %+v (run %+v), want scan %s and run %+v",
				started, started.ProjectRun, testScanID, want)
		}
	})

	t.Run("a server that predates project runs says nothing of the run", func(t *testing.T) {
		t.Parallel()
		srv, _ := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		started, err := client.StartIngestScan(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			ProjectID: "p_123", Trigger: "cli_ci",
		})
		if err != nil {
			t.Fatalf("StartIngestScan failed: %v", err)
		}
		if started.ProjectRun != nil {
			t.Errorf("ProjectRun = %+v, want nil", started.ProjectRun)
		}
	})

	t.Run("upload error: /presigned-url 4xx", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		state.overridePresigned = func(w http.ResponseWriter, _ *http.Request) {
			testutil.ErrorResponse(w, http.StatusBadRequest, "Invalid request")
		}
		client := newIngestFlowClient(t, srv.URL)

		opts := IngestOptions{
			TenantID:     "tenant-456",
			ArtifactType: "image",
			Filename:     "test.tar",
			Data:         bytes.NewReader([]byte("test data")),
			Size:         9,
		}
		_, err := client.StartIngest(context.Background(), opts)
		if err == nil {
			t.Fatal("Expected error from failed presigned-url call")
		}
		if !strings.Contains(err.Error(), "reserve upload") {
			t.Errorf("Expected reserve-upload error, got: %v", err)
		}
	})

	t.Run("upload error: S3 4xx", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		state.overrideS3 = func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			http.Error(w, "EntityTooLarge", http.StatusBadRequest)
		}
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		if err == nil {
			t.Fatal("Expected error when S3 rejects upload")
		}
		if !strings.Contains(err.Error(), "S3 upload failed") {
			t.Errorf("Expected S3 error, got: %v", err)
		}
	})

	t.Run("upload error: /scan returns 409 (upload not found)", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		state.overrideScan = func(w http.ResponseWriter, _ *http.Request) {
			testutil.ErrorResponse(w, http.StatusConflict,
				"Upload not found in S3. Please complete the upload using the presigned URL and retry /ingest/scan.")
		}
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		if err == nil {
			t.Fatal("Expected error when /scan returns 409")
		}
		if !strings.Contains(err.Error(), "Upload not found") {
			t.Errorf("Expected upload-not-found error, got: %v", err)
		}
	})

	t.Run("a 422 refusing the BOM request is read from detail", func(t *testing.T) {
		rows := []struct {
			name    string
			body    string
			bom     bool
			want    string
			wantNot string
		}{
			{"detail with code and message", `{"detail":{"code":"export_format_unavailable","message":"The BOM type is not offered in this format"}}`, true,
				"failed to trigger scan: the server refused the BOM request (--bom aibom,cbom --bom-format spdx): The BOM type is not offered in this format (export_format_unavailable)", "{"},
			{"control characters in the message", `{"detail":{"code":"x\u001b[2J","message":"bad\u001b]0;t\u0007 format"}}`, true,
				"the server refused the BOM request (--bom aibom,cbom --bom-format spdx): bad]0;t format (x[2J)", "\x1b"},
			{"detail without a code", `{"detail":{"message":"The BOM type is not offered in this format"}}`, true,
				"the server refused the BOM request (--bom aibom,cbom --bom-format spdx): The BOM type is not offered in this format", "()"},
			{"a body that is not JSON", "<html>bad gateway</html>", true,
				"/scan returned 422 Unprocessable Entity: <html>bad gateway</html>", "refused the BOM request"},
			{"a detail list from request validation", `{"detail":[{"loc":["body","bom_format"],"msg":"bad"}]}`, true,
				`/scan returned 422 Unprocessable Entity: {"detail":[`, "refused the BOM request"},
			{"a request without BOM fields", `{"detail":{"code":"c","message":"m"}}`, false,
				`/scan returned 422 Unprocessable Entity: {"detail":{"code":"c","message":"m"}}`, "refused the BOM request"},
		}
		for _, row := range rows {
			t.Run(row.name, func(t *testing.T) {
				t.Parallel()
				srv, state := newIngestFlowServer(t)
				state.overrideScan = func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = io.WriteString(w, row.body)
				}
				client := newIngestFlowClient(t, srv.URL)
				opts := IngestOptions{
					TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
					Data: bytes.NewReader([]byte("test")), Size: 4,
				}
				if row.bom {
					opts.BOMTypes, opts.BOMFormat = []string{"aibom", "cbom"}, "spdx"
				}
				_, err := client.StartIngest(context.Background(), opts)
				if err == nil || !strings.Contains(err.Error(), row.want) {
					t.Fatalf("error = %v, want it to contain %q", err, row.want)
				}
				if strings.Contains(err.Error(), row.wantNot) {
					t.Errorf("error = %q, want no %q", err, row.wantNot)
				}
			})
		}
	})

	t.Run("BOM-only scans send scan_type bom and read the 422 answers", func(t *testing.T) {
		const oldServer = `{"detail":[{"type":"enum","loc":["body","scan_type"],"msg":"Input should be 'full' or 'custom'","input":"bom"}]}`
		rows := []struct {
			name         string
			scanType     string
			status       int
			body         string
			wantScanType string
			wantErr      string // "" for success
			wantOld      bool   // want ErrBOMScanUnsupported
		}{
			{name: "a full scan sends full", wantScanType: "full"},
			{name: "a BOM-only scan sends bom", scanType: ScanTypeBOM, wantScanType: "bom"},
			{name: "an old server rejects scan_type bom", scanType: ScanTypeBOM, status: http.StatusUnprocessableEntity, body: oldServer,
				wantScanType: "bom", wantErr: "failed to trigger scan: this Armis server does not support BOM-only scans yet", wantOld: true},
			{name: "a scan_type error on a full scan keeps the raw text", status: http.StatusUnprocessableEntity, body: oldServer,
				wantScanType: "full", wantErr: `/scan returned 422 Unprocessable Entity: {"detail":[`},
			{name: "a validation error on another field keeps the raw text", scanType: ScanTypeBOM, status: http.StatusUnprocessableEntity,
				body: `{"detail":[{"loc":["body","bom_format"],"msg":"bad"}]}`, wantScanType: "bom", wantErr: `/scan returned 422 Unprocessable Entity: {"detail":[`},
			{name: "a 400 naming scan_type keeps the raw text", scanType: ScanTypeBOM, status: http.StatusBadRequest, body: oldServer,
				wantScanType: "bom", wantErr: "/scan returned 400 Bad Request"},
			{name: "a scan_type error without a message reads as an older server", scanType: ScanTypeBOM, status: http.StatusUnprocessableEntity,
				body: `{"detail":[{"loc":["body","scan_type"]}]}`, wantScanType: "bom", wantErr: "does not support BOM-only scans yet", wantOld: true},
			{name: "a scan_type error that names bom keeps the server text", scanType: ScanTypeBOM, status: http.StatusUnprocessableEntity,
				body:         `{"detail":[{"loc":["body","scan_type"],"msg":"Value error, scan_type 'bom' is not offered for this\u001b[2J artifact\ntype"}]}`,
				wantScanType: "bom", wantErr: "failed to trigger scan: the server refused the BOM-only scan: Value error, scan_type 'bom' is not offered for this[2J artifact type"},
			{name: "an enum that allows bom is not an older server", scanType: ScanTypeBOM, status: http.StatusUnprocessableEntity,
				body:         `{"detail":[{"loc":["body","scan_type"],"msg":"Input should be 'full', 'custom' or 'bom'"}]}`,
				wantScanType: "bom", wantErr: "the server refused the BOM-only scan: Input should be 'full', 'custom' or 'bom'"},
			{name: "bom inside another word does not count", scanType: ScanTypeBOM, status: http.StatusUnprocessableEntity,
				body:         `{"detail":[{"loc":["body","scan_type"],"msg":"Input should be 'full' or 'bombastic'"}]}`,
				wantScanType: "bom", wantErr: "does not support BOM-only scans yet", wantOld: true},
			{name: "a refusal names the bom flags", scanType: ScanTypeBOM, status: http.StatusUnprocessableEntity,
				body: `{"detail":{"code":"sbom_vex_not_allowed","message":"SBOM and VEX are not built by a BOM-only scan"}}`, wantScanType: "bom",
				wantErr: "the server refused the BOM request (--type aibom,cbom --format spdx): SBOM and VEX are not built by a BOM-only scan (sbom_vex_not_allowed)"},
			{name: "a refusal without types still names the bom flags", scanType: ScanTypeBOM, status: http.StatusUnprocessableEntity,
				body: `{"detail":{"code":"bom_types_required","message":"bom_types must not be empty"}}`, wantScanType: "bom",
				wantErr: "the server refused the BOM request: bom_types must not be empty (bom_types_required)"},
		}
		for _, row := range rows {
			t.Run(row.name, func(t *testing.T) {
				t.Parallel()
				srv, state := newIngestFlowServer(t)
				if row.status != 0 {
					state.overrideScan = func(w http.ResponseWriter, _ *http.Request) {
						w.WriteHeader(row.status)
						_, _ = io.WriteString(w, row.body)
					}
				}
				client := newIngestFlowClient(t, srv.URL)
				opts := IngestOptions{
					TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
					Data: bytes.NewReader([]byte("test")), Size: 4, ScanType: row.scanType,
				}
				if !strings.Contains(row.name, "without types") {
					opts.BOMTypes, opts.BOMFormat = []string{"aibom", "cbom"}, "spdx"
				}
				_, err := client.StartIngest(context.Background(), opts)
				if got := scanBody(t, state)["scan_type"]; got != row.wantScanType {
					t.Errorf("scan_type = %v, want %s", got, row.wantScanType)
				}
				if row.wantErr == "" {
					if err != nil {
						t.Fatalf("StartIngest: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), row.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, row.wantErr)
				}
				if errors.Is(err, ErrBOMScanUnsupported) != row.wantOld {
					t.Errorf("errors.Is(err, ErrBOMScanUnsupported) = %v, want %v", !row.wantOld, row.wantOld)
				}
			})
		}
	})

	t.Run("the raw /scan error has no control characters", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		state.overrideScan = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, "upload\x1b[2J not\u009b found\x07\r\nretry")
		}
		client := newIngestFlowClient(t, srv.URL)
		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		if err == nil || !strings.Contains(err.Error(), "/scan returned 409 Conflict: upload[2J not found retry") {
			t.Fatalf("error = %v, want the body without control characters", err)
		}
		if strings.ContainsAny(err.Error(), "\x1b\x07\r\n\u009b") {
			t.Errorf("error = %q holds a control character", err)
		}
	})

	t.Run("context timeout", func(t *testing.T) {
		// Slow /presigned-url so the orchestrator's upload context expires.
		srv, state := newIngestFlowServer(t)
		state.overridePresigned = func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(200 * time.Millisecond)
			testutil.JSONResponse(t, w, http.StatusOK, model.PresignedUploadResponse{ScanID: testScanID})
		}
		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		uploadClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second, DisableRetry: true})
		client, err := NewClient(srv.URL, testutil.NewTestAuthProvider("token123"), false, 50*time.Millisecond,
			WithHTTPClient(httpClient), WithUploadHTTPClient(uploadClient), WithAllowLocalURLs(true))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		_, err = client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "image", Filename: "test.tar",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		if err == nil {
			t.Error("Expected timeout error")
		}
	})

	t.Run("handles source reader error", func(t *testing.T) {
		t.Parallel()
		srv, _ := newIngestFlowServer(t)
		// Use a longer client-level upload timeout so we don't race the failingReader.
		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 2 * time.Second})
		uploadClient := httpclient.NewClient(httpclient.Config{Timeout: 2 * time.Second, DisableRetry: true})
		client, err := NewClient(srv.URL, testutil.NewTestAuthProvider("token123"), false, 5*time.Second,
			WithHTTPClient(httpClient), WithUploadHTTPClient(uploadClient), WithAllowLocalURLs(true))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		diskError := errors.New("simulated disk read error")
		failReader := &failingReader{failAfter: 0, err: diskError}
		_, err = client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "image", Filename: "test.tar",
			Data: failReader, Size: 1000,
		})
		if err == nil {
			t.Fatal("Expected error for failing reader")
		}
		if !strings.Contains(err.Error(), "disk read error") &&
			!strings.Contains(err.Error(), "failed to copy file data") {
			t.Errorf("Expected disk read error, got: %v", err)
		}
	})

	t.Run("sends SBOM and VEX flags when set", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "image", Filename: "test.tar",
			Data: bytes.NewReader([]byte("test")), Size: 4,
			GenerateSBOM: true, GenerateVEX: true,
		})
		if err != nil {
			t.Fatalf("StartIngest failed: %v", err)
		}
		state.mu.Lock()
		body := state.lastScanRequestBody
		state.mu.Unlock()
		if !strings.Contains(string(body), `"sbom_generate":true`) {
			t.Errorf("/scan body missing sbom_generate=true; body=%s", body)
		}
		if !strings.Contains(string(body), `"vex_generate":true`) {
			t.Errorf("/scan body missing vex_generate=true; body=%s", body)
		}
	})

	t.Run("context cancellation stops upload promptly", func(t *testing.T) {
		t.Parallel()
		// Slow S3 upload so the streamed body has time to be cancelled mid-flight.
		srv, state := newIngestFlowServer(t)
		state.overrideS3 = func(w http.ResponseWriter, r *http.Request) {
			buf := make([]byte, 1024)
			for {
				_, err := r.Body.Read(buf)
				if err != nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			w.WriteHeader(http.StatusNoContent)
		}
		client := newIngestFlowClient(t, srv.URL)

		slowData := &slowReader{
			data:       bytes.Repeat([]byte("x"), 100000),
			chunkSize:  1000,
			chunkDelay: 5 * time.Millisecond,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := client.StartIngest(ctx, IngestOptions{
			TenantID: "tenant-456", ArtifactType: "image", Filename: "test.tar",
			Data: slowData, Size: 100000,
		})
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("Expected context cancellation error")
		}
		if elapsed > 500*time.Millisecond {
			t.Errorf("StartIngest took too long to respond to cancellation: %v", elapsed)
		}
		if !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) &&
			!strings.Contains(err.Error(), "context") {
			t.Errorf("Expected context-related error, got: %v", err)
		}
	})

	t.Run("rejects upload exceeding server max_upload_bytes", func(t *testing.T) {
		t.Parallel()
		srv, state := newIngestFlowServer(t)
		// Server reports a tiny cap; client must reject without uploading.
		state.overridePresigned = func(w http.ResponseWriter, r *http.Request) {
			scheme := testutil.SchemeFromRequest(r)
			testutil.JSONResponse(t, w, http.StatusOK, model.PresignedUploadResponse{
				ScanID:         testScanID,
				ArtifactType:   "repo",
				TenantID:       "tenant-456",
				PresignedURL:   scheme + "://" + r.Host + "/_s3/upload",
				Fields:         map[string]string{"key": "k", "policy": "p", "x-amz-signature": "s"},
				MaxUploadBytes: 100,
				ExpiresIn:      1800,
			})
		}
		client := newIngestFlowClient(t, srv.URL)

		_, err := client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "big.tar.gz",
			Data: bytes.NewReader(bytes.Repeat([]byte("x"), 1000)), Size: 1000,
		})
		if err == nil {
			t.Fatal("Expected error: upload exceeds server cap")
		}
		if !strings.Contains(err.Error(), "exceeds server limit") {
			t.Errorf("Expected server-cap error, got: %v", err)
		}
		state.mu.Lock()
		defer state.mu.Unlock()
		if state.s3Calls != 0 {
			t.Errorf("S3 must not be called when over cap; got %d calls", state.s3Calls)
		}
		if state.scanCalls != 0 {
			t.Errorf("/scan must not be called when over cap; got %d calls", state.scanCalls)
		}
	})
}

func TestClient_GetIngestStatus(t *testing.T) {
	t.Run("successful status check", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != testMethodGET {
				t.Errorf("Expected %s, got %s", testMethodGET, r.Method)
			}
			if !strings.Contains(r.URL.Path, "/api/v1/ingest/status") {
				t.Errorf("Unexpected path: %s", r.URL.Path)
			}

			tenantID := r.URL.Query().Get("tenant_id")
			scanID := r.URL.Query().Get("scan_id")
			if tenantID != "tenant-123" || scanID != "scan-456" {
				t.Errorf("Unexpected query params: tenant_id=%s, scan_id=%s", tenantID, scanID)
			}

			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{
						ScanID:     "scan-456",
						ScanStatus: testStatusCompleted,
						TenantID:   "tenant-123",
					},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		status, err := client.GetIngestStatus(context.Background(), "tenant-123", "scan-456")

		if err != nil {
			t.Fatalf("GetIngestStatus failed: %v", err)
		}
		if len(status.Data) != 1 {
			t.Fatalf("Expected 1 status data, got %d", len(status.Data))
		}
		if status.Data[0].ScanStatus != testStatusCompleted {
			t.Errorf("Expected status %s, got %s", testStatusCompleted, status.Data[0].ScanStatus)
		}
	})

	t.Run("status check error", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			testutil.ErrorResponse(w, http.StatusNotFound, "Scan not found")
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.GetIngestStatus(context.Background(), "tenant-123", "scan-456")

		if err == nil {
			t.Error("Expected error for failed status check")
		}
	})
}

func TestClient_FetchNormalizedResults(t *testing.T) {
	t.Run("successful fetch", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.URL.Path, "/api/v1/ingest/normalized-results") {
				t.Errorf("Unexpected path: %s", r.URL.Path)
			}

			limit := r.URL.Query().Get("limit")
			if limit != "100" {
				t.Errorf("Expected limit=100, got %s", limit)
			}

			nextCursor := "cursor-123"
			response := model.NormalizedResultsResponse{
				Data: model.NormalizedResultsData{
					TenantID: "tenant-123",
					ScanResults: []model.ScanResultData{
						{
							ScanID: "scan-456",
							Findings: []model.NormalizedFinding{
								{
									NormalizedTask: model.NormalizedTask{
										FindingID: "finding-1",
									},
								},
							},
						},
					},
				},
				Pagination: model.Pagination{
					NextCursor: &nextCursor,
					Limit:      100,
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		results, err := client.FetchNormalizedResults(context.Background(), "tenant-123", "scan-456", 100, "")

		if err != nil {
			t.Fatalf("FetchNormalizedResults failed: %v", err)
		}
		if len(results.Data.ScanResults) != 1 {
			t.Fatalf("Expected 1 scan result, got %d", len(results.Data.ScanResults))
		}
		if results.Pagination.NextCursor == nil || *results.Pagination.NextCursor != "cursor-123" {
			t.Error("Expected next cursor")
		}
	})

	t.Run("fetch with cursor", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			cursor := r.URL.Query().Get("cursor")
			if cursor != "existing-cursor" {
				t.Errorf("Expected cursor=existing-cursor, got %s", cursor)
			}

			response := model.NormalizedResultsResponse{
				Data: model.NormalizedResultsData{
					TenantID:    "tenant-123",
					ScanResults: []model.ScanResultData{},
				},
				Pagination: model.Pagination{
					NextCursor: nil,
					Limit:      100,
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.FetchNormalizedResults(context.Background(), "tenant-123", "scan-456", 100, "existing-cursor")

		if err != nil {
			t.Fatalf("FetchNormalizedResults failed: %v", err)
		}
	})
}

func TestClient_FetchAllNormalizedResults(t *testing.T) {
	t.Run("fetches all pages", func(t *testing.T) {
		callCount := 0
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			callCount++

			var response model.NormalizedResultsResponse
			if callCount == 1 {
				nextCursor := "cursor-2"
				response = model.NormalizedResultsResponse{
					Data: model.NormalizedResultsData{
						ScanResults: []model.ScanResultData{
							{
								Findings: []model.NormalizedFinding{
									{NormalizedTask: model.NormalizedTask{FindingID: "finding-1"}},
								},
							},
						},
					},
					Pagination: model.Pagination{NextCursor: &nextCursor},
				}
			} else {
				response = model.NormalizedResultsResponse{
					Data: model.NormalizedResultsData{
						ScanResults: []model.ScanResultData{
							{
								Findings: []model.NormalizedFinding{
									{NormalizedTask: model.NormalizedTask{FindingID: "finding-2"}},
								},
							},
						},
					},
					Pagination: model.Pagination{NextCursor: nil},
				}
			}

			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		findings, err := client.FetchAllNormalizedResults(context.Background(), "tenant-123", "scan-456", 100)

		if err != nil {
			t.Fatalf("FetchAllNormalizedResults failed: %v", err)
		}
		if len(findings) != 2 {
			t.Errorf("Expected 2 findings, got %d", len(findings))
		}
		if callCount != 2 {
			t.Errorf("Expected 2 API calls, got %d", callCount)
		}
	})

	// The two shapes the API returns for a completed scan with no findings,
	// both seen live on dev.
	results := func(entries ...model.ScanResultData) model.NormalizedResultsResponse {
		return model.NormalizedResultsResponse{Data: model.NormalizedResultsData{ScanResults: entries}}
	}
	tests := []struct {
		name    string
		pages   []model.NormalizedResultsResponse
		wantErr bool
	}{
		{
			name:  "a clean scan has an entry with no findings",
			pages: []model.NormalizedResultsResponse{results(model.ScanResultData{ScanID: "scan-456", Findings: []model.NormalizedFinding{}})},
		},
		{
			name:    "no entry at all means the results are unavailable, not clean",
			pages:   []model.NormalizedResultsResponse{results()},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				testutil.JSONResponse(t, w, http.StatusOK, tt.pages[0])
			})
			httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
			client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}

			findings, err := client.FetchAllNormalizedResults(context.Background(), "tenant-123", "scan-456", 100)
			if tt.wantErr {
				if !errors.Is(err, ErrNoScanResults) {
					t.Fatalf("err = %v, want ErrNoScanResults", err)
				}
				if !strings.Contains(err.Error(), "scan-456") {
					t.Errorf("the error should name the scan: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("FetchAllNormalizedResults failed: %v", err)
			}
			if len(findings) != 0 {
				t.Errorf("got %d findings, want 0", len(findings))
			}
		})
	}
}

func TestFormatBytes(t *testing.T) {
	tests := []struct {
		name     string
		bytes    int64
		expected string
	}{
		{"zero bytes", 0, "0B"},
		{"bytes", 500, "500B"},
		{"kilobytes", 1024, "1.0KiB"},
		{"megabytes", 1024 * 1024, "1.0MiB"},
		{"gigabytes", 1024 * 1024 * 1024, "1.0GiB"},
		{"mixed", 1536 * 1024, "1.5MiB"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := formatBytes(tt.bytes)
			if result != tt.expected {
				t.Errorf("formatBytes(%d) = %s, want %s", tt.bytes, result, tt.expected)
			}
		})
	}
}

func TestClient_GetScanResult(t *testing.T) {
	t.Run("successful get", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(r.URL.Path, "/scans/"+testScanID) {
				t.Errorf("Unexpected path: %s", r.URL.Path)
			}

			response := model.ScanResult{
				ScanID: testScanID,
				Status: statusCompletedLower,
				Findings: []model.Finding{
					{ID: "finding-1", Severity: model.SeverityHigh},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.GetScanResult(context.Background(), testScanID)

		if err != nil {
			t.Fatalf("GetScanResult failed: %v", err)
		}
		if result.ScanID != testScanID {
			t.Errorf("Expected scan ID %q, got %s", testScanID, result.ScanID)
		}
		if result.Status != statusCompletedLower {
			t.Errorf("Expected status '%s', got %s", statusCompletedLower, result.Status)
		}
	})
}

// TestClient_StartIngest_DebugLogsProjectFields: --debug shows whether a scan
// was sent with a project, which is what a backend integration needs to see.
// Not parallel: it captures the process-wide stderr.
func TestClient_StartIngest_DebugLogsProjectFields(t *testing.T) {
	srv, _ := newIngestFlowServer(t)
	httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
	uploadClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second, DisableRetry: true})
	// The mock only checks that an Authorization header is present, so any
	// placeholder value works; none is hard-coded.
	client, err := NewClient(srv.URL, testutil.NewTestAuthProvider(t.Name()), true, time.Minute,
		WithHTTPClient(httpClient), WithUploadHTTPClient(uploadClient), WithAllowLocalURLs(true))
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	ingest := func(projectID, trigger string) string {
		return testutil.CaptureStderr(t, func() {
			if _, err := client.StartIngest(context.Background(), IngestOptions{
				TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
				Data: bytes.NewReader([]byte("test")), Size: 4,
				ProjectID: projectID, Trigger: trigger,
			}); err != nil {
				t.Errorf("StartIngest failed: %v", err)
			}
		})
	}

	if out := ingest("p_123", "cli_ci"); !strings.Contains(out, "[DEBUG] /ingest/scan scan_id="+testScanID+" project_id=p_123 trigger=cli_ci") {
		t.Errorf("debug output should name the project fields, got:\n%s", out)
	}
	if out := ingest("", ""); strings.Contains(out, "project_id=") {
		t.Errorf("an unpublished scan should log no project fields, got:\n%s", out)
	}
}

// newFastRetryIngestClient is newIngestFlowClient with retries that wait
// milliseconds, not seconds.
func newFastRetryIngestClient(t *testing.T, baseURL string) *Client {
	t.Helper()
	httpClient := httpclient.NewClient(httpclient.Config{
		Timeout: 5 * time.Second, RetryWaitMin: 5 * time.Millisecond, RetryWaitMax: 20 * time.Millisecond,
	})
	uploadClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second, DisableRetry: true})
	c, err := NewClient(baseURL, testutil.NewTestAuthProvider("token123"), false, time.Minute,
		WithHTTPClient(httpClient), WithUploadHTTPClient(uploadClient), WithAllowLocalURLs(true))
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	return c
}

// scanAnswers serves /ingest/scan the answers given, one a call, and the last
// one for every call after them.
func scanAnswers(answers ...http.HandlerFunc) func(http.ResponseWriter, *http.Request) {
	var mu sync.Mutex
	calls := 0
	return func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		answer := answers[min(calls, len(answers)-1)]
		calls++
		mu.Unlock()
		answer(w, r)
	}
}

func jsonAnswer(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// dropConnection answers nothing: the connection closes under the request,
// as when an answer is lost on the way.
func dropConnection(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack failed: %v", err)
			return
		}
		_ = conn.Close()
	}
}

const alreadyInitiated = `{"detail":"Scan ` + testScanID + ` is already in status INITIATED; /ingest/scan can only be called on a PENDING_UPLOAD scan."}`

func TestClient_StartIngest_RetryAfterTheScanStarted(t *testing.T) {
	t.Parallel()
	ingest := func(t *testing.T, answer func(http.ResponseWriter, *http.Request)) (int, error) {
		t.Helper()
		srv, state := newIngestFlowServer(t)
		state.overrideScan = answer
		_, err := newFastRetryIngestClient(t, srv.URL).StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		})
		state.mu.Lock()
		defer state.mu.Unlock()
		return state.scanCalls, err
	}

	t.Run("a 5xx after the scan started is the error, not the retry's 409", func(t *testing.T) {
		t.Parallel()
		calls, err := ingest(t, scanAnswers(
			jsonAnswer(http.StatusInternalServerError, `{"detail":"Failed to dispatch the scan"}`),
			jsonAnswer(http.StatusConflict, alreadyInitiated),
		))
		if err == nil {
			t.Fatal("expected an error")
		}
		if calls != 2 {
			t.Errorf("/scan calls = %d, want 2 (the 500, then the refused retry)", calls)
		}
		// The server's body comes last, where the error output reads its detail.
		want := `failed to trigger scan: /scan returned 500 Internal Server Error after starting the scan ` +
			`(a retry found it already started): {"detail":"Failed to dispatch the scan"}`
		if !strings.HasSuffix(err.Error(), want) {
			t.Errorf("error = %q, want it to end with %q", err, want)
		}
		if strings.Contains(err.Error(), "409") {
			t.Errorf("the retry's 409 should not be the error: %v", err)
		}
	})

	t.Run("an answer lost after the scan started says it may still run", func(t *testing.T) {
		t.Parallel()
		calls, err := ingest(t, scanAnswers(dropConnection(t), jsonAnswer(http.StatusConflict, alreadyInitiated)))
		if err == nil {
			t.Fatal("expected an error")
		}
		if calls != 2 {
			t.Errorf("/scan calls = %d, want 2", calls)
		}
		if !strings.Contains(err.Error(), "failed to call /scan: ") ||
			!strings.HasSuffix(err.Error(), "; a retry found the scan already started, so it may still run") {
			t.Errorf("error = %v", err)
		}
	})

	t.Run("a race lost to the earlier attempt reads the same", func(t *testing.T) {
		t.Parallel()
		_, err := ingest(t, scanAnswers(
			jsonAnswer(http.StatusBadGateway, `{"detail":"upstream"}`),
			jsonAnswer(http.StatusConflict, `{"detail":"Scan status changed concurrently; please re-check status."}`),
		))
		if err == nil || !strings.Contains(err.Error(), "/scan returned 502 Bad Gateway after starting the scan") {
			t.Errorf("error = %v", err)
		}
	})

	t.Run("a 5xx before the scan started is retried as before", func(t *testing.T) {
		t.Parallel()
		ok, _ := json.Marshal(model.IngestUploadResponse{ScanID: testScanID, ScanStatus: "INITIATED"})
		calls, err := ingest(t, scanAnswers(
			jsonAnswer(http.StatusInternalServerError, `{"detail":"Failed to verify upload in S3."}`),
			jsonAnswer(http.StatusOK, string(ok)),
		))
		if err != nil {
			t.Fatalf("a retry the server took should succeed: %v", err)
		}
		if calls != 2 {
			t.Errorf("/scan calls = %d, want 2", calls)
		}
	})

	t.Run("a 409 for a missing upload stays the error after a 5xx", func(t *testing.T) {
		t.Parallel()
		_, err := ingest(t, scanAnswers(
			jsonAnswer(http.StatusInternalServerError, `{"detail":"Failed to verify upload in S3."}`),
			jsonAnswer(http.StatusConflict, `{"detail":"Upload not found in S3. Please complete the upload using the presigned URL and retry /ingest/scan."}`),
		))
		if err == nil || !strings.Contains(err.Error(), "/scan returned 409 Conflict") ||
			!strings.Contains(err.Error(), "Upload not found in S3") {
			t.Errorf("error = %v", err)
		}
	})

	t.Run("a first answer of already started is its own 409", func(t *testing.T) {
		t.Parallel()
		calls, err := ingest(t, jsonAnswer(http.StatusConflict, alreadyInitiated))
		if err == nil || !strings.Contains(err.Error(), "/scan returned 409 Conflict: "+alreadyInitiated) {
			t.Errorf("error = %v", err)
		}
		if calls != 1 {
			t.Errorf("/scan calls = %d, want 1: a 409 is not retried", calls)
		}
	})
}

func TestClient_StartIngest_ProjectScanRefusal(t *testing.T) {
	t.Parallel()
	const refusal = `{"detail":{"code":"invalid_project_scan","message":"branch must be a name git check-ref-format --branch accepts"}}`
	ingest := func(t *testing.T, projectID, body string) error {
		t.Helper()
		srv, state := newIngestFlowServer(t)
		state.overrideScan = jsonAnswer(http.StatusUnprocessableEntity, body)
		opts := IngestOptions{
			TenantID: "tenant-456", ArtifactType: "repo", Filename: "test.tar.gz",
			Data: bytes.NewReader([]byte("test")), Size: 4,
		}
		if projectID != "" {
			opts.ProjectID, opts.Trigger, opts.Branch = projectID, "cli_ci", "feature/x"
		}
		_, err := newIngestFlowClient(t, srv.URL).StartIngest(context.Background(), opts)
		return err
	}

	t.Run("is read from detail for a published scan", func(t *testing.T) {
		t.Parallel()
		err := ingest(t, "p_6512a0000000000000000a01", refusal)
		want := "failed to trigger scan: the server refused to record the scan as a run of its project: " +
			"branch must be a name git check-ref-format --branch accepts (invalid_project_scan)"
		if err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("error = %v, want it to end with %q", err, want)
		}
	})

	t.Run("strips control characters from the server's message", func(t *testing.T) {
		t.Parallel()
		err := ingest(t, "p_6512a0000000000000000a01",
			`{"detail":{"code":"invalid_project_scan","message":"bad\u001b[31m branch"}}`)
		if err == nil || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "bad[31m branch") {
			t.Errorf("error = %q", err)
		}
	})

	t.Run("another 422 keeps the raw answer", func(t *testing.T) {
		t.Parallel()
		body := `{"detail":{"code":"something_else","message":"no"}}`
		err := ingest(t, "p_6512a0000000000000000a01", body)
		if err == nil || !strings.Contains(err.Error(), "/scan returned 422 Unprocessable Entity: "+body) {
			t.Errorf("error = %v", err)
		}
	})

	t.Run("a scan that names no project keeps the raw answer", func(t *testing.T) {
		t.Parallel()
		err := ingest(t, "", refusal)
		if err == nil || !strings.Contains(err.Error(), "/scan returned 422 Unprocessable Entity") {
			t.Errorf("error = %v", err)
		}
	})
}

func TestClient_DebugModeRedactsPresignedURLs(t *testing.T) {
	// The results API hands back presigned S3 URLs carrying a signature and a
	// session token (seen on dev); --debug output can land in a CI log, so the
	// dump must not let a reader fetch the results.
	const signature, token = "EXAMPLEsignature%3D", "EXAMPLEsessiontoken%2F%2F" // #nosec G101 -- synthetic test fixture, not a credential
	server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		testutil.JSONResponse(t, w, http.StatusOK, ArtifactScanResultsResponse{
			ScanStatus: "COMPLETED",
			Results: map[string]string{
				"all_results": "https://bucket.s3.amazonaws.com/ingest/t/s/results/x.json?AWSAccessKeyId=EXAMPLEACCESSKEYID&Signature=" + signature + "&x-amz-security-token=" + token + "&Expires=1794561080",
			},
		})
	})
	httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
	client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), true, 0, WithHTTPClient(httpClient))
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	var results *ArtifactScanResultsResponse
	stderr := testutil.CaptureStderr(t, func() {
		results, err = client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")
	})
	if err != nil {
		t.Fatalf("FetchArtifactScanResults failed: %v", err)
	}
	if !strings.Contains(stderr, "Artifact Scan Results API Response") {
		t.Fatalf("expected a debug dump, got:\n%s", stderr)
	}
	for _, leaked := range []string{signature, token, "EXAMPLEACCESSKEYID"} {
		if strings.Contains(stderr, leaked) {
			t.Errorf("debug output leaks %q:\n%s", leaked, stderr)
		}
	}
	if !strings.Contains(stderr, "Signature=REDACTED") {
		t.Errorf("debug output should show the redacted parameter:\n%s", stderr)
	}
	// Only the dump is redacted: the URL the CLI downloads from is intact.
	if !strings.Contains(results.Results["all_results"], signature) {
		t.Error("the parsed URL must keep its signature")
	}
}

func TestClient_DebugMode(t *testing.T) {
	t.Run("debug mode prints response", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.NormalizedResultsResponse{
				Data: model.NormalizedResultsData{
					TenantID:    "tenant-123",
					ScanResults: []model.ScanResultData{},
				},
				Pagination: model.Pagination{Limit: 100},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), true, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.FetchNormalizedResults(context.Background(), "tenant-123", "scan-456", 100, "")

		if err != nil {
			t.Fatalf("FetchNormalizedResults failed: %v", err)
		}
	})
}

func TestPartialScanners(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		body         string
		wantScanners []string
		wantPartial  bool
	}{
		{name: "an older server sends neither field", body: `{"scan_status":"COMPLETED","results":{}}`},
		{name: "a whole scan", body: `{"scan_status":"COMPLETED","results":{},"partial":false,"failed_scanners":[]}`},
		{name: "names without partial are not a partial scan",
			body: `{"scan_status":"COMPLETED","results":{},"failed_scanners":["appsec-v2"]}`},
		{name: "a partial scan names its failed scanners",
			body:         `{"scan_status":"COMPLETED","results":{},"partial":true,"failed_scanners":["appsec-v2","opengrep"]}`,
			wantScanners: []string{"appsec-v2", "opengrep"}, wantPartial: true},
		{name: "a partial scan can name none",
			body: `{"scan_status":"COMPLETED","results":{},"partial":true,"failed_scanners":[]}`, wantPartial: true},
		{name: "a partial scan without the list", body: `{"scan_status":"COMPLETED","results":{},"partial":true}`, wantPartial: true},
		{name: "control characters are stripped and empty names dropped",
			body:         `{"scan_status":"COMPLETED","results":{},"partial":true,"failed_scanners":["appsec\u001b[2J-v2\u0007",""," ","\u009b"]}`,
			wantScanners: []string{"appsec[2J-v2"}, wantPartial: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var r ArtifactScanResultsResponse
			if err := json.Unmarshal([]byte(tt.body), &r); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			scanners, partial := r.PartialScanners()
			if partial != tt.wantPartial || !reflect.DeepEqual(scanners, tt.wantScanners) {
				t.Errorf("PartialScanners() = %q, %v; want %q, %v", scanners, partial, tt.wantScanners, tt.wantPartial)
			}
		})
	}

	t.Run("nil results are not partial", func(t *testing.T) {
		t.Parallel()
		var r *ArtifactScanResultsResponse
		if scanners, partial := r.PartialScanners(); partial || scanners != nil {
			t.Errorf("PartialScanners() = %q, %v; want nil, false", scanners, partial)
		}
	})
}

func TestClient_FetchArtifactScanResults(t *testing.T) {
	t.Run("successful fetch with SBOM and VEX URLs", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != testMethodGET {
				t.Errorf("Expected %s, got %s", testMethodGET, r.Method)
			}
			if !strings.Contains(r.URL.Path, "/api/v1/ingest/results") {
				t.Errorf("Unexpected path: %s", r.URL.Path)
			}

			tenantID := r.URL.Query().Get("tenant_id")
			scanID := r.URL.Query().Get("scan_id")
			if tenantID != "tenant-123" || scanID != "scan-456" {
				t.Errorf("Unexpected query params: tenant_id=%s, scan_id=%s", tenantID, scanID)
			}

			if !strings.HasPrefix(r.Header.Get("Authorization"), "Basic ") {
				t.Error("Missing or invalid Authorization header")
			}

			response := ArtifactScanResultsResponse{
				ScanStatus: testStatusCompleted,
				Results: map[string]string{
					"sbom_results": "https://s3.example.com/sbom.json",
					"vex_results":  "https://s3.example.com/vex.json",
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")

		if err != nil {
			t.Fatalf("FetchArtifactScanResults failed: %v", err)
		}
		if result == nil {
			t.Fatal("Expected result, got nil")
		}
		if result.ScanStatus != testStatusCompleted {
			t.Errorf("Expected status %s, got %s", testStatusCompleted, result.ScanStatus)
		}
		if result.Results["sbom_results"] != "https://s3.example.com/sbom.json" {
			t.Errorf("Expected SBOM URL, got %s", result.Results["sbom_results"])
		}
		if result.Results["vex_results"] != "https://s3.example.com/vex.json" {
			t.Errorf("Expected VEX URL, got %s", result.Results["vex_results"])
		}
	})

	t.Run("parses error and skip_reason fields", func(t *testing.T) {
		const wantError = "appsec-v2: Post-prune file count (6203) exceeds threshold (5000)"
		const wantSkipReason = "Repository too large for AI-based scanning (6203 files exceeds the 5000-file limit)."

		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			testutil.JSONResponse(t, w, http.StatusOK, map[string]any{
				"scan_status": "SKIPPED",
				"results":     map[string]string{},
				"error":       wantError,
				"skip_reason": wantSkipReason,
			})
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")
		if err != nil {
			t.Fatalf("FetchArtifactScanResults failed: %v", err)
		}
		if result == nil {
			t.Fatal("Expected result, got nil")
		}
		if result.Error == nil || *result.Error != wantError {
			t.Errorf("Error = %v, want %q", result.Error, wantError)
		}
		if result.SkipReason == nil || *result.SkipReason != wantSkipReason {
			t.Errorf("SkipReason = %v, want %q", result.SkipReason, wantSkipReason)
		}
	})

	t.Run("error and skip_reason are nil when absent", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := ArtifactScanResultsResponse{ScanStatus: testStatusCompleted}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")
		if err != nil {
			t.Fatalf("FetchArtifactScanResults failed: %v", err)
		}
		if result.Error != nil {
			t.Errorf("Error = %v, want nil", *result.Error)
		}
		if result.SkipReason != nil {
			t.Errorf("SkipReason = %v, want nil", *result.SkipReason)
		}
		if result.Partial || result.FailedScanners != nil {
			t.Errorf("Partial = %v, FailedScanners = %v; want an older server's whole scan", result.Partial, result.FailedScanners)
		}
	})

	t.Run("decodes partial and failed_scanners", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"scan_status":"COMPLETED","results":{},"skip_reason":null,` +
				`"partial":true,"failed_scanners":["appsec-v2"]}`))
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		result, err := client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")
		if err != nil {
			t.Fatalf("FetchArtifactScanResults failed: %v", err)
		}
		if !result.Partial || !reflect.DeepEqual(result.FailedScanners, []string{"appsec-v2"}) {
			t.Errorf("Partial = %v, FailedScanners = %v; want appsec-v2 failed", result.Partial, result.FailedScanners)
		}
	})

	t.Run("decodes bom_summary beside results", func(t *testing.T) {
		// The shape GET /api/v1/ingest/results returns, cut to the fields
		// that matter here.
		const body = `{"scan_status":"COMPLETED","results":{"aibom_cdx16_results":"https://bucket.s3.amazonaws.com/a"},` +
			`"bom_summary":{"schema_version":1,"spec_version":"1.7","validation":"passed","types":{` +
			`"aibom":{"status":"generated","components":4,"formats":["cyclonedx-1.7","cyclonedx-1.6"],"validation":"passed"},` +
			`"cbom":{"status":"too_large","validation":"passed"}},"repairs":0,"drops":0,"failed_tools":[],"tools":[]},` +
			`"skip_reason":null}`
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		result, err := client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")
		if err != nil {
			t.Fatalf("FetchArtifactScanResults failed: %v", err)
		}
		aibom, ok := result.BOMSummary.TypeStatus("aibom")
		if !ok || aibom.Status != BOMStatusGenerated || len(aibom.Formats) != 2 || aibom.Formats[1] != "cyclonedx-1.6" {
			t.Errorf("aibom = %+v (listed %v), want generated with two formats", aibom, ok)
		}
		cbom, ok := result.BOMSummary.TypeStatus("cbom")
		if !ok || cbom.Status != BOMStatusTooLarge || cbom.Formats != nil {
			t.Errorf("cbom = %+v (listed %v), want too_large without formats", cbom, ok)
		}
		if _, ok := result.BOMSummary.TypeStatus("sbom"); ok {
			t.Error("sbom should not be listed")
		}
	})

	t.Run("bom_summary is nil when absent", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			testutil.JSONResponse(t, w, http.StatusOK, map[string]any{"scan_status": testStatusCompleted, "results": map[string]string{}})
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}
		result, err := client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")
		if err != nil {
			t.Fatalf("FetchArtifactScanResults failed: %v", err)
		}
		if result.BOMSummary != nil {
			t.Errorf("BOMSummary = %+v, want nil", result.BOMSummary)
		}
		if _, ok := result.BOMSummary.TypeStatus("aibom"); ok {
			t.Error("a nil summary lists no type")
		}
	})

	t.Run("returns nil for 404", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")

		if err != nil {
			t.Fatalf("Expected no error for 404, got: %v", err)
		}
		if result != nil {
			t.Error("Expected nil result for 404")
		}
	})

	t.Run("returns error for server error", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			testutil.ErrorResponse(w, http.StatusInternalServerError, "Internal error")
		})

		// DisableRetry: this subtest only checks that a persistent 500 surfaces as
		// an error, not retry behavior — without it, the client's default 3-retry
		// exponential backoff (up to 30s MaxElapsedTime) makes this test slow.
		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second, DisableRetry: true})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.FetchArtifactScanResults(context.Background(), "tenant-123", "scan-456")

		if err == nil {
			t.Error("Expected error for server error response")
		}
	})
}

func TestClient_DownloadFromPresignedURL(t *testing.T) {
	t.Run("successful download", func(t *testing.T) {
		expectedContent := []byte(`{"sbom": "data", "components": []}`)
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != testMethodGET {
				t.Errorf("Expected %s, got %s", testMethodGET, r.Method)
			}
			// Pre-signed URLs should NOT have authorization headers
			if r.Header.Get("Authorization") != "" {
				t.Error("Should not send auth header to presigned URL")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(expectedContent)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0,
			WithHTTPClient(httpClient), WithAllowLocalURLs(true))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		data, err := client.DownloadFromPresignedURL(context.Background(), server.URL)

		if err != nil {
			t.Fatalf("DownloadFromPresignedURL failed: %v", err)
		}
		if string(data) != string(expectedContent) {
			t.Errorf("Expected %s, got %s", expectedContent, data)
		}
	})

	t.Run("handles download error", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0,
			WithHTTPClient(httpClient), WithAllowLocalURLs(true))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.DownloadFromPresignedURL(context.Background(), server.URL)

		if err == nil {
			t.Error("Expected error for forbidden response")
		}
	})

	t.Run("rejects a declared size over the cap before reading", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", strconv.FormatInt(MaxDownloadSize+1, 10))
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0,
			WithHTTPClient(httpClient), WithAllowLocalURLs(true))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.DownloadFromPresignedURL(context.Background(), server.URL)
		if err == nil || !strings.Contains(err.Error(), "download exceeds maximum allowed size") {
			t.Fatalf("error = %v, want the size cap error", err)
		}
	})

	t.Run("non-200 returns DownloadStatusError", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0,
			WithHTTPClient(httpClient), WithAllowLocalURLs(true))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.DownloadFromPresignedURL(context.Background(), server.URL)
		var statusErr *DownloadStatusError
		if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusForbidden {
			t.Fatalf("error = %v, want a DownloadStatusError with 403", err)
		}
		if err.Error() != "download failed with status 403" {
			t.Errorf("message = %q, want the existing wording", err.Error())
		}
	})

	t.Run("respects context cancellation", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(500 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data"))
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0,
			WithHTTPClient(httpClient), WithAllowLocalURLs(true))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		_, err = client.DownloadFromPresignedURL(ctx, server.URL)

		if err == nil {
			t.Error("Expected timeout error")
		}
	})

	t.Run("rejects non-S3 URLs", func(t *testing.T) {
		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.DownloadFromPresignedURL(context.Background(), "https://malicious.example.com/file")

		if err == nil {
			t.Error("Expected error for non-S3 URL")
		}
		if !strings.Contains(err.Error(), "not a recognized S3 endpoint") {
			t.Errorf("Expected S3 endpoint error, got: %v", err)
		}
	})
}

func TestValidatePresignedURL(t *testing.T) {
	// Create clients for testing - one with localhost allowed, one without
	clientWithLocalhost, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0, WithAllowLocalURLs(true))
	if err != nil {
		t.Fatalf("Failed to create client with localhost: %v", err)
	}
	clientWithoutLocalhost, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 0)
	if err != nil {
		t.Fatalf("Failed to create client without localhost: %v", err)
	}

	t.Run("valid S3 URLs with HTTPS", func(t *testing.T) {
		validS3URLs := []struct {
			name string
			url  string
		}{
			{"S3 bucket URL legacy", "https://mybucket.s3.amazonaws.com/file.json"},
			{"S3 bucket URL with region", "https://mybucket.s3.us-east-1.amazonaws.com/file.json"},
			{"S3 path-style URL", "https://s3.us-west-2.amazonaws.com/mybucket/file.json"},
		}
		for _, tt := range validS3URLs {
			t.Run(tt.name, func(t *testing.T) {
				// S3 URLs should work regardless of localhost setting
				if err := clientWithoutLocalhost.ValidatePresignedURL(tt.url); err != nil {
					t.Errorf("Unexpected error for URL %q: %v", tt.url, err)
				}
			})
		}
	})

	t.Run("localhost URLs require opt-in", func(t *testing.T) {
		localhostURLs := []struct {
			name string
			url  string
		}{
			{"localhost HTTP", "http://localhost:8080/file"},
			{"localhost HTTPS", "https://localhost/file"},
			{"127.0.0.1", "http://127.0.0.1:9000/file"},
			// IPv6 loopback in its short and fully-expanded forms. Both must
			// follow the same opt-in/opt-out rules — a string compare against
			// "::1" alone would let "0:0:0:0:0:0:0:1" through and bypass the
			// gate on the no-opt-in path.
			{"::1", "http://[::1]:9000/file"},
			{"IPv6 loopback expanded", "http://[0:0:0:0:0:0:0:1]:9000/file"},
		}
		for _, tt := range localhostURLs {
			t.Run(tt.name+" allowed", func(t *testing.T) {
				if err := clientWithLocalhost.ValidatePresignedURL(tt.url); err != nil {
					t.Errorf("Expected localhost URL %q to be allowed with opt-in: %v", tt.url, err)
				}
			})
			t.Run(tt.name+" rejected by default", func(t *testing.T) {
				if err := clientWithoutLocalhost.ValidatePresignedURL(tt.url); err == nil {
					t.Errorf("Expected localhost URL %q to be rejected without opt-in", tt.url)
				}
			})
		}
	})

	t.Run("HTTP URLs rejected for non-localhost", func(t *testing.T) {
		httpURLs := []struct {
			name string
			url  string
		}{
			{"S3 over HTTP", "http://mybucket.s3.amazonaws.com/file.json"},
			{"internal service URL", "http://internal.company.local/admin"},
			{"cloud metadata URL", "http://169.254.169.254/latest/meta-data/"},
		}
		for _, tt := range httpURLs {
			t.Run(tt.name, func(t *testing.T) {
				// HTTP URLs should be rejected to protect presigned URL signatures
				if err := clientWithLocalhost.ValidatePresignedURL(tt.url); err == nil {
					t.Errorf("Expected HTTP URL %q to be rejected", tt.url)
				}
			})
		}
	})

	t.Run("invalid URLs always rejected", func(t *testing.T) {
		invalidURLs := []struct {
			name string
			url  string
		}{
			{"non-S3 AWS URL", "https://ec2.amazonaws.com/metadata"},
			{"arbitrary external URL", "https://malicious.example.com/steal-data"},
			{"kubernetes API", "https://kubernetes.default.svc/api/v1/secrets"},
			{"empty URL", ""},
			{"malformed URL", "://invalid"},
		}
		for _, tt := range invalidURLs {
			t.Run(tt.name, func(t *testing.T) {
				// Invalid URLs should fail regardless of localhost setting
				if err := clientWithLocalhost.ValidatePresignedURL(tt.url); err == nil {
					t.Errorf("Expected error for URL %q, got none", tt.url)
				}
			})
		}
	})

	// Regression: the base-host shortcut inside the allowLocalURLs branch
	// must only fire when the API base URL is itself loopback. Even with
	// allowLocalURLs=true, a non-loopback base URL must NOT cause presigned
	// URLs whose host equals the API host to bypass the S3 allowlist.
	t.Run("allowLocalURLs does not short-circuit non-loopback base URL", func(t *testing.T) {
		// clientWithLocalhost above has baseURL https://api.example.com.
		// A presigned URL pointing at the same host must still be rejected
		// because api.example.com is not in the S3 allowlist.
		hijackedURL := "https://api.example.com/secret/admin"
		if err := clientWithLocalhost.ValidatePresignedURL(hijackedURL); err == nil {
			t.Errorf("Expected URL %q to be rejected even with allowLocalURLs=true on a non-loopback base URL", hijackedURL)
		}

		// Sanity: when the base URL is loopback, the same shortcut should
		// still allow presigned URLs that target the loopback API host.
		loopbackClient, err := NewClient("http://127.0.0.1:8080", testutil.NewTestAuthProvider("token123"), false, 0, WithAllowLocalURLs(true))
		if err != nil {
			t.Fatalf("Failed to create loopback client: %v", err)
		}
		if err := loopbackClient.ValidatePresignedURL("http://127.0.0.1:8080/fake-s3/upload"); err != nil {
			t.Errorf("Expected loopback presigned URL to be allowed against loopback base URL: %v", err)
		}
	})
}

func TestClient_StartIngest_SizeLimit(t *testing.T) {
	t.Run("rejects upload exceeding client-side max size", func(t *testing.T) {
		// Client-side cap (MaxUploadSize) trips before any HTTP call.
		client, err := NewClient("https://api.example.com", testutil.NewTestAuthProvider("token123"), false, 1*time.Minute)
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.StartIngest(context.Background(), IngestOptions{
			TenantID: "tenant-456", ArtifactType: "image", Filename: "test.tar",
			Data: bytes.NewReader([]byte("test")), Size: MaxUploadSize + 1,
		})
		if err == nil {
			t.Fatal("Expected error for oversized upload")
		}
		if !strings.Contains(err.Error(), "exceeds maximum allowed") {
			t.Errorf("Expected size limit error, got: %v", err)
		}
	})
}

func TestClient_WaitForIngest(t *testing.T) {
	t.Run("successful completion", func(t *testing.T) {
		callCount := 0
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			callCount++
			var status string
			if callCount < 2 {
				status = "PROCESSING"
			} else {
				status = testStatusCompleted
			}
			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{
						ScanID:     "scan-123",
						ScanStatus: status,
						TenantID:   "tenant-456",
					},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 10*time.Millisecond, 5*time.Second, nil)

		if err != nil {
			t.Fatalf("WaitForIngest failed: %v", err)
		}
		if result.ScanStatus != testStatusCompleted {
			t.Errorf("Expected status %s, got %s", testStatusCompleted, result.ScanStatus)
		}
		if callCount < 2 {
			t.Errorf("Expected at least 2 calls, got %d", callCount)
		}
	})

	t.Run("handles FAILED status with error", func(t *testing.T) {
		errorMsg := "Scan processing failed"
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{
						ScanID:     "scan-123",
						ScanStatus: "FAILED",
						TenantID:   "tenant-456",
						LastError:  &errorMsg,
					},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 10*time.Millisecond, 5*time.Second, nil)

		if err == nil {
			t.Fatal("Expected error for FAILED status")
		}
		if !strings.Contains(err.Error(), "scan failed") {
			t.Errorf("Expected 'scan failed' error, got: %v", err)
		}
	})

	t.Run("handles FAILED status without error message", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{
						ScanID:     "scan-123",
						ScanStatus: "FAILED",
						TenantID:   "tenant-456",
						LastError:  nil,
					},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 10*time.Millisecond, 5*time.Second, nil)

		// FAILED status should always return an error, even without LastError
		if err == nil {
			t.Fatal("Expected error for FAILED status without error message")
		}
		if !strings.Contains(err.Error(), "scan failed with no error message") {
			t.Errorf("Expected 'scan failed with no error message' error, got: %v", err)
		}
	})

	// A stopped scan never completes: the wait ends at once instead of polling
	// until the scan timeout.
	t.Run("ends the wait on STOPPED", func(t *testing.T) {
		reason := "Cancelled by an administrator\x1b[2J"
		for _, lastError := range []*string{nil, &reason} {
			server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				testutil.JSONResponse(t, w, http.StatusOK, model.IngestStatusResponse{Data: []model.IngestStatusData{
					{ScanID: "scan-123", ScanStatus: "STOPPED", TenantID: "tenant-456", LastError: lastError},
				}})
			})
			httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
			// armis:ignore cwe:798 reason:test fixture literal for the local test server, not a real credential; the same placeholder token as every test in this file
			client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}

			started := time.Now()
			_, err = client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 10*time.Millisecond, 3*time.Second, nil)
			if err == nil || !strings.Contains(err.Error(), "scan was stopped before it completed") {
				t.Fatalf("err = %v, want the scan stopped", err)
			}
			if time.Since(started) > 2*time.Second {
				t.Errorf("the wait took %v: a STOPPED scan must end it at once", time.Since(started))
			}
			if lastError != nil && (!strings.Contains(err.Error(), "Cancelled by an administrator") || strings.Contains(err.Error(), "\x1b")) {
				t.Errorf("err = %q, want the server's reason, without control characters", err)
			}
		}
	})

	t.Run("timeout after deadline", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{
						ScanID:     "scan-123",
						ScanStatus: "PROCESSING",
						TenantID:   "tenant-456",
					},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 10*time.Millisecond, 50*time.Millisecond, nil)

		if err == nil {
			t.Fatal("Expected timeout error")
		}
		// Error can be "timed out" or "context deadline exceeded"
		if !strings.Contains(err.Error(), "timed out") && !strings.Contains(err.Error(), "deadline exceeded") {
			t.Errorf("Expected timeout error, got: %v", err)
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{
						ScanID:     "scan-123",
						ScanStatus: "PROCESSING",
						TenantID:   "tenant-456",
					},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(30 * time.Millisecond)
			cancel()
		}()

		_, err = client.WaitForIngest(ctx, "tenant-456", "scan-123", 10*time.Millisecond, 5*time.Second, nil)

		if err == nil {
			t.Fatal("Expected context cancellation error")
		}
	})

	t.Run("empty status data", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 10*time.Millisecond, 5*time.Second, nil)

		if err == nil {
			t.Fatal("Expected error for empty status data")
		}
		if !strings.Contains(err.Error(), "no status data") {
			t.Errorf("Expected 'no status data' error, got: %v", err)
		}
	})

	t.Run("status check error", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			testutil.ErrorResponse(w, http.StatusInternalServerError, "Server error")
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 500 * time.Millisecond})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		_, err = client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 10*time.Millisecond, 100*time.Millisecond, nil)

		if err == nil {
			t.Fatal("Expected error for failed status check")
		}
	})

	// A failed poll is not a failed scan (seen live on dev: one status call
	// outlived the client timeout and the scan then completed).
	pollTests := []struct {
		name      string
		failures  int // polls that fail before the scan reports COMPLETED
		failWith  int // HTTP status of a failing poll
		wantErr   bool
		wantPolls int32
	}{
		{name: "polls through a few transient failures", failures: 3, failWith: http.StatusServiceUnavailable, wantPolls: 4},
		{name: "polls through rate limiting", failures: 2, failWith: http.StatusTooManyRequests, wantPolls: 3},
		{name: "gives up after too many failures in a row", failures: 100, failWith: http.StatusBadGateway, wantErr: true, wantPolls: maxConsecutivePollErrors},
		{name: "fails at once on a client error", failures: 100, failWith: http.StatusUnauthorized, wantErr: true, wantPolls: 1},
	}
	for _, tt := range pollTests {
		t.Run(tt.name, func(t *testing.T) {
			var polls atomic.Int32
			server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				if int(polls.Add(1)) <= tt.failures {
					testutil.ErrorResponse(w, tt.failWith, "poll failed")
					return
				}
				testutil.JSONResponse(t, w, http.StatusOK, model.IngestStatusResponse{
					Data: []model.IngestStatusData{{ScanID: "scan-123", ScanStatus: "COMPLETED"}},
				})
			})
			// No transport retries, so each poll is one request.
			httpClient := httpclient.NewClient(httpclient.Config{Timeout: time.Second, DisableRetry: true})
			client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient)) // armis:ignore cwe:798 reason:test fixture literal, not a real credential; matches existing tests in this file
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}

			status, err := client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 5*time.Millisecond, 10*time.Second, nil)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got status %+v", status)
				}
			} else if err != nil || status == nil || status.ScanStatus != "COMPLETED" {
				t.Fatalf("WaitForIngest = %+v, %v; want COMPLETED", status, err)
			}
			if got := polls.Load(); got != tt.wantPolls {
				t.Errorf("polled %d times, want %d", got, tt.wantPolls)
			}
		})
	}

	t.Run("lowercase status handling", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{
						ScanID:     "scan-123",
						ScanStatus: statusCompletedLower,
						TenantID:   "tenant-456",
					},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.WaitForIngest(context.Background(), "tenant-456", "scan-123", 10*time.Millisecond, 5*time.Second, nil)

		if err != nil {
			t.Fatalf("WaitForIngest failed: %v", err)
		}
		if result == nil {
			t.Fatal("Expected non-nil result")
		}
	})

	t.Run("invokes status callback on each poll", func(t *testing.T) {
		callCount := 0
		var receivedStatuses []string
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			callCount++
			var status string
			switch {
			case callCount <= 1:
				status = "QUEUED"
			case callCount <= 2:
				status = "PROCESSING"
			default:
				status = testStatusCompleted
			}
			response := model.IngestStatusResponse{
				Data: []model.IngestStatusData{
					{ScanID: "scan-123", ScanStatus: status, TenantID: "tenant-456"},
				},
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.WaitForIngest(context.Background(), "tenant-456", "scan-123",
			10*time.Millisecond, 5*time.Second,
			func(status model.IngestStatusData) {
				receivedStatuses = append(receivedStatuses, status.ScanStatus)
			})

		if err != nil {
			t.Fatalf("WaitForIngest failed: %v", err)
		}
		if result.ScanStatus != testStatusCompleted {
			t.Errorf("Expected status %s, got %s", testStatusCompleted, result.ScanStatus)
		}
		if len(receivedStatuses) < 3 {
			t.Errorf("Expected at least 3 callback invocations, got %d", len(receivedStatuses))
		}
		if len(receivedStatuses) > 0 && receivedStatuses[0] != "QUEUED" {
			t.Errorf("Expected first status QUEUED, got %s", receivedStatuses[0])
		}
	})
}

func TestClient_WaitForScan(t *testing.T) {
	t.Run("polls until completed", func(t *testing.T) {
		callCount := 0
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			callCount++
			var status string
			if callCount < 2 {
				status = "processing"
			} else {
				status = statusCompletedLower
			}
			response := model.ScanResult{
				ScanID: "scan-123",
				Status: status,
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.WaitForScan(context.Background(), "scan-123", 10*time.Millisecond)

		if err != nil {
			t.Fatalf("WaitForScan failed: %v", err)
		}
		if result.Status != statusCompletedLower {
			t.Errorf("Expected status '%s', got %s", statusCompletedLower, result.Status)
		}
		if callCount < 2 {
			t.Errorf("Expected at least 2 calls, got %d", callCount)
		}
	})

	t.Run("returns on failed status", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.ScanResult{
				ScanID: "scan-123",
				Status: "failed",
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		result, err := client.WaitForScan(context.Background(), "scan-123", 10*time.Millisecond)

		if err != nil {
			t.Fatalf("WaitForScan failed: %v", err)
		}
		if result.Status != "failed" {
			t.Errorf("Expected status 'failed', got %s", result.Status)
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			response := model.ScanResult{
				ScanID: "scan-123",
				Status: "processing",
			}
			testutil.JSONResponse(t, w, http.StatusOK, response)
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 5 * time.Second})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(30 * time.Millisecond)
			cancel()
		}()

		_, err = client.WaitForScan(ctx, "scan-123", 10*time.Millisecond)

		if err == nil {
			t.Fatal("Expected context cancellation error")
		}
		// Error may be wrapped or direct
		if !strings.Contains(err.Error(), "canceled") {
			t.Errorf("Expected cancellation error, got: %v", err)
		}
	})

	t.Run("get scan result error", func(t *testing.T) {
		server := testutil.NewTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			testutil.ErrorResponse(w, http.StatusInternalServerError, "Server error")
		})

		httpClient := httpclient.NewClient(httpclient.Config{Timeout: 500 * time.Millisecond})
		client, err := NewClient(server.URL, testutil.NewTestAuthProvider("token123"), false, 0, WithHTTPClient(httpClient))
		if err != nil {
			t.Fatalf("NewClient failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_, err = client.WaitForScan(ctx, "scan-123", 10*time.Millisecond)

		if err == nil {
			t.Fatal("Expected error for failed get scan result")
		}
	})
}

func TestCopyWithContext(t *testing.T) {
	t.Parallel()

	t.Run("copies data successfully", func(t *testing.T) {
		t.Parallel()
		src := bytes.NewReader([]byte("hello world"))
		dst := &bytes.Buffer{}

		n, err := copyWithContext(context.Background(), dst, src)

		if err != nil {
			t.Fatalf("copyWithContext failed: %v", err)
		}
		if n != 11 {
			t.Errorf("Expected 11 bytes copied, got %d", n)
		}
		if dst.String() != "hello world" {
			t.Errorf("Expected 'hello world', got %q", dst.String())
		}
	})

	t.Run("respects context cancellation", func(t *testing.T) {
		t.Parallel()
		// Create a slow reader that yields data in chunks
		slowReader := &slowReader{
			data:       bytes.Repeat([]byte("x"), 10000),
			chunkSize:  100,
			chunkDelay: 10 * time.Millisecond,
		}
		dst := &bytes.Buffer{}

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		_, err := copyWithContext(ctx, dst, slowReader)

		if err == nil {
			t.Fatal("Expected context deadline error")
		}
		if err != context.DeadlineExceeded {
			t.Errorf("Expected DeadlineExceeded, got: %v", err)
		}
		// Should have copied some data before cancellation
		if dst.Len() == 0 {
			t.Error("Expected some data to be copied before cancellation")
		}
	})

	t.Run("handles reader error", func(t *testing.T) {
		t.Parallel()
		readErr := errors.New("read error")
		src := &failingReader{failAfter: 5, err: readErr}
		dst := &bytes.Buffer{}

		n, err := copyWithContext(context.Background(), dst, src)

		if err == nil {
			t.Fatal("Expected reader error")
		}
		if err != readErr {
			t.Errorf("Expected read error, got: %v", err)
		}
		if n != 5 {
			t.Errorf("Expected 5 bytes copied before error, got %d", n)
		}
	})
}

// slowReader is a test helper that reads data slowly to test context cancellation.
type slowReader struct {
	data       []byte
	pos        int
	chunkSize  int
	chunkDelay time.Duration
}

func (s *slowReader) Read(p []byte) (n int, err error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	time.Sleep(s.chunkDelay)
	end := min(s.pos+s.chunkSize, len(s.data))
	n = copy(p, s.data[s.pos:end])
	s.pos += n
	return n, nil
}
