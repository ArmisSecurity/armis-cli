// Package api provides the client for interacting with the Armis security API.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/httpclient"
	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/util"
)

// APIError represents an HTTP API error with a status code, allowing callers
// to distinguish retryable (5xx, timeout) from permanent (4xx) errors.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("API error (status %d): %s", e.StatusCode, e.Body)
}

// DownloadTimeout is the default timeout for downloading files from pre-signed URLs.
const DownloadTimeout = 5 * time.Minute

// MaxDownloadSize is the maximum allowed size for downloaded files (100MB).
// This protects against memory exhaustion from maliciously large responses.
const MaxDownloadSize = 100 * 1024 * 1024

// MaxUploadSize is the maximum allowed upload size (5GB).
// This provides defense-in-depth validation at the API layer.
const MaxUploadSize = 5 * 1024 * 1024 * 1024

// MaxAPIResponseSize is the maximum allowed size for API JSON responses (50MB).
// This protects against memory exhaustion from maliciously large API responses
// while allowing legitimate large scan results (which can have many findings).
const MaxAPIResponseSize = 50 * 1024 * 1024

// URL scheme and host constants for security validation.
const (
	schemeHTTPS   = "https"
	schemeHTTP    = "http"
	hostLocalhost = "localhost"
)

// isLoopbackHost reports whether host names the local machine. Accepts
// "localhost" as a special case and otherwise defers to net.ParseIP so any
// loopback representation is caught — 127.0.0.1, ::1, IPv4-mapped forms
// like 0:0:0:0:0:0:0:1, anything in 127.0.0.0/8, etc. A plain string compare
// against "127.0.0.1"/"::1" would miss the expanded IPv6 forms.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, hostLocalhost) {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// copyChunkSize is the buffer size for context-aware copying.
// 256KB reduces syscall overhead for multi-GB uploads while still providing
// sub-second cancellation responsiveness at typical network speeds.
const copyChunkSize = 256 * 1024

// errInvalidWrite indicates a Write returned an impossible byte count.
// This matches Go's internal io package error for invalid writes.
var errInvalidWrite = errors.New("invalid write result")

// maxZeroReads is the maximum consecutive zero-byte reads before returning an error.
// This prevents infinite loops from malformed readers that return (0, nil).
const maxZeroReads = 100

// copyWithContext copies from src to dst while periodically checking context cancellation.
// This allows long-running copies (e.g., multi-GB uploads) to be cancelled promptly.
// Returns the number of bytes copied and any error encountered.
func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, copyChunkSize)
	var written int64
	var zeroReads int

	for {
		// Check context before each chunk read
		select {
		case <-ctx.Done():
			return written, ctx.Err()
		default:
		}

		nr, rerr := src.Read(buf)
		if nr > 0 {
			zeroReads = 0 // Reset counter on successful read
			nw, werr := dst.Write(buf[:nr])
			// Check for invalid write (negative or wrote more than buffer size)
			// This matches Go's io.Copy implementation pattern
			if nw < 0 || nw > nr {
				nw = 0
				if werr == nil {
					werr = errInvalidWrite
				}
			}
			written += int64(nw)
			if werr != nil {
				return written, werr
			}
			// Check for short write (wrote less than read)
			if nw < nr {
				return written, io.ErrShortWrite
			}
		} else if rerr == nil {
			// Read returned 0 bytes with no error - protect against infinite loop
			zeroReads++
			if zeroReads >= maxZeroReads {
				return written, errors.New("reader returned zero bytes repeatedly without error or EOF")
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}

// AuthHeaderProvider provides authorization headers for API requests.
// This interface allows for different authentication mechanisms (JWT, Basic auth)
// while keeping the API client decoupled from specific auth implementations.
type AuthHeaderProvider interface {
	GetAuthorizationHeader(ctx context.Context) (string, error)
}

// Client is the API client for communicating with the Armis security service.
type Client struct {
	httpClient       *httpclient.Client
	uploadHTTPClient *httpclient.Client
	baseURL          string
	authProvider     AuthHeaderProvider
	debug            bool
	uploadTimeout    time.Duration
	allowLocalURLs   bool
	localS3Hosts     []string // exact host:port allowlist for mock S3 (dev only)
}

// ClientOption is a functional option for configuring the Client.
type ClientOption func(*Client)

// WithHTTPClient sets a custom HTTP client for the API client.
// Note: This does NOT override uploadHTTPClient, which has special no-retry
// configuration for streaming uploads. Use WithUploadHTTPClient for that.
func WithHTTPClient(client *httpclient.Client) ClientOption {
	return func(c *Client) {
		c.httpClient = client
	}
}

// WithUploadHTTPClient sets a custom HTTP client for upload operations.
// This is primarily for testing. In production, the default upload client
// is configured with DisableRetry: true because streaming bodies cannot be rewound.
func WithUploadHTTPClient(client *httpclient.Client) ClientOption {
	return func(c *Client) {
		c.uploadHTTPClient = client
	}
}

// WithAllowLocalURLs enables localhost/127.0.0.1 URLs for presigned URL validation.
// This should only be used in tests. Production code should never enable this option.
func WithAllowLocalURLs(allow bool) ClientOption {
	return func(c *Client) {
		c.allowLocalURLs = allow
	}
}

// WithLocalS3Hosts adds host:port entries to the allowlist for bypassing HTTPS
// and amazonaws.com validation in ValidatePresignedURL. This enables HTTP access
// to mock S3 services during local development (e.g., "awsmock-dev:4566").
//
// Security considerations:
//   - Only use for local development with mock S3 services
//   - Hosts are normalized (trimmed, lowercased) for consistent matching
//   - Matching uses exact string comparison including port numbers
//   - Empty strings are silently ignored
//
// This option should ONLY be set when the CLI is running against localhost or
// private network IPs. See clientOptionsForBaseURL in cmd/root.go for the
// environment detection logic that controls when this option is used.
//
// Example usage:
//
//	client := api.NewClient(baseURL, auth, debug, timeout,
//	    api.WithLocalS3Hosts("awsmock-dev:4566", "localstack:4566"))
func WithLocalS3Hosts(hosts ...string) ClientOption {
	return func(c *Client) {
		for _, h := range hosts {
			// Normalize host entries: trim whitespace and convert to lowercase
			// for consistent case-insensitive matching in ValidatePresignedURL
			if h = strings.TrimSpace(strings.ToLower(h)); h != "" {
				c.localS3Hosts = append(c.localS3Hosts, h)
			}
		}
	}
}

// NewClient creates a new API client with the given configuration.
// Returns an error if the URL is invalid or uses non-HTTPS for non-localhost hosts.
//
// The authProvider parameter handles authorization for all API requests.
// Use auth.NewAuthProvider() to create a provider that supports both
// JWT authentication and legacy Basic authentication.
func NewClient(baseURL string, authProvider AuthHeaderProvider, debug bool, uploadTimeout time.Duration, opts ...ClientOption) (*Client, error) {
	// Validate URL
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL %q: %w", baseURL, err)
	}

	// armis:ignore cwe:918 reason:this code IS the SSRF prevention; URL from validated ARMIS_API_URL env var
	// armis:ignore cwe:918 reason:loopback-HTTP carve-out is intentional for local dev/testing only; same gate as before
	if parsedURL.Scheme != schemeHTTPS {
		if !isLoopbackHost(parsedURL.Hostname()) {
			return nil, fmt.Errorf("HTTPS required for non-localhost URL %q to protect credentials", baseURL)
		}
	}

	if uploadTimeout == 0 {
		uploadTimeout = 10 * time.Minute
	}

	httpClient := httpclient.NewClient(httpclient.Config{
		RetryMax:     3,
		RetryWaitMin: 1 * time.Second,
		RetryWaitMax: 10 * time.Second,
		Timeout:      60 * time.Second,
		OnRateLimit: func(wait time.Duration) {
			cli.PrintWarningf("Armis is rate-limiting requests from this machine; retrying in %s", wait.Round(time.Second))
		},
	})

	uploadHTTPClient := httpclient.NewClient(httpclient.Config{
		DisableRetry:   true, // Streaming bodies cannot be rewound for retry
		DisableTimeout: true,
	})

	client := &Client{
		httpClient:       httpClient,
		uploadHTTPClient: uploadHTTPClient,
		baseURL:          baseURL,
		authProvider:     authProvider,
		debug:            debug,
		uploadTimeout:    uploadTimeout,
	}

	for _, opt := range opts {
		opt(client)
	}

	return client, nil
}

// IsDebug returns whether debug mode is enabled.
func (c *Client) IsDebug() bool {
	return c.debug
}

// BaseURL returns the API base URL the client was configured with. Callers
// use it as the scoping key for per-environment on-disk state (e.g. the
// scan-history store) so a token issued for one Armis environment can never
// look up scans from another.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// setAuthHeader sets the Authorization header on a request, but only if the
// request URL uses HTTPS (or localhost for testing). This prevents credential
// exposure over insecure channels.
//
// For JWT auth: sends "Bearer <token>" per RFC 6750
// For Basic auth: sends "Basic <token>" per RFC 7617
//
// SECURITY NOTE: The localhost/127.0.0.1 exception is intentional for local
// development and testing environments where HTTPS certificates are not available.
// Production deployments must always use HTTPS.
func (c *Client) setAuthHeader(ctx context.Context, req *http.Request) error {
	host := req.URL.Hostname()
	scheme := strings.ToLower(req.URL.Scheme)

	// Require HTTPS for non-loopback hosts to protect credentials
	// armis:ignore cwe:918 reason:request URL is constructed from operator-configured base URL, not external input
	// armis:ignore cwe:522 reason:this code IS the credential protection check (HTTPS enforcement)
	if !isLoopbackHost(host) && scheme != schemeHTTPS {
		return fmt.Errorf("refusing to send credentials over insecure scheme %q", scheme)
	}

	authHeader, err := c.authProvider.GetAuthorizationHeader(ctx)
	if err != nil {
		return fmt.Errorf("failed to get authorization header: %w", err)
	}
	req.Header.Set("Authorization", authHeader)
	return nil
}

// IngestOptions contains options for the artifact ingestion request.
type IngestOptions struct {
	TenantID     string
	ArtifactType string
	Filename     string
	Data         io.Reader
	Size         int64
	GenerateSBOM bool
	// SBOMFormat selects the SBOM serialization ("cyclonedx" | "spdx"). Empty
	// defaults to CycloneDX server-side.
	SBOMFormat  string
	GenerateVEX bool
	// Optional git hints for incremental-scan baseline resolution (PPSC-1215).
	// Empty strings are omitted from the /scan request body.
	RepoName  string
	GitSHA    string
	OriginSHA string
	// ProjectID and Trigger publish the scan as a run of an AppSec project,
	// filed under Branch when it is known. Empty strings are omitted from the
	// /scan request body, and Branch is sent only with ProjectID.
	ProjectID string
	Trigger   string
	Branch    string
	// BOMTypes and BOMFormat request BOMs (--bom, --bom-format). Empty values
	// are omitted from the /scan request body.
	BOMTypes  []string
	BOMFormat string
	// ImageRef names the scanned image for its BOMs; empty is omitted.
	ImageRef string
	// IncludeSBOMFiles is the --include-sbom-files limit; 0 leaves SBOM files
	// out of the scan.
	IncludeSBOMFiles int
	// ScanType is the scan_type sent to /scan: ScanTypeBOM for a BOM-only
	// scan (armis-cli bom); empty sends ScanTypeFull.
	ScanType string
}

// Values of the /scan request's scan_type field.
const (
	ScanTypeFull = "full" // a security scan, as before scan_type was settable
	ScanTypeBOM  = "bom"  // builds the requested BOMs only, with no findings
)

// ErrBOMScanUnsupported is returned by StartIngest when the server rejects
// scan_type "bom" as an unknown value: the server predates BOM-only scans.
var ErrBOMScanUnsupported = errors.New("this Armis server does not support BOM-only scans yet")

// StatusCallback is called on each poll with the current scan status.
// It allows callers to react to status changes (e.g., updating a spinner).
type StatusCallback func(status model.IngestStatusData)

// StartIngest performs the optimized split-flow ingest:
//
//  1. POST /api/v1/ingest/presigned-url — reserves a scan_id and returns a
//     pre-signed S3 POST whose policy carries a Content-Length-Range cap.
//  2. Multipart-POST the artifact directly to S3 (bypassing the API).
//  3. POST /api/v1/ingest/scan — confirms the upload and triggers the scan.
//
// The artifact never travels through the API service, which keeps the API
// hot path tiny and removes the upload-size bandwidth tax.
//
// Returns the scan_id reserved at step 1 (and confirmed at step 3).
func (c *Client) StartIngest(ctx context.Context, opts IngestOptions) (string, error) {
	started, err := c.StartIngestScan(ctx, opts)
	if err != nil {
		return "", err
	}
	return started.ScanID, nil
}

// IngestStarted is what /ingest/scan answers for a confirmed upload.
type IngestStarted struct {
	ScanID string
	// ProjectRun says whether a scan that names its project was recorded as a
	// run of it: nil when the request named none, or when the server predates
	// project runs.
	ProjectRun *model.ProjectRun
}

// StartIngestScan is StartIngest, returning all /ingest/scan says of the
// started scan.
func (c *Client) StartIngestScan(ctx context.Context, opts IngestOptions) (*IngestStarted, error) {
	// armis:ignore cwe:770 reason:this IS the resource exhaustion prevention; MaxUploadSize bounds upload size
	if opts.Size > MaxUploadSize {
		return nil, fmt.Errorf("upload size (%d bytes) exceeds maximum allowed (%d bytes)", opts.Size, MaxUploadSize)
	}

	uploadCtx, cancel := context.WithTimeout(ctx, c.uploadTimeout)
	defer cancel()

	start := time.Now()

	// Step 1: reserve a scan_id and get the presigned POST.
	presigned, err := c.createPresignedUpload(uploadCtx, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to reserve upload: %w", err)
	}

	// Server's content-length-range cap takes precedence over our local limit.
	// Surface a clear error before we waste bandwidth on a doomed upload.
	if presigned.MaxUploadBytes > 0 && opts.Size > presigned.MaxUploadBytes {
		return nil, fmt.Errorf(
			"upload size %d bytes exceeds server limit %d bytes",
			opts.Size, presigned.MaxUploadBytes,
		)
	}

	if c.debug {
		fmt.Fprintf(os.Stderr, "\n=== DEBUG: presigned-url scan_id=%s bucket_url=%s max_bytes=%d ===\n",
			presigned.ScanID, presigned.PresignedURL, presigned.MaxUploadBytes)
	}

	// Step 2: multipart-POST the file directly to S3.
	if err := c.uploadToPresignedURL(uploadCtx, presigned, opts.Filename, opts.Data, opts.Size); err != nil {
		elapsed := time.Since(start).Round(time.Millisecond)
		return nil, fmt.Errorf("S3 upload failed after %s (size=%s): %w",
			elapsed, formatBytes(opts.Size), err)
	}

	// Step 3: trigger the scan workflow.
	scanResp, err := c.startArtifactScan(uploadCtx, presigned.ScanID, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to trigger scan: %w", err)
	}

	return &IngestStarted{ScanID: scanResp.ScanID, ProjectRun: scanResp.ProjectRun}, nil
}

// createPresignedUpload reserves a scan_id on the API and returns the
// presigned S3 POST + policy fields needed for the direct-upload step.
func (c *Client) createPresignedUpload(ctx context.Context, opts IngestOptions) (*model.PresignedUploadResponse, error) {
	endpoint := strings.TrimSuffix(c.baseURL, "/") + "/api/v1/ingest/presigned-url"

	body := model.PresignedUploadRequest{
		TenantID:     opts.TenantID,
		ArtifactType: opts.ArtifactType,
		Filename:     filepath.Base(opts.Filename),
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	// armis:ignore cwe:918 reason:baseURL validated in NewClient (HTTPS enforced, no user-controlled URL components)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := c.setAuthHeader(ctx, req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to call /presigned-url: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("/presigned-url returned %s: %s",
			resp.Status, strings.TrimSpace(string(respBytes)))
	}

	var result model.PresignedUploadResponse
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("failed to decode /presigned-url response: %w", err)
	}
	if result.PresignedURL == "" || len(result.Fields) == 0 || result.ScanID == "" {
		return nil, fmt.Errorf("/presigned-url returned an incomplete response")
	}
	return &result, nil
}

// uploadToPresignedURL multipart-POSTs the artifact body to S3 using the
// presigned URL + signed form fields. The signed `policy` field embeds the
// content-length-range cap, so S3 rejects oversized uploads at the edge.
//
// Real S3 requires Content-Length on POST (it returns 411 otherwise), so we
// precompute the multipart envelope length and stream the file in the
// middle. Prefix = boundary delimiter + form fields + file part header.
// Suffix = closing boundary. Both are bounded by the number/size of fields,
// not by the file size, so this is safe for multi-GB uploads.
//
// We deliberately do NOT attach an Authorization header — the presigned
// fields carry their own SigV4 credentials and an extra Authorization header
// would invalidate the signature.
func (c *Client) uploadToPresignedURL(ctx context.Context, p *model.PresignedUploadResponse, filename string, data io.Reader, size int64) error {
	if err := c.ValidatePresignedURL(p.PresignedURL); err != nil {
		return fmt.Errorf("invalid presigned URL: %w", err)
	}

	prefix, suffix, contentType, err := buildMultipartEnvelope(p.Fields, filepath.Base(filename))
	if err != nil {
		return fmt.Errorf("failed to build multipart envelope: %w", err)
	}

	body := io.MultiReader(
		bytes.NewReader(prefix),
		data,
		bytes.NewReader(suffix),
	)

	// armis:ignore cwe:918 reason:URL validated by ValidatePresignedURL above (HTTPS + S3 host allowlist)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.PresignedURL, body)
	if err != nil {
		return fmt.Errorf("failed to create S3 request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	// S3 rejects POSTs without a Content-Length. Total = framing + file size.
	req.ContentLength = int64(len(prefix)) + size + int64(len(suffix))

	resp, err := c.uploadHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("S3 transport error (size=%s): %w", formatBytes(size), err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	// S3 returns 200 or 204 on success; anything else is a policy/auth failure.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		// armis:ignore cwe:209 reason:body bounded to 4 KiB; presigned URL is not in the body
		s3Body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("S3 rejected upload (status=%s): %s",
			resp.Status, strings.TrimSpace(string(s3Body)))
	}
	return nil
}

// buildMultipartEnvelope constructs the deterministic prefix and suffix
// bytes for a presigned-S3-POST multipart body so the HTTP client can set
// Content-Length up front (real S3 requires it on POST).
//
// The prefix contains the form-field blocks + the file part's
// Content-Disposition/Content-Type header. The suffix is "\r\n--boundary--\r\n":
// the leading CRLF terminates the file-bytes part, and the dashed boundary
// closes the multipart message.
//
// Format reference: RFC 7578 §4.1, RFC 2046 §5.1.1.
func buildMultipartEnvelope(fields map[string]string, filename string) (prefix, suffix []byte, contentType string, err error) {
	var prefixBuf bytes.Buffer
	w := multipart.NewWriter(&prefixBuf)
	contentType = w.FormDataContentType()

	// Form fields first; the file part must be last per the S3 POST policy
	// rules (only fields preceding the `file` part are evaluated against
	// signed conditions).
	for k, v := range fields {
		if err = w.WriteField(k, v); err != nil {
			return nil, nil, "", fmt.Errorf("write field %q: %w", k, err)
		}
	}

	// File part header only — file bytes are streamed separately via
	// io.MultiReader so we never have to buffer GBs of data.
	if _, err = w.CreateFormFile("file", filename); err != nil {
		return nil, nil, "", fmt.Errorf("create file part: %w", err)
	}

	// Hand-craft the closing boundary. The multipart writer would emit
	// `\r\n--boundary--\r\n` if we Close()'d it after the file part *and*
	// it had observed the file bytes (which we deliberately skip — those
	// bytes go through io.MultiReader, not through the writer). Building
	// the closing line ourselves yields exactly the same trailer.
	suffix = []byte("\r\n--" + w.Boundary() + "--\r\n")
	return prefixBuf.Bytes(), suffix, contentType, nil
}

// projectBranch is the branch a scan's run is filed under: a branch names no
// run without the project it is a run of.
func projectBranch(opts IngestOptions) string {
	if opts.ProjectID == "" {
		return ""
	}
	return opts.Branch
}

// startArtifactScan calls /api/v1/ingest/scan with the reserved scan_id and
// the scan options. The server head_objects the upload, transitions the
// scan record to INITIATED, and dispatches to Prefect or SQS.
func (c *Client) startArtifactScan(ctx context.Context, scanID string, opts IngestOptions) (*model.IngestUploadResponse, error) {
	endpoint := strings.TrimSuffix(c.baseURL, "/") + "/api/v1/ingest/scan"

	body := model.IngestScanStartRequest{
		ScanID:       scanID,
		TenantID:     opts.TenantID,
		ScanType:     scanType(opts),
		SBOMGenerate: opts.GenerateSBOM,
		SBOMFormat:   opts.SBOMFormat,
		VEXGenerate:  opts.GenerateVEX,
		RepoName:     opts.RepoName,
		GitSHA:       opts.GitSHA,
		OriginSHA:    opts.OriginSHA,
		ProjectID:    opts.ProjectID,
		Trigger:      opts.Trigger,
		Branch:       projectBranch(opts),
		BOMTypes:     opts.BOMTypes,
		BOMFormat:    opts.BOMFormat,
		ImageRef:     opts.ImageRef,

		IncludeSBOMFiles: opts.IncludeSBOMFiles,
	}
	if c.debug && (opts.ProjectID != "" || opts.Trigger != "") {
		fmt.Fprintf(os.Stderr, "[DEBUG] /ingest/scan scan_id=%s project_id=%s trigger=%s branch=%q\n",
			scanID, opts.ProjectID, opts.Trigger, body.Branch)
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	// armis:ignore cwe:918 reason:baseURL validated in NewClient (HTTPS enforced)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if err := c.setAuthHeader(ctx, req); err != nil {
		return nil, err
	}

	// The last attempt that failed, when the client retried: a later answer is
	// then the retry's.
	var failedAttempt error
	resp, err := c.httpClient.DoObserved(req, func(attemptErr error) { failedAttempt = attemptErr })
	if err != nil {
		return nil, fmt.Errorf("failed to call /scan: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		if failedAttempt != nil && resp.StatusCode == http.StatusConflict && scanAlreadyStarted(respBytes) {
			return nil, startedThenFailed(failedAttempt)
		}
		if msg, ok := projectScanRefusal(resp.StatusCode, respBytes, opts); ok {
			return nil, errors.New(msg)
		}
		if opts.ScanType == ScanTypeBOM {
			if older, msg, ok := scanTypeError(resp.StatusCode, respBytes); ok {
				if older {
					return nil, ErrBOMScanUnsupported
				}
				return nil, fmt.Errorf("the server refused the BOM-only scan: %s", msg)
			}
		}
		if msg, ok := bomRefusal(resp.StatusCode, respBytes, opts); ok {
			return nil, errors.New(msg)
		}
		// 409 from /scan means S3 hasn't seen the upload yet. The most likely
		// cause is a partial/interrupted multipart POST, but we surface the
		// server's `detail` for clarity, control characters stripped.
		return nil, fmt.Errorf("/scan returned %s: %s",
			util.StripControl(resp.Status), util.StripControl(strings.TrimSpace(string(respBytes))))
	}

	var result model.IngestUploadResponse
	if err := json.Unmarshal(respBytes, &result); err != nil {
		return nil, fmt.Errorf("failed to decode /scan response: %w", err)
	}
	return &result, nil
}

// scanAlreadyStarted reports whether a 409 from /scan says the scan has left
// PENDING_UPLOAD: "Scan … is already in status INITIATED; …", or "Scan status
// changed concurrently; …". The 409 for an upload S3 has not seen is neither.
func scanAlreadyStarted(body []byte) bool {
	var parsed struct {
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false
	}
	detail := strings.ToLower(parsed.Detail)
	return strings.Contains(detail, "already in status") || strings.Contains(detail, "changed concurrently")
}

// startedThenFailed is the error of a /scan call whose retry the server
// refused because an earlier attempt had already started the scan. The server
// starts the scan (PENDING_UPLOAD to INITIATED) before it dispatches it, so an
// attempt can fail after that: a 5xx when the dispatch failed, or an answer
// lost on the way. That failure is what happened, not the retry's 409. A 5xx
// keeps the server's body last, where the error output shows its detail.
func startedThenFailed(attemptErr error) error {
	var status *httpclient.StatusError
	if errors.As(attemptErr, &status) {
		code := strings.TrimSpace(fmt.Sprintf("%d %s", status.StatusCode, http.StatusText(status.StatusCode)))
		return fmt.Errorf("/scan returned %s after starting the scan (a retry found it already started): %s",
			code, util.StripControl(status.Body))
	}
	return fmt.Errorf("failed to call /scan: %w; a retry found the scan already started, so it may still run", attemptErr)
}

// projectScanRefusal reads the 422 that /scan answers when it refuses the
// project fields of a published scan, such as a branch git would refuse:
// {"detail":{"code":"invalid_project_scan","message":"…"}}. It returns "the
// server refused to record the scan as a run of its project: <message>
// (invalid_project_scan)", control characters stripped. ok is false for any
// other answer, and for a scan that names no project.
func projectScanRefusal(status int, body []byte, opts IngestOptions) (string, bool) {
	if status != http.StatusUnprocessableEntity || opts.ProjectID == "" {
		return "", false
	}
	var parsed struct {
		Detail struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"detail"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Detail.Code != "invalid_project_scan" {
		return "", false
	}
	msg := "the server refused to record the scan as a run of its project"
	if message := util.StripControl(parsed.Detail.Message); message != "" {
		msg += ": " + message
	}
	return msg + " (invalid_project_scan)", true
}

// scanType returns the scan_type of a /scan request: ScanTypeFull unless
// opts asks for another.
func scanType(opts IngestOptions) string {
	if opts.ScanType == "" {
		return ScanTypeFull
	}
	return opts.ScanType
}

// scanTypeError reads a 422 answer that is a request validation error on the
// scan_type field, such as
// {"detail":[{"loc":["body","scan_type"],"msg":"Input should be 'full' or 'custom'"}]}.
// A server that predates BOM-only scans gives it for scan_type "bom" with a
// message that lists the values it takes, bom not among them: older is then
// true. A message that names bom is some other refusal, so msg holds it,
// control characters stripped. ok is false for any other answer.
func scanTypeError(status int, body []byte) (older bool, msg string, ok bool) {
	if status != http.StatusUnprocessableEntity {
		return false, "", false
	}
	var parsed struct {
		Detail []struct {
			Loc []any  `json:"loc"`
			Msg string `json:"msg"`
		} `json:"detail"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false, "", false
	}
	for _, d := range parsed.Detail {
		if n := len(d.Loc); n == 0 || d.Loc[n-1] != "scan_type" {
			continue
		}
		if !namesBOM.MatchString(d.Msg) {
			return true, "", true
		}
		return false, util.StripControl(d.Msg), true
	}
	return false, "", false
}

// namesBOM matches bom as a word, quoted or not, in a validation message.
var namesBOM = regexp.MustCompile(`(?i)\bbom\b`)

// bomRefusal reads a 422 answer to a /scan request with BOM fields, such as
// {"detail":{"code":"export_format_unavailable","message":"..."}}, as "the
// server refused the BOM request (--bom <types> --bom-format <format>):
// <message> (<code>)", so the message says what was asked. A BOM-only scan
// names the flags of armis-cli bom, --type and --format. Server text has
// control characters stripped. ok is false for any other answer, which keeps
// the raw text.
func bomRefusal(status int, body []byte, opts IngestOptions) (string, bool) {
	bomOnly := opts.ScanType == ScanTypeBOM
	if status != http.StatusUnprocessableEntity || (len(opts.BOMTypes) == 0 && !bomOnly) {
		return "", false
	}
	var parsed struct {
		Detail struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"detail"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.Detail.Message == "" {
		return "", false
	}
	typeFlag, formatFlag := "--bom", "--bom-format"
	if bomOnly {
		typeFlag, formatFlag = "--type", "--format"
	}
	var asked []string
	if len(opts.BOMTypes) > 0 {
		asked = append(asked, typeFlag+" "+strings.Join(opts.BOMTypes, ","))
	}
	if opts.BOMFormat != "" {
		asked = append(asked, formatFlag+" "+opts.BOMFormat)
	}
	msg := "the server refused the BOM request"
	if len(asked) > 0 {
		msg += " (" + strings.Join(asked, " ") + ")"
	}
	msg += ": " + util.StripControl(parsed.Detail.Message)
	if code := util.StripControl(parsed.Detail.Code); code != "" {
		msg += " (" + code + ")"
	}
	return msg, true
}

// GetIngestStatus retrieves the current status of an ingestion.
func (c *Client) GetIngestStatus(ctx context.Context, tenantID, scanID string) (*model.IngestStatusResponse, error) {
	endpoint := strings.TrimSuffix(c.baseURL, "/") + "/api/v1/ingest/status/"
	params := url.Values{}
	params.Add("tenant_id", tenantID)
	params.Add("scan_id", scanID)

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Use setAuthHeader to ensure credentials are only sent over HTTPS
	if err := c.setAuthHeader(ctx, req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to get ingest status: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	if resp.StatusCode != http.StatusOK {
		// Return a typed APIError (like FetchNormalizedResults) so callers can
		// classify the failure by status code with errors.As rather than by
		// substring-matching the message text.
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
		return nil, &APIError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(bodyBytes))}
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}
	var result model.IngestStatusResponse
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// maxConsecutivePollErrors bounds how many status polls in a row may fail
// before WaitForIngest gives up. A failed poll is not a failed scan: the server
// finishes the scan either way, and on dev a single status call that outlived
// the client timeout used to fail a scan that then completed.
const maxConsecutivePollErrors = 5

// isTransientPollError reports whether a failed status poll is worth repeating:
// a transport error, a timeout, a server error or rate limiting. Any other API
// answer (bad credentials, unknown scan) will not change on the next poll.
func isTransientPollError(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= http.StatusInternalServerError || apiErr.StatusCode == http.StatusTooManyRequests
	}
	return true
}

// WaitForIngest polls until the ingestion is complete or times out.
// If onStatus is non-nil, it is called on each poll with the current status.
// Up to maxConsecutivePollErrors transient poll failures in a row are retried.
func (c *Client) WaitForIngest(ctx context.Context, tenantID, scanID string, pollInterval time.Duration, timeout time.Duration, onStatus StatusCallback) (*model.IngestStatusData, error) {
	if timeout <= 0 {
		timeout = 60 * time.Minute
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	// doneErr is the result once timeoutCtx is done: the scan timed out or the
	// caller cancelled.
	doneErr := func() error {
		if timeoutCtx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("scan %s (tenant %s) timed out after %v", scanID, tenantID, timeout)
		}
		return timeoutCtx.Err()
	}

	failedPolls := 0
	for {
		select {
		case <-timeoutCtx.Done():
			return nil, doneErr()
		case <-ticker.C:
			statusResp, err := c.GetIngestStatus(timeoutCtx, tenantID, scanID)
			if err != nil {
				if timeoutCtx.Err() != nil {
					return nil, doneErr()
				}
				failedPolls++
				if isTransientPollError(err) && failedPolls < maxConsecutivePollErrors {
					if c.debug {
						fmt.Fprintf(os.Stderr, "[DEBUG] status poll %d of %d for scan %s failed, polling again: %v\n",
							failedPolls, maxConsecutivePollErrors, scanID, err)
					}
					continue
				}
				return nil, fmt.Errorf("failed to check scan status: %w", err)
			}
			failedPolls = 0

			if len(statusResp.Data) == 0 {
				return nil, fmt.Errorf("no status data returned for scan %s", scanID)
			}

			status := statusResp.Data[0]

			if onStatus != nil {
				onStatus(status)
			}

			statusUpper := strings.ToUpper(status.ScanStatus)

			if statusUpper == "COMPLETED" {
				return &status, nil
			}

			if statusUpper == "FAILED" {
				if status.LastError != nil && *status.LastError != "" {
					return nil, fmt.Errorf("scan failed: %s", util.StripControl(*status.LastError))
				}
				return nil, fmt.Errorf("scan failed with no error message (scan_id: %s)", scanID)
			}

			// STOPPED is terminal too: polling it on would wait out the whole
			// scan timeout for results that never come.
			if statusUpper == "STOPPED" {
				if status.LastError != nil && *status.LastError != "" {
					return nil, fmt.Errorf("scan was stopped before it completed: %s (scan_id: %s)",
						util.StripControl(*status.LastError), scanID)
				}
				return nil, fmt.Errorf("scan was stopped before it completed (scan_id: %s)", scanID)
			}
		}
	}
}

// FetchNormalizedResults retrieves a page of normalized scan results.
func (c *Client) FetchNormalizedResults(ctx context.Context, tenantID, scanID string, limit int, cursor string) (*model.NormalizedResultsResponse, error) {
	endpoint := strings.TrimSuffix(c.baseURL, "/") + "/api/v1/ingest/normalized-results"
	params := url.Values{}
	params.Add("tenant_id", tenantID)
	params.Add("scan_id", scanID)
	params.Add("limit", fmt.Sprintf("%d", limit))
	params.Add("include_false_positive", "FALSE")
	if cursor != "" {
		params.Add("cursor", cursor)
	}

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Use setAuthHeader to ensure credentials are only sent over HTTPS
	if err := c.setAuthHeader(ctx, req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch normalized results: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
		return nil, &APIError{StatusCode: resp.StatusCode, Body: string(bodyBytes)}
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	// Detect if response was truncated at the limit
	if int64(len(bodyBytes)) >= MaxAPIResponseSize {
		return nil, fmt.Errorf("response too large (exceeded %d MB limit); try reducing --page-limit", MaxAPIResponseSize/(1024*1024))
	}

	if c.debug {
		// armis:ignore cwe:532 reason:--debug dump of an API body; util.MaskForDebug redacts presigned URL credentials and masks secrets before it is printed
		fmt.Fprintf(os.Stderr, "\n=== DEBUG: Normalized Results API Response ===\n%s\n=== END DEBUG ===\n\n", util.MaskForDebug(bodyBytes))
	}

	var result model.NormalizedResultsResponse
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// ErrNoScanResults means the results API returned no result entry at all for a
// completed scan. A scan with no findings still gets an entry, with an empty
// findings list, so an empty response means the results are unavailable and
// must not be reported as a clean scan. Seen on dev when a newer scan of
// identical content (same folder name and files) took over the results.
var ErrNoScanResults = errors.New("the API returned no results for this scan")

// FetchAllNormalizedResults retrieves all normalized scan results with pagination.
// It returns ErrNoScanResults when no page holds a result entry for the scan.
func (c *Client) FetchAllNormalizedResults(ctx context.Context, tenantID, scanID string, pageLimit int) ([]model.NormalizedFinding, error) {
	var allFindings []model.NormalizedFinding
	cursor := ""
	entries := 0

	for {
		page, err := c.FetchNormalizedResults(ctx, tenantID, scanID, pageLimit, cursor)
		if err != nil {
			return nil, err
		}

		entries += len(page.Data.ScanResults)
		for _, scanResult := range page.Data.ScanResults {
			allFindings = append(allFindings, scanResult.Findings...)
		}

		if page.Pagination.NextCursor == nil || *page.Pagination.NextCursor == "" {
			break
		}

		cursor = *page.Pagination.NextCursor
	}

	if entries == 0 {
		return nil, fmt.Errorf("%w (scan %s)", ErrNoScanResults, scanID)
	}
	return allFindings, nil
}

// GetScanResult retrieves the result of a completed scan.
// armis:ignore cwe:73 reason:baseURL validated at client creation (HTTPS enforced); scanID from our own API response
func (c *Client) GetScanResult(ctx context.Context, scanID string) (*model.ScanResult, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+"/scans/"+scanID, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Use setAuthHeader to ensure credentials are only sent over HTTPS
	if err := c.setAuthHeader(ctx, req); err != nil {
		return nil, err
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to get scan result: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	if resp.StatusCode != http.StatusOK {
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
		return nil, fmt.Errorf("get scan failed with status %d: %s", resp.StatusCode, string(bodyBytes))
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}
	var result model.ScanResult
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// WaitForScan polls until the scan is complete.
func (c *Client) WaitForScan(ctx context.Context, scanID string, pollInterval time.Duration) (*model.ScanResult, error) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			result, err := c.GetScanResult(ctx, scanID)
			if err != nil {
				return nil, err
			}

			if result.Status == "completed" || result.Status == "failed" {
				return result, nil
			}
		}
	}
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for n/div >= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// ArtifactScanResultsResponse represents the response from the artifact scan results endpoint.
type ArtifactScanResultsResponse struct {
	ScanStatus      string            `json:"scan_status"`
	Results         map[string]string `json:"results"` // key -> presigned URL (e.g., "sbom_results", "vex_results")
	ScanCompletedAt *string           `json:"scan_completed_at"`
	StatusUpdatedAt *string           `json:"status_updated_at"`
	// Error carries a technical detail (e.g. a threshold that was exceeded) for
	// logs/debugging. Not meant for prominent display to CLI users.
	Error *string `json:"error"`
	// SkipReason is a human-readable, user-safe explanation for why a scanner
	// (e.g. appsec-v2) was skipped, such as a repository exceeding a file-count
	// limit for AI-based scanning.
	SkipReason *string `json:"skip_reason"`
	// BOMSummary tells why a requested BOM type has no key in Results. Nil
	// from servers that predate BOMs and for scans without one.
	BOMSummary *BOMSummary `json:"bom_summary"`
	// SBOM fields are set only when SBOM files were scanned alongside the code
	// (--include-sbom-files). PARTIAL or FAILED means some SBOM files were not
	// scanned; their findings keep their previous state.
	SBOMScanStatus   string            `json:"sbom_scan_status,omitempty"`
	SBOMScanReasons  []string          `json:"sbom_scan_reasons,omitempty"`
	SBOMSkippedFiles []SkippedSBOMFile `json:"sbom_skipped_files,omitempty"`
	SBOMSkippedCount int               `json:"sbom_skipped_count,omitempty"`
	// Components of the scanned SBOM files that could not be reliably checked
	// for vulnerabilities; the SBOM scan status does not reflect them. The
	// components list is capped; the count and reasons cover every component.
	SBOMUnevaluatedComponentCount int                        `json:"sbom_unevaluated_component_count,omitempty"`
	SBOMUnevaluatedReasons        map[string]int             `json:"sbom_unevaluated_reasons,omitempty"`
	SBOMUnevaluatedComponents     []UnevaluatedSBOMComponent `json:"sbom_unevaluated_components,omitempty"`
	// Components of the scanned SBOM files whose CPEs may not describe them:
	// they name several products, conflicting versions, an unrelated product
	// or another version. The components list is capped; the count and
	// warnings cover every component.
	SBOMIdentifierWarningCount      int                              `json:"sbom_identifier_warning_count,omitempty"`
	SBOMIdentifierWarnings          map[string]int                   `json:"sbom_identifier_warnings,omitempty"`
	SBOMIdentifierWarningComponents []IdentifierWarningSBOMComponent `json:"sbom_identifier_warning_components,omitempty"`
	// Partial means the scan completed, but a scanner that looks for findings
	// failed or covered only part of the upload, so its findings are missing.
	// FailedScanners names those scanners, by their backend names.
	Partial        bool     `json:"partial,omitempty"`
	FailedScanners []string `json:"failed_scanners,omitempty"`
}

// BOM type statuses in bom_summary.types.<type>.status. These mirror the
// backend BomStatus enum (Project-Moose).
const (
	BOMStatusGenerated    = "generated"
	BOMStatusEmpty        = "empty"
	BOMStatusTooLarge     = "too_large"
	BOMStatusFailed       = "failed"
	BOMStatusNotSupported = "not_supported"
)

// BOMSummary is the part of the results response's bom_summary that the CLI
// reads. FailedTools names the tools that failed during the scan, for every
// BOM type together.
type BOMSummary struct {
	Types       map[string]BOMTypeStatus `json:"types"`
	FailedTools []string                 `json:"failed_tools,omitempty"`
}

// BOMTypeStatus is the state of one BOM type. Formats lists the formats that
// were stored; a format over the size cap is left out while the type stays
// generated.
type BOMTypeStatus struct {
	Status  string   `json:"status"`
	Formats []string `json:"formats,omitempty"`
}

// TypeStatus returns the status of bomType, and false when the summary does
// not list it.
func (s *BOMSummary) TypeStatus(bomType string) (BOMTypeStatus, bool) {
	if s == nil {
		return BOMTypeStatus{}, false
	}
	st, ok := s.Types[bomType]
	return st, ok
}

// DownloadStatusError is returned by DownloadFromPresignedURL when S3 answers
// with a status other than 200. A 403 usually means the presigned link has
// expired.
type DownloadStatusError struct {
	StatusCode int
}

func (e *DownloadStatusError) Error() string {
	return fmt.Sprintf("download failed with status %d", e.StatusCode)
}

// SkippedSBOMFile is one SBOM file the backend did not scan, and why.
type SkippedSBOMFile struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// UnevaluatedSBOMComponent is one SBOM component that could not be reliably
// checked for vulnerabilities, and why.
type UnevaluatedSBOMComponent struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

// IdentifierWarningSBOMComponent is one SBOM component whose CPEs may not
// describe it, and the CPEs the warning is about.
type IdentifierWarningSBOMComponent struct {
	Path    string   `json:"path"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Warning string   `json:"warning"`
	CPEs    []string `json:"cpes"`
}

// SkipMessage returns the human-readable skip reason and true if the backend
// reported that a scanner was skipped for this scan.
func (r *ArtifactScanResultsResponse) SkipMessage() (string, bool) {
	if r == nil || r.SkipReason == nil {
		return "", false
	}
	msg := strings.TrimSpace(*r.SkipReason)
	if msg == "" {
		return "", false
	}
	return msg, true
}

// PartialScanners returns the scanners that failed, with control characters
// stripped and empty names dropped, and true if the backend reported the scan
// as partial. A partial scan can name no scanner.
func (r *ArtifactScanResultsResponse) PartialScanners() ([]string, bool) {
	if r == nil || !r.Partial {
		return nil, false
	}
	var scanners []string
	for _, name := range r.FailedScanners {
		if name = strings.TrimSpace(util.StripControl(name)); name != "" {
			scanners = append(scanners, name)
		}
	}
	return scanners, true
}

// sbomSkipReasonText turns the backend's SBOM skip reasons into user wording.
var sbomSkipReasonText = map[string]string{
	"file_limit_exceeded":    "over the SBOM file limit",
	"file_too_large":         "too large",
	"grype_timeout":          "timed out",
	"grype_error":            "could not be scanned",
	"conversion_failed":      "could not be read",
	sbomDetectionLimitReason: "not every file was checked for SBOMs",
}

// sbomDetectionLimitReason is the reason the backend sends when it stopped
// looking for SBOM files early: SBOMs it never reached are not counted as
// skipped, so the skipped count alone can be 0.
const sbomDetectionLimitReason = "detection_limit_reached"

// maxListedSkippedSBOMFiles caps how many skipped SBOM paths the warning names.
const maxListedSkippedSBOMFiles = 5

// SBOMScanWarning returns a warning when the backend reported that some SBOM
// files were not scanned, and true; otherwise "" and false.
func (r *ArtifactScanResultsResponse) SBOMScanWarning() (string, bool) {
	if r == nil {
		return "", false
	}
	var lead string
	switch strings.ToUpper(r.SBOMScanStatus) {
	case "PARTIAL":
		if r.SBOMSkippedCount == 0 && slices.Contains(r.SBOMScanReasons, sbomDetectionLimitReason) {
			return "SBOM scan incomplete: not every file was checked for SBOMs, so some " +
				"SBOM files may not have been scanned. Their findings keep their previous state.", true
		}
		lead = fmt.Sprintf("SBOM scan incomplete: %d SBOM file(s) were not scanned", r.SBOMSkippedCount)
	case "FAILED":
		lead = "SBOM scan failed: none of the SBOM files could be scanned"
	default:
		return "", false
	}

	// Server text and repository file names reach the terminal, so control
	// characters are stripped from everything not worded here.
	var reasons []string
	for _, reason := range r.SBOMScanReasons {
		text, ok := sbomSkipReasonText[reason]
		if !ok {
			text = util.StripControl(strings.ReplaceAll(reason, "_", " "))
		}
		if text != "" {
			reasons = append(reasons, text)
		}
	}
	msg := lead
	if len(reasons) > 0 {
		msg += " (" + strings.Join(reasons, ", ") + ")"
	}
	msg += ". Their findings keep their previous state."

	var paths []string
	for _, f := range r.SBOMSkippedFiles {
		if len(paths) == maxListedSkippedSBOMFiles {
			break
		}
		if path := util.StripControl(f.Path); path != "" {
			paths = append(paths, path)
		}
	}
	if len(paths) > 0 {
		msg += " Skipped: " + strings.Join(paths, ", ")
		if more := r.SBOMSkippedCount - len(paths); more > 0 {
			msg += fmt.Sprintf(" and %d more", more)
		}
	}
	return msg, true
}

// FetchArtifactScanResults retrieves the scan results including pre-signed URLs for SBOM and VEX documents.
func (c *Client) FetchArtifactScanResults(ctx context.Context, tenantID, scanID string) (*ArtifactScanResultsResponse, error) {
	endpoint := strings.TrimSuffix(c.baseURL, "/") + "/api/v1/ingest/results"
	params := url.Values{}
	params.Add("tenant_id", tenantID)
	params.Add("scan_id", scanID)

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Use setAuthHeader to ensure credentials are only sent over HTTPS
	if err := c.setAuthHeader(ctx, req); err != nil {
		return nil, fmt.Errorf("failed to set auth header: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch artifact scan results: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	if resp.StatusCode == http.StatusNotFound {
		if c.debug {
			fmt.Fprintf(os.Stderr, "\n=== DEBUG: FetchArtifactScanResults returned 404 for scan_id=%s ===\n", scanID)
		}
		return nil, nil // Results not yet available
	}

	// Use LimitReader to prevent memory exhaustion from large responses
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, MaxAPIResponseSize))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	if c.debug {
		// armis:ignore cwe:532 reason:--debug dump of an API body; util.MaskForDebug redacts presigned URL credentials and masks secrets before it is printed
		fmt.Fprintf(os.Stderr, "\n=== DEBUG: Artifact Scan Results API Response ===\n%s\n=== END DEBUG ===\n\n", util.MaskForDebug(bodyBytes))
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch results failed with status %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	var result ArtifactScanResultsResponse
	if err := json.Unmarshal(bodyBytes, &result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &result, nil
}

// ValidatePresignedURL validates that a presigned URL points to a recognized S3 endpoint
// and uses HTTPS to protect authentication signatures embedded in the URL.
//
// This function is a critical security control that prevents Server-Side Request
// Forgery (SSRF) attacks by ensuring presigned URLs only point to trusted S3
// endpoints. It enforces HTTPS to protect AWS authentication signatures from
// being exposed over cleartext channels.
//
// Validation rules (in order of precedence):
//  1. Localhost/127.0.0.1: Only allowed if c.allowLocalURLs is true (test-only)
//  2. HTTP URLs: Only allowed if host:port exactly matches c.localS3Hosts allowlist
//  3. HTTPS URLs: Must match *.s3*.amazonaws.com pattern (standard AWS S3)
//  4. All other URLs: Rejected
//
// Local development bypass:
// The c.localS3Hosts allowlist enables HTTP access to mock S3 services during
// local development. This bypass is ONLY enabled when:
//   - ARMIS_LOCAL_S3_ENDPOINT environment variable is set
//   - AND the API base URL is localhost or RFC 1918 private IP
//   - See clientOptionsForBaseURL in cmd/root.go for details
//
// Security properties:
//   - Default deny: URLs are rejected unless they match a specific allow rule
//   - Exact matching: localS3Hosts uses strings.EqualFold for exact host:port match
//   - No wildcards: Cannot use patterns like "*.local:4566"
//   - Port included: "host:4566" and "host:4567" are different entries
//   - Case insensitive: "Host:4566" matches "host:4566"
//
// Example allowed URLs:
//   - https://bucket.s3.amazonaws.com/key
//   - https://bucket.s3.us-west-2.amazonaws.com/key
//   - http://awsmock-dev:4566/bucket/key (if in localS3Hosts)
//
// Example rejected URLs:
//   - http://attacker.com/steal?token=...
//   - https://not-s3.amazonaws.com/bucket/key
//   - http://192.168.1.1/internal-api
func (c *Client) ValidatePresignedURL(presignedURL string) error {
	parsed, err := url.Parse(presignedURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}

	// Extract and normalize URL components for comparison
	// Hostname() returns the host without port; Host includes port
	host := strings.ToLower(parsed.Hostname())
	scheme := strings.ToLower(parsed.Scheme)

	// RULE 1: Localhost URLs (testing only)
	// Only allow loopback hosts (localhost, 127.0.0.0/8, ::1 and all its
	// IPv6 alias forms) if explicitly enabled (for testing only). Using
	// net.ParseIP().IsLoopback inside isLoopbackHost avoids the bypass where
	// an attacker submits "0:0:0:0:0:0:0:1" or similar to dodge a string
	// compare against "::1".
	if isLoopbackHost(host) {
		if c.allowLocalURLs {
			return nil
		}
		return fmt.Errorf("URL host %q is not a recognized S3 endpoint", host)
	}

	// Tests run a single httptest.Server that serves both the API and a fake
	// S3 endpoint. When allowLocalURLs is set AND the configured API base
	// URL is itself loopback, also permit URLs whose host matches the API
	// base URL. The extra base-host loopback gate keeps this shortcut from
	// silently relaxing the SSRF allowlist if anyone ever flipped
	// allowLocalURLs against a non-local base — production builds never set
	// allowLocalURLs, so behavior is unchanged today.
	// armis:ignore cwe:918 reason:this IS the SSRF validation function; allowLocalURLs is never set in production, and even when set both the presigned URL and the API base URL must be loopback (see TestValidatePresignedURL_Regression)
	if c.allowLocalURLs {
		if base, perr := url.Parse(c.baseURL); perr == nil && isLoopbackHost(base.Hostname()) &&
			strings.EqualFold(base.Host, parsed.Host) {
			return nil
		}
	}

	// RULE 2: HTTPS enforcement with local development bypass
	// Presigned URLs contain AWS authentication signatures (X-Amz-Signature) that
	// must be protected from interception. HTTPS is required to prevent signature
	// exposure to network observers.
	// armis:ignore cwe:319 reason:this IS the cleartext transmission prevention (HTTPS enforcement)
	if scheme != schemeHTTPS {
		// HTTP is only allowed for operator-configured mock S3 hosts during local development.
		// The allowlist (c.localS3Hosts) is ONLY populated when the API base URL indicates
		// local development (localhost or RFC 1918 private IPs). For all remote/cloud
		// environments, this slice is empty and all HTTP URLs are rejected.
		//
		// Matching uses parsed.Host (includes port) for exact comparison:
		//   - "awsmock-dev:4566" matches "awsmock-dev:4566" ✓
		//   - "awsmock-dev:4566" DOES NOT match "awsmock-dev:4567" ✗
		//   - "awsmock-dev:4566" DOES NOT match "evil.awsmock-dev:4566" ✗
		//
		// strings.EqualFold provides case-insensitive matching to handle URL
		// variations (e.g., "AwsMock-Dev:4566" matches "awsmock-dev:4566").
		for _, allowed := range c.localS3Hosts {
			if strings.EqualFold(parsed.Host, allowed) {
				// SECURITY: This bypass is safe because:
				// 1. localS3Hosts is only populated for local development URLs
				// 2. Exact match required (no wildcards, includes port)
				// 3. Operator explicitly configured via ARMIS_LOCAL_S3_ENDPOINT
				// armis:ignore cwe:319 reason:opt-in dev-only bypass via ARMIS_LOCAL_S3_ENDPOINT env var
				return nil
			}
		}

		// No match found in allowlist - reject HTTP URL
		// If localS3Hosts is empty (typical for production), this rejects ALL HTTP URLs
		return fmt.Errorf("presigned URL must use HTTPS to protect authentication signatures")
	}

	// Allow standard AWS S3 URL patterns (must contain "s3" and end with ".amazonaws.com"):
	//   - bucket.s3.amazonaws.com (legacy virtual-hosted-style)
	//   - bucket.s3.us-west-2.amazonaws.com (current virtual-hosted-style with region)
	//   - s3.us-west-2.amazonaws.com/bucket (path-style)
	//
	// This intentionally does NOT use wildcards or regex to avoid bypass attacks.
	// armis:ignore cwe:918 reason:this IS the SSRF validation function; allowlisting verified S3 endpoints
	if strings.HasSuffix(host, ".amazonaws.com") && strings.Contains(host, "s3") {
		return nil
	}

	// Reject any URL that doesn't match the rules above
	return fmt.Errorf("URL host %q is not a recognized S3 endpoint", host)
}

// DownloadFromPresignedURL downloads content from a pre-signed S3 URL.
// The URL is validated to ensure it points to a recognized S3 endpoint and uses HTTPS.
func (c *Client) DownloadFromPresignedURL(ctx context.Context, presignedURL string) ([]byte, error) {
	// Validate URL to prevent SSRF attacks and ensure HTTPS
	if err := c.ValidatePresignedURL(presignedURL); err != nil {
		return nil, fmt.Errorf("invalid presigned URL: %w", err)
	}

	// Add timeout protection for large downloads
	downloadCtx, cancel := context.WithTimeout(ctx, DownloadTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(downloadCtx, "GET", presignedURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create download request: %w", err)
	}

	// Note: Pre-signed URLs include authentication, so no auth header needed
	// armis:ignore cwe:918 reason:URL validated by ValidatePresignedURL above (HTTPS + S3 host allowlist)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to download: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body read-only

	if resp.StatusCode != http.StatusOK {
		return nil, &DownloadStatusError{StatusCode: resp.StatusCode}
	}

	// A declared size over the cap fails before any byte is read; the
	// LimitReader below still bounds a body without Content-Length.
	if resp.ContentLength > MaxDownloadSize {
		return nil, fmt.Errorf("download exceeds maximum allowed size (%d bytes)", MaxDownloadSize)
	}

	// Use LimitReader to prevent memory exhaustion from large responses
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxDownloadSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read download response: %w", err)
	}

	if int64(len(data)) > MaxDownloadSize {
		return nil, fmt.Errorf("download exceeds maximum allowed size (%d bytes)", MaxDownloadSize)
	}

	return data, nil
}

// sbomUnevaluatedReasonText turns the backend's reasons for not checking an
// SBOM component into user wording.
var sbomUnevaluatedReasonText = map[string]string{
	"no_identifier":              "no CPE or purl",
	"unsupported_purl_type":      "unsupported package type",
	"invalid_cpe":                "invalid CPE",
	"distro_unknown":             "Linux distribution unknown",
	"no_version":                 "no version",
	"operating_system_component": "operating-system entry",
}

// sbomIdentifierWarningText turns the backend's warnings about an SBOM
// component's CPEs into user wording.
var sbomIdentifierWarningText = map[string]string{
	"several_products_in_cpe":  "listing several products",
	"conflicting_cpe_versions": "listing conflicting versions",
	"cpe_unverified":           "naming an unrelated product that was not checked",
	"cpe_version_aligned":      "listing another version that was replaced by the component's",
}

// maxListedSBOMComponents caps how many components an SBOM warning names.
const maxListedSBOMComponents = 5

// SBOMUnevaluatedWarning returns a warning when the backend reported SBOM
// components it could not reliably check for vulnerabilities, and true;
// otherwise "" and false.
func (r *ArtifactScanResultsResponse) SBOMUnevaluatedWarning() (string, bool) {
	if r == nil || r.SBOMUnevaluatedComponentCount <= 0 {
		return "", false
	}
	msg := fmt.Sprintf("%d SBOM component(s) could not be reliably checked for "+
		"vulnerabilities, so their findings may be missing", r.SBOMUnevaluatedComponentCount)
	msg += sbomCountsText(r.SBOMUnevaluatedReasons, sbomUnevaluatedReasonText) + "."
	msg += sbomExamplesText(r.SBOMUnevaluatedComponents, r.SBOMUnevaluatedComponentCount,
		func(c UnevaluatedSBOMComponent) string {
			return sbomComponentLabel(c.Name, c.Version, c.Path)
		})
	return msg, true
}

// SBOMIdentifierWarning returns a warning when the backend reported SBOM
// components whose CPEs may not describe them, and true; otherwise "" and
// false.
func (r *ArtifactScanResultsResponse) SBOMIdentifierWarning() (string, bool) {
	if r == nil || r.SBOMIdentifierWarningCount <= 0 {
		return "", false
	}
	msg := fmt.Sprintf("%d SBOM component(s) declare CPEs that may not describe them",
		r.SBOMIdentifierWarningCount)
	msg += sbomCountsText(r.SBOMIdentifierWarnings, sbomIdentifierWarningText) + "."
	msg += sbomExamplesText(r.SBOMIdentifierWarningComponents, r.SBOMIdentifierWarningCount,
		func(c IdentifierWarningSBOMComponent) string {
			var detail []string
			for _, part := range []string{util.StripControl(c.Path), sbomCPEsText(c.CPEs)} {
				if part != "" {
					detail = append(detail, part)
				}
			}
			return sbomComponentLabel(c.Name, c.Version, strings.Join(detail, ": "))
		})
	return msg, true
}

// sbomCountsText words counts by reason, most common first, as " (2 a, 1 b)",
// or "" when there is nothing to word. Server text and SBOM contents reach the
// terminal, so the SBOM warnings strip control characters from everything not
// worded here.
func sbomCountsText(counts map[string]int, wording map[string]string) string {
	reasons := slices.SortedFunc(maps.Keys(counts), func(a, b string) int {
		if byCount := counts[b] - counts[a]; byCount != 0 {
			return byCount
		}
		return strings.Compare(a, b)
	})
	var counted []string
	for _, reason := range reasons {
		text, ok := wording[reason]
		if !ok {
			text = util.StripControl(strings.ReplaceAll(reason, "_", " "))
		}
		if text != "" {
			counted = append(counted, fmt.Sprintf("%d %s", counts[reason], text))
		}
	}
	if len(counted) == 0 {
		return ""
	}
	return " (" + strings.Join(counted, ", ") + ")"
}

// sbomExamplesText names up to maxListedSBOMComponents components as
// " For example: a, b and N more", where N counts against total, or "" when
// none has a label.
func sbomExamplesText[T any](components []T, total int, label func(T) string) string {
	var named []string
	for _, c := range components {
		if len(named) == maxListedSBOMComponents {
			break
		}
		if name := label(c); name != "" {
			named = append(named, name)
		}
	}
	if len(named) == 0 {
		return ""
	}
	msg := " For example: " + strings.Join(named, ", ")
	if more := total - len(named); more > 0 {
		msg += fmt.Sprintf(" and %d more", more)
	}
	return msg
}

// sbomComponentLabel names a component as "name@version (detail)", or "" when
// it has no name.
func sbomComponentLabel(name, version, detail string) string {
	label := util.StripControl(name)
	if label == "" {
		return ""
	}
	if version = util.StripControl(version); version != "" {
		label += "@" + version
	}
	if detail = util.StripControl(detail); detail != "" {
		label += " (" + detail + ")"
	}
	return label
}

// sbomCPEsText shortens a component's CPEs to vendor:product, grouping them by
// part, vendor and product after case and escaping are normalized, as the
// backend does. The version is kept only when every CPE names the same
// product, as then it is what differs; the part is added only when it is what
// tells two products apart. When shortening would hide the difference the
// warning is about, the CPEs are shown whole.
func sbomCPEsText(cpes []string) string {
	parsed := make([]parsedCPE, len(cpes))
	products := map[parsedCPE]bool{}
	vendorProducts := map[string]bool{}
	for i, cpe := range cpes {
		cpe = util.StripControl(cpe)
		if c, ok := parseCPE(cpe); ok {
			parsed[i] = c
			products[parsedCPE{part: c.part, vendor: c.vendor, product: c.product}] = true
			vendorProducts[c.vendor+":"+c.product] = true
		} else {
			parsed[i] = parsedCPE{raw: cpe}
		}
	}
	withPart := len(vendorProducts) < len(products)
	var shown []string
	for _, c := range parsed {
		text := c.raw
		if text == "" {
			text = c.vendor + ":" + c.product
			if withPart {
				text = c.part + ":" + text
			}
			if len(products) == 1 && c.version != "" {
				text += ":" + c.version
			}
		}
		if text != "" && !slices.Contains(shown, text) {
			shown = append(shown, text)
		}
	}
	if len(shown) < 2 && len(cpes) > 1 {
		return sbomWholeCPEsText(cpes)
	}
	return strings.Join(shown, ", ")
}

func sbomWholeCPEsText(cpes []string) string {
	var shown []string
	for _, cpe := range cpes {
		if cpe = util.StripControl(cpe); cpe != "" && !slices.Contains(shown, cpe) {
			shown = append(shown, cpe)
		}
	}
	return strings.Join(shown, ", ")
}

// parsedCPE is a CPE's identity fields, lowercased and unescaped; raw holds a
// CPE that did not parse.
type parsedCPE struct {
	part, vendor, product, version, raw string
}

// cpeUnset are the values CPE uses for "any" and "not applicable".
var cpeUnset = map[string]bool{"": true, "*": true, "-": true}

// parseCPE reads a CPE 2.3 formatted string (cpe:2.3:part:vendor:product:
// version:update:...) or a CPE 2.2 URI (cpe:/part:vendor:product:version:
// update...). The version includes the update when one is set, since a
// different update is a different release.
func parseCPE(cpe string) (parsedCPE, bool) {
	var fields []string
	switch {
	case strings.HasPrefix(cpe, "cpe:2.3:"):
		for _, field := range splitCPE23(strings.TrimPrefix(cpe, "cpe:2.3:")) {
			fields = append(fields, strings.ToLower(cpe23Unescape(field)))
		}
	case strings.HasPrefix(cpe, "cpe:/"):
		for _, field := range strings.Split(strings.TrimPrefix(cpe, "cpe:/"), ":") {
			if decoded, err := url.PathUnescape(field); err == nil {
				field = decoded
			}
			fields = append(fields, strings.ToLower(field))
		}
	default:
		return parsedCPE{}, false
	}
	fields = append(fields, "", "", "", "", "")
	c := parsedCPE{part: fields[0], vendor: fields[1], product: fields[2]}
	if cpeUnset[c.vendor] || cpeUnset[c.product] {
		return parsedCPE{}, false
	}
	if !cpeUnset[fields[3]] {
		c.version = fields[3]
		if !cpeUnset[fields[4]] {
			c.version += ":" + fields[4]
		}
	}
	return c, true
}

func cpe23Unescape(field string) string {
	var b strings.Builder
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+1 < len(field) {
			i++
		}
		b.WriteByte(field[i])
	}
	return b.String()
}

// splitCPE23 splits CPE 2.3 fields on the colons a backslash does not escape.
func splitCPE23(s string) []string {
	var fields []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case ':':
			fields = append(fields, s[start:i])
			start = i + 1
		}
	}
	return append(fields, s[start:])
}
