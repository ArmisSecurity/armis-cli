// Package repo provides repository scanning functionality.
package repo

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/api"
	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/output"
	"github.com/ArmisSecurity/armis-cli/internal/progress"
	"github.com/ArmisSecurity/armis-cli/internal/scan"
	"github.com/ArmisSecurity/armis-cli/internal/util"
)

// MaxRepoSize is the maximum allowed size for repositories.
const MaxRepoSize = 2 * 1024 * 1024 * 1024

// StatusAccepted is the ScanResult status of an async scan: the upload landed
// and the scan was triggered, but its results were not waited for.
const StatusAccepted = "accepted"

// Scanner scans repositories for security vulnerabilities.
type Scanner struct {
	client                *api.Client
	noProgress            bool
	tenantID              string
	pageLimit             int
	includeTests          bool
	timeout               time.Duration
	includeNonExploitable bool
	pollInterval          time.Duration
	fetchRetryInterval    time.Duration
	includeFiles          *FileList
	sbomVEXOpts           *scan.SBOMVEXOptions
	detectGitHints        bool
	sbomFilesLimit        int
	projectID             string
	trigger               string
	branch                string
	projectResolver       ProjectResolver
	projectRunReporter    ProjectRunReporter
	async                 bool
}

// NewScanner creates a new repository scanner with the given configuration.
func NewScanner(client *api.Client, noProgress bool, tenantID string, pageLimit int, includeTests bool, timeout time.Duration, includeNonExploitable bool) *Scanner {
	return &Scanner{
		client:                client,
		noProgress:            noProgress,
		tenantID:              tenantID,
		pageLimit:             pageLimit,
		includeTests:          includeTests,
		timeout:               timeout,
		includeNonExploitable: includeNonExploitable,
		pollInterval:          5 * time.Second,
		fetchRetryInterval:    10 * time.Second,
	}
}

// WithPollInterval sets a custom poll interval for the scanner (used for testing).
func (s *Scanner) WithPollInterval(d time.Duration) *Scanner {
	s.pollInterval = d
	return s
}

// WithFetchRetryInterval sets a custom retry interval for result fetching (used for testing).
func (s *Scanner) WithFetchRetryInterval(d time.Duration) *Scanner {
	s.fetchRetryInterval = d
	return s
}

// WithIncludeFiles sets a specific list of files to scan instead of the entire directory.
func (s *Scanner) WithIncludeFiles(fl *FileList) *Scanner {
	s.includeFiles = fl
	return s
}

// WithSBOMVEXOptions sets SBOM and VEX generation options.
func (s *Scanner) WithSBOMVEXOptions(opts *scan.SBOMVEXOptions) *Scanner {
	s.sbomVEXOpts = opts
	return s
}

// WithSBOMFiles asks the backend to scan the repository's SBOM files alongside
// the code, at most limit of them (the backend may lower it further).
func (s *Scanner) WithSBOMFiles(limit int) *Scanner {
	s.sbomFilesLimit = limit
	return s
}

// WithGitHints enables best-effort git-hint detection (repo_name, git_sha,
// origin_sha) for incremental-scan baseline resolution (PPSC-1215). Callers
// should only enable this for full-repo-root scans — not for --changed or
// --include-files partial uploads, which are not faithful whole-repo snapshots.
func (s *Scanner) WithGitHints() *Scanner {
	s.detectGitHints = true
	return s
}

// WithProject publishes the scan as a run of the AppSec project projectID,
// stamped with trigger ("cli_ci" or "cli_dev"). Without it the scan is not
// tied to any project.
func (s *Scanner) WithProject(projectID, trigger string) *Scanner {
	s.projectID = projectID
	s.trigger = trigger
	return s
}

// WithBranch files a published scan's run under branch, instead of the branch
// DetectBranch finds. The caller checks it with ValidateBranch.
func (s *Scanner) WithBranch(branch string) *Scanner {
	s.branch = branch
	return s
}

// ProjectResolver finds or creates the project a published scan is recorded
// on, and returns its id and the run's trigger. It gets what the scan's root
// .armisignore holds, for a first-time project setup, and reports whether it
// changed that file: the scan then reloads it, so the setup's filters already
// apply to this scan.
type ProjectResolver func(ctx context.Context, ignore IgnoreSummary) (projectID, trigger string, ignoreChanged bool, err error)

// WithProjectResolver publishes the scan to the project resolve returns. Scan
// calls it once its local checks have passed (path, .armisignore, size) and
// before it tars and uploads. So a scan that fails those checks never creates
// a project, while a credential or naming problem still surfaces before the
// upload. Its error is returned unwrapped.
func (s *Scanner) WithProjectResolver(resolve ProjectResolver) *Scanner {
	s.projectResolver = resolve
	return s
}

// ProjectRunReporter hears what /ingest/scan said of a published scan's run:
// nil when the server predates project runs.
type ProjectRunReporter func(run *model.ProjectRun)

// WithProjectRunReporter hands report whether the published scan was recorded
// as a run of its project, once the scan is initiated and before its results
// are waited for. A scan that is not published reports nothing.
func (s *Scanner) WithProjectRunReporter(report ProjectRunReporter) *Scanner {
	s.projectRunReporter = report
	return s
}

// WithAsync makes Scan return as soon as the scan is accepted (uploaded and
// triggered) instead of waiting for its results. The returned ScanResult has
// Status StatusAccepted and no findings.
func (s *Scanner) WithAsync() *Scanner {
	s.async = true
	return s
}

// Scan scans a repository at the given path.
func (s *Scanner) Scan(ctx context.Context, path string) (*model.ScanResult, error) {
	// armis:ignore cwe:22 reason:SanitizePath IS the path traversal prevention; rejects invalid paths before further use
	if _, err := util.SanitizePath(path); err != nil {
		return nil, fmt.Errorf("invalid repository path: %w", err)
	}

	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve path: %w", err)
	}

	info, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat path: %w", err)
	}

	if !info.IsDir() {
		return nil, fmt.Errorf("path is not a directory: %s", absPath)
	}

	plan, err := s.planUpload(absPath, true)
	if err != nil {
		return nil, err
	}

	if s.projectResolver != nil {
		projectID, trigger, ignoreChanged, err := s.projectResolver(ctx, plan.ignore)
		if err != nil {
			return nil, err
		}
		s.projectID, s.trigger = projectID, trigger
		// A first-time project setup wrote the root .armisignore: this scan
		// applies it, without repeating the file's warnings.
		if ignoreChanged {
			if plan, err = s.planUpload(absPath, false); err != nil {
				return nil, err
			}
		}
	}
	tarFunc, suppressionConfig := plan.tarFunc, plan.suppressionConfig

	spinner := progress.NewSpinnerWithContext(ctx, "Preparing repository for upload...", s.noProgress)
	spinner.Start()
	defer spinner.Stop()

	// Write the tar.gz to a temp file first, then upload from disk. Real S3
	// requires Content-Length on POST, so we need to know the *compressed*
	// body size before sending — gzip output size isn't known up front.
	// Disk-based buffering also makes the upload retryable in the future
	// without re-tarring.
	// armis:ignore cwe:770 reason:one temp tarball per CLI run, removed on return; its input is capped by the MaxRepoSize check above
	tmpFile, err := os.CreateTemp("", "armis-repo-*.tar.gz")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp tarball: %w", err)
	}
	tmpPath := tmpFile.Name()
	tmpFileClosed := false
	defer func() {
		// Best-effort close on early-exit paths (errors before the explicit
		// Close below). Any close error here is irrelevant because we're
		// already returning a different error. The post-upload Close is
		// handled explicitly so its error is surfaced.
		if !tmpFileClosed {
			_ = tmpFile.Close()
		}
		_ = os.Remove(tmpPath)
	}()

	// Honor cancellation before starting the tar walk.
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}
	if tarErr := tarFunc(tmpFile); tarErr != nil {
		return nil, fmt.Errorf("failed to tar directory: %w", tarErr)
	}
	if err := tmpFile.Sync(); err != nil {
		return nil, fmt.Errorf("failed to flush tarball: %w", err)
	}
	tarInfo, err := tmpFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat tarball: %w", err)
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to rewind tarball: %w", err)
	}

	spinner.Update("Uploading to Armis Cloud...")

	ingestOpts := api.IngestOptions{
		TenantID:     s.tenantID,
		ArtifactType: "repo",
		Filename:     filepath.Base(absPath) + ".tar.gz",
		Data:         tmpFile,
		Size:         tarInfo.Size(),

		IncludeSBOMFiles: s.sbomFilesLimit,
	}
	if s.sbomVEXOpts != nil {
		ingestOpts.GenerateSBOM = s.sbomVEXOpts.GenerateSBOM
		ingestOpts.SBOMFormat = s.sbomVEXOpts.SBOMFormat
		ingestOpts.GenerateVEX = s.sbomVEXOpts.GenerateVEX
		if s.sbomVEXOpts.BOM != nil {
			ingestOpts.BOMTypes = s.sbomVEXOpts.BOM.Types
			ingestOpts.BOMFormat = s.sbomVEXOpts.BOM.Format
		}
		ingestOpts.ScanType = s.sbomVEXOpts.ScanType()
	}

	// Best-effort git hints for incremental-scan baseline resolution. Detection
	// never fails the upload — undetected fields are simply omitted. Only runs
	// for full-repo-root scans (enabled via WithGitHints by the command layer
	// when neither --changed nor --include-files is set).
	if s.detectGitHints {
		hints := DetectGitHints(absPath)
		ingestOpts.RepoName = hints.RepoName
		ingestOpts.GitSHA = hints.GitSHA
		ingestOpts.OriginSHA = hints.OriginSHA
	}

	// Only a published scan names a project, and the branch its run is filed
	// under; otherwise the request carries nothing project-related.
	ingestOpts.ProjectID = s.projectID
	ingestOpts.Trigger = s.trigger
	if s.projectID != "" {
		ingestOpts.Branch = s.branch
		if ingestOpts.Branch == "" {
			ingestOpts.Branch = DetectBranch(absPath)
		}
	}

	started, err := s.client.StartIngestScan(ctx, ingestOpts)
	if err != nil {
		return nil, fmt.Errorf("failed to upload repository: %w", err)
	}
	scanID := started.ScanID
	scan.RecordScanStarted(s.client.BaseURL(), s.tenantID, scanID, "repo", filepath.Base(absPath))

	// Close the tarball explicitly now that StartIngest has finished reading it.
	// A failure here means buffered writes never reached disk; the upload
	// already succeeded so the bytes on S3 are fine, but flagging this lets
	// the user know that something is off with their local environment
	// (e.g. disk full, network filesystem disconnect) rather than swallowing
	// it silently in the deferred cleanup.
	tmpFileClosed = true
	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("failed to close temp tarball: %w", err)
	}

	spinner.Stop()
	styles := output.GetStyles()
	fmt.Fprintf(os.Stderr, "%s %s\n\n",
		styles.MutedText.Render("Scan initiated with ID:"),
		styles.ScanID.Render(scanID))
	if s.projectID != "" && s.projectRunReporter != nil {
		s.projectRunReporter(started.ProjectRun)
	}

	// Async: the scan is accepted once /ingest/scan succeeds. Its ID is in the
	// scan history above, so `scan status` can follow it up.
	if s.async {
		return &model.ScanResult{ScanID: scanID, Status: StatusAccepted}, nil
	}

	// The scan timeout bounds the wait for the scan and, for a recorded run,
	// for its findings history.
	waitStarted := time.Now()
	waitMessage := s.sbomVEXOpts.WaitMessage()
	analysisSpinner := progress.NewSpinnerWithContext(ctx, waitMessage, s.noProgress)
	analysisSpinner.Start()
	defer analysisSpinner.Stop()

	_, err = s.client.WaitForIngest(ctx, s.tenantID, scanID, s.pollInterval, s.timeout,
		func(status model.IngestStatusData) {
			analysisSpinner.Update(scan.FormatScanStatus(status.ScanStatus, waitMessage))
		})
	elapsed := analysisSpinner.GetElapsed()
	analysisSpinner.Stop()
	if err != nil {
		return nil, fmt.Errorf("failed to wait for scan: %w", err)
	}

	fmt.Fprintf(os.Stderr, "%s %s\n\n",
		styles.MutedText.Render("Scan completed in"),
		styles.Duration.Render(scan.FormatElapsed(elapsed)))

	// A BOM-only scan has no findings to fetch.
	if s.sbomVEXOpts.BOMOnly() {
		return scan.BOMOnlyResult(ctx, s.client, s.tenantID, scanID, filepath.Base(absPath), s.sbomVEXOpts)
	}

	fetchSpinner := progress.NewSpinnerWithContext(ctx, "Retrieving results...", s.noProgress)
	fetchSpinner.Start()
	defer fetchSpinner.Stop()

	// A run Armis recorded is read from AppSec; any other scan the legacy way.
	var result *model.ScanResult
	var noResults bool
	if run := recordedProjectRun(started.ProjectRun); run != nil {
		result, noResults, err = s.recordedRunResult(ctx, scanID, *run, waitStarted.Add(s.timeout), fetchSpinner)
	} else {
		findings, fetchErr := s.fetchNormalizedFindings(ctx, scanID, fetchSpinner)
		if errors.Is(fetchErr, context.Canceled) {
			// A cancel, not results that failed to arrive (exit 130).
			fetchSpinner.Stop()
			return nil, fetchErr
		}
		result, noResults, err = s.normalizedResultOf(scanID, findings, fetchErr, fetchSpinner)
	}
	if err != nil {
		return nil, err
	}

	fetchSpinner.Stop()

	// Always check artifact scan results: this surfaces scanner-skip warnings
	// (e.g. appsec-v2 skipped for exceeding a file-count limit) even when the
	// user didn't request SBOM/VEX generation. Download() no-ops the SBOM/VEX
	// download steps when s.sbomVEXOpts is nil.
	// A recorded run's partial state has been warned of already.
	skipReason, bomFailures, partial, err := scan.DownloadArtifacts(ctx, s.client, s.tenantID, scanID, filepath.Base(absPath), s.sbomVEXOpts, result.Partial)
	if err != nil {
		return nil, err
	}
	if noResults && skipReason == "" {
		scan.WarnNoScanResults(scanID)
		return nil, &output.ErrResultsIncomplete{ScanID: scanID}
	}

	// Local suppressions on top of the server's: the root .armisignore's
	// directives, then inline armis:ignore comments, each on the findings not
	// yet suppressed.
	if suppressionConfig != nil && !suppressionConfig.IsEmpty() {
		ApplySuppression(result.Findings, suppressionConfig)
	}
	ApplyInlineSuppression(result.Findings, absPath)
	if suppressed := countSuppressed(result.Findings); suppressed > 0 {
		result.Summary = recomputeSummary(result.Findings, suppressed, result.Summary.FilteredNonExploitable)
	}

	result.Summary.ScannerSkipReason = skipReason
	result.BOMFailures = bomFailures
	result.Partial = partial

	return result, nil
}

// uploadPlan is what a scan uploads: the archive and its size, with the
// suppression directives and the .armisignore summary that come with it.
type uploadPlan struct {
	rawSize           int64
	tarFunc           func(io.Writer) error
	suppressionConfig *SuppressionConfig
	ignore            IgnoreSummary
}

// planUpload reads the .armisignore files and measures what the scan
// uploads. warn prints the files' warnings: a reload after a first-time
// project setup doesn't repeat them.
func (s *Scanner) planUpload(absPath string, warn bool) (*uploadPlan, error) {
	plan := &uploadPlan{ignore: IgnoreSummary{Root: absPath}}

	if s.includeFiles != nil {
		// Targeted file scanning mode — only load suppression directives from root
		// .armisignore (no tree walk needed since IgnoreMatcher isn't used for tar).
		// It is never published, so it never runs a project setup.
		suppressionConfig, suppErr := LoadSuppressionConfig(absPath)
		if suppErr != nil {
			return nil, fmt.Errorf("failed to load suppression config: %w", suppErr)
		}
		plan.suppressionConfig = suppressionConfig

		existing, warnings := s.includeFiles.ValidateExistence()
		for _, w := range warnings {
			cli.PrintWarning(w)
		}

		if len(existing) == 0 {
			return nil, fmt.Errorf("no files to scan: all specified files are missing or are directories")
		}

		rawSize, sizeErr := calculateFilesSize(absPath, existing)
		if sizeErr != nil {
			return nil, fmt.Errorf("failed to calculate files size: %w", sizeErr)
		}
		plan.rawSize = rawSize

		plan.tarFunc = func(w io.Writer) error {
			return s.tarGzFiles(absPath, existing, w)
		}
	} else {
		// Full directory scanning mode — walk tree for both ignore patterns and directives.
		ignoreMatcher, suppCfg, loadErr := loadArmisIgnore(absPath, warn)
		if loadErr != nil {
			return nil, fmt.Errorf("failed to load .armisignore: %w", loadErr)
		}
		plan.suppressionConfig = suppCfg
		plan.ignore = summarizeIgnore(absPath)

		rawSize, sizeErr := calculateDirSize(absPath, s.includeTests, ignoreMatcher)
		if sizeErr != nil {
			return nil, fmt.Errorf("failed to calculate directory size: %w", sizeErr)
		}
		plan.rawSize = rawSize

		plan.tarFunc = func(w io.Writer) error {
			return s.tarGzDirectory(absPath, w, ignoreMatcher)
		}
	}

	if plan.rawSize > MaxRepoSize {
		return nil, fmt.Errorf("directory size (%d bytes) exceeds maximum allowed size (%d bytes)", plan.rawSize, MaxRepoSize)
	}
	return plan, nil
}

func (s *Scanner) tarGzDirectory(sourcePath string, writer io.Writer, ignoreMatcher *IgnoreMatcher) (err error) {
	gzWriter := gzip.NewWriter(writer)
	defer func() {
		if closeErr := gzWriter.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	tarWriter := tar.NewWriter(gzWriter)
	defer func() {
		if closeErr := tarWriter.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	return filepath.Walk(sourcePath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(sourcePath, path)
		if err != nil {
			return err
		}

		if ignoreMatcher != nil && ignoreMatcher.Match(relPath, info.IsDir()) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if shouldSkip(path, info, s.includeTests) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// Skip symlinks to avoid security risks (symlinks pointing outside repo)
		// and potential issues (broken symlinks, loops)
		// Note: filepath.Walk provides FileInfo from os.Lstat (it does not follow
		// symlinks), so we can use info.Mode() to detect if the path itself is a
		// symlink.
		if info.Mode()&os.ModeSymlink != 0 {
			cli.PrintWarningf("skipping symlink %s", relPath)
			return nil
		}

		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}

		// Use forward slashes for tar paths (standard convention for cross-platform compatibility)
		header.Name = filepath.ToSlash(relPath)

		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}

		if !info.IsDir() {
			// armis:ignore cwe:22 reason:path is yielded by filepath.Walk(sourcePath,...) which only produces descendants of sourcePath; symlinks are skipped above preventing escape
			file, err := os.Open(path) // #nosec G304 G122 - path is from filepath.Walk within repo; os.Root API not available in Go 1.25
			if err != nil {
				return err
			}
			// armis:ignore cwe:253 reason:Close error on read-only file is non-actionable; io.Copy catches read failures
			defer file.Close() //nolint:errcheck

			if _, err := io.Copy(tarWriter, file); err != nil {
				return err
			}
		}

		return nil
	})
}

// isPathContained verifies that absPath is contained within baseDir.
// This is a defense-in-depth check to prevent path traversal attacks,
// complementing the SafeJoinPath validation performed at file list parsing.
func isPathContained(baseDir, absPath string) bool {
	rel, err := filepath.Rel(baseDir, absPath)
	if err != nil {
		return false
	}
	// Path escapes if it starts with ".." or is absolute
	return !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel)
}

func (s *Scanner) tarGzFiles(repoRoot string, files []string, writer io.Writer) (err error) {
	gzWriter := gzip.NewWriter(writer)
	defer func() {
		if closeErr := gzWriter.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	tarWriter := tar.NewWriter(gzWriter)
	defer func() {
		if closeErr := tarWriter.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()

	// Note: The 'err' variables declared with := inside the loop shadow the named return value.
	// This is intentional - direct returns like 'return copyErr' still set the named return,
	// allowing the deferred close functions above to check if an error occurred.
	//
	// Security: TOCTOU (Time-of-Check-Time-of-Use) between ValidateExistence and file
	// operations is an acceptable risk here. Files that disappear between validation and
	// usage are gracefully handled with warnings. Symlinks are explicitly skipped to
	// prevent escape attacks. Path traversal is prevented by SafeJoinPath validation
	// and defense-in-depth isPathContained checks.
	filesWritten := 0
	for _, relPath := range files {
		absPath := filepath.Join(repoRoot, relPath)

		// Defense-in-depth: verify path is within repo root
		if !isPathContained(repoRoot, absPath) {
			cli.PrintWarningf("skipping path outside repository: %s", relPath)
			continue
		}

		// Use Lstat to detect symlinks without following them
		info, err := os.Lstat(absPath)
		if err != nil {
			// Skip files that don't exist (may have been deleted)
			cli.PrintWarningf("skipping %s: %v", relPath, err)
			continue
		}

		// Skip symlinks for security (must check before IsDir since symlinks to dirs would pass)
		if info.Mode()&os.ModeSymlink != 0 {
			cli.PrintWarningf("skipping symlink %s", relPath)
			continue
		}

		// Skip directories - we only handle files (checked after symlink to avoid following symlinks to dirs)
		if info.IsDir() {
			continue
		}

		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}

		// Use forward slashes for tar paths
		header.Name = filepath.ToSlash(relPath)

		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}

		file, err := os.Open(absPath) // #nosec G304 - path is validated via SafeJoinPath
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tarWriter, file)
		closeErr := file.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		filesWritten++
	}

	if filesWritten == 0 {
		return fmt.Errorf("no files were added to archive")
	}

	return nil
}

// ErrSizeOverflow is returned when accumulated file sizes exceed math.MaxInt64.
var ErrSizeOverflow = errors.New("total size overflow: exceeds maximum representable value")

// safeAddSize adds fileSize to current, returning ErrSizeOverflow on int64 overflow.
func safeAddSize(current, fileSize int64) (int64, error) {
	if fileSize > 0 && current > math.MaxInt64-fileSize {
		return 0, ErrSizeOverflow
	}
	return current + fileSize, nil
}

func calculateFilesSize(repoRoot string, files []string) (int64, error) {
	var size int64
	for _, relPath := range files {
		absPath := filepath.Join(repoRoot, relPath)

		// Defense-in-depth: verify path is within repo root
		if !isPathContained(repoRoot, absPath) {
			continue // Skip paths outside repository
		}

		// armis:ignore cwe:22 reason:absPath already validated by isPathContained above
		info, err := os.Stat(absPath)
		if err != nil {
			continue // Skip non-existent files
		}
		if !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			var addErr error
			size, addErr = safeAddSize(size, info.Size())
			if addErr != nil {
				return 0, fmt.Errorf("calculating files size: %w", addErr)
			}
		}
	}
	return size, nil
}

func calculateDirSize(path string, includeTests bool, ignoreMatcher *IgnoreMatcher) (int64, error) {
	var size int64
	err := filepath.Walk(path, func(filePath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		relPath, err := filepath.Rel(path, filePath)
		if err != nil {
			return err
		}

		if ignoreMatcher != nil && ignoreMatcher.Match(relPath, info.IsDir()) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if shouldSkip(filePath, info, includeTests) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		// Skip symlinks for consistency with tarGzDirectory
		// filepath.Walk already uses Lstat, so we can check info.Mode() directly
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}

		if !info.IsDir() {
			var addErr error
			size, addErr = safeAddSize(size, info.Size())
			if addErr != nil {
				return fmt.Errorf("calculating directory size: %w", addErr)
			}
			if size > MaxRepoSize {
				return fmt.Errorf("directory size exceeds maximum allowed size (%d bytes)", MaxRepoSize)
			}
		}
		return nil
	})
	return size, err
}

func shouldSkip(path string, info os.FileInfo, includeTests bool) bool {
	name := info.Name()

	skipDirs := []string{
		".git", ".svn", ".hg",
		"node_modules", "vendor", "venv", ".venv",
		"__pycache__", ".pytest_cache",
		"target", "build", "dist", ".next",
		".idea", ".vscode",
	}

	if !includeTests {
		skipDirs = append(skipDirs, "tests", "test", "__tests__", "spec", "specs")
	}

	for _, dir := range skipDirs {
		if info.IsDir() && name == dir {
			return true
		}
		if strings.Contains(path, string(filepath.Separator)+dir+string(filepath.Separator)) {
			return true
		}
	}

	if !includeTests && !info.IsDir() && isTestFile(name) {
		return true
	}

	return false
}

func isTestFile(name string) bool {
	testPatterns := []string{
		"_test.go",
		"_test.py", "test_",
		".test.js", ".spec.js", ".test.jsx", ".spec.jsx",
		".test.ts", ".spec.ts", ".test.tsx", ".spec.tsx",
		"Test.java", "Tests.java",
		"Test.cs", "Tests.cs",
		"_spec.rb", "_test.rb",
		"Test.php", "_test.php",
		"Tests.swift", "Test.swift",
		"Test.kt", "Tests.kt",
		"Test.scala", "Spec.scala",
		"_test.c", "_test.cpp", "Test.cpp", "_test.cc", "Test.cc",
		"_test.exs",
		"_test.clj",
		"Spec.hs", "Test.hs",
		"_test.dart",
		"_test.R",
		"_test.jl",
		"_test.lua",
		"_test.rs",
		"_test.m", "_test.mm",
		".test.vue",
		"_test.erl",
	}

	for _, pattern := range testPatterns {
		if strings.HasSuffix(name, pattern) {
			return true
		}
		if strings.HasPrefix(name, "test_") && (strings.HasSuffix(name, ".py") || strings.HasSuffix(name, ".R")) {
			return true
		}
	}

	// Heuristic for Perl test files: `.t` files without an additional dot extension (e.g., `foo.t`).
	if strings.HasSuffix(name, ".t") && strings.Count(name, ".") == 1 {
		return true
	}

	return false
}

// fetchNormalizedFindings reads a scan's findings the legacy way, from
// /ingest/normalized-results, retrying a read that fails transiently.
func (s *Scanner) fetchNormalizedFindings(ctx context.Context, scanID string, spinner *progress.Spinner) ([]model.NormalizedFinding, error) {
	var findings []model.NormalizedFinding
	var err error
	for attempt := 1; attempt <= maxFetchRetries; attempt++ {
		findings, err = s.client.FetchAllNormalizedResults(ctx, s.tenantID, scanID, s.pageLimit)
		if err == nil || !isRetryableError(err) {
			break
		}
		if attempt < maxFetchRetries {
			spinner.Update(fmt.Sprintf("Retrieving results (retry %d/%d)...", attempt, maxFetchRetries-1))
			if werr := waitToRetry(ctx, s.fetchRetryInterval); werr != nil {
				return nil, werr
			}
		}
	}
	return findings, err
}

// waitToRetry waits d before a read is retried, or until ctx ends: it then
// returns ctx's error, so a Ctrl+C during the wait cancels at once.
func waitToRetry(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// normalizedResultOf is the result of a legacy read. No result entry at all
// is decided once the skip reason is known (the second result): a skipped
// scanner explains it, anything else means the results are gone. Any other
// failed read is ErrResultsIncomplete.
func (s *Scanner) normalizedResultOf(scanID string, findings []model.NormalizedFinding, err error, spinner *progress.Spinner) (*model.ScanResult, bool, error) {
	noResults := errors.Is(err, api.ErrNoScanResults)
	if err != nil && !noResults {
		spinner.Stop()
		cli.PrintWarningf("Failed to retrieve results: %v", err)
		cli.PrintWarningf("Scan completed successfully. Results are available with scan ID: %s", scanID)
		return nil, false, &output.ErrResultsIncomplete{ScanID: scanID}
	}
	return buildScanResult(scanID, findings, s.client.IsDebug(), s.includeNonExploitable), noResults, nil
}

// isRetryableError returns true for transient errors (timeouts, network errors,
// 5xx server errors) and false for permanent errors (4xx, decode failures).
func isRetryableError(err error) bool {
	// Results may land a moment after the scan reports COMPLETED.
	if errors.Is(err, api.ErrNoScanResults) {
		return true
	}
	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= 500
	}
	var appSecErr *api.AppSecError
	if errors.As(err, &appSecErr) {
		return appSecErr.StatusCode >= 500
	}
	// Timeout and network errors are retryable
	return errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err)
}

func buildScanResult(scanID string, normalizedFindings []model.NormalizedFinding, debug bool, includeNonExploitable bool) *model.ScanResult {
	findings, filteredCount := convertNormalizedFindings(normalizedFindings, debug, includeNonExploitable)

	summary := model.Summary{
		Total:                  len(findings),
		BySeverity:             make(map[model.Severity]int),
		ByType:                 make(map[model.FindingType]int),
		ByCategory:             make(map[string]int),
		FilteredNonExploitable: filteredCount,
	}

	for _, finding := range findings {
		summary.BySeverity[finding.Severity]++
		summary.ByType[finding.Type]++
		if finding.FindingCategory != "" {
			summary.ByCategory[finding.FindingCategory]++
		}
	}

	return &model.ScanResult{
		ScanID:   scanID,
		Status:   "completed",
		Findings: findings,
		Summary:  summary,
	}
}

func convertNormalizedFindings(normalizedFindings []model.NormalizedFinding, debug bool, includeNonExploitable bool) ([]model.Finding, int) {
	var findings []model.Finding
	filteredCount := 0

	for i, nf := range normalizedFindings {
		if isEmptyFinding(nf) {
			continue
		}

		if !includeNonExploitable && scan.ShouldFilterByExploitability(nf.NormalizedTask.Labels) {
			filteredCount++
			continue
		}

		if debug {
			// Create a sanitized copy for debug output to prevent secret exposure
			debugCopy := nf
			if debugCopy.NormalizedTask.ExtraData.CodeLocation.Snippet != nil {
				masked := util.MaskSecretInLine(*debugCopy.NormalizedTask.ExtraData.CodeLocation.Snippet)
				debugCopy.NormalizedTask.ExtraData.CodeLocation.Snippet = &masked
			}
			if len(debugCopy.NormalizedTask.ExtraData.CodeLocation.CodeSnippetLines) > 0 {
				debugCopy.NormalizedTask.ExtraData.CodeLocation.CodeSnippetLines =
					util.MaskSecretInLines(debugCopy.NormalizedTask.ExtraData.CodeLocation.CodeSnippetLines)
			}
			if debugCopy.NormalizedTask.ExtraData.Fix != nil {
				debugCopy.NormalizedTask.ExtraData.Fix = scan.MaskFixSecrets(debugCopy.NormalizedTask.ExtraData.Fix)
			}
			rawJSON, err := json.Marshal(debugCopy)
			if err != nil {
				fmt.Fprintf(os.Stderr, "\n=== DEBUG: Finding #%d JSON Marshal Error: %v ===\n\n", i+1, err)
			} else {
				// armis:ignore cwe:532 reason:--debug dump of an API body; util.MaskForDebug redacts presigned URL credentials and masks secrets before it is printed
				fmt.Fprintf(os.Stderr, "\n=== DEBUG: Finding #%d Raw JSON ===\n%s\n=== END DEBUG ===\n\n", i+1, util.MaskForDebug(rawJSON))
			}
		}

		finding := model.Finding{
			ID:                      nf.NormalizedTask.FindingID,
			Severity:                scan.MapSeverity(nf.NormalizedRemediation.ToolSeverity),
			Description:             nf.NormalizedRemediation.Description,
			CVEs:                    nf.NormalizedRemediation.VulnerabilityTypeMetadata.CVEs,
			CWEs:                    nf.NormalizedRemediation.VulnerabilityTypeMetadata.CWEs,
			OWASPCategories:         nf.NormalizedRemediation.VulnerabilityTypeMetadata.OWASPCategories,
			LongDescriptionMarkdown: nf.NormalizedRemediation.VulnerabilityTypeMetadata.LongDescriptionMarkdown,
			URLs:                    nf.NormalizedRemediation.VulnerabilityTypeMetadata.URLs,
		}

		if finding.Description == "" {
			if nf.NormalizedRemediation.VulnerabilityTypeMetadata.LongDescriptionMarkdown != "" {
				finding.Description = nf.NormalizedRemediation.VulnerabilityTypeMetadata.LongDescriptionMarkdown
			} else if nf.NormalizedTask.LongDescription != nil {
				finding.Description = *nf.NormalizedTask.LongDescription
			}
		}

		finding.Description = cleanDescription(finding.Description)

		if nf.NormalizedRemediation.FindingCategory != nil {
			if category, ok := nf.NormalizedRemediation.FindingCategory.(string); ok {
				finding.FindingCategory = category
			}
		}

		loc := nf.NormalizedTask.ExtraData.CodeLocation
		if loc.FileName != nil {
			finding.File = *loc.FileName
		}
		if loc.StartLine != nil {
			finding.StartLine = *loc.StartLine
		}
		if loc.EndLine != nil {
			finding.EndLine = *loc.EndLine
		}
		if loc.StartCol != nil {
			finding.StartColumn = *loc.StartCol
		}
		if loc.EndCol != nil {
			finding.EndColumn = *loc.EndCol
		}

		if len(loc.CodeSnippetLines) > 0 {
			finding.CodeSnippet = strings.Join(loc.CodeSnippetLines, "\n")
		} else if loc.Snippet != nil {
			finding.CodeSnippet = *loc.Snippet
		}

		if loc.SnippetStartLine != nil {
			finding.SnippetStartLine = *loc.SnippetStartLine
		}

		// Extract fix data if present
		if nf.NormalizedTask.ExtraData.Fix != nil {
			finding.Fix = nf.NormalizedTask.ExtraData.Fix
		}

		// Extract validation data if present
		if nf.NormalizedTask.ExtraData.FindingValidation != nil {
			finding.Validation = nf.NormalizedTask.ExtraData.FindingValidation
		}

		finding.Type = scan.DeriveFindingType(
			len(nf.NormalizedRemediation.VulnerabilityTypeMetadata.CVEs) > 0,
			loc.HasSecret,
			finding.FindingCategory,
		)

		if loc.HasSecret && finding.CodeSnippet != "" {
			finding.CodeSnippet = util.MaskSecretInLine(finding.CodeSnippet)
		}

		// Mask secrets in fix data to prevent leaking secrets through proposed fixes
		if loc.HasSecret && finding.Fix != nil {
			finding.Fix = scan.MaskFixSecrets(finding.Fix)
		}

		finding.Title = generateFindingTitle(&finding)

		findings = append(findings, finding)
	}

	return findings, filteredCount
}

func cleanDescription(desc string) string {
	lines := strings.Split(desc, "\n")
	var cleaned []string

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Code_location -") ||
			strings.HasPrefix(line, "Code Blob -") ||
			strings.HasPrefix(line, "Confidence -") {
			continue
		}
		if line != "" {
			cleaned = append(cleaned, line)
		}
	}

	return strings.Join(cleaned, " ")
}

// generateFindingTitle creates a descriptive title for SARIF output.
// Delegates to the shared implementation in the scan package.
func generateFindingTitle(finding *model.Finding) string {
	return scan.GenerateFindingTitle(finding)
}

func isEmptyFinding(nf model.NormalizedFinding) bool {
	hasDescription := nf.NormalizedRemediation.Description != "" ||
		nf.NormalizedRemediation.VulnerabilityTypeMetadata.LongDescriptionMarkdown != "" ||
		(nf.NormalizedTask.LongDescription != nil && *nf.NormalizedTask.LongDescription != "")

	hasCVEsOrCWEs := len(nf.NormalizedRemediation.VulnerabilityTypeMetadata.CVEs) > 0 ||
		len(nf.NormalizedRemediation.VulnerabilityTypeMetadata.CWEs) > 0

	hasCategory := nf.NormalizedRemediation.FindingCategory != nil

	return !hasDescription && !hasCVEsOrCWEs && !hasCategory
}
