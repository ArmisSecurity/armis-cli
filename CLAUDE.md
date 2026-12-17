# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Armis CLI is an enterprise-grade security scanning tool written in Go that integrates with Armis Cloud. It scans repositories and container images for security vulnerabilities, secrets, and license risks.

**Prerequisites:** Go 1.27.4+, [golangci-lint](https://golangci-lint.run/) v2.0+, Make

## Build Commands

```bash
make build          # Build binary to bin/armis-cli
make install        # Install binary to /usr/local/bin (or PREFIX)
make test           # Run all tests with verbose output (uses gotestsum if installed)
make lint           # Run golangci-lint
make clean          # Remove build artifacts
make release        # Build for all platforms (linux/darwin/windows, amd64/arm64)
make scan           # Run security scan on this repository (requires built binary)
make tools          # Install dev tools (gotestsum)
```

Run a single test:

```bash
go test -v ./internal/api -run TestClientStartIngest
go test -v ./internal/output/... -run TestHumanFormatter
```

## Architecture

### Entry Point and Command Structure

- `cmd/armis-cli/main.go` - Entry point. Sets version info, initializes colors via `cli.InitColors()`, calls `cmd.Execute()`.
- `internal/cmd/` - Cobra command definitions:
  - `root.go` - Root command with global flags. `PersistentPreRunE` initializes color mode, syncs output styles, and starts background update check. `getAuthProvider()` delegates to `auth.NewAuthProvider()`.
  - `scan.go` - Parent scan command with shared flags. Its `PersistentPreRunE` manually chains to `rootCmd.PersistentPreRunE` (Cobra does not auto-chain when a child also defines `PersistentPreRunE`). `scan <path>` is a shorthand that runs the same `runRepoScan` as `scan repo` (bare `scan` with no args/flags still prints help).
  - `scan_repo.go` - Repository scanning subcommand. `addRepoScanFlags()` registers its flags on both `scan repo` and `scan` (shared package vars).
  - `scan_project.go` - `--project`/`--report`/`--sync`/`--async` validation (before any I/O), project announcement, and the `--async` acceptance record (PPSC-1589)
  - `scan_image.go` - Container image scanning subcommand (`--tarball` flag for pre-exported images)
  - `bom.go`, `bom_repo.go`, `bom_image.go` - BOM-only scans (`bom repo`, `bom image`): `scan_type: "bom"`, BOM downloads through the `--bom` code, no findings
  - `auth.go` - Standalone `auth` command for testing JWT authentication (prints raw token)
  - `context.go` - Signal handling: `NewSignalContext()` creates context canceled on SIGINT/SIGTERM

### Core Packages

- `internal/auth/` - Authentication provider supporting two modes. JWT (priority): client credentials exchange at `/api/v1/auth/token`, auto-refresh 5min before expiry, tenant ID extracted from `customer_id` JWT claim. Basic (fallback): static token + explicit tenant ID. Implements `AuthHeaderProvider` interface used by the API client.
- `internal/api/` - API client for Armis Cloud. Two HTTP clients: one for general calls (60s timeout), one for uploads (streaming, no timeout, no retry). Functional options pattern (`WithHTTPClient()`, `WithUploadHTTPClient()`, `WithAllowLocalURLs()`). Upload uses `io.Pipe` streaming to avoid OOM on large files. Enforces HTTPS, validates presigned S3 URLs against SSRF.
- `internal/model/` - Data structures: `Finding` (23 fields), `ScanResult`, `Summary`, `Fix`, `FindingValidation` (with taint/reachability analysis), API response types (`NormalizedFinding`, pagination).
- `internal/output/` - Output formatters (human, json, sarif, junit) implementing the `Formatter` interface. `styles.go` defines ~50 lipgloss styles using Tailwind CSS color palette. `icons.go` defines Unicode constants (severity dots, box-drawing chars). `SyncColors()` switches between full-color and plain styles based on `cli.ColorsEnabled()`.
- `internal/cli/` - Centralized color state management. `InitColors(mode)` resolves `--color` flag (auto/always/never) with `NO_COLOR` env, `TERM=dumb`, and TTY detection on stderr. `PrintError()`/`PrintWarning()` parse JSON `{"detail":"..."}` from API errors for clean display.
- `internal/scan/repo/` - Repository scanner: creates tar.gz (with `.armisignore` support via go-git gitignore matcher), uploads, polls, fetches paginated results. Builder pattern with `WithPollInterval()`, `WithIncludeFiles()`, `WithSBOMVEXOptions()`, `WithProject()`, `WithProjectResolver()` (resolves the project after the local checks, just before the upload), `WithAsync()`.
- `internal/project/` - AppSec projects (PPSC-1589): `ValidateName()` (1-64 chars `[A-Za-z0-9._/-]`, alphanumeric at both ends, reserved words; never trims/renames), `Decide()` (publish = `--project` && (CI || `--report`); trigger `cli_ci`/`cli_dev`), `Resolve()` (exact-name lookup via the paginated case-insensitive `q` search, refuses case-only matches, creates a `ci_cd` project on a miss, recovers from a create race via the 409's `conflicting_project_id`; `ResolveOptions` carries the labels and the first-time setup), `setup.go` (the setup's `Labels` and `Filters`, their limits and parsing, and the `.armisignore` block they render, PPSC-2006). Client methods live in `internal/api/projects.go` (`AppSecError` parses the AppSec error envelope and FastAPI 422 lists).
- `internal/scan/image/` - Image scanner: validates image names via `distribution/reference`, uses docker/podman to export, then uploads. Also supports direct tarball scanning.
- `internal/scan/` - Shared scan utilities: `status.go` (status formatting, severity mapping), `finding_type.go` (classifies findings as VULNERABILITY/SCA/SECRET/MISCONFIG/LICENSE), `sbom_vex.go` (downloads SBOM/VEX and `--bom` files from presigned S3 URLs), `bom.go` (BOM types and formats, results keys and file names for `--bom`), `image/manifest.go` (reads `image_ref` from the `manifest.json` of a `--tarball`).
- `internal/progress/` - Braille-dot spinner with timer display, lipgloss styling, cursor hiding, CI detection (auto-disables animation). Context-aware with configurable timeout (default 30min). Upload progress via `NewReader()`/`NewWriter()` wrappers.
- `internal/update/` - Background version checker against GitHub Releases API with file-based caching (~/.cache/armis-cli/, 24h TTL). Semver comparison. Skipped in CI, dev builds.
- `internal/httpclient/` - HTTP client with exponential backoff retry (cenkalti/backoff). Retries on 5xx errors.
- `internal/util/` - Path sanitization (`SanitizePath`, `SafeJoinPath` for traversal prevention), secret masking (12 regex patterns), category formatting, control-character stripping for server text (`StripControl`).

### Key Interfaces

- `output.Formatter` - `Format()` and `FormatWithOptions()` for all output formatters
- `api.AuthHeaderProvider` - `GetAuthorizationHeader(ctx)` decouples auth from API client

### Scan Flow

1. `scan repo`/`scan <path>` only: if the scan is published (`--project` in CI, or with `--report`), the project is looked up or created via `/api/v1/appsec/projects` once the scanner's local checks (path, `.armisignore`, size) pass and before the upload, and its `project_id` + `trigger` are sent on `/ingest/scan`. Unpublished scans never call the projects API and send neither field.
2. Scanner creates compressed archive (repo tar.gz with `.armisignore` filtering) or exports image to tarball via docker/podman
3. For user-supplied tarballs (`scan image --tarball`), client validates extension + magic bytes before upload (`internal/scan/validate.go`)
4. API client runs the **split-flow ingest** (PPSC-894/895):
   - `POST /api/v1/ingest/presigned-url` — reserves a `scan_id`, returns a pre-signed S3 POST whose policy carries a `content-length-range` cap up to `MAX_UPLOAD_SIZE_MB`.
   - Multipart-POST the tarball directly to S3 using the returned `presigned_url` + `fields`. The CLI never sets an Authorization header on the S3 request — the signed `policy` field is the credential.
   - `POST /api/v1/ingest/scan` — the API head_objects the upload, transitions PENDING_UPLOAD → INITIATED, and dispatches to Prefect or SQS.
5. Client polls `/api/v1/ingest/status/` with spinner status updates until scan completes
6. Client fetches paginated results from `/api/v1/ingest/normalized-results` (cursor-based). A run `/ingest/scan` recorded (`project_run.recorded` with valid ids) is read from `/api/v1/appsec/projects/{project_id}/scans/{run_id}/findings?expand=detail&suppressed=include` instead (`repo/project_run.go`), and its rows mapped by `repo/project_findings.go`
7. `NormalizedFinding` converted to internal `model.Finding` (type classification, secret masking, code location extraction)
8. Results formatted for output; SBOM/VEX downloaded from presigned S3 URLs if requested
9. `ExitIfNeeded()` checks findings against `--fail-on` severity levels

### Key Constants

- Max repository size: 2GB (`repo.MaxRepoSize`)
- Max image size: 5GB (`image.MaxImageSize`)
- Default scan timeout: 60 minutes
- Default upload timeout: 10 minutes
- Page limit range: 1-1000 (default 500)

### Environment Variables

**Authentication:**

- `ARMIS_CLIENT_ID` - Client ID for JWT authentication (recommended)
- `ARMIS_CLIENT_SECRET` - Client secret for JWT authentication
- `ARMIS_API_TOKEN` - API token for Basic authentication (fallback)
- `ARMIS_TENANT_ID` - Tenant identifier (required only with Basic auth; JWT extracts it from token)

**API Configuration:**

- `ARMIS_API_URL` - Override base URL for Armis API (advanced; defaults based on --dev flag)
- `ARMIS_REGION` - Override Armis cloud region (equivalent to `--region`; used for region-aware authentication). Trimmed and lowercased; anything but `us1`, `eu1`, `au1` fails every command. `install` writes it, with `APPSEC_API_URL`, into each MCP `.env`
- `ARMIS_LOCAL_S3_ENDPOINT` - Comma-separated list of host:port entries for mock S3 services in local development (e.g., `awsmock-dev:4566,localstack:4566`). **SECURITY:** Only enabled when `ARMIS_API_URL` is localhost or RFC 1918 private IP. Allows HTTP access to configured hosts for SBOM/VEX downloads. Blocked for all remote/cloud endpoints.

**Output Configuration:**

- `ARMIS_FORMAT` - Default output format
- `ARMIS_PAGE_LIMIT` - Results pagination size
- `ARMIS_THEME` - Terminal background theme: auto, dark, light (default: auto)

**Other:**

- `ARMIS_NO_UPDATE_CHECK` - Disable automatic version update checking

When both JWT and Basic credentials are configured, JWT takes precedence.

### Styling Architecture

Terminal output uses lipgloss with a centralized two-phase initialization:

1. `main.go` calls `cli.InitColors(auto)` early for error display
2. `root.PersistentPreRunE` re-initializes with the `--color` flag value, applies `--theme` override, then calls `output.SyncColors()` to set the active style set (`DefaultStyles` or `NoColorStyles`)

All styles are defined in `internal/output/styles.go` using `lipgloss.AdaptiveColor` for automatic light/dark theme adaptation. Colors use Tailwind CSS palette with separate light/dark variants (e.g., gray-600 on light, gray-500 on dark). The `--theme` flag (auto/dark/light) overrides auto-detection via `lipgloss.SetHasDarkBackground()`. The lipgloss renderer targets stderr. Terminal width is detected from stderr with fallback=68, min=60, max=120.

## Testing

Tests use table-driven patterns. Mock HTTP responses with `internal/testutil/httptest.go`. The `test/` directory contains a mock server and sample repository for integration testing.

### PPSC-895 ingest flow — gotchas worth remembering

- **Real S3 requires `Content-Length` on POST.** `internal/api/client.go::buildMultipartEnvelope` precomputes the total length so the HTTP client can set it; do not add a streaming-body variant without preserving this. Real S3 returns 411 otherwise. The `testutil.AssertValidS3Upload` helper asserts the contract on every fake-S3 handler.
- **Race detector runs only on Linux** (`.github/workflows/ci.yml::matrix`). The orchestrator reads `PresignedUploadResponse` fields after kicking off the multipart writer; today everything is read-only post-hand-off. If anyone caches the response across goroutines or mutates `Fields`, ensure the race build still passes — better yet, add a `-race` job to the macOS/Windows matrix.
- **Per-leg timing is currently coarse.** `StartIngest` reports total elapsed; the three legs (`/presigned-url`, S3 multipart POST, `/scan`) are not measured separately. If you add upload-time telemetry, instrument each leg so a regression in any one is attributable.

### PPSC-1589 projects — gotchas worth remembering

- **The backend says whether it recorded the run.** `/ingest/scan` answers `project_run` (`recorded`, `run_id`, or a `reason`) for a request that names a project, behind the per-tenant flag `appsec_cli_project_runs`. A server that predates project runs sends no `project_run`; `reportProjectRun` then prints the "not recorded yet" note. Keep that path: older servers stay in the field.
- **The projects list pages by number, and refuses what it doesn't declare.** Since PPSC-2019 (Project-Moose#3276), `GET /api/v1/appsec/projects` takes `page`/`page_size`, answers `total_pages`, and answers 422 to any other query parameter, `limit` and `cursor` included. An older server pages by cursor and ignores `page`/`page_size`. So `ListProjects` asks page 1 by number, follows a `next_cursor` only if one comes back, and sends `limit` only next to a `cursor`. The mock API refuses unknown parameters as the server does.
- **A new project's setup runs inside the resolver.** `scan_repo.go`'s resolver builds `project.ResolveOptions`. `Configure` (the `huh` form, `askProjectSetup`) runs only when `Resolve` is about to create the project, and only when `setupAllowed` holds: trigger `cli_dev`, a terminal on stdin and stderr, and no `--no-input`/`ARMIS_NO_INPUT`. Its filters never go to the API. `writeSetupFilters` writes them to the scanned folder's `.armisignore`, and the resolver returns `ignoreChanged`, so `Scanner.planUpload` reloads the ignore rules before the upload. Command tests replace `isInteractive` and `runSetupForm` (`setupProjectScan` makes both refuse by default). Form tests drive `askProjectSetup` in huh's accessible mode, with `setupIn` set to a one-line-per-`Read` reader: each of huh's accessible prompts wraps the input in its own `bufio.Scanner`. huh's accessible mode also ignores the context, and there Ctrl-C is a SIGINT that the scan's signal context takes. So `runForm` stops waiting when the context ends, and leaves the read behind (the run then exits 130). A test that leaves one behind waits on `accessibleForms`.
- **The project create body is strict.** The API answers 422 to any field it doesn't declare. `ProjectCreateRequest` carries `name`, `project_type` and `tags` (omitted when empty), and a 422 `extra_forbidden` on `tags` retries without them (`AppSecError.RefusesField`). The mock API refuses unknown create fields too.
- **`branch` goes only with `project_id`, and must pass git's rule.** The server answers 422 `invalid_project_scan` for a branch `git check-ref-format --branch` refuses, which would fail the scan. `repo.DetectBranch` only returns names `validBranch` accepts (printable ASCII); anything else is dropped. `--branch` (`runBranch`, `Scanner.WithBranch`) overrides detection, and `validatePublishFlags` holds it to the same rule through `repo.ValidateBranch` before any I/O. Branch tests must clear `ciBranchEnvVars()` — CI sets `GITHUB_REF_NAME` and friends.
- **CI detection drives publishing.** `progress.DetectCI()` is the single source of truth (vendor vars incl. `TF_BUILD`; `CI`/`CONTINUOUS_INTEGRATION` set to `false`, `0`, `no` or `off` is not CI). Command tests must clear every var in `progress.CIEnvVars()` — CI itself sets `CI`/`GITHUB_ACTIONS`, so a test that forgets would publish.
- **Flag `Changed` bits leak between `cmd` tests** (globals + shared `*cobra.Command`s). Tests that depend on whether a flag was "set" should use `setupProjectScan` (clears and restores every `Changed` bit) — run `go test -shuffle=on ./internal/cmd/` to catch leaks.
- **A recorded run's findings come from the AppSec route, and `not_recorded` falls back once.** A 404/405/422, rows without their `detail`, an empty state the CLI doesn't know, and `not_finished` past the scan timeout also take the legacy read, whose 409 `project_run_findings` exits 2 with a warning that says why AppSec didn't serve the run. `FetchAllProjectRunFindings` refuses a read that doesn't add up (`ErrRunFindingsIncomplete`: rows against `total_items` and, unless truncated, `counts.total + counts.suppressed`), so `--fail-on` never passes on rows it didn't read; test fixtures must count their rows exactly. A cancel during the read or the wait returns `ctx`'s error, so it exits 130. Keep `recordedProjectRun`'s id checks: the ids build the path. The mapping's type, category and SARIF `ruleId` must match an unpublished scan's for the same finding (`TestConvertProjectRunFindings_MatchesTheNormalizedPath`), so code-scanning alerts don't churn when a pipeline starts publishing; `POLICY_VIOLATION` and `UNKNOWN` categories are the documented exceptions. A recorded run's `is_valid` is unknown (`nil`) and left out; API-decoded validations and fixes default it to `false`, so unpublished output is unchanged.
- **`/ingest/scan` is not idempotent.** The server flips the scan from PENDING_UPLOAD to INITIATED before it dispatches it. A retry after a 5xx from a failed dispatch, or after a lost answer, gets 409 `already in status …`. `startArtifactScan` watches its attempts through `httpclient.DoObserved` and reports the failed attempt instead of that 409. Keep this if you change the retry policy. A 5xx before the flip (S3 `head_object`) leaves the scan PENDING_UPLOAD, so that retry can succeed.

## Linting

Uses golangci-lint v2 config (`.golangci.yml`) with: errcheck, govet, ineffassign, staticcheck, unused, gosec, goconst, misspell.

If `make lint` reports issues from `../*/` paths (sibling git worktrees), the goconst cache has bled across worktrees sharing this module path. Run `golangci-lint cache clean` then re-run, or use the `make lint-clean` target which does both.

## Conventions

- Error wrapping: always use `fmt.Errorf("context: %w", err)`
- Commit messages: conventional commits (`feat`, `fix`, `docs`, `test`, `refactor`, `chore`)
- All output (spinners, styled text) writes to stderr; only scan results go to stdout
