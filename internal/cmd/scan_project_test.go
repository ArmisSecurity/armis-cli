package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/output"
	"github.com/ArmisSecurity/armis-cli/internal/progress"
	"github.com/ArmisSecurity/armis-cli/internal/project"
	"github.com/ArmisSecurity/armis-cli/internal/scan"
	"github.com/ArmisSecurity/armis-cli/internal/scan/repo"
	"github.com/ArmisSecurity/armis-cli/internal/scan/testhelpers"
	"github.com/ArmisSecurity/armis-cli/internal/testutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	projectsPathPart = "/api/v1/appsec/projects"
	ingestScanPart   = "/api/v1/ingest/scan"
	// testProjectName is the --project most tests publish to.
	testProjectName = "checkout-service"
	// firstMockProjectID is the id the mock API gives the first project it creates.
	firstMockProjectID = "p_mock1"
)

// projectScanEnv is a mock API plus the CLI state a project-scan test runs in.
type projectScanEnv struct {
	rec *testutil.RequestRecorder
	url string
}

// setupProjectScan points the scan commands at a recording mock API on a
// simulated developer machine (every CI variable cleared), with Basic auth so
// authenticating makes no request of its own. All touched globals and flag
// states are restored afterwards.
func setupProjectScan(t *testing.T, cfg testutil.MockAPIConfig) *projectScanEnv {
	t.Helper()
	rec := &testutil.RequestRecorder{}
	cfg.Recorder = rec
	serverURL := testutil.GetMockServerURLWithConfig(t, cfg)

	for _, p := range []*string{&token, &tenantID, &clientID, &clientSecret, &format, &colorFlag, &themeFlag,
		&outputFile, &changedRef, &projectName} {
		keep(t, p)
	}
	for _, p := range []*bool{&noUpdateCheck, &noProgress, &reportScan, &syncScan, &asyncScan, &debug,
		&generateSBOM, &generateVEX} {
		keep(t, p)
	}
	keep(t, &pollInterval)
	keep(t, &failOn)
	keep(t, &includeFiles)
	keep(t, &exitCode)
	keep(t, &projectLabels)
	keep(t, &noInput)
	keep(t, &runBranch)
	keep(t, &isInteractive)
	keep(t, &runSetupForm)
	t.Cleanup(func() {
		cli.InitColors(cli.ColorModeAuto)
		output.SyncColors()
	})

	t.Setenv("ARMIS_API_URL", serverURL)
	t.Setenv("ARMIS_CLIENT_ID", "")
	t.Setenv("ARMIS_CLIENT_SECRET", "")
	t.Setenv("ARMIS_HISTORY_DIR", t.TempDir())
	for _, k := range progress.CIEnvVars() {
		t.Setenv(k, "")
	}

	// armis:ignore cwe:798 reason:testToken and testTenantID are fake test constants (scan_test.go), sent only to the httptest server
	token, tenantID, clientID, clientSecret = testToken, testTenantID, "", ""
	format, colorFlag, themeFlag, outputFile = agentFormatJSON, testColorNever, themeAuto, ""
	changedRef, projectName = "", ""
	noUpdateCheck, noProgress = true, true
	reportScan, syncScan, asyncScan, debug, generateSBOM, generateVEX = false, false, false, false, false, false
	pollInterval = 5 * time.Millisecond
	failOn, includeFiles, exitCode = []string{"CRITICAL"}, nil, 1
	projectLabels, noInput, runBranch = nil, false, ""
	// No test asks questions unless it says so.
	isInteractive = func() bool { return false }
	runSetupForm = func(context.Context, string, repo.IgnoreSummary, []string, time.Time) (*setupChoice, error) {
		t.Fatal("the project setup must not run here")
		return nil, nil
	}
	t.Setenv("ARMIS_NO_INPUT", "")
	cli.InitColors(cli.ColorModeNever)
	output.SyncColors()

	// Start from a clean command line: other tests in this package can leave
	// a flag marked as set, which would change what these commands do.
	for _, c := range []*cobra.Command{rootCmd, scanCmd, scanRepoCmd} {
		clearFlagChanges(t, c.Flags())
		clearFlagChanges(t, c.PersistentFlags())
	}

	return &projectScanEnv{rec: rec, url: serverURL}
}

// keep restores *p to its current value when the test ends.
func keep[T any](t *testing.T, p *T) {
	t.Helper()
	old := *p
	t.Cleanup(func() { *p = old })
}

// clearFlagChanges marks every flag in fs as not set, restoring the previous
// marks when the test ends.
func clearFlagChanges(t *testing.T, fs *pflag.FlagSet) {
	t.Helper()
	var changed []*pflag.Flag
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Changed {
			changed = append(changed, f)
			f.Changed = false
		}
	})
	t.Cleanup(func() {
		for _, f := range changed {
			f.Changed = true
		}
	})
}

// markFlag marks a flag as set on the command line, as cobra would, and resets
// it afterwards so the state does not leak into other tests.
func markFlag(t *testing.T, cmd *cobra.Command, name, value string) {
	t.Helper()
	f := cmd.Flag(name)
	if f == nil {
		t.Fatalf("no --%s flag on %s", name, cmd.Name())
	}
	old := f.Value.String()
	if err := f.Value.Set(value); err != nil {
		t.Fatalf("set --%s: %v", name, err)
	}
	f.Changed = true
	t.Cleanup(func() {
		_ = f.Value.Set(old)
		f.Changed = false
	})
}

// runScan runs fn (a RunE call), capturing stdout and stderr.
func runScan(t *testing.T, fn func() error) (stdout, stderr string, err error) {
	t.Helper()
	stderr = testutil.CaptureStderr(t, func() {
		stdout = captureStdout(t, func() { err = fn() })
	})
	return stdout, stderr, err
}

func newScanDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return dir
}

// scanBody decodes the single /ingest/scan request of the run.
func (e *projectScanEnv) scanBody(t *testing.T) (model.IngestScanStartRequest, string) {
	t.Helper()
	reqs := e.rec.Matching(http.MethodPost, ingestScanPart)
	if len(reqs) != 1 {
		t.Fatalf("/ingest/scan requests = %d, want 1", len(reqs))
	}
	var body model.IngestScanStartRequest
	if err := json.Unmarshal(reqs[0].Body, &body); err != nil {
		t.Fatalf("decode /ingest/scan body: %v", err)
	}
	return body, string(reqs[0].Body)
}

// assertNotPublished checks that the run never reached the projects API and
// that its scan request carried nothing project-related.
func (e *projectScanEnv) assertNotPublished(t *testing.T) {
	t.Helper()
	if reqs := e.rec.Matching("", projectsPathPart); len(reqs) != 0 {
		t.Errorf("expected no projects API calls, got %d: %+v", len(reqs), reqs)
	}
	_, raw := e.scanBody(t)
	for _, key := range []string{"project_id", "trigger"} {
		if strings.Contains(raw, key) {
			t.Errorf("/ingest/scan must not carry %s for an unpublished scan: %s", key, raw)
		}
	}
}

// AC: `armis-cli scan .` without --project never creates a project, whether
// or not it runs in CI, with --sync or --async.
func TestProjectScan_WithoutProjectIsNeverPublished(t *testing.T) {
	for _, tt := range []struct {
		name  string
		ci    bool
		async bool
	}{
		{"local", false, false},
		{"CI", true, false},
		{"CI async", true, true},
		{"local async", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := setupProjectScan(t, testutil.MockAPIConfig{})
			if tt.ci {
				t.Setenv("GITHUB_ACTIONS", "true")
			}
			asyncScan = tt.async

			_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
			if err != nil {
				t.Fatalf("scan failed: %v", err)
			}
			env.assertNotPublished(t)
		})
	}
}

// AC: a local scan with no --report and no CI variables never reaches the
// projects backend, even with --project.
func TestProjectScan_LocalProjectScanStaysLocal(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	projectName = testProjectName

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	env.assertNotPublished(t)
	for _, want := range []string{"--project checkout-service", "not published", "--report"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

// AC: the first CI scan with a new --project name creates the project
// (a ci_cd project, which the API tags source "cli") and records the run.
func TestProjectScan_CICreatesProjectOnFirstRun(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	t.Setenv("GITHUB_ACTIONS", "true")
	projectName = testProjectName

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}

	creates := env.rec.Matching(http.MethodPost, projectsPathPart)
	if len(creates) != 1 {
		t.Fatalf("create calls = %d, want 1", len(creates))
	}
	if got := string(creates[0].Body); got != `{"name":"checkout-service","project_type":"ci_cd"}` {
		t.Errorf("create body = %s", got)
	}
	if creates[0].Query.Get("tenant_id") != testTenantID {
		t.Errorf("create tenant_id = %q", creates[0].Query.Get("tenant_id"))
	}

	body, _ := env.scanBody(t)
	if body.ProjectID != firstMockProjectID || body.Trigger != project.TriggerCLICI {
		t.Errorf("/ingest/scan project_id/trigger = %q/%q, want p_mock1/cli_ci", body.ProjectID, body.Trigger)
	}
	for _, want := range []string{"Created project", testProjectName, "CI detected (GITHUB_ACTIONS)"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}

	// The project is resolved before the upload, so a new project exists
	// before its first run is triggered.
	reqs := env.rec.Requests()
	createIdx, presignIdx := -1, -1
	for i, r := range reqs {
		if r.Method == http.MethodPost && strings.Contains(r.Path, projectsPathPart) && createIdx < 0 {
			createIdx = i
		}
		if strings.Contains(r.Path, "/presigned-url") && presignIdx < 0 {
			presignIdx = i
		}
	}
	if createIdx < 0 || presignIdx < 0 || createIdx > presignIdx {
		t.Errorf("project must be created before the upload starts (create #%d, presign #%d)", createIdx, presignIdx)
	}
}

// AC: re-running with the same name appends a run to the existing project and
// never creates a duplicate.
func TestProjectScan_RerunAppendsToTheSameProject(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	t.Setenv("CI", "true")
	projectName = testProjectName
	dir := newScanDir(t)

	for run := 1; run <= 2; run++ {
		if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) }); err != nil {
			t.Fatalf("run %d failed: %v", run, err)
		}
	}

	if creates := env.rec.Matching(http.MethodPost, projectsPathPart); len(creates) != 1 {
		t.Errorf("create calls over two runs = %d, want exactly 1", len(creates))
	}
	scans := env.rec.Matching(http.MethodPost, ingestScanPart)
	if len(scans) != 2 {
		t.Fatalf("scan requests = %d, want 2", len(scans))
	}
	for i, s := range scans {
		var body model.IngestScanStartRequest
		_ = json.Unmarshal(s.Body, &body)
		if body.ProjectID != firstMockProjectID {
			t.Errorf("run %d project_id = %q, want the same project p_mock1", i+1, body.ProjectID)
		}
	}
}

func TestProjectScan_ExistingProjectIsReused(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{Projects: []model.Project{
		{ProjectID: "p_legacy", Name: "checkout-service-legacy", Status: model.ProjectStatusActive},
		{ProjectID: "p_existing", Name: testProjectName, Status: model.ProjectStatusActive},
	}})
	t.Setenv("GITLAB_CI", "true")
	projectName = testProjectName

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if creates := env.rec.Matching(http.MethodPost, projectsPathPart); len(creates) != 0 {
		t.Errorf("an existing project must not be re-created; create calls = %d", len(creates))
	}
	// The project's scan filters are read too, to compare them with
	// .armisignore: only the list is a lookup.
	lookups := slices.DeleteFunc(env.rec.Matching(http.MethodGet, projectsPathPart),
		func(r testutil.RecordedRequest) bool { return r.Path != projectsPathPart })
	if len(lookups) != 1 {
		t.Fatalf("lookups = %d, want 1", len(lookups))
	}
	if q := lookups[0].Query; q.Get("q") != testProjectName || strings.Join(q["status"], ",") != "active,paused,archived" {
		t.Errorf("lookup query = %v", q)
	}
	if body, _ := env.scanBody(t); body.ProjectID != "p_existing" {
		t.Errorf("project_id = %q, want p_existing", body.ProjectID)
	}
	if !strings.Contains(stderr, "Using project") {
		t.Errorf("stderr should announce the existing project:\n%s", stderr)
	}
	// The mock answers as a server that predates project runs: the log must
	// not suggest the scan is recorded under the project.
	if !strings.Contains(stderr, "does not record CLI scans as runs of a project yet") {
		t.Errorf("stderr should say the scan is not recorded as a run yet:\n%s", stderr)
	}
}

// recordedRun answers a scan that names its project as recorded, as a server
// that records CLI scans as project runs does.
func recordedRun(req model.IngestScanStartRequest) *model.ProjectRun {
	return &model.ProjectRun{Recorded: true, ProjectID: req.ProjectID, RunID: "s_run1"}
}

// skippedRun answers a scan that names its project as not recorded, for reason.
func skippedRun(reason string) func(model.IngestScanStartRequest) *model.ProjectRun {
	return func(req model.IngestScanStartRequest) *model.ProjectRun {
		return &model.ProjectRun{ProjectID: req.ProjectID, Reason: reason}
	}
}

func TestProjectScan_SaysWhatTheServerRecorded(t *testing.T) {
	for _, tt := range []struct {
		name    string
		status  string
		run     func(model.IngestScanStartRequest) *model.ProjectRun
		want    []string
		notWant []string
	}{
		{
			name:    "recorded",
			status:  model.ProjectStatusActive,
			run:     recordedRun,
			want:    []string{"Recorded as run s_run1 of project " + testProjectName},
			notWant: []string{"does not record", "Warning", "paused"},
		},
		{
			name:   "recorded on a paused project",
			status: model.ProjectStatusPaused,
			run:    recordedRun,
			want: []string{"Using project", "Recorded as run s_run1 of project " + testProjectName,
				"is paused: its schedules are stopped, but runs that name it, like this one, are still recorded"},
			notWant: []string{"Warning", "Found project"},
		},
		{
			name:    "a tenant that does not record CLI runs yet",
			status:  model.ProjectStatusActive,
			run:     skippedRun(model.ProjectRunDisabled),
			want:    []string{"does not record CLI scans as runs of a project for this tenant yet"},
			notWant: []string{"Recorded as run", "Warning"},
		},
		{
			name:   "a project deleted after it was found",
			status: model.ProjectStatusActive,
			run:    skippedRun(model.ProjectRunProjectNotFound),
			want: []string{"was not found when the scan started", "not recorded as a run of it",
				"It still runs and gates as usual"},
			notWant: []string{"Recorded as run"},
		},
		{
			name:    "a project archived after it was found",
			status:  model.ProjectStatusActive,
			run:     skippedRun(model.ProjectRunProjectArchived),
			want:    []string{"is archived, so this scan is not recorded as a run of it"},
			notWant: []string{"Recorded as run"},
		},
		{
			name:   "a branch the server refused",
			status: model.ProjectStatusActive,
			run:    skippedRun(model.ProjectRunInvalidBranch),
			want: []string{"Armis refused the branch name this scan sent", "It still runs and gates as usual",
				"Name the branch with --branch"},
			notWant: []string{"Recorded as run", "(invalid_branch)"},
		},
		{
			name:    "a recording failure",
			status:  model.ProjectStatusActive,
			run:     skippedRun(model.ProjectRunNotRecorded),
			want:    []string{"could not record this scan as a run of project", "(not_recorded)"},
			notWant: []string{"Recorded as run"},
		},
		{
			name:    "an archived project is warned of once",
			status:  model.ProjectStatusArchived,
			run:     skippedRun(model.ProjectRunProjectArchived),
			want:    []string{"Found project", "is archived: this scan still runs and gates"},
			notWant: []string{"Recorded as run", "is archived, so this scan"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setupProjectScan(t, testutil.MockAPIConfig{
				Projects: []model.Project{{
					ProjectID: "p_existing", Name: testProjectName, Status: tt.status,
					ProjectType: model.ProjectTypeCICD,
				}},
				ProjectRun: tt.run,
			})
			t.Setenv("CI", "true")
			projectName = testProjectName

			_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
			if err != nil {
				t.Fatalf("scan failed: %v", err)
			}
			for _, want := range tt.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr missing %q:\n%s", want, stderr)
				}
			}
			for _, notWant := range tt.notWant {
				if strings.Contains(stderr, notWant) {
					t.Errorf("stderr should not contain %q:\n%s", notWant, stderr)
				}
			}
		})
	}
}

// A project of another type (an scm project) takes no CLI runs: the scan says
// so before the upload, and the server's answer is not repeated.
func TestProjectScan_AProjectThatIsNotACLIProjectWarns(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{
		Projects: []model.Project{{
			ProjectID: "p_scm", Name: testProjectName, Status: model.ProjectStatusActive, ProjectType: "scm",
		}},
		ProjectRun: skippedRun(model.ProjectRunProjectNotCLI),
	})
	t.Setenv("CI", "true")
	projectName = testProjectName

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if !strings.Contains(stderr, "Found project") || !strings.Contains(stderr, "is not a CLI project (it is a scm project)") {
		t.Errorf("stderr should warn the project is not a CLI project:\n%s", stderr)
	}
	if strings.Count(stderr, "not a CLI project") != 1 {
		t.Errorf("the warning should be given once:\n%s", stderr)
	}
	if body, _ := env.scanBody(t); body.ProjectID != "p_scm" {
		t.Errorf("project_id = %q, want p_scm: the server decides", body.ProjectID)
	}
}

func TestProjectScan_AsyncRecordNamesTheRun(t *testing.T) {
	for _, tt := range []struct {
		name     string
		run      func(model.IngestScanStartRequest) *model.ProjectRun
		recorded *bool
		runID    string
		reason   string
	}{
		{"recorded", recordedRun, ptr(true), "s_run1", ""},
		{"not recorded", skippedRun(model.ProjectRunDisabled), ptr(false), "", model.ProjectRunDisabled},
		{"a server that predates project runs", nil, nil, "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			setupProjectScan(t, testutil.MockAPIConfig{ProjectRun: tt.run})
			t.Setenv("CI", "true")
			projectName = testProjectName
			asyncScan = true

			stdout, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
			if err != nil {
				t.Fatalf("scan failed: %v", err)
			}
			var record asyncScanRecord
			if err := json.Unmarshal([]byte(stdout), &record); err != nil {
				t.Fatalf("stdout is not the JSON record: %v\n%s", err, stdout)
			}
			got := record.Project
			if got == nil || !reflect.DeepEqual(got.Recorded, tt.recorded) || got.RunID != tt.runID || got.Reason != tt.reason {
				t.Errorf("project record = %+v, want recorded %v, run %q, reason %q", got, tt.recorded, tt.runID, tt.reason)
			}
			if tt.recorded == nil && strings.Contains(stdout, `"recorded"`) {
				t.Errorf("a server that does not say must leave recorded out:\n%s", stdout)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// --report publishes a developer-machine scan, stamped cli_dev.
func TestProjectScan_ReportPublishesALocalScan(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	projectName = testProjectName
	reportScan = true

	if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) }); err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	body, _ := env.scanBody(t)
	if body.ProjectID == "" || body.Trigger != project.TriggerCLIDev {
		t.Errorf("project_id/trigger = %q/%q, want a project and cli_dev", body.ProjectID, body.Trigger)
	}
}

// AC: a folder that is not a git repository still creates/updates a project,
// without implying a git integration: no repository binding, no git hints.
func TestProjectScan_NonGitFolder(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	t.Setenv("CI", "true")
	projectName = "plain-folder"
	dir := newScanDir(t) // no .git
	if _, err := os.Stat(filepath.Join(dir, ".git")); !os.IsNotExist(err) {
		t.Fatal("test folder must not be a git repository")
	}

	if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) }); err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	creates := env.rec.Matching(http.MethodPost, projectsPathPart)
	if len(creates) != 1 || strings.Contains(string(creates[0].Body), "repository") || strings.Contains(string(creates[0].Body), "provider") {
		t.Fatalf("expected one unbound ci_cd create, got %+v", creates)
	}
	body, raw := env.scanBody(t)
	if body.ProjectID == "" {
		t.Error("the scan should be published to the project")
	}
	for _, key := range []string{"repo_name", "git_sha", "origin_sha"} {
		if strings.Contains(raw, key) {
			t.Errorf("a non-git folder must not send %s: %s", key, raw)
		}
	}
}

// AC: an invalid --project name is rejected with the broken rule and a valid
// example, and the scan does not run: no request at all is made.
func TestProjectScan_InvalidNameFailsBeforeAnything(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input string
		rule  project.Rule
	}{
		{"too long", strings.Repeat("a", 65), project.RuleTooLong},
		{"bad characters", "my service!", project.RuleCharset},
		{"flag swallowed as value", "--sync", project.RuleBoundary},
		{"reserved word", "undefined", project.RuleReserved},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := setupProjectScan(t, testutil.MockAPIConfig{})
			t.Setenv("CI", "true")
			projectName = tt.input

			_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
			var nameErr *project.NameError
			if !errors.As(err, &nameErr) || !nameErr.Broken(tt.rule) {
				t.Fatalf("err = %v, want a NameError breaking %q", err, tt.rule)
			}
			if !strings.Contains(err.Error(), "Example of a valid name: --project ") {
				t.Errorf("error should show a valid example: %v", err)
			}
			if reqs := env.rec.Requests(); len(reqs) != 0 {
				t.Errorf("the scan must not run: %d requests made", len(reqs))
			}
		})
	}

	t.Run("empty value", func(t *testing.T) {
		env := setupProjectScan(t, testutil.MockAPIConfig{})
		markFlag(t, scanRepoCmd, "project", "") // --project "" (an unset variable)

		_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
		var nameErr *project.NameError
		if !errors.As(err, &nameErr) || !nameErr.Broken(project.RuleEmpty) {
			t.Fatalf("err = %v, want an empty-name error", err)
		}
		if reqs := env.rec.Requests(); len(reqs) != 0 {
			t.Errorf("the scan must not run: %d requests made", len(reqs))
		}
	})
}

// AC: --sync exits non-zero when the scan crosses its --fail-on threshold.
func TestProjectScan_SyncGatesOnFailOn(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{Findings: []model.NormalizedFinding{
		testhelpers.CreateNormalizedFinding("f1", "HIGH", "sql_injection", nil, []string{"CWE-89"}),
	}})
	t.Setenv("CI", "true")
	projectName = testProjectName
	syncScan = true
	failOn = []string{"HIGH"}

	_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	var exceeded *output.ErrFindingsExceeded
	if !errors.As(err, &exceeded) || exceeded.ExitCode != 1 {
		t.Fatalf("err = %v, want ErrFindingsExceeded with exit code 1", err)
	}
	if len(env.rec.Matching(http.MethodGet, "/ingest/status")) == 0 {
		t.Error("--sync must wait for the scan")
	}
}

// A published scan's JSON results name its project and the run it was
// recorded as, as the --async record does, so a pipeline can link the run.
// An unpublished scan's JSON is unchanged.
func TestProjectScan_JSONResultsNameTheProjectAndRun(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{ProjectRun: recordedRun})
	t.Setenv("CI", "true")
	projectName = testProjectName
	stdout, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	var got struct {
		ScanID  string                  `json:"scan_id"`
		Project *model.PublishedProject `json:"project"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not the JSON results: %v\n%s", err, stdout)
	}
	p := got.Project
	if p == nil || p.ProjectID != firstMockProjectID || p.Name != testProjectName || !p.Created ||
		p.Trigger != "cli_ci" || p.Recorded == nil || !*p.Recorded || p.RunID != "s_run1" {
		t.Errorf("project = %+v", p)
	}

	setupProjectScan(t, testutil.MockAPIConfig{ProjectRun: recordedRun})
	stdout, _, err = runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil || strings.Contains(stdout, `"project"`) {
		t.Errorf("an unpublished scan's JSON names a project (err %v):\n%s", err, stdout)
	}
}

// --branch files a published run under the branch it names, over the one
// detected. It needs --project, and is checked before anything else, since
// the server refuses a run's branch git wouldn't accept.
func TestProjectScan_BranchFlag(t *testing.T) {
	t.Run("files the run under it", func(t *testing.T) {
		env := setupProjectScan(t, testutil.MockAPIConfig{})
		t.Setenv("CI", "true")
		// The CI variables name main, which --branch overrides.
		t.Setenv("GITHUB_REF_TYPE", "branch")
		t.Setenv("GITHUB_REF_NAME", "main")
		projectName, runBranch = testProjectName, "release/2026.11"
		if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) }); err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		if body, _ := env.scanBody(t); body.Branch != "release/2026.11" {
			t.Errorf("/ingest/scan branch = %q, want release/2026.11", body.Branch)
		}
	})

	for _, tt := range []struct {
		name, project, branch, want string
		passedEmpty                 bool
	}{
		{name: "without --project", branch: "main", want: "--branch names the branch a published run is filed under, so it needs --project"},
		{name: "a name git refuses", project: testProjectName, branch: "feature branch", want: "invalid --branch"},
		{name: "a flag-like name", project: testProjectName, branch: "-main", want: "invalid --branch"},
		{name: "passed but empty", project: testProjectName, passedEmpty: true, want: "invalid --branch"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := setupProjectScan(t, testutil.MockAPIConfig{})
			t.Setenv("CI", "true")
			projectName, runBranch = tt.project, tt.branch
			if tt.passedEmpty {
				markFlag(t, scanRepoCmd, "branch", "")
			}
			_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
			if n := len(env.rec.Requests()); n != 0 {
				t.Errorf("requests before the flags were checked: %d", n)
			}
		})
	}
}

// --fail-on is a threshold: the AppSec UI's `--fail-on high` must fail a scan
// whose only finding is CRITICAL, and `--fail-on ""` fails on nothing.
func TestScan_FailOnIsAThreshold(t *testing.T) {
	critical := testutil.MockAPIConfig{Findings: []model.NormalizedFinding{
		testhelpers.CreateNormalizedFinding("f1", "CRITICAL", "sql_injection", nil, []string{"CWE-89"}),
	}}
	for _, tt := range []struct {
		failOn []string
		fails  bool
	}{
		{[]string{"high"}, true},
		{[]string{"LOW"}, true},
		{[]string{"CRITICAL"}, true},
		{[]string{}, false},
	} {
		setupProjectScan(t, critical)
		failOn = tt.failOn
		_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
		var exceeded *output.ErrFindingsExceeded
		if got := errors.As(err, &exceeded); got != tt.fails {
			t.Errorf("--fail-on %q on a CRITICAL finding: err = %v, want failing %v", tt.failOn, err, tt.fails)
		}
	}

	// The GitHub Action passes an empty fail-on as `--fail-on ""`: the flag
	// parses it as no level, which never fails.
	// A fresh flag set, registered as scan's is: a StringSlice that was Set
	// before appends to its value, so the shared flag would depend on test order.
	fs := pflag.NewFlagSet("scan", pflag.ContinueOnError)
	var parsed []string
	fs.StringSliceVar(&parsed, "fail-on", defaultFailOn(), failOnUsage)
	if err := fs.Parse([]string{"--fail-on="}); err != nil || len(parsed) != 0 {
		t.Fatalf(`--fail-on "": parsed %q, err %v; want no level`, parsed, err)
	}
	setupProjectScan(t, critical)
	failOn = parsed
	if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) }); err != nil {
		t.Errorf(`--fail-on "" on a CRITICAL finding: err = %v, want none`, err)
	}
}

// AC: --async exits 0 once the scan is accepted, even when the findings would
// cross --fail-on, and writes a JSON record of the accepted scan.
func TestProjectScan_AsyncExitsZeroOnceAccepted(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{Findings: []model.NormalizedFinding{
		testhelpers.CreateNormalizedFinding("f1", "CRITICAL", "sql_injection", nil, []string{"CWE-89"}),
	}})
	t.Setenv("CI", "true")
	projectName = testProjectName
	asyncScan = true
	failOn = []string{"HIGH"}
	markFlag(t, scanRepoCmd, "fail-on", "HIGH")

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("--async must exit 0 once accepted, got %v", err)
	}
	if n := len(env.rec.Matching(http.MethodGet, "/ingest/status")) + len(env.rec.Matching(http.MethodGet, "/normalized-results")); n != 0 {
		t.Errorf("--async must not wait for results: %d status/results requests", n)
	}
	if body, _ := env.scanBody(t); body.ProjectID != firstMockProjectID {
		t.Errorf("the async scan should still be published, project_id = %q", body.ProjectID)
	}

	var record asyncScanRecord
	if err := json.Unmarshal([]byte(stdout), &record); err != nil {
		t.Fatalf("stdout is not the JSON record: %v\n%s", err, stdout)
	}
	if record.ScanID != "test-scan-001" || record.Status != "accepted" || record.Project == nil ||
		record.Project.ProjectID != firstMockProjectID || !record.Project.Created || record.Project.Trigger != project.TriggerCLICI {
		t.Errorf("record = %+v (project %+v)", record, record.Project)
	}
	for _, want := range []string{"--fail-on is not evaluated with --async", "armis-cli scan status test-scan-001"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

// --async returns before any download, so a --bom scan says its BOMs are
// generated but not downloaded, as it does for the SBOM and VEX.
func TestProjectScan_AsyncWarnsTheBOMsAreNotDownloaded(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})
	prevBOMTypes := bomTypes
	t.Cleanup(func() { bomTypes = prevBOMTypes })
	t.Setenv("CI", "true")
	projectName = testProjectName
	asyncScan = true
	bomTypes = []string{scan.BOMTypeAIBOM}

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("--async must exit 0 once accepted, got %v", err)
	}
	if !strings.Contains(stderr, "with --async the BOMs are generated but not downloaded") {
		t.Errorf("stderr should say the BOMs are not downloaded:\n%s", stderr)
	}
}

// An async SARIF run writes nothing: an empty SARIF upload would close every
// open code-scanning alert.
func TestProjectScan_AsyncSARIFWritesNoFile(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})
	asyncScan = true
	outputFile = filepath.Join(t.TempDir(), "results.sarif")

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if _, statErr := os.Stat(outputFile); !os.IsNotExist(statErr) {
		t.Errorf("an async SARIF run must not create %s", outputFile)
	}
	if !strings.Contains(stderr, "--format sarif writes no results with --async") {
		t.Errorf("stderr should explain the missing output:\n%s", stderr)
	}
}

func TestProjectScan_ReportWithoutProject(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	reportScan = true

	_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err == nil || !strings.Contains(err.Error(), "--report publishes the scan to a project, so it needs --project") {
		t.Fatalf("err = %v", err)
	}
	if reqs := env.rec.Requests(); len(reqs) != 0 {
		t.Errorf("no request should be made: %d", len(reqs))
	}
}

func TestProjectScan_SyncAndAsyncConflict(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})
	syncScan, asyncScan = true, true
	_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err == nil || !strings.Contains(err.Error(), "--sync and --async cannot be used together") {
		t.Fatalf("err = %v", err)
	}
}

// A partial scan would under-report the project's findings, so publishing one
// is refused before anything runs.
func TestProjectScan_PartialScanIsNotPublished(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	t.Setenv("CI", "true")
	projectName = testProjectName
	includeFiles = []string{"main.go"}

	_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err == nil || !strings.Contains(err.Error(), "cannot be published") {
		t.Fatalf("err = %v", err)
	}
	if reqs := env.rec.Requests(); len(reqs) != 0 {
		t.Errorf("no request should be made: %d", len(reqs))
	}
}

// A partial scan without publishing (no --project) is unaffected.
func TestProjectScan_PartialLocalScanStillRuns(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	t.Setenv("CI", "true")
	includeFiles = []string{"main.go"}

	if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) }); err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	env.assertNotPublished(t)
}

func TestProjectScan_CaseOnlyMatchIsRefused(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{Projects: []model.Project{
		{ProjectID: "p_1", Name: "Checkout-Service", Status: model.ProjectStatusActive},
	}})
	t.Setenv("CI", "true")
	projectName = testProjectName

	_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	var caseErr *project.CaseMismatchError
	if !errors.As(err, &caseErr) {
		t.Fatalf("err = %v, want CaseMismatchError", err)
	}
	if n := len(env.rec.Matching(http.MethodPost, projectsPathPart)) + len(env.rec.Matching("", "/ingest/")); n != 0 {
		t.Errorf("nothing should be created or uploaded: %d requests", n)
	}
}

// A tenant without AppSec projects scans, gates and reports as usual,
// unpublished, and says so: turning AppSec off must not fail every pipeline
// that names a project.
func TestProjectScan_ProjectsDisabledScansUnpublished(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{ProjectsDisabled: true})
	t.Setenv("CI", "true")
	projectName = testProjectName
	format = statusFormatJSON

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if !strings.Contains(stderr, "not enabled for this tenant") || !strings.Contains(stderr, "still runs and gates") {
		t.Errorf("stderr should say the scan is not published, and why:\n%s", stderr)
	}
	_, raw := env.scanBody(t)
	for _, key := range []string{"project_id", "trigger"} {
		if strings.Contains(raw, key) {
			t.Errorf("/ingest/scan must not carry %s for an unpublished scan: %s", key, raw)
		}
	}
	var result struct {
		Project *model.PublishedProject `json:"project"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("decode results: %v\n%s", err, stdout)
	}
	if p := result.Project; p == nil || p.Name != testProjectName || p.Recorded == nil || *p.Recorded ||
		p.Reason != model.ProjectRunDisabled || p.ProjectID != "" {
		t.Errorf("project = %+v, want %q not recorded, as disabled", result.Project, testProjectName)
	}
}

func TestProjectScan_ArchivedProjectWarns(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{Projects: []model.Project{
		{ProjectID: "p_old", Name: testProjectName, Status: model.ProjectStatusArchived},
	}})
	t.Setenv("CI", "true")
	projectName = testProjectName

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if !strings.Contains(stderr, "is archived") {
		t.Errorf("stderr should warn about the archived project:\n%s", stderr)
	}
	// A project that will not record the run is "found", not "published to".
	if !strings.Contains(stderr, "Found project") || strings.Contains(stderr, "Using project") {
		t.Errorf("stderr should announce the archived project as found:\n%s", stderr)
	}
	if creates := env.rec.Matching(http.MethodPost, projectsPathPart); len(creates) != 0 {
		t.Error("an archived project holds its name and must not be re-created")
	}
	if body, _ := env.scanBody(t); body.ProjectID != "p_old" {
		t.Errorf("project_id = %q, want p_old", body.ProjectID)
	}
}

// `armis-cli scan <path>` is `armis-cli scan repo <path>`.
func TestScanShorthand(t *testing.T) {
	t.Run("scans the path like scan repo", func(t *testing.T) {
		env := setupProjectScan(t, testutil.MockAPIConfig{})
		t.Setenv("CI", "true")
		projectName = testProjectName

		if _, _, err := runScan(t, func() error { return scanCmd.RunE(scanCmd, []string{newScanDir(t)}) }); err != nil {
			t.Fatalf("scan failed: %v", err)
		}
		if body, _ := env.scanBody(t); body.ProjectID != firstMockProjectID || body.Trigger != project.TriggerCLICI {
			t.Errorf("project_id/trigger = %q/%q", body.ProjectID, body.Trigger)
		}
	})

	t.Run("bare scan prints help", func(t *testing.T) {
		env := setupProjectScan(t, testutil.MockAPIConfig{})
		// Pin scanCmd's own writer: cobra falls back to a parent's writer,
		// which another test may have redirected.
		var help bytes.Buffer
		scanCmd.SetOut(&help)
		t.Cleanup(func() { scanCmd.SetOut(nil) })

		if err := scanCmd.RunE(scanCmd, nil); err != nil {
			t.Fatalf("bare `scan` should print help, got %v", err)
		}
		if !strings.Contains(help.String(), "armis-cli scan [path]") {
			t.Errorf("expected the scan help, got:\n%s", help.String())
		}
		if reqs := env.rec.Requests(); len(reqs) != 0 {
			t.Errorf("bare `scan` must not scan: %d requests", len(reqs))
		}
	})

	t.Run("flags without a path fail instead of passing silently", func(t *testing.T) {
		setupProjectScan(t, testutil.MockAPIConfig{})
		markFlag(t, scanCmd, "project", testProjectName)
		err := scanCmd.RunE(scanCmd, nil)
		if err == nil || !strings.Contains(err.Error(), "missing scan target") {
			t.Fatalf("err = %v, want a missing-target error", err)
		}
	})

	t.Run("mistyped subcommand gets a suggestion", func(t *testing.T) {
		setupProjectScan(t, testutil.MockAPIConfig{})
		err := scanCmd.RunE(scanCmd, []string{"rpo"})
		if err == nil || !strings.Contains(err.Error(), "did you mean 'armis-cli scan repo'") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("a missing path fails as scan repo does, before any request", func(t *testing.T) {
		env := setupProjectScan(t, testutil.MockAPIConfig{})
		missing := filepath.Join(t.TempDir(), "missing")
		shortErr := scanCmd.RunE(scanCmd, []string{missing})
		repoErr := scanRepoCmd.RunE(scanRepoCmd, []string{missing})
		if shortErr == nil || repoErr == nil || shortErr.Error() != repoErr.Error() {
			t.Fatalf("shorthand err = %v, scan repo err = %v; want the same error", shortErr, repoErr)
		}
		if !strings.Contains(shortErr.Error(), "path does not exist: "+missing) {
			t.Errorf("err = %v", shortErr)
		}
		var targetErr *scanTargetError
		if !errors.As(shortErr, &targetErr) || !errors.Is(shortErr, os.ErrNotExist) {
			t.Errorf("err should be a scanTargetError wrapping os.ErrNotExist: %v", shortErr)
		}
		if reqs := env.rec.Requests(); len(reqs) != 0 {
			t.Errorf("no request should be made: %d", len(reqs))
		}
	})

	// A Windows drive path has a ':' but is not an image reference (found by
	// CI on windows-latest, where t.TempDir() paths start with "C:\").
	t.Run("a missing Windows path gets no image hint", func(t *testing.T) {
		setupProjectScan(t, testutil.MockAPIConfig{})
		for _, p := range []string{`C:\no\such\dir`, `c:/no/such/dir`} {
			err := scanCmd.RunE(scanCmd, []string{p})
			if err == nil || strings.Contains(err.Error(), "scan image") {
				t.Errorf("RunE(%q) err = %v, want no image hint", p, err)
			}
		}
	})

	t.Run("image reference gets a hint", func(t *testing.T) {
		setupProjectScan(t, testutil.MockAPIConfig{})
		err := scanCmd.RunE(scanCmd, []string{"nginx:1.27"})
		if err == nil || !strings.Contains(err.Error(), "armis-cli scan image nginx:1.27") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("shares the repo-scan flags", func(t *testing.T) {
		for _, name := range []string{"project", "report", "sync", "async", "changed", "include-files", "show-suppressed"} {
			if scanCmd.Flags().Lookup(name) == nil {
				t.Errorf("scan is missing --%s", name)
			}
			if scanRepoCmd.Flags().Lookup(name) == nil {
				t.Errorf("scan repo is missing --%s", name)
			}
		}
		// The new flags are repo-only; scan image does not take them.
		for _, name := range []string{"project", "report", "async"} {
			if scanImageCmd.Flags().Lookup(name) != nil {
				t.Errorf("scan image should not have --%s", name)
			}
		}
	})
}

// TestProjectScan_CLIRejectsSyncWithAsync runs through cobra itself, where the
// flags are declared mutually exclusive.
func TestProjectScan_CLIRejectsSyncWithAsync(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})
	t.Cleanup(func() {
		for _, c := range []*cobra.Command{scanCmd, scanRepoCmd} {
			for _, n := range []string{"sync", "async"} {
				if f := c.Flags().Lookup(n); f != nil {
					_ = f.Value.Set("false")
					f.Changed = false
				}
			}
		}
		rootCmd.SetArgs(nil)
	})
	rootCmd.SetArgs([]string{"scan", "repo", newScanDir(t), "--sync", "--async"})
	err := rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "[async sync]") {
		t.Fatalf("err = %v, want cobra's mutually-exclusive flag error", err)
	}
}

// Ctrl-C (or SIGTERM) while the project is looked up or created cancels the
// scan (exit 130), as it does at every other step; any other failure of the
// lookup keeps its own error.
func TestProjectResolveError_ACancelledLookupIsACancel(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	lookupErr := fmt.Errorf("could not look up the project: GET /api/v1/appsec/projects failed: %w", context.Canceled)
	if err := projectResolveError(cancelled, lookupErr); !errors.Is(err, ErrScanCancelled) {
		t.Errorf("a cancelled lookup: err = %v, want ErrScanCancelled", err)
	}
	if err := projectResolveError(cancelled, project.ErrSetupCancelled); !errors.Is(err, ErrScanCancelled) {
		t.Errorf("a cancelled setup: err = %v, want ErrScanCancelled", err)
	}
	other := errors.New("could not create the project: 422")
	if err := projectResolveError(context.Background(), other); err != other {
		t.Errorf("another failure: err = %v, want it kept", err)
	}
	// A request cancelled while the scan's context lives is not the user's.
	if err := projectResolveError(context.Background(), lookupErr); errors.Is(err, ErrScanCancelled) {
		t.Errorf("a cancel the user didn't ask for: err = %v, want it kept", err)
	}
}
