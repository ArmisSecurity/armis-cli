package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/project"
	"github.com/ArmisSecurity/armis-cli/internal/scan/repo"
	"github.com/ArmisSecurity/armis-cli/internal/testutil"
)

// syncProjectID is the existing project the alignment tests scan.
const syncProjectID = "p_existing"

// syncServer is an existing project's scan filters as the API holds them:
// /scan-filters answers what it holds, with a fingerprint of it, and a PATCH
// changes it as the API does.
type syncServer struct {
	mu sync.Mutex
	// threshold is lowercase; nil inherits none.
	threshold                       *string
	thresholdSource                 string
	severities, categories          []string
	cwes                            []int
	sevSource, catSource, cweSource string
	tenantPaths, projectPaths       []string
	refuseInfo, forbid              bool
	updates                         []string
	reads                           int
	beforeRead                      func(read int, s *syncServer)
}

func newSyncServer() *syncServer {
	return &syncServer{thresholdSource: model.FilterSourceProject, sevSource: model.FilterSourceProject,
		catSource: model.FilterSourceProject, cweSource: model.FilterSourceProject,
		severities: []string{}, categories: []string{}, cwes: []int{}, tenantPaths: []string{}, projectPaths: []string{}}
}

func (s *syncServer) answer() map[string]any {
	effective := append(slices.Clone(s.tenantPaths), s.projectPaths...)
	body := map[string]any{
		"project_type":       model.ProjectTypeCICD,
		"severity_threshold": map[string]any{"value": s.threshold, "source": s.thresholdSource},
		"suppressions": map[string]any{
			"severities": map[string]any{"value": s.severities, "source": s.sevSource},
			"categories": map[string]any{"value": s.categories, "source": s.catSource},
			"cwes":       map[string]any{"value": s.cwes, "source": s.cweSource},
		},
		"path_excludes": map[string]any{"tenant": s.tenantPaths, "project": s.projectPaths, "effective": effective},
		"armisignore":   "",
	}
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(raw)
	body["fingerprint"] = hex.EncodeToString(sum[:])
	return body
}

func (s *syncServer) scanFilters(*http.Request) (int, any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	if s.beforeRead != nil {
		s.beforeRead(s.reads, s)
	}
	return http.StatusOK, s.answer()
}

func (s *syncServer) update(_ *http.Request, body []byte) (int, any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updates = append(s.updates, string(body))
	if s.forbid {
		return http.StatusForbidden, map[string]any{"detail": map[string]any{
			"code": "insufficient_role", "message": "This endpoint requires the Admin role."}}
	}
	var req model.ProjectUpdateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return http.StatusUnprocessableEntity, map[string]any{"detail": err.Error()}
	}
	if req.SeverityThreshold != nil && *req.SeverityThreshold == "info" && s.refuseInfo {
		return http.StatusUnprocessableEntity, map[string]any{"detail": []map[string]any{{
			"type": "enum", "loc": []string{"body", "severity_threshold"},
			"msg": "Input should be 'critical', 'high', 'medium' or 'low'"}}}
	}
	if req.SeverityThreshold != nil {
		s.threshold, s.thresholdSource = req.SeverityThreshold, model.FilterSourceProject
	}
	if sup := req.Suppressions; sup != nil {
		if sup.Severities != nil {
			s.severities, s.sevSource = *sup.Severities, model.FilterSourceProject
		}
		if sup.Categories != nil {
			s.categories, s.catSource = *sup.Categories, model.FilterSourceProject
		}
		if sup.CWEs != nil {
			s.cwes, s.cweSource = *sup.CWEs, model.FilterSourceProject
		}
	}
	if req.PathExcludes != nil {
		s.projectPaths = *req.PathExcludes
	}
	return http.StatusOK, model.Project{ProjectID: syncProjectID, Name: testProjectName, Status: model.ProjectStatusActive}
}

// existingProject is a scan of an existing project whose filters srv holds,
// on a developer's terminal with --report unless ci; stdin answers lines.
func existingProject(t *testing.T, srv *syncServer, status string) *projectScanEnv {
	t.Helper()
	cfg := testutil.MockAPIConfig{Projects: []model.Project{
		{ProjectID: syncProjectID, Name: testProjectName, ProjectType: model.ProjectTypeCICD, Status: status},
	}}
	if srv != nil {
		cfg.ScanFilters = srv.scanFilters
		cfg.ProjectUpdate = srv.update
	}
	env := setupProjectScan(t, cfg)
	keep(t, &runAlignForm)
	keep(t, &setupIn)
	keep(t, &setupOut)
	projectName = testProjectName
	return env
}

// onTerminal makes the run a developer's, at a terminal that types lines,
// and returns what the questions printed.
func onTerminal(t *testing.T, lines ...string) *bytes.Buffer {
	t.Helper()
	reportScan = true
	isInteractive = func() bool { return true }
	pending := make([]string, len(lines))
	for i, line := range lines {
		pending[i] = line + "\n"
	}
	var out bytes.Buffer
	setupIn, setupOut = &lineReader{pending: pending}, &out
	return &out
}

// scanDir is a folder to scan, with armisignore as its root .armisignore
// (none when nil).
func scanDir(t *testing.T, armisignore *string) string {
	t.Helper()
	dir := newScanDir(t)
	if armisignore != nil {
		writeArmisignore(t, dir, *armisignore)
	}
	return dir
}

func text(s string) *string { return &s }

// scanJSONProject is the project block of the scan's JSON results.
func scanJSONProject(t *testing.T, stdout string) model.PublishedProject {
	t.Helper()
	var result struct {
		Project model.PublishedProject `json:"project"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("decode the JSON results: %v\n%s", err, stdout)
	}
	return result.Project
}

func TestAlign_AnAlignedProjectAsksNothing(t *testing.T) {
	srv := newSyncServer()
	srv.threshold = text("medium")
	srv.cwes = []int{79}
	env := existingProject(t, srv, model.ProjectStatusActive)
	out := onTerminal(t)
	dir := scanDir(t, text("severity:LOW\nseverity:INFO\ncwe:79\n"))

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if out.Len() != 0 || strings.Contains(stderr, "disagree") {
		t.Errorf("an aligned project must ask and warn of nothing:\n%s%s", out.String(), stderr)
	}
	if len(srv.updates) != 0 {
		t.Errorf("updates = %v", srv.updates)
	}
	if p := scanJSONProject(t, stdout); p.FilterDifferences != nil || p.FiltersAligned != "" {
		t.Errorf("JSON project = %+v", p)
	}
	_, _ = env.scanBody(t)
}

func TestAlign_UpdateTheFile(t *testing.T) {
	srv := newSyncServer()
	srv.threshold, srv.thresholdSource = text("low"), model.FilterSourceTenant
	srv.cwes = []int{79}
	srv.tenantPaths, srv.projectPaths = []string{"node_modules/"}, []string{"tests/"}
	existingProject(t, srv, model.ProjectStatusActive)
	out := onTerminal(t, "1", "1") // Update .armisignore; Apply
	dir := scanDir(t, text("# ours\ntests/\ncwe:798\nrule:G304\n"))

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	day := time.Now().Format(time.DateOnly)
	want := "# ours\ntests/\n# removed by armis-cli project sync (" + testProjectName + ", " + day + "): cwe:798\nrule:G304\n\n" +
		"# armis-cli project sync: " + testProjectName + ", " + day + "\n" +
		"# Path excludes — kept out of the scan entirely\nnode_modules/\n\n" +
		"# Suppression directives — still scanned, hidden from reports & --fail-on\n" +
		"# Minimum severity LOW (hides INFO)\nseverity:INFO\ncwe:79\n# end armis-cli project sync\n"
	if got := readArmisignore(t, dir); got != want {
		t.Errorf(".armisignore =\n%s\nwant\n%s", got, want)
	}
	if len(srv.updates) != 0 {
		t.Errorf("updating the file must not update the project: %v", srv.updates)
	}
	for _, shown := range []string{
		"disagree on 3 scan filters",
		"minimum Low (the tenant's)",
		"node_modules/ (tenant), tests/",
		"Changes to " + filepath.Join(dir, ".armisignore"),
	} {
		if !strings.Contains(out.String(), shown) {
			t.Errorf("the questions should show %q:\n%s", shown, out.String())
		}
	}
	if !strings.Contains(stderr, "commented out 1") {
		t.Errorf("stderr should report the file's change:\n%s", stderr)
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedFile ||
		!slices.Equal(p.FilterDifferences, []string{"severities", "cwes", "path_excludes"}) {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestAlign_UpdateTheProject(t *testing.T) {
	srv := newSyncServer()
	srv.threshold = text("high")
	srv.categories, srv.cwes = []string{"sast"}, []int{79}
	srv.tenantPaths, srv.projectPaths = []string{"node_modules/"}, []string{"tests/"}
	existingProject(t, srv, model.ProjectStatusActive)
	out := onTerminal(t, "2", "1") // Update the project; Apply
	file := "node_modules/\ndocs/\nseverity:LOW\nseverity:INFO\ncategory:license\ncwe:798\n"
	dir := scanDir(t, text(file))

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	// The file's Low and Info are a minimum of Medium; the project suppresses
	// nothing before or after, so its suppressed severities aren't sent.
	want := `{"severity_threshold":"medium","suppressions":{"categories":["license"],"cwes":[798]},` +
		`"path_excludes":["docs/"]}`
	if len(srv.updates) != 1 || srv.updates[0] != want {
		t.Errorf("updates = %v\nwant [%s]", srv.updates, want)
	}
	if got := readArmisignore(t, dir); got != file {
		t.Errorf("updating the project must leave the file:\n%s", got)
	}
	if !strings.Contains(out.String(), "scan filters change (for everyone who scans it)") ||
		!strings.Contains(stderr, "Changed project "+testProjectName+"'s scan filters") {
		t.Errorf("the change should be shown and reported:\n%s\n%s", out.String(), stderr)
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedProject {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestAlign_ChooseForEachFilter(t *testing.T) {
	srv := newSyncServer()
	srv.threshold = text("medium")
	srv.cwes = []int{79}
	srv.projectPaths = []string{"tests/"}
	existingProject(t, srv, model.ProjectStatusActive)
	// Choose for each: severities the project's, CWEs both, paths the
	// file's; Apply.
	out := onTerminal(t, "3", "1", "3", "2", "1")
	dir := scanDir(t, text("docs/\ncwe:798\n"))

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	want := `{"suppressions":{"cwes":[79,798]},"path_excludes":["docs/"]}`
	if len(srv.updates) != 1 || srv.updates[0] != want {
		t.Errorf("updates = %v\nwant [%s]", srv.updates, want)
	}
	got := readArmisignore(t, dir)
	for _, line := range []string{"docs/\n", "cwe:798\n", "severity:LOW\n", "severity:INFO\n", "cwe:79\n"} {
		if !strings.Contains(got, line) {
			t.Errorf(".armisignore lacks %q:\n%s", line, got)
		}
	}
	if !strings.Contains(out.String(), "Suppressed CWEs differ (2 of 3)") || !strings.Contains(out.String(), "Both: CWE-79, CWE-798") {
		t.Errorf("each filter should be asked about, Both shown:\n%s", out.String())
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedBoth {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestAlign_SkipForNow(t *testing.T) {
	srv := newSyncServer()
	srv.cwes = []int{79}
	existingProject(t, srv, model.ProjectStatusActive)
	onTerminal(t, "4") // Skip for now and scan
	dir := scanDir(t, text("cwe:798\n"))

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if len(srv.updates) != 0 || readArmisignore(t, dir) != "cwe:798\n" {
		t.Errorf("skipping must change nothing: %v", srv.updates)
	}
	if !strings.Contains(stderr, "Warning: skipped") || !strings.Contains(stderr, "differ from the AppSec UI's") {
		t.Errorf("stderr should warn that the results differ:\n%s", stderr)
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedSkipped ||
		!slices.Equal(p.FilterDifferences, []string{"cwes"}) {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestAlign_BackThenCancel(t *testing.T) {
	srv := newSyncServer()
	srv.cwes = []int{79}
	env := existingProject(t, srv, model.ProjectStatusActive)
	// Update the file, Back, Update the project, Cancel.
	onTerminal(t, "1", "2", "2", "3")
	dir := scanDir(t, text("cwe:798\n"))

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != ErrScanCancelled {
		t.Fatalf("err = %v, want ErrScanCancelled\n%s", err, stderr)
	}
	if len(srv.updates) != 0 || readArmisignore(t, dir) != "cwe:798\n" {
		t.Errorf("cancelling must change nothing: %v", srv.updates)
	}
	if reqs := env.rec.Matching(http.MethodPost, ingestScanPart); len(reqs) != 0 {
		t.Errorf("a cancelled alignment must upload nothing: %d scans", len(reqs))
	}
	if !strings.Contains(stderr, "nothing was uploaded") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

func TestAlign_AForbiddenUpdateAsksAgain(t *testing.T) {
	srv := newSyncServer()
	srv.cwes = []int{79}
	srv.forbid = true
	existingProject(t, srv, model.ProjectStatusActive)
	// Update the project, Apply (403), then Update the file, Apply.
	out := onTerminal(t, "2", "1", "1", "1")
	dir := scanDir(t, text("cwe:798\n"))

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if !strings.Contains(out.String(), "Only an AppSec admin can change project") {
		t.Errorf("a 403 should say who can make the change:\n%s", out.String())
	}
	if got := readArmisignore(t, dir); !strings.Contains(got, "cwe:79\n") || !strings.Contains(got, "): cwe:798") {
		t.Errorf("the second choice should update the file:\n%s", got)
	}
}

func TestAlign_AServerWithoutTheInfoThresholdChangesTheRest(t *testing.T) {
	srv := newSyncServer()
	srv.threshold = text("high")
	srv.cwes = []int{79}
	srv.refuseInfo = true
	existingProject(t, srv, model.ProjectStatusActive)
	onTerminal(t, "2", "1")
	dir := scanDir(t, text("cwe:798\n"))

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	want := []string{
		`{"severity_threshold":"info","suppressions":{"cwes":[798]}}`,
		`{"suppressions":{"cwes":[798]}}`,
	}
	if !slices.Equal(srv.updates, want) {
		t.Errorf("updates = %v\nwant %v", srv.updates, want)
	}
	if !slices.Equal(srv.cwes, []int{798}) || *srv.threshold != "high" {
		t.Errorf("the CWEs change and the threshold stays: %v %v", srv.cwes, *srv.threshold)
	}
	if !strings.Contains(stderr, "minimum severity to Info") {
		t.Errorf("stderr should say the severities still differ:\n%s", stderr)
	}
}

func TestAlign_AProjectChangedWhileChoosingIsComparedAgain(t *testing.T) {
	srv := newSyncServer()
	srv.cwes = []int{79}
	srv.beforeRead = func(read int, s *syncServer) {
		if read == 2 { // the re-read before the update: someone changed it
			s.categories = []string{"license"}
		}
	}
	existingProject(t, srv, model.ProjectStatusActive)
	// Update the project, Apply (refused: it changed), then Skip.
	out := onTerminal(t, "2", "1", "4")
	dir := scanDir(t, text("cwe:798\n"))

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if len(srv.updates) != 0 {
		t.Errorf("a stale comparison must send nothing: %v", srv.updates)
	}
	if !strings.Contains(out.String(), "changed while you were choosing") ||
		!strings.Contains(out.String(), "disagree on 2 scan filters") {
		t.Errorf("the change should be said, and compared anew:\n%s", out.String())
	}
	p := scanJSONProject(t, stdout)
	if !slices.Equal(p.FilterDifferences, []string{"categories", "cwes"}) || p.FiltersAligned != model.FiltersAlignedSkipped {
		t.Errorf("the JSON should hold the comparison the user answered: %+v", p)
	}
}

func TestAlign_AProjectAlignedWhileChoosingAsksNoMore(t *testing.T) {
	srv := newSyncServer()
	srv.cwes = []int{79}
	srv.beforeRead = func(read int, s *syncServer) {
		if read == 2 { // someone else gave the project the file's CWEs
			s.cwes = []int{798}
		}
	}
	existingProject(t, srv, model.ProjectStatusActive)
	out := onTerminal(t, "2", "1") // Update the project, Apply
	dir := scanDir(t, text("cwe:798\n"))

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if len(srv.updates) != 0 || !strings.Contains(out.String(), "changed while you were choosing") ||
		!strings.Contains(out.String(), "agree now") || strings.Count(out.String(), "Align them?") != 1 {
		t.Errorf("nothing should be sent or asked again: %v\n%s", srv.updates, out.String())
	}
	if p := scanJSONProject(t, stdout); p.FilterDifferences != nil || p.FiltersAligned != "" {
		t.Errorf("aligned once compared again, so the JSON should name no difference: %+v", p)
	}
}

func TestAlign_BothIsLeftOutWhenItIsOneSides(t *testing.T) {
	srv := newSyncServer()
	srv.cwes = []int{79}
	existingProject(t, srv, model.ProjectStatusActive)
	// Choose for each: the CWEs are asked with no Both (the union is the
	// file's 79, 798), so .armisignore's is 2; Apply.
	out := onTerminal(t, "3", "2", "1")
	file := "cwe:79\ncwe:798\n"
	dir := scanDir(t, &file)

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if strings.Contains(out.String(), "Both:") || !strings.Contains(out.String(), ".armisignore's: CWE-79, CWE-798") {
		t.Errorf("Both should be left out when it is .armisignore's:\n%s", out.String())
	}
	want := `{"suppressions":{"cwes":[79,798]}}`
	if len(srv.updates) != 1 || srv.updates[0] != want {
		t.Errorf("updates = %v\nwant [%s]", srv.updates, want)
	}
	if got := readArmisignore(t, dir); got != file {
		t.Errorf("the file already states the CWEs, so it must be left:\n%s", got)
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedProject {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestAlign_CIWarnsOnly(t *testing.T) {
	srv := newSyncServer()
	srv.threshold = text("low")
	srv.cwes = []int{79}
	existingProject(t, srv, model.ProjectStatusActive)
	t.Setenv("GITLAB_CI", "true")
	isInteractive = func() bool { return true } // CI never asks, terminal or not
	runAlignForm = func(context.Context, *aligner) (alignResult, error) {
		t.Fatal("CI must not ask")
		return alignResult{}, nil
	}
	dir := scanDir(t, text("cwe:798\n"))

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	for _, shown := range []string{
		`project "` + testProjectName + `" and .armisignore disagree on 2 scan filters`,
		"Severities hidden: project minimum Low; .armisignore none",
		"Suppressed CWEs: project CWE-79; .armisignore CWE-798",
		"run this scan once from a terminal with --report",
	} {
		if !strings.Contains(stderr, shown) {
			t.Errorf("the warning should show %q:\n%s", shown, stderr)
		}
	}
	if len(srv.updates) != 0 || readArmisignore(t, dir) != "cwe:798\n" {
		t.Errorf("CI must change nothing")
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != "" || !slices.Equal(p.FilterDifferences, []string{"severities", "cwes"}) {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestAlign_NoInputWarnsOnly(t *testing.T) {
	srv := newSyncServer()
	srv.cwes = []int{79}
	existingProject(t, srv, model.ProjectStatusActive)
	onTerminal(t)
	noInput = true
	runAlignForm = func(context.Context, *aligner) (alignResult, error) {
		t.Fatal("--no-input must not ask")
		return alignResult{}, nil
	}
	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{scanDir(t, text("cwe:798\n"))}) })
	if err != nil || !strings.Contains(stderr, "disagree on 1 scan filter:") ||
		!strings.Contains(stderr, "run this scan without --no-input") {
		t.Errorf("err = %v; stderr:\n%s", err, stderr)
	}
}

func TestAlign_WhatIsNotCompared(t *testing.T) {
	t.Run("a server without the route", func(t *testing.T) {
		env := existingProject(t, nil, model.ProjectStatusActive)
		onTerminal(t)
		_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{scanDir(t, text("cwe:798\n"))}) })
		if err != nil || strings.Contains(stderr, "disagree") || strings.Contains(stderr, "could not compare") {
			t.Errorf("err = %v; a 404 skips silently:\n%s", err, stderr)
		}
		_, _ = env.scanBody(t)
	})
	t.Run("an archived project", func(t *testing.T) {
		srv := newSyncServer()
		srv.cwes = []int{79}
		existingProject(t, srv, model.ProjectStatusArchived)
		onTerminal(t)
		_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{scanDir(t, nil)}) })
		if err != nil || srv.reads != 0 || strings.Contains(stderr, "disagree") {
			t.Errorf("err = %v, reads = %d:\n%s", err, srv.reads, stderr)
		}
	})
	t.Run("a project this run created", func(t *testing.T) {
		srv := newSyncServer()
		env := setupProjectScan(t, testutil.MockAPIConfig{ScanFilters: srv.scanFilters})
		t.Setenv("GITLAB_CI", "true")
		projectName = testProjectName
		_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{scanDir(t, text("cwe:798\n"))}) })
		if err != nil || srv.reads != 0 {
			t.Errorf("err = %v, reads = %d:\n%s", err, srv.reads, stderr)
		}
		_, _ = env.scanBody(t)
	})
	t.Run("a failing read warns and scans", func(t *testing.T) {
		env := setupProjectScan(t, testutil.MockAPIConfig{
			Projects: []model.Project{{ProjectID: syncProjectID, Name: testProjectName, Status: model.ProjectStatusActive}},
			ScanFilters: func(*http.Request) (int, any) {
				return http.StatusInternalServerError, map[string]string{"detail": "boom"}
			},
		})
		t.Setenv("GITLAB_CI", "true")
		projectName = testProjectName
		_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{scanDir(t, nil)}) })
		if err != nil || !strings.Contains(stderr, "could not compare project") {
			t.Errorf("err = %v:\n%s", err, stderr)
		}
		_, _ = env.scanBody(t)
	})
}

func TestAlign_AFileThatCantBeEditedOffersTheProjectAndSkip(t *testing.T) {
	srv := newSyncServer()
	srv.cwes = []int{79}
	existingProject(t, srv, model.ProjectStatusActive)
	// Only "Update the project" and "Skip" are offered: 1 is the project.
	out := onTerminal(t, "1", "1")
	dir := scanDir(t, nil)
	utf16 := []byte{0xff, 0xfe, 'c', 0, 'w', 0, 'e', 0, ':', 0, '7', 0, '9', 0, '8', 0, '\n', 0}
	if err := os.WriteFile(filepath.Join(dir, ".armisignore"), utf16, 0o600); err != nil {
		t.Fatal(err)
	}

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if !strings.Contains(out.String(), "Updating .armisignore isn't offered") ||
		strings.Contains(out.String(), "Choose for each filter") {
		t.Errorf("only the choices that leave the file should be offered:\n%s", out.String())
	}
	// The loader ignores a UTF-16 file, so it states no CWEs: the project's
	// are dropped to match what the scan applies.
	if len(srv.updates) != 1 || srv.updates[0] != `{"suppressions":{"cwes":[]}}` {
		t.Errorf("updates = %v", srv.updates)
	}
}

func TestAlign_AFileTheProjectCantTakeOffersTheFileAndSkip(t *testing.T) {
	srv := newSyncServer()
	existingProject(t, srv, model.ProjectStatusActive)
	out := onTerminal(t, "3") // Skip: choice 2 is left out
	var many strings.Builder
	for i := range project.MaxPathExcludes + 1 {
		fmt.Fprintf(&many, "dir%d/\n", i)
	}
	dir := scanDir(t, text(many.String()))

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if !strings.Contains(out.String(), "Updating the project isn't offered: 201 path excludes") {
		t.Errorf("choice 2 should be left out, with the reason:\n%s", out.String())
	}
}

func TestAskAlignment_AnEndedContextCancels(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{}) // colors off: accessible mode
	keep(t, &setupIn)
	keep(t, &setupOut)
	terminal := &idleTerminal{reading: make(chan struct{}), closed: make(chan struct{})}
	setupIn, setupOut = terminal, io.Discard
	t.Cleanup(func() { close(terminal.closed); accessibleForms.Wait() })

	srv := newSyncServer()
	srv.cwes = []int{79}
	_, sf := srv.scanFilters(nil)
	raw, _ := json.Marshal(sf)
	var filters model.ProjectScanFilters
	_ = json.Unmarshal(raw, &filters)
	a := &aligner{project: model.Project{Name: testProjectName}, ignore: repo.IgnoreSummary{Root: "/repo", RootFile: true},
		now: setupDay}
	a.compare(&filters)

	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() {
		_, err := askAlignment(ctx, a)
		errc <- err
	}()
	<-terminal.reading
	cancel()
	select {
	case err := <-errc:
		if err != ErrAlignCancelled {
			t.Errorf("err = %v, want ErrAlignCancelled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the question still waits after the context ended")
	}
}

func TestSeveritiesText(t *testing.T) {
	// .armisignore's lines, read as a setup writes them.
	for _, tt := range []struct {
		hidden []string
		want   string
	}{
		{nil, "none"},
		{[]string{"INFO"}, "minimum Low"},
		{[]string{"LOW", "INFO"}, "minimum Medium"},
		{[]string{"CRITICAL", "LOW", "INFO"}, "minimum Medium; suppressed Critical"},
		{[]string{"HIGH"}, "suppressed High"},
	} {
		if got := severitiesText(project.View{Hidden: tt.hidden}); got != tt.want {
			t.Errorf("severitiesText(%v) = %q, want %q", tt.hidden, got, tt.want)
		}
	}
	// A project's own settings, as it holds them, though they hide what a
	// minimum of Medium does.
	held := project.View{Hidden: []string{"LOW", "INFO"}, Minimum: "INFO", Suppressed: []string{"LOW", "INFO"}}
	if got := severitiesText(held); got != "suppressed Low, Info" {
		t.Errorf("a project's settings: %q", got)
	}
}

// inheritingProject is an existing project holding the tenant's Low minimum
// and its own CWE 79: what a folder without .armisignore is offered to state.
func inheritingProject(t *testing.T) *syncServer {
	t.Helper()
	srv := newSyncServer()
	srv.threshold, srv.thresholdSource = text("low"), model.FilterSourceTenant
	srv.cwes = []int{79}
	existingProject(t, srv, model.ProjectStatusActive)
	return srv
}

func TestCreate_FromProjectSettings(t *testing.T) {
	srv := inheritingProject(t)
	out := onTerminal(t, "1") // Create from project settings: no confirm
	dir := scanDir(t, nil)

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	for _, shown := range []string{"has no .armisignore", "minimum Low (the tenant's)", "CWE-79",
		"Create .armisignore from the project's settings?", "Creates "} {
		if !strings.Contains(out.String(), shown) {
			t.Errorf("the question should show %q:\n%s", shown, out.String())
		}
	}
	if strings.Contains(out.String(), "Apply these changes?") || strings.Contains(out.String(), "disagree") {
		t.Errorf("creating from the project's settings asks nothing more:\n%s", out.String())
	}
	got := readArmisignore(t, dir)
	for _, line := range []string{"# armis-cli project sync: " + testProjectName, "severity:INFO\n", "cwe:79\n"} {
		if !strings.Contains(got, line) {
			t.Errorf(".armisignore lacks %q:\n%s", line, got)
		}
	}
	if strings.Contains(got, "severity:LOW\n") || len(srv.updates) != 0 {
		t.Errorf("the file states the project's filters, and the project is left: %v\n%s", srv.updates, got)
	}
	if !strings.Contains(stderr, "Wrote ") || !strings.Contains(stderr, "commit it") {
		t.Errorf("the write should be reported:\n%s", stderr)
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedFile ||
		!slices.Equal(p.FilterDifferences, []string{"severities", "cwes"}) {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestCreate_ReviewWithNoChangeCreatesTheFileOnly(t *testing.T) {
	srv := inheritingProject(t)
	// Review; keep the minimum, the (empty) paths, None, None and CWE-79; Apply.
	out := onTerminal(t, "2", "", "", "0", "0", "", "1")
	dir := scanDir(t, nil)

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if len(srv.updates) != 0 || strings.Contains(out.String(), "scan filters change") {
		t.Errorf("unchanged answers must not change the project: %v\n%s", srv.updates, out.String())
	}
	if !strings.Contains(out.String(), "Now: CWE-79") || !strings.Contains(out.String(), "Now: Low") {
		t.Errorf("the answers should start from the project's settings:\n%s", out.String())
	}
	if got := readArmisignore(t, dir); !strings.Contains(got, "severity:INFO\n") || !strings.Contains(got, "cwe:79\n") {
		t.Errorf(".armisignore should state the project's filters:\n%s", got)
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedFile {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestCreate_ReviewChangesTheProjectAndTheFile(t *testing.T) {
	srv := inheritingProject(t)
	// Review: Medium; docs/; severities None; categories: clear None, License,
	// confirm; CWEs 79 and 89; Apply.
	out := onTerminal(t, "2", "3", "docs/", "0", "6", "5", "0", "CWE-79, 89", "1")
	dir := scanDir(t, nil)

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	// The minimum changes (Low to Medium); the suppressed severities stay
	// none, so they aren't sent.
	want := `{"severity_threshold":"medium","suppressions":{"categories":["license"],"cwes":[79,89]},` +
		`"path_excludes":["docs/"]}`
	if len(srv.updates) != 1 || srv.updates[0] != want {
		t.Errorf("updates = %v\nwant [%s]", srv.updates, want)
	}
	got := readArmisignore(t, dir)
	for _, line := range []string{"docs/\n", "severity:LOW\n", "severity:INFO\n", "category:license\n", "cwe:79\n", "cwe:89\n"} {
		if !strings.Contains(got, line) {
			t.Errorf(".armisignore lacks %q:\n%s", line, got)
		}
	}
	if !strings.Contains(out.String(), "scan filters change (for everyone who scans it)") ||
		!strings.Contains(out.String(), "CWE-79 -> CWE-79, CWE-89") || !strings.Contains(stderr, "Changed project ") {
		t.Errorf("the project's changes should be shown and reported:\n%s\n%s", out.String(), stderr)
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedBoth {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestCreate_ReviewSendsOnlyTheSeveritySettingChanged(t *testing.T) {
	srv := inheritingProject(t)
	// Review: keep the minimum (Low, the tenant's) and the paths; suppress
	// High (clear None, High, confirm); categories None; keep CWE-79; Apply.
	onTerminal(t, "2", "", "", "6", "2", "0", "0", "", "1")
	dir := scanDir(t, nil)

	if _, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) }); err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	want := `{"suppressions":{"severities":["high"]}}`
	if len(srv.updates) != 1 || srv.updates[0] != want {
		t.Errorf("updates = %v\nwant [%s]", srv.updates, want)
	}
	if srv.thresholdSource != model.FilterSourceTenant || *srv.threshold != "low" {
		t.Errorf("the minimum the project inherits should stay the tenant's: %v (%s)", *srv.threshold, srv.thresholdSource)
	}
	got := readArmisignore(t, dir)
	for _, line := range []string{"severity:HIGH\n", "severity:INFO\n", "cwe:79\n"} {
		if !strings.Contains(got, line) {
			t.Errorf(".armisignore lacks %q:\n%s", line, got)
		}
	}
}

func TestCreate_ReviewMovesTheSameSeveritiesToTheMinimum(t *testing.T) {
	srv := newSyncServer()
	srv.threshold = text("info")
	srv.severities = []string{"low", "info"}
	existingProject(t, srv, model.ProjectStatusActive)
	// Review: a minimum of Medium; keep the paths; suppress none instead of
	// Low and Info (clear Low, clear Info, None, confirm); categories None; no
	// CWEs; Apply. The same severities are hidden, under the other setting.
	out := onTerminal(t, "2", "3", "", "4", "5", "6", "0", "0", "", "1")
	dir := scanDir(t, nil)

	if _, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) }); err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	want := `{"severity_threshold":"medium","suppressions":{"severities":[]}}`
	if len(srv.updates) != 1 || srv.updates[0] != want {
		t.Errorf("updates = %v\nwant [%s]", srv.updates, want)
	}
	if !strings.Contains(out.String(), "suppressed Low, Info -> minimum Medium") {
		t.Errorf("the plan should show the settings changing:\n%s", out.String())
	}
	got := readArmisignore(t, dir)
	for _, line := range []string{"# Minimum severity MEDIUM (hides LOW, INFO)\n", "severity:LOW\n", "severity:INFO\n"} {
		if !strings.Contains(got, line) {
			t.Errorf(".armisignore lacks %q:\n%s", line, got)
		}
	}
}

func TestCreate_FromProjectSettingsNamesTheProjectsMinimum(t *testing.T) {
	srv := newSyncServer()
	srv.threshold = text("info")
	srv.severities = []string{"low", "info"}
	existingProject(t, srv, model.ProjectStatusActive)
	onTerminal(t, "1") // Create from project settings
	dir := scanDir(t, nil)

	if _, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) }); err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	got := readArmisignore(t, dir)
	// The project's minimum is Info, which hides none: the block names no
	// minimum, and states the suppressed Low and Info as lines.
	if strings.Contains(got, "# Minimum severity") ||
		!strings.Contains(got, "severity:LOW\n") || !strings.Contains(got, "severity:INFO\n") {
		t.Errorf(".armisignore should state the project's own settings:\n%s", got)
	}
	if len(srv.updates) != 0 {
		t.Errorf("creating the file must not change the project: %v", srv.updates)
	}
}

func TestCreate_AForbiddenReviewAsksAgain(t *testing.T) {
	srv := inheritingProject(t)
	srv.forbid = true
	// Review, add CWE 89, Apply (403), then Create from project settings.
	out := onTerminal(t, "2", "", "", "0", "0", "CWE-79, 89", "1", "1")
	dir := scanDir(t, nil)

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if !strings.Contains(out.String(), "Only an AppSec admin can change project") ||
		strings.Count(out.String(), "Create .armisignore from the project's settings?") != 2 {
		t.Errorf("a 403 should say who can change it, then ask again:\n%s", out.String())
	}
	got := readArmisignore(t, dir)
	if !strings.Contains(got, "cwe:79\n") || strings.Contains(got, "cwe:89") || len(srv.updates) != 1 {
		t.Errorf("the refused change must not reach the file: %v\n%s", srv.updates, got)
	}
}

func TestCreate_BackThenSkip(t *testing.T) {
	srv := inheritingProject(t)
	// Review, keep every answer, Back, then Skip.
	out := onTerminal(t, "2", "", "", "0", "0", "", "3", "3")
	dir := scanDir(t, nil)

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if strings.Count(out.String(), "Create .armisignore from the project's settings?") != 2 {
		t.Errorf("Back should return to the first question:\n%s", out.String())
	}
	if len(srv.updates) != 0 || readArmisignore(t, dir) != "" {
		t.Errorf("Back, then Skip, must change nothing: %v", srv.updates)
	}
	// With no file the scan hides what the project does: nothing to warn of.
	if strings.Contains(stderr, "Warning:") || !strings.Contains(stderr, "Skipped: ") {
		t.Errorf("stderr:\n%s", stderr)
	}
	if p := scanJSONProject(t, stdout); p.FiltersAligned != model.FiltersAlignedSkipped {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestCreate_CINotesOnly(t *testing.T) {
	srv := inheritingProject(t)
	t.Setenv("GITLAB_CI", "true")
	isInteractive = func() bool { return true }
	runAlignForm = func(context.Context, *aligner) (alignResult, error) {
		t.Fatal("CI must not ask")
		return alignResult{}, nil
	}
	dir := scanDir(t, nil)

	stdout, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "has no .armisignore stating project") || !strings.Contains(stderr, "CWE-79") ||
		!strings.Contains(stderr, "run this scan once from a terminal with --report") || strings.Contains(stderr, "Warning:") {
		t.Errorf("CI should note the missing file, without a warning:\n%s", stderr)
	}
	if len(srv.updates) != 0 || readArmisignore(t, dir) != "" {
		t.Errorf("CI must change nothing")
	}
	if p := scanJSONProject(t, stdout); !slices.Equal(p.FilterDifferences, []string{"severities", "cwes"}) {
		t.Errorf("JSON project = %+v", p)
	}
}

func TestCreate_NothingToStateAsksNothing(t *testing.T) {
	existingProject(t, newSyncServer(), model.ProjectStatusActive)
	out := onTerminal(t)
	runAlignForm = func(context.Context, *aligner) (alignResult, error) {
		t.Fatal("a project that hides nothing needs no file")
		return alignResult{}, nil
	}
	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{scanDir(t, nil)}) })
	if err != nil || out.Len() != 0 {
		t.Errorf("err = %v; asked:\n%s\n%s", err, out.String(), stderr)
	}
}

func TestCreate_AnEndedContextCancels(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{}) // colors off: accessible mode
	keep(t, &setupIn)
	keep(t, &setupOut)
	terminal := &idleTerminal{reading: make(chan struct{}), closed: make(chan struct{})}
	setupIn, setupOut = terminal, io.Discard
	t.Cleanup(func() { close(terminal.closed); accessibleForms.Wait() })

	srv := newSyncServer()
	srv.cwes = []int{79}
	_, sf := srv.scanFilters(nil)
	raw, _ := json.Marshal(sf)
	var filters model.ProjectScanFilters
	_ = json.Unmarshal(raw, &filters)
	a := &aligner{project: model.Project{Name: testProjectName}, ignore: repo.IgnoreSummary{Root: t.TempDir()}, now: setupDay}
	a.compare(&filters)

	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() {
		_, err := askAlignment(ctx, a)
		errc <- err
	}()
	<-terminal.reading
	cancel()
	select {
	case err := <-errc:
		if err != ErrAlignCancelled {
			t.Errorf("err = %v, want ErrAlignCancelled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the question still waits after the context ended")
	}
}

func TestKeptFirst(t *testing.T) {
	for _, tt := range []struct {
		target, inFile, want []string
	}{
		{[]string{"tests/", "docs/"}, []string{"docs/"}, []string{"docs/", "tests/"}},
		{[]string{"a/", "b/", "c/"}, []string{"c/", "a/"}, []string{"c/", "a/", "b/"}},
		{[]string{"a/", "b/"}, nil, []string{"a/", "b/"}},
		{[]string{"docs/*", "!docs/keep.md"}, []string{"!docs/keep.md", "docs/*"}, []string{"docs/*", "!docs/keep.md"}},
	} {
		if got := keptFirst(tt.target, tt.inFile); !slices.Equal(got, tt.want) {
			t.Errorf("keptFirst(%v, %v) = %v, want %v", tt.target, tt.inFile, got, tt.want)
		}
	}
}

func TestCreate_NoInputNotesOnly(t *testing.T) {
	srv := inheritingProject(t)
	onTerminal(t)
	noInput = true
	runAlignForm = func(context.Context, *aligner) (alignResult, error) {
		t.Fatal("--no-input must not ask")
		return alignResult{}, nil
	}
	dir := scanDir(t, nil)
	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil || !strings.Contains(stderr, "has no .armisignore stating project") ||
		!strings.Contains(stderr, "run this scan without --no-input") || strings.Contains(stderr, "Warning:") {
		t.Errorf("err = %v; stderr:\n%s", err, stderr)
	}
	if len(srv.updates) != 0 || readArmisignore(t, dir) != "" {
		t.Errorf("--no-input must change nothing")
	}
}

func TestCreate_AFolderNamedArmisignoreGetsANoteOnly(t *testing.T) {
	srv := inheritingProject(t)
	out := onTerminal(t)
	dir := scanDir(t, nil)
	if err := os.Mkdir(filepath.Join(dir, ".armisignore"), 0o700); err != nil {
		t.Fatal(err)
	}
	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr)
	}
	if strings.Contains(out.String(), "Create .armisignore") || !strings.Contains(stderr, "can't be created") {
		t.Errorf("a file that can't be created asks nothing, and says why:\n%s\n%s", out.String(), stderr)
	}
	if len(srv.updates) != 0 {
		t.Errorf("updates = %v", srv.updates)
	}
}
