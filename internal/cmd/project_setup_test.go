package cmd

import (
	"bytes"
	"context"
	"errors"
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

	"github.com/charmbracelet/huh"

	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/project"
	"github.com/ArmisSecurity/armis-cli/internal/scan/repo"
	"github.com/ArmisSecurity/armis-cli/internal/testutil"
)

// setupDay is the day the form tests run on: the date in the lines they plan.
var setupDay = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

// repoArmisignore is the .armisignore of the tests' made-up folder /repo as
// the summary names it, with this OS's path separator.
var repoArmisignore = filepath.Join("/repo", ".armisignore")

// rootFile is the summary of a root .armisignore of /repo holding entries,
// as the scanner reads one.
func rootFile(entries ...repo.IgnoreEntry) repo.IgnoreSummary {
	return repo.IgnoreSummary{Root: "/repo", RootFile: true, Entries: entries}
}

// pathEntry and directive are lines of a root .armisignore, by their index.
func pathEntry(i int, pattern string) repo.IgnoreEntry {
	return repo.IgnoreEntry{Index: i, Value: pattern, Line: pattern}
}

func directive(i int, kind repo.DirectiveType, value, line string) repo.IgnoreEntry {
	return repo.IgnoreEntry{Index: i, Type: kind, Value: value, Line: line}
}

// someArmisignore holds a filter of each kind, and a rule, which is no
// project setting.
var someArmisignore = rootFile(
	pathEntry(0, "vendor/"),
	directive(1, repo.DirectiveSeverity, "LOW", "severity:LOW"),
	directive(2, repo.DirectiveSeverity, "INFO", "severity:INFO"),
	directive(3, repo.DirectiveCategory, "license", "category:license"),
	directive(4, repo.DirectiveCWE, "79", "cwe:CWE-79 -- tracked in JIRA-1"),
	directive(5, repo.DirectiveRule, "G304", "rule:G304"),
)

// removed is line as a setup on setupDay comments it out.
func removed(line string) string {
	return project.CommentedOut(line, testProjectName, setupDay.Format(time.DateOnly))
}

func TestFileFilters_AreWhatTheArmisignoreStates(t *testing.T) {
	if _, ok := fileFilters(repo.IgnoreSummary{Root: "/repo"}); ok {
		t.Error("no file states filters")
	}
	if _, ok := fileFilters(rootFile(directive(0, repo.DirectiveRule, "G304", "rule:G304"),
		directive(1, repo.DirectiveCWE, "0", "cwe:0"))); ok {
		t.Error("a rule, and a CWE no finding has, are no project settings")
	}

	got, ok := fileFilters(someArmisignore)
	want := project.Filters{MinSeverity: "MEDIUM", PathExcludes: []string{"vendor/"},
		Categories: []string{"license"}, CWEs: []int{79}}
	if !ok || got.MinSeverity != want.MinSeverity || !slices.Equal(got.PathExcludes, want.PathExcludes) ||
		got.Severities != nil || !slices.Equal(got.Categories, want.Categories) || !slices.Equal(got.CWEs, want.CWEs) {
		t.Errorf("fileFilters = %+v, %v", got, ok)
	}

	// Severity lines that aren't "everything below" a minimum are severities
	// to suppress; a path pattern counts where it last applies.
	got, _ = fileFilters(rootFile(
		pathEntry(0, "a/"), pathEntry(1, "!a/keep"), pathEntry(2, "a/"),
		directive(3, repo.DirectiveSeverity, "CRITICAL", "severity:CRITICAL"),
		directive(4, repo.DirectiveCategory, "sca", "category:sca"), directive(5, repo.DirectiveCategory, "sast", "category:SAST"),
		directive(6, repo.DirectiveCWE, "89", "cwe:89"), directive(7, repo.DirectiveCWE, "79", "cwe:79"),
		directive(8, repo.DirectiveCWE, "89", "cwe:CWE-89"),
	))
	if got.MinSeverity != "INFO" || !slices.Equal(got.Severities, []string{"CRITICAL"}) ||
		!slices.Equal(got.PathExcludes, []string{"!a/keep", "a/"}) ||
		!slices.Equal(got.Categories, []string{"sast", "sca"}) || !slices.Equal(got.CWEs, []int{79, 89}) {
		t.Errorf("fileFilters = %+v", got)
	}
}

func TestPlanArmisignore(t *testing.T) {
	date := setupDay.Format(time.DateOnly)

	t.Run("no file: everything is added", func(t *testing.T) {
		f := project.Filters{MinSeverity: "MEDIUM", PathExcludes: []string{"dist/"}, CWEs: []int{79}}
		plan := planArmisignore(repo.IgnoreSummary{Root: "/repo"}, f, testProjectName, date)
		want := project.Block{PathExcludes: []string{"dist/"}, Severities: []string{"LOW", "INFO"},
			MinSeverity: "MEDIUM", CWEs: []int{79}}.Lines(testProjectName, date)
		if plan.edit.Replace != nil || !slices.Equal(plan.edit.Append, want) || !slices.Equal(plan.pathExcludes, []string{"dist/"}) {
			t.Errorf("plan = %+v", plan)
		}
	})

	t.Run("the file's own answers change nothing", func(t *testing.T) {
		f, _ := fileFilters(someArmisignore)
		if plan := planArmisignore(someArmisignore, f, testProjectName, date); !plan.edit.Empty() {
			t.Errorf("plan = %+v", plan.edit)
		}
	})

	t.Run("what the answers drop is commented out, what they add is appended", func(t *testing.T) {
		// Minimum Low (keeps severity:INFO), excludes tests/ instead of
		// vendor/, no category, CWE 89 instead of 79.
		f := project.Filters{MinSeverity: "LOW", PathExcludes: []string{"tests/"}, CWEs: []int{89}}
		plan := planArmisignore(someArmisignore, f, testProjectName, date)
		wantReplace := map[int]string{
			0: removed("vendor/"),
			1: removed("severity:LOW"),
			3: removed("category:license"),
			4: removed("cwe:CWE-79 -- tracked in JIRA-1"),
		}
		if len(plan.edit.Replace) != len(wantReplace) {
			t.Errorf("replace = %v", plan.edit.Replace)
		}
		for i, text := range wantReplace {
			if plan.edit.Replace[i] != text {
				t.Errorf("line %d: %q, want %q", i+1, plan.edit.Replace[i], text)
			}
		}
		wantAppend := project.Block{PathExcludes: []string{"tests/"}, MinSeverity: "LOW", CWEs: []int{89}}.Lines(testProjectName, date)
		if !slices.Equal(plan.edit.Append, wantAppend) {
			t.Errorf("append = %q", plan.edit.Append)
		}
		if !slices.Equal(plan.pathExcludes, []string{"tests/"}) {
			t.Errorf("path excludes = %q", plan.pathExcludes)
		}
	})

	t.Run("kept patterns already in the answers' order are left in place", func(t *testing.T) {
		ignore := rootFile(pathEntry(0, "b/"), pathEntry(1, "!b/keep"), pathEntry(2, "old/"))
		f := project.Filters{PathExcludes: []string{"b/", "!b/keep", "new/"}}
		plan := planArmisignore(ignore, f, testProjectName, date)
		if !slices.Equal(plan.pathExcludes, []string{"b/", "!b/keep", "new/"}) || plan.edit.Replace[2] != removed("old/") ||
			len(plan.edit.Replace) != 1 {
			t.Errorf("plan = %+v", plan)
		}
	})

	t.Run("an order appending can't give moves the kept patterns below", func(t *testing.T) {
		ignore := rootFile(pathEntry(0, "b/"), pathEntry(1, "!b/keep"), pathEntry(2, "old/"))
		f := project.Filters{PathExcludes: []string{"new/", "!b/keep", "b/"}}
		plan := planArmisignore(ignore, f, testProjectName, date)
		moved := func(line string) string { return project.MovedOut(line, testProjectName, date) }
		if !slices.Equal(plan.pathExcludes, f.PathExcludes) || plan.edit.Replace[0] != moved("b/") ||
			plan.edit.Replace[1] != moved("!b/keep") || plan.edit.Replace[2] != removed("old/") {
			t.Errorf("plan = %+v", plan)
		}
		block := strings.Join(plan.edit.Append, "\n")
		if !strings.Contains(block, "new/\n!b/keep\nb/") {
			t.Errorf("the block doesn't state the answers' order:\n%s", block)
		}
	})

	// A re-include the answers put last applies, as the user typed it.
	t.Run("a re-include typed after its exclude stays after it", func(t *testing.T) {
		ignore := rootFile(pathEntry(0, "!important.log"))
		f := project.Filters{PathExcludes: []string{"*.log", "!important.log"}}
		plan := planArmisignore(ignore, f, testProjectName, date)
		if !slices.Equal(plan.pathExcludes, []string{"*.log", "!important.log"}) {
			t.Errorf("plan = %+v", plan)
		}
	})
}

func TestDefaultSetup(t *testing.T) {
	setup, err := defaultSetup(repo.IgnoreSummary{Root: "/repo"}, []string{"pci"})
	if err != nil || setup.Filters != nil || !slices.Equal(setup.Labels, []string{"pci"}) {
		t.Errorf("no file: %+v, %v", setup, err)
	}
	setup, err = defaultSetup(someArmisignore, nil)
	if err != nil || setup.Filters == nil || setup.Filters.MinSeverity != "MEDIUM" || !slices.Equal(setup.Filters.CWEs, []int{79}) {
		t.Errorf("a file: %+v, %v", setup, err)
	}

	// What the project can't take fails, rather than leave it and the file apart.
	var many []repo.IgnoreEntry
	for i := 0; i <= project.MaxPathExcludes; i++ {
		many = append(many, pathEntry(i, fmt.Sprintf("dir%d/", i)))
	}
	_, err = defaultSetup(rootFile(many...), nil)
	var filtersErr *armisignoreFiltersError
	if !errors.As(err, &filtersErr) || !strings.Contains(err.Error(),
		"the filters of "+repoArmisignore+" can't go to a new project as they are: 201 path excludes: a project takes at most 200") {
		t.Errorf("201 path patterns: err = %v", err)
	}
}

func TestPrintSetupSummary(t *testing.T) {
	date := setupDay.Format(time.DateOnly)
	// LOW is below the minimum: suppressed all the same, as the create sends it.
	f := project.Filters{MinSeverity: "MEDIUM", PathExcludes: []string{"dist/"}, Severities: []string{"LOW", "CRITICAL"},
		Categories: []string{"license", "iac"}, CWEs: []int{79, 89}}
	setup := &project.Setup{Labels: []string{"pci"}, Filters: &f}

	var buf bytes.Buffer
	ignore := repo.IgnoreSummary{Root: "/repo"}
	printSetupSummary(&buf, testProjectName, setup, ignore, planArmisignore(ignore, f, testProjectName, date).edit)
	out := buf.String()
	for _, want := range []string{
		"checkout-service, a CLI / CI-CD project",
		"Sent to Armis with the project:",
		"Minimum severity  Medium (hides Low, Info)",
		"Suppressed        severities Critical, Low; categories License, IaC; CWEs 79, 89",
		"Path excludes     dist/",
		"Labels            pci",
		"Creates " + repoArmisignore + ":",
		"+ # armis-cli project setup: checkout-service, 2026-11-28",
		"+ dist/",
		"+ severity:CRITICAL\n      + severity:LOW\n      + severity:INFO\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}

	// Changes to an existing file: each line commented out, then what is appended.
	buf.Reset()
	f = project.Filters{MinSeverity: "MEDIUM", PathExcludes: []string{"vendor/", "tests/"}, Categories: []string{"license"}}
	printSetupSummary(&buf, testProjectName, &project.Setup{Filters: &f}, someArmisignore,
		planArmisignore(someArmisignore, f, testProjectName, date).edit)
	out = buf.String()
	for _, want := range []string{
		"Changes to " + repoArmisignore + " (your other lines are kept):",
		"line 5:\n      - cwe:CWE-79 -- tracked in JIRA-1\n      + " + removed("cwe:CWE-79 -- tracked in JIRA-1"),
		"appended:\n      + # armis-cli project setup: checkout-service, 2026-11-28",
		"+ tests/",
		"Suppressed        categories License",
		"Labels            none",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q:\n%s", want, out)
		}
	}

	// No change at all, with or without a file.
	buf.Reset()
	same, _ := fileFilters(someArmisignore)
	printSetupSummary(&buf, "p", &project.Setup{Filters: &same}, someArmisignore, repo.ArmisignoreEdit{})
	if !strings.Contains(buf.String(), "No changes to "+repoArmisignore+": it states these filters already.") {
		t.Errorf("no change: %s", buf.String())
	}
	buf.Reset()
	none := project.Filters{MinSeverity: "INFO"}
	printSetupSummary(&buf, "p", &project.Setup{Filters: &none}, ignore, repo.ArmisignoreEdit{})
	if !strings.Contains(buf.String(), "No "+repoArmisignore+" is written") ||
		!strings.Contains(buf.String(), "Minimum severity  Info (hides none)") || !strings.Contains(buf.String(), "Suppressed        none") {
		t.Errorf("nothing to write: %s", buf.String())
	}
}

func TestSetupAllowed(t *testing.T) {
	keep(t, &noInput)
	keep(t, &isInteractive)
	dev := project.Decision{Publish: true, Trigger: project.TriggerCLIDev}
	ci := project.Decision{Publish: true, Trigger: project.TriggerCLICI}

	for _, tt := range []struct {
		name        string
		decision    project.Decision
		interactive bool
		noInputFlag bool
		env         string
		want        bool
	}{
		{"a developer's terminal", dev, true, false, "", true},
		{"CI, even with a terminal", ci, true, false, "", false},
		{"no terminal", dev, false, false, "", false},
		{"--no-input", dev, true, true, "", false},
		{"ARMIS_NO_INPUT=1", dev, true, false, "1", false},
		{"ARMIS_NO_INPUT=true", dev, true, false, "true", false},
		{"ARMIS_NO_INPUT=0 asks", dev, true, false, "0", true},
		{"ARMIS_NO_INPUT=off asks", dev, true, false, "off", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("ARMIS_NO_INPUT", tt.env)
			noInput = tt.noInputFlag
			isInteractive = func() bool { return tt.interactive }
			if got := setupAllowed(tt.decision); got != tt.want {
				t.Errorf("setupAllowed = %v, want %v", got, tt.want)
			}
		})
	}
}

// answerSetup makes the setup's questions answer as answer does, and records
// what the setup was given.
func answerSetup(t *testing.T, answer func(name string, ignore repo.IgnoreSummary, now time.Time) (*setupChoice, error)) *[]repo.IgnoreSummary {
	t.Helper()
	var seen []repo.IgnoreSummary
	isInteractive = func() bool { return true }
	runSetupForm = func(_ context.Context, name string, ignore repo.IgnoreSummary, _ []string, now time.Time) (*setupChoice, error) {
		if name != testProjectName {
			t.Errorf("setup asked for %q, want %q", name, testProjectName)
		}
		seen = append(seen, ignore)
		return answer(name, ignore, now)
	}
	return &seen
}

// creates answers the setup with labels and filters, and Create, as the form
// does: the .armisignore changes to state them.
func creates(labels []string, f project.Filters) func(string, repo.IgnoreSummary, time.Time) (*setupChoice, error) {
	return func(name string, ignore repo.IgnoreSummary, now time.Time) (*setupChoice, error) {
		plan := planArmisignore(ignore, f, name, now.Format(time.DateOnly))
		f.PathExcludes = plan.pathExcludes
		return &setupChoice{setup: &project.Setup{Labels: labels, Filters: &f}, edit: &plan.edit}, nil
	}
}

// readArmisignore is dir's .armisignore, "" when there is none.
func readArmisignore(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ".armisignore")) //nolint:gosec // test path
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

func writeArmisignore(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ".armisignore"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// createBodies are the bodies of the run's project creates.
func (e *projectScanEnv) createBodies() []string {
	var out []string
	for _, r := range e.rec.Matching(http.MethodPost, projectsPathPart) {
		out = append(out, string(r.Body))
	}
	return out
}

func TestProjectScan_FirstRunSetsUpTheProject(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	projectName, reportScan = testProjectName, true
	seen := answerSetup(t, creates([]string{"team-a"},
		project.Filters{MinSeverity: "MEDIUM", PathExcludes: []string{"secret/"}, CWEs: []int{79}}))

	dir := newScanDir(t)
	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if len(*seen) != 1 || (*seen)[0].Root != dir || (*seen)[0].RootFile {
		t.Fatalf("the setup saw %+v, want the folder once, without an .armisignore", *seen)
	}

	// The project gets every filter the setup decided, and the file states them.
	want := `{"name":"checkout-service","project_type":"ci_cd","tags":["team-a"],"severity_threshold":"medium",` +
		`"suppressions":{"severities":[],"categories":[],"cwes":[79]},"path_excludes":["secret/"]}`
	if got := env.createBodies(); len(got) != 1 || got[0] != want {
		t.Fatalf("creates = %q\nwant      %s", got, want)
	}
	written := readArmisignore(t, dir)
	for _, line := range []string{"# armis-cli project setup: checkout-service,", "secret/", "severity:LOW", "severity:INFO",
		"cwe:79", "# end armis-cli project setup"} {
		if !strings.Contains(written, line) {
			t.Errorf(".armisignore missing %q:\n%s", line, written)
		}
	}
	for _, want := range []string{"Created project", "with labels team-a",
		"Its scan filters: minimum severity: Medium (hides Low, Info); suppressed: CWEs 79; path excludes: secret/",
		"Wrote 10 lines to " + filepath.Join(dir, ".armisignore"), "commit it, so CI scans apply the same filters"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
	if body, _ := env.scanBody(t); body.ProjectID != firstMockProjectID {
		t.Errorf("/ingest/scan project_id = %q", body.ProjectID)
	}
}

// The setup starts from the folder's .armisignore and changes it to state the
// answers: what they drop is commented out, what they add appended, and the
// user's other lines are kept.
func TestProjectScan_SetupKeepsTheArmisignoreAndTheProjectAligned(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	projectName, reportScan = testProjectName, true
	dir := newScanDir(t)
	writeArmisignore(t, dir, "# ours\nvendor/\nseverity:LOW\ncwe:79\nrule:G304\n")

	var started project.Filters
	var date string
	answerSetup(t, func(name string, ignore repo.IgnoreSummary, now time.Time) (*setupChoice, error) {
		started, _ = fileFilters(ignore)
		date = now.Format(time.DateOnly)
		// Keep vendor/ and severity:LOW, drop CWE 79, suppress license findings.
		return creates(nil, project.Filters{MinSeverity: "INFO", PathExcludes: []string{"vendor/"},
			Severities: []string{"LOW"}, Categories: []string{"license"}})(name, ignore, now)
	})
	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if started.MinSeverity != "INFO" || !slices.Equal(started.Severities, []string{"LOW"}) ||
		!slices.Equal(started.PathExcludes, []string{"vendor/"}) || !slices.Equal(started.CWEs, []int{79}) {
		t.Errorf("the setup started from %+v", started)
	}

	want := "# ours\nvendor/\nseverity:LOW\n" + project.CommentedOut("cwe:79", testProjectName, date) + "\nrule:G304\n\n" +
		strings.Join(project.Block{Categories: []string{"license"}}.Lines(testProjectName, date), "\n") + "\n"
	if got := readArmisignore(t, dir); got != want {
		t.Errorf(".armisignore =\n%s\nwant\n%s", got, want)
	}
	wantBody := `{"name":"checkout-service","project_type":"ci_cd","severity_threshold":"info",` +
		`"suppressions":{"severities":["low"],"categories":["license"],"cwes":[]},"path_excludes":["vendor/"]}`
	if got := env.createBodies(); len(got) != 1 || got[0] != wantBody {
		t.Errorf("creates = %q\nwant      %s", got, wantBody)
	}
	if !strings.Contains(stderr, "Added 4 lines to "+filepath.Join(dir, ".armisignore")+", and commented out 1") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

func TestProjectScan_UseDefaultsCreatesWithTheArmisignoresFilters(t *testing.T) {
	for _, tt := range []struct {
		name, armisignore, want string
	}{
		{"no file", "", `{"name":"checkout-service","project_type":"ci_cd"}`},
		{"a file", "vendor/\nseverity:LOW\nseverity:INFO\ncwe:CWE-79\nrule:G304\n",
			`{"name":"checkout-service","project_type":"ci_cd","severity_threshold":"medium",` +
				`"suppressions":{"severities":[],"categories":[],"cwes":[79]},"path_excludes":["vendor/"]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := setupProjectScan(t, testutil.MockAPIConfig{})
			projectName, reportScan = testProjectName, true
			answerSetup(t, func(_ string, ignore repo.IgnoreSummary, _ time.Time) (*setupChoice, error) {
				setup, err := defaultSetup(ignore, nil)
				return &setupChoice{setup: setup}, err
			})
			dir := newScanDir(t)
			if tt.armisignore != "" {
				writeArmisignore(t, dir, tt.armisignore)
			}
			if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) }); err != nil {
				t.Fatalf("scan failed: %v", err)
			}
			if got := env.createBodies(); len(got) != 1 || got[0] != tt.want {
				t.Errorf("creates = %q\nwant      %s", got, tt.want)
			}
			if got := readArmisignore(t, dir); got != tt.armisignore {
				t.Errorf("defaults must leave .armisignore as it was: %q", got)
			}
		})
	}
}

func TestProjectScan_ACancelledSetupStopsEverything(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	projectName, reportScan = testProjectName, true
	answerSetup(t, func(string, repo.IgnoreSummary, time.Time) (*setupChoice, error) {
		return nil, project.ErrSetupCancelled
	})

	dir := newScanDir(t)
	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if !errors.Is(err, ErrScanCancelled) {
		t.Fatalf("err = %v, want ErrScanCancelled (exit 130)", err)
	}
	if !strings.Contains(stderr, "Project setup cancelled: nothing was created or uploaded.") {
		t.Errorf("stderr:\n%s", stderr)
	}
	if n := len(env.rec.Matching(http.MethodPost, projectsPathPart)); n != 0 {
		t.Errorf("create calls = %d, want 0", n)
	}
	if n := len(env.rec.Matching("", "/presigned-url")); n != 0 {
		t.Errorf("an upload started: %d presigned-url calls", n)
	}
	if _, err := os.Stat(filepath.Join(dir, ".armisignore")); !os.IsNotExist(err) {
		t.Errorf("a cancel must write nothing: %v", err)
	}
}

func TestProjectScan_NoInputNeverAsks(t *testing.T) {
	for _, viaEnv := range []bool{false, true} {
		t.Run(map[bool]string{false: "--no-input", true: "ARMIS_NO_INPUT"}[viaEnv], func(t *testing.T) {
			env := setupProjectScan(t, testutil.MockAPIConfig{})
			projectName, reportScan = testProjectName, true
			projectLabels = []string{"PCI"}
			isInteractive = func() bool { return true } // the form seam still fails the test if it runs
			if viaEnv {
				t.Setenv("ARMIS_NO_INPUT", "1")
			} else {
				noInput = true
			}
			if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) }); err != nil {
				t.Fatalf("scan failed: %v", err)
			}
			if got := env.createBodies(); len(got) != 1 || got[0] != `{"name":"checkout-service","project_type":"ci_cd","tags":["pci"]}` {
				t.Errorf("creates = %q", got)
			}
		})
	}
}

// CI asks nothing: a project it creates gets the filters the committed
// .armisignore states, and the file is left as it is.
func TestProjectScan_CICreatesWithItsLabelsAndTheArmisignoresFilters(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	t.Setenv("GITHUB_ACTIONS", "true")
	projectName = testProjectName
	projectLabels = []string{"team-a,team-b", "Team-A"}
	isInteractive = func() bool { return true } // CI never asks, terminal or not
	dir := newScanDir(t)
	const armisignore = "\xEF\xBB\xBFdist/\r\nseverity:CRITICAL\r\ncategory:secrets\r\n"
	writeArmisignore(t, dir, armisignore)

	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	want := `{"name":"checkout-service","project_type":"ci_cd","tags":["team-a","team-b"],"severity_threshold":"info",` +
		`"suppressions":{"severities":["critical"],"categories":["secrets"],"cwes":[]},"path_excludes":["dist/"]}`
	if got := env.createBodies(); len(got) != 1 || got[0] != want {
		t.Errorf("creates = %q\nwant      %s", got, want)
	}
	if got := readArmisignore(t, dir); got != armisignore {
		t.Errorf("CI must leave .armisignore as it was: %q", got)
	}
	for _, want := range []string{"with labels team-a, team-b",
		"Its scan filters: minimum severity: Info (hides none); suppressed: severities Critical; categories Secrets; path excludes: dist/"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

// An .armisignore a new project can't take as it is fails the run before
// anything is created or uploaded; an existing project is never at stake.
func TestProjectScan_AnArmisignoreTheProjectCantTakeFailsBeforeTheCreate(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= project.MaxPathExcludes; i++ {
		fmt.Fprintf(&b, "dir%d/\n", i)
	}

	env := setupProjectScan(t, testutil.MockAPIConfig{})
	t.Setenv("CI", "true")
	projectName = testProjectName
	dir := newScanDir(t)
	writeArmisignore(t, dir, b.String())
	_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err == nil || !strings.Contains(err.Error(), "201 path excludes: a project takes at most 200, so nothing was created") ||
		!strings.Contains(err.Error(), "create the project from a terminal (with --report)") {
		t.Fatalf("err = %v", err)
	}
	if n := len(env.createBodies()) + len(env.rec.Matching("", "/ingest/")); n != 0 {
		t.Errorf("%d create or ingest requests, want none", n)
	}

	source := "cli"
	env = setupProjectScan(t, testutil.MockAPIConfig{Projects: []model.Project{{ProjectID: "p_existing", Name: testProjectName,
		ProjectType: model.ProjectTypeCICD, Status: model.ProjectStatusActive, Source: &source}}})
	t.Setenv("CI", "true")
	projectName = testProjectName
	if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) }); err != nil {
		t.Fatalf("an existing project: %v", err)
	}
	if body, _ := env.scanBody(t); body.ProjectID != "p_existing" {
		t.Errorf("project_id = %q", body.ProjectID)
	}
}

// A server that predates the filters on create still gets the project, with
// a warning; the interactive setup still writes .armisignore.
func TestProjectScan_AServerWithoutFiltersOnCreate(t *testing.T) {
	undeclared := []string{project.FieldSeverityThreshold, project.FieldSuppressions, project.FieldPathExcludes}

	env := setupProjectScan(t, testutil.MockAPIConfig{ProjectCreateUndeclared: undeclared})
	projectName, reportScan = testProjectName, true
	answerSetup(t, creates([]string{"pci"}, project.Filters{MinSeverity: "HIGH", CWEs: []int{89}}))
	dir := newScanDir(t)
	_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{dir}) })
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	bodies := env.createBodies()
	if len(bodies) != 2 || bodies[1] != `{"name":"checkout-service","project_type":"ci_cd","tags":["pci"]}` {
		t.Errorf("creates = %q", bodies)
	}
	for _, want := range []string{"with labels pci",
		`this Armis server takes no minimum severity, suppressions and path excludes on a new project: "checkout-service" was created without them`} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, "Its scan filters:") {
		t.Errorf("no filters went to the project:\n%s", stderr)
	}
	if got := readArmisignore(t, dir); !strings.Contains(got, "cwe:89") || !strings.Contains(got, "severity:MEDIUM") {
		t.Errorf(".armisignore =\n%s", got)
	}
}

// Another run created the project first: it keeps its own filters, so the
// setup's change to .armisignore is not made.
func TestWriteSetupEdit_ARaceLeavesTheFile(t *testing.T) {
	dir := t.TempDir()
	edit := &repo.ArmisignoreEdit{Append: []string{"dist/"}}
	res := &project.Resolution{Project: model.Project{Name: testProjectName}}
	var changed bool
	stderr := testutil.CaptureStderr(t, func() { changed = writeSetupEdit(res, repo.IgnoreSummary{Root: dir}, edit) })
	if changed || readArmisignore(t, dir) != "" {
		t.Error("a race must leave .armisignore as it was")
	}
	if !strings.Contains(stderr, `another run created project "checkout-service" first, with scan filters of its own`) {
		t.Errorf("stderr:\n%s", stderr)
	}
}

// A write that fails leaves the project's filters, and says what to change.
func TestWriteSetupEdit_AFailedWriteSaysWhatToChange(t *testing.T) {
	dir := t.TempDir()
	writeArmisignore(t, dir, "vendor/\n")
	ignore := repo.IgnoreSummary{Root: dir, RootFile: true, Entries: []repo.IgnoreEntry{pathEntry(0, "vendor/")}}
	edit := &repo.ArmisignoreEdit{Replace: map[int]string{0: removed("vendor/")}, Append: []string{"dist/"}}
	res := &project.Resolution{Project: model.Project{Name: testProjectName}, Created: true}
	var changed bool
	// The summary holds no read of the file: it counts as changed since.
	stderr := testutil.CaptureStderr(t, func() { changed = writeSetupEdit(res, ignore, edit) })
	if changed || readArmisignore(t, dir) != "vendor/\n" {
		t.Error("a failed write must leave .armisignore as it was")
	}
	for _, want := range []string{"could not change", "changed since the scan read it",
		"Make these changes to it:\nline 1:\n  - vendor/\n  + " + removed("vendor/") + "\nappended:\n  + dist/"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, stderr)
		}
	}
}

func TestProjectScan_AnExistingProjectKeepsItsLabels(t *testing.T) {
	source := "cli"
	existing := model.Project{ProjectID: "p_existing", Name: testProjectName, ProjectType: model.ProjectTypeCICD,
		Status: model.ProjectStatusActive, Source: &source, Tags: []string{"old"}}

	for _, tt := range []struct {
		labels []string
		warn   bool
	}{{[]string{"new"}, true}, {[]string{"OLD"}, false}} {
		env := setupProjectScan(t, testutil.MockAPIConfig{Projects: []model.Project{existing}})
		t.Setenv("GITHUB_ACTIONS", "true")
		projectName, projectLabels = testProjectName, tt.labels

		_, stderr, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
		if err != nil {
			t.Fatalf("labels %q: scan failed: %v", tt.labels, err)
		}
		if n := len(env.rec.Matching(http.MethodPost, projectsPathPart)); n != 0 {
			t.Errorf("labels %q: create calls = %d", tt.labels, n)
		}
		warned := strings.Contains(stderr, "its labels (old) were not changed to new")
		if warned != tt.warn {
			t.Errorf("labels %q: warned = %v, want %v:\n%s", tt.labels, warned, tt.warn, stderr)
		}
	}
}

func TestProjectLabelFlag_IsCheckedBeforeAnything(t *testing.T) {
	env := setupProjectScan(t, testutil.MockAPIConfig{})
	projectLabels = []string{"pci"}
	if _, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) }); err == nil ||
		!strings.Contains(err.Error(), "--project-label labels the project a scan creates, so it needs --project") {
		t.Errorf("without --project: err = %v", err)
	}

	// Labels the API refuses fail here, not at the create.
	for _, tt := range []struct{ label, want string }{
		{strings.Repeat("a", project.MaxLabelLength+1), "longer than 64 characters"},
		{"has space", `label "has space" holds a space`},
		{"ünï", `label "ünï" holds 'ü'`},
		{"-x", "must start with a letter, a digit, @ or #"},
	} {
		projectName, projectLabels = testProjectName, []string{tt.label}
		_, _, err := runScan(t, func() error { return scanRepoCmd.RunE(scanRepoCmd, []string{newScanDir(t)}) })
		if err == nil || !strings.Contains(err.Error(), "invalid --project-label") || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%q: err = %v", tt.label, err)
		}
	}
	if n := len(env.rec.Requests()); n != 0 {
		t.Errorf("requests before the flags were checked: %d", n)
	}
}

// lineReader hands out one line per Read, as a terminal does. Each of huh's
// accessible prompts reads through a bufio.Scanner of its own, which would
// buffer every later answer away from a reader that gives more.
type lineReader struct{ pending []string }

func (r *lineReader) Read(p []byte) (int, error) {
	if len(r.pending) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.pending[0])
	if n == len(r.pending[0]) {
		r.pending = r.pending[1:]
	} else {
		r.pending[0] = r.pending[0][n:]
	}
	return n, nil
}

// askWith runs the real setup form in huh's accessible mode (the tests' colors
// are off) on setupDay, feeding it lines, and returns what it decided and
// printed.
func askWith(t *testing.T, ignore repo.IgnoreSummary, flagLabels []string, lines ...string) (*setupChoice, string, error) {
	t.Helper()
	keep(t, &setupIn)
	keep(t, &setupOut)
	var out bytes.Buffer
	pending := make([]string, len(lines))
	for i, line := range lines {
		pending[i] = line + "\n"
	}
	setupIn = &lineReader{pending: pending}
	setupOut = &out
	choice, err := askProjectSetup(t.Context(), testProjectName, ignore, flagLabels, setupDay)
	return choice, out.String(), err
}

// idleTerminal is a terminal no one types on: Read waits until it is closed,
// then reports EOF. reading is closed at the first Read.
type idleTerminal struct {
	once            sync.Once
	reading, closed chan struct{}
}

func (r *idleTerminal) Read([]byte) (int, error) {
	r.once.Do(func() { close(r.reading) })
	<-r.closed
	return 0, io.EOF
}

// In accessible mode Ctrl-C is a SIGINT, which the scan's signal context
// takes: a question waiting on its line must give up when the context ends.
func TestAskProjectSetup_AnEndedContextStopsAWaitingQuestion(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{}) // colors off: accessible mode
	keep(t, &setupIn)
	keep(t, &setupOut)
	terminal := &idleTerminal{reading: make(chan struct{}), closed: make(chan struct{})}
	setupIn, setupOut = terminal, io.Discard
	// The abandoned question reads EOF, takes its default and ends.
	t.Cleanup(func() { close(terminal.closed); accessibleForms.Wait() })

	ctx, cancel := context.WithCancel(t.Context())
	errc := make(chan error, 1)
	go func() {
		_, err := askProjectSetup(ctx, testProjectName, repo.IgnoreSummary{Root: "/repo"}, nil, setupDay)
		errc <- err
	}()
	<-terminal.reading // the first question waits on its line
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, project.ErrSetupCancelled) {
			t.Errorf("err = %v, want ErrSetupCancelled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the setup still waits on its question after the context ended")
	}

	// A context that has already ended asks nothing.
	if _, err := askProjectSetup(ctx, testProjectName, repo.IgnoreSummary{Root: "/repo"}, nil, setupDay); !errors.Is(err, project.ErrSetupCancelled) {
		t.Errorf("an ended context: err = %v, want ErrSetupCancelled", err)
	}
}

func TestAskProjectSetup_TheQuestionsOneByOne(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{}) // colors off: accessible mode
	choice, out, err := askWith(t, repo.IgnoreSummary{Root: "/repo"}, nil,
		"1",              // Set up now
		"",               // Minimum severity: keep Medium
		"#bad",           // Path excludes: refused, asked again
		"secret/, dist/", //   then accepted
		"1", "0",         // Suppress by severity: Critical, done
		"5", "0", // Suppress by category: License, done
		"CWE-79",      // Suppress by CWE ID
		"has space",   // Project labels: refused, asked again
		"Team-A, pci", //   then accepted
		"1",           // Create the project
	)
	if err != nil {
		t.Fatalf("ask: %v\n%s", err, out)
	}
	setup := choice.setup
	want := project.Filters{MinSeverity: "MEDIUM", PathExcludes: []string{"secret/", "dist/"},
		Severities: []string{"CRITICAL"}, Categories: []string{"license"}, CWEs: []int{79}}
	if !slices.Equal(setup.Labels, []string{"team-a", "pci"}) || setup.Filters == nil || setup.Filters.MinSeverity != want.MinSeverity ||
		!slices.Equal(setup.Filters.PathExcludes, want.PathExcludes) || !slices.Equal(setup.Filters.Severities, want.Severities) ||
		!slices.Equal(setup.Filters.Categories, want.Categories) || !slices.Equal(setup.Filters.CWEs, want.CWEs) {
		t.Errorf("setup = %+v, filters %+v", setup, setup.Filters)
	}
	wantAppend := planArmisignore(repo.IgnoreSummary{Root: "/repo"}, want, testProjectName, "2026-11-28").edit.Append
	if choice.edit == nil || choice.edit.Replace != nil || !slices.Equal(choice.edit.Append, wantAppend) {
		t.Errorf("edit = %+v", choice.edit)
	}
	for _, q := range []string{`Project "checkout-service" doesn't exist in this tenant yet. Set it up now?`,
		"Minimum severity (also applied in .armisignore)",
		"Path excludes (also applied in .armisignore)", "starts with #",
		"Suppress by severity (also applied in .armisignore)",
		"Suppress by scanner category (also applied in .armisignore)",
		"Suppress by CWE ID (also applied in .armisignore)",
		"Project labels (stored on the project only)", `label "has space" holds a space`,
		"Sent to Armis with the project:", "Creates " + repoArmisignore + ":", "Create the project?"} {
		if !strings.Contains(out, q) {
			t.Errorf("the form never showed %q:\n%s", q, out)
		}
	}
	if strings.Contains(out, "The answers start from") {
		t.Errorf("there is no .armisignore to start from:\n%s", out)
	}
	// Each multi-select says how to answer it, before its options.
	if n := strings.Count(out, accessibleMultiSelectKeys); n != 2 ||
		strings.Index(out, accessibleMultiSelectKeys) > strings.Index(out, "Suppress by severity (") {
		t.Errorf("the multi-selects' keys, shown %d times, the first before their question:\n%s", n, out)
	}
}

// multiSelectPage is the full-screen page of the setup's multi-select titled
// title, as it first shows with answers.
func multiSelectPage(t *testing.T, answers setupAnswers, title string) string {
	t.Helper()
	for _, g := range setupGroups(&answers, false) {
		form := huh.NewForm(g).WithKeyMap(setupKeyMap()).WithWidth(200)
		form.Init()
		if view := form.View(); strings.Contains(view, title) {
			return view
		}
	}
	t.Fatalf("no page asks %q", title)
	return ""
}

// A full-screen multi-select names the keys that select, in its description
// and its help line, and holds off Enter while nothing is selected, saying
// so: Enter alone confirms the selection as it is.
func TestSetupGroups_MultiSelectsNameTheKeysThatSelect(t *testing.T) {
	empty := newSetupAnswers(project.Filters{MinSeverity: project.DefaultMinSeverity}, nil)
	chosen := newSetupAnswers(project.Filters{MinSeverity: project.DefaultMinSeverity, Severities: []string{"LOW"},
		Categories: []string{"license"}}, nil)
	for _, title := range []string{"Suppress by severity", "Suppress by scanner category"} {
		view := multiSelectPage(t, empty, title)
		for _, want := range []string{multiSelectKeys, "• None", errNothingSelected.Error()} {
			if !strings.Contains(view, want) {
				t.Errorf("%s, nothing selected: the page doesn't show %q:\n%s", title, want, view)
			}
		}
		view = multiSelectPage(t, chosen, title)
		if !strings.Contains(view, "space/x select") || strings.Contains(view, errNothingSelected.Error()) {
			t.Errorf("%s, one selected: the help line, without the nothing-selected message:\n%s", title, view)
		}
	}
}

func TestOneOrNone(t *testing.T) {
	for _, tt := range []struct {
		selected []string
		ok       bool
	}{
		{nil, false},
		{[]string{}, false},
		{[]string{"LOW"}, true},
		{[]string{"LOW", "INFO"}, true},
		{[]string{noneAnswer}, true},
		{[]string{"license", noneAnswer}, false},
	} {
		if err := oneOrNone(tt.selected); (err == nil) != tt.ok {
			t.Errorf("oneOrNone(%q) = %v, want ok %v", tt.selected, err, tt.ok)
		}
	}
}

// Enter (0) with nothing selected is refused and asked again, None with
// another option too; None alone suppresses none.
func TestAskProjectSetup_AMultiSelectTakesNoEmptyAnswer(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})
	choice, out, err := askWith(t, repo.IgnoreSummary{Root: "/repo"}, nil,
		"1",      // Set up now
		"",       // Minimum severity: keep Medium
		"",       // Path excludes: none
		"0",      // Suppress by severity: nothing selected, refused
		"4", "0", //   then Low, done
		"6", "5", "0", // Suppress by category: None and License, refused
		"6", "0", //   then None off: License, done
		"",  // Suppress by CWE ID: none
		"",  // Project labels: none
		"1", // Create the project
	)
	if err != nil {
		t.Fatalf("ask: %v\n%s", err, out)
	}
	if f := choice.setup.Filters; !slices.Equal(f.Severities, []string{"LOW"}) || !slices.Equal(f.Categories, []string{"license"}) {
		t.Errorf("filters = %+v", f)
	}
	for _, want := range []string{errNothingSelected.Error(), "the None option goes alone"} {
		if !strings.Contains(out, want) {
			t.Errorf("the form never said %q:\n%s", want, out)
		}
	}

	choice, out, err = askWith(t, repo.IgnoreSummary{Root: "/repo"}, nil, "1", "", "", "6", "0", "6", "0", "", "", "1")
	if err != nil {
		t.Fatalf("ask: %v\n%s", err, out)
	}
	if f := choice.setup.Filters; f.Severities != nil || f.Categories != nil {
		t.Errorf("None: filters = %+v, want no severities or categories", f)
	}
}

// Every question starts from the .armisignore: Enter through them all keeps
// the file's filters, and changes nothing.
func TestAskProjectSetup_StartsFromTheArmisignore(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})
	choice, out, err := askWith(t, someArmisignore, []string{"from-flag"},
		"1",      // Set up now
		"",       // Minimum severity: Medium, from severity:LOW and severity:INFO
		"",       // Path excludes: vendor/
		"6", "0", // Suppress by severity: None
		"0", // Suppress by category: License
		"",  // Suppress by CWE ID: 79
		"",  // Project labels: from-flag
		"1", // Create the project
	)
	if err != nil {
		t.Fatalf("ask: %v\n%s", err, out)
	}
	want, _ := fileFilters(someArmisignore)
	got := choice.setup.Filters
	if got.MinSeverity != want.MinSeverity || !slices.Equal(got.PathExcludes, want.PathExcludes) || got.Severities != nil ||
		!slices.Equal(got.Categories, want.Categories) || !slices.Equal(got.CWEs, want.CWEs) ||
		!slices.Equal(choice.setup.Labels, []string{"from-flag"}) {
		t.Errorf("setup = %+v, filters %+v", choice.setup, got)
	}
	if choice.edit == nil || !choice.edit.Empty() {
		t.Errorf("edit = %+v, want none", choice.edit)
	}
	for _, want := range []string{"The answers start from " + repoArmisignore + ".",
		"Now: vendor/ (Enter keeps it; - empties it)", "Now: 79 (Enter keeps it; - empties it)",
		"Now: from-flag (Enter keeps it; - empties it)", "5. ✓ License",
		"No changes to " + repoArmisignore + ": it states these filters already."} {
		if !strings.Contains(out, want) {
			t.Errorf("the form never showed %q:\n%s", want, out)
		}
	}
}

// An answer the user takes out of what the .armisignore pre-filled is
// commented out of it, never deleted.
func TestAskProjectSetup_WhatTheAnswersDropIsCommentedOut(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})
	choice, out, err := askWith(t, someArmisignore, nil,
		"1",      // Set up now
		"4",      // Minimum severity: Low, which hides only Info
		"-",      // Path excludes: none
		"6", "0", // Suppress by severity: None
		"5", "6", "0", // Suppress by category: License off, None
		"-", // Suppress by CWE ID: none
		"",  // Project labels: none
		"1", // Create the project
	)
	if err != nil {
		t.Fatalf("ask: %v\n%s", err, out)
	}
	f := choice.setup.Filters
	if f.MinSeverity != "LOW" || f.PathExcludes != nil || f.Categories != nil || f.CWEs != nil {
		t.Errorf("filters = %+v", f)
	}
	wantReplace := map[int]string{0: removed("vendor/"), 1: removed("severity:LOW"), 3: removed("category:license"),
		4: removed("cwe:CWE-79 -- tracked in JIRA-1")}
	if choice.edit == nil || len(choice.edit.Replace) != len(wantReplace) || choice.edit.Append != nil {
		t.Fatalf("edit = %+v", choice.edit)
	}
	for i, text := range wantReplace {
		if choice.edit.Replace[i] != text {
			t.Errorf("line %d: %q, want %q", i+1, choice.edit.Replace[i], text)
		}
	}
	if !strings.Contains(out, "line 1:\n      - vendor/\n      + "+removed("vendor/")) {
		t.Errorf("the summary doesn't show the change:\n%s", out)
	}
}

// What the .armisignore holds that a project can't take is asked again, even
// when Enter keeps it.
func TestAskProjectSetup_APrefilledAnswerTheProjectCantTakeIsAskedAgain(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})
	var many []repo.IgnoreEntry
	for i := 0; i <= project.MaxPathExcludes; i++ {
		many = append(many, pathEntry(i, fmt.Sprintf("dir%d/", i)))
	}
	ignore := rootFile(many...)

	// Use defaults can't take them as they are: only Set up now can.
	choice, out, err := askWith(t, ignore, nil, "2", "1", "", "", "dir0/", "6", "0", "6", "0", "", "", "1")
	if err != nil {
		t.Fatalf("ask: %v\n%s", err, out)
	}
	for _, want := range []string{"201 path excludes: a project takes at most 200. Set up now lets you choose what to keep.",
		"more than 200 path excludes: a project takes at most 200\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("the form never said %q:\n%s", want, out)
		}
	}
	if !slices.Equal(choice.setup.Filters.PathExcludes, []string{"dir0/"}) || len(choice.edit.Replace) != project.MaxPathExcludes {
		t.Errorf("path excludes %q, %d lines commented out", choice.setup.Filters.PathExcludes, len(choice.edit.Replace))
	}
}

func TestAskProjectSetup_DefaultsCancelAndEdit(t *testing.T) {
	setupProjectScan(t, testutil.MockAPIConfig{})

	choice, _, err := askWith(t, repo.IgnoreSummary{Root: "/repo"}, []string{"from-flag"}, "2") // Use defaults
	if err != nil || choice.setup.Filters != nil || choice.edit != nil || !slices.Equal(choice.setup.Labels, []string{"from-flag"}) {
		t.Errorf("Use defaults = %+v, %v", choice, err)
	}
	choice, _, err = askWith(t, someArmisignore, nil, "2") // Use defaults, from the file
	if err != nil || choice.setup.Filters == nil || choice.setup.Filters.MinSeverity != "MEDIUM" || choice.edit != nil {
		t.Errorf("Use defaults with a file = %+v, %v", choice, err)
	}

	if _, _, err := askWith(t, repo.IgnoreSummary{Root: "/repo"}, nil, "3"); !errors.Is(err, project.ErrSetupCancelled) { // Cancel
		t.Errorf("Cancel = %v", err)
	}

	// Edit goes round again with the answers kept, then Create; Cancel at the summary cancels.
	choice, _, err = askWith(t, repo.IgnoreSummary{Root: "/repo"}, nil,
		"1", "", "", "6", "0", "6", "0", "", "first", "2",
		"", "", "0", "0", "", "second", "1") // the second round keeps None
	if err != nil || !slices.Equal(choice.setup.Labels, []string{"second"}) {
		t.Errorf("Edit = %+v, %v", choice, err)
	}
	if _, _, err := askWith(t, repo.IgnoreSummary{Root: "/repo"}, nil, "1", "", "", "6", "0", "6", "0", "", "", "3"); !errors.Is(err, project.ErrSetupCancelled) {
		t.Errorf("Cancel at the summary = %v", err)
	}
}

// A line of .armisignore reaches the terminal without its control
// characters: a reason can hold a terminal escape.
func TestPrintArmisignoreChanges_StripsControlCharacters(t *testing.T) {
	escape := "\x1b]0;pwned\a\x1b[2J"
	ignore := repo.IgnoreSummary{Root: "/repo", RootFile: true, Entries: []repo.IgnoreEntry{
		{Index: 0, Line: "cwe:79 -- " + escape, Type: repo.DirectiveCWE, Value: "79"},
	}}
	edit := repo.ArmisignoreEdit{
		Replace: map[int]string{0: "# removed: cwe:79 -- " + escape},
		Append:  []string{"severity:LOW " + escape},
	}
	var out strings.Builder
	printArmisignoreChanges(&out, ignore, edit, "")
	if strings.ContainsAny(out.String(), "\x1b\a") {
		t.Errorf("control characters reached the output: %q", out.String())
	}
	if !strings.Contains(out.String(), "cwe:79") {
		t.Errorf("the line itself is missing: %q", out.String())
	}
}
