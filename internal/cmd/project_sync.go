package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/huh"

	"github.com/ArmisSecurity/armis-cli/internal/api"
	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/cmd/cmdutil"
	"github.com/ArmisSecurity/armis-cli/internal/model"
	"github.com/ArmisSecurity/armis-cli/internal/output"
	"github.com/ArmisSecurity/armis-cli/internal/project"
	"github.com/ArmisSecurity/armis-cli/internal/scan/repo"
	"github.com/ArmisSecurity/armis-cli/internal/util"
)

// An existing project's scan filters and the scanned folder's root
// .armisignore are compared before a published scan, and aligned as the user
// chooses: until they agree, the CLI hides what either one hides, and the
// AppSec UI only what the project does.

// ErrAlignCancelled means the user cancelled aligning an existing project and
// .armisignore: neither was changed, and the scan stops before anything is
// uploaded.
var ErrAlignCancelled = errors.New("aligning the project and .armisignore cancelled")

// syncAPI is what aligning needs of the API client.
type syncAPI interface {
	GetProjectScanFilters(ctx context.Context, tenantID, projectID string) (*model.ProjectScanFilters, error)
	UpdateProject(ctx context.Context, tenantID, projectID string, req model.ProjectUpdateRequest) (*model.Project, error)
}

// alignResult is what aligning found and did, for the scan's JSON.
type alignResult struct {
	// Differences are the kinds that differed, by their JSON names.
	Differences []string
	// Aligned is one of the model.FiltersAligned* values, or "".
	Aligned string
	// FileChanged: .armisignore was written, so the scan reloads its rules.
	FileChanged bool
}

// runAlignForm is the seam for the questions of aligning.
var runAlignForm = askAlignment

// The answers to "Align them?".
const (
	alignFile    = "file"
	alignProject = "project"
	alignEach    = "each"
	alignSkip    = "skip"
)

// The answers to the confirm before anything is written.
const (
	alignApply = "apply"
	alignBack  = "back"
)

// kindLabels are the kinds as the table and the questions name them, and
// kindNouns as a sentence does.
var (
	kindLabels = map[project.Kind]string{
		project.KindSeverities:   "Severities hidden",
		project.KindCategories:   "Suppressed categories",
		project.KindCWEs:         "Suppressed CWEs",
		project.KindPathExcludes: "Path excludes",
	}
	kindNouns = map[project.Kind]string{
		project.KindSeverities:   "severities hidden",
		project.KindCategories:   "suppressed categories",
		project.KindCWEs:         "suppressed CWEs",
		project.KindPathExcludes: "path excludes",
	}
)

// aligner holds an existing project, the scanned folder's root .armisignore,
// and how they compare.
type aligner struct {
	client   syncAPI
	tenantID string
	project  model.Project
	ignore   repo.IgnoreSummary
	now      time.Time

	sf      *model.ProjectScanFilters
	file    project.View
	current project.View
	diffs   []project.Kind
}

// compare reads sf against the file, which the scan read before it started.
// A file that states no filters, or no file, hides none.
func (a *aligner) compare(sf *model.ProjectScanFilters) {
	a.sf = sf
	f, states := fileFilters(a.ignore)
	if !states {
		f = project.Filters{}
	}
	a.file = project.FileView(f)
	a.current = project.EffectiveView(sf)
	a.diffs = project.Compare(a.file, a.current)
}

// tenantPaths are the tenant's path excludes, which every project's scans
// apply first.
func (a *aligner) tenantPaths() []string {
	if a.sf.PathExcludes == nil {
		return nil
	}
	return a.sf.PathExcludes.Tenant
}

// alignProjectFilters compares an existing project's scan filters with the
// scanned folder's root .armisignore before a published scan. With a
// difference, a developer's terminal asks how to align them; any other run
// only warns, and scans with them apart. A server without the scan filters
// route, or one that fails to answer it, scans as before.
func alignProjectFilters(ctx context.Context, client syncAPI, tenantID string, res *project.Resolution,
	ignore repo.IgnoreSummary, decision project.Decision, now time.Time) (alignResult, error) {
	sf, err := client.GetProjectScanFilters(ctx, tenantID, res.Project.ProjectID)
	if err != nil {
		var apiErr *api.AppSecError
		switch {
		case ctx.Err() != nil:
			return alignResult{}, ErrAlignCancelled
		case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound:
			if debug {
				fmt.Fprintf(os.Stderr, "[DEBUG] project %s: this Armis server has no scan filters route, "+
					"so .armisignore isn't compared with it\n", res.Project.ProjectID)
			}
		default:
			cli.PrintWarning(fmt.Sprintf("could not compare project %s's scan filters with .armisignore (%v): "+
				"this scan's results may differ from the AppSec UI's", res.Project.Name, err))
		}
		return alignResult{}, nil
	}
	a := &aligner{client: client, tenantID: tenantID, project: res.Project, ignore: ignore, now: now}
	a.compare(sf)
	if len(a.diffs) == 0 {
		return alignResult{}, nil
	}
	result := alignResult{Differences: kindNames(a.diffs)}
	if !setupAllowed(decision) {
		if a.ignore.RootFile {
			cli.PrintWarning(a.ciWarning(alignHint(decision)))
		} else {
			printMuted(a.missingNote(alignHint(decision)))
		}
		return result, nil
	}
	done, err := runAlignForm(ctx, a)
	if err != nil {
		return alignResult{}, err
	}
	// The project may have changed while the user chose, and been compared
	// anew: the last comparison is the one the user answered.
	if len(a.diffs) == 0 {
		return alignResult{}, nil
	}
	done.Differences = kindNames(a.diffs)
	return done, nil
}

func kindNames(kinds []project.Kind) []string {
	names := make([]string, len(kinds))
	for i, k := range kinds {
		names[i] = k.String()
	}
	return names
}

// armisignorePath is the scanned folder's root .armisignore.
func (a *aligner) armisignorePath() string {
	// armis:ignore cwe:22 reason:a path for messages only, of the folder the user asked to scan; the file is written by repo.WriteArmisignoreEdit, which guards it
	return filepath.Join(a.ignore.Root, ".armisignore")
}

// disagreeLine is "Project "X" and .armisignore disagree on n scan filters".
func (a *aligner) disagreeLine(path string) string {
	n := len(a.diffs)
	filters := "scan filters"
	if n == 1 {
		filters = "scan filter"
	}
	return fmt.Sprintf("project %q and %s disagree on %d %s", a.project.Name, path, n, filters)
}

// alignHint says how to align them from a run that can't ask: a developer's
// run with --no-input could, without it.
func alignHint(decision project.Decision) string {
	if decision.Trigger == project.TriggerCLIDev && (noInput || envSet("ARMIS_NO_INPUT")) {
		return "run this scan without --no-input (and ARMIS_NO_INPUT)"
	}
	return "run this scan once from a terminal with --report"
}

// ciWarning lists the differences for a run that can't ask, and how to align
// them: hint, or changing the project's settings.
func (a *aligner) ciWarning(hint string) string {
	var b strings.Builder
	b.WriteString(a.disagreeLine(".armisignore") + ":\n")
	for _, k := range a.diffs {
		_, _ = fmt.Fprintf(&b, "  %s: project %s; .armisignore %s\n", kindLabels[k], a.projectText(k), fileSideText(k, a.file))
	}
	b.WriteString("This CLI hides what either one hides, and the AppSec UI only what the project does. To align " +
		"them, " + hint + ", or change the project's settings in AppSec.")
	return b.String()
}

// printDifferences shows the differences side by side.
func (a *aligner) printDifferences(w io.Writer) {
	_, _ = fmt.Fprintf(w, "\n%s:\n\n", upperFirst(a.disagreeLine(a.armisignorePath())))
	rows := [][3]string{{"", "Project (AppSec)", ".armisignore"}}
	for _, k := range a.diffs {
		rows = append(rows, [3]string{kindLabels[k], a.projectText(k), fileSideText(k, a.file)})
	}
	width := 0
	for _, r := range rows {
		width = max(width, len(r[1]))
	}
	width = min(width, 48)
	for _, r := range rows {
		_, _ = fmt.Fprintf(w, "  %-22s %-*s  %s\n", r[0], width, r[1], r[2])
	}
	_, _ = fmt.Fprint(w, "\n  Until they agree, this CLI hides what either one hides, and the AppSec UI only what the "+
		"project does.\n\n")
}

// projectText is the project's side of kind k, in the UI's terms, marked
// where it is the tenant's.
func (a *aligner) projectText(k project.Kind) string {
	sup := a.sf.Suppressions
	switch k {
	case project.KindSeverities:
		var parts []string
		if t := a.sf.SeverityThreshold.Value; t != nil && !strings.EqualFold(*t, "info") {
			parts = append(parts, withSource("minimum "+titleCase(strings.ToUpper(*t)), a.sf.SeverityThreshold.Source))
		}
		if len(sup.Severities.Value) > 0 {
			upper := make([]string, len(sup.Severities.Value))
			for i, s := range sup.Severities.Value {
				upper[i] = strings.ToUpper(s)
			}
			parts = append(parts, withSource("suppressed "+titleCaseAll(inSeverityOrder(upper)), sup.Severities.Source))
		}
		return joinOrNone(parts, "; ")
	case project.KindCategories:
		return withSource(categoriesText(a.current.Categories), sup.Categories.Source)
	case project.KindCWEs:
		return withSource(cwesText(a.current.CWEs), sup.CWEs.Source)
	case project.KindPathExcludes:
		marked := make([]string, len(a.current.Paths))
		for i, p := range a.current.Paths {
			marked[i] = util.StripControl(p)
			if slices.Contains(a.tenantPaths(), p) {
				marked[i] += " (tenant)"
			}
		}
		return shortList(marked)
	}
	return ""
}

// fileSideText is kind k of a view as .armisignore states it, in the UI's
// terms.
func fileSideText(k project.Kind, v project.View) string {
	switch k {
	case project.KindSeverities:
		return severitiesText(v)
	case project.KindCategories:
		return categoriesText(v.Categories)
	case project.KindCWEs:
		return cwesText(v.CWEs)
	case project.KindPathExcludes:
		stripped := make([]string, len(v.Paths))
		for i, p := range v.Paths {
			stripped[i] = util.StripControl(p)
		}
		return shortList(stripped)
	}
	return ""
}

// severitiesText reads a view's severities as its settings, a project's own
// or .armisignore's as a setup writes them: "minimum Medium; suppressed
// Critical", or "none".
func severitiesText(v project.View) string {
	if len(v.Hidden) == 0 {
		return shownNone
	}
	minSeverity, others := v.SeveritySettings()
	var parts []string
	if len(belowSeverity(minSeverity)) > 0 {
		parts = append(parts, "minimum "+titleCase(minSeverity))
	}
	if len(others) > 0 {
		parts = append(parts, "suppressed "+titleCaseAll(others))
	}
	return strings.Join(parts, "; ")
}

func categoriesText(categories []string) string {
	names := make([]string, len(categories))
	for i, c := range categories {
		names[i] = categoryNames[c]
	}
	return joinOrNone(names, ", ")
}

func cwesText(cwes []int) string {
	return joinOrNone(cweIDs(cwes), ", ")
}

// cweIDs are CWE ids as the AppSec UI shows them: CWE-79.
func cweIDs(cwes []int) []string {
	ids := make([]string, len(cwes))
	for i, n := range cwes {
		ids[i] = "CWE-" + strconv.Itoa(n)
	}
	return ids
}

// shortList is the first items, and how many more there are.
func shortList(items []string) string {
	const shown = 4
	if len(items) <= shown {
		return joinOrNone(items, ", ")
	}
	return fmt.Sprintf("%s, +%d more", strings.Join(items[:shown], ", "), len(items)-shown)
}

func withSource(text, source string) string {
	if source == model.FilterSourceTenant {
		return text + " (the tenant's)"
	}
	return text
}

func inSeverityOrder(severities []string) []string {
	var out []string
	for _, s := range project.Severities {
		if slices.Contains(severities, s) {
			out = append(out, s)
		}
	}
	return out
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// fileEditable is why .armisignore can't be edited, or nil: a symlink, a
// file that isn't UTF-8 text, or one that changed since the scan read it.
func (a *aligner) fileEditable() error {
	return repo.CheckArmisignoreEdit(a.ignore, repo.ArmisignoreEdit{Append: []string{"#"}})
}

// projectTakesFile is why the project can't take the file's filters, or nil.
func (a *aligner) projectTakesFile() error {
	_, _, err := project.UpdateRequest(a.current, a.file, a.tenantPaths())
	return err
}

// alignPlan is what a choice changes: the file's edit (nil for none) and the
// project's update (no kinds for none).
type alignPlan struct {
	file      *armisignorePlan
	update    model.ProjectUpdateRequest
	kinds     []project.Kind
	projectTo project.View
}

// plan is what choices change on each side.
func (a *aligner) plan(choices map[project.Kind]project.Choice) (alignPlan, error) {
	fileTarget, projectTarget, err := project.Targets(a.file, a.current, choices)
	if err != nil {
		return alignPlan{}, err
	}
	var p alignPlan
	if len(project.Compare(fileTarget, a.file)) > 0 {
		fileTarget.Paths = keptFirst(fileTarget.Paths, a.file.Paths)
		filePlan := planArmisignoreWith(a.ignore, fileTarget.Filters(), a.project.Name,
			a.now.Format(time.DateOnly), project.SyncMarks)
		if !filePlan.edit.Empty() {
			p.file = &filePlan
		}
	}
	if len(project.Compare(projectTarget, a.current)) > 0 {
		if p.update, p.kinds, err = project.UpdateRequest(a.current, projectTarget, a.tenantPaths()); err != nil {
			return alignPlan{}, err
		}
		p.projectTo = projectTarget
	}
	return p, nil
}

// keptFirst orders target's patterns so the file keeps its own in place: those
// it holds, in its order, then the others. Without a ! pattern the order
// excludes nothing more or less, so no line need move; with one, target's
// order stands.
func keptFirst(target, inFile []string) []string {
	if slices.ContainsFunc(target, isReinclude) || slices.ContainsFunc(inFile, isReinclude) {
		return target
	}
	position := func(p string) int {
		if i := slices.Index(inFile, p); i >= 0 {
			return i
		}
		return len(inFile)
	}
	out := slices.Clone(target)
	slices.SortStableFunc(out, func(x, y string) int { return cmp.Compare(position(x), position(y)) })
	return out
}

func isReinclude(p string) bool { return strings.HasPrefix(p, "!") }

// printPlan shows the exact changes before anything is written.
func (a *aligner) printPlan(w io.Writer, p alignPlan) {
	_, _ = fmt.Fprintln(w)
	if p.file != nil {
		if a.ignore.RootFile {
			_, _ = fmt.Fprintf(w, "  Changes to %s (your other lines are kept):\n", a.armisignorePath())
		} else {
			_, _ = fmt.Fprintf(w, "  Creates %s:\n", a.armisignorePath())
		}
		printArmisignoreChanges(w, a.ignore, p.file.edit, "    ")
		_, _ = fmt.Fprintln(w)
	}
	if len(p.kinds) > 0 {
		_, _ = fmt.Fprintf(w, "  Project %s's scan filters change (for everyone who scans it):\n", a.project.Name)
		for _, k := range p.kinds {
			_, _ = fmt.Fprintf(w, "    %-22s %s -> %s\n", kindLabels[k], a.projectText(k), fileSideText(k, p.projectTo))
		}
		_, _ = fmt.Fprintln(w)
	}
}

// formRunner runs the questions of aligning as the setup's run: full-screen,
// or accessible without colors. Ctrl-C and an ended ctx cancel them.
func formRunner(ctx context.Context) (run func(...*huh.Group) error, accessible bool) {
	theme := cmdutil.GetInstallTheme()
	accessible = !cli.ColorsEnabled()
	return func(groups ...*huh.Group) error {
		form := huh.NewForm(groups...).WithTheme(theme).WithKeyMap(setupKeyMap()).WithAccessible(accessible).
			WithInput(setupIn).WithOutput(setupOut)
		err := runForm(ctx, form, accessible)
		switch {
		case errors.Is(err, huh.ErrUserAborted), ctx.Err() != nil:
			return ErrAlignCancelled
		case err != nil:
			return fmt.Errorf("aligning the project and .armisignore: %w", err)
		}
		return nil
	}, accessible
}

// askAlignment asks how to align the project and the file, shows what the
// choice changes, and applies it once confirmed. A folder without the file
// is offered to create it instead. Ctrl-C and a cancelled ctx cancel, with
// nothing changed.
func askAlignment(ctx context.Context, a *aligner) (alignResult, error) {
	run, accessible := formRunner(ctx)
	if !a.ignore.RootFile {
		return a.askCreate(ctx, run, accessible)
	}

	for {
		a.printDifferences(setupOut)
		options, choice := a.choiceOptions()
		if err := run(huh.NewGroup(huh.NewSelect[string]().
			Title("Align them?").
			Options(options...).
			Value(&choice))); err != nil {
			return alignResult{}, err
		}

		var choices map[project.Kind]project.Choice
		switch choice {
		case alignSkip:
			cli.PrintWarning(fmt.Sprintf("skipped: %s, so this scan's results differ from the AppSec UI's",
				a.disagreeLine(".armisignore")))
			return alignResult{Aligned: model.FiltersAlignedSkipped}, nil
		case alignFile:
			choices = everyKind(a.diffs, project.KeepProject)
		case alignProject:
			choices = everyKind(a.diffs, project.KeepFile)
		case alignEach:
			var err error
			if choices, err = a.askEach(run); err != nil {
				return alignResult{}, err
			}
		}

		p, err := a.plan(choices)
		if err != nil {
			_, _ = fmt.Fprintf(setupOut, "\n  The project can't take that: %v.\n", err)
			continue
		}
		if p.file != nil {
			if err := repo.CheckArmisignoreEdit(a.ignore, p.file.edit); err != nil {
				_, _ = fmt.Fprintf(setupOut, "\n  %s can't be changed: %v.\n", a.armisignorePath(), err)
				continue
			}
		}
		a.printPlan(setupOut, p)
		next := alignApply
		if err := run(huh.NewGroup(huh.NewSelect[string]().
			Title("Apply these changes?").
			Options(
				huh.NewOption("Apply", alignApply),
				huh.NewOption("Back", alignBack),
				huh.NewOption("Cancel", setupCancel),
			).
			Value(&next))); err != nil {
			return alignResult{}, err
		}
		switch next {
		case alignBack:
			continue
		case setupCancel:
			return alignResult{}, ErrAlignCancelled
		}

		result, again, err := a.apply(ctx, p)
		if err != nil {
			return alignResult{}, err
		}
		if again {
			if len(a.diffs) == 0 {
				_, _ = fmt.Fprintf(setupOut, "  Project %q and .armisignore agree now.\n", a.project.Name)
				return alignResult{}, nil
			}
			continue
		}
		return result, nil
	}
}

// choiceOptions are the choices this project and file allow, the first one
// chosen; it says why one is left out.
func (a *aligner) choiceOptions() ([]huh.Option[string], string) {
	var options []huh.Option[string]
	fileErr := a.fileEditable()
	if fileErr == nil {
		options = append(options, huh.NewOption("Update .armisignore to match the project", alignFile))
	} else {
		_, _ = fmt.Fprintf(setupOut, "  Updating .armisignore isn't offered: %v.\n", fileErr)
	}
	if projectErr := a.projectTakesFile(); projectErr == nil {
		options = append(options, huh.NewOption("Update the project to match .armisignore (admins only)", alignProject))
	} else {
		_, _ = fmt.Fprintf(setupOut, "  Updating the project isn't offered: %v.\n", projectErr)
	}
	if fileErr == nil {
		options = append(options, huh.NewOption("Choose for each filter", alignEach))
	}
	options = append(options, huh.NewOption("Skip for now and scan", alignSkip))
	return options, options[0].Value
}

// askEach asks, for each difference, which side's value both take. A list's
// union is offered as Both unless it is one side's already.
func (a *aligner) askEach(run func(...*huh.Group) error) (map[project.Kind]project.Choice, error) {
	choices := map[project.Kind]project.Choice{}
	for i, k := range a.diffs {
		options := []huh.Option[project.Choice]{
			huh.NewOption("The project's: "+a.projectText(k), project.KeepProject),
			huh.NewOption(".armisignore's: "+fileSideText(k, a.file), project.KeepFile),
		}
		if k.IsList() {
			both, _ := project.Merged(k, a.file, a.current, project.KeepBoth)
			if !project.Same(k, both, a.file) && !project.Same(k, both, a.current) {
				options = append(options, huh.NewOption("Both: "+fileSideText(k, both), project.KeepBoth))
			}
		}
		choice := project.KeepProject
		if err := run(huh.NewGroup(huh.NewSelect[project.Choice]().
			Title(fmt.Sprintf("%s differ (%d of %d)", kindLabels[k], i+1, len(a.diffs))).
			Options(options...).
			Value(&choice))); err != nil {
			return nil, err
		}
		choices[k] = choice
	}
	return choices, nil
}

// everyKind is choice for each of kinds.
func everyKind(kinds []project.Kind, choice project.Choice) map[project.Kind]project.Choice {
	choices := make(map[project.Kind]project.Choice, len(kinds))
	for _, k := range kinds {
		choices[k] = choice
	}
	return choices
}

// The answers to "Create .armisignore from the project's settings?".
const (
	createFromProject = "from-project"
	createAfterReview = "review"
)

// askCreate offers, for a scanned folder with no .armisignore, to create one
// that states the project's filters: straight away; after going through each
// filter, where a changed answer changes the project too; or not now. With
// no file the scan hides what the project does, as the AppSec UI does, so
// skipping warns of nothing.
func (a *aligner) askCreate(ctx context.Context, run func(...*huh.Group) error, accessible bool) (alignResult, error) {
	if err := a.fileEditable(); err != nil {
		printMuted(fmt.Sprintf("%s can't be created (%v), so it can't state project %s's scan filters",
			a.armisignorePath(), err, a.project.Name))
		return alignResult{}, nil
	}
	for {
		a.printMissing(setupOut)
		choice := createFromProject
		if err := run(huh.NewGroup(huh.NewSelect[string]().
			Title("Create .armisignore from the project's settings?").
			Options(
				huh.NewOption("Create from project settings", createFromProject),
				huh.NewOption("Review project settings and create", createAfterReview),
				huh.NewOption("Skip for now and scan", alignSkip),
			).
			Value(&choice))); err != nil {
			return alignResult{}, err
		}

		var p alignPlan
		switch choice {
		case alignSkip:
			printMuted(fmt.Sprintf("Skipped: %s wasn't created; the next run asks again", a.armisignorePath()))
			return alignResult{Aligned: model.FiltersAlignedSkipped}, nil
		case createFromProject:
			var err error
			if p, err = a.plan(everyKind(a.diffs, project.KeepProject)); err != nil {
				return alignResult{}, err
			}
		case createAfterReview:
			var reviewed bool
			var err error
			if p, reviewed, err = a.review(run, accessible); err != nil {
				return alignResult{}, err
			}
			if !reviewed {
				continue
			}
		}
		if p.file != nil {
			if err := repo.CheckArmisignoreEdit(a.ignore, p.file.edit); err != nil {
				_, _ = fmt.Fprintf(setupOut, "\n  %s can't be created: %v.\n", a.armisignorePath(), err)
				continue
			}
		}
		if choice == createFromProject {
			a.printPlan(setupOut, p)
		}
		result, again, err := a.apply(ctx, p)
		if err != nil {
			return alignResult{}, err
		}
		if again {
			if len(a.diffs) == 0 {
				_, _ = fmt.Fprintf(setupOut, "  Project %s's scan filters need no .armisignore now.\n", a.project.Name)
				return alignResult{}, nil
			}
			continue
		}
		return result, nil
	}
}

// printMissing shows the project's filters that a missing .armisignore would
// state.
func (a *aligner) printMissing(w io.Writer) {
	_, _ = fmt.Fprintf(w, "\n%s has no .armisignore. Project %s's scan filters:\n\n", a.ignore.Root, a.project.Name)
	for _, k := range a.diffs {
		_, _ = fmt.Fprintf(w, "  %-22s %s\n", kindLabels[k], a.projectText(k))
	}
	_, _ = fmt.Fprint(w, "\n  Committed with the code, a .armisignore stating them applies them to every scan of this "+
		"repository, with or without a project.\n\n")
}

// missingNote tells a run that can't ask that the scanned folder has no
// .armisignore stating the project's filters, and how to create it (hint).
func (a *aligner) missingNote(hint string) string {
	parts := make([]string, len(a.diffs))
	for i, k := range a.diffs {
		parts[i] = kindNouns[k] + " " + a.projectText(k)
	}
	return fmt.Sprintf("%s has no .armisignore stating project %s's scan filters (%s). To create it from them, %s.",
		a.ignore.Root, a.project.Name, strings.Join(parts, "; "), hint)
}

// review goes through the setup's scan filter questions, each starting from
// the project's setting, and plans .armisignore stating every answer and the
// project taking each changed one, as its own. It shows the plan and asks to
// apply it. reviewed is false when the user goes back to the first question.
func (a *aligner) review(run func(...*huh.Group) error, accessible bool) (p alignPlan, reviewed bool, err error) {
	answers := newSetupAnswers(a.reviewStart(), nil)
	answers.CWEs = strings.Join(cweIDs(a.current.CWEs), ", ")
	for _, selected := range []*[]string{&answers.Severities, &answers.Categories} {
		if len(*selected) == 0 {
			*selected = []string{noneAnswer}
		}
	}
	_, _ = fmt.Fprintf(setupOut, "\n  Each answer starts from project %s's setting. A changed one changes the project "+
		"too, for everyone who scans it (admins only).\n\n", a.project.Name)
	for {
		if err := run(filterGroups(&answers, accessible)...); err != nil {
			return alignPlan{}, false, err
		}
		filters, _, err := answers.parse()
		if err != nil {
			// The fields' validators already ran; this would be a bug.
			return alignPlan{}, false, fmt.Errorf("reviewing project %s's settings: %w", a.project.Name, err)
		}
		if p, err = a.reviewPlan(filters); err != nil {
			_, _ = fmt.Fprintf(setupOut, "\n  The project can't take that: %v.\n\n", err)
			continue
		}
		a.printPlan(setupOut, p)
		next := alignApply
		if err := run(huh.NewGroup(huh.NewSelect[string]().
			Title("Apply these changes?").
			Options(
				huh.NewOption("Apply", alignApply),
				huh.NewOption("Edit", setupEdit),
				huh.NewOption("Back", alignBack),
				huh.NewOption("Cancel", setupCancel),
			).
			Value(&next))); err != nil {
			return alignPlan{}, false, err
		}
		switch next {
		case setupEdit:
			continue
		case alignBack:
			return alignPlan{}, false, nil
		case setupCancel:
			return alignPlan{}, false, ErrAlignCancelled
		}
		return p, true, nil
	}
}

// reviewPlan plans the review's answers f: .armisignore created to state
// them all, and the project changed where they differ from its settings.
// Each severity answer goes to its own setting, and only when it changed:
// the minimum to the project's minimum severity, and the suppressed
// severities to its suppressed ones, every one below the minimum too, as the
// setup sends them.
func (a *aligner) reviewPlan(f project.Filters) (alignPlan, error) {
	var p alignPlan
	filePlan := planArmisignoreWith(a.ignore, f, a.project.Name, a.now.Format(time.DateOnly), project.SyncMarks)
	if !filePlan.edit.Empty() {
		p.file = &filePlan
	}
	target := project.FileView(f)
	target.Minimum, target.Suppressed = f.SeveritySettings()
	target.NoPaths = a.current.NoPaths
	var err error
	if p.update, p.kinds, err = project.UpdateRequest(a.current, target, a.tenantPaths()); err != nil {
		return alignPlan{}, err
	}
	if len(p.kinds) > 0 {
		p.projectTo = target
	}
	return p, nil
}

// reviewStart is where the review's answers start: the project's minimum and
// suppressed severities as it holds them (the AppSec UI's settings), and its
// effective categories, CWEs and path excludes.
func (a *aligner) reviewStart() project.Filters {
	f := a.current.Filters()
	f.MinSeverity = project.Severities[len(project.Severities)-1] // the lowest, which hides none
	if t := a.sf.SeverityThreshold.Value; t != nil && slices.Contains(project.Severities, strings.ToUpper(*t)) {
		f.MinSeverity = strings.ToUpper(*t)
	}
	f.Severities = nil
	for _, s := range project.Severities {
		if slices.ContainsFunc(a.sf.Suppressions.Severities.Value, func(got string) bool { return strings.EqualFold(got, s) }) {
			f.Severities = append(f.Severities, s)
		}
	}
	return f
}

// printMuted prints a line of what aligning did, dimmed, as the setup's.
func printMuted(text string) {
	styles := output.GetStyles()
	fmt.Fprintf(os.Stderr, "%s\n", styles.MutedText.Render(text))
}

// apply makes the plan's changes: the project's first, as it can be refused,
// then the file's. again is true when nothing could be applied and the
// question is to be asked again: after a 403, or once the project changed
// while the user chose (a.compare has then compared anew).
func (a *aligner) apply(ctx context.Context, p alignPlan) (result alignResult, again bool, err error) {
	var applied []project.Kind
	if len(p.kinds) > 0 {
		fresh, err := a.client.GetProjectScanFilters(ctx, a.tenantID, a.project.ProjectID)
		switch {
		case ctx.Err() != nil:
			return alignResult{}, false, ErrAlignCancelled
		case err != nil:
			_, _ = fmt.Fprintf(setupOut, "\n  Couldn't read project %s's scan filters again: %v.\n", a.project.Name, err)
			return alignResult{}, true, nil
		case fresh.Fingerprint != a.sf.Fingerprint:
			_, _ = fmt.Fprintf(setupOut, "\n  Project %s's scan filters changed while you were choosing: nothing was "+
				"changed. Comparing again.\n", a.project.Name)
			a.compare(fresh)
			return alignResult{}, true, nil
		}
		var severitiesRefused bool
		applied, severitiesRefused, err = a.updateProject(ctx, p)
		if err != nil {
			if ctx.Err() != nil {
				return alignResult{}, false, ErrAlignCancelled
			}
			_, _ = fmt.Fprintf(setupOut, "\n  %s\n", updateFailure(a.project.Name, err))
			if errors.Is(err, errProjectGone) {
				return alignResult{}, false, err
			}
			return alignResult{}, true, nil
		}
		if severitiesRefused {
			cli.PrintWarning(fmt.Sprintf("this Armis server can't set project %s's minimum severity to Info, "+
				"which .armisignore's severities need, so they were left as they were and still differ",
				a.project.Name))
		}
		if len(applied) == 0 && p.file == nil {
			return alignResult{}, true, nil
		}
		if len(applied) > 0 {
			a.reportProjectChange(ctx, p, applied)
		}
	}
	if p.file != nil {
		created, werr := repo.WriteArmisignoreEdit(a.ignore, p.file.edit)
		if werr != nil {
			var changes strings.Builder
			printArmisignoreChanges(&changes, a.ignore, p.file.edit, "")
			cli.PrintWarning(fmt.Sprintf("could not change %s (%v): make these changes to it, so it states the "+
				"project's filters:\n%s", a.armisignorePath(), werr, strings.TrimSuffix(changes.String(), "\n")))
		} else {
			reportArmisignoreWrite(a.armisignorePath(), p.file.edit, created)
			result.FileChanged = true
		}
	}
	switch {
	case result.FileChanged && len(applied) > 0:
		result.Aligned = model.FiltersAlignedBoth
	case result.FileChanged:
		result.Aligned = model.FiltersAlignedFile
	case len(applied) > 0:
		result.Aligned = model.FiltersAlignedProject
	}
	return result, false, nil
}

// errProjectGone is a project deleted while it was being aligned.
var errProjectGone = errors.New("the project no longer exists")

// updateProject sends the plan's update. A server that refuses the threshold
// (one before the "info" threshold) gets the update again without the
// severities, so the other kinds still change: severitiesRefused says so.
func (a *aligner) updateProject(ctx context.Context, p alignPlan) (applied []project.Kind, severitiesRefused bool, err error) {
	_, err = a.client.UpdateProject(ctx, a.tenantID, a.project.ProjectID, p.update)
	if err == nil {
		return p.kinds, false, nil
	}
	if !api.ThresholdRefused(err) || !slices.Contains(p.kinds, project.KindSeverities) {
		return nil, false, classifyUpdateError(err)
	}
	rest := project.WithoutSeverities(p.update)
	kinds := slices.DeleteFunc(slices.Clone(p.kinds), func(k project.Kind) bool { return k == project.KindSeverities })
	if project.EmptyUpdate(rest) {
		return nil, true, nil
	}
	if _, err = a.client.UpdateProject(ctx, a.tenantID, a.project.ProjectID, rest); err != nil {
		return nil, true, classifyUpdateError(err)
	}
	return kinds, true, nil
}

// classifyUpdateError keeps err, as errProjectGone for a 404.
func classifyUpdateError(err error) error {
	var apiErr *api.AppSecError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %v", errProjectGone, err)
	}
	return err
}

// updateFailure explains an update the server refused (Q4: a 403 says who
// can make the change).
func updateFailure(name string, err error) string {
	var apiErr *api.AppSecError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
		return fmt.Sprintf("Only an AppSec admin can change project %s's settings: nothing was changed. Choose "+
			"another way, or ask an admin to make the change.", name)
	}
	return fmt.Sprintf("Couldn't change project %s's settings: %v. Nothing was changed.", name, err)
}

// reportProjectChange says what the project now holds, as the server answers
// once more, and warns of a kind that doesn't hold what was sent.
func (a *aligner) reportProjectChange(ctx context.Context, p alignPlan, applied []project.Kind) {
	var parts []string
	for _, k := range applied {
		parts = append(parts, fmt.Sprintf("%s %s (was %s)", kindNouns[k], fileSideText(k, p.projectTo),
			a.projectText(k)))
	}
	printMuted(fmt.Sprintf("Changed project %s's scan filters: %s", a.project.Name, strings.Join(parts, "; ")))
	fresh, err := a.client.GetProjectScanFilters(ctx, a.tenantID, a.project.ProjectID)
	if err != nil {
		return
	}
	now := project.EffectiveView(fresh)
	for _, k := range applied {
		if !project.Same(k, now, p.projectTo) {
			cli.PrintWarning(fmt.Sprintf("project %s's %s are %s after the change, not %s", a.project.Name,
				kindNouns[k], fileSideText(k, now), fileSideText(k, p.projectTo)))
		}
	}
}

// reportArmisignoreWrite says how the file changed, as a setup does.
func reportArmisignoreWrite(path string, edit repo.ArmisignoreEdit, created bool) {
	var did string
	switch {
	case created:
		did = fmt.Sprintf("Wrote %s to %s", lineCount(len(edit.Append)), path)
	case len(edit.Replace) == 0:
		did = fmt.Sprintf("Added %s to %s", lineCount(len(edit.Append)), path)
	case len(edit.Append) == 0:
		did = fmt.Sprintf("Commented out %s of %s", lineCount(len(edit.Replace)), path)
	default:
		did = fmt.Sprintf("Added %s to %s, and commented out %d", lineCount(len(edit.Append)), path, len(edit.Replace))
	}
	printMuted(did + " (commit it, so CI scans apply the same filters)")
}
