package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/huh"

	"github.com/ArmisSecurity/armis-cli/internal/cli"
	"github.com/ArmisSecurity/armis-cli/internal/cmd/cmdutil"
	"github.com/ArmisSecurity/armis-cli/internal/output"
	"github.com/ArmisSecurity/armis-cli/internal/project"
	"github.com/ArmisSecurity/armis-cli/internal/scan/repo"
	"github.com/ArmisSecurity/armis-cli/internal/util"
)

// Seams for tests: whether the session can ask questions, the setup's
// questions themselves, and where they read and write (the terminal; stdout
// keeps the scan's results).
var (
	isInteractive = cli.IsInteractive
	runSetupForm  = askProjectSetup

	setupIn  io.Reader = os.Stdin
	setupOut io.Writer = os.Stderr
)

// setupAllowed reports whether this run may ask the first-time project
// setup's questions: a developer's terminal (stdin and stderr), not CI, and
// neither --no-input nor ARMIS_NO_INPUT.
func setupAllowed(decision project.Decision) bool {
	if decision.Trigger != project.TriggerCLIDev || noInput || envSet("ARMIS_NO_INPUT") {
		return false
	}
	return isInteractive()
}

// envSet reports whether an environment variable is set to something other
// than a false-like value (0, false, no, off).
func envSet(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "", "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

// The answers to "Set it up now?".
const (
	setupNow      = "now"
	setupDefaults = "defaults"
	setupCancel   = "cancel"
)

// The answers to the summary's question.
const (
	setupCreate = "create"
	setupEdit   = "edit"
)

// The ends of the questions' titles: the filters are the project's and the
// .armisignore's alike, the labels the project's alone.
const (
	inArmisignore = " (also applied in .armisignore)"
	onProjectOnly = " (stored on the project only)"
)

// clearAnswer is the answer that empties a question's answer, where an empty
// line keeps it (huh's accessible mode).
const clearAnswer = "-"

// setupChoice is what a project setup decided: the project's labels and scan
// filters, and how the scanned folder's .armisignore changes once the
// project is created (nil leaves the file as it is).
type setupChoice struct {
	setup *project.Setup
	edit  *repo.ArmisignoreEdit
}

// setupAnswers are the setup's answers, as the form holds them.
type setupAnswers struct {
	MinSeverity  string
	PathExcludes string
	Severities   []string
	Categories   []string
	CWEs         string
	Labels       string
}

// newSetupAnswers are the answers the form starts from: f, and labels.
func newSetupAnswers(f project.Filters, labels []string) setupAnswers {
	// armis:ignore cwe:770 reason:f is the root .armisignore's filters, or none without a file, and the loader reads at most 1,000 of the file's lines, so f.CWEs holds at most 1,000 ids
	cwes := make([]string, len(f.CWEs))
	for i, n := range f.CWEs {
		cwes[i] = strconv.Itoa(n)
	}
	return setupAnswers{
		MinSeverity:  cmp.Or(f.MinSeverity, "INFO"),
		PathExcludes: project.JoinPathExcludes(f.PathExcludes),
		Severities:   slices.Clone(f.Severities),
		Categories:   slices.Clone(f.Categories),
		CWEs:         strings.Join(cwes, ", "),
		Labels:       strings.Join(labels, ", "),
	}
}

// cleared is an input's answer, with clearAnswer read as none.
func cleared(v string) string {
	if strings.TrimSpace(v) == clearAnswer {
		return ""
	}
	return v
}

// parse turns the answers into the project's filters and labels, with the
// checks the form's fields run.
func (a setupAnswers) parse() (project.Filters, []string, error) {
	labels, err := project.NormalizeLabels([]string{cleared(a.Labels)})
	if err != nil {
		return project.Filters{}, nil, err
	}
	var f project.Filters
	if f.MinSeverity, err = project.ParseSeverity(a.MinSeverity); err != nil {
		return project.Filters{}, nil, err
	}
	if f.PathExcludes, err = project.ParsePathExcludes(cleared(a.PathExcludes)); err != nil {
		return project.Filters{}, nil, err
	}
	for _, s := range a.Severities {
		if s == noneAnswer {
			continue
		}
		sev, err := project.ParseSeverity(s)
		if err != nil {
			return project.Filters{}, nil, err
		}
		f.Severities = append(f.Severities, sev)
	}
	for _, c := range a.Categories {
		if c == noneAnswer {
			continue
		}
		cat, err := project.ParseCategory(c)
		if err != nil {
			return project.Filters{}, nil, err
		}
		f.Categories = append(f.Categories, cat)
	}
	if f.CWEs, err = project.ParseCWEs(cleared(a.CWEs)); err != nil {
		return project.Filters{}, nil, err
	}
	return f, labels, nil
}

// askProjectSetup runs the first-time setup of the project name, which the
// lookup didn't find: Set up now (the AppSec UI's CLI wizard's Scan Filters,
// then labels, each starting from the scanned folder's .armisignore), Use
// defaults, or Cancel. It renders on stderr (setupOut); stdout keeps the
// scan's results. Ctrl-C and a cancelled ctx (SIGINT, SIGTERM) cancel the
// setup. now dates the lines it writes.
func askProjectSetup(ctx context.Context, name string, ignore repo.IgnoreSummary, flagLabels []string,
	now time.Time) (*setupChoice, error) {
	theme := cmdutil.GetInstallTheme()
	accessible := !cli.ColorsEnabled()
	run := func(groups ...*huh.Group) error {
		form := huh.NewForm(groups...).WithTheme(theme).WithKeyMap(setupKeyMap()).WithAccessible(accessible).
			WithInput(setupIn).WithOutput(setupOut)
		err := runForm(ctx, form, accessible)
		switch {
		case errors.Is(err, huh.ErrUserAborted), ctx.Err() != nil:
			return project.ErrSetupCancelled
		case err != nil:
			return fmt.Errorf("project setup: %w", err)
		}
		return nil
	}

	defaults, err := askSetupOrDefaults(run, name, ignore, flagLabels)
	if defaults != nil || err != nil {
		return defaults, err
	}

	start, fromFile := fileFilters(ignore)
	if fromFile {
		_, _ = fmt.Fprintf(setupOut, "The answers start from %s.\n\n", filepath.Join(ignore.Root, ".armisignore"))
	} else {
		start = project.Filters{MinSeverity: project.DefaultMinSeverity}
	}
	answers := newSetupAnswers(start, flagLabels)
	date := now.Format(time.DateOnly)
	for {
		if err := run(setupGroups(&answers, accessible)...); err != nil {
			return nil, err
		}
		filters, labels, err := answers.parse()
		if err != nil {
			// The fields' validators already ran; this would be a bug.
			return nil, fmt.Errorf("project setup: %w", err)
		}
		plan := planArmisignore(ignore, filters, name, date)
		filters.PathExcludes = plan.pathExcludes
		setup := &project.Setup{Labels: labels, Filters: &filters}
		printSetupSummary(setupOut, name, setup, ignore, plan.edit)

		next := setupCreate
		if err := run(huh.NewGroup(huh.NewSelect[string]().
			Title("Create the project?").
			Options(
				huh.NewOption("Create the project", setupCreate),
				huh.NewOption("Edit", setupEdit),
				huh.NewOption("Cancel", setupCancel),
			).
			Value(&next))); err != nil {
			return nil, err
		}
		switch next {
		case setupCreate:
			return &setupChoice{setup: setup, edit: &plan.edit}, nil
		case setupCancel:
			return nil, project.ErrSetupCancelled
		}
	}
}

// askSetupOrDefaults asks "Set it up now?". Use defaults returns the default
// setup; Set up now returns none, for the questions to follow. A
// .armisignore whose filters the project can't take as they are leaves only
// Set up now and Cancel to choose from.
func askSetupOrDefaults(run func(...*huh.Group) error, name string, ignore repo.IgnoreSummary,
	flagLabels []string) (*setupChoice, error) {
	for {
		choice := setupNow
		if err := run(huh.NewGroup(huh.NewSelect[string]().
			Title(fmt.Sprintf("Project %q doesn't exist in this tenant yet. Set it up now?", name)).
			Options(
				huh.NewOption("Set up now", setupNow),
				huh.NewOption("Use defaults", setupDefaults),
				huh.NewOption("Cancel", setupCancel),
			).
			Value(&choice))); err != nil {
			return nil, err
		}
		switch choice {
		case setupNow:
			return nil, nil
		case setupCancel:
			return nil, project.ErrSetupCancelled
		}
		setup, err := defaultSetup(ignore, flagLabels)
		if err == nil {
			return &setupChoice{setup: setup}, nil
		}
		_, _ = fmt.Fprintf(setupOut, "%v. Set up now lets you choose what to keep.\n\n", err)
	}
}

// accessibleForms are the accessible forms still running, including one left
// blocked on its read when its ctx ended. Tests wait for them.
var accessibleForms sync.WaitGroup

// runForm runs form until it is done or ctx ends. The full-screen form
// watches ctx itself, and restores the terminal before it returns. An
// accessible form doesn't: it reads lines from a terminal in its normal mode,
// where Ctrl-C is a SIGINT that the scan's signal context takes, so its read
// would wait for Enter. When ctx ends first, the form is left blocked on that
// read, which is safe only because the run then exits (the cancelled setup
// exits 130).
func runForm(ctx context.Context, form *huh.Form, accessible bool) error {
	if !accessible {
		return form.RunWithContext(ctx)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	// armis:ignore cwe:401 reason:intended and bounded: a blocking read on a terminal stdin can't be interrupted, so when ctx ends (Ctrl-C at an accessible prompt) at most one form goroutine is left on its read, and the run exits 130 right after; done is buffered, so a form that finishes never blocks
	accessibleForms.Go(func() { done <- form.RunWithContext(ctx) })
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// setupGroups are the setup's questions, one per page, with the UI's copy,
// each starting from its answer in a: the scan filters, then the labels.
func setupGroups(a *setupAnswers, accessible bool) []*huh.Group {
	return append(filterGroups(a, accessible), inputGroup(accessible, huh.NewInput().
		Title("Project labels"+onProjectOnly).
		Description(fmt.Sprintf("Comma-separated; at most %d, of letters, digits and @ # . _ : / + -.", project.MaxLabels)).
		Placeholder("team-payments, pci").
		Value(&a.Labels).
		Validate(answerValidator(a.Labels, accessible, func(v string) error {
			_, err := project.NormalizeLabels([]string{v})
			return err
		}))))
}

// filterGroups are the setup's scan filter questions, which the project and
// .armisignore share.
func filterGroups(a *setupAnswers, accessible bool) []*huh.Group {
	// Each field gets options of its own: a multi-select marks its own as
	// selected.
	severities := func() []huh.Option[string] {
		options := make([]huh.Option[string], 0, len(project.Severities))
		for _, s := range project.Severities {
			options = append(options, huh.NewOption(titleCase(s), s))
		}
		return options
	}
	categories := make([]huh.Option[string], 0, len(project.Categories))
	for _, c := range project.Categories {
		categories = append(categories, huh.NewOption(categoryNames[c], c))
	}

	minimum := huh.NewSelect[string]().
		Title("Minimum severity" + inArmisignore).
		Description("Findings below it are still scanned, but hidden from reports and --fail-on. Info hides none.").
		Options(severities()...).
		Value(&a.MinSeverity)
	minimumGroup := huh.NewGroup(minimum)
	if accessible {
		// An accessible select doesn't show the answer Enter keeps.
		note := huh.NewNote().Description(fmt.Sprintf("Now: %s (Enter keeps it)", titleCase(a.MinSeverity)))
		minimumGroup = huh.NewGroup(note, minimum)
	}

	return []*huh.Group{
		minimumGroup,
		inputGroup(accessible, huh.NewInput().
			Title("Path excludes"+inArmisignore).
			Description(`Gitignore syntax, comma-separated (\, for a comma in a pattern); prefix with ! to re-include a path. `+
				"These files never reach the scan.").
			Placeholder("node_modules/, *.generated.go").
			Value(&a.PathExcludes).
			Validate(answerValidator(a.PathExcludes, accessible, func(v string) error {
				_, err := project.ParsePathExcludes(v)
				return err
			}))),
		multiSelectGroup(accessible, "Suppress by severity"+inArmisignore,
			"Findings with these severities are still scanned, but hidden from reports and --fail-on.",
			severities(), &a.Severities),
		multiSelectGroup(accessible, "Suppress by scanner category"+inArmisignore,
			"Findings from these scanners are still scanned, but hidden from reports and --fail-on.",
			categories, &a.Categories),
		inputGroup(accessible, huh.NewInput().
			Title("Suppress by CWE ID"+inArmisignore).
			Description("Comma-separated, such as 79, CWE-1333. Still scanned, just hidden from reports and --fail-on.").
			Placeholder("79, CWE-1333").
			Value(&a.CWEs).
			Validate(answerValidator(a.CWEs, accessible, func(v string) error {
				_, err := project.ParseCWEs(v)
				return err
			}))),
	}
}

// The keys that answer a multi-select, which Enter alone doesn't: it confirms
// the selection as it is.
const (
	multiSelectKeys           = "Press Space or x to select or clear each one (None to suppress none), then Enter to confirm."
	accessibleMultiSelectKeys = "Type an option's number to select or clear it (None to suppress none), then 0 to confirm."
)

// noneAnswer is a multi-select's last option, None, which suppresses none.
const noneAnswer = "none"

// errNothingSelected refuses an empty multi-select: Enter alone confirms the
// selection as it is, so an option highlighted but never selected would
// otherwise read as none. huh also shows it while nothing is selected.
var errNothingSelected = errors.New("nothing selected: Space or x selects the highlighted option, or None, then Enter confirms")

// oneOrNone holds a multi-select to an explicit answer: one or more options,
// or None alone.
func oneOrNone(selected []string) error {
	switch {
	case len(selected) == 0:
		return errNothingSelected
	case len(selected) > 1 && slices.Contains(selected, noneAnswer):
		return errors.New("the None option goes alone: clear it, or the others")
	}
	return nil
}

// multiSelectGroup is a page with a multi-select of options and None,
// described by description and the keys that answer it, its answer in value.
// An accessible multi-select shows no description, so a note before it does.
func multiSelectGroup(accessible bool, title, description string, options []huh.Option[string], value *[]string) *huh.Group {
	field := huh.NewMultiSelect[string]().
		Title(title).
		Options(append(slices.Clip(options), huh.NewOption("None", noneAnswer))...).
		Filterable(false).
		Validate(oneOrNone).
		Value(value)
	if accessible {
		return huh.NewGroup(huh.NewNote().Description(description+"\n"+accessibleMultiSelectKeys), field)
	}
	return huh.NewGroup(field.Description(description + "\n" + multiSelectKeys))
}

// setupKeyMap is huh's, with the multi-select's toggle shown under both its
// keys.
func setupKeyMap() *huh.KeyMap {
	keys := huh.NewDefaultKeyMap()
	keys.MultiSelect.Toggle.SetHelp("space/x", "select")
	return keys
}

// inputGroup is a page with input. In accessible mode the input's answer
// isn't shown, and an empty line keeps it, so a note before the input says
// what it is and how to empty it.
func inputGroup(accessible bool, input *huh.Input) *huh.Group {
	current, _ := input.GetValue().(string)
	if !accessible || strings.TrimSpace(current) == "" {
		return huh.NewGroup(input)
	}
	note := huh.NewNote().Description(fmt.Sprintf("Now: %s (Enter keeps it; %s empties it)",
		util.StripControl(current), clearAnswer))
	return huh.NewGroup(note, input)
}

// answerValidator checks an input's answer with check, clearAnswer read as
// none. In accessible mode an empty line keeps the current answer, so that
// is what it checks.
func answerValidator(current string, accessible bool, check func(string) error) func(string) error {
	return func(v string) error {
		if accessible && strings.TrimSpace(v) == "" {
			v = current
		}
		return check(cleared(v))
	}
}

// printSetupSummary shows what Create does: the settings the project is
// created with, and the exact changes to the scanned folder's .armisignore,
// which then states the same filters.
func printSetupSummary(w io.Writer, name string, setup *project.Setup, ignore repo.IgnoreSummary, edit repo.ArmisignoreEdit) {
	_, _ = fmt.Fprintf(w, "\n  %s, a CLI / CI-CD project\n\n  Sent to Armis with the project:\n", name)
	var settings [][2]string
	if setup.Filters != nil {
		settings = filterSettings(*setup.Filters, nil)
	}
	settings = append(settings, [2]string{"Labels", joinOrNone(setup.Labels, ", ")})
	for _, s := range settings {
		_, _ = fmt.Fprintf(w, "    %-17s %s\n", s[0], s[1])
	}
	_, _ = fmt.Fprintln(w)

	path := filepath.Join(ignore.Root, ".armisignore")
	switch {
	case edit.Empty() && ignore.RootFile:
		_, _ = fmt.Fprintf(w, "  No changes to %s: it states these filters already.\n\n", path)
		return
	case edit.Empty():
		_, _ = fmt.Fprintf(w, "  No %s is written: these filters need no lines.\n\n", path)
		return
	case ignore.RootFile:
		_, _ = fmt.Fprintf(w, "  Changes to %s (your other lines are kept):\n", path)
	default:
		_, _ = fmt.Fprintf(w, "  Creates %s:\n", path)
	}
	printArmisignoreChanges(w, ignore, edit, "    ")
	_, _ = fmt.Fprintln(w)
}

// titleCase is "Medium" for MEDIUM.
func titleCase(s string) string {
	if s == "" {
		return s
	}
	return s[:1] + strings.ToLower(s[1:])
}

// writeSetupEdit makes a setup's change to the scanned folder's .armisignore,
// once the project is created with the same filters, and says so. It reports
// whether it changed the file, so the scan reloads its ignore rules. Another
// run that created the project first, with its own filters, leaves the file
// as it is. A write that fails leaves the scan as it was, with a warning
// that holds the changes to make by hand.
func writeSetupEdit(res *project.Resolution, ignore repo.IgnoreSummary, edit *repo.ArmisignoreEdit) bool {
	if res == nil || edit == nil || edit.Empty() {
		return false
	}
	path := filepath.Join(ignore.Root, ".armisignore")
	if !res.Created {
		cli.PrintWarning(fmt.Sprintf("another run created project %q first, with scan filters of its own: "+
			"this setup's filters were not applied, and %s was left as it was", res.Project.Name, path))
		return false
	}
	created, err := repo.WriteArmisignoreEdit(ignore, *edit)
	if err != nil {
		var changes strings.Builder
		printArmisignoreChanges(&changes, ignore, *edit, "")
		cli.PrintWarning(fmt.Sprintf("could not change %s (%v): the project has the setup's filters, but this scan "+
			"doesn't apply them. Make these changes to it:\n%s", path, err, strings.TrimSuffix(changes.String(), "\n")))
		return false
	}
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
	styles := output.GetStyles()
	fmt.Fprintf(os.Stderr, "%s\n", styles.MutedText.Render(did+" (commit it, so CI scans apply the same filters)"))
	return true
}

// lineCount is "1 line" or "n lines".
func lineCount(n int) string {
	if n == 1 {
		return "1 line"
	}
	return fmt.Sprintf("%d lines", n)
}

// labelsSkippedWarning explains why the labels asked for were not applied,
// or returns "".
func labelsSkippedWarning(res *project.Resolution) string {
	asked := strings.Join(res.RequestedLabels, ", ")
	switch res.LabelsSkipped {
	case project.LabelsSkippedExists:
		if len(res.Project.Tags) == 0 {
			return fmt.Sprintf("project %q exists without labels: they were not changed to %s; edit them in AppSec",
				res.Project.Name, asked)
		}
		return fmt.Sprintf("project %q exists: its labels (%s) were not changed to %s; edit them in AppSec",
			res.Project.Name, strings.Join(res.Project.Tags, ", "), asked)
	case project.LabelsSkippedRace:
		return fmt.Sprintf("another run created project %q first: the labels %s were not applied", res.Project.Name, asked)
	case project.LabelsSkippedUnsupported:
		return fmt.Sprintf("this Armis server takes no labels on a new project: %q was created without %s",
			res.Project.Name, asked)
	default:
		return ""
	}
}

// filterFieldNames are the scan filter fields of a create, as the user knows
// them.
var filterFieldNames = map[string]string{
	project.FieldSeverityThreshold: "minimum severity",
	project.FieldSuppressions:      "suppressions",
	project.FieldPathExcludes:      "path excludes",
}

// filtersSkippedWarning explains which scan filters a server took none of on
// create, or returns "".
func filtersSkippedWarning(res *project.Resolution) string {
	if len(res.FiltersSkipped) == 0 {
		return ""
	}
	names := make([]string, len(res.FiltersSkipped))
	for i, f := range res.FiltersSkipped {
		names[i] = cmp.Or(filterFieldNames[f], f)
	}
	list := strings.Join(names, ", ")
	if n := len(names); n > 1 {
		list = strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return fmt.Sprintf("this Armis server takes no %s on a new project: %q was created without them, "+
		"and .armisignore still applies its own to the CLI's scans", list, res.Project.Name)
}
