package cmd

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/ArmisSecurity/armis-cli/internal/project"
	"github.com/ArmisSecurity/armis-cli/internal/scan/repo"
	"github.com/ArmisSecurity/armis-cli/internal/util"
)

// A new project's scan filters and the scanned folder's root .armisignore
// state the same filters: the project is created with what the file states,
// or with a setup's answers, which the file then states too.

// isSetting reports whether an entry of the root .armisignore is one of a
// project's scan filters: a path pattern, or a severity:, category: or cwe:
// directive. A rule: directive, and a CWE outside the ids a project takes
// (cwe:0 matches no finding), stay in the file alone.
func isSetting(e repo.IgnoreEntry) bool {
	switch e.Type {
	case "", repo.DirectiveSeverity, repo.DirectiveCategory:
		return true
	case repo.DirectiveCWE:
		_, err := project.ParseCWE(e.Value)
		return err == nil
	default:
		return false
	}
}

// fileFilters are the scan filters the root .armisignore states, as a setup
// starts from them: its path patterns in the order they apply, the severities
// it hides as a minimum severity and others, its categories and its CWEs. ok
// is false when it states none, or there is no file.
func fileFilters(ignore repo.IgnoreSummary) (f project.Filters, ok bool) {
	var hidden, categories []string
	for _, e := range ignore.Entries {
		if !isSetting(e) {
			continue
		}
		ok = true
		switch e.Type {
		case "":
			f.PathExcludes = append(f.PathExcludes, e.Value)
		case repo.DirectiveSeverity:
			hidden = append(hidden, e.Value)
		case repo.DirectiveCategory:
			categories = append(categories, e.Value)
		case repo.DirectiveCWE:
			if n, _ := project.ParseCWE(e.Value); !slices.Contains(f.CWEs, n) {
				f.CWEs = append(f.CWEs, n)
			}
		}
	}
	f.PathExcludes = project.LastOccurrences(f.PathExcludes)
	f.MinSeverity, f.Severities = project.SplitHiddenSeverities(hidden)
	for _, c := range project.Categories {
		if slices.Contains(categories, c) {
			f.Categories = append(f.Categories, c)
		}
	}
	slices.Sort(f.CWEs)
	return f, ok
}

// armisignoreFiltersError is a root .armisignore whose filters a new project
// can't take, such as more path patterns than the API takes.
type armisignoreFiltersError struct {
	Path string
	Err  error
}

func (e *armisignoreFiltersError) Error() string {
	return fmt.Sprintf("the filters of %s can't go to a new project as they are: %v", e.Path, e.Err)
}

func (e *armisignoreFiltersError) Unwrap() error { return e.Err }

// defaultSetup is a setup that asks nothing: the project gets labels, and the
// scan filters the root .armisignore states (none without one), and the file
// is left as it is. Filters the project can't take fail it, before anything
// is created, rather than leave the project and the file apart.
func defaultSetup(ignore repo.IgnoreSummary, labels []string) (*project.Setup, error) {
	setup := &project.Setup{Labels: labels}
	f, ok := fileFilters(ignore)
	if !ok {
		return setup, nil
	}
	if err := f.Validate(); err != nil {
		return nil, &armisignoreFiltersError{Path: filepath.Join(ignore.Root, ".armisignore"), Err: err}
	}
	setup.Filters = &f
	return setup, nil
}

// armisignorePlan is how a setup's filters change the root .armisignore, and
// the path excludes in the order the file then applies them.
type armisignorePlan struct {
	edit         repo.ArmisignoreEdit
	pathExcludes []string
}

// planArmisignore plans the change that makes the root .armisignore state f.
// A filter of the file that f doesn't hold is commented out in place, what f
// holds that the file doesn't is appended in the setup's block, and every
// other line is kept. The plan's path excludes are f's, in the order the
// file then applies them: what the project gets, so the two read alike.
func planArmisignore(ignore repo.IgnoreSummary, f project.Filters, name, date string) armisignorePlan {
	return planArmisignoreWith(ignore, f, name, date, project.SetupMarks)
}

// planArmisignoreWith is planArmisignore with the comments of the step that
// makes the edit.
func planArmisignoreWith(ignore repo.IgnoreSummary, f project.Filters, name, date string, marks project.Marks) armisignorePlan {
	hidden := f.HiddenSeverities()
	inFile := map[repo.DirectiveType][]string{}
	replace := map[int]string{}
	var kept []string
	for _, e := range ignore.Entries {
		if !isSetting(e) {
			continue
		}
		inFile[e.Type] = append(inFile[e.Type], e.Value)
		var keep bool
		switch e.Type {
		case "":
			if keep = slices.Contains(f.PathExcludes, e.Value); keep {
				kept = append(kept, e.Value)
			}
		case repo.DirectiveSeverity:
			keep = slices.Contains(hidden, e.Value)
		case repo.DirectiveCategory:
			keep = slices.Contains(f.Categories, e.Value)
		case repo.DirectiveCWE:
			n, _ := project.ParseCWE(e.Value)
			keep = slices.Contains(f.CWEs, n)
		}
		if !keep {
			replace[e.Index] = marks.CommentedOut(e.Line, name, date)
		}
	}

	block := project.Block{MinSeverity: f.MinSeverity}
	for _, p := range f.PathExcludes {
		if !slices.Contains(inFile[""], p) {
			block.PathExcludes = append(block.PathExcludes, p)
		}
	}
	for _, s := range hidden {
		if !slices.Contains(inFile[repo.DirectiveSeverity], s) {
			block.Severities = append(block.Severities, s)
		}
	}
	for _, c := range f.Categories {
		if !slices.Contains(inFile[repo.DirectiveCategory], c) {
			block.Categories = append(block.Categories, c)
		}
	}
	for _, n := range f.CWEs {
		if !slices.Contains(inFile[repo.DirectiveCWE], strconv.Itoa(n)) {
			block.CWEs = append(block.CWEs, n)
		}
	}

	// Appending can't put a kept pattern after a new one. When the answers'
	// order needs that (for a "!" that re-includes, say), the kept ones are
	// moved below too, so the file and the project apply the answers' order.
	order := project.LastOccurrences(append(append([]string{}, kept...), block.PathExcludes...))
	if !slices.Equal(order, f.PathExcludes) {
		for _, e := range ignore.Entries {
			if e.Type == "" && slices.Contains(f.PathExcludes, e.Value) {
				replace[e.Index] = marks.MovedOut(e.Line, name, date)
			}
		}
		block.PathExcludes = f.PathExcludes
		order = f.PathExcludes
	}
	plan := armisignorePlan{
		edit:         repo.ArmisignoreEdit{Append: block.LinesWith(marks, name, date)},
		pathExcludes: order,
	}
	if len(replace) > 0 {
		plan.edit.Replace = replace
	}
	return plan
}

// printArmisignoreChanges shows an edit of the root .armisignore line by
// line: each line it comments out, before and after, then what it appends.
func printArmisignoreChanges(w io.Writer, ignore repo.IgnoreSummary, edit repo.ArmisignoreEdit, indent string) {
	for _, e := range ignore.Entries {
		if text, ok := edit.Replace[e.Index]; ok {
			_, _ = fmt.Fprintf(w, "%sline %d:\n%s  - %s\n%s  + %s\n", indent, e.Index+1, indent,
				util.StripControl(e.Line), indent, util.StripControl(text))
		}
	}
	if len(edit.Append) == 0 {
		return
	}
	if ignore.RootFile {
		_, _ = fmt.Fprintf(w, "%sappended:\n", indent)
	}
	for _, line := range edit.Append {
		_, _ = fmt.Fprintln(w, strings.TrimRight(indent+"  + "+util.StripControl(line), " "))
	}
}

// categoryNames are the scanner categories as the AppSec UI names them.
var categoryNames = map[string]string{"sast": "SAST", "secrets": "Secrets", "iac": "IaC", "sca": "SCA", "license": "License"}

// filterSettings are a project's scan filters as the setup's summary lists
// them, each a label and a value, without the fields left out.
func filterSettings(f project.Filters, skipped []string) [][2]string {
	var out [][2]string
	if !slices.Contains(skipped, project.FieldSeverityThreshold) {
		minSeverity := f.MinSeverity
		if minSeverity == "" {
			minSeverity = "INFO"
		}
		hides := shownNone
		if below := belowSeverity(minSeverity); len(below) > 0 {
			hides = titleCaseAll(below)
		}
		out = append(out, [2]string{"Minimum severity", fmt.Sprintf("%s (hides %s)", titleCase(minSeverity), hides)})
	}
	if !slices.Contains(skipped, project.FieldSuppressions) {
		var parts []string
		if extra := suppressedSeverities(f); len(extra) > 0 {
			parts = append(parts, "severities "+titleCaseAll(extra))
		}
		if len(f.Categories) > 0 {
			names := make([]string, len(f.Categories))
			for i, c := range f.Categories {
				names[i] = categoryNames[c]
			}
			parts = append(parts, "categories "+strings.Join(names, ", "))
		}
		if len(f.CWEs) > 0 {
			ids := make([]string, len(f.CWEs))
			for i, n := range f.CWEs {
				ids[i] = strconv.Itoa(n)
			}
			parts = append(parts, "CWEs "+strings.Join(ids, ", "))
		}
		out = append(out, [2]string{"Suppressed", joinOrNone(parts, "; ")})
	}
	if !slices.Contains(skipped, project.FieldPathExcludes) {
		out = append(out, [2]string{"Path excludes", joinOrNone(f.PathExcludes, ", ")})
	}
	return out
}

// suppressedSeverities are the severities the filters suppress, one below
// their minimum too, most severe first.
func suppressedSeverities(f project.Filters) []string {
	var out []string
	for _, s := range project.Severities {
		if slices.Contains(f.Severities, s) {
			out = append(out, s)
		}
	}
	return out
}

// belowSeverity are the severities below s, most severe first.
func belowSeverity(s string) []string {
	if i := slices.Index(project.Severities, s); i >= 0 {
		return project.Severities[i+1:]
	}
	return nil
}

func titleCaseAll(severities []string) string {
	out := make([]string, len(severities))
	for i, s := range severities {
		out[i] = titleCase(s)
	}
	return strings.Join(out, ", ")
}

// shownNone is what the summary shows for a setting that holds nothing.
const shownNone = "none"

func joinOrNone(items []string, sep string) string {
	if len(items) == 0 {
		return shownNone
	}
	return strings.Join(items, sep)
}
