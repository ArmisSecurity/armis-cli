package project

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ArmisSecurity/armis-cli/internal/model"
)

// Kind is a scan filter on which an existing project and the root
// .armisignore can disagree.
type Kind int

// The kinds, in the order they are compared and shown.
const (
	// KindSeverities: the severities hidden, below the minimum or suppressed.
	KindSeverities Kind = iota
	KindCategories
	KindCWEs
	KindPathExcludes
)

// Kinds are every Kind, in order.
var Kinds = []Kind{KindSeverities, KindCategories, KindCWEs, KindPathExcludes}

// String is the kind's name in the scan's JSON (PublishedProject.
// FilterDifferences).
func (k Kind) String() string {
	switch k {
	case KindSeverities:
		return "severities"
	case KindCategories:
		return "categories"
	case KindCWEs:
		return "cwes"
	case KindPathExcludes:
		return "path_excludes"
	default:
		return fmt.Sprintf("kind(%d)", int(k))
	}
}

// IsList reports whether the kind is a list both sides can hold the union of
// (Both): every kind but the severities, whose minimum has no union.
func (k Kind) IsList() bool { return k != KindSeverities }

// View is what a set of scan filters hides, normalized for comparing:
// Hidden and Categories in Severities and Categories order, CWEs sorted, and
// Paths in the order they apply, each once.
type View struct {
	Hidden []string
	// Minimum and Suppressed are the settings behind Hidden when a project
	// holds them: its minimum severity (INFO when none is set) and the
	// severities it suppresses besides, as its settings show them. A view of
	// .armisignore has neither, as the file names only the severities hidden.
	Minimum    string
	Suppressed []string
	Categories []string
	CWEs       []int
	Paths      []string
	// NoPaths: the project takes no path excludes (sbom_upload), so paths
	// are not compared.
	NoPaths bool
}

// FileView is what the root .armisignore's filters hide. A kind the file has
// no lines of hides none: the file states every filter that applies.
func FileView(f Filters) View {
	return View{
		Hidden:     f.HiddenSeverities(),
		Categories: slices.Clone(f.Categories),
		CWEs:       slices.Clone(f.CWEs),
		Paths:      LastOccurrences(f.PathExcludes),
	}
}

// EffectiveView is what a project's next scan hides: its own filters, and
// the tenant's it inherits. A category the CLI can't write in .armisignore is
// left out, as is a CWE outside the ids a project takes.
func EffectiveView(sf *model.ProjectScanFilters) View {
	var v View
	hidden := map[string]bool{}
	if t := sf.SeverityThreshold.Value; t != nil {
		for _, s := range belowMinimum(strings.ToUpper(*t)) {
			hidden[s] = true
		}
	}
	for _, s := range sf.Suppressions.Severities.Value {
		hidden[strings.ToUpper(s)] = true
	}
	for _, s := range Severities {
		if hidden[s] {
			v.Hidden = append(v.Hidden, s)
		}
	}
	v.Minimum = Severities[len(Severities)-1]
	if t := sf.SeverityThreshold.Value; t != nil && slices.Contains(Severities, strings.ToUpper(*t)) {
		v.Minimum = strings.ToUpper(*t)
	}
	for _, s := range Severities {
		if slices.ContainsFunc(sf.Suppressions.Severities.Value, func(got string) bool { return strings.EqualFold(got, s) }) {
			v.Suppressed = append(v.Suppressed, s)
		}
	}
	for _, c := range Categories {
		if slices.ContainsFunc(sf.Suppressions.Categories.Value, func(got string) bool { return strings.EqualFold(got, c) }) {
			v.Categories = append(v.Categories, c)
		}
	}
	for _, n := range sf.Suppressions.CWEs.Value {
		if n >= 1 && n <= maxCWE && !slices.Contains(v.CWEs, n) {
			v.CWEs = append(v.CWEs, n)
		}
	}
	slices.Sort(v.CWEs)
	if sf.PathExcludes == nil {
		v.NoPaths = true
	} else {
		v.Paths = LastOccurrences(sf.PathExcludes.Effective)
	}
	return v
}

// Compare lists the kinds on which the two views disagree, in Kinds order.
// Severities, categories and CWEs are compared as sets. Paths are too, unless
// a pattern re-includes (!): then the order decides what is excluded, so the
// lists must be equal in order.
func Compare(file, project View) []Kind {
	var diffs []Kind
	for _, k := range Kinds {
		if !Same(k, file, project) {
			diffs = append(diffs, k)
		}
	}
	return diffs
}

// Same reports whether two views agree on kind k.
func Same(k Kind, a, b View) bool {
	switch k {
	case KindSeverities:
		return slices.Equal(a.Hidden, b.Hidden)
	case KindCategories:
		return slices.Equal(a.Categories, b.Categories)
	case KindCWEs:
		return slices.Equal(a.CWEs, b.CWEs)
	case KindPathExcludes:
		return a.NoPaths || b.NoPaths || SamePaths(a.Paths, b.Paths)
	default:
		return true
	}
}

// SamePaths reports whether two lists of path patterns exclude the same
// paths: the same patterns, and in the same order when one re-includes.
func SamePaths(a, b []string) bool {
	if slices.ContainsFunc(a, reincludes) || slices.ContainsFunc(b, reincludes) {
		return slices.Equal(a, b)
	}
	sa, sb := slices.Clone(a), slices.Clone(b)
	slices.Sort(sa)
	slices.Sort(sb)
	return slices.Equal(sa, sb)
}

func reincludes(p string) bool { return strings.HasPrefix(p, "!") }

// Choice is which side's value a kind takes, once aligned.
type Choice int

const (
	// KeepProject: both take the project's.
	KeepProject Choice = iota
	// KeepFile: both take .armisignore's.
	KeepFile
	// KeepBoth: both take the union (lists only).
	KeepBoth
)

// ErrNoUnion is a Both chosen for the severities, which have no union: a
// minimum severity can't be both sides'.
var ErrNoUnion = errors.New("the severities have no union: keep the project's or .armisignore's")

// Merged is the value kind k takes on both sides once choice applies. Both
// is the union: categories in Categories order, CWEs sorted, paths the
// project's in order and then the file's it lacks.
func Merged(k Kind, file, project View, choice Choice) (View, error) {
	from := project
	switch choice {
	case KeepFile:
		from = file
	case KeepBoth:
		if !k.IsList() {
			return View{}, ErrNoUnion
		}
		from = View{
			Categories: unionInOrder(Categories, project.Categories, file.Categories),
			CWEs:       sortedUnion(project.CWEs, file.CWEs),
			Paths:      appendMissing(project.Paths, file.Paths),
		}
	}
	return from, nil
}

// Targets are what each side holds once the choices apply: a kind chosen
// takes Merged's value on both sides, and every other kind keeps each side's
// own, so writing a side never touches it.
func Targets(file, project View, choices map[Kind]Choice) (fileTarget, projectTarget View, err error) {
	fileTarget, projectTarget = clone(file), clone(project)
	for _, k := range Kinds {
		choice, ok := choices[k]
		if !ok {
			continue
		}
		merged, err := Merged(k, file, project, choice)
		if err != nil {
			return View{}, View{}, err
		}
		set(&fileTarget, k, merged)
		set(&projectTarget, k, merged)
	}
	return fileTarget, projectTarget, nil
}

// SeveritySettings are the settings behind the view's hidden severities: a
// minimum severity and the severities suppressed besides. They are a
// project's own when the view holds them; .armisignore names only the
// severities hidden, so its are read as a setup writes them
// (SplitHiddenSeverities).
func (v View) SeveritySettings() (minSeverity string, suppressed []string) {
	if v.Minimum != "" {
		return v.Minimum, slices.Clone(v.Suppressed)
	}
	return SplitHiddenSeverities(v.Hidden)
}

// sameSeveritySettings reports whether two views name the same severity
// settings, not only the same severities hidden.
func sameSeveritySettings(a, b View) bool {
	aMin, aSuppressed := a.SeveritySettings()
	bMin, bSuppressed := b.SeveritySettings()
	return aMin == bMin && slices.Equal(aSuppressed, bSuppressed)
}

// Filters are the view as .armisignore states it: the severities hidden, as
// its minimum and the others suppressed (SeveritySettings).
func (v View) Filters() Filters {
	minSeverity, others := v.SeveritySettings()
	return Filters{
		MinSeverity:  minSeverity,
		Severities:   others,
		Categories:   slices.Clone(v.Categories),
		CWEs:         slices.Clone(v.CWEs),
		PathExcludes: slices.Clone(v.Paths),
	}
}

// ErrPathsOutOfReach is a target whose path excludes the project can't hold:
// a scan applies the tenant's first, so a project can't drop one of them, nor
// put one after its own where a ! pattern makes the order matter.
var ErrPathsOutOfReach = errors.New("the tenant's path excludes apply first to every project, " +
	"so the project can't hold these path excludes")

// UpdateRequest is the PATCH that makes the project hold target where it
// differs from current, its effective view, and the kinds it changes; every
// other kind is left out, and keeps its setting and source. tenantPaths are
// the tenant's path excludes, which a scan applies before the project's own.
// It checks target against what the API takes before anything is sent.
//
// The severities are two settings, and each is sent only when it changes:
// target's minimum as the project's minimum severity, and its other
// severities as the project's suppressed ones (SeveritySettings). A setting
// that stays as it is keeps its source, so one the project inherits from the
// tenant is still inherited.
func UpdateRequest(current, target View, tenantPaths []string) (model.ProjectUpdateRequest, []Kind, error) {
	var req model.ProjectUpdateRequest
	var kinds []Kind
	suppressions := func() *model.ProjectSuppressionsPatch {
		if req.Suppressions == nil {
			req.Suppressions = &model.ProjectSuppressionsPatch{}
		}
		return req.Suppressions
	}
	check := Filters{}
	for _, k := range updatedKinds(current, target) {
		kinds = append(kinds, k)
		switch k {
		case KindSeverities:
			minSeverity, others := target.SeveritySettings()
			currentMin, currentOthers := current.SeveritySettings()
			if minSeverity != currentMin {
				threshold := strings.ToLower(minSeverity)
				req.SeverityThreshold = &threshold
			}
			if !slices.Equal(others, currentOthers) {
				severities := make([]string, 0, len(others))
				for _, s := range others {
					severities = append(severities, strings.ToLower(s))
				}
				suppressions().Severities = &severities
			}
			check.MinSeverity, check.Severities = minSeverity, others
		case KindCategories:
			categories := append([]string{}, target.Categories...)
			suppressions().Categories = &categories
			check.Categories = categories
		case KindCWEs:
			cwes := append([]int{}, target.CWEs...)
			suppressions().CWEs = &cwes
			check.CWEs = cwes
		case KindPathExcludes:
			own := []string{}
			for _, p := range target.Paths {
				if !slices.Contains(tenantPaths, p) {
					own = append(own, p)
				}
			}
			if !SamePaths(LastOccurrences(append(slices.Clone(tenantPaths), own...)), target.Paths) {
				return model.ProjectUpdateRequest{}, nil, ErrPathsOutOfReach
			}
			req.PathExcludes = &own
			check.PathExcludes = own
		}
	}
	if err := check.Validate(); err != nil {
		return model.ProjectUpdateRequest{}, nil, err
	}
	return req, kinds, nil
}

// updatedKinds are the kinds an update changes to make current hold target:
// those Compare finds, and the severities too when target names other
// settings for them though they hide the same. A review's answers can do
// that, as when a minimum of Medium replaces a suppressed Low and Info.
func updatedKinds(current, target View) []Kind {
	kinds := Compare(target, current)
	if target.Minimum != "" && !slices.Contains(kinds, KindSeverities) && !sameSeveritySettings(current, target) {
		kinds = append([]Kind{KindSeverities}, kinds...)
	}
	return kinds
}

// WithoutSeverities is req without its severity fields, for a server that
// refuses the threshold: the other kinds can still be changed.
func WithoutSeverities(req model.ProjectUpdateRequest) model.ProjectUpdateRequest {
	req.SeverityThreshold = nil
	if req.Suppressions != nil {
		s := *req.Suppressions
		s.Severities = nil
		req.Suppressions = &s
		if s.Categories == nil && s.CWEs == nil {
			req.Suppressions = nil
		}
	}
	return req
}

// EmptyUpdate reports whether req changes nothing.
func EmptyUpdate(req model.ProjectUpdateRequest) bool {
	return req.SeverityThreshold == nil && req.PathExcludes == nil &&
		(req.Suppressions == nil || (req.Suppressions.Severities == nil &&
			req.Suppressions.Categories == nil && req.Suppressions.CWEs == nil))
}

func clone(v View) View {
	return View{
		Hidden:     slices.Clone(v.Hidden),
		Minimum:    v.Minimum,
		Suppressed: slices.Clone(v.Suppressed),
		Categories: slices.Clone(v.Categories),
		CWEs:       slices.Clone(v.CWEs),
		Paths:      slices.Clone(v.Paths),
		NoPaths:    v.NoPaths,
	}
}

func set(v *View, k Kind, from View) {
	switch k {
	case KindSeverities:
		v.Hidden = slices.Clone(from.Hidden)
		v.Minimum, v.Suppressed = from.Minimum, slices.Clone(from.Suppressed)
	case KindCategories:
		v.Categories = slices.Clone(from.Categories)
	case KindCWEs:
		v.CWEs = slices.Clone(from.CWEs)
	case KindPathExcludes:
		v.Paths = slices.Clone(from.Paths)
	}
}

// unionInOrder is every item of the lists, in order's order.
func unionInOrder(order []string, lists ...[]string) []string {
	var out []string
	for _, item := range order {
		for _, l := range lists {
			if slices.Contains(l, item) {
				out = append(out, item)
				break
			}
		}
	}
	return out
}

func sortedUnion(a, b []int) []int {
	out := slices.Clone(a)
	for _, n := range b {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// appendMissing is first, then each of more it lacks, in order.
func appendMissing(first, more []string) []string {
	out := slices.Clone(first)
	for _, p := range more {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
