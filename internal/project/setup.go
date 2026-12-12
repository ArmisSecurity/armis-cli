package project

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ArmisSecurity/armis-cli/internal/model"
)

// ErrSetupCancelled means the user cancelled a first-time project setup: no
// project was created, and the scan must stop before anything is uploaded.
var ErrSetupCancelled = errors.New("project setup cancelled")

// The limits of a project's labels (the API's tags), after NormalizeLabels.
const (
	MaxLabels      = 20
	MaxLabelLength = 64
)

// The limits of a project's scan filters, as the API takes them.
const (
	MaxSetupCWEs         = 100
	MaxPathExcludes      = 200
	MaxPathExcludeLength = 256
	maxCWE               = 9999
)

// Severities are the severities a setup can hide, most severe first, as
// .armisignore names them.
var Severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

// Categories are the scanner categories a setup can hide, as .armisignore's
// category: directives name them.
var Categories = []string{"sast", "secrets", "iac", "sca", "license"}

// DefaultMinSeverity is the minimum severity a setup proposes when there is no
// .armisignore to start from, as the AppSec UI's CLI project wizard does.
const DefaultMinSeverity = "MEDIUM"

// Setup is what a first-time project setup decided: the labels and the scan
// filters the project is created with.
type Setup struct {
	Labels []string
	// Filters are the project's own scan filters. Nil creates the project
	// with none, so it inherits the tenant's.
	Filters *Filters
}

// Filters are a project's scan filters, the Scan Filters of the AppSec UI's
// CLI project wizard: what the create request carries, and what the
// repository's .armisignore states.
type Filters struct {
	// MinSeverity hides the findings below it; "" and INFO hide none.
	MinSeverity string
	// PathExcludes are gitignore patterns, in the order they apply (a later
	// one wins).
	PathExcludes []string
	// Severities, Categories and CWEs are the findings to suppress.
	Severities []string
	Categories []string
	CWEs       []int
}

// HiddenSeverities are the severities the filters hide, those below
// MinSeverity and those suppressed, most severe first, each once.
func (f Filters) HiddenSeverities() []string {
	hidden := map[string]bool{}
	for _, s := range belowMinimum(f.MinSeverity) {
		hidden[s] = true
	}
	for _, s := range f.Severities {
		hidden[s] = true
	}
	var out []string
	for _, s := range Severities {
		if hidden[s] {
			out = append(out, s)
		}
	}
	return out
}

// SeveritySettings are the filters' severity answers as a project holds
// them: the minimum severity, INFO when none is set, and the severities
// suppressed, most severe first, one below the minimum too.
func (f Filters) SeveritySettings() (minSeverity string, suppressed []string) {
	minSeverity = cmp.Or(f.MinSeverity, Severities[len(Severities)-1])
	for _, s := range Severities {
		if slices.Contains(f.Severities, s) {
			suppressed = append(suppressed, s)
		}
	}
	return minSeverity, suppressed
}

// SplitHiddenSeverities reads the severities an .armisignore hides as a
// minimum severity and the others to suppress. The longest run of the least
// severe ones that a minimum hides (INFO; LOW and INFO; and so on) becomes
// the minimum, as a setup writes one; without such a run the minimum is INFO,
// which hides none.
func SplitHiddenSeverities(hidden []string) (minSeverity string, others []string) {
	minSeverity = "INFO"
	for i := 0; i < len(Severities)-1; i++ {
		if !slices.ContainsFunc(Severities[i+1:], func(s string) bool { return !slices.Contains(hidden, s) }) {
			minSeverity = Severities[i]
			break
		}
	}
	below := belowMinimum(minSeverity)
	for _, s := range Severities {
		if slices.Contains(hidden, s) && !slices.Contains(below, s) {
			others = append(others, s)
		}
	}
	return minSeverity, others
}

// Validate checks the filters against what the API takes, so a create never
// fails on them.
func (f Filters) Validate() error {
	if f.MinSeverity != "" && !slices.Contains(Severities, f.MinSeverity) {
		return fmt.Errorf("unknown minimum severity %q", f.MinSeverity)
	}
	for _, s := range f.Severities {
		if !slices.Contains(Severities, s) {
			return fmt.Errorf("unknown severity %q", s)
		}
	}
	for _, c := range f.Categories {
		if !slices.Contains(Categories, c) {
			return fmt.Errorf("unknown category %q", c)
		}
	}
	if len(f.CWEs) > MaxSetupCWEs {
		return fmt.Errorf("%d CWEs: a project takes at most %d", len(f.CWEs), MaxSetupCWEs)
	}
	for _, n := range f.CWEs {
		if n < 1 || n > maxCWE {
			return fmt.Errorf("CWE %d: a project takes CWEs from 1 to %d", n, maxCWE)
		}
	}
	if len(f.PathExcludes) > MaxPathExcludes {
		return fmt.Errorf("%d path excludes: a project takes at most %d", len(f.PathExcludes), MaxPathExcludes)
	}
	for _, p := range f.PathExcludes {
		if err := ValidatePathExclude(p); err != nil {
			return err
		}
	}
	return nil
}

// createFields are the filters as the create request carries them. Every one
// is set, an empty one too, so the project holds exactly these filters
// rather than inheriting the tenant's. Each suppressed severity is sent, one
// below the minimum too, so the project's settings show every one chosen.
func (f Filters) createFields() (*string, *model.ProjectSuppressions, *[]string) {
	threshold := strings.ToLower(cmp.Or(f.MinSeverity, "INFO"))
	suppressions := &model.ProjectSuppressions{
		Severities: []string{},
		Categories: append([]string{}, f.Categories...),
		CWEs:       append([]int{}, f.CWEs...),
	}
	for _, s := range Severities {
		if slices.Contains(f.Severities, s) {
			suppressions.Severities = append(suppressions.Severities, strings.ToLower(s))
		}
	}
	paths := append([]string{}, f.PathExcludes...)
	return &threshold, suppressions, &paths
}

// Marks are the comments a step that edits .armisignore writes, naming the
// step: the lines that open and close the block it appends, and the prefixes
// of the lines it comments out, or moves into its block.
type Marks struct {
	Start, End, Removed, Moved string
}

// SetupMarks are a first-time project setup's; SyncMarks those of aligning an
// existing project and the file.
var (
	SetupMarks = Marks{
		Start:   "# armis-cli project setup:",
		End:     "# end armis-cli project setup",
		Removed: "# removed by armis-cli project setup",
		Moved:   "# moved below by armis-cli project setup",
	}
	SyncMarks = Marks{
		Start:   "# armis-cli project sync:",
		End:     "# end armis-cli project sync",
		Removed: "# removed by armis-cli project sync",
		Moved:   "# moved below by armis-cli project sync",
	}
)

// Block is what a setup appends to .armisignore: path excludes, then
// severity, category and CWE directives.
type Block struct {
	PathExcludes []string
	// Severities are the severity: lines, most severe first. MinSeverity is
	// the minimum severity they implement, for the comment that says so.
	Severities  []string
	MinSeverity string
	Categories  []string
	CWEs        []int
}

// Empty reports whether the block would write nothing.
func (b Block) Empty() bool {
	return len(b.PathExcludes) == 0 && len(b.Severities) == 0 && len(b.Categories) == 0 && len(b.CWEs) == 0
}

// Lines are the block's lines, laid out as the AppSec UI's generated
// .armisignore, between a setup's markers that name the project and the
// date. CWEs are written as cwe:<n>, which every CLI reads. An empty block
// has no lines.
func (b Block) Lines(projectName, date string) []string {
	return b.LinesWith(SetupMarks, projectName, date)
}

// LinesWith are the block's lines between marks' markers.
func (b Block) LinesWith(marks Marks, projectName, date string) []string {
	if b.Empty() {
		return nil
	}
	lines := []string{fmt.Sprintf("%s %s, %s", marks.Start, projectName, date)}
	if len(b.PathExcludes) > 0 {
		lines = append(lines, "# Path excludes — kept out of the scan entirely")
		lines = append(lines, b.PathExcludes...)
	}
	if len(b.Severities) > 0 || len(b.Categories) > 0 || len(b.CWEs) > 0 {
		if len(b.PathExcludes) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, "# Suppression directives — still scanned, hidden from reports & --fail-on")
		below := belowMinimum(b.MinSeverity)
		if slices.ContainsFunc(b.Severities, func(s string) bool { return slices.Contains(below, s) }) {
			lines = append(lines, fmt.Sprintf("# Minimum severity %s (hides %s)", b.MinSeverity, strings.Join(below, ", ")))
		}
		for _, s := range b.Severities {
			lines = append(lines, "severity:"+s)
		}
		for _, c := range b.Categories {
			lines = append(lines, "category:"+c)
		}
		for _, n := range b.CWEs {
			lines = append(lines, "cwe:"+strconv.Itoa(n))
		}
	}
	return append(lines, marks.End)
}

// CommentedOut is an .armisignore line a setup's answers removed: kept in
// place as a comment, after a marker that names the project and the date.
func CommentedOut(line, projectName, date string) string {
	return SetupMarks.CommentedOut(line, projectName, date)
}

// MovedOut is a path pattern a setup's answers kept but put in another
// order: kept in place as a comment, and appended in the setup's block in the
// order the answers give.
func MovedOut(line, projectName, date string) string {
	return SetupMarks.MovedOut(line, projectName, date)
}

// CommentedOut is line as the step that removed it comments it out.
func (m Marks) CommentedOut(line, projectName, date string) string {
	return fmt.Sprintf("%s (%s, %s): %s", m.Removed, projectName, date, line)
}

// MovedOut is line as the step that moved it into its block comments it out.
func (m Marks) MovedOut(line, projectName, date string) string {
	return fmt.Sprintf("%s (%s, %s): %s", m.Moved, projectName, date, line)
}

// LastOccurrences keeps each pattern once, where it last occurs: a later
// pattern wins in gitignore's order, so an earlier copy never applies.
func LastOccurrences(patterns []string) []string {
	var out []string
	for i, p := range patterns {
		if !slices.Contains(patterns[i+1:], p) {
			out = append(out, p)
		}
	}
	return out
}

// belowMinimum are the severities below min, most severe first.
func belowMinimum(minSeverity string) []string {
	i := slices.Index(Severities, minSeverity)
	if i < 0 {
		return nil
	}
	return Severities[i+1:]
}

// NormalizeLabels splits labels on commas, trims and lower-cases them, and
// drops empty ones and repeats, as the API normalizes a project's tags. It
// fails on a label the API refuses, and past the API's limits, so a create
// never fails on them.
func NormalizeLabels(raw []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			label := strings.ToLower(strings.TrimSpace(part))
			if label == "" || seen[label] {
				continue
			}
			if err := checkLabel(label); err != nil {
				return nil, err
			}
			if len(out) == MaxLabels {
				return nil, fmt.Errorf("more than %d labels: a project takes at most %d", MaxLabels, MaxLabels)
			}
			seen[label] = true
			out = append(out, label)
		}
	}
	return out, nil
}

// checkLabel holds a label to the API's rule: at most 64 characters, the first
// a letter, a digit, '@' or '#', the others letters, digits and @ # . _ : / + -.
func checkLabel(label string) error {
	for i, r := range label {
		if isLabelChar(r, i == 0) {
			continue
		}
		if i == 0 && isLabelChar(r, false) {
			return fmt.Errorf("label %q must start with a letter, a digit, @ or #", label)
		}
		return fmt.Errorf("label %q holds %s: a label takes only letters, digits and @ # . _ : / + -",
			label, describeRune(r))
	}
	if len(label) > MaxLabelLength {
		return fmt.Errorf("label %q is longer than %d characters", label, MaxLabelLength)
	}
	return nil
}

// isLabelChar reports whether r may be in a label, first or not.
func isLabelChar(r rune, first bool) bool {
	switch {
	case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9', r == '@', r == '#':
		return true
	case first:
		return false
	default:
		return strings.ContainsRune("._:/+-", r)
	}
}

// describeRune names a character an error points at.
func describeRune(r rune) string {
	if r == ' ' {
		return "a space"
	}
	return strconv.QuoteRune(r)
}

// SameLabels reports whether two label lists hold the same labels, in any
// order, once normalized.
func SameLabels(a, b []string) bool {
	na, errA := NormalizeLabels(a)
	nb, errB := NormalizeLabels(b)
	if errA != nil || errB != nil || len(na) != len(nb) {
		return false
	}
	sort.Strings(na)
	sort.Strings(nb)
	return slices.Equal(na, nb)
}

// ParseSeverity reads a severity, in any case, as one of Severities.
func ParseSeverity(v string) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(v))
	if !slices.Contains(Severities, s) {
		return "", fmt.Errorf("unknown severity %q (one of %s)", v, strings.Join(Severities, ", "))
	}
	return s, nil
}

// ParseCategory reads a scanner category, in any case, as one of Categories.
func ParseCategory(v string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(v))
	if !slices.Contains(Categories, c) {
		return "", fmt.Errorf("unknown category %q (one of %s)", v, strings.Join(Categories, ", "))
	}
	return c, nil
}

// ParseCWE reads a CWE id: 79, CWE-79 or cwe-79, from 1 to 9999, as the AppSec
// API reads one.
func ParseCWE(v string) (int, error) {
	digits := strings.TrimSpace(v)
	if len(digits) > 4 && strings.EqualFold(digits[:4], "CWE-") {
		digits = digits[4:]
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n < 1 || n > maxCWE {
		return 0, fmt.Errorf("invalid CWE %q (a number from 1 to %d, such as 79 or CWE-79)", strings.TrimSpace(v), maxCWE)
	}
	return n, nil
}

// ParseCWEs reads a comma-separated list of CWE ids, sorted and each once.
func ParseCWEs(v string) ([]int, error) {
	seen := map[int]bool{}
	var out []int
	for _, part := range strings.Split(v, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		n, err := ParseCWE(part)
		if err != nil {
			return nil, err
		}
		if seen[n] {
			continue
		}
		if len(out) == MaxSetupCWEs {
			return nil, fmt.Errorf("more than %d CWEs: a project takes at most %d", MaxSetupCWEs, MaxSetupCWEs)
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

// maxPathExcludesAnswer is the most of a path excludes answer read: as much as
// an .armisignore may hold.
const maxPathExcludesAnswer = 1 << 20

// ParsePathExcludes splits gitignore patterns on commas and line ends, trimmed
// and each once, where it last occurs (a later pattern wins in .armisignore).
// "\," is a comma within a pattern, as JoinPathExcludes writes one.
func ParsePathExcludes(v string) ([]string, error) {
	if len(v) > maxPathExcludesAnswer {
		return nil, fmt.Errorf("%d bytes of path excludes: at most %d are read", len(v), maxPathExcludesAnswer)
	}
	var out []string
	for _, line := range strings.Split(v, "\n") {
		for _, part := range splitUnescapedCommas(line) {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if err := ValidatePathExclude(p); err != nil {
				return nil, err
			}
			if i := slices.Index(out, p); i >= 0 {
				out = slices.Delete(out, i, i+1)
			} else if len(out) == MaxPathExcludes {
				return nil, fmt.Errorf("more than %d path excludes: a project takes at most %d", MaxPathExcludes, MaxPathExcludes)
			}
			out = append(out, p)
		}
	}
	return out, nil
}

// JoinPathExcludes writes patterns as ParsePathExcludes reads them back.
func JoinPathExcludes(patterns []string) string {
	var b strings.Builder
	for i, p := range patterns {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strings.ReplaceAll(p, ",", `\,`))
		// A space keeps the comma after a pattern that ends with a
		// backslash from reading as escaped; the parse trims it.
		if strings.HasSuffix(p, `\`) && i < len(patterns)-1 {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// splitUnescapedCommas splits s on the commas no backslash escapes, and keeps
// the escaped ones, without their backslash, in their part.
func splitUnescapedCommas(s string) []string {
	var parts []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s) && s[i+1] == ',':
			b.WriteByte(',')
			i++
		case s[i] == ',':
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	return append(parts, b.String())
}

// directivePrefixes are .armisignore's directive prefixes: a root-file line
// that starts with one is read as a directive, never as a path pattern.
var directivePrefixes = []string{"rule:", "category:", "severity:", "cwe:"}

// ValidatePathExclude refuses what .armisignore would not read as the path
// pattern meant, and what the API doesn't take: a comment, a directive, an
// invisible character, a pattern too long, or one gitignore can't apply.
func ValidatePathExclude(p string) error {
	switch {
	case p == "":
		return errors.New("empty path exclude")
	case utf8.RuneCountInString(p) > MaxPathExcludeLength:
		return fmt.Errorf("path exclude %.40q… is longer than %d characters", p, MaxPathExcludeLength)
	case strings.HasPrefix(p, "#"):
		return fmt.Errorf("path exclude %q starts with #, which .armisignore reads as a comment (write \\# for a file named so)", p)
	case strings.ContainsFunc(p, isInvisible):
		return fmt.Errorf("path exclude %q holds a control, format or line separator character", p)
	}
	lower := strings.ToLower(p)
	for _, prefix := range directivePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return fmt.Errorf("path exclude %q would be read as a %s directive", p, strings.TrimSuffix(prefix, ":"))
		}
	}
	if problem := gitignoreProblem(p); problem != "" {
		return fmt.Errorf("path exclude %q is not a gitignore pattern Armis can apply: %s", p, problem)
	}
	return nil
}

// maxPatternWildcards is the most wildcards (* ? [) the API takes in a path
// exclude.
const maxPatternWildcards = 32

const danglingBackslash = "it ends with a backslash that escapes nothing"

// gitignoreProblem is why the API can't compile p as a gitignore pattern, or
// "" when it can.
func gitignoreProblem(p string) string {
	if strings.Count(p, "*")+strings.Count(p, "?")+strings.Count(p, "[") > maxPatternWildcards {
		return fmt.Sprintf("it holds more than %d wildcards", maxPatternWildcards)
	}
	if trailing := len(p) - len(strings.TrimRight(p, `\`)); trailing%2 == 1 {
		return danglingBackslash
	}
	rest := strings.TrimPrefix(p, "!")
	if strings.HasSuffix(rest, "/") && !strings.HasSuffix(rest, `\/`) {
		rest = rest[:len(rest)-1]
	}
	if strings.Contains(rest, "/") {
		rest = strings.TrimPrefix(rest, "/")
	}
	if rest == "" {
		return "it names no path"
	}
	return bracketProblem(strings.TrimPrefix(p, "!"))
}

// posixClasses are the [:name:] classes git's wildmatch, and the API, know.
var posixClasses = map[string]bool{
	"alnum": true, "alpha": true, "blank": true, "cntrl": true, "digit": true, "graph": true,
	"lower": true, "print": true, "punct": true, "space": true, "upper": true, "xdigit": true,
}

// bracketProblem reads line's [...] classes as git's wildmatch does, and the
// API compiles them: an unclosed class, or an unknown [:name:], matches
// nothing, so the API refuses it.
func bracketProblem(line string) string {
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++ // the escaped character; a trailing one is gitignoreProblem's
		case '[':
			end, problem := scanBracket(line, i)
			if problem != "" {
				return problem
			}
			i = end - 1
		}
	}
	return ""
}

// scanBracket reads the class that opens at line[start], and returns the
// index after its ']'.
func scanBracket(line string, start int) (int, string) {
	const unclosed = "it has a [ that is never closed"
	n := len(line)
	i := start + 1
	if i < n && (line[i] == '!' || line[i] == '^') {
		i++
	}
	// first: a ']' right after the '[' (and its negation) is a member.
	// member: a character a '-' after it would start a range from.
	first, member := true, false
	for i < n && (line[i] != ']' || first) {
		first = false
		c := line[i]
		switch {
		case c == '\\':
			if i+1 >= n {
				return 0, danglingBackslash
			}
			member = true
			i += 2
		case c == '-' && member && i+1 < n && line[i+1] != ']':
			i++
			if line[i] == '\\' {
				if i+1 >= n {
					return 0, danglingBackslash
				}
				i++
			}
			member = false
			i++
		case c == '[' && strings.HasPrefix(line[i:], "[:"):
			closing := strings.IndexByte(line[i+2:], ']')
			if closing < 0 {
				return 0, unclosed
			}
			closing += i + 2
			if line[closing-1] != ':' || closing-1 < i+2 {
				member = true
				i++
				continue
			}
			if name := line[i+2 : closing-1]; !posixClasses[name] {
				return 0, fmt.Sprintf("it names [:%s:], a character class gitignore doesn't know", name)
			}
			member = false
			i = closing + 1
		default:
			member = true
			i++
		}
	}
	if i >= n {
		return 0, unclosed
	}
	return i + 1, ""
}

func isInvisible(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
}
