package project

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestNormalizeLabels(t *testing.T) {
	got, err := NormalizeLabels([]string{" Team-Payments , pci", "PCI", "", " , ", "team-payments"})
	if err != nil || !slices.Equal(got, []string{"team-payments", "pci"}) {
		t.Errorf("NormalizeLabels = %q, %v", got, err)
	}
	if got, err := NormalizeLabels(nil); err != nil || got != nil {
		t.Errorf("no labels = %q, %v", got, err)
	}

	many := make([]string, MaxLabels+1)
	for i := range many {
		many[i] = fmt.Sprintf("l%d", i)
	}
	for name, raw := range map[string][]string{
		"too long":          {strings.Repeat("a", MaxLabelLength+1)},
		"too many":          many,
		"a control char":    {"team\x07"},
		"one of many, long": {"ok", strings.Repeat("b", MaxLabelLength+1)},
	} {
		if _, err := NormalizeLabels(raw); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, err := NormalizeLabels([]string{strings.Repeat("a", MaxLabelLength)}); err != nil {
		t.Errorf("a label of exactly %d characters: %v", MaxLabelLength, err)
	}
	// Repeats don't count toward the limit; the 21st distinct label is refused.
	repeated := append(append([]string{}, many[:MaxLabels]...), many[:MaxLabels]...)
	if got, err := NormalizeLabels(repeated); err != nil || len(got) != MaxLabels {
		t.Errorf("%d labels, each twice: %d kept, %v", MaxLabels, len(got), err)
	}
	if _, err := NormalizeLabels(many); err == nil || err.Error() != "more than 20 labels: a project takes at most 20" {
		t.Errorf("the 21st distinct label: %v", err)
	}
}

// Labels follow the API's rule, ^[A-Za-z0-9@#][A-Za-z0-9@#._:/+-]*$, so a
// create never fails on one.
func TestNormalizeLabels_TheAPIsRule(t *testing.T) {
	ok := []string{"team-a", "pci", "@owner", "#tag", "team/payments", "v1.2", "a_b", "k:v", "c++", "x+y-z", "9lives"}
	if got, err := NormalizeLabels(ok); err != nil || len(got) != len(ok) {
		t.Errorf("valid labels: %q, %v", got, err)
	}
	for _, tt := range []struct{ label, want string }{
		{"has space", `label "has space" holds a space: a label takes only letters, digits and @ # . _ : / + -`},
		{"ünï", `label "ünï" holds 'ü'`},
		{"-dash", `label "-dash" must start with a letter, a digit, @ or #`},
		{".dot", "must start with a letter, a digit, @ or #"},
		{"a!b", `holds '!'`},
		{"tab\there", `holds '\t'`},
		{"ünï" + strings.Repeat("a", MaxLabelLength), `holds 'ü'`},
	} {
		if _, err := NormalizeLabels([]string{tt.label}); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%q: err = %v, want it to say %q", tt.label, err, tt.want)
		}
	}
}

func TestSameLabels(t *testing.T) {
	if !SameLabels([]string{"PCI", "team"}, []string{"team", "pci"}) {
		t.Error("the same labels in another order and case should match")
	}
	if SameLabels([]string{"pci"}, []string{"pci", "team"}) || SameLabels([]string{"pci"}, nil) {
		t.Error("different labels matched")
	}
	if !SameLabels(nil, []string{}) {
		t.Error("no labels should match no labels")
	}
}

func TestParseCWE(t *testing.T) {
	for in, want := range map[string]int{"79": 79, "CWE-79": 79, "cwe-0079": 79, " 1333 ": 1333, "9999": 9999, "1": 1} {
		if got, err := ParseCWE(in); err != nil || got != want {
			t.Errorf("ParseCWE(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"0", "10000", "-1", "CWE-", "CWE79", "abc", "", "7.9"} {
		if _, err := ParseCWE(in); err == nil {
			t.Errorf("ParseCWE(%q): expected an error", in)
		}
	}
}

func TestParseCWEs(t *testing.T) {
	got, err := ParseCWEs("CWE-89, 79,, 89 ,cwe-79")
	if err != nil || !slices.Equal(got, []int{79, 89}) {
		t.Errorf("ParseCWEs = %v, %v", got, err)
	}
	if got, err := ParseCWEs(" "); err != nil || got != nil {
		t.Errorf("an empty list = %v, %v", got, err)
	}
	if _, err := ParseCWEs("79, nope"); err == nil {
		t.Error("an invalid id should fail the list")
	}
	ids := make([]string, MaxSetupCWEs+1)
	for i := range ids {
		ids[i] = fmt.Sprint(i + 1)
	}
	if _, err := ParseCWEs(strings.Join(ids, ",")); err == nil || err.Error() != "more than 100 CWEs: a project takes at most 100" {
		t.Errorf("%d CWEs: %v", len(ids), err)
	}
	// Repeats don't count toward the limit.
	repeated := strings.Join(append(append([]string{}, ids[:MaxSetupCWEs]...), ids[:MaxSetupCWEs]...), ",")
	if got, err := ParseCWEs(repeated); err != nil || len(got) != MaxSetupCWEs {
		t.Errorf("%d CWEs, each twice: %d kept, %v", MaxSetupCWEs, len(got), err)
	}
}

func TestParsePathExcludes(t *testing.T) {
	// A repeated pattern keeps its last place, as gitignore applies it.
	got, err := ParsePathExcludes("node_modules/, *.generated.go\n dist/ \n\n!dist/keep.txt, node_modules/")
	want := []string{"*.generated.go", "dist/", "!dist/keep.txt", "node_modules/"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("ParsePathExcludes = %q, %v; want %q", got, err, want)
	}
	for name, in := range map[string]string{
		"a comment":           "#build",
		"a severity line":     "severity:LOW",
		"a directive in caps": "CWE:79",
		"a rule line":         "rule:G304",
		"too long":            strings.Repeat("a", MaxPathExcludeLength+1),
		"a control character": "dist/\x1b[2J",
		"a C1 control":        "dist/\u0085x",
		"a zero-width space":  "dist/\u200bx",
		"a line separator":    "dist/\u2028x",
		"a lone !":            "!",
		"a lone /":            "/",
		"! and a slash":       "!/",
		"two slashes":         "//",
		"a trailing \\":       `dist\`,
		"three trailing \\":   `dist\\\`,
		"33 wildcards":        strings.Repeat("*", 33),
	} {
		if _, err := ParsePathExcludes(in); err == nil {
			t.Errorf("%s (%q): expected an error", name, in)
		}
	}
	patterns := make([]string, MaxPathExcludes+1)
	for i := range patterns {
		patterns[i] = fmt.Sprintf("dir%d/", i)
	}
	if _, err := ParsePathExcludes(strings.Join(patterns, ",")); err == nil {
		t.Errorf("%d patterns: expected an error", len(patterns))
	}
	// What the API compiles: an escaped trailing backslash, an escaped
	// trailing slash, a re-include, and 32 wildcards.
	for _, in := range []string{`dist\\`, `dir\/`, "!keep/", "/build", strings.Repeat("?", 32)} {
		if _, err := ParsePathExcludes(in); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
	// The API counts characters, not bytes.
	if _, err := ParsePathExcludes(strings.Repeat("é", MaxPathExcludeLength)); err != nil {
		t.Errorf("%d characters of two bytes: %v", MaxPathExcludeLength, err)
	}
}

// Repeats don't count toward the limit, and each pattern keeps its last
// place; the 201st distinct pattern is refused however many repeats came first.
func TestParsePathExcludes_RepeatsAndTheLimit(t *testing.T) {
	var parts []string
	for round := 0; round < 50; round++ {
		for i := 0; i < MaxPathExcludes; i++ {
			parts = append(parts, fmt.Sprintf("dir%d/", i))
		}
	}
	parts = append(parts, "dir0/")
	got, err := ParsePathExcludes(strings.Join(parts, ", "))
	if err != nil || len(got) != MaxPathExcludes || got[0] != "dir1/" || got[len(got)-1] != "dir0/" {
		t.Fatalf("%d repeated patterns: %d kept, first %q, last %q, %v", len(parts), len(got), got[0], got[len(got)-1], err)
	}
	_, err = ParsePathExcludes(strings.Join(append(parts, "one-more/"), ", "))
	if err == nil || err.Error() != "more than 200 path excludes: a project takes at most 200" {
		t.Errorf("the 201st distinct pattern: %v", err)
	}
	// Up to as much as an .armisignore may hold is read; more is refused unread.
	if got, err := ParsePathExcludes(strings.Repeat("a/, ", maxPathExcludesAnswer/4)); err != nil || !slices.Equal(got, []string{"a/"}) {
		t.Errorf("%d bytes of one repeated pattern: %q, %v", maxPathExcludesAnswer, got, err)
	}
	if _, err := ParsePathExcludes(strings.Repeat("a/, ", maxPathExcludesAnswer/4+1)); err == nil ||
		!strings.Contains(err.Error(), "bytes of path excludes: at most 1048576 are read") {
		t.Errorf("past %d bytes: %v", maxPathExcludesAnswer, err)
	}
}

// Patterns an .armisignore holds come back from the joined answer as they
// were, commas and backslashes included.
func TestJoinPathExcludes_RoundTrips(t *testing.T) {
	for _, patterns := range [][]string{
		{"node_modules/", "dist/"},
		{"Report, final.pdf", "a,b,c/"},
		{`\#notes`, `\!important`, `trailing\\`, "next/"},
		{`back\,slash`},
		{"only/"},
	} {
		joined := JoinPathExcludes(patterns)
		got, err := ParsePathExcludes(joined)
		if err != nil || !slices.Equal(got, patterns) {
			t.Errorf("%q joined as %q reads back as %q, %v", patterns, joined, got, err)
		}
	}
	if got := JoinPathExcludes([]string{"a/", "b,c/"}); got != `a/, b\,c/` {
		t.Errorf("joined = %q", got)
	}
}

func TestParseSeverityAndCategory(t *testing.T) {
	if s, err := ParseSeverity(" low "); err != nil || s != "LOW" {
		t.Errorf("ParseSeverity = %q, %v", s, err)
	}
	if c, err := ParseCategory("IaC"); err != nil || c != "iac" {
		t.Errorf("ParseCategory = %q, %v", c, err)
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Error("an unknown severity should fail")
	}
	if _, err := ParseCategory("secret"); err == nil {
		t.Error("an unknown category should fail (it is secrets)")
	}
}

func TestFilters_HiddenSeverities(t *testing.T) {
	for _, tt := range []struct {
		f    Filters
		want []string
	}{
		{Filters{MinSeverity: "MEDIUM"}, []string{"LOW", "INFO"}},
		{Filters{MinSeverity: "CRITICAL"}, []string{"HIGH", "MEDIUM", "LOW", "INFO"}},
		{Filters{MinSeverity: "INFO"}, nil},
		{Filters{}, nil},
		{Filters{MinSeverity: "MEDIUM", Severities: []string{"LOW", "CRITICAL"}}, []string{"CRITICAL", "LOW", "INFO"}},
		{Filters{Severities: []string{"HIGH"}}, []string{"HIGH"}},
	} {
		if got := tt.f.HiddenSeverities(); !slices.Equal(got, tt.want) {
			t.Errorf("%+v: HiddenSeverities = %q, want %q", tt.f, got, tt.want)
		}
	}
}

// The severity lines that are "everything below X" are a minimum of X, as a
// setup writes one; the rest are severities to suppress.
func TestSplitHiddenSeverities(t *testing.T) {
	for _, tt := range []struct {
		hidden []string
		min    string
		others []string
	}{
		{nil, "INFO", nil},
		{[]string{"INFO"}, "LOW", nil},
		{[]string{"LOW", "INFO"}, "MEDIUM", nil},
		{[]string{"MEDIUM", "LOW", "INFO"}, "HIGH", nil},
		{[]string{"HIGH", "MEDIUM", "LOW", "INFO"}, "CRITICAL", nil},
		{[]string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}, "CRITICAL", []string{"CRITICAL"}},
		{[]string{"CRITICAL", "LOW", "INFO"}, "MEDIUM", []string{"CRITICAL"}},
		{[]string{"LOW"}, "INFO", []string{"LOW"}},
		{[]string{"HIGH", "INFO"}, "LOW", []string{"HIGH"}},
		{[]string{"INFO", "LOW"}, "MEDIUM", nil},
	} {
		min, others := SplitHiddenSeverities(tt.hidden)
		if min != tt.min || !slices.Equal(others, tt.others) {
			t.Errorf("%q: %q and %q, want %q and %q", tt.hidden, min, others, tt.min, tt.others)
		}
		// Either way, the same severities are hidden.
		if got := (Filters{MinSeverity: min, Severities: others}).HiddenSeverities(); !slices.Equal(got, sortedSeverities(tt.hidden)) {
			t.Errorf("%q: the split hides %q", tt.hidden, got)
		}
	}
}

func sortedSeverities(s []string) []string {
	var out []string
	for _, sev := range Severities {
		if slices.Contains(s, sev) {
			out = append(out, sev)
		}
	}
	return out
}

func TestFilters_Validate(t *testing.T) {
	valid := Filters{MinSeverity: "MEDIUM", PathExcludes: []string{"a/"}, Severities: []string{"CRITICAL"},
		Categories: Categories, CWEs: []int{1, 9999}}
	if err := valid.Validate(); err != nil {
		t.Errorf("valid filters: %v", err)
	}
	if err := (Filters{}).Validate(); err != nil {
		t.Errorf("no filters: %v", err)
	}
	many := make([]string, MaxPathExcludes+1)
	for i := range many {
		many[i] = fmt.Sprintf("d%d/", i)
	}
	for _, tt := range []struct {
		f    Filters
		want string
	}{
		{Filters{PathExcludes: many}, "201 path excludes: a project takes at most 200"},
		{Filters{PathExcludes: []string{strings.Repeat("a", MaxPathExcludeLength+1)}}, "longer than 256 characters"},
		{Filters{PathExcludes: []string{"cwe:79"}}, "would be read as a cwe directive"},
		{Filters{CWEs: []int{0}}, "CWE 0: a project takes CWEs from 1 to 9999"},
		{Filters{CWEs: make([]int, MaxSetupCWEs+1)}, "101 CWEs: a project takes at most 100"},
		{Filters{Categories: []string{"secret"}}, `unknown category "secret"`},
		{Filters{Severities: []string{"low"}}, `unknown severity "low"`},
		{Filters{MinSeverity: "URGENT"}, `unknown minimum severity "URGENT"`},
	} {
		if err := tt.f.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: err = %v, want %q", tt.f, err, tt.want)
		}
	}
}

func TestBlock_Lines(t *testing.T) {
	b := Block{
		PathExcludes: []string{"node_modules/", "*.generated.go"},
		Severities:   []string{"CRITICAL", "LOW", "INFO"},
		MinSeverity:  "MEDIUM",
		Categories:   []string{"license"},
		CWEs:         []int{79, 1333},
	}
	want := []string{
		"# armis-cli project setup: payments-api, 2026-11-26",
		"# Path excludes — kept out of the scan entirely",
		"node_modules/",
		"*.generated.go",
		"",
		"# Suppression directives — still scanned, hidden from reports & --fail-on",
		"# Minimum severity MEDIUM (hides LOW, INFO)",
		"severity:CRITICAL",
		"severity:LOW",
		"severity:INFO",
		"category:license",
		"cwe:79",
		"cwe:1333",
		"# end armis-cli project setup",
	}
	if got := b.Lines("payments-api", "2026-11-26"); !slices.Equal(got, want) {
		t.Errorf("Lines =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Each part on its own, and none.
	if got := (Block{PathExcludes: []string{"dist/"}}).Lines("p", "d"); len(got) != 4 || got[2] != "dist/" {
		t.Errorf("excludes only = %q", got)
	}
	if got := (Block{CWEs: []int{79}}).Lines("p", "d"); len(got) != 4 || got[2] != "cwe:79" {
		t.Errorf("a CWE only = %q", got)
	}
	if got := (Block{MinSeverity: "MEDIUM"}).Lines("p", "d"); got != nil {
		t.Errorf("an empty block writes nothing, got %q", got)
	}
	// A minimum the block adds none of the lines of goes unmentioned.
	if got := (Block{Severities: []string{"CRITICAL"}, MinSeverity: "MEDIUM"}).Lines("p", "d"); slices.ContainsFunc(got,
		func(l string) bool { return strings.HasPrefix(l, "# Minimum severity") }) {
		t.Errorf("block = %q", got)
	}
}

// Every line a setup writes must read back as what it means, through the
// parser .armisignore uses.
func TestBlock_LinesAreValidArmisignore(t *testing.T) {
	b := Block{PathExcludes: []string{"a/", "!a/b"}, Severities: []string{"LOW", "INFO"}, MinSeverity: "MEDIUM",
		Categories: Categories, CWEs: []int{79}}
	for _, line := range b.Lines("p", "d") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		isDirective := slices.ContainsFunc(directivePrefixes, func(p string) bool { return strings.HasPrefix(lower, p) })
		if isDirective == slices.Contains(b.PathExcludes, line) {
			t.Errorf("%q is read as the wrong kind of line", line)
		}
	}
	if got := CommentedOut("cwe:79 -- legacy", "p", "d"); !strings.HasPrefix(got, "#") || !strings.HasSuffix(got, ": cwe:79 -- legacy") {
		t.Errorf("CommentedOut = %q", got)
	}
}

func TestErrSetupCancelled_Wraps(t *testing.T) {
	if !errors.Is(fmt.Errorf("form: %w", ErrSetupCancelled), ErrSetupCancelled) {
		t.Error("a wrapped cancel should still be ErrSetupCancelled")
	}
}

// The [...] classes Armis compiles, read as git's wildmatch reads them (the
// cases checked against the API's own validator).
func TestValidatePathExclude_Brackets(t *testing.T) {
	for p, want := range map[string]bool{
		"docs/[draft":    false, // unclosed
		"foo[]":          false, // "]" right after "[" is a member, so still unclosed
		"[!]":            false,
		"[[:word:]]":     false, // no such class
		"[a-\\":          false, // a backslash that escapes nothing
		"[[:alpha:]].md": true,
		"[]]":            true,
		"[a-z]*.log":     true,
		"[!a]/x":         true,
		"[[:x]":          true, // not a class: "[" is a member
		"\\[literal":     true,
	} {
		if got := ValidatePathExclude(p) == nil; got != want {
			t.Errorf("ValidatePathExclude(%q) accepted %v, want %v: %v", p, got, want, ValidatePathExclude(p))
		}
	}
}

func TestFilters_SeveritySettings(t *testing.T) {
	// The answers as a project holds them: the minimum, Info when none is
	// given, and every severity suppressed, most severe first, one below the
	// minimum too.
	minimum, suppressed := Filters{MinSeverity: "MEDIUM", Severities: []string{"LOW", "CRITICAL"}}.SeveritySettings()
	if minimum != "MEDIUM" || !slices.Equal(suppressed, []string{"CRITICAL", "LOW"}) {
		t.Errorf("settings = %q %v", minimum, suppressed)
	}
	if minimum, suppressed = (Filters{}).SeveritySettings(); minimum != "INFO" || len(suppressed) != 0 {
		t.Errorf("no answers = %q %v", minimum, suppressed)
	}
}
